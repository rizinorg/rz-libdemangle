// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "swift_objc_style.h"
#include "swift_demangler.h"
#include <stdlib.h>
#include <string.h>

/*
 * Maximum recursion depth of the old mangling demangler. Bounds the stack
 * usage for any input (about 210 bytes per level).
 */
#ifndef SWIFT_OLD_MAX_DEPTH
#define SWIFT_OLD_MAX_DEPTH 384u
#endif

typedef SwiftNode Node;

/* A convenient struct for parsing characters out of a string (NameSource). */
typedef struct name_source_s {
	SwiftStr text;
} NameSource;

typedef struct old_demangler_s {
	SwiftNodeVec substitutions;
	NameSource mangled;
	SwiftArena *arena;
} OldDem;

/* ------------------------------------------------------------------------ */
/* NameSource                                                               */
/* ------------------------------------------------------------------------ */

/* Return whether there are at least len characters remaining. */
static bool ns_has_at_least(NameSource *ns, uint64_t len) {
	return len <= ns->text.len;
}

static bool ns_is_empty(NameSource *ns) {
	return ns->text.len == 0;
}

/* Return the next character without claiming it. */
static char ns_peek(NameSource *ns) {
	if (ns_is_empty(ns)) {
		// Return an otherwise unused character to prevent crashes for malformed
		// symbols.
		return '.';
	}
	return ns->text.ptr[0];
}

static void ns_advance_offset(NameSource *ns, size_t len) {
	ns->text = swift_str_drop_front(ns->text, len);
}

/* Claim and return the next character. */
static char ns_next(NameSource *ns) {
	char c = ns_peek(ns);
	if (!ns_is_empty(ns)) {
		ns_advance_offset(ns, 1);
	}
	return c;
}

/* Claim the next character if it exists and equals the given character. */
static bool ns_next_if(NameSource *ns, char c) {
	if (ns_is_empty(ns) || ns_peek(ns) != c) {
		return false;
	}
	ns_advance_offset(ns, 1);
	return true;
}

/* Claim the next few characters if they exactly match the given string. */
static bool ns_next_if_str(NameSource *ns, const char *str) {
	if (!swift_str_starts_with(ns->text, str)) {
		return false;
	}
	ns_advance_offset(ns, strlen(str));
	return true;
}

/* Return the next len characters without claiming them. */
static SwiftStr ns_slice(NameSource *ns, size_t len) {
	return swift_str_substr(ns->text, 0, len);
}

/* Claim and return all the rest of the characters. */
static SwiftStr ns_get_string(NameSource *ns) {
	SwiftStr result = ns->text;
	ns_advance_offset(ns, ns->text.len);
	return result;
}

/* Reads until c (excluded); returns true if c was found. */
static bool ns_read_until(NameSource *ns, char c, SwiftStr *result) {
	size_t start_len = ns->text.len;
	const char *start = ns->text.ptr;
	bool found = false;
	while (!ns_is_empty(ns)) {
		if (ns_peek(ns) == c) {
			found = true;
			break;
		}
		ns_advance_offset(ns, 1);
	}
	*result = swift_str_n(start, start_len - ns->text.len);
	return found;
}

/* ------------------------------------------------------------------------ */
/* Helpers                                                                  */
/* ------------------------------------------------------------------------ */

static bool is_start_of_identifier(char c) {
	if (c >= '0' && c <= '9') {
		return true;
	}
	return c == 'o';
}

static bool is_start_of_nominal_type(char c) {
	switch (c) {
	case 'C':
	case 'V':
	case 'O':
		return true;
	default:
		return false;
	}
}

static bool is_start_of_entity(char c) {
	switch (c) {
	case 'F':
	case 'I':
	case 'v':
	case 'P':
	case 's':
	case 'Z':
		return true;
	default:
		return is_start_of_nominal_type(c);
	}
}

static SwiftNodeKind nominal_type_marker_to_node_kind(char c) {
	if (c == 'C') {
		return NK_Class;
	}
	if (c == 'V') {
		return NK_Structure;
	}
	if (c == 'O') {
		return NK_Enum;
	}
	return NK_Identifier;
}

#define MANGLED(od) (&(od)->mangled)

static inline Node *create_node(OldDem *od, SwiftNodeKind kind) {
	return swift_node_new(od->arena, kind);
}

static inline Node *create_node_index(OldDem *od, SwiftNodeKind kind, uint64_t index) {
	return swift_node_new_index(od->arena, kind, index);
}

static inline Node *create_node_text(OldDem *od, SwiftNodeKind kind, SwiftStr text) {
	return swift_node_new_text(od->arena, kind, text);
}

static inline Node *create_node_cstr(OldDem *od, SwiftNodeKind kind, const char *text) {
	return swift_node_new_cstr(od->arena, kind, text);
}

static inline void add_child(OldDem *od, Node *parent, Node *child) {
	swift_node_add_child(parent, child, od->arena);
}

static inline void push_substitution(OldDem *od, Node *node) {
	swift_node_vec_push(&od->substitutions, od->arena, node);
}

/* Try to demangle a child node of the given kind. If that fails, return;
 * otherwise add it to the parent. */
#define DEMANGLE_CHILD_OR_RETURN(PARENT, CHILD_FN, DEPTH) \
	do { \
		Node *_node = CHILD_FN(od, DEPTH); \
		if (!_node) { \
			return NULL; \
		} \
		add_child(od, PARENT, _node); \
	} while (0)

/* FunctionSigSpecializationParamKind */
#define FSSPK_ConstantPropFunction 0u
#define FSSPK_ConstantPropGlobal   1u
#define FSSPK_ConstantPropInteger  2u
#define FSSPK_ConstantPropFloat    3u
#define FSSPK_ConstantPropString   4u
#define FSSPK_ClosureProp          5u
#define FSSPK_BoxToValue           6u
#define FSSPK_BoxToStack           7u
#define FSSPK_InOutToOut           8u
#define FSSPK_Dead                 (1u << 6)
#define FSSPK_OwnedToGuaranteed    (1u << 7)
#define FSSPK_SROA                 (1u << 8)
#define FSSPK_GuaranteedToOwned    (1u << 9)

#define FUNCSIGSPEC_CREATE_PARAM_KIND(kind) \
	create_node_index(od, NK_FunctionSignatureSpecializationParamKind, (uint64_t)(kind))
#define FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(payload) \
	create_node_text(od, NK_FunctionSignatureSpecializationParamPayload, payload)

/* ------------------------------------------------------------------------ */
/* Forward declarations                                                     */
/* ------------------------------------------------------------------------ */

static Node *demangle_global(OldDem *od, unsigned depth);
static Node *demangle_type(OldDem *od, unsigned depth);
static Node *demangle_entity(OldDem *od, unsigned depth);
static Node *demangle_context(OldDem *od, unsigned depth);
static Node *demangle_decl_name(OldDem *od, unsigned depth);
static Node *demangle_identifier(OldDem *od, unsigned depth, bool has_kind, SwiftNodeKind kind);
static Node *demangle_protocol_name(OldDem *od, unsigned depth);
static Node *demangle_protocol_name_impl(OldDem *od, unsigned depth);
static Node *demangle_protocol_conformance(OldDem *od, unsigned depth);
static Node *demangle_specialized_attribute(OldDem *od, unsigned depth);
static Node *demangle_generic_signature(OldDem *od, unsigned depth, bool is_pseudogeneric);
static Node *demangle_nominal_type(OldDem *od, unsigned depth);
static Node *demangle_module(OldDem *od, unsigned depth);
static bool demangle_reabstract_signature(OldDem *od, Node *signature, unsigned depth);
static Node *demangle_index_as_node(OldDem *od, unsigned depth, SwiftNodeKind kind);
static Node *demangle_substitution_index(OldDem *od, unsigned depth);

static Node *demangle_decl_name_d(OldDem *od, unsigned depth) {
	return demangle_decl_name(od, depth);
}

/* ------------------------------------------------------------------------ */
/* Old demangler                                                            */
/* ------------------------------------------------------------------------ */

/*
 * Attempt to demangle the source string. The root node will always be a
 * Global. Extra characters at the end will be tolerated (and included as a
 * Suffix node as a child of the Global).
 */
static Node *demangle_top_level(OldDem *od) {
	NameSource *m = MANGLED(od);
	if (!ns_next_if_str(m, "_T")) {
		return NULL;
	}

	Node *top_level = create_node(od, NK_Global);

	// First demangle any specialization prefixes.
	if (ns_next_if_str(m, "TS")) {
		do {
			DEMANGLE_CHILD_OR_RETURN(top_level, demangle_specialized_attribute, 0);
			// The Substitution header does not share state with the rest
			// of the mangling.
			od->substitutions.len = 0;
		} while (ns_next_if_str(m, "_TTS"));

		// Then check that we have a global.
		if (!ns_next_if_str(m, "_T")) {
			return NULL;
		}
	} else if (ns_next_if_str(m, "To")) {
		add_child(od, top_level, create_node(od, NK_ObjCAttribute));
	} else if (ns_next_if_str(m, "TO")) {
		add_child(od, top_level, create_node(od, NK_NonObjCAttribute));
	} else if (ns_next_if_str(m, "TD")) {
		add_child(od, top_level, create_node(od, NK_DynamicAttribute));
	} else if (ns_next_if_str(m, "Td")) {
		add_child(od, top_level, create_node(od, NK_DirectMethodReferenceAttribute));
	} else if (ns_next_if_str(m, "TV")) {
		add_child(od, top_level, create_node(od, NK_VTableAttribute));
	}

	DEMANGLE_CHILD_OR_RETURN(top_level, demangle_global, 0);

	// Add a suffix node if there's anything left unmangled.
	if (!ns_is_empty(m)) {
		add_child(od, top_level, create_node_text(od, NK_Suffix, ns_get_string(m)));
	}
	return top_level;
}

/* Returns -1 when there is no directness */
static int demangle_directness(OldDem *od) {
	if (ns_next_if(MANGLED(od), 'd')) {
		return 0; /* direct */
	}
	if (ns_next_if(MANGLED(od), 'i')) {
		return 1; /* indirect */
	}
	return -1;
}

static bool demangle_natural(OldDem *od, uint64_t *num) {
	NameSource *m = MANGLED(od);
	if (ns_is_empty(m)) {
		return false;
	}
	char c = ns_next(m);
	if (c < '0' || c > '9') {
		return false;
	}
	*num = (uint64_t)(c - '0');
	for (;;) {
		if (ns_is_empty(m)) {
			return true;
		}
		c = ns_peek(m);
		if (c < '0' || c > '9') {
			return true;
		}
		*num = (10 * *num) + (uint64_t)(c - '0');
		ns_next(m);
	}
}

static bool demangle_builtin_size(OldDem *od, uint64_t *num) {
	if (!demangle_natural(od, num)) {
		return false;
	}
	return ns_next_if(MANGLED(od), '_');
}

/* Returns -1 when the code is not a value witness */
static int demangle_value_witness_kind(OldDem *od) {
	char code[2];
	NameSource *m = MANGLED(od);
	if (ns_is_empty(m)) {
		return -1;
	}
	code[0] = ns_next(m);
	if (ns_is_empty(m)) {
		return -1;
	}
	code[1] = ns_next(m);
	return swift_value_witness_from_code(swift_str_n(code, 2));
}

static Node *create_with_type_child(OldDem *od, SwiftNodeKind kind, unsigned depth) {
	Node *node = create_node(od, kind);
	DEMANGLE_CHILD_OR_RETURN(node, demangle_type, depth);
	return node;
}

static Node *create_with_conformance_child(OldDem *od, SwiftNodeKind kind, unsigned depth) {
	Node *node = create_node(od, kind);
	DEMANGLE_CHILD_OR_RETURN(node, demangle_protocol_conformance, depth);
	return node;
}

static Node *demangle_global(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (depth > SWIFT_OLD_MAX_DEPTH || ns_is_empty(m)) {
		return NULL;
	}

	// Type metadata.
	if (ns_next_if(m, 'M')) {
		if (ns_next_if(m, 'P')) {
			return create_with_type_child(od, NK_GenericTypeMetadataPattern, depth + 1);
		}
		if (ns_next_if(m, 'a')) {
			return create_with_type_child(od, NK_TypeMetadataAccessFunction, depth + 1);
		}
		if (ns_next_if(m, 'L')) {
			return create_with_type_child(od, NK_TypeMetadataLazyCache, depth + 1);
		}
		if (ns_next_if(m, 'm')) {
			return create_with_type_child(od, NK_Metaclass, depth + 1);
		}
		if (ns_next_if(m, 'n')) {
			return create_with_type_child(od, NK_NominalTypeDescriptor, depth + 1);
		}
		if (ns_next_if(m, 'f')) {
			return create_with_type_child(od, NK_FullTypeMetadata, depth + 1);
		}
		if (ns_next_if(m, 'p')) {
			Node *metadata = create_node(od, NK_ProtocolDescriptor);
			DEMANGLE_CHILD_OR_RETURN(metadata, demangle_protocol_name, depth + 1);
			return metadata;
		}
		return create_with_type_child(od, NK_TypeMetadata, depth + 1);
	}

	// Partial application thunks.
	if (ns_next_if_str(m, "PA")) {
		SwiftNodeKind kind = NK_PartialApplyForwarder;
		if (ns_next_if(m, 'o')) {
			kind = NK_PartialApplyObjCForwarder;
		}
		Node *forwarder = create_node(od, kind);
		if (ns_next_if_str(m, "__T")) {
			DEMANGLE_CHILD_OR_RETURN(forwarder, demangle_global, depth + 1);
		}
		return forwarder;
	}

	// Top-level types, for various consumers.
	if (ns_next_if(m, 't')) {
		return create_with_type_child(od, NK_TypeMangling, depth + 1);
	}

	// Value witnesses.
	if (ns_next_if(m, 'w')) {
		int w = demangle_value_witness_kind(od);
		if (w < 0) {
			return NULL;
		}
		Node *witness = create_node(od, NK_ValueWitness);
		add_child(od, witness, create_node_index(od, NK_Index, (uint64_t)w));
		DEMANGLE_CHILD_OR_RETURN(witness, demangle_type, depth + 1);
		return witness;
	}

	// Offsets, value witness tables, and protocol witnesses.
	if (ns_next_if(m, 'W')) {
		if (ns_next_if(m, 'V')) {
			return create_with_type_child(od, NK_ValueWitnessTable, depth + 1);
		}
		if (ns_next_if(m, 'v')) {
			Node *field_offset = create_node(od, NK_FieldOffset);
			int directness = demangle_directness(od);
			if (directness < 0) {
				return NULL;
			}
			add_child(od, field_offset, create_node_index(od, NK_Directness, (uint64_t)directness));
			DEMANGLE_CHILD_OR_RETURN(field_offset, demangle_entity, depth + 1);
			return field_offset;
		}
		if (ns_next_if(m, 'o')) {
			// Legacy (Swift <= 3) witness table offset: "_TWo" entity
			Node *offset = create_node(od, NK_WitnessTableOffset);
			DEMANGLE_CHILD_OR_RETURN(offset, demangle_entity, depth + 1);
			return offset;
		}
		if (ns_next_if(m, 'P')) {
			return create_with_conformance_child(od, NK_ProtocolWitnessTable, depth + 1);
		}
		if (ns_next_if(m, 'G')) {
			return create_with_conformance_child(od, NK_GenericProtocolWitnessTable, depth + 1);
		}
		if (ns_next_if(m, 'I')) {
			return create_with_conformance_child(od, NK_GenericProtocolWitnessTableInstantiationFunction, depth + 1);
		}
		if (ns_next_if(m, 'l')) {
			Node *accessor = create_node(od, NK_LazyProtocolWitnessTableAccessor);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_type, depth + 1);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_protocol_conformance, depth + 1);
			return accessor;
		}
		if (ns_next_if(m, 'L')) {
			Node *accessor = create_node(od, NK_LazyProtocolWitnessTableCacheVariable);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_type, depth + 1);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_protocol_conformance, depth + 1);
			return accessor;
		}
		if (ns_next_if(m, 'a')) {
			return create_with_conformance_child(od, NK_ProtocolWitnessTableAccessor, depth + 1);
		}
		if (ns_next_if(m, 't')) {
			Node *accessor = create_node(od, NK_AssociatedTypeMetadataAccessor);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_protocol_conformance, depth + 1);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_decl_name_d, depth + 1);
			return accessor;
		}
		if (ns_next_if(m, 'T')) {
			Node *accessor = create_node(od, NK_AssociatedTypeWitnessTableAccessor);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_protocol_conformance, depth + 1);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_decl_name_d, depth + 1);
			DEMANGLE_CHILD_OR_RETURN(accessor, demangle_protocol_name, depth + 1);
			return accessor;
		}
		return NULL;
	}

	// Other thunks.
	if (ns_next_if(m, 'T')) {
		if (ns_next_if(m, 'R')) {
			Node *thunk = create_node(od, NK_ReabstractionThunkHelper);
			if (!demangle_reabstract_signature(od, thunk, depth + 1)) {
				return NULL;
			}
			return thunk;
		}
		if (ns_next_if(m, 'r')) {
			Node *thunk = create_node(od, NK_ReabstractionThunk);
			if (!demangle_reabstract_signature(od, thunk, depth + 1)) {
				return NULL;
			}
			return thunk;
		}
		if (ns_next_if(m, 'W')) {
			Node *thunk = create_node(od, NK_ProtocolWitness);
			DEMANGLE_CHILD_OR_RETURN(thunk, demangle_protocol_conformance, depth + 1);
			// The entity is mangled in its own generic context.
			DEMANGLE_CHILD_OR_RETURN(thunk, demangle_entity, depth + 1);
			return thunk;
		}
		return NULL;
	}

	// Everything else is just an entity.
	return demangle_entity(od, depth + 1);
}

static Node *demangle_generic_specialization(OldDem *od, Node *specialization, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (depth > SWIFT_OLD_MAX_DEPTH) {
		return NULL;
	}
	while (!ns_next_if(m, '_')) {
		// Otherwise, we have another parameter. Demangle the type.
		Node *param = create_node(od, NK_GenericSpecializationParam);
		DEMANGLE_CHILD_OR_RETURN(param, demangle_type, depth + 1);

		// Then parse any conformances until we find an underscore. Pop off the
		// underscore since it serves as the end of our mangling list.
		while (!ns_next_if(m, '_')) {
			DEMANGLE_CHILD_OR_RETURN(param, demangle_protocol_conformance, depth + 1);
		}

		// Add the parameter to our specialization list.
		add_child(od, specialization, param);
	}
	return specialization;
}

static bool demangle_func_sig_specialization_constant_prop(OldDem *od, Node *parent, unsigned depth) {
	NameSource *m = MANGLED(od);
	// Then figure out what was actually constant propagated. First check if
	// we have a function.
	if (ns_next_if_str(m, "fr")) {
		// Demangle the identifier
		Node *name = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!name || !ns_next_if(m, '_')) {
			return false;
		}
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_ConstantPropFunction));
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(name->text));
		return true;
	}

	if (ns_next_if(m, 'g')) {
		Node *name = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!name || !ns_next_if(m, '_')) {
			return false;
		}
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_ConstantPropGlobal));
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(name->text));
		return true;
	}

	if (ns_next_if(m, 'i')) {
		SwiftStr str;
		if (!ns_read_until(m, '_', &str) || !ns_next_if(m, '_')) {
			return false;
		}
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_ConstantPropInteger));
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(str));
		return true;
	}

	if (ns_next_if_str(m, "fl")) {
		SwiftStr str;
		if (!ns_read_until(m, '_', &str) || !ns_next_if(m, '_')) {
			return false;
		}
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_ConstantPropFloat));
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(str));
		return true;
	}

	if (ns_next_if_str(m, "s")) {
		// Skip: 'e' encoding 'v' str. encoding is a 0 or 1 and str is a string of
		// length less than or equal to 32. We do not specialize strings with a
		// length greater than 32.
		if (!ns_next_if(m, 'e')) {
			return false;
		}
		char encoding = ns_peek(m);
		if (encoding != '0' && encoding != '1') {
			return false;
		}
		const char *encoding_str = encoding == '0' ? "u8" : "u16";
		ns_advance_offset(m, 1);

		if (!ns_next_if(m, 'v')) {
			return false;
		}
		Node *str = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!str || !ns_next_if(m, '_')) {
			return false;
		}
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_ConstantPropString));
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(swift_str(encoding_str)));
		add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(str->text));
		return true;
	}

	// Unknown constant prop specialization
	return false;
}

static bool demangle_func_sig_specialization_closure_prop(OldDem *od, Node *parent, unsigned depth) {
	NameSource *m = MANGLED(od);
	// We don't actually demangle the function or types for now. But we do want
	// to signal that we specialized a closure.
	Node *name = demangle_identifier(od, depth + 1, false, NK_Identifier);
	if (!name) {
		return false;
	}

	add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_ClosureProp));
	add_child(od, parent, FUNCSIGSPEC_CREATE_PARAM_PAYLOAD(name->text));

	// Then demangle types until we fail.
	Node *type = NULL;
	while (ns_peek(m) != '_' && (type = demangle_type(od, depth + 1))) {
		add_child(od, parent, type);
	}

	// Eat last '_'
	return ns_next_if(m, '_');
}

static Node *demangle_function_signature_specialization(OldDem *od, Node *specialization, unsigned depth) {
	NameSource *m = MANGLED(od);
	// Until we hit the last '_' in our specialization info...
	while (!ns_next_if(m, '_')) {
		// Create the parameter.
		Node *param = create_node(od, NK_FunctionSignatureSpecializationParam);

		// First handle options.
		if (ns_next_if_str(m, "n_")) {
			// Leave the parameter empty.
		} else if (ns_next_if_str(m, "cp")) {
			if (!demangle_func_sig_specialization_constant_prop(od, param, depth + 1)) {
				return NULL;
			}
		} else if (ns_next_if_str(m, "cl")) {
			if (!demangle_func_sig_specialization_closure_prop(od, param, depth + 1)) {
				return NULL;
			}
		} else if (ns_next_if_str(m, "i_")) {
			add_child(od, param, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_BoxToValue));
		} else if (ns_next_if_str(m, "k_")) {
			add_child(od, param, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_BoxToStack));
		} else if (ns_next_if_str(m, "r_")) {
			add_child(od, param, FUNCSIGSPEC_CREATE_PARAM_KIND(FSSPK_InOutToOut));
		} else {
			// Otherwise handle option sets.
			unsigned value = 0;
			if (ns_next_if(m, 'd')) {
				value |= FSSPK_Dead;
			}
			if (ns_next_if(m, 'g')) {
				value |= FSSPK_OwnedToGuaranteed;
			}
			if (ns_next_if(m, 'o')) {
				value |= FSSPK_GuaranteedToOwned;
			}
			if (ns_next_if(m, 's')) {
				value |= FSSPK_SROA;
			}
			if (!ns_next_if(m, '_')) {
				return NULL;
			}
			if (!value) {
				return NULL;
			}
			add_child(od, param, FUNCSIGSPEC_CREATE_PARAM_KIND(value));
		}

		add_child(od, specialization, param);
	}
	return specialization;
}

static Node *demangle_specialized_attribute(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	bool is_not_re_abstracted = false;
	if (ns_next_if_str(m, "g") || (is_not_re_abstracted = ns_next_if_str(m, "r"))) {
		Node *spec = create_node(od, is_not_re_abstracted ? NK_GenericSpecializationNotReAbstracted : NK_GenericSpecialization);

		// Create a node if the specialization is serialized.
		if (ns_next_if_str(m, "q")) {
			add_child(od, spec, create_node(od, NK_IsSerialized));
		}

		// Create a node for the pass id.
		add_child(od, spec, create_node_index(od, NK_SpecializationPassID, (uint64_t)(unsigned)(ns_next(m) - 48)));

		// And then mangle the generic specialization.
		return demangle_generic_specialization(od, spec, depth + 1);
	}
	if (ns_next_if_str(m, "f")) {
		Node *spec = create_node(od, NK_FunctionSignatureSpecialization);

		// Create a node if the specialization is serialized.
		if (ns_next_if_str(m, "q")) {
			add_child(od, spec, create_node(od, NK_IsSerialized));
		}

		// Add the pass id.
		add_child(od, spec, create_node_index(od, NK_SpecializationPassID, (uint64_t)(unsigned)(ns_next(m) - 48)));

		// Then perform the function signature specialization.
		return demangle_function_signature_specialization(od, spec, depth + 1);
	}

	// We don't know how to handle this specialization.
	return NULL;
}

static Node *demangle_decl_name(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	// decl-name ::= local-decl-name
	// local-decl-name ::= 'L' index identifier
	if (ns_next_if(m, 'L')) {
		Node *discriminator = demangle_index_as_node(od, depth + 1, NK_Number);
		if (!discriminator) {
			return NULL;
		}
		Node *name = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!name) {
			return NULL;
		}
		Node *local_name = create_node(od, NK_LocalDeclName);
		add_child(od, local_name, discriminator);
		add_child(od, local_name, name);
		return local_name;
	} else if (ns_next_if(m, 'P')) {
		Node *discriminator = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!discriminator) {
			return NULL;
		}
		Node *name = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!name) {
			return NULL;
		}
		Node *private_name = create_node(od, NK_PrivateDeclName);
		add_child(od, private_name, discriminator);
		add_child(od, private_name, name);
		return private_name;
	}
	// decl-name ::= identifier
	return demangle_identifier(od, depth + 1, false, NK_Identifier);
}

static Node *demangle_identifier(OldDem *od, unsigned depth, bool has_kind, SwiftNodeKind kind) {
	NameSource *m = MANGLED(od);
	SwiftCharVec decode_buffer = { NULL, 0, 0 };
	SwiftCharVec op_decode_buffer = { NULL, 0, 0 };
	uint64_t length;
	(void)depth;

	if (ns_is_empty(m)) {
		return NULL;
	}

	bool is_punycoded = ns_next_if(m, 'X');
	bool is_operator = false;
	if (ns_next_if(m, 'o')) {
		is_operator = true;
		// Operator identifiers aren't valid in the contexts that are
		// building more specific identifiers.
		if (has_kind) {
			return NULL;
		}
		char op_mode = ns_next(m);
		switch (op_mode) {
		case 'p':
			kind = NK_PrefixOperator;
			break;
		case 'P':
			kind = NK_PostfixOperator;
			break;
		case 'i':
			kind = NK_InfixOperator;
			break;
		default:
			return NULL;
		}
		has_kind = true;
	}

	if (!has_kind) {
		kind = NK_Identifier;
	}

	if (!demangle_natural(od, &length)) {
		return NULL;
	}
	if (!ns_has_at_least(m, length)) {
		return NULL;
	}

	SwiftStr identifier = ns_slice(m, (size_t)length);
	ns_advance_offset(m, (size_t)length);

	// Decode Unicode identifiers.
	if (is_punycoded) {
		if (!swift_punycode_decode_utf8(identifier, &decode_buffer, od->arena)) {
			return NULL;
		}
		identifier = swift_char_vec_str(&decode_buffer);
	}
	if (!identifier.len) {
		return NULL;
	}

	// Decode operator names.
	if (is_operator) {
		// abcdefghijklmnopqrstuvwxyz
		static const char op_char_table[] = "& @/= >    <*!|+?%-~   ^ .";
		for (size_t i = 0; i < identifier.len; i++) {
			signed char c = (signed char)identifier.ptr[i];
			if (c < 0) {
				// Pass through Unicode characters.
				swift_char_vec_push(&op_decode_buffer, od->arena, (char)c);
				continue;
			}
			if (c < 'a' || c > 'z') {
				return NULL;
			}
			char o = op_char_table[c - 'a'];
			if (o == ' ') {
				return NULL;
			}
			swift_char_vec_push(&op_decode_buffer, od->arena, o);
		}
		identifier = swift_char_vec_str(&op_decode_buffer);
	}
	return create_node_text(od, kind, identifier);
}

static bool demangle_index(OldDem *od, uint64_t *natural, unsigned depth) {
	(void)depth;
	if (ns_next_if(MANGLED(od), '_')) {
		*natural = 0;
		return true;
	}
	if (demangle_natural(od, natural)) {
		if (!ns_next_if(MANGLED(od), '_')) {
			return false;
		}
		++*natural;
		return true;
	}
	return false;
}

/* Demangle an <index> and package it as a node of some kind. */
static Node *demangle_index_as_node(OldDem *od, unsigned depth, SwiftNodeKind kind) {
	uint64_t index;
	if (!demangle_index(od, &index, depth)) {
		return NULL;
	}
	return create_node_index(od, kind, index);
}

static Node *create_swift_type(OldDem *od, SwiftNodeKind type_kind, const char *name) {
	Node *type = create_node(od, type_kind);
	add_child(od, type, create_node_cstr(od, NK_Module, SWIFT_STDLIB_NAME));
	add_child(od, type, create_node_cstr(od, NK_Identifier, name));
	return type;
}

/* Demangle a <substitution>, given that we've already consumed the 'S'. */
static Node *demangle_substitution_index(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	uint64_t index_sub;
	if (ns_is_empty(m)) {
		return NULL;
	}
	if (ns_next_if(m, 'o')) {
		return create_node_cstr(od, NK_Module, SWIFT_MANGLING_MODULE_OBJC);
	}
	if (ns_next_if(m, 'C')) {
		return create_node_cstr(od, NK_Module, SWIFT_MANGLING_MODULE_CLANG_IMPORTER);
	}
	if (ns_next_if(m, 'a')) {
		return create_swift_type(od, NK_Structure, "Array");
	}
	if (ns_next_if(m, 'b')) {
		return create_swift_type(od, NK_Structure, "Bool");
	}
	if (ns_next_if(m, 'c')) {
		return create_swift_type(od, NK_Structure, "UnicodeScalar");
	}
	if (ns_next_if(m, 'd')) {
		return create_swift_type(od, NK_Structure, "Double");
	}
	if (ns_next_if(m, 'f')) {
		return create_swift_type(od, NK_Structure, "Float");
	}
	if (ns_next_if(m, 'i')) {
		return create_swift_type(od, NK_Structure, "Int");
	}
	if (ns_next_if(m, 'V')) {
		return create_swift_type(od, NK_Structure, "UnsafeRawPointer");
	}
	if (ns_next_if(m, 'v')) {
		return create_swift_type(od, NK_Structure, "UnsafeMutableRawPointer");
	}
	if (ns_next_if(m, 'P')) {
		return create_swift_type(od, NK_Structure, "UnsafePointer");
	}
	if (ns_next_if(m, 'p')) {
		return create_swift_type(od, NK_Structure, "UnsafeMutablePointer");
	}
	if (ns_next_if(m, 'q')) {
		return create_swift_type(od, NK_Enum, "Optional");
	}
	if (ns_next_if(m, 'Q')) {
		return create_swift_type(od, NK_Enum, "ImplicitlyUnwrappedOptional");
	}
	if (ns_next_if(m, 'R')) {
		return create_swift_type(od, NK_Structure, "UnsafeBufferPointer");
	}
	if (ns_next_if(m, 'r')) {
		return create_swift_type(od, NK_Structure, "UnsafeMutableBufferPointer");
	}
	if (ns_next_if(m, 'S')) {
		return create_swift_type(od, NK_Structure, "String");
	}
	if (ns_next_if(m, 'u')) {
		return create_swift_type(od, NK_Structure, "UInt");
	}
	if (!demangle_index(od, &index_sub, depth)) {
		return NULL;
	}
	if (index_sub >= od->substitutions.len) {
		return NULL;
	}
	return od->substitutions.items[index_sub];
}

static Node *demangle_module(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (ns_next_if(m, 's')) {
		return create_node_cstr(od, NK_Module, SWIFT_STDLIB_NAME);
	}
	if (ns_next_if(m, 'S')) {
		Node *module = demangle_substitution_index(od, depth + 1);
		if (!module) {
			return NULL;
		}
		if (module->kind != NK_Module) {
			return NULL;
		}
		return module;
	}

	Node *module = demangle_identifier(od, depth + 1, true, NK_Module);
	if (!module) {
		return NULL;
	}
	push_substitution(od, module);
	return module;
}

static Node *demangle_declaration_name(OldDem *od, SwiftNodeKind kind, unsigned depth) {
	Node *context = demangle_context(od, depth + 1);
	if (!context) {
		return NULL;
	}
	Node *name = demangle_decl_name(od, depth + 1);
	if (!name) {
		return NULL;
	}
	Node *decl = create_node(od, kind);
	add_child(od, decl, context);
	add_child(od, decl, name);
	push_substitution(od, decl);
	return decl;
}

static Node *demangle_protocol_name(OldDem *od, unsigned depth) {
	Node *proto = demangle_protocol_name_impl(od, depth);
	if (!proto) {
		return NULL;
	}
	Node *type = create_node(od, NK_Type);
	add_child(od, type, proto);
	return type;
}

static Node *demangle_protocol_name_given_context(OldDem *od, Node *context, unsigned depth) {
	Node *name = demangle_decl_name(od, depth + 1);
	if (!name) {
		return NULL;
	}
	Node *proto = create_node(od, NK_Protocol);
	add_child(od, proto, context);
	add_child(od, proto, name);
	push_substitution(od, proto);
	return proto;
}

static Node *demangle_protocol_name_impl(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (depth > SWIFT_OLD_MAX_DEPTH) {
		return NULL;
	}

	// There's an ambiguity in <protocol> between a substitution of
	// the protocol and a substitution of the protocol's context, so
	// we have to duplicate some of the logic from
	// demangle_declaration_name.
	if (ns_next_if(m, 'S')) {
		Node *sub = demangle_substitution_index(od, depth + 1);
		if (!sub) {
			return NULL;
		}
		if (sub->kind == NK_Protocol) {
			return sub;
		}
		if (sub->kind != NK_Module) {
			return NULL;
		}
		return demangle_protocol_name_given_context(od, sub, depth + 1);
	}

	if (ns_next_if(m, 's')) {
		Node *stdlib = create_node_cstr(od, NK_Module, SWIFT_STDLIB_NAME);
		return demangle_protocol_name_given_context(od, stdlib, depth + 1);
	}

	return demangle_declaration_name(od, NK_Protocol, depth + 1);
}

static Node *demangle_nominal_type(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (ns_next_if(m, 'S')) {
		return demangle_substitution_index(od, depth + 1);
	}
	if (ns_next_if(m, 'V')) {
		return demangle_declaration_name(od, NK_Structure, depth + 1);
	}
	if (ns_next_if(m, 'O')) {
		return demangle_declaration_name(od, NK_Enum, depth + 1);
	}
	if (ns_next_if(m, 'C')) {
		return demangle_declaration_name(od, NK_Class, depth + 1);
	}
	if (ns_next_if(m, 'P')) {
		return demangle_declaration_name(od, NK_Protocol, depth + 1);
	}
	return NULL;
}

static Node *demangle_bound_generic_args(OldDem *od, Node *nominal_type, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (nominal_type->num_children == 0) {
		return NULL;
	}

	// Generic arguments for the outermost type come first.
	Node *parent_or_module = swift_node_child(nominal_type, 0);

	if (parent_or_module->kind != NK_Module &&
		parent_or_module->kind != NK_Function &&
		parent_or_module->kind != NK_Extension) {
		parent_or_module = demangle_bound_generic_args(od, parent_or_module, depth + 1);
		if (!parent_or_module) {
			return NULL;
		}

		// Rebuild this type with the new parent type, which may have
		// had its generic arguments applied.
		Node *result = create_node(od, nominal_type->kind);
		add_child(od, result, parent_or_module);
		for (size_t ndx = 1; ndx < nominal_type->num_children; ++ndx) {
			add_child(od, result, swift_node_child(nominal_type, ndx));
		}
		nominal_type = result;
	}

	Node *args = create_node(od, NK_TypeList);
	while (!ns_next_if(m, '_')) {
		Node *type = demangle_type(od, depth + 1);
		if (!type) {
			return NULL;
		}
		add_child(od, args, type);
		if (ns_is_empty(m)) {
			return NULL;
		}
	}

	// If there were no arguments at this level there is nothing left
	// to do.
	if (args->num_children == 0) {
		return nominal_type;
	}

	// Otherwise, build a bound generic type node from the unbound
	// type and arguments.
	Node *unbound_type = create_node(od, NK_Type);
	add_child(od, unbound_type, nominal_type);

	SwiftNodeKind kind;
	switch (nominal_type->kind) { // look through Type node
	case NK_Class:
		kind = NK_BoundGenericClass;
		break;
	case NK_Structure:
		kind = NK_BoundGenericStructure;
		break;
	case NK_Enum:
		kind = NK_BoundGenericEnum;
		break;
	default:
		return NULL;
	}
	Node *result = create_node(od, kind);
	add_child(od, result, unbound_type);
	add_child(od, result, args);
	return result;
}

static Node *demangle_bound_generic_type(OldDem *od, unsigned depth) {
	// bound-generic-type ::= 'G' nominal-type (args+ '_')+
	//
	// Each level of nominal type nesting has its own list of arguments.
	Node *nominal_type = demangle_nominal_type(od, depth + 1);
	if (!nominal_type) {
		return NULL;
	}
	return demangle_bound_generic_args(od, nominal_type, depth + 1);
}

static Node *demangle_context(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	// context ::= module
	// context ::= entity
	// context ::= 'E' module context (extension defined in a different module)
	// context ::= 'e' module context generic-signature (constrained extension)
	if (ns_is_empty(m)) {
		return NULL;
	}
	if (ns_next_if(m, 'E')) {
		Node *ext = create_node(od, NK_Extension);
		Node *def_module = demangle_module(od, depth + 1);
		if (!def_module) {
			return NULL;
		}
		Node *type = demangle_context(od, depth + 1);
		if (!type) {
			return NULL;
		}
		add_child(od, ext, def_module);
		add_child(od, ext, type);
		return ext;
	}
	if (ns_next_if(m, 'e')) {
		Node *ext = create_node(od, NK_Extension);
		Node *def_module = demangle_module(od, depth + 1);
		if (!def_module) {
			return NULL;
		}
		Node *sig = demangle_generic_signature(od, depth + 1, false);
		// The generic context is currently re-specified by the type mangling.
		// If we ever remove 'self' from manglings, we should stop resetting the
		// context here.
		if (!sig) {
			return NULL;
		}
		Node *type = demangle_context(od, depth + 1);
		if (!type) {
			return NULL;
		}
		add_child(od, ext, def_module);
		add_child(od, ext, type);
		add_child(od, ext, sig);
		return ext;
	}
	if (ns_next_if(m, 'S')) {
		return demangle_substitution_index(od, depth + 1);
	}
	if (ns_next_if(m, 's')) {
		return create_node_cstr(od, NK_Module, SWIFT_STDLIB_NAME);
	}
	if (ns_next_if(m, 'G')) {
		return demangle_bound_generic_type(od, depth + 1);
	}
	if (is_start_of_entity(ns_peek(m))) {
		return demangle_entity(od, depth + 1);
	}
	return demangle_module(od, depth + 1);
}

static Node *demangle_protocol_list(OldDem *od, unsigned depth) {
	Node *proto_list = create_node(od, NK_ProtocolList);
	Node *type_list = create_node(od, NK_TypeList);
	add_child(od, proto_list, type_list);
	while (!ns_next_if(MANGLED(od), '_')) {
		Node *proto = demangle_protocol_name(od, depth + 1);
		if (!proto) {
			return NULL;
		}
		add_child(od, type_list, proto);
	}
	return proto_list;
}

static Node *demangle_protocol_conformance(OldDem *od, unsigned depth) {
	Node *type = demangle_type(od, depth + 1);
	if (!type) {
		return NULL;
	}
	Node *protocol = demangle_protocol_name(od, depth + 1);
	if (!protocol) {
		return NULL;
	}
	Node *context = demangle_context(od, depth + 1);
	if (!context) {
		return NULL;
	}
	Node *proto_conformance = create_node(od, NK_ProtocolConformance);
	add_child(od, proto_conformance, type);
	add_child(od, proto_conformance, protocol);
	add_child(od, proto_conformance, context);
	return proto_conformance;
}

/* entity ::= entity-kind context entity-name
 * entity ::= nominal-type */
static Node *demangle_entity(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (depth > SWIFT_OLD_MAX_DEPTH) {
		return NULL;
	}

	// static?
	bool is_static = ns_next_if(m, 'Z');

	// entity-kind
	SwiftNodeKind entity_basic_kind;
	if (ns_next_if(m, 'F')) {
		entity_basic_kind = NK_Function;
	} else if (ns_next_if(m, 'v')) {
		entity_basic_kind = NK_Variable;
	} else if (ns_next_if(m, 'I')) {
		entity_basic_kind = NK_Initializer;
	} else if (ns_next_if(m, 'i')) {
		entity_basic_kind = NK_Subscript;
	} else {
		return demangle_nominal_type(od, depth + 1);
	}

	Node *context = demangle_context(od, depth + 1);
	if (!context) {
		return NULL;
	}

	// entity-name
	SwiftNodeKind entity_kind;
	bool has_type = true;
	// Wrap the enclosed entity in a variable or subscript node
	bool wrap_entity = false;
	Node *name = NULL;
	if (ns_next_if(m, 'D')) {
		entity_kind = NK_Deallocator;
		has_type = false;
	} else if (ns_next_if(m, 'Z')) {
		entity_kind = NK_IsolatedDeallocator;
		has_type = false;
	} else if (ns_next_if(m, 'd')) {
		entity_kind = NK_Destructor;
		has_type = false;
	} else if (ns_next_if(m, 'e')) {
		entity_kind = NK_IVarInitializer;
		has_type = false;
	} else if (ns_next_if(m, 'E')) {
		entity_kind = NK_IVarDestroyer;
		has_type = false;
	} else if (ns_next_if(m, 'C')) {
		entity_kind = NK_Allocator;
	} else if (ns_next_if(m, 'c')) {
		entity_kind = NK_Constructor;
	} else if (ns_next_if(m, 'a')) {
		wrap_entity = true;
		if (ns_next_if(m, 'O')) {
			entity_kind = NK_OwningMutableAddressor;
		} else if (ns_next_if(m, 'o')) {
			entity_kind = NK_NativeOwningMutableAddressor;
		} else if (ns_next_if(m, 'p')) {
			entity_kind = NK_NativePinningMutableAddressor;
		} else if (ns_next_if(m, 'u')) {
			entity_kind = NK_UnsafeMutableAddressor;
		} else {
			return NULL;
		}
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'l')) {
		wrap_entity = true;
		if (ns_next_if(m, 'O')) {
			entity_kind = NK_OwningAddressor;
		} else if (ns_next_if(m, 'o')) {
			entity_kind = NK_NativeOwningAddressor;
		} else if (ns_next_if(m, 'p')) {
			entity_kind = NK_NativePinningAddressor;
		} else if (ns_next_if(m, 'u')) {
			entity_kind = NK_UnsafeAddressor;
		} else {
			return NULL;
		}
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'g')) {
		wrap_entity = true;
		entity_kind = NK_Getter;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'G')) {
		wrap_entity = true;
		entity_kind = NK_GlobalGetter;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 's')) {
		wrap_entity = true;
		entity_kind = NK_Setter;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'm')) {
		wrap_entity = true;
		entity_kind = NK_MaterializeForSet;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'w')) {
		wrap_entity = true;
		entity_kind = NK_WillSet;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'W')) {
		wrap_entity = true;
		entity_kind = NK_DidSet;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'r')) {
		wrap_entity = true;
		entity_kind = NK_ReadAccessor;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'M')) {
		wrap_entity = true;
		entity_kind = NK_ModifyAccessor;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'U')) {
		entity_kind = NK_ExplicitClosure;
		name = demangle_index_as_node(od, depth + 1, NK_Number);
		if (!name) {
			return NULL;
		}
	} else if (ns_next_if(m, 'u')) {
		entity_kind = NK_ImplicitClosure;
		name = demangle_index_as_node(od, depth + 1, NK_Number);
		if (!name) {
			return NULL;
		}
	} else if (entity_basic_kind == NK_Initializer) {
		// entity-name ::= 'A' index
		if (ns_next_if(m, 'A')) {
			entity_kind = NK_DefaultArgumentInitializer;
			name = demangle_index_as_node(od, depth + 1, NK_Number);
			if (!name) {
				return NULL;
			}
			// entity-name ::= 'i'
		} else if (ns_next_if(m, 'i')) {
			entity_kind = NK_Initializer;
		} else {
			return NULL;
		}
		has_type = false;
	} else {
		entity_kind = entity_basic_kind;
		name = demangle_decl_name(od, depth + 1);
		if (!name) {
			return NULL;
		}
	}

	Node *entity = create_node(od, entity_kind);
	if (wrap_entity) {
		// Create a subscript or variable node and make it the accessor's child
		Node *wrapped_entity;
		bool is_subscript = false;

		// Rewrite the subscript's name to match the new mangling scheme
		switch (name->kind) {
		case NK_Identifier:
			if (swift_str_eq_c(name->text, "subscript")) {
				is_subscript = true;
				// Subscripts have no 'subscript' identifier name
				name = NULL;
			}
			break;
		case NK_PrivateDeclName: // identifier file-discriminator?
			if (name->num_children > 1 && swift_str_eq_c(swift_node_child(name, 1)->text, "subscript")) {
				is_subscript = true;
				Node *discriminator = swift_node_child(name, 0);
				// Create new PrivateDeclName with no 'subscript' identifier child
				name = create_node(od, NK_PrivateDeclName);
				add_child(od, name, discriminator);
			}
			break;
		default:
			break;
		}

		// Create wrapped entity node
		if (is_subscript) {
			wrapped_entity = create_node(od, NK_Subscript);
		} else {
			wrapped_entity = create_node(od, NK_Variable);
		}
		add_child(od, wrapped_entity, context);

		// Variables mangle their name before their type
		if (!is_subscript) {
			add_child(od, wrapped_entity, name);
		}

		if (has_type) {
			Node *type = demangle_type(od, depth + 1);
			if (!type) {
				return NULL;
			}
			add_child(od, wrapped_entity, type);
		}

		// Subscripts mangle their file-discriminator after the type
		if (is_subscript && name) {
			add_child(od, wrapped_entity, name);
		}
		add_child(od, entity, wrapped_entity);
	} else {
		add_child(od, entity, context);
		if (name) {
			add_child(od, entity, name);
		}
		if (has_type) {
			Node *type = demangle_type(od, depth + 1);
			if (!type) {
				return NULL;
			}
			add_child(od, entity, type);
		}
	}

	if (is_static) {
		Node *static_node = create_node(od, NK_Static);
		add_child(od, static_node, entity);
		return static_node;
	}
	return entity;
}

static Node *get_dependent_generic_param_type(OldDem *od, unsigned depth, unsigned index) {
	Node *param_ty = create_node(od, NK_DependentGenericParamType);
	add_child(od, param_ty, create_node_index(od, NK_Index, depth));
	add_child(od, param_ty, create_node_index(od, NK_Index, index));
	return param_ty;
}

static Node *demangle_generic_param_index(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	uint64_t param_depth, index;
	if (ns_next_if(m, 'd')) {
		if (!demangle_index(od, &param_depth, depth + 1)) {
			return NULL;
		}
		param_depth += 1;
		if (!demangle_index(od, &index, depth + 1)) {
			return NULL;
		}
	} else if (ns_next_if(m, 'x')) {
		param_depth = 0;
		index = 0;
	} else {
		if (!demangle_index(od, &index, depth + 1)) {
			return NULL;
		}
		param_depth = 0;
		index += 1;
	}
	/* depth and index are truncated to unsigned */
	return get_dependent_generic_param_type(od, (unsigned)param_depth, (unsigned)index);
}

static Node *demangle_dependent_member_type_name(OldDem *od, Node *base, unsigned depth) {
	NameSource *m = MANGLED(od);
	Node *assoc_ty = NULL;

	if (ns_next_if(m, 'S')) {
		assoc_ty = demangle_substitution_index(od, depth + 1);
		if (!assoc_ty) {
			return NULL;
		}
		if (assoc_ty->kind != NK_DependentAssociatedTypeRef) {
			return NULL;
		}
	} else {
		Node *protocol = NULL;
		if (ns_next_if(m, 'P')) {
			protocol = demangle_protocol_name(od, depth + 1);
			if (!protocol) {
				return NULL;
			}
		}

		// TODO: If the protocol name was elided from the assoc type mangling,
		// we could try to fish it out of the generic signature constraints on the
		// base.
		Node *id = demangle_identifier(od, depth + 1, false, NK_Identifier);
		if (!id) {
			return NULL;
		}
		assoc_ty = create_node(od, NK_DependentAssociatedTypeRef);
		add_child(od, assoc_ty, id);
		if (protocol) {
			add_child(od, assoc_ty, protocol);
		}
		push_substitution(od, assoc_ty);
	}

	Node *dep_ty = create_node(od, NK_DependentMemberType);
	add_child(od, dep_ty, base);
	add_child(od, dep_ty, assoc_ty);
	return dep_ty;
}

static Node *demangle_associated_type_simple(OldDem *od, unsigned depth) {
	// Demangle the base type.
	Node *base = demangle_generic_param_index(od, depth + 1);
	if (!base) {
		return NULL;
	}
	Node *node_type = create_node(od, NK_Type);
	add_child(od, node_type, base);
	// Demangle the associated type name.
	return demangle_dependent_member_type_name(od, node_type, depth + 1);
}

static Node *demangle_associated_type_compound(OldDem *od, unsigned depth) {
	// Demangle the base type.
	Node *base = demangle_generic_param_index(od, depth + 1);
	if (!base) {
		return NULL;
	}
	// Demangle the associated type chain.
	while (!ns_next_if(MANGLED(od), '_')) {
		Node *node_type = create_node(od, NK_Type);
		add_child(od, node_type, base);
		base = demangle_dependent_member_type_name(od, node_type, depth + 1);
		if (!base) {
			return NULL;
		}
	}
	return base;
}

static Node *demangle_dependent_type(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (ns_is_empty(m)) {
		return NULL;
	}
	// A dependent member type begins with a non-index, non-'d' character.
	char c = ns_peek(m);
	if (c != 'd' && c != '_' && !swift_is_digit(c)) {
		Node *base_type = demangle_type(od, depth + 1);
		if (!base_type) {
			return NULL;
		}
		return demangle_dependent_member_type_name(od, base_type, depth + 1);
	}
	// Otherwise, we have a generic parameter.
	return demangle_generic_param_index(od, depth + 1);
}

static Node *demangle_constrained_type_impl(OldDem *od, unsigned depth) {
	// The constrained type can only be a generic parameter or an associated
	// type thereof. The 'q' introducer is thus left off of generic params.
	if (ns_next_if(MANGLED(od), 'w')) {
		return demangle_associated_type_simple(od, depth + 1);
	}
	if (ns_next_if(MANGLED(od), 'W')) {
		return demangle_associated_type_compound(od, depth + 1);
	}
	return demangle_generic_param_index(od, depth + 1);
}

static Node *demangle_constrained_type(OldDem *od, unsigned depth) {
	Node *type = demangle_constrained_type_impl(od, depth);
	if (!type) {
		return NULL;
	}
	Node *node_type = create_node(od, NK_Type);
	add_child(od, node_type, type);
	return node_type;
}

static Node *demangle_generic_requirement(OldDem *od, unsigned depth);

static Node *demangle_generic_signature(OldDem *od, unsigned depth, bool is_pseudogeneric) {
	NameSource *m = MANGLED(od);
	Node *sig = create_node(od, is_pseudogeneric ? NK_DependentPseudogenericSignature : NK_DependentGenericSignature);
	// First read in the parameter counts at each depth.
	uint64_t count = ~(uint64_t)0;

	while (ns_peek(m) != 'R' && ns_peek(m) != 'r') {
		if (ns_next_if(m, 'z')) {
			count = 0;
		} else if (demangle_index(od, &count, depth + 1)) {
			count += 1;
		} else {
			return NULL;
		}
		add_child(od, sig, create_node_index(od, NK_DependentGenericParamCount, count));
	}

	// No mangled parameters means we have exactly one.
	if (count == ~(uint64_t)0) {
		count = 1;
		add_child(od, sig, create_node_index(od, NK_DependentGenericParamCount, count));
	}

	// Next read in the generic requirements, if any.
	if (ns_next_if(m, 'r')) {
		return sig;
	}
	if (!ns_next_if(m, 'R')) {
		return NULL;
	}
	while (!ns_next_if(m, 'r')) {
		Node *reqt = demangle_generic_requirement(od, depth + 1);
		if (!reqt) {
			return NULL;
		}
		add_child(od, sig, reqt);
	}
	return sig;
}

static Node *demangle_metatype_representation(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	(void)depth;
	if (ns_next_if(m, 't')) {
		return create_node_cstr(od, NK_MetatypeRepresentation, "@thin");
	}
	if (ns_next_if(m, 'T')) {
		return create_node_cstr(od, NK_MetatypeRepresentation, "@thick");
	}
	if (ns_next_if(m, 'o')) {
		return create_node_cstr(od, NK_MetatypeRepresentation, "@objc_metatype");
	}
	// Unknown metatype representation
	return NULL;
}

static Node *demangle_generic_requirement(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	Node *constrained_type = demangle_constrained_type(od, depth + 1);
	if (!constrained_type) {
		return NULL;
	}
	if (ns_next_if(m, 'z')) {
		Node *second = demangle_type(od, depth + 1);
		if (!second) {
			return NULL;
		}
		Node *reqt = create_node(od, NK_DependentGenericSameTypeRequirement);
		add_child(od, reqt, constrained_type);
		add_child(od, reqt, second);
		return reqt;
	}

	if (ns_next_if(m, 'l')) {
		const char *name;
		uint64_t size = SIZE_MAX;
		uint64_t alignment = SIZE_MAX;
		if (ns_next_if(m, 'U')) {
			name = "U";
		} else if (ns_next_if(m, 'R')) {
			name = "R";
		} else if (ns_next_if(m, 'N')) {
			name = "N";
		} else if (ns_next_if(m, 'T')) {
			name = "T";
		} else if (ns_next_if(m, 'B')) {
			name = "B";
		} else if (ns_next_if(m, 'E')) {
			if (!demangle_natural(od, &size)) {
				return NULL;
			}
			if (!ns_next_if(m, '_')) {
				return NULL;
			}
			if (!demangle_natural(od, &alignment)) {
				return NULL;
			}
			name = "E";
		} else if (ns_next_if(m, 'e')) {
			if (!demangle_natural(od, &size)) {
				return NULL;
			}
			name = "e";
		} else if (ns_next_if(m, 'M')) {
			if (!demangle_natural(od, &size)) {
				return NULL;
			}
			if (!ns_next_if(m, '_')) {
				return NULL;
			}
			if (!demangle_natural(od, &alignment)) {
				return NULL;
			}
			name = "M";
		} else if (ns_next_if(m, 'm')) {
			if (!demangle_natural(od, &size)) {
				return NULL;
			}
			name = "m";
		} else if (ns_next_if(m, 'S')) {
			if (!demangle_natural(od, &size)) {
				return NULL;
			}
			name = "S";
		} else {
			return NULL;
		}

		Node *second = create_node_cstr(od, NK_Identifier, name);
		Node *reqt = create_node(od, NK_DependentGenericLayoutRequirement);
		add_child(od, reqt, constrained_type);
		add_child(od, reqt, second);
		if (size != SIZE_MAX) {
			add_child(od, reqt, create_node_index(od, NK_Number, size));
			if (alignment != SIZE_MAX) {
				add_child(od, reqt, create_node_index(od, NK_Number, alignment));
			}
		}
		return reqt;
	}

	// Base class constraints are introduced by a class type mangling, which
	// will begin with either 'C' or 'S'.
	if (ns_is_empty(m)) {
		return NULL;
	}
	Node *constraint = NULL;
	char next = ns_peek(m);

	if (next == 'C') {
		constraint = demangle_type(od, depth + 1);
		if (!constraint) {
			return NULL;
		}
	} else if (next == 'S') {
		// A substitution may be either the module name of a protocol or a full
		// type name.
		Node *type_name = NULL;
		ns_next(m);
		Node *sub = demangle_substitution_index(od, depth + 1);
		if (!sub) {
			return NULL;
		}
		if (sub->kind == NK_Protocol || sub->kind == NK_Class) {
			type_name = sub;
		} else if (sub->kind == NK_Module) {
			type_name = demangle_protocol_name_given_context(od, sub, depth + 1);
			if (!type_name) {
				return NULL;
			}
		} else {
			return NULL;
		}
		constraint = create_node(od, NK_Type);
		add_child(od, constraint, type_name);
	} else {
		constraint = demangle_protocol_name(od, depth + 1);
		if (!constraint) {
			return NULL;
		}
	}
	Node *reqt = create_node(od, NK_DependentGenericConformanceRequirement);
	add_child(od, reqt, constrained_type);
	add_child(od, reqt, constraint);
	return reqt;
}

static Node *make_associated_type(OldDem *od, Node *root, unsigned depth) {
	Node *name = demangle_identifier(od, depth + 1, false, NK_Identifier);
	if (!name) {
		return NULL;
	}
	Node *assoc_type = create_node(od, NK_AssociatedTypeRef);
	add_child(od, assoc_type, root);
	add_child(od, assoc_type, name);
	push_substitution(od, assoc_type);
	return assoc_type;
}

static Node *demangle_archetype_type(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (ns_next_if(m, 'Q')) {
		Node *root = demangle_archetype_type(od, depth + 1);
		if (!root) {
			return NULL;
		}
		return make_associated_type(od, root, depth);
	}
	if (ns_next_if(m, 'S')) {
		Node *sub = demangle_substitution_index(od, depth + 1);
		if (!sub) {
			return NULL;
		}
		return make_associated_type(od, sub, depth);
	}
	if (ns_next_if(m, 's')) {
		Node *stdlib = create_node_cstr(od, NK_Module, SWIFT_STDLIB_NAME);
		return make_associated_type(od, stdlib, depth);
	}
	return NULL;
}

static Node *demangle_tuple(OldDem *od, bool is_variadic, unsigned depth) {
	NameSource *m = MANGLED(od);
	Node *tuple = create_node(od, NK_Tuple);
	Node *elt = NULL;
	while (!ns_next_if(m, '_')) {
		if (ns_is_empty(m)) {
			return NULL;
		}
		elt = create_node(od, NK_TupleElement);

		if (is_start_of_identifier(ns_peek(m))) {
			Node *label = demangle_identifier(od, depth + 1, true, NK_TupleElementName);
			if (!label) {
				return NULL;
			}
			add_child(od, elt, label);
		}

		Node *type = demangle_type(od, depth + 1);
		if (!type) {
			return NULL;
		}
		add_child(od, elt, type);
		add_child(od, tuple, elt);
	}
	if (is_variadic && elt) {
		swift_node_reverse_children(elt, 0);
		add_child(od, elt, create_node(od, NK_VariadicMarker));
		swift_node_reverse_children(elt, 0);
	}
	return tuple;
}

static Node *post_process_return_type_node(OldDem *od, Node *out_args) {
	Node *out_node = create_node(od, NK_ReturnType);
	add_child(od, out_node, out_args);
	return out_node;
}

static Node *demangle_type_impl(OldDem *od, unsigned depth);

static Node *demangle_type(OldDem *od, unsigned depth) {
	Node *type = demangle_type_impl(od, depth);
	if (!type) {
		return NULL;
	}
	Node *node_type = create_node(od, NK_Type);
	add_child(od, node_type, type);
	return node_type;
}

static Node *demangle_function_type(OldDem *od, SwiftNodeKind kind, unsigned depth) {
	NameSource *m = MANGLED(od);
	bool throws = false, concurrent = false, async = false;
	char diff_kind = 0; /* non differentiable */
	Node *global_actor_type = NULL;
	if (!ns_is_empty(m)) {
		throws = ns_next_if(m, 'z');
		concurrent = ns_next_if(m, 'y');
		async = ns_next_if(m, 'Z');
		if (ns_next_if(m, 'D')) {
			char k = ns_next(m);
			switch (k) {
			case 'f': /* Forward */
			case 'r': /* Reverse */
			case 'd': /* Normal */
			case 'l': /* Linear */
				diff_kind = k;
				break;
			default:
				break;
			}
		}
		if (ns_next_if(m, 'Y')) {
			global_actor_type = demangle_type(od, depth + 1);
			if (!global_actor_type) {
				return NULL;
			}
		}
	}
	Node *in_args = demangle_type(od, depth + 1);
	if (!in_args) {
		return NULL;
	}
	Node *out_args = demangle_type(od, depth + 1);
	if (!out_args) {
		return NULL;
	}
	Node *block = create_node(od, kind);

	if (throws) {
		add_child(od, block, create_node(od, NK_ThrowsAnnotation));
	}
	if (async) {
		add_child(od, block, create_node(od, NK_AsyncAnnotation));
	}
	if (concurrent) {
		add_child(od, block, create_node(od, NK_ConcurrentFunctionType));
	}
	if (diff_kind) {
		add_child(od, block, create_node_index(od, NK_DifferentiableFunctionType, (uint64_t)(unsigned char)diff_kind));
	}
	if (global_actor_type) {
		Node *global_actor_node = create_node(od, NK_GlobalActorFunctionType);
		add_child(od, global_actor_node, global_actor_type);
		add_child(od, block, global_actor_node);
	}

	Node *in_node = create_node(od, NK_ArgumentTuple);
	add_child(od, block, in_node);
	add_child(od, in_node, in_args);
	add_child(od, block, post_process_return_type_node(od, out_args));
	return block;
}

static Node *builtin_name(OldDem *od, const char *name) {
	return create_node_cstr(od, NK_BuiltinTypeName, name);
}

static Node *builtin_name_fmt(OldDem *od, const char *prefix, uint64_t n1, const char *middle, bool has_n2, uint64_t n2) {
	SwiftCharVec name = { NULL, 0, 0 };
	swift_char_vec_append_c(&name, od->arena, prefix);
	swift_char_vec_append_uint(&name, od->arena, n1);
	if (middle) {
		swift_char_vec_append_c(&name, od->arena, middle);
	}
	if (has_n2) {
		swift_char_vec_append_uint(&name, od->arena, n2);
	}
	return create_node_text(od, NK_BuiltinTypeName, swift_char_vec_str(&name));
}

static Node *demangle_builtin_type(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	uint64_t size, elts;
	char c;
	(void)depth;
	if (ns_is_empty(m)) {
		return NULL;
	}
	c = ns_next(m);
	switch (c) {
	case 'b':
		return builtin_name(od, "Builtin.BridgeObject");
	case 'B':
		return builtin_name(od, "Builtin.UnsafeValueBuffer");
	case 'f':
		if (demangle_builtin_size(od, &size)) {
			return builtin_name_fmt(od, "Builtin.FPIEEE", size, NULL, false, 0);
		}
		return NULL;
	case 'i':
		if (demangle_builtin_size(od, &size)) {
			return builtin_name_fmt(od, "Builtin.Int", size, NULL, false, 0);
		}
		return NULL;
	case 'v':
		if (demangle_natural(od, &elts)) {
			if (!ns_next_if(m, 'B')) {
				return NULL;
			}
			if (ns_next_if(m, 'i')) {
				if (!demangle_builtin_size(od, &size)) {
					return NULL;
				}
				return builtin_name_fmt(od, "Builtin.Vec", elts, "xInt", true, size);
			}
			if (ns_next_if(m, 'f')) {
				if (!demangle_builtin_size(od, &size)) {
					return NULL;
				}
				return builtin_name_fmt(od, "Builtin.Vec", elts, "xFPIEEE", true, size);
			}
			if (ns_next_if(m, 'p')) {
				return builtin_name_fmt(od, "Builtin.Vec", elts, "xRawPointer", false, 0);
			}
		}
		return NULL;
	case 'O':
		return builtin_name(od, "Builtin.UnknownObject");
	case 'o':
		return builtin_name(od, "Builtin.NativeObject");
	case 'p':
		return builtin_name(od, "Builtin.RawPointer");
	case 't':
		return builtin_name(od, "Builtin.SILToken");
	case 'w':
		return builtin_name(od, "Builtin.Word");
	default:
		return NULL;
	}
}

static Node *create_with_type(OldDem *od, SwiftNodeKind kind, unsigned depth) {
	Node *type = demangle_type(od, depth + 1);
	if (!type) {
		return NULL;
	}
	Node *node = create_node(od, kind);
	add_child(od, node, type);
	return node;
}

static Node *demangle_impl_function_type(OldDem *od, unsigned depth);

/*
 * The cases of demangle_type_impl() that need local variables live in their
 * own functions: it is recursive and, without optimizations (debug builds),
 * its stack frame holds every local of every case. Keeping it small bounds
 * the stack usage at SWIFT_OLD_MAX_DEPTH on every compiler and OS.
 */
static Node *demangle_type_special(OldDem *od, unsigned depth);
static Node *demangle_type_sil_box_with_layout(OldDem *od, unsigned depth);
static Node *demangle_type_metatype_repr(OldDem *od, unsigned depth);
static Node *demangle_type_existential_metatype_repr(OldDem *od, unsigned depth);
static Node *demangle_type_archetype(OldDem *od, unsigned depth);
static Node *demangle_type_inout(OldDem *od, unsigned depth);
static Node *demangle_type_no_derivative(OldDem *od, unsigned depth);
static Node *demangle_type_generic_signature(OldDem *od, unsigned depth);

static Node *demangle_type_impl(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (depth > SWIFT_OLD_MAX_DEPTH || ns_is_empty(m)) {
		return NULL;
	}
	char c = ns_next(m);
	switch (c) {
	case 'B':
		return demangle_builtin_type(od, depth);
	case 'a':
		return demangle_declaration_name(od, NK_TypeAlias, depth + 1);
	case 'b':
		return demangle_function_type(od, NK_ObjCBlock, depth + 1);
	case 'c':
		return demangle_function_type(od, NK_CFunctionPointer, depth + 1);
	case 'D':
		return create_with_type(od, NK_DynamicSelf, depth);
	case 'E':
		if (!ns_next_if(m, 'R')) {
			return NULL;
		}
		if (!ns_next_if(m, 'R')) {
			return NULL;
		}
		return create_node_cstr(od, NK_ErrorType, "");
	case 'F':
		return demangle_function_type(od, NK_FunctionType, depth + 1);
	case 'f':
		return demangle_function_type(od, NK_UncurriedFunctionType, depth + 1);
	case 'G':
		return demangle_bound_generic_type(od, depth + 1);
	case 'X':
		return demangle_type_special(od, depth);
	case 'K':
		return demangle_function_type(od, NK_AutoClosureType, depth + 1);
	case 'M':
		return create_with_type(od, NK_Metatype, depth);
	case 'P':
		if (ns_next_if(m, 'M')) {
			return create_with_type(od, NK_ExistentialMetatype, depth);
		}
		return demangle_protocol_list(od, depth + 1);
	case 'Q':
		return demangle_type_archetype(od, depth);
	case 'q':
		return demangle_dependent_type(od, depth + 1);
	case 'x':
		// Special mangling for the first generic param.
		return get_dependent_generic_param_type(od, 0, 0);
	case 'w':
		return demangle_associated_type_simple(od, depth + 1);
	case 'W':
		return demangle_associated_type_compound(od, depth + 1);
	case 'R':
		return demangle_type_inout(od, depth);
	case 'k':
		return demangle_type_no_derivative(od, depth);
	case 'S':
		return demangle_substitution_index(od, depth + 1);
	case 'T':
		return demangle_tuple(od, false, depth + 1);
	case 't':
		return demangle_tuple(od, true, depth + 1);
	case 'u':
		return demangle_type_generic_signature(od, depth);
	default:
		if (is_start_of_nominal_type(c)) {
			return demangle_declaration_name(od, nominal_type_marker_to_node_kind(c), depth + 1);
		}
		return NULL;
	}
}

static Node *demangle_type_inout(OldDem *od, unsigned depth) {
	Node *inout = create_node(od, NK_InOut);
	Node *type = demangle_type_impl(od, depth + 1);
	if (!type) {
		return NULL;
	}
	add_child(od, inout, type);
	return inout;
}

static Node *demangle_type_no_derivative(OldDem *od, unsigned depth) {
	Node *no_derivative = create_node(od, NK_NoDerivative);
	Node *type = demangle_type_impl(od, depth + 1);
	if (!type) {
		return NULL;
	}
	add_child(od, no_derivative, type);
	return no_derivative;
}

static Node *demangle_type_generic_signature(OldDem *od, unsigned depth) {
	Node *sig = demangle_generic_signature(od, depth + 1, false);
	if (!sig) {
		return NULL;
	}
	Node *sub = demangle_type(od, depth + 1);
	if (!sub) {
		return NULL;
	}
	Node *dependent_generic_type = create_node(od, NK_DependentGenericType);
	add_child(od, dependent_generic_type, sig);
	add_child(od, dependent_generic_type, sub);
	return dependent_generic_type;
}

static Node *demangle_type_special(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (ns_next_if(m, 'b')) {
		return create_with_type(od, NK_SILBoxType, depth);
	}
	if (ns_next_if(m, 'B')) {
		return demangle_type_sil_box_with_layout(od, depth);
	}
	if (ns_next_if(m, 'M')) {
		return demangle_type_metatype_repr(od, depth);
	}
	if (ns_next_if(m, 'P')) {
		if (ns_next_if(m, 'M')) {
			return demangle_type_existential_metatype_repr(od, depth);
		}
		return demangle_protocol_list(od, depth + 1);
	}
	if (ns_next_if(m, 'f')) {
		return demangle_function_type(od, NK_ThinFunctionType, depth + 1);
	}
	if (ns_next_if(m, 'o')) {
		return create_with_type(od, NK_Unowned, depth);
	}
	if (ns_next_if(m, 'u')) {
		return create_with_type(od, NK_Unmanaged, depth);
	}
	if (ns_next_if(m, 'w')) {
		return create_with_type(od, NK_Weak, depth);
	}
	// type ::= 'XF' impl-function-type
	if (ns_next_if(m, 'F')) {
		return demangle_impl_function_type(od, depth + 1);
	}
	return NULL;
}

static Node *demangle_type_sil_box_with_layout(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	Node *signature = NULL;
	if (ns_next_if(m, 'G')) {
		signature = demangle_generic_signature(od, depth, /*pseudogeneric*/ false);
		if (!signature) {
			return NULL;
		}
	}
	Node *layout = create_node(od, NK_SILBoxLayout);
	while (!ns_next_if(m, '_')) {
		SwiftNodeKind kind;
		if (ns_next_if(m, 'm')) {
			kind = NK_SILBoxMutableField;
		} else if (ns_next_if(m, 'i')) {
			kind = NK_SILBoxImmutableField;
		} else {
			return NULL;
		}
		Node *type = demangle_type(od, depth + 1);
		if (!type) {
			return NULL;
		}
		Node *field = create_node(od, kind);
		add_child(od, field, type);
		add_child(od, layout, field);
	}
	Node *generic_args = NULL;
	if (signature) {
		generic_args = create_node(od, NK_TypeList);
		while (!ns_next_if(m, '_')) {
			Node *type = demangle_type(od, depth + 1);
			if (!type) {
				return NULL;
			}
			add_child(od, generic_args, type);
		}
	}
	Node *box_type = create_node(od, NK_SILBoxTypeWithLayout);
	add_child(od, box_type, layout);
	if (signature) {
		add_child(od, box_type, signature);
		add_child(od, box_type, generic_args);
	}
	return box_type;
}

static Node *demangle_type_metatype_repr(OldDem *od, unsigned depth) {
	Node *metatype_repr = demangle_metatype_representation(od, depth + 1);
	if (!metatype_repr) {
		return NULL;
	}
	Node *type = demangle_type(od, depth + 1);
	if (!type) {
		return NULL;
	}
	Node *metatype = create_node(od, NK_Metatype);
	add_child(od, metatype, metatype_repr);
	add_child(od, metatype, type);
	return metatype;
}

static Node *demangle_type_existential_metatype_repr(OldDem *od, unsigned depth) {
	Node *metatype_repr = demangle_metatype_representation(od, depth + 1);
	if (!metatype_repr) {
		return NULL;
	}
	Node *type = demangle_type(od, depth + 1);
	if (!type) {
		return NULL;
	}
	Node *metatype = create_node(od, NK_ExistentialMetatype);
	add_child(od, metatype, metatype_repr);
	add_child(od, metatype, type);
	return metatype;
}

static Node *demangle_type_archetype(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	if (ns_next_if(m, 'u')) {
		// Special mangling for opaque return type.
		return create_node(od, NK_OpaqueReturnType);
	}
	if (ns_next_if(m, 'U')) {
		// Special mangling for opaque return type.
		uint64_t ordinal;
		if (!demangle_index(od, &ordinal, depth)) {
			return NULL;
		}
		Node *result = create_node(od, NK_OpaqueReturnType);
		add_child(od, result, create_node_index(od, NK_OpaqueReturnTypeIndex, ordinal));
		return result;
	}
	return demangle_archetype_type(od, depth + 1);
}

static bool demangle_reabstract_signature(OldDem *od, Node *signature, unsigned depth) {
	if (ns_next_if(MANGLED(od), 'G')) {
		Node *generics = demangle_generic_signature(od, depth + 1, false);
		if (!generics) {
			return false;
		}
		add_child(od, signature, generics);
	}

	Node *src_type = demangle_type(od, depth + 1);
	if (!src_type) {
		return false;
	}
	add_child(od, signature, src_type);

	Node *dest_type = demangle_type(od, depth + 1);
	if (!dest_type) {
		return false;
	}
	add_child(od, signature, dest_type);
	return true;
}

typedef enum impl_convention_context_e {
	IMPL_CTX_CALLEE,
	IMPL_CTX_PARAMETER,
	IMPL_CTX_RESULT,
} ImplConventionContext;

/* Returns NULL when the convention is unknown */
static const char *demangle_impl_convention(OldDem *od, ImplConventionContext ctxt) {
	static const struct {
		char c;
		const char *for_callee;
		const char *for_parameter;
		const char *for_result;
	} table[] = {
		{ 'a', NULL, NULL, "@autoreleased" },
		{ 'd', "@callee_unowned", "@unowned", "@unowned" },
		{ 'D', NULL, NULL, "@unowned_inner_pointer" },
		{ 'g', "@callee_guaranteed", "@guaranteed", NULL },
		{ 'e', NULL, "@deallocating", NULL },
		{ 'i', NULL, "@in", "@out" },
		{ 'l', NULL, "@inout", NULL },
		{ 'o', "@callee_owned", "@owned", "@owned" },
	};

	for (size_t i = 0; i < RZ_ARRAY_SIZE(table); i++) {
		if (ns_next_if(MANGLED(od), table[i].c)) {
			switch (ctxt) {
			case IMPL_CTX_CALLEE: return table[i].for_callee;
			case IMPL_CTX_PARAMETER: return table[i].for_parameter;
			case IMPL_CTX_RESULT: return table[i].for_result;
			}
			return NULL;
		}
	}
	return NULL;
}

/* impl-callee-convention ::= 't'
 * impl-callee-convention ::= impl-convention */
static bool demangle_impl_callee_convention(OldDem *od, Node *type) {
	const char *attr;
	if (ns_next_if(MANGLED(od), 't')) {
		attr = "@convention(thin)";
	} else {
		attr = demangle_impl_convention(od, IMPL_CTX_CALLEE);
	}
	if (!attr) {
		return false;
	}
	add_child(od, type, create_node_cstr(od, NK_ImplConvention, attr));
	return true;
}

static void add_impl_function_attribute(OldDem *od, Node *parent, const char *attr) {
	add_child(od, parent, create_node_cstr(od, NK_ImplFunctionAttribute, attr));
}

static void add_impl_function_convention(OldDem *od, Node *parent, const char *attr) {
	Node *attr_node = create_node(od, NK_ImplFunctionConvention);
	add_child(od, attr_node, create_node_cstr(od, NK_ImplFunctionConventionName, attr));
	add_child(od, parent, attr_node);
}

static Node *demangle_impl_parameter_or_result(OldDem *od, SwiftNodeKind kind, unsigned depth) {
	ImplConventionContext conv_ctx;
	if (ns_next_if(MANGLED(od), 'z')) {
		// Only valid for a result.
		if (kind != NK_ImplResult) {
			return NULL;
		}
		kind = NK_ImplErrorResult;
	}

	if (kind == NK_ImplParameter) {
		conv_ctx = IMPL_CTX_PARAMETER;
	} else if (kind == NK_ImplResult || kind == NK_ImplErrorResult) {
		conv_ctx = IMPL_CTX_RESULT;
	} else {
		return NULL;
	}

	const char *convention = demangle_impl_convention(od, conv_ctx);
	if (!convention) {
		return NULL;
	}
	Node *type = demangle_type(od, depth + 1);
	if (!type) {
		return NULL;
	}
	Node *node = create_node(od, kind);
	add_child(od, node, create_node_cstr(od, NK_ImplConvention, convention));
	add_child(od, node, type);
	return node;
}

/* impl-parameter ::= impl-convention type */
static bool demangle_impl_parameters(OldDem *od, Node *parent, unsigned depth) {
	while (!ns_next_if(MANGLED(od), '_')) {
		Node *input = demangle_impl_parameter_or_result(od, NK_ImplParameter, depth + 1);
		if (!input) {
			return false;
		}
		add_child(od, parent, input);
	}
	return true;
}

/* impl-result ::= impl-convention type */
static bool demangle_impl_results(OldDem *od, Node *parent, unsigned depth) {
	while (!ns_next_if(MANGLED(od), '_')) {
		Node *res = demangle_impl_parameter_or_result(od, NK_ImplResult, depth + 1);
		if (!res) {
			return false;
		}
		add_child(od, parent, res);
	}
	return true;
}

/*
 * impl-function-type ::= impl-callee-convention impl-function-attribute*
 *                        generics? '_' impl-parameter* '_' impl-result* '_'
 */
static Node *demangle_impl_function_type(OldDem *od, unsigned depth) {
	NameSource *m = MANGLED(od);
	Node *type = create_node(od, NK_ImplFunctionType);

	if (!demangle_impl_callee_convention(od, type)) {
		return NULL;
	}

	if (ns_next_if(m, 'C')) {
		if (ns_next_if(m, 'b')) {
			add_impl_function_convention(od, type, "block");
		} else if (ns_next_if(m, 'c')) {
			add_impl_function_convention(od, type, "c");
		} else if (ns_next_if(m, 'm')) {
			add_impl_function_convention(od, type, "method");
		} else if (ns_next_if(m, 'O')) {
			add_impl_function_convention(od, type, "objc_method");
		} else if (ns_next_if(m, 'w')) {
			add_impl_function_convention(od, type, "witness_method");
		} else {
			return NULL;
		}
	}

	if (ns_next_if(m, 'h')) {
		add_impl_function_attribute(od, type, "@Sendable");
	}
	if (ns_next_if(m, 'H')) {
		add_impl_function_attribute(od, type, "@async");
	}

	// Enter a new generic context if this type is generic.
	bool is_pseudogeneric = false;
	if (ns_next_if(m, 'G') || (is_pseudogeneric = ns_next_if(m, 'g'))) {
		Node *generics = demangle_generic_signature(od, depth + 1, is_pseudogeneric);
		if (!generics) {
			return NULL;
		}
		add_child(od, type, generics);
	}

	// Expect the attribute terminator.
	if (!ns_next_if(m, '_')) {
		return NULL;
	}
	// Demangle the parameters.
	if (!demangle_impl_parameters(od, type, depth + 1)) {
		return NULL;
	}
	// Demangle the result type.
	if (!demangle_impl_results(od, type, depth + 1)) {
		return NULL;
	}
	return type;
}

/* ------------------------------------------------------------------------ */
/* Entry point                                                              */
/* ------------------------------------------------------------------------ */

SwiftNode *swift_demangle_old_symbol_as_node(SwiftStr mangled_name, SwiftArena *arena) {
	OldDem od;
	bool prev_failed = arena->failed;
	Node *result;

	memset(&od, 0, sizeof(od));
	od.mangled.text = mangled_name;
	od.arena = arena;

	arena->failed = false;
	result = demangle_top_level(&od);
	if (arena->failed) {
		result = NULL;
	}
	arena->failed = prev_failed;
	return result;
}
