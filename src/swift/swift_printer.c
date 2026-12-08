// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "swift_printer.h"
#include "swift_demangler.h"
#include <stdlib.h>
#include <string.h>

typedef SwiftNode Node;

/* Node kind that does not exist; used for NULL nodes */
#define NK_NONE NK_COUNT_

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
#define FSSPK_ConstantPropKeyPath  9u
#define FSSPK_Dead                 (1u << 6)
#define FSSPK_OwnedToGuaranteed    (1u << 7)
#define FSSPK_SROA                 (1u << 8)
#define FSSPK_GuaranteedToOwned    (1u << 9)
#define FSSPK_ExistentialToGeneric (1u << 10)

/* MangledDifferentiabilityKind */
#define MDK_NonDifferentiable 0
#define MDK_Forward           'f'
#define MDK_Reverse           'r'
#define MDK_Normal            'd'
#define MDK_Linear            'l'

typedef enum type_printing_e {
	TYPE_PRINTING_NO_TYPE,
	TYPE_PRINTING_WITH_COLON,
	TYPE_PRINTING_FUNCTION_STYLE,
} TypePrinting;

typedef enum sugar_type_e {
	SUGAR_NONE,
	SUGAR_OPTIONAL,
	SUGAR_IMPLICITLY_UNWRAPPED_OPTIONAL,
	SUGAR_ARRAY,
	SUGAR_DICTIONARY,
} SugarType;

typedef struct node_printer_s {
	SwiftStrBuf out;
	SwiftDemangleOptions options;
	bool specialization_prefix_printed;
	bool is_valid;
} NodePrinter;

/* ------------------------------------------------------------------------ */
/* NULL tolerant node accessors                                             */
/* ------------------------------------------------------------------------ */

static inline SwiftNodeKind K(const Node *n) {
	return n ? n->kind : NK_NONE;
}

static inline uint64_t IDX(const Node *n) {
	return n ? n->index : 0;
}

static inline SwiftStr TXT(const Node *n) {
	if (!n || !swift_node_has_text(n)) {
		return swift_str_n("", 0);
	}
	return n->text;
}

static inline Node *CH(const Node *n, size_t i) {
	return n ? swift_node_child(n, i) : NULL;
}

static inline size_t NCH(const Node *n) {
	return n ? n->num_children : 0;
}

static inline Node *LAST(const Node *n) {
	return n ? swift_node_last_child(n) : NULL;
}

/* ------------------------------------------------------------------------ */
/* Output helpers                                                           */
/* ------------------------------------------------------------------------ */

static inline void P(NodePrinter *p, const char *s) {
	swift_strbuf_append(&p->out, s);
}

static inline void PS(NodePrinter *p, SwiftStr s) {
	swift_strbuf_append_str(&p->out, s);
}

static inline void PC(NodePrinter *p, char c) {
	swift_strbuf_append_char(&p->out, c);
}

static inline void PU(NodePrinter *p, uint64_t n) {
	swift_strbuf_append_uint(&p->out, n);
}

static inline void PI(NodePrinter *p, int64_t n) {
	swift_strbuf_append_int(&p->out, n);
}

static inline size_t POS(const NodePrinter *p) {
	return p->out.len;
}

static void print_quoted_string(NodePrinter *p, SwiftStr value) {
	static const char hexdigit[] = "0123456789ABCDEF";
	PC(p, '"');
	for (size_t i = 0; i < value.len; i++) {
		char c = value.ptr[i];
		switch (c) {
		case '\\': P(p, "\\\\"); break;
		case '\t': P(p, "\\t"); break;
		case '\n': P(p, "\\n"); break;
		case '\r': P(p, "\\r"); break;
		case '"': P(p, "\\\""); break;
		case '\0': P(p, "\\0"); break;
		default: {
			unsigned char uc = (unsigned char)c;
			// Other control or high-bit characters should get escaped.
			if (uc < 0x20 || uc >= 0x7F) {
				P(p, "\\x");
				PC(p, hexdigit[uc >> 4]);
				PC(p, hexdigit[uc & 0xF]);
			} else {
				PC(p, c);
			}
			break;
		}
		}
	}
	PC(p, '"');
}

/* ------------------------------------------------------------------------ */
/* Public helpers                                                           */
/* ------------------------------------------------------------------------ */

SwiftDemangleOptions swift_demangle_options_default(void) {
	SwiftDemangleOptions o;
	o.synthesize_sugar_on_types = false;
	o.qualify_entities = true;
	o.display_extension_contexts = true;
	o.display_unmangled_suffix = true;
	o.display_module_names = true;
	o.display_generic_specializations = true;
	o.display_protocol_conformances = true;
	o.display_where_clauses = true;
	o.display_entity_types = true;
	o.display_local_name_contexts = true;
	o.shorten_partial_apply = false;
	o.shorten_thunk = false;
	o.shorten_value_witness = false;
	o.shorten_archetype = false;
	o.show_private_discriminators = true;
	o.show_function_argument_types = true;
	o.display_debugger_generated_module = true;
	o.display_stdlib_module = true;
	o.display_objc_module = true;
	o.print_for_type_name = false;
	o.show_async_resume_partial = true;
	o.show_closure_signature = true;
	o.hiding_current_module = "";
	return o;
}

void swift_generic_parameter_name(SwiftStrBuf *sb, uint64_t depth, uint64_t index) {
	do {
		swift_strbuf_append_char(sb, (char)('A' + (index % 26)));
		index /= 26;
	} while (index);
	if (depth != 0) {
		swift_strbuf_append_uint(sb, depth);
	}
}

static const char *directness_to_string(uint64_t d) {
	switch (d) {
	case 0: return "direct";
	case 1: return "indirect";
	default: return NULL;
	}
}

static const char *value_witness_kind_to_string(uint64_t k) {
	static const char *names[] = {
		"allocateBuffer",
		"assignWithCopy",
		"assignWithTake",
		"deallocateBuffer",
		"destroy",
		"destroyBuffer",
		"destroyArray",
		"initializeBufferWithCopyOfBuffer",
		"initializeBufferWithCopy",
		"initializeWithCopy",
		"initializeBufferWithTake",
		"initializeWithTake",
		"projectBuffer",
		"initializeBufferWithTakeOfBuffer",
		"initializeArrayWithCopy",
		"initializeArrayWithTakeFrontToBack",
		"initializeArrayWithTakeBackToFront",
		"storeExtraInhabitant",
		"getExtraInhabitantIndex",
		"getEnumTag",
		"destructiveProjectEnumData",
		"destructiveInjectEnumTag",
		"getEnumTagSinglePayload",
		"storeEnumTagSinglePayload",
	};
	if (k >= RZ_ARRAY_SIZE(names)) {
		return NULL;
	}
	return names[k];
}

/* ------------------------------------------------------------------------ */
/* Printer                                                                  */
/* ------------------------------------------------------------------------ */

static Node *print_node(NodePrinter *p, Node *node, unsigned depth, bool as_prefix_context);

static void print(NodePrinter *p, Node *node, unsigned depth) {
	print_node(p, node, depth, false);
}

/** Called when the node tree is not valid. */
static void set_invalid(NodePrinter *p) {
	p->is_valid = false;
}

static void print_children_range(NodePrinter *p, Node *node, size_t begin, size_t end, unsigned depth, const char *sep) {
	while (begin != end) {
		print(p, node->children[begin], depth + 1);
		++begin;
		if (sep && begin != end) {
			P(p, sep);
		}
	}
}

static void print_children(NodePrinter *p, Node *node, unsigned depth, const char *sep) {
	if (!node) {
		return;
	}
	print_children_range(p, node, 0, node->num_children, depth, sep);
}

static Node *get_child_if(Node *node, SwiftNodeKind kind) {
	if (!node) {
		return NULL;
	}
	for (size_t i = 0; i < node->num_children; i++) {
		if (K(node->children[i]) == kind) {
			return node->children[i];
		}
	}
	return NULL;
}

static void print_bound_generic_no_sugar(NodePrinter *p, Node *node, unsigned depth) {
	if (NCH(node) < 2) {
		return;
	}
	Node *typelist = CH(node, 1);
	print(p, CH(node, 0), depth + 1);
	P(p, "<");
	print_children(p, typelist, depth, ", ");
	P(p, ">");
}

static void print_optional_index(NodePrinter *p, Node *node) {
	if (node && swift_node_has_index(node)) {
		PC(p, '#');
		PU(p, node->index);
		PC(p, ' ');
	}
}

static bool is_swift_module(Node *node) {
	return K(node) == NK_Module && swift_str_eq_c(TXT(node), SWIFT_STDLIB_NAME);
}

static bool print_context(NodePrinter *p, Node *context) {
	if (!p->options.qualify_entities) {
		return false;
	}
	if (K(context) == NK_Module) {
		SwiftStr text = TXT(context);
		if (swift_str_eq_c(text, SWIFT_STDLIB_NAME)) {
			return p->options.display_stdlib_module;
		}
		if (swift_str_eq_c(text, SWIFT_MANGLING_MODULE_OBJC)) {
			return p->options.display_objc_module;
		}
		if (swift_str_eq_c(text, p->options.hiding_current_module)) {
			return false;
		}
		if (swift_str_starts_with(text, SWIFT_LLDB_EXPRESSIONS_MODULE_NAME_PREFIX)) {
			return p->options.display_debugger_generated_module;
		}
	}
	return true;
}

static bool is_identifier(Node *node, const char *desired) {
	return K(node) == NK_Identifier && swift_str_eq_c(TXT(node), desired);
}

/** Determine whether this is a "simple" type, from the type-simple production. */
static bool is_simple_type(Node *node) {
	while (K(node) == NK_Type) {
		node = CH(node, 0);
	}
	switch (K(node)) {
	case NK_AssociatedType:
	case NK_AssociatedTypeRef:
	case NK_BoundGenericClass:
	case NK_BoundGenericEnum:
	case NK_BoundGenericStructure:
	case NK_BoundGenericProtocol:
	case NK_BoundGenericOtherNominalType:
	case NK_BoundGenericTypeAlias:
	case NK_BoundGenericFunction:
	case NK_BuiltinTypeName:
	case NK_BuiltinTupleType:
	case NK_BuiltinFixedArray:
	case NK_Class:
	case NK_DependentGenericType:
	case NK_DependentMemberType:
	case NK_DependentGenericParamType:
	case NK_DynamicSelf:
	case NK_Enum:
	case NK_ErrorType:
	case NK_ExistentialMetatype:
	case NK_Metatype:
	case NK_MetatypeRepresentation:
	case NK_Module:
	case NK_Tuple:
	case NK_Pack:
	case NK_SILPackDirect:
	case NK_SILPackIndirect:
	case NK_ConstrainedExistentialRequirementList:
	case NK_ConstrainedExistentialSelf:
	case NK_Protocol:
	case NK_ProtocolSymbolicReference:
	case NK_ReturnType:
	case NK_SILBoxType:
	case NK_SILBoxTypeWithLayout:
	case NK_Structure:
	case NK_OtherNominalType:
	case NK_TupleElementName:
	case NK_TypeAlias:
	case NK_TypeList:
	case NK_LabelList:
	case NK_TypeSymbolicReference:
	case NK_SugaredOptional:
	case NK_SugaredArray:
	case NK_SugaredInlineArray:
	case NK_SugaredDictionary:
	case NK_SugaredParen:
	case NK_Integer:
	case NK_NegativeInteger:
		return true;
	case NK_ProtocolList:
		return NCH(CH(node, 0)) <= 1;
	case NK_ProtocolListWithAnyObject:
		return NCH(CH(CH(node, 0), 0)) == 0;
	default:
		return false;
	}
}

static void print_with_parens(NodePrinter *p, Node *type, unsigned depth) {
	bool needs_parens = !is_simple_type(type);
	if (needs_parens) {
		P(p, "(");
	}
	print(p, type, depth + 1);
	if (needs_parens) {
		P(p, ")");
	}
}

static SugarType find_sugar(Node *node) {
	while (NCH(node) == 1 && K(node) == NK_Type) {
		node = CH(node, 0);
	}
	if (NCH(node) != 2) {
		return SUGAR_NONE;
	}
	if (K(node) != NK_BoundGenericEnum && K(node) != NK_BoundGenericStructure) {
		return SUGAR_NONE;
	}

	Node *unbound_type = CH(CH(node, 0), 0); // drill through Type
	Node *type_args = CH(node, 1);

	if (K(node) == NK_BoundGenericEnum) {
		// Swift.Optional
		if (is_identifier(CH(unbound_type, 1), "Optional") &&
			NCH(type_args) == 1 &&
			is_swift_module(CH(unbound_type, 0))) {
			return SUGAR_OPTIONAL;
		}
		// Swift.ImplicitlyUnwrappedOptional
		if (is_identifier(CH(unbound_type, 1), "ImplicitlyUnwrappedOptional") &&
			NCH(type_args) == 1 &&
			is_swift_module(CH(unbound_type, 0))) {
			return SUGAR_IMPLICITLY_UNWRAPPED_OPTIONAL;
		}
		return SUGAR_NONE;
	}

	// Array
	if (is_identifier(CH(unbound_type, 1), "Array") &&
		NCH(type_args) == 1 &&
		is_swift_module(CH(unbound_type, 0))) {
		return SUGAR_ARRAY;
	}
	// Dictionary
	if (is_identifier(CH(unbound_type, 1), "Dictionary") &&
		NCH(type_args) == 2 &&
		is_swift_module(CH(unbound_type, 0))) {
		return SUGAR_DICTIONARY;
	}
	return SUGAR_NONE;
}

static void print_bound_generic(NodePrinter *p, Node *node, unsigned depth) {
	if (NCH(node) < 2) {
		return;
	}
	if (NCH(node) != 2) {
		print_bound_generic_no_sugar(p, node, depth);
		return;
	}
	if (!p->options.synthesize_sugar_on_types || K(node) == NK_BoundGenericClass) {
		// no sugar here
		print_bound_generic_no_sugar(p, node, depth);
		return;
	}
	// Print the conforming type for a "bound" protocol node "as" the protocol type.
	if (K(node) == NK_BoundGenericProtocol) {
		print_children(p, CH(node, 1), depth, NULL);
		P(p, " as ");
		print(p, CH(node, 0), depth + 1);
		return;
	}

	SugarType sugar_type = find_sugar(node);
	switch (sugar_type) {
	case SUGAR_NONE:
		print_bound_generic_no_sugar(p, node, depth);
		break;
	case SUGAR_OPTIONAL:
	case SUGAR_IMPLICITLY_UNWRAPPED_OPTIONAL: {
		Node *type = CH(CH(node, 1), 0);
		print_with_parens(p, type, depth);
		P(p, sugar_type == SUGAR_OPTIONAL ? "?" : "!");
		break;
	}
	case SUGAR_ARRAY: {
		Node *type = CH(CH(node, 1), 0);
		P(p, "[");
		print(p, type, depth + 1);
		P(p, "]");
		break;
	}
	case SUGAR_DICTIONARY: {
		Node *key_type = CH(CH(node, 1), 0);
		Node *value_type = CH(CH(node, 1), 1);
		P(p, "[");
		print(p, key_type, depth + 1);
		P(p, " : ");
		print(p, value_type, depth + 1);
		P(p, "]");
		break;
	}
	}
}

static void print_function_parameters(NodePrinter *p, Node *label_list, Node *parameter_type, unsigned depth, bool show_types) {
	if (K(parameter_type) != NK_ArgumentTuple) {
		set_invalid(p);
		return;
	}

	Node *parameters = CH(parameter_type, 0);
	parameters = CH(parameters, 0);
	if (K(parameters) != NK_Tuple) {
		// only a single not-named parameter
		if (show_types) {
			PC(p, '(');
			print(p, parameters, depth + 1);
			PC(p, ')');
		} else {
			P(p, "(_:)");
		}
		return;
	}

	size_t param_index = 0;
	bool has_labels = label_list && NCH(label_list) > 0;

	PC(p, '(');
	for (size_t i = 0; i < NCH(parameters); i++) {
		Node *param = CH(parameters, i);
		if (i > 0) {
			P(p, show_types ? ", " : "");
		}
		if (has_labels) {
			Node *label = CH(label_list, param_index);
			if (K(label) == NK_Identifier) {
				PS(p, TXT(label));
			} else {
				PC(p, '_');
			}
			PC(p, ':');
		} else if (!show_types) {
			Node *label = get_child_if(param, NK_TupleElementName);
			if (label) {
				PS(p, TXT(label));
				P(p, ":");
			} else {
				P(p, "_:");
			}
		}

		if (has_labels && show_types) {
			PC(p, ' ');
		}
		++param_index;
		if (show_types) {
			print(p, param, depth + 1);
		}
	}
	PC(p, ')');
}

static void print_convention_with_mangled_ctype(NodePrinter *p, Node *node, unsigned depth, const char *convention) {
	P(p, "@convention(");
	P(p, convention);
	if (K(CH(node, 0)) == NK_ClangType) {
		P(p, ", mangledCType: \"");
		print(p, CH(node, 0), depth + 1);
		PC(p, '"');
	}
	P(p, ") ");
}

static void print_function_type(NodePrinter *p, Node *label_list, Node *node, unsigned depth) {
	if (NCH(node) < 2) {
		set_invalid(p);
		return;
	}

	switch (K(node)) {
	case NK_FunctionType:
	case NK_UncurriedFunctionType:
	case NK_NoEscapeFunctionType:
		break;
	case NK_AutoClosureType:
	case NK_EscapingAutoClosureType:
		P(p, "@autoclosure ");
		break;
	case NK_ThinFunctionType:
		P(p, "@convention(thin) ");
		break;
	case NK_CFunctionPointer:
		print_convention_with_mangled_ctype(p, node, depth, "c");
		break;
	case NK_EscapingObjCBlock:
		P(p, "@escaping ");
		/* fall through */
	case NK_ObjCBlock:
		print_convention_with_mangled_ctype(p, node, depth, "block");
		break;
	default:
		break;
	}

	size_t arg_index = NCH(node) - 2;
	size_t start_index = 0;
	bool is_sendable = false, is_async = false, has_sending_result = false;
	uint64_t diff_kind = MDK_NonDifferentiable;
	if (K(CH(node, start_index)) == NK_ClangType) {
		// handled earlier
		++start_index;
	}

	// Be sure to check for function signature components in the same
	// order that they're added by the demangler, which is the reverse
	// of the order that they appear in the mangling grammar.
	if (K(CH(node, start_index)) == NK_SendingResultFunctionType) {
		++start_index;
		has_sending_result = true;
	}

	// function-isolation; note that these can't actually both appear.
	if (K(CH(node, start_index)) == NK_IsolatedAnyFunctionType) {
		print(p, CH(node, start_index), depth + 1);
		++start_index;
	}

	Node *non_isolated_caller_node = NULL;
	if (K(CH(node, start_index)) == NK_NonIsolatedCallerFunctionType) {
		non_isolated_caller_node = CH(node, start_index);
		++start_index;
	}

	if (K(CH(node, start_index)) == NK_GlobalActorFunctionType) {
		print(p, CH(node, start_index), depth + 1);
		++start_index;
	}

	if (K(CH(node, start_index)) == NK_DifferentiableFunctionType) {
		diff_kind = (unsigned char)IDX(CH(node, start_index));
		++start_index;
	}

	Node *thrown_error_node = NULL;
	if (K(CH(node, start_index)) == NK_ThrowsAnnotation ||
		K(CH(node, start_index)) == NK_TypedThrowsAnnotation) {
		thrown_error_node = CH(node, start_index);
		++start_index;
	}

	if (K(CH(node, start_index)) == NK_ConcurrentFunctionType) {
		++start_index;
		is_sendable = true;
	}
	if (K(CH(node, start_index)) == NK_AsyncAnnotation) {
		++start_index;
		is_async = true;
	}

	switch (diff_kind) {
	case MDK_Forward:
		P(p, "@differentiable(_forward) ");
		break;
	case MDK_Reverse:
		P(p, "@differentiable(reverse) ");
		break;
	case MDK_Linear:
		P(p, "@differentiable(_linear) ");
		break;
	case MDK_Normal:
		P(p, "@differentiable ");
		break;
	default:
		break;
	}

	if (non_isolated_caller_node) {
		print(p, non_isolated_caller_node, depth + 1);
	}
	if (is_sendable) {
		P(p, "@Sendable ");
	}

	print_function_parameters(p, label_list, CH(node, arg_index), depth, p->options.show_function_argument_types);

	if (!p->options.show_function_argument_types) {
		return;
	}
	if (is_async) {
		P(p, " async");
	}
	if (thrown_error_node) {
		print(p, thrown_error_node, depth + 1);
	}
	P(p, " -> ");
	if (has_sending_result) {
		P(p, "sending ");
	}
	print(p, CH(node, arg_index + 1), depth + 1);
}

typedef enum impl_state_e {
	IMPL_STATE_ATTRS,
	IMPL_STATE_INPUTS,
	IMPL_STATE_RESULTS,
} ImplState;

typedef struct impl_fn_ctx_s {
	ImplState cur_state;
	Node *pattern_subs;
	Node *invocation_subs;
	Node *sending_result;
} ImplFnCtx;

static void impl_transition_to(NodePrinter *p, ImplFnCtx *ctx, ImplState new_state, unsigned depth) {
	for (; ctx->cur_state < new_state; ctx->cur_state = (ImplState)(ctx->cur_state + 1)) {
		switch (ctx->cur_state) {
		case IMPL_STATE_ATTRS:
			if (ctx->pattern_subs) {
				P(p, "@substituted ");
				print(p, CH(ctx->pattern_subs, 0), depth + 1);
				PC(p, ' ');
			}
			PC(p, '(');
			continue;
		case IMPL_STATE_INPUTS:
			P(p, ") -> ");
			if (ctx->sending_result) {
				print(p, ctx->sending_result, depth + 1);
				P(p, " ");
			}
			P(p, "(");
			continue;
		case IMPL_STATE_RESULTS:
			set_invalid(p); /* no state after Results */
			return;
		}
	}
}

static void print_impl_function_type(NodePrinter *p, Node *fn, unsigned depth) {
	ImplFnCtx ctx = { IMPL_STATE_ATTRS, NULL, NULL, NULL };

	for (size_t i = 0; i < NCH(fn); i++) {
		Node *child = CH(fn, i);
		SwiftNodeKind kind = K(child);
		if (kind == NK_ImplParameter) {
			if (ctx.cur_state == IMPL_STATE_INPUTS) {
				P(p, ", ");
			}
			impl_transition_to(p, &ctx, IMPL_STATE_INPUTS, depth);
			print(p, child, depth + 1);
		} else if (kind == NK_ImplResult || kind == NK_ImplYield || kind == NK_ImplErrorResult) {
			if (ctx.cur_state == IMPL_STATE_RESULTS) {
				P(p, ", ");
			}
			impl_transition_to(p, &ctx, IMPL_STATE_RESULTS, depth);
			print(p, child, depth + 1);
		} else if (kind == NK_ImplPatternSubstitutions) {
			ctx.pattern_subs = child;
		} else if (kind == NK_ImplInvocationSubstitutions) {
			ctx.invocation_subs = child;
		} else if (kind == NK_ImplSendingResult) {
			ctx.sending_result = child;
		} else {
			print(p, child, depth + 1);
			PC(p, ' ');
		}
	}
	impl_transition_to(p, &ctx, IMPL_STATE_RESULTS, depth);
	PC(p, ')');

	if (ctx.pattern_subs) {
		P(p, " for <");
		print_children(p, CH(ctx.pattern_subs, 1), depth, NULL);
		PC(p, '>');
	}
	if (ctx.invocation_subs) {
		P(p, " for <");
		print_children(p, CH(ctx.invocation_subs, 0), depth, NULL);
		PC(p, '>');
	}
}

static bool is_generic_param_pack(Node *node, size_t num_generic_params, size_t first_requirement, unsigned depth, unsigned index) {
	for (size_t i = num_generic_params; i < first_requirement; ++i) {
		Node *child = CH(node, i);
		if (K(child) != NK_DependentGenericParamPackMarker) {
			continue;
		}
		child = CH(child, 0);
		if (K(child) != NK_Type) {
			continue;
		}
		child = CH(child, 0);
		if (K(child) != NK_DependentGenericParamType) {
			continue;
		}
		if (index == IDX(CH(child, 0)) && depth == IDX(CH(child, 1))) {
			return true;
		}
	}
	return false;
}

static bool is_generic_param_value(Node *node, size_t num_generic_params, size_t first_requirement, unsigned depth, unsigned index, Node **type_out) {
	*type_out = NULL;
	for (size_t i = num_generic_params; i < first_requirement; ++i) {
		Node *child = CH(node, i);
		if (K(child) != NK_DependentGenericParamValueMarker) {
			continue;
		}
		child = CH(child, 0);
		if (K(child) != NK_Type) {
			continue;
		}
		Node *param = CH(child, 0);
		Node *type = CH(child, 1);
		if (K(param) != NK_DependentGenericParamType) {
			continue;
		}
		if (index == IDX(CH(param, 0)) && depth == IDX(CH(param, 1))) {
			*type_out = type;
			return true;
		}
	}
	return false;
}

static void print_generic_signature(NodePrinter *p, Node *node, unsigned depth) {
	PC(p, '<');

	size_t num_children = NCH(node);
	size_t num_generic_params = 0;
	for (; num_generic_params < num_children; ++num_generic_params) {
		if (K(CH(node, num_generic_params)) != NK_DependentGenericParamCount) {
			break;
		}
	}

	size_t first_requirement = num_generic_params;
	for (; first_requirement < num_children; ++first_requirement) {
		Node *child = CH(node, first_requirement);
		if (K(child) == NK_Type) {
			child = CH(child, 0);
		}
		if (K(child) != NK_DependentGenericParamPackMarker &&
			K(child) != NK_DependentGenericParamValueMarker) {
			break;
		}
	}

	for (unsigned gp_depth = 0; gp_depth < num_generic_params; ++gp_depth) {
		if (gp_depth != 0) {
			P(p, "><");
		}
		unsigned count = (unsigned)IDX(CH(node, gp_depth));
		for (unsigned index = 0; index < count; ++index) {
			Node *value_type = NULL;
			if (index != 0) {
				P(p, ", ");
			}
			// Limit the number of printed generic parameters. In practice this
			// it will never be exceeded. The limit is only important for malformed
			// symbols where count can be really huge.
			if (index >= 128) {
				P(p, "...");
				break;
			}
			if (is_generic_param_pack(node, num_generic_params, first_requirement, gp_depth, index)) {
				P(p, "each ");
			}
			bool is_value = is_generic_param_value(node, num_generic_params, first_requirement, gp_depth, index, &value_type);
			if (is_value) {
				P(p, "let ");
			}
			// FIXME: Depth won't match when a generic signature applies to a
			// method in generic type context.
			swift_generic_parameter_name(&p->out, gp_depth, index);
			if (value_type) {
				P(p, ": ");
				print(p, value_type, depth + 1);
			}
		}
	}

	if (first_requirement != num_children) {
		if (p->options.display_where_clauses) {
			P(p, " where ");
			for (size_t i = first_requirement; i < num_children; ++i) {
				if (i > first_requirement) {
					P(p, ", ");
				}
				print(p, CH(node, i), depth + 1);
			}
		}
	}
	PC(p, '>');
}

static void print_demangled_payload(NodePrinter *p, SwiftStr text, unsigned depth) {
	char *demangled = swift_demangle_symbol_as_string_at_depth(text.ptr, text.len, depth + 1);
	if (!demangled) {
		PS(p, text);
	} else {
		P(p, demangled);
	}
	free(demangled);
}

/** Print the relevant parameters and return the new index. */
static void print_function_sig_specialization_params(NodePrinter *p, Node *node, unsigned depth) {
	size_t idx = 0;
	size_t end = NCH(node);
	while (idx < end) {
		Node *first_child = CH(node, idx);
		unsigned v = (unsigned)IDX(first_child);
		switch (v) {
		case FSSPK_BoxToValue:
		case FSSPK_BoxToStack:
		case FSSPK_InOutToOut:
			print(p, CH(node, idx++), depth + 1);
			break;
		case FSSPK_ConstantPropFunction:
		case FSSPK_ConstantPropGlobal: {
			if (idx + 2 > end) {
				return;
			}
			P(p, "[");
			print(p, CH(node, idx++), depth + 1);
			P(p, " : ");
			print_demangled_payload(p, TXT(CH(node, idx++)), depth);
			P(p, "]");
			break;
		}
		case FSSPK_ConstantPropInteger:
		case FSSPK_ConstantPropFloat:
			if (idx + 2 > end) {
				return;
			}
			P(p, "[");
			print(p, CH(node, idx++), depth + 1);
			P(p, " : ");
			print(p, CH(node, idx++), depth + 1);
			P(p, "]");
			break;
		case FSSPK_ConstantPropString:
			if (idx + 3 > end) {
				return;
			}
			P(p, "[");
			print(p, CH(node, idx++), depth + 1);
			P(p, " : ");
			print(p, CH(node, idx++), depth + 1);
			P(p, "'");
			print(p, CH(node, idx++), depth + 1);
			P(p, "'");
			P(p, "]");
			break;
		case FSSPK_ConstantPropKeyPath:
			if (idx + 4 > end) {
				return;
			}
			P(p, "[");
			print(p, CH(node, idx++), depth + 1);
			P(p, " : ");
			print(p, CH(node, idx++), depth + 1);
			P(p, "<");
			print(p, CH(node, idx++), depth + 1);
			P(p, ",");
			print(p, CH(node, idx++), depth + 1);
			P(p, ">]");
			break;
		case FSSPK_ClosureProp: {
			if (idx + 2 > end) {
				return;
			}
			P(p, "[");
			print(p, CH(node, idx++), depth + 1);
			P(p, " : ");
			print(p, CH(node, idx++), depth + 1);
			P(p, ", Argument Types : [");
			for (size_t e = NCH(node); idx < e;) {
				Node *child = CH(node, idx);
				// Until we no longer have a type node, keep demangling.
				if (K(child) != NK_Type) {
					break;
				}
				print(p, child, depth + 1);
				++idx;
				// If we are not done, print the ", ".
				if (idx < e && swift_node_has_text(CH(node, idx))) {
					P(p, ", ");
				}
			}
			P(p, "]");
			break;
		}
		default:
			print(p, CH(node, idx++), depth + 1);
			break;
		}
	}
}

static void print_specialization_prefix(NodePrinter *p, Node *node, const char *description, unsigned depth, const char *param_prefix) {
	if (!p->options.display_generic_specializations) {
		if (!p->specialization_prefix_printed) {
			P(p, "specialized ");
			p->specialization_prefix_printed = true;
		}
		return;
	}
	P(p, description);
	P(p, " <");
	const char *separator = "";
	int64_t arg_num = 0;
	for (size_t i = 0; i < NCH(node); i++) {
		Node *child = CH(node, i);
		switch (K(child)) {
		case NK_SpecializationPassID:
		case NK_DroppedArgument:
			// We skip those nodes since it does not contain any
			// information that is useful to our users.
			break;
		case NK_IsSerialized:
			P(p, separator);
			separator = ", ";
			print(p, child, depth + 1);
			break;
		default:
			// Ignore empty specializations.
			if (child && swift_node_has_children(child)) {
				P(p, separator);
				P(p, param_prefix);
				separator = ", ";
				switch (K(child)) {
				case NK_FunctionSignatureSpecializationParam:
					P(p, "Arg[");
					PI(p, arg_num);
					P(p, "] = ");
					print_function_sig_specialization_params(p, child, depth);
					break;
				case NK_FunctionSignatureSpecializationReturn:
					P(p, "Return = ");
					print_function_sig_specialization_params(p, child, depth);
					break;
				default:
					print(p, child, depth + 1);
				}
			}
			++arg_num;
			break;
		}
	}
	P(p, "> of ");
}

static bool is_class_type(Node *node) {
	return K(node) == NK_Class;
}

static bool need_space_before_type(Node *type) {
	while (K(type) == NK_Type) {
		type = CH(type, 0);
	}
	switch (K(type)) {
	case NK_FunctionType:
	case NK_NoEscapeFunctionType:
	case NK_UncurriedFunctionType:
	case NK_DependentGenericType:
		return false;
	default:
		return true;
	}
}

/** Determine whether to print an entity's type. */
static bool should_show_entity_type(NodePrinter *p, SwiftNodeKind entity_kind) {
	switch (entity_kind) {
	case NK_ExplicitClosure:
	case NK_ImplicitClosure:
		/// The signature of a closure (its `Type` node) can optionally be omitted.
		return p->options.show_closure_signature;
	default:
		return true;
	}
}

static bool is_existential_type(Node *node) {
	return K(node) == NK_ExistentialMetatype ||
		K(node) == NK_ProtocolList ||
		K(node) == NK_ProtocolListWithClass ||
		K(node) == NK_ProtocolListWithAnyObject;
}

static void print_entity_type(NodePrinter *p, Node *entity, Node *type, Node *generic_function_type_list, unsigned depth) {
	Node *label_list = get_child_if(entity, NK_LabelList);
	if (label_list || generic_function_type_list) {
		if (generic_function_type_list) {
			P(p, "<");
			print_children(p, generic_function_type_list, depth, ", ");
			P(p, ">");
		}
		if (K(type) == NK_DependentGenericType) {
			if (!generic_function_type_list) {
				print(p, CH(type, 0), depth + 1); // generic signature
			}
			Node *dependent_type = CH(type, 1);
			if (need_space_before_type(dependent_type)) {
				PC(p, ' ');
			}
			type = CH(dependent_type, 0);
		}
		print_function_type(p, label_list, type, depth);
	} else {
		print(p, type, depth + 1);
	}
}

/*
 * Utility function to print entities.
 *
 * entity:            The entity node to print
 * depth:             The depth in the print() call tree.
 * as_prefix_context: Should the entity printed as a context which as a
 *                    prefix to another entity, e.g. the Abc in Abc.def()
 * type_pr:           How should the type of the entity be printed, if at all.
 * has_name:          Does the entity has a name, e.g. a function in contrast to
 *                    an initializer.
 * extra_name:        An extra name added to the entity name (if any).
 * extra_index:       An extra index added to the entity name (if any),
 *                    e.g. closure #1
 * overwrite_name:    If non-empty, print this name instead of the one
 *                    provided by the node. Gets printed even if has_name is false.
 * returns:           If a non-null node is returned it's a context which must be
 *                    printed in postfix-form after the entity: "<entity> in <context>".
 */
static Node *print_entity(NodePrinter *p, Node *entity, unsigned depth, bool as_prefix_context, TypePrinting type_pr, bool has_name, const char *extra_name, int32_t extra_index, const char *overwrite_name) {
	Node *generic_function_type_list = NULL;
	if (!extra_name) {
		extra_name = "";
	}
	if (!overwrite_name) {
		overwrite_name = "";
	}
	if (K(entity) == NK_BoundGenericFunction) {
		generic_function_type_list = CH(entity, 1);
		entity = CH(entity, 0);
	}
	if (!entity) {
		set_invalid(p);
		return NULL;
	}

	// Either we print the context in prefix form "<context>.<name>" or in
	// suffix form "<name> in <context>".
	bool multi_word_name = strchr(extra_name, ' ') != NULL;
	// Also a local name (e.g. Mystruct #1) does not look good if its context is
	// printed in prefix form.
	bool local_name = has_name && K(CH(entity, 1)) == NK_LocalDeclName;
	if (local_name && p->options.display_local_name_contexts) {
		multi_word_name = true;
	}

	if (as_prefix_context && (type_pr != TYPE_PRINTING_NO_TYPE || multi_word_name)) {
		// If the context has a type to be printed, we can't use the prefix form.
		return entity;
	}

	Node *postfix_context = NULL;
	Node *context = CH(entity, 0);
	if (print_context(p, context)) {
		if (multi_word_name) {
			// If the name contains some spaces we don't print the context now but
			// later in suffix form.
			postfix_context = context;
		} else {
			size_t current_pos = POS(p);
			postfix_context = print_node(p, context, depth + 1, /*as_prefix_context*/ true);
			// Was the context printed as prefix?
			if (POS(p) != current_pos) {
				PC(p, '.');
			}
		}
	}

	if (has_name || overwrite_name[0]) {
		if (extra_name[0] && multi_word_name) {
			P(p, extra_name);
			if (extra_index >= 0) {
				PI(p, extra_index);
			}
			P(p, " of ");
			extra_name = "";
			extra_index = -1;
		}
		size_t current_pos = POS(p);
		if (overwrite_name[0]) {
			P(p, overwrite_name);
		} else {
			Node *name = CH(entity, 1);
			if (K(name) != NK_PrivateDeclName) {
				print(p, name, depth + 1);
			}
			Node *private_name = get_child_if(entity, NK_PrivateDeclName);
			if (private_name) {
				print(p, private_name, depth + 1);
			}
		}
		if (POS(p) != current_pos && extra_name[0]) {
			PC(p, '.');
		}
	}
	if (extra_name[0]) {
		P(p, extra_name);
		if (extra_index >= 0) {
			PI(p, extra_index);
		}
	}
	if (type_pr != TYPE_PRINTING_NO_TYPE) {
		Node *type = get_child_if(entity, NK_Type);
		if (!type) {
			set_invalid(p);
			return NULL;
		}
		type = CH(type, 0);
		if (type_pr == TYPE_PRINTING_FUNCTION_STYLE) {
			// We expect to see a function type here, but if we don't, use the colon.
			Node *t = type;
			while (K(t) == NK_DependentGenericType) {
				t = CH(CH(t, 1), 0);
			}
			if (K(t) != NK_FunctionType &&
				K(t) != NK_NoEscapeFunctionType &&
				K(t) != NK_UncurriedFunctionType &&
				K(t) != NK_CFunctionPointer &&
				K(t) != NK_ThinFunctionType) {
				type_pr = TYPE_PRINTING_WITH_COLON;
			}
		}

		if (type_pr == TYPE_PRINTING_WITH_COLON) {
			if (p->options.display_entity_types) {
				P(p, " : ");
				print_entity_type(p, entity, type, generic_function_type_list, depth);
			}
		} else if (should_show_entity_type(p, K(entity))) {
			if (multi_word_name || need_space_before_type(type)) {
				PC(p, ' ');
			}
			print_entity_type(p, entity, type, generic_function_type_list, depth);
		}
	}
	if (!as_prefix_context && postfix_context &&
		(!local_name || p->options.display_local_name_contexts)) {
		// Print any left over context which couldn't be printed in prefix form.
		if (K(entity) == NK_DefaultArgumentInitializer ||
			K(entity) == NK_Initializer ||
			K(entity) == NK_PropertyWrapperBackingInitializer ||
			K(entity) == NK_PropertyWrapperInitFromProjectedValue) {
			P(p, " of ");
		} else {
			P(p, " in ");
		}
		print(p, postfix_context, depth + 1);
		postfix_context = NULL;
	}
	return postfix_context;
}

static Node *print_abstract_storage(NodePrinter *p, Node *node, unsigned depth, bool as_prefix_content, const char *extra_name) {
	switch (K(node)) {
	case NK_Variable:
		return print_entity(p, node, depth, as_prefix_content, TYPE_PRINTING_WITH_COLON, true, extra_name, -1, NULL);
	case NK_Subscript:
		return print_entity(p, node, depth, as_prefix_content, TYPE_PRINTING_WITH_COLON, false, extra_name, -1, "subscript");
	default:
		set_invalid(p); /* Not an abstract storage node */
		return NULL;
	}
}

/** index + 1, wrapping around as a 32 bit signed integer */
static int32_t index_plus_one(Node *node) {
	return (int32_t)((uint32_t)IDX(node) + 1u);
}

static Node *print_macro_expansion(NodePrinter *p, Node *node, unsigned depth, bool as_prefix_context, const char *description) {
	SwiftDemangleOptions options = swift_demangle_options_default();
	SwiftStrBuf name;
	Node *result;
	char *macro = swift_node_to_string_at_depth(CH(node, 2), &options, depth + 1);

	swift_strbuf_init(&name);
	swift_strbuf_append(&name, description);
	swift_strbuf_append(&name, " macro @");
	if (macro) {
		swift_strbuf_append(&name, macro);
	}
	swift_strbuf_append(&name, " expansion #");
	free(macro);
	if (name.oom) {
		swift_strbuf_fini(&name);
		p->out.oom = true;
		return NULL;
	}
	result = print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, true, name.data, index_plus_one(CH(node, 3)), NULL);
	swift_strbuf_fini(&name);
	return result;
}

static void print_prefixed_child(NodePrinter *p, const char *prefix, Node *node, unsigned depth) {
	P(p, prefix);
	print(p, CH(node, 0), depth + 1);
}

/** The main big print function. */
/*
 * The cases of print_node() that need local variables live in their own
 * functions: print_node() is recursive and, without optimizations (debug
 * builds), its stack frame holds every local of every case. Keeping it small
 * bounds the stack usage at SWIFT_PRINTER_MAX_DEPTH on every compiler and OS.
 */
static Node *print_node_directness(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_tuple_element(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_generic_specialization_param(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_function_signature_specialization_param_kind(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_key_path_applied_method_thunk_helper(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_key_path_hash_thunk_helper(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_reabstraction_thunk_helper(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_reabstraction_thunk_helper_with_self(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_auto_diff_derivative_v_table_thunk(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_auto_diff_self_reordering_reabstraction_thunk(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_auto_diff_subset_parameters_thunk(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_differentiability_witness(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_index_subset(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_value_witness(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_metatype(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_existential_metatype(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_protocol_list(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_protocol_list_with_class(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_protocol_list_with_any_object(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_protocol_conformance(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_dependent_generic_layout_requirement(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_dependent_generic_param_type(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_dependent_generic_type(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_sil_box_type_with_layout(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_sil_box_layout(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_extended_existential_type_shape(NodePrinter *p, Node *node, unsigned depth);
static Node *print_node_symbolic_extended_existential_type(NodePrinter *p, Node *node, unsigned depth);

static Node *print_node(NodePrinter *p, Node *node, unsigned depth, bool as_prefix_context) {
	if (depth > SWIFT_PRINTER_MAX_DEPTH) {
		P(p, "<<too complex>>");
		return NULL;
	}
	if (!node) {
		P(p, "<null node pointer>");
		return NULL;
	}

	SwiftNodeKind kind = node->kind;
	switch (kind) {
	case NK_Static:
		print_prefixed_child(p, "static ", node, depth);
		return NULL;
	case NK_AsyncRemoved:
		print_prefixed_child(p, "async demotion of ", node, depth);
		return NULL;
	case NK_CurryThunk:
		print_prefixed_child(p, "curry thunk of ", node, depth);
		return NULL;
	case NK_SILThunkIdentity:
		print_prefixed_child(p, "identity thunk of ", node, depth);
		return NULL;
	case NK_DispatchThunk:
		print_prefixed_child(p, "dispatch thunk of ", node, depth);
		return NULL;
	case NK_MethodDescriptor:
		print_prefixed_child(p, "method descriptor for ", node, depth);
		return NULL;
	case NK_MethodLookupFunction:
		print_prefixed_child(p, "method lookup function for ", node, depth);
		return NULL;
	case NK_ObjCMetadataUpdateFunction:
		print_prefixed_child(p, "ObjC metadata update function for ", node, depth);
		return NULL;
	case NK_ObjCResilientClassStub:
		print_prefixed_child(p, "ObjC resilient class stub for ", node, depth);
		return NULL;
	case NK_FullObjCResilientClassStub:
		print_prefixed_child(p, "full ObjC resilient class stub for ", node, depth);
		return NULL;
	case NK_OutlinedBridgedMethod:
		P(p, "outlined bridged method (");
		PS(p, TXT(node));
		P(p, ") of ");
		return NULL;
	case NK_OutlinedCopy:
		print_prefixed_child(p, "outlined copy of ", node, depth);
		if (NCH(node) > 1) {
			print(p, CH(node, 1), depth + 1);
		}
		return NULL;
	case NK_OutlinedConsume:
		print_prefixed_child(p, "outlined consume of ", node, depth);
		if (NCH(node) > 1) {
			print(p, CH(node, 1), depth + 1);
		}
		return NULL;
	case NK_OutlinedRetain:
		print_prefixed_child(p, "outlined retain of ", node, depth);
		return NULL;
	case NK_OutlinedRelease:
		print_prefixed_child(p, "outlined release of ", node, depth);
		return NULL;
	case NK_OutlinedInitializeWithTake:
		print_prefixed_child(p, "outlined init with take of ", node, depth);
		return NULL;
	case NK_OutlinedInitializeWithCopy:
	case NK_OutlinedInitializeWithCopyNoValueWitness:
		print_prefixed_child(p, "outlined init with copy of ", node, depth);
		return NULL;
	case NK_OutlinedAssignWithTake:
	case NK_OutlinedAssignWithTakeNoValueWitness:
		print_prefixed_child(p, "outlined assign with take of ", node, depth);
		return NULL;
	case NK_OutlinedAssignWithCopy:
	case NK_OutlinedAssignWithCopyNoValueWitness:
		print_prefixed_child(p, "outlined assign with copy of ", node, depth);
		return NULL;
	case NK_OutlinedDestroy:
	case NK_OutlinedDestroyNoValueWitness:
		print_prefixed_child(p, "outlined destroy of ", node, depth);
		return NULL;
	case NK_OutlinedEnumProjectDataForLoad:
		print_prefixed_child(p, "outlined enum project data for load of ", node, depth);
		return NULL;
	case NK_OutlinedEnumTagStore:
		print_prefixed_child(p, "outlined enum tag store of ", node, depth);
		return NULL;
	case NK_OutlinedEnumGetTag:
		print_prefixed_child(p, "outlined enum get tag of ", node, depth);
		return NULL;
	case NK_OutlinedVariable:
		P(p, "outlined variable #");
		PU(p, IDX(node));
		P(p, " of ");
		return NULL;
	case NK_OutlinedReadOnlyObject:
		P(p, "outlined read-only object #");
		PU(p, IDX(node));
		P(p, " of ");
		return NULL;
	case NK_Directness:
		return print_node_directness(p, node, depth);
	case NK_AnonymousContext:
		if (p->options.qualify_entities && p->options.display_extension_contexts) {
			print(p, CH(node, 1), depth + 1);
			P(p, ".(unknown context at ");
			print(p, CH(node, 0), depth + 1);
			P(p, ")");
			if (NCH(node) >= 3 && NCH(CH(node, 2)) > 0) {
				PC(p, '<');
				print(p, CH(node, 2), depth + 1);
				PC(p, '>');
			}
		}
		return NULL;
	case NK_Extension:
		if (p->options.qualify_entities && p->options.display_extension_contexts) {
			P(p, "(extension in ");
			// Print the module where extension is defined.
			print_node(p, CH(node, 0), depth + 1, true);
			P(p, "):");
		}
		print(p, CH(node, 1), depth + 1);
		if (NCH(node) == 3) {
			// Currently the runtime does not mangle the generic signature.
			if (!p->options.print_for_type_name) {
				print(p, CH(node, 2), depth + 1);
			}
		}
		return NULL;
	case NK_Variable:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_WITH_COLON, true, NULL, -1, NULL);
	case NK_Function:
	case NK_BoundGenericFunction:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_FUNCTION_STYLE, true, NULL, -1, NULL);
	case NK_Subscript:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_FUNCTION_STYLE, false, NULL, -1, "subscript");
	case NK_Macro:
		return print_entity(p, node, depth, as_prefix_context,
			NCH(node) == 3 ? TYPE_PRINTING_WITH_COLON : TYPE_PRINTING_FUNCTION_STYLE, true, NULL, -1, NULL);
	case NK_AccessorAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "accessor");
	case NK_MemberAttributeAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "memberAttribute");
	case NK_MemberAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "member");
	case NK_PeerAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "peer");
	case NK_ConformanceAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "conformance");
	case NK_ExtensionAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "extension");
	case NK_PreambleAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "preamble");
	case NK_BodyAttachedMacroExpansion:
		return print_macro_expansion(p, node, depth, as_prefix_context, "body");
	case NK_FreestandingMacroExpansion:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, true,
			"freestanding macro expansion #", index_plus_one(CH(node, 2)), NULL);
	case NK_MacroExpansionLoc:
		if (NCH(node) > 0) {
			P(p, "module ");
			print(p, CH(node, 0), depth + 1);
		}
		if (NCH(node) > 1) {
			P(p, " file ");
			print(p, CH(node, 1), depth + 1);
		}
		if (NCH(node) > 2) {
			P(p, " line ");
			print(p, CH(node, 2), depth + 1);
		}
		if (NCH(node) > 3) {
			P(p, " column ");
			print(p, CH(node, 3), depth + 1);
		}
		return NULL;
	case NK_MacroExpansionUniqueName:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, true,
			"unique name #", index_plus_one(CH(node, 2)), NULL);
	case NK_GenericTypeParamDecl:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, true, NULL, -1, NULL);
	case NK_ExplicitClosure:
		return print_entity(p, node, depth, as_prefix_context,
			p->options.show_function_argument_types ? TYPE_PRINTING_FUNCTION_STYLE : TYPE_PRINTING_NO_TYPE,
			false, "closure #", index_plus_one(CH(node, 1)), NULL);
	case NK_ImplicitClosure:
		return print_entity(p, node, depth, as_prefix_context,
			p->options.show_function_argument_types ? TYPE_PRINTING_FUNCTION_STYLE : TYPE_PRINTING_NO_TYPE,
			false, "implicit closure #", index_plus_one(CH(node, 1)), NULL);
	case NK_Global:
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_Suffix:
		if (p->options.display_unmangled_suffix) {
			P(p, " with unmangled suffix ");
			print_quoted_string(p, TXT(node));
		}
		return NULL;
	case NK_Initializer:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false,
			"variable initialization expression", -1, NULL);
	case NK_PropertyWrapperBackingInitializer:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false,
			"property wrapper backing initializer", -1, NULL);
	case NK_PropertyWrapperInitFromProjectedValue:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false,
			"property wrapper init from projected value", -1, NULL);
	case NK_DefaultArgumentInitializer:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false,
			"default argument ", (int32_t)(uint32_t)IDX(CH(node, 1)), NULL);
	case NK_DeclContext:
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_Type:
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_TypeMangling:
		if (K(CH(node, 0)) == NK_LabelList) {
			print_function_type(p, CH(node, 0), CH(CH(node, 1), 0), depth);
		} else {
			print(p, CH(node, 0), depth + 1);
		}
		return NULL;
	case NK_Class:
	case NK_Structure:
	case NK_Enum:
	case NK_Protocol:
	case NK_TypeAlias:
	case NK_OtherNominalType:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, true, NULL, -1, NULL);
	case NK_LocalDeclName:
		print(p, CH(node, 1), depth + 1);
		if (p->options.display_local_name_contexts) {
			P(p, " #");
			PU(p, IDX(CH(node, 0)) + 1);
		}
		return NULL;
	case NK_PrivateDeclName:
		if (NCH(node) > 1) {
			if (p->options.show_private_discriminators) {
				PC(p, '(');
			}
			print(p, CH(node, 1), depth + 1);
			if (p->options.show_private_discriminators) {
				P(p, " in ");
				PS(p, TXT(CH(node, 0)));
				PC(p, ')');
			}
		} else {
			if (p->options.show_private_discriminators) {
				P(p, "(in ");
				PS(p, TXT(CH(node, 0)));
				PC(p, ')');
			}
		}
		return NULL;
	case NK_RelatedEntityDeclName:
		P(p, "related decl '");
		PS(p, TXT(CH(node, 0)));
		P(p, "' for ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_Module:
		if (p->options.display_module_names) {
			PS(p, TXT(node));
		}
		return NULL;
	case NK_Identifier:
		PS(p, TXT(node));
		return NULL;
	case NK_Index:
		PU(p, IDX(node));
		return NULL;
	case NK_UnknownIndex:
		P(p, "unknown index");
		return NULL;
	case NK_FunctionType:
	case NK_UncurriedFunctionType:
	case NK_NoEscapeFunctionType:
	case NK_AutoClosureType:
	case NK_EscapingAutoClosureType:
	case NK_ThinFunctionType:
	case NK_CFunctionPointer:
	case NK_ObjCBlock:
	case NK_EscapingObjCBlock:
		print_function_type(p, NULL, node, depth);
		return NULL;
	case NK_ClangType:
		PS(p, TXT(node));
		return NULL;
	case NK_ArgumentTuple:
		print_function_parameters(p, NULL, node, depth, p->options.show_function_argument_types);
		return NULL;
	case NK_Tuple:
		P(p, "(");
		print_children(p, node, depth, ", ");
		P(p, ")");
		return NULL;
	case NK_TupleElement:
		return print_node_tuple_element(p, node, depth);
	case NK_TupleElementName:
		PS(p, TXT(node));
		P(p, ": ");
		return NULL;
	case NK_Pack:
		P(p, "Pack{");
		print_children(p, node, depth, ", ");
		P(p, "}");
		return NULL;
	case NK_SILPackDirect:
	case NK_SILPackIndirect:
		P(p, kind == NK_SILPackDirect ? "@direct" : "@indirect");
		P(p, " Pack{");
		print_children(p, node, depth, ", ");
		P(p, "}");
		return NULL;
	case NK_PackExpansion:
		print_prefixed_child(p, "repeat ", node, depth);
		return NULL;
	case NK_PackElement:
		P(p, "/* level: ");
		PU(p, IDX(CH(node, 1)));
		P(p, " */ ");
		print_prefixed_child(p, "each ", node, depth);
		return NULL;
	case NK_PackElementLevel:
		set_invalid(p); /* should be handled in NK_PackElement */
		return NULL;
	case NK_ReturnType:
		if (NCH(node) == 0) {
			PS(p, TXT(node));
		} else {
			print_children(p, node, depth, NULL);
		}
		return NULL;
	case NK_RetroactiveConformance:
		if (NCH(node) != 2) {
			return NULL;
		}
		P(p, "retroactive @ ");
		print(p, CH(node, 0), depth + 1);
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_Weak:
		print_prefixed_child(p, "weak ", node, depth);
		return NULL;
	case NK_Unowned:
		print_prefixed_child(p, "unowned ", node, depth);
		return NULL;
	case NK_Unmanaged:
		print_prefixed_child(p, "unowned(unsafe) ", node, depth);
		return NULL;
	case NK_InOut:
		print_prefixed_child(p, "inout ", node, depth);
		return NULL;
	case NK_Isolated:
		print_prefixed_child(p, "isolated ", node, depth);
		return NULL;
	case NK_Sending:
		print_prefixed_child(p, "sending ", node, depth);
		return NULL;
	case NK_CompileTimeLiteral:
		print_prefixed_child(p, "_const ", node, depth);
		return NULL;
	case NK_ConstValue:
		print_prefixed_child(p, "@const ", node, depth);
		return NULL;
	case NK_Shared:
		print_prefixed_child(p, "__shared ", node, depth);
		return NULL;
	case NK_Owned:
		print_prefixed_child(p, "__owned ", node, depth);
		return NULL;
	case NK_NoDerivative:
		print_prefixed_child(p, "@noDerivative ", node, depth);
		return NULL;
	case NK_NonObjCAttribute:
		P(p, "@nonobjc ");
		return NULL;
	case NK_ObjCAttribute:
		P(p, "@objc ");
		return NULL;
	case NK_DirectMethodReferenceAttribute:
		P(p, "super ");
		return NULL;
	case NK_DynamicAttribute:
		P(p, "dynamic ");
		return NULL;
	case NK_VTableAttribute:
		P(p, "override ");
		return NULL;
	case NK_FunctionSignatureSpecialization:
		print_specialization_prefix(p, node, "function signature specialization", depth, "");
		return NULL;
	case NK_GenericPartialSpecialization:
		print_specialization_prefix(p, node, "generic partial specialization", depth, "Signature = ");
		return NULL;
	case NK_GenericPartialSpecializationNotReAbstracted:
		print_specialization_prefix(p, node, "generic not-reabstracted partial specialization", depth, "Signature = ");
		return NULL;
	case NK_GenericSpecialization:
	case NK_GenericSpecializationInResilienceDomain:
		print_specialization_prefix(p, node, "generic specialization", depth, "");
		return NULL;
	case NK_GenericSpecializationPrespecialized:
		print_specialization_prefix(p, node, "generic pre-specialization", depth, "");
		return NULL;
	case NK_GenericSpecializationNotReAbstracted:
		print_specialization_prefix(p, node, "generic not re-abstracted specialization", depth, "");
		return NULL;
	case NK_InlinedGenericFunction:
		print_specialization_prefix(p, node, "inlined generic function", depth, "");
		return NULL;
	case NK_IsSerialized:
		P(p, "serialized");
		return NULL;
	case NK_DroppedArgument:
		P(p, "param");
		PU(p, IDX(node));
		P(p, "-removed");
		return NULL;
	case NK_GenericSpecializationParam:
		return print_node_generic_specialization_param(p, node, depth);
	case NK_FunctionSignatureSpecializationReturn:
	case NK_FunctionSignatureSpecializationParam:
		set_invalid(p); /* should be handled in print_specialization_prefix */
		return NULL;
	case NK_FunctionSignatureSpecializationParamPayload:
		print_demangled_payload(p, TXT(node), depth);
		return NULL;
	case NK_FunctionSignatureSpecializationParamKind:
		return print_node_function_signature_specialization_param_kind(p, node, depth);
	case NK_SpecializationPassID:
		PU(p, IDX(node));
		return NULL;
	case NK_BuiltinTypeName:
		PS(p, TXT(node));
		return NULL;
	case NK_BuiltinTupleType:
		P(p, "Builtin.TheTupleType");
		return NULL;
	case NK_BuiltinFixedArray:
		P(p, "Builtin.FixedArray<");
		print(p, CH(node, 0), depth + 1);
		P(p, ", ");
		print(p, CH(node, 1), depth + 1);
		P(p, ">");
		return NULL;
	case NK_Number:
		PU(p, IDX(node));
		return NULL;
	case NK_InfixOperator:
		PS(p, TXT(node));
		P(p, " infix");
		return NULL;
	case NK_PrefixOperator:
		PS(p, TXT(node));
		P(p, " prefix");
		return NULL;
	case NK_PostfixOperator:
		PS(p, TXT(node));
		P(p, " postfix");
		return NULL;
	case NK_LazyProtocolWitnessTableAccessor:
		print_prefixed_child(p, "lazy protocol witness table accessor for type ", node, depth);
		P(p, " and conformance ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_LazyProtocolWitnessTableCacheVariable:
		print_prefixed_child(p, "lazy protocol witness table cache variable for type ", node, depth);
		P(p, " and conformance ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_ProtocolSelfConformanceWitnessTable:
		print_prefixed_child(p, "protocol self-conformance witness table for ", node, depth);
		return NULL;
	case NK_ProtocolWitnessTableAccessor:
		print_prefixed_child(p, "protocol witness table accessor for ", node, depth);
		return NULL;
	case NK_ProtocolWitnessTable:
		print_prefixed_child(p, "protocol witness table for ", node, depth);
		return NULL;
	case NK_ProtocolWitnessTablePattern:
		print_prefixed_child(p, "protocol witness table pattern for ", node, depth);
		return NULL;
	case NK_GenericProtocolWitnessTable:
		print_prefixed_child(p, "generic protocol witness table for ", node, depth);
		return NULL;
	case NK_GenericProtocolWitnessTableInstantiationFunction:
		print_prefixed_child(p, "instantiation function for generic protocol witness table for ", node, depth);
		return NULL;
	case NK_ResilientProtocolWitnessTable:
		print_prefixed_child(p, "resilient protocol witness table for ", node, depth);
		return NULL;
	case NK_VTableThunk:
		P(p, "vtable thunk for ");
		print(p, CH(node, 1), depth + 1);
		P(p, " dispatching to ");
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_ProtocolSelfConformanceWitness:
		print_prefixed_child(p, "protocol self-conformance witness for ", node, depth);
		return NULL;
	case NK_ProtocolWitness:
		P(p, "protocol witness for ");
		print(p, CH(node, 1), depth + 1);
		P(p, " in conformance ");
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_PartialApplyForwarder:
		if (p->options.shorten_partial_apply) {
			P(p, "partial apply");
		} else {
			P(p, "partial apply forwarder");
		}
		if (swift_node_has_children(node)) {
			P(p, " for ");
			print_children(p, node, depth, NULL);
		}
		return NULL;
	case NK_PartialApplyObjCForwarder:
		if (p->options.shorten_partial_apply) {
			P(p, "partial apply");
		} else {
			P(p, "partial apply ObjC forwarder");
		}
		if (swift_node_has_children(node)) {
			P(p, " for ");
			print_children(p, node, depth, NULL);
		}
		return NULL;
	case NK_KeyPathGetterThunkHelper:
	case NK_KeyPathSetterThunkHelper:
	case NK_KeyPathUnappliedMethodThunkHelper:
	case NK_KeyPathAppliedMethodThunkHelper:
		return print_node_key_path_applied_method_thunk_helper(p, node, depth);
	case NK_KeyPathEqualsThunkHelper:
	case NK_KeyPathHashThunkHelper:
		return print_node_key_path_hash_thunk_helper(p, node, depth);
	case NK_FieldOffset:
		print(p, CH(node, 0), depth + 1); // directness
		P(p, "field offset for ");
		print_node(p, CH(node, 1), depth + 1, /*as_context*/ false);
		return NULL;
	case NK_EnumCase:
		P(p, "enum case for ");
		print_node(p, CH(node, 0), depth + 1, /*as_context*/ false);
		return NULL;
	case NK_ReabstractionThunk:
	case NK_ReabstractionThunkHelper:
		return print_node_reabstraction_thunk_helper(p, node, depth);
	case NK_ReabstractionThunkHelperWithGlobalActor:
		print(p, CH(node, 0), depth + 1);
		P(p, " with global actor constraint ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_ReabstractionThunkHelperWithSelf:
		return print_node_reabstraction_thunk_helper_with_self(p, node, depth);
	case NK_AutoDiffFunction:
	case NK_AutoDiffDerivativeVTableThunk:
		return print_node_auto_diff_derivative_v_table_thunk(p, node, depth);
	case NK_AutoDiffSelfReorderingReabstractionThunk:
		return print_node_auto_diff_self_reordering_reabstraction_thunk(p, node, depth);
	case NK_AutoDiffSubsetParametersThunk:
		return print_node_auto_diff_subset_parameters_thunk(p, node, depth);
	case NK_AutoDiffFunctionKind:
		switch ((char)IDX(node)) {
		case 'f':
			P(p, "forward-mode derivative");
			break;
		case 'r':
			P(p, "reverse-mode derivative");
			break;
		case 'd':
			P(p, "differential");
			break;
		case 'p':
			P(p, "pullback");
			break;
		default:
			break;
		}
		return NULL;
	case NK_DifferentiabilityWitness:
		return print_node_differentiability_witness(p, node, depth);
	case NK_IndexSubset:
		return print_node_index_subset(p, node, depth);
	case NK_MergedFunction:
		if (!p->options.shorten_thunk) {
			P(p, "merged ");
		}
		return NULL;
	case NK_TypeSymbolicReference:
		P(p, "type symbolic reference 0x");
		swift_strbuf_append_hex(&p->out, IDX(node));
		return NULL;
	case NK_OpaqueTypeDescriptorSymbolicReference:
		P(p, "opaque type symbolic reference 0x");
		swift_strbuf_append_hex(&p->out, IDX(node));
		return NULL;
	case NK_DistributedThunk:
		if (!p->options.shorten_thunk) {
			P(p, "distributed thunk ");
		}
		return NULL;
	case NK_DistributedAccessor:
		if (!p->options.shorten_thunk) {
			P(p, "distributed accessor for ");
		}
		return NULL;
	case NK_AccessibleFunctionRecord:
		if (!p->options.shorten_thunk) {
			P(p, "accessible function runtime record for ");
		}
		return NULL;
	case NK_DynamicallyReplaceableFunctionKey:
		if (!p->options.shorten_thunk) {
			P(p, "dynamically replaceable key for ");
		}
		return NULL;
	case NK_DynamicallyReplaceableFunctionImpl:
		if (!p->options.shorten_thunk) {
			P(p, "dynamically replaceable thunk for ");
		}
		return NULL;
	case NK_DynamicallyReplaceableFunctionVar:
		if (!p->options.shorten_thunk) {
			P(p, "dynamically replaceable variable for ");
		}
		return NULL;
	case NK_BackDeploymentThunk:
		if (!p->options.shorten_thunk) {
			P(p, "back deployment thunk for ");
		}
		return NULL;
	case NK_BackDeploymentFallback:
		P(p, "back deployment fallback for ");
		return NULL;
	case NK_ProtocolSymbolicReference:
		P(p, "protocol symbolic reference 0x");
		swift_strbuf_append_hex(&p->out, IDX(node));
		return NULL;
	case NK_GenericTypeMetadataPattern:
		print_prefixed_child(p, "generic type metadata pattern for ", node, depth);
		return NULL;
	case NK_Metaclass:
		print_prefixed_child(p, "metaclass for ", node, depth);
		return NULL;
	case NK_ProtocolSelfConformanceDescriptor:
		print_prefixed_child(p, "protocol self-conformance descriptor for ", node, depth);
		return NULL;
	case NK_ProtocolConformanceDescriptor:
		print_prefixed_child(p, "protocol conformance descriptor for ", node, depth);
		return NULL;
	case NK_ProtocolConformanceDescriptorRecord:
		print_prefixed_child(p, "protocol conformance descriptor runtime record for ", node, depth);
		return NULL;
	case NK_ProtocolDescriptor:
		print_prefixed_child(p, "protocol descriptor for ", node, depth);
		return NULL;
	case NK_ProtocolDescriptorRecord:
		print_prefixed_child(p, "protocol descriptor runtime record for ", node, depth);
		return NULL;
	case NK_ProtocolRequirementsBaseDescriptor:
		print_prefixed_child(p, "protocol requirements base descriptor for ", node, depth);
		return NULL;
	case NK_FullTypeMetadata:
		print_prefixed_child(p, "full type metadata for ", node, depth);
		return NULL;
	case NK_TypeMetadata:
		print_prefixed_child(p, "type metadata for ", node, depth);
		return NULL;
	case NK_TypeMetadataAccessFunction:
		print_prefixed_child(p, "type metadata accessor for ", node, depth);
		return NULL;
	case NK_TypeMetadataInstantiationCache:
		print_prefixed_child(p, "type metadata instantiation cache for ", node, depth);
		return NULL;
	case NK_TypeMetadataInstantiationFunction:
		print_prefixed_child(p, "type metadata instantiation function for ", node, depth);
		return NULL;
	case NK_TypeMetadataSingletonInitializationCache:
		print_prefixed_child(p, "type metadata singleton initialization cache for ", node, depth);
		return NULL;
	case NK_TypeMetadataCompletionFunction:
		print_prefixed_child(p, "type metadata completion function for ", node, depth);
		return NULL;
	case NK_TypeMetadataDemanglingCache:
		print_prefixed_child(p, "demangling cache variable for type metadata for ", node, depth);
		return NULL;
	case NK_TypeMetadataLazyCache:
		print_prefixed_child(p, "lazy cache variable for type metadata for ", node, depth);
		return NULL;
	case NK_AssociatedConformanceDescriptor:
	case NK_DefaultAssociatedConformanceAccessor:
		print_prefixed_child(p, kind == NK_AssociatedConformanceDescriptor ? "associated conformance descriptor for " : "default associated conformance accessor for ", node, depth);
		P(p, ".");
		print(p, CH(node, 1), depth + 1);
		P(p, ": ");
		print(p, CH(node, 2), depth + 1);
		return NULL;
	case NK_AssociatedTypeDescriptor:
		print_prefixed_child(p, "associated type descriptor for ", node, depth);
		return NULL;
	case NK_AssociatedTypeMetadataAccessor:
		P(p, "associated type metadata accessor for ");
		print(p, CH(node, 1), depth + 1);
		P(p, " in ");
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_BaseConformanceDescriptor:
		print_prefixed_child(p, "base conformance descriptor for ", node, depth);
		P(p, ": ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_DefaultAssociatedTypeMetadataAccessor:
		print_prefixed_child(p, "default associated type metadata accessor for ", node, depth);
		return NULL;
	case NK_AssociatedTypeWitnessTableAccessor:
		P(p, "associated type witness table accessor for ");
		print(p, CH(node, 1), depth + 1);
		P(p, " : ");
		print(p, CH(node, 2), depth + 1);
		P(p, " in ");
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_BaseWitnessTableAccessor:
		P(p, "base witness table accessor for ");
		print(p, CH(node, 1), depth + 1);
		P(p, " in ");
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_ClassMetadataBaseOffset:
		print_prefixed_child(p, "class metadata base offset for ", node, depth);
		return NULL;
	case NK_PropertyDescriptor:
		print_prefixed_child(p, "property descriptor for ", node, depth);
		return NULL;
	case NK_NominalTypeDescriptor:
		print_prefixed_child(p, "nominal type descriptor for ", node, depth);
		return NULL;
	case NK_NominalTypeDescriptorRecord:
		print_prefixed_child(p, "nominal type descriptor runtime record for ", node, depth);
		return NULL;
	case NK_OpaqueTypeDescriptor:
		print_prefixed_child(p, "opaque type descriptor for ", node, depth);
		return NULL;
	case NK_OpaqueTypeDescriptorRecord:
		print_prefixed_child(p, "opaque type descriptor runtime record for ", node, depth);
		return NULL;
	case NK_OpaqueTypeDescriptorAccessor:
		print_prefixed_child(p, "opaque type descriptor accessor for ", node, depth);
		return NULL;
	case NK_OpaqueTypeDescriptorAccessorImpl:
		print_prefixed_child(p, "opaque type descriptor accessor impl for ", node, depth);
		return NULL;
	case NK_OpaqueTypeDescriptorAccessorKey:
		print_prefixed_child(p, "opaque type descriptor accessor key for ", node, depth);
		return NULL;
	case NK_OpaqueTypeDescriptorAccessorVar:
		print_prefixed_child(p, "opaque type descriptor accessor var for ", node, depth);
		return NULL;
	case NK_CoroutineContinuationPrototype:
		print_prefixed_child(p, "coroutine continuation prototype for ", node, depth);
		return NULL;
	case NK_ValueWitness:
		return print_node_value_witness(p, node, depth);
	case NK_ValueWitnessTable:
		print_prefixed_child(p, "value witness table for ", node, depth);
		return NULL;
	case NK_WitnessTableOffset:
		print_prefixed_child(p, "witness table offset for ", node, depth);
		return NULL;
	case NK_BoundGenericClass:
	case NK_BoundGenericStructure:
	case NK_BoundGenericEnum:
	case NK_BoundGenericProtocol:
	case NK_BoundGenericOtherNominalType:
	case NK_BoundGenericTypeAlias:
		print_bound_generic(p, node, depth);
		return NULL;
	case NK_DynamicSelf:
		P(p, "Self");
		return NULL;
	case NK_SILBoxType:
		print_prefixed_child(p, "@box ", node, depth);
		return NULL;
	case NK_Metatype:
		return print_node_metatype(p, node, depth);
	case NK_ConstrainedExistential:
		print_prefixed_child(p, "any ", node, depth);
		P(p, "<");
		print(p, CH(node, 1), depth + 1);
		P(p, ">");
		return NULL;
	case NK_ConstrainedExistentialRequirementList:
		print_children(p, node, depth, ", ");
		return NULL;
	case NK_ExistentialMetatype:
		return print_node_existential_metatype(p, node, depth);
	case NK_ConstrainedExistentialSelf:
		P(p, "Self");
		return NULL;
	case NK_MetatypeRepresentation:
		PS(p, TXT(node));
		return NULL;
	case NK_AssociatedTypeRef:
		print(p, CH(node, 0), depth + 1);
		PC(p, '.');
		PS(p, TXT(CH(node, 1)));
		return NULL;
	case NK_ProtocolList:
		return print_node_protocol_list(p, node, depth);
	case NK_ProtocolListWithClass:
		return print_node_protocol_list_with_class(p, node, depth);
	case NK_ProtocolListWithAnyObject:
		return print_node_protocol_list_with_any_object(p, node, depth);
	case NK_AssociatedType:
		// Don't print for now.
		return NULL;
	case NK_OwningAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "owningAddressor");
	case NK_OwningMutableAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "owningMutableAddressor");
	case NK_NativeOwningAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "nativeOwningAddressor");
	case NK_NativeOwningMutableAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "nativeOwningMutableAddressor");
	case NK_NativePinningAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "nativePinningAddressor");
	case NK_NativePinningMutableAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "nativePinningMutableAddressor");
	case NK_UnsafeAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "unsafeAddressor");
	case NK_UnsafeMutableAddressor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "unsafeMutableAddressor");
	case NK_GlobalGetter:
	case NK_Getter:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "getter");
	case NK_Setter:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "setter");
	case NK_MaterializeForSet:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "materializeForSet");
	case NK_WillSet:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "willset");
	case NK_DidSet:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "didset");
	case NK_ReadAccessor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "read");
	case NK_Read2Accessor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "read2");
	case NK_ModifyAccessor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "modify");
	case NK_Modify2Accessor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "modify2");
	case NK_InitAccessor:
		return print_abstract_storage(p, CH(node, 0), depth, as_prefix_context, "init");
	case NK_Allocator:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_FUNCTION_STYLE, false,
			is_class_type(CH(node, 0)) ? "__allocating_init" : "init", -1, NULL);
	case NK_Constructor:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_FUNCTION_STYLE,
			NCH(node) > 2, "init", -1, NULL);
	case NK_Destructor:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false, "deinit", -1, NULL);
	case NK_Deallocator:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false,
			is_class_type(CH(node, 0)) ? "__deallocating_deinit" : "deinit", -1, NULL);
	case NK_IsolatedDeallocator:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false,
			is_class_type(CH(node, 0)) ? "__isolated_deallocating_deinit" : "deinit", -1, NULL);
	case NK_IVarInitializer:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false, "__ivar_initializer", -1, NULL);
	case NK_IVarDestroyer:
		return print_entity(p, node, depth, as_prefix_context, TYPE_PRINTING_NO_TYPE, false, "__ivar_destroyer", -1, NULL);
	case NK_ProtocolConformance:
		return print_node_protocol_conformance(p, node, depth);
	case NK_TypeList:
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_LabelList:
		return NULL;
	case NK_ImplDifferentiabilityKind:
		P(p, "@differentiable");
		switch ((char)IDX(node)) {
		case MDK_Linear:
			P(p, "(_linear)");
			break;
		case MDK_Forward:
			P(p, "(_forward)");
			break;
		case MDK_Reverse:
			P(p, "(reverse)");
			break;
		default:
			break;
		}
		return NULL;
	case NK_ImplEscaping:
		P(p, "@escaping");
		return NULL;
	case NK_ImplErasedIsolation:
		P(p, "@isolated(any)");
		return NULL;
	case NK_ImplCoroutineKind:
		// Skip if text is empty.
		if (TXT(node).len == 0) {
			return NULL;
		}
		// Otherwise, print with leading @.
		PC(p, '@');
		PS(p, TXT(node));
		return NULL;
	case NK_ImplSendingResult:
		P(p, "sending");
		return NULL;
	case NK_ImplConvention:
		PS(p, TXT(node));
		return NULL;
	case NK_ImplParameterResultDifferentiability:
	case NK_ImplParameterSending:
		// Skip if text is empty.
		if (TXT(node).len == 0) {
			return NULL;
		}
		// Otherwise, print with trailing space.
		PS(p, TXT(node));
		PC(p, ' ');
		return NULL;
	case NK_ImplFunctionAttribute:
		PS(p, TXT(node));
		return NULL;
	case NK_ImplFunctionConvention:
		P(p, "@convention(");
		switch (NCH(node)) {
		case 1:
			PS(p, TXT(CH(node, 0)));
			break;
		case 2:
			PS(p, TXT(CH(node, 0)));
			P(p, ", mangledCType: \"");
			print(p, CH(node, 1), depth + 1);
			PC(p, '"');
			break;
		default:
			break;
		}
		PC(p, ')');
		return NULL;
	case NK_ImplFunctionConventionName:
		return NULL;
	case NK_ImplErrorResult:
		P(p, "@error ");
		print_children(p, node, depth, " ");
		return NULL;
	case NK_ImplYield:
		P(p, "@yields ");
		print_children(p, node, depth, " ");
		return NULL;
	case NK_ImplParameter:
	case NK_ImplResult:
		// Children: `convention, differentiability?, type`
		// Print convention.
		print(p, CH(node, 0), depth + 1);
		P(p, " ");
		// Print differentiability, if it exists.
		if (NCH(node) == 3) {
			print(p, CH(node, 1), depth + 1);
		}
		// Print differentiability and sending if it exists.
		if (NCH(node) == 4) {
			print(p, CH(node, 1), depth + 1);
			print(p, CH(node, 2), depth + 1);
		}
		// Print type.
		print(p, LAST(node), depth + 1);
		return NULL;
	case NK_ImplFunctionType:
		print_impl_function_type(p, node, depth);
		return NULL;
	case NK_ImplInvocationSubstitutions:
		P(p, "for <");
		print_children(p, CH(node, 0), depth, ", ");
		PC(p, '>');
		return NULL;
	case NK_ImplPatternSubstitutions:
		print_prefixed_child(p, "@substituted ", node, depth);
		P(p, " for <");
		print_children(p, CH(node, 1), depth, ", ");
		PC(p, '>');
		return NULL;
	case NK_ErrorType:
		P(p, "<ERROR TYPE>");
		return NULL;
	case NK_DependentPseudogenericSignature:
	case NK_DependentGenericSignature:
		print_generic_signature(p, node, depth);
		return NULL;
	case NK_DependentGenericParamCount:
	case NK_DependentGenericParamPackMarker:
	case NK_DependentGenericParamValueMarker:
		set_invalid(p); /* should be printed as a child of a DependentGenericSignature */
		return NULL;
	case NK_DependentGenericConformanceRequirement:
		print(p, CH(node, 0), depth + 1);
		P(p, ": ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_DependentGenericInverseConformanceRequirement:
		print(p, CH(node, 0), depth + 1);
		P(p, ": ~");
		switch (IDX(CH(node, 1))) {
		case 0:
			P(p, "Swift.Copyable");
			break;
		case 1:
			P(p, "Swift.Escapable");
			break;
		default:
			P(p, "Swift.<bit ");
			PU(p, IDX(CH(node, 1)));
			P(p, ">");
			break;
		}
		return NULL;
	case NK_DependentGenericLayoutRequirement:
		return print_node_dependent_generic_layout_requirement(p, node, depth);
	case NK_DependentGenericSameTypeRequirement:
		print(p, CH(node, 0), depth + 1);
		P(p, " == ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_DependentGenericSameShapeRequirement:
		print(p, CH(node, 0), depth + 1);
		P(p, ".shape == ");
		print(p, CH(node, 1), depth + 1);
		P(p, ".shape");
		return NULL;
	case NK_DependentGenericParamType:
		return print_node_dependent_generic_param_type(p, node, depth);
	case NK_DependentGenericType:
		return print_node_dependent_generic_type(p, node, depth);
	case NK_DependentMemberType:
		print(p, CH(node, 0), depth + 1);
		PC(p, '.');
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_DependentAssociatedTypeRef:
		if (NCH(node) > 1) {
			print(p, CH(node, 1), depth + 1);
			PC(p, '.');
		}
		print(p, CH(node, 0), depth + 1);
		return NULL;
	case NK_ReflectionMetadataBuiltinDescriptor:
		print_prefixed_child(p, "reflection metadata builtin descriptor ", node, depth);
		return NULL;
	case NK_ReflectionMetadataFieldDescriptor:
		print_prefixed_child(p, "reflection metadata field descriptor ", node, depth);
		return NULL;
	case NK_ReflectionMetadataAssocTypeDescriptor:
		print_prefixed_child(p, "reflection metadata associated type descriptor ", node, depth);
		return NULL;
	case NK_ReflectionMetadataSuperclassDescriptor:
		print_prefixed_child(p, "reflection metadata superclass descriptor ", node, depth);
		return NULL;
	case NK_ConcurrentFunctionType:
		P(p, "@Sendable ");
		return NULL;
	case NK_DifferentiableFunctionType:
		P(p, "@differentiable");
		switch ((char)IDX(node)) {
		case MDK_Forward:
			P(p, "(_forward)");
			break;
		case MDK_Reverse:
			P(p, "(reverse)");
			break;
		case MDK_Linear:
			P(p, "(_linear)");
			break;
		default:
			break;
		}
		PC(p, ' ');
		return NULL;
	case NK_GlobalActorFunctionType:
		if (NCH(node) > 0) {
			PC(p, '@');
			print(p, CH(node, 0), depth + 1);
			PC(p, ' ');
		}
		return NULL;
	case NK_IsolatedAnyFunctionType:
		P(p, "@isolated(any) ");
		return NULL;
	case NK_NonIsolatedCallerFunctionType:
		P(p, "nonisolated(nonsending) ");
		return NULL;
	case NK_SendingResultFunctionType:
		P(p, "sending ");
		return NULL;
	case NK_AsyncAnnotation:
		P(p, " async");
		return NULL;
	case NK_ThrowsAnnotation:
		P(p, " throws");
		return NULL;
	case NK_TypedThrowsAnnotation:
		P(p, " throws(");
		if (NCH(node) == 1) {
			print(p, CH(node, 0), depth + 1);
		}
		P(p, ")");
		return NULL;
	case NK_EmptyList:
		P(p, " empty-list ");
		return NULL;
	case NK_FirstElementMarker:
		P(p, " first-element-marker ");
		return NULL;
	case NK_VariadicMarker:
		P(p, " variadic-marker ");
		return NULL;
	case NK_SILBoxTypeWithLayout:
		return print_node_sil_box_type_with_layout(p, node, depth);
	case NK_SILBoxLayout:
		return print_node_sil_box_layout(p, node, depth);
	case NK_SILBoxImmutableField:
	case NK_SILBoxMutableField:
		print_prefixed_child(p, kind == NK_SILBoxImmutableField ? "let " : "var ", node, depth);
		return NULL;
	case NK_AssocTypePath:
		print_children(p, node, depth, ".");
		return NULL;
	case NK_ModuleDescriptor:
		print_prefixed_child(p, "module descriptor ", node, depth);
		return NULL;
	case NK_AnonymousDescriptor:
		print_prefixed_child(p, "anonymous descriptor ", node, depth);
		return NULL;
	case NK_ExtensionDescriptor:
		print_prefixed_child(p, "extension descriptor ", node, depth);
		return NULL;
	case NK_AssociatedTypeGenericParamRef:
		P(p, "generic parameter reference for associated type ");
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_AnyProtocolConformanceList:
		if (NCH(node) > 0) {
			P(p, "(");
			for (size_t i = 0; i < NCH(node); ++i) {
				if (i > 0) {
					P(p, ", ");
				}
				print(p, CH(node, i), depth + 1);
			}
			P(p, ")");
		}
		return NULL;
	case NK_ConcreteProtocolConformance:
		P(p, "concrete protocol conformance ");
		if (swift_node_has_index(node)) {
			PC(p, '#');
			PU(p, node->index);
			PC(p, ' ');
		}
		print(p, CH(node, 0), depth + 1);
		P(p, " to ");
		print(p, CH(node, 1), depth + 1);
		if (NCH(node) > 2 && NCH(CH(node, 2)) > 0) {
			P(p, " with conditional requirements: ");
			print(p, CH(node, 2), depth + 1);
		}
		return NULL;
	case NK_PackProtocolConformance:
		P(p, "pack protocol conformance ");
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_DependentAssociatedConformance:
		P(p, "dependent associated conformance ");
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_DependentProtocolConformanceAssociated:
	case NK_DependentProtocolConformanceInherited:
	case NK_DependentProtocolConformanceRoot:
		if (kind == NK_DependentProtocolConformanceAssociated) {
			P(p, "dependent associated protocol conformance ");
		} else if (kind == NK_DependentProtocolConformanceInherited) {
			P(p, "dependent inherited protocol conformance ");
		} else {
			P(p, "dependent root protocol conformance ");
		}
		print_optional_index(p, CH(node, 2));
		print(p, CH(node, 0), depth + 1);
		P(p, " to ");
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_ProtocolConformanceRefInTypeModule:
		P(p, "protocol conformance ref (type's module) ");
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_ProtocolConformanceRefInProtocolModule:
		P(p, "protocol conformance ref (protocol's module) ");
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_ProtocolConformanceRefInOtherModule:
		P(p, "protocol conformance ref (retroactive) ");
		print_children(p, node, depth, NULL);
		return NULL;
	case NK_SugaredOptional:
		print_with_parens(p, CH(node, 0), depth);
		P(p, "?");
		return NULL;
	case NK_SugaredArray:
		P(p, "[");
		print(p, CH(node, 0), depth + 1);
		P(p, "]");
		return NULL;
	case NK_SugaredInlineArray:
		P(p, "[");
		print(p, CH(node, 0), depth + 1);
		P(p, " x ");
		print(p, CH(node, 1), depth + 1);
		P(p, "]");
		return NULL;
	case NK_SugaredDictionary:
		P(p, "[");
		print(p, CH(node, 0), depth + 1);
		P(p, " : ");
		print(p, CH(node, 1), depth + 1);
		P(p, "]");
		return NULL;
	case NK_SugaredParen:
		P(p, "(");
		print(p, CH(node, 0), depth + 1);
		P(p, ")");
		return NULL;
	case NK_OpaqueReturnType:
		P(p, "some");
		return NULL;
	case NK_OpaqueReturnTypeOf:
		P(p, "<<opaque return type of ");
		print_children(p, node, depth, NULL);
		P(p, ">>");
		return NULL;
	case NK_OpaqueType:
		print(p, CH(node, 0), depth + 1);
		PC(p, '.');
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_AccessorFunctionReference:
		P(p, "accessor function at ");
		PU(p, IDX(node));
		return NULL;
	case NK_CanonicalSpecializedGenericMetaclass:
		print_prefixed_child(p, "specialized generic metaclass for ", node, depth);
		return NULL;
	case NK_CanonicalSpecializedGenericTypeMetadataAccessFunction:
		print_prefixed_child(p, "canonical specialized generic type metadata accessor for ", node, depth);
		return NULL;
	case NK_MetadataInstantiationCache:
		print_prefixed_child(p, "metadata instantiation cache for ", node, depth);
		return NULL;
	case NK_NoncanonicalSpecializedGenericTypeMetadata:
		print_prefixed_child(p, "noncanonical specialized generic type metadata for ", node, depth);
		return NULL;
	case NK_NoncanonicalSpecializedGenericTypeMetadataCache:
		print_prefixed_child(p, "cache variable for noncanonical specialized generic type metadata for ", node, depth);
		return NULL;
	case NK_GlobalVariableOnceToken:
	case NK_GlobalVariableOnceFunction:
		P(p, kind == NK_GlobalVariableOnceToken ? "one-time initialization token for " : "one-time initialization function for ");
		print_context(p, CH(node, 0));
		print(p, CH(node, 1), depth + 1);
		return NULL;
	case NK_GlobalVariableOnceDeclList:
		if (NCH(node) == 1) {
			print(p, CH(node, 0), depth + 1);
		} else {
			PC(p, '(');
			for (size_t i = 0, e = NCH(node); i < e; ++i) {
				if (i != 0) {
					P(p, ", ");
				}
				print(p, CH(node, i), depth + 1);
			}
			PC(p, ')');
		}
		return NULL;
	case NK_PredefinedObjCAsyncCompletionHandlerImpl:
	case NK_ObjCAsyncCompletionHandlerImpl:
		if (kind == NK_PredefinedObjCAsyncCompletionHandlerImpl) {
			P(p, "predefined ");
		}
		P(p, "@objc completion handler block implementation for ");
		if (NCH(node) >= 4) {
			print(p, CH(node, 3), depth + 1);
		}
		print(p, CH(node, 0), depth + 1);
		P(p, " with result type ");
		print(p, CH(node, 1), depth + 1);
		switch (IDX(CH(node, 2))) {
		case 0:
			break;
		case 1:
			P(p, " nonzero on error");
			break;
		case 2:
			P(p, " zero on error");
			break;
		default:
			P(p, " <invalid error flag>");
			break;
		}
		return NULL;
	case NK_CanonicalPrespecializedGenericTypeCachingOnceToken:
		print_prefixed_child(p, "flag for loading of canonical specialized generic type metadata for ", node, depth);
		return NULL;
	case NK_AsyncFunctionPointer:
		P(p, "async function pointer to ");
		return NULL;
	case NK_AsyncAwaitResumePartialFunction:
		if (p->options.show_async_resume_partial) {
			P(p, "(");
			print(p, CH(node, 0), depth + 1);
			P(p, ")");
			P(p, " await resume partial function for ");
		}
		return NULL;
	case NK_AsyncSuspendResumePartialFunction:
		if (p->options.show_async_resume_partial) {
			P(p, "(");
			print(p, CH(node, 0), depth + 1);
			P(p, ")");
			P(p, " suspend resume partial function for ");
		}
		return NULL;
	case NK_Uniquable:
		print_prefixed_child(p, "uniquable ", node, depth);
		return NULL;
	case NK_ExtendedExistentialTypeShape:
		return print_node_extended_existential_type_shape(p, node, depth);
	case NK_UniqueExtendedExistentialTypeShapeSymbolicReference:
		P(p, "unique existential shape symbolic reference 0x");
		swift_strbuf_append_hex(&p->out, IDX(node));
		return NULL;
	case NK_NonUniqueExtendedExistentialTypeShapeSymbolicReference:
		P(p, "non-unique existential shape symbolic reference 0x");
		swift_strbuf_append_hex(&p->out, IDX(node));
		return NULL;
	case NK_ObjectiveCProtocolSymbolicReference:
		P(p, "objective-c protocol symbolic reference 0x");
		swift_strbuf_append_hex(&p->out, IDX(node));
		return NULL;
	case NK_SymbolicExtendedExistentialType:
		return print_node_symbolic_extended_existential_type(p, node, depth);
	case NK_HasSymbolQuery:
		P(p, "#_hasSymbol query for ");
		return NULL;
	case NK_OpaqueReturnTypeIndex:
	case NK_OpaqueReturnTypeParent:
		return NULL;
	case NK_Integer:
		PU(p, IDX(node));
		return NULL;
	case NK_NegativeInteger:
		PI(p, (int64_t)IDX(node));
		return NULL;
	case NK_CoroFunctionPointer:
		P(p, "coro function pointer to ");
		return NULL;
	case NK_DefaultOverride:
		P(p, "default override of ");
		return NULL;
	default:
		break;
	}
	set_invalid(p); /* bad node kind */
	return NULL;
}

static Node *print_node_directness(NodePrinter *p, Node *node, unsigned depth) {
	(void)depth;
	const char *s = directness_to_string(IDX(node));
	if (!s) {
		set_invalid(p); /* bad directness */
		return NULL;
	}
	P(p, s);
	P(p, " ");
	return NULL;
}

static Node *print_node_tuple_element(NodePrinter *p, Node *node, unsigned depth) {
	Node *label = get_child_if(node, NK_TupleElementName);
	if (label) {
		PS(p, TXT(label));
		P(p, ": ");
	}
	Node *type = get_child_if(node, NK_Type);
	print(p, type, depth + 1);
	if (get_child_if(node, NK_VariadicMarker)) {
		P(p, "...");
	}
	return NULL;
}

static Node *print_node_generic_specialization_param(NodePrinter *p, Node *node, unsigned depth) {
	print(p, CH(node, 0), depth + 1);
	for (size_t i = 1, e = NCH(node); i < e; ++i) {
		if (i == 1) {
			P(p, " with ");
		} else {
			P(p, " and ");
		}
		print(p, CH(node, i), depth + 1);
	}
	return NULL;
}

static Node *print_node_function_signature_specialization_param_kind(NodePrinter *p, Node *node, unsigned depth) {
	(void)depth;
	uint64_t raw = IDX(node);
	bool printed_option_set = false;
	if (raw & FSSPK_ExistentialToGeneric) {
		printed_option_set = true;
		P(p, "Existential To Protocol Constrained Generic");
	}
	if (raw & FSSPK_Dead) {
		if (printed_option_set) {
			P(p, " and ");
		}
		printed_option_set = true;
		P(p, "Dead");
	}
	if (raw & FSSPK_OwnedToGuaranteed) {
		if (printed_option_set) {
			P(p, " and ");
		}
		printed_option_set = true;
		P(p, "Owned To Guaranteed");
	}
	if (raw & FSSPK_GuaranteedToOwned) {
		if (printed_option_set) {
			P(p, " and ");
		}
		printed_option_set = true;
		P(p, "Guaranteed To Owned");
	}
	if (raw & FSSPK_SROA) {
		if (printed_option_set) {
			P(p, " and ");
		}
		P(p, "Exploded");
		return NULL;
	}
	if (printed_option_set) {
		return NULL;
	}
	switch ((unsigned)raw) {
	case FSSPK_BoxToValue:
		P(p, "Value Promoted from Box");
		break;
	case FSSPK_BoxToStack:
		P(p, "Stack Promoted from Box");
		break;
	case FSSPK_InOutToOut:
		P(p, "InOut Converted to Out");
		break;
	case FSSPK_ConstantPropFunction:
		P(p, "Constant Propagated Function");
		break;
	case FSSPK_ConstantPropGlobal:
		P(p, "Constant Propagated Global");
		break;
	case FSSPK_ConstantPropInteger:
		P(p, "Constant Propagated Integer");
		break;
	case FSSPK_ConstantPropFloat:
		P(p, "Constant Propagated Float");
		break;
	case FSSPK_ConstantPropString:
		P(p, "Constant Propagated String");
		break;
	case FSSPK_ConstantPropKeyPath:
		P(p, "Constant Propagated KeyPath");
		break;
	case FSSPK_ClosureProp:
		P(p, "Closure Propagated");
		break;
	default:
		break;
	}
	return NULL;
}

static Node *print_node_key_path_applied_method_thunk_helper(NodePrinter *p, Node *node, unsigned depth) {
	SwiftNodeKind kind = K(node);
	if (kind == NK_KeyPathGetterThunkHelper) {
		P(p, "key path getter for ");
	} else if (kind == NK_KeyPathSetterThunkHelper) {
		P(p, "key path setter for ");
	} else if (kind == NK_KeyPathUnappliedMethodThunkHelper) {
		P(p, "key path unapplied method ");
	} else {
		P(p, "key path applied method ");
	}
	print(p, CH(node, 0), depth + 1);
	P(p, " : ");
	for (size_t index = 1; index < NCH(node); ++index) {
		Node *child = CH(node, index);
		if (K(child) == NK_IsSerialized) {
			P(p, ", ");
		}
		print(p, child, depth + 1);
	}
	return NULL;
}

static Node *print_node_key_path_hash_thunk_helper(NodePrinter *p, Node *node, unsigned depth) {
	SwiftNodeKind kind = K(node);
	P(p, "key path index ");
	P(p, kind == NK_KeyPathEqualsThunkHelper ? "equality" : "hash");
	P(p, " operator for ");

	size_t last_child_index = NCH(node);
	Node *last_child = CH(node, last_child_index - 1);
	if (K(last_child) == NK_IsSerialized) {
		--last_child_index;
		last_child = CH(node, last_child_index - 1);
	}
	if (K(last_child) == NK_DependentGenericSignature) {
		print(p, last_child, depth + 1);
		--last_child_index;
	}
	P(p, "(");
	for (size_t i = 0; i < last_child_index; ++i) {
		if (i != 0) {
			P(p, ", ");
		}
		print(p, CH(node, i), depth + 1);
	}
	P(p, ")");
	return NULL;
}

static Node *print_node_reabstraction_thunk_helper(NodePrinter *p, Node *node, unsigned depth) {
	SwiftNodeKind kind = K(node);
	size_t idx = 0;
	if (p->options.shorten_thunk) {
		P(p, "thunk for ");
		print(p, LAST(node), depth + 1);
		return NULL;
	}
	P(p, "reabstraction thunk ");
	if (kind == NK_ReabstractionThunkHelper) {
		P(p, "helper ");
	}
	if (NCH(node) == 3) {
		Node *generics = CH(node, 0);
		idx = 1;
		print(p, generics, depth + 1);
		P(p, " ");
	}
	P(p, "from ");
	print(p, CH(node, idx + 1), depth + 1);
	P(p, " to ");
	print(p, CH(node, idx), depth + 1);
	return NULL;
}

static Node *print_node_reabstraction_thunk_helper_with_self(NodePrinter *p, Node *node, unsigned depth) {
	size_t idx = 0;
	P(p, "reabstraction thunk ");
	if (NCH(node) == 4) {
		Node *generics = CH(node, 0);
		idx = 1;
		print(p, generics, depth + 1);
		P(p, " ");
	}
	P(p, "from ");
	print(p, CH(node, idx + 2), depth + 1);
	P(p, " to ");
	print(p, CH(node, idx + 1), depth + 1);
	P(p, " self ");
	print(p, CH(node, idx), depth + 1);
	return NULL;
}

static Node *print_node_auto_diff_derivative_v_table_thunk(NodePrinter *p, Node *node, unsigned depth) {
	SwiftNodeKind kind = K(node);
	size_t prefix_end_index = 0;
	while (prefix_end_index != NCH(node) && K(CH(node, prefix_end_index)) != NK_AutoDiffFunctionKind) {
		++prefix_end_index;
	}
	Node *func_kind = CH(node, prefix_end_index);
	Node *param_indices = CH(node, prefix_end_index + 1);
	Node *result_indices = CH(node, prefix_end_index + 2);
	if (kind == NK_AutoDiffDerivativeVTableThunk) {
		P(p, "vtable thunk for ");
	}
	print(p, func_kind, depth + 1);
	P(p, " of ");
	Node *optional_gen_sig = NULL;
	for (size_t i = 0; i < prefix_end_index; ++i) {
		// The last node may be a generic signature. If so, print it later.
		if (i == prefix_end_index - 1 && K(CH(node, i)) == NK_DependentGenericSignature) {
			optional_gen_sig = CH(node, i);
			break;
		}
		print(p, CH(node, i), depth + 1);
	}
	if (p->options.shorten_thunk) {
		return NULL;
	}
	P(p, " with respect to parameters ");
	print(p, param_indices, depth + 1);
	P(p, " and results ");
	print(p, result_indices, depth + 1);
	if (optional_gen_sig && p->options.display_where_clauses) {
		P(p, " with ");
		print(p, optional_gen_sig, depth + 1);
	}
	return NULL;
}

static Node *print_node_auto_diff_self_reordering_reabstraction_thunk(NodePrinter *p, Node *node, unsigned depth) {
	size_t child_it = 0;
	P(p, "autodiff self-reordering reabstraction thunk ");
	Node *from_type = CH(node, child_it++);
	Node *to_type = CH(node, child_it++);
	if (p->options.shorten_thunk) {
		P(p, "for ");
		print(p, from_type, depth + 1);
		return NULL;
	}
	Node *optional_gen_sig = NULL;
	if (K(CH(node, child_it)) == NK_DependentGenericSignature) {
		optional_gen_sig = CH(node, child_it++);
	}
	P(p, "for ");
	print(p, CH(node, child_it++), depth + 1); // kind
	if (optional_gen_sig) {
		print(p, optional_gen_sig, depth + 1);
		PC(p, ' ');
	}
	P(p, " from ");
	print(p, from_type, depth + 1);
	P(p, " to ");
	print(p, to_type, depth + 1);
	return NULL;
}

static Node *print_node_auto_diff_subset_parameters_thunk(NodePrinter *p, Node *node, unsigned depth) {
	P(p, "autodiff subset parameters thunk for ");
	size_t current_index = NCH(node) - 1;
	Node *to_param_indices = CH(node, current_index--);
	Node *result_indices = CH(node, current_index--);
	Node *param_indices = CH(node, current_index--);
	Node *kind_node = CH(node, current_index--);
	print(p, kind_node, depth + 1);
	P(p, " from ");
	// Print the "from" thing.
	if (current_index == 0) {
		print(p, CH(node, 0), depth + 1); // the "from" type
	} else {
		for (size_t i = 0; i < current_index; ++i) { // the "from" global
			print(p, CH(node, i), depth + 1);
		}
	}
	if (p->options.shorten_thunk) {
		return NULL;
	}
	P(p, " with respect to parameters ");
	print(p, param_indices, depth + 1);
	P(p, " and results ");
	print(p, result_indices, depth + 1);
	P(p, " to parameters ");
	print(p, to_param_indices, depth + 1);
	if (current_index > 0) {
		P(p, " of type ");
		print(p, CH(node, current_index), depth + 1); // "to" type
	}
	return NULL;
}

static Node *print_node_differentiability_witness(NodePrinter *p, Node *node, unsigned depth) {
	size_t idx = 0;
	size_t num_children = NCH(node);
	size_t kind_node_index = num_children - (K(LAST(node)) == NK_DependentGenericSignature ? 4 : 3);
	switch ((char)IDX(CH(node, kind_node_index))) {
	case MDK_Forward:
		P(p, "forward-mode");
		break;
	case MDK_Reverse:
		P(p, "reverse-mode");
		break;
	case MDK_Normal:
		P(p, "normal");
		break;
	case MDK_Linear:
		P(p, "linear");
		break;
	default:
		break;
	}
	P(p, " differentiability witness for ");
	for (; idx < num_children && K(CH(node, idx)) != NK_Index; ++idx) {
		print(p, CH(node, idx), depth + 1);
	}
	++idx; // kind (handled earlier)
	P(p, " with respect to parameters ");
	print(p, CH(node, idx++), depth + 1); // parameter indices
	P(p, " and results ");
	print(p, CH(node, idx++), depth + 1);
	if (idx < num_children) {
		P(p, " with ");
		print(p, CH(node, idx), depth + 1);
	}
	return NULL;
}

static Node *print_node_index_subset(NodePrinter *p, Node *node, unsigned depth) {
	(void)depth;
	SwiftStr text = TXT(node);
	bool printed_any_index = false;
	PC(p, '{');
	for (size_t i = 0; i < text.len; ++i) {
		if (text.ptr[i] != 'S') {
			continue;
		}
		if (printed_any_index) {
			P(p, ", ");
		}
		PU(p, (uint32_t)i);
		printed_any_index = true;
	}
	PC(p, '}');
	return NULL;
}

static Node *print_node_value_witness(NodePrinter *p, Node *node, unsigned depth) {
	const char *s = value_witness_kind_to_string(IDX(CH(node, 0)));
	if (!s) {
		set_invalid(p); /* bad value witness kind */
		return NULL;
	}
	P(p, s);
	if (p->options.shorten_value_witness) {
		P(p, " for ");
	} else {
		P(p, " value witness for ");
	}
	print(p, CH(node, 1), depth + 1);
	return NULL;
}

static Node *print_node_metatype(NodePrinter *p, Node *node, unsigned depth) {
	size_t idx = 0;
	if (NCH(node) == 2) {
		Node *repr = CH(node, idx);
		print(p, repr, depth + 1);
		P(p, " ");
		++idx;
	}
	Node *type = CH(CH(node, idx), 0);
	print_with_parens(p, type, depth);
	if (is_existential_type(type)) {
		P(p, ".Protocol");
	} else {
		P(p, ".Type");
	}
	return NULL;
}

static Node *print_node_existential_metatype(NodePrinter *p, Node *node, unsigned depth) {
	size_t idx = 0;
	if (NCH(node) == 2) {
		Node *repr = CH(node, idx);
		print(p, repr, depth + 1);
		P(p, " ");
		++idx;
	}
	print(p, CH(node, idx), depth + 1);
	P(p, ".Type");
	return NULL;
}

static Node *print_node_protocol_list(NodePrinter *p, Node *node, unsigned depth) {
	Node *type_list = CH(node, 0);
	if (!type_list) {
		return NULL;
	}
	if (NCH(type_list) == 0) {
		P(p, "Any");
	} else {
		print_children(p, type_list, depth, " & ");
	}
	return NULL;
}

static Node *print_node_protocol_list_with_class(NodePrinter *p, Node *node, unsigned depth) {
	if (NCH(node) < 2) {
		return NULL;
	}
	Node *protocols = CH(node, 0);
	Node *superclass = CH(node, 1);
	print(p, superclass, depth + 1);
	P(p, " & ");
	if (NCH(protocols) < 1) {
		return NULL;
	}
	print_children(p, CH(protocols, 0), depth, " & ");
	return NULL;
}

static Node *print_node_protocol_list_with_any_object(NodePrinter *p, Node *node, unsigned depth) {
	if (NCH(node) < 1) {
		return NULL;
	}
	Node *protocols = CH(node, 0);
	if (NCH(protocols) < 1) {
		return NULL;
	}
	Node *type_list = CH(protocols, 0);
	if (NCH(type_list) > 0) {
		print_children(p, type_list, depth, " & ");
		P(p, " & ");
	}
	if (p->options.qualify_entities && p->options.display_stdlib_module) {
		P(p, SWIFT_STDLIB_NAME ".");
	}
	P(p, "AnyObject");
	return NULL;
}

static Node *print_node_protocol_conformance(NodePrinter *p, Node *node, unsigned depth) {
	Node *child0 = CH(node, 0);
	Node *child1 = CH(node, 1);
	Node *child2 = CH(node, 2);
	if (NCH(node) == 4) {
		// TODO: check if this is correct
		P(p, "property behavior storage of ");
		print(p, child2, depth + 1);
		P(p, " in ");
		print(p, child0, depth + 1);
		P(p, " : ");
		print(p, child1, depth + 1);
	} else {
		print(p, child0, depth + 1);
		if (p->options.display_protocol_conformances) {
			P(p, " : ");
			print(p, child1, depth + 1);
			P(p, " in ");
			print(p, child2, depth + 1);
		}
	}
	return NULL;
}

static Node *print_node_dependent_generic_layout_requirement(NodePrinter *p, Node *node, unsigned depth) {
	Node *layout = CH(node, 1);
	const char *name = "";
	print(p, CH(node, 0), depth + 1);
	P(p, ": ");
	char c = TXT(layout).len ? TXT(layout).ptr[0] : 0;
	if (c == 'U') {
		name = "_UnknownLayout";
	} else if (c == 'R') {
		name = "_RefCountedObject";
	} else if (c == 'N') {
		name = "_NativeRefCountedObject";
	} else if (c == 'C') {
		name = "AnyObject";
	} else if (c == 'D') {
		name = "_NativeClass";
	} else if (c == 'T') {
		name = "_Trivial";
	} else if (c == 'E' || c == 'e') {
		name = "_Trivial";
	} else if (c == 'M' || c == 'm') {
		name = "_TrivialAtMost";
	}
	P(p, name);
	if (NCH(node) > 2) {
		P(p, "(");
		print(p, CH(node, 2), depth + 1);
		if (NCH(node) > 3) {
			P(p, ", ");
			print(p, CH(node, 3), depth + 1);
		}
		P(p, ")");
	}
	return NULL;
}

static Node *print_node_dependent_generic_param_type(NodePrinter *p, Node *node, unsigned depth) {
	(void)depth;
	unsigned index = (unsigned)IDX(CH(node, 1));
	unsigned param_depth = (unsigned)IDX(CH(node, 0));
	swift_generic_parameter_name(&p->out, param_depth, index);
	return NULL;
}

static Node *print_node_dependent_generic_type(NodePrinter *p, Node *node, unsigned depth) {
	Node *sig = CH(node, 0);
	Node *dep_ty = CH(node, 1);
	print(p, sig, depth + 1);
	if (need_space_before_type(dep_ty)) {
		PC(p, ' ');
	}
	print(p, dep_ty, depth + 1);
	return NULL;
}

static Node *print_node_sil_box_type_with_layout(NodePrinter *p, Node *node, unsigned depth) {
	Node *layout = CH(node, 0);
	Node *generic_args = NULL;
	if (NCH(node) == 3) {
		Node *signature = CH(node, 1);
		generic_args = CH(node, 2);
		print(p, signature, depth + 1);
		PC(p, ' ');
	}
	print(p, layout, depth + 1);
	if (generic_args) {
		P(p, " <");
		for (size_t i = 0, e = NCH(generic_args); i < e; ++i) {
			if (i > 0) {
				P(p, ", ");
			}
			print(p, CH(generic_args, i), depth + 1);
		}
		PC(p, '>');
	}
	return NULL;
}

static Node *print_node_sil_box_layout(NodePrinter *p, Node *node, unsigned depth) {
	PC(p, '{');
	for (size_t i = 0; i < NCH(node); ++i) {
		if (i > 0) {
			PC(p, ',');
		}
		PC(p, ' ');
		print(p, CH(node, i), depth + 1);
	}
	P(p, " }");
	return NULL;
}

static Node *print_node_extended_existential_type_shape(NodePrinter *p, Node *node, unsigned depth) {
	// Printing the requirement signature is pretty useless if we
	// don't print `where` clauses.
	bool saved_display_where_clauses = p->options.display_where_clauses;
	p->options.display_where_clauses = true;

	Node *gen_sig = NULL, *type = NULL;
	if (NCH(node) == 2) {
		gen_sig = CH(node, 1);
		type = CH(node, 2);
	} else {
		type = CH(node, 1);
	}
	P(p, "existential shape for ");
	if (gen_sig) {
		print(p, gen_sig, depth + 1);
		P(p, " ");
	}
	P(p, "any ");
	print(p, type, depth + 1);
	p->options.display_where_clauses = saved_display_where_clauses;
	return NULL;
}

static Node *print_node_symbolic_extended_existential_type(NodePrinter *p, Node *node, unsigned depth) {
	Node *shape = CH(node, 0);
	bool is_unique = K(shape) == NK_UniqueExtendedExistentialTypeShapeSymbolicReference;
	P(p, "symbolic existential type (");
	P(p, is_unique ? "" : "non-");
	P(p, "unique) 0x");
	swift_strbuf_append_hex(&p->out, IDX(shape));
	P(p, " <");
	print(p, CH(node, 1), depth + 1);
	if (NCH(node) > 2) {
		P(p, ", ");
		print(p, CH(node, 2), depth + 1);
	}
	P(p, ">");
	return NULL;
}

char *swift_node_to_string(SwiftNode *root, const SwiftDemangleOptions *options) {
	return swift_node_to_string_at_depth(root, options, 0);
}

char *swift_node_to_string_at_depth(SwiftNode *root, const SwiftDemangleOptions *options, unsigned depth) {
	NodePrinter p;
	char *result;
	if (!root) {
		return NULL;
	}
	memset(&p, 0, sizeof(p));
	swift_strbuf_init(&p.out);
	p.options = options ? *options : swift_demangle_options_default();
	p.is_valid = true;
	print(&p, root, depth);
	if (!p.is_valid || p.out.oom || p.out.len == 0) {
		swift_strbuf_fini(&p.out);
		return NULL;
	}
	result = swift_strbuf_detach(&p.out);
	return result;
}
