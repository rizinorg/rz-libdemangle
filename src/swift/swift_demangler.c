// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "swift_demangler.h"
#include <limits.h>
#include <stdlib.h>
#include <string.h>

/* Max repeat count of substitution merging */
#define MAX_REPEAT_COUNT 2048
/* MAX_SPECIALIZATION_PASS */
#define MAX_SPECIALIZATION_PASS 10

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

/* Directness */
#define DIRECTNESS_DIRECT   0u
#define DIRECTNESS_INDIRECT 1u

typedef SwiftDemangler Dem;
typedef SwiftNode Node;
typedef bool (*KindPredicate)(SwiftNodeKind kind);

/* ------------------------------------------------------------------------ */
/* Node kind classification                                                 */
/* ------------------------------------------------------------------------ */

static bool is_decl_name(SwiftNodeKind kind) {
	switch (kind) {
	case NK_Identifier:
	case NK_LocalDeclName:
	case NK_PrivateDeclName:
	case NK_RelatedEntityDeclName:
	case NK_PrefixOperator:
	case NK_PostfixOperator:
	case NK_InfixOperator:
	case NK_TypeSymbolicReference:
	case NK_ProtocolSymbolicReference:
	case NK_ObjectiveCProtocolSymbolicReference:
		return true;
	default:
		return false;
	}
}

static bool is_any_generic(SwiftNodeKind kind) {
	switch (kind) {
	case NK_Structure:
	case NK_Class:
	case NK_Enum:
	case NK_Protocol:
	case NK_ProtocolSymbolicReference:
	case NK_ObjectiveCProtocolSymbolicReference:
	case NK_OtherNominalType:
	case NK_TypeAlias:
	case NK_TypeSymbolicReference:
	case NK_BuiltinTupleType:
		return true;
	default:
		return false;
	}
}

static bool is_entity(SwiftNodeKind kind) {
	// Also accepts some kind which are not entities.
	if (kind == NK_Type) {
		return true;
	}
	return swift_is_context(kind);
}

static bool is_requirement(SwiftNodeKind kind) {
	switch (kind) {
	case NK_DependentGenericParamPackMarker:
	case NK_DependentGenericParamValueMarker:
	case NK_DependentGenericSameTypeRequirement:
	case NK_DependentGenericSameShapeRequirement:
	case NK_DependentGenericLayoutRequirement:
	case NK_DependentGenericConformanceRequirement:
	case NK_DependentGenericInverseConformanceRequirement:
		return true;
	default:
		return false;
	}
}

static bool is_function_isolation(SwiftNodeKind kind) {
	return kind == NK_GlobalActorFunctionType ||
		kind == NK_IsolatedAnyFunctionType ||
		kind == NK_NonIsolatedCallerFunctionType;
}

static bool is_throws_annotation(SwiftNodeKind kind) {
	return kind == NK_ThrowsAnnotation || kind == NK_TypedThrowsAnnotation;
}

static bool is_any_protocol_conformance(SwiftNodeKind kind) {
	switch (kind) {
	case NK_ConcreteProtocolConformance:
	case NK_PackProtocolConformance:
	case NK_DependentProtocolConformanceRoot:
	case NK_DependentProtocolConformanceInherited:
	case NK_DependentProtocolConformanceAssociated:
		return true;
	default:
		return false;
	}
}

static bool is_dependent_protocol_conformance(SwiftNodeKind kind) {
	switch (kind) {
	case NK_DependentProtocolConformanceRoot:
	case NK_DependentProtocolConformanceInherited:
	case NK_DependentProtocolConformanceAssociated:
		return true;
	default:
		return false;
	}
}

static bool is_protocol_node(const Node *node) {
	while (node && node->kind == NK_Type) {
		node = swift_node_child(node, 0);
	}
	if (!node) {
		return false;
	}
	switch (node->kind) {
	case NK_Protocol:
	case NK_ProtocolSymbolicReference:
	case NK_ObjectiveCProtocolSymbolicReference:
		return true;
	default:
		return false;
	}
}

static bool node_consumes_generic_args(const Node *node) {
	switch (node->kind) {
	case NK_Variable:
	case NK_Subscript:
	case NK_ImplicitClosure:
	case NK_ExplicitClosure:
	case NK_DefaultArgumentInitializer:
	case NK_Initializer:
	case NK_PropertyWrapperBackingInitializer:
	case NK_PropertyWrapperInitFromProjectedValue:
	case NK_Static:
		return false;
	default:
		return true;
	}
}

/* ------------------------------------------------------------------------ */
/* Public utility functions                                                 */
/* ------------------------------------------------------------------------ */

size_t swift_get_mangling_prefix_length(SwiftStr mangled_name) {
	static const char *prefixes[] = {
		/*Swift 4*/ "_T0",
		/*Swift 4.x*/ "$S",
		"_$S",
		/*Swift 5+*/ "$s",
		"_$s",
		/*Swift 5+ Embedded Swift*/ "$e",
		"_$e",
		/*Swift 5+ for filenames*/ "@__swiftmacro_",
	};
	if (!mangled_name.len) {
		return 0;
	}
	for (size_t i = 0; i < RZ_ARRAY_SIZE(prefixes); i++) {
		if (swift_str_starts_with(mangled_name, prefixes[i])) {
			return strlen(prefixes[i]);
		}
	}
	return 0;
}

bool swift_is_mangled_name(SwiftStr mangled_name) {
	return swift_get_mangling_prefix_length(mangled_name) != 0;
}

bool swift_is_old_function_type_mangling(SwiftStr mangled_name) {
	return swift_str_starts_with(mangled_name, "_T");
}

bool swift_is_swift_symbol(SwiftStr mangled_name) {
	if (swift_is_old_function_type_mangling(mangled_name)) {
		return true;
	}
	return swift_get_mangling_prefix_length(mangled_name) != 0;
}

/* ------------------------------------------------------------------------ */
/* Demangler basic helpers                                                  */
/* ------------------------------------------------------------------------ */

#define ARENA(d) (&(d)->arena)

static inline Node *create_node(Dem *d, SwiftNodeKind kind) {
	return swift_node_new(ARENA(d), kind);
}

static inline Node *create_node_index(Dem *d, SwiftNodeKind kind, uint64_t index) {
	return swift_node_new_index(ARENA(d), kind, index);
}

static inline Node *create_node_text(Dem *d, SwiftNodeKind kind, SwiftStr text) {
	return swift_node_new_text(ARENA(d), kind, text);
}

static inline Node *create_node_cstr(Dem *d, SwiftNodeKind kind, const char *text) {
	return swift_node_new_cstr(ARENA(d), kind, text);
}

static inline Node *create_node_vec(Dem *d, SwiftNodeKind kind, const SwiftCharVec *text) {
	return swift_node_new_text(ARENA(d), kind, swift_char_vec_str(text));
}

/* Adds a child (aborts on NULL child) */
static inline void node_add(Dem *d, Node *parent, Node *child) {
	swift_node_add_child(parent, child, ARENA(d));
}

static inline bool next_if_str(Dem *d, const char *str) {
	size_t len = strlen(str);
	if (d->pos > d->text.len || d->text.len - d->pos < len || memcmp(d->text.ptr + d->pos, str, len)) {
		return false;
	}
	d->pos += len;
	return true;
}

static inline char peek_char(Dem *d) {
	if (d->pos >= d->text.len) {
		return 0;
	}
	return d->text.ptr[d->pos];
}

static inline char next_char(Dem *d) {
	if (d->pos >= d->text.len) {
		return 0;
	}
	return d->text.ptr[d->pos++];
}

static inline bool next_if(Dem *d, char c) {
	if (peek_char(d) != c) {
		return false;
	}
	d->pos++;
	return true;
}

static inline void push_back(Dem *d) {
	if (d->pos > 0) {
		d->pos--;
	}
}

static inline SwiftStr consume_all(Dem *d) {
	SwiftStr str = swift_str_drop_front(d->text, d->pos);
	d->pos = d->text.len;
	return str;
}

static inline void push_node(Dem *d, Node *node) {
	swift_node_vec_push(&d->node_stack, ARENA(d), node);
}

static inline Node *pop_node(Dem *d) {
	return swift_node_vec_pop(&d->node_stack);
}

static inline Node *pop_node_kind(Dem *d, SwiftNodeKind kind) {
	if (!d->node_stack.len) {
		return NULL;
	}
	if (d->node_stack.items[d->node_stack.len - 1]->kind != kind) {
		return NULL;
	}
	return pop_node(d);
}

static inline Node *pop_node_pred(Dem *d, KindPredicate pred) {
	if (!d->node_stack.len) {
		return NULL;
	}
	if (!pred(d->node_stack.items[d->node_stack.len - 1]->kind)) {
		return NULL;
	}
	return pop_node(d);
}

static inline void add_substitution(Dem *d, Node *node) {
	if (node) {
		swift_node_vec_push(&d->substitutions, ARENA(d), node);
	}
}

/* Adds a child: NULL safe version */
static Node *add_child(Dem *d, Node *parent, Node *child) {
	if (!parent || !child) {
		return NULL;
	}
	node_add(d, parent, child);
	return parent;
}

static Node *create_with_child(Dem *d, SwiftNodeKind kind, Node *child) {
	if (!child) {
		return NULL;
	}
	Node *node = create_node(d, kind);
	node_add(d, node, child);
	return node;
}

static Node *create_type(Dem *d, Node *child) {
	return create_with_child(d, NK_Type, child);
}

static Node *create_with_children2(Dem *d, SwiftNodeKind kind, Node *c1, Node *c2) {
	if (!c1 || !c2) {
		return NULL;
	}
	Node *node = create_node(d, kind);
	node_add(d, node, c1);
	node_add(d, node, c2);
	return node;
}

static Node *create_with_children3(Dem *d, SwiftNodeKind kind, Node *c1, Node *c2, Node *c3) {
	if (!c1 || !c2 || !c3) {
		return NULL;
	}
	Node *node = create_node(d, kind);
	node_add(d, node, c1);
	node_add(d, node, c2);
	node_add(d, node, c3);
	return node;
}

static Node *create_with_children4(Dem *d, SwiftNodeKind kind, Node *c1, Node *c2, Node *c3, Node *c4) {
	if (!c1 || !c2 || !c3 || !c4) {
		return NULL;
	}
	Node *node = create_node(d, kind);
	node_add(d, node, c1);
	node_add(d, node, c2);
	node_add(d, node, c3);
	node_add(d, node, c4);
	return node;
}

static Node *create_with_popped_type(Dem *d, SwiftNodeKind kind) {
	return create_with_child(d, kind, pop_node_kind(d, NK_Type));
}

static Node *change_kind(Dem *d, Node *node, SwiftNodeKind new_kind) {
	Node *new_node;
	if (!node) {
		return NULL;
	}
	if (swift_node_has_text(node)) {
		new_node = create_node_text(d, new_kind, node->text);
	} else if (swift_node_has_index(node)) {
		new_node = create_node_index(d, new_kind, node->index);
	} else {
		new_node = create_node(d, new_kind);
	}
	for (size_t i = 0; i < node->num_children; i++) {
		node_add(d, new_node, node->children[i]);
	}
	return new_node;
}

/* ------------------------------------------------------------------------ */
/* Forward declarations                                                     */
/* ------------------------------------------------------------------------ */

static bool parse_and_push_nodes(Dem *d);
static Node *demangle_operator(Dem *d);
static int demangle_natural(Dem *d);
static int demangle_index(Dem *d);
static Node *demangle_index_as_node(Dem *d);
static Node *demangle_dependent_conformance_index(Dem *d);
static Node *demangle_identifier(Dem *d);
static Node *demangle_operator_identifier(Dem *d);
static bool demangle_bridged_method_params(Dem *d, SwiftCharVec *out);
static Node *demangle_multi_substitutions(Dem *d);
static Node *push_multi_substitutions(Dem *d, int repeat_count, size_t subst_idx);
static Node *create_swift_type(Dem *d, SwiftNodeKind type_kind, const char *name);
static Node *demangle_standard_substitution(Dem *d);
static Node *create_standard_substitution(Dem *d, char subst, bool second_level);
static Node *demangle_local_identifier(Dem *d);
static Node *pop_module(Dem *d);
static Node *pop_context(Dem *d);
static Node *pop_type_and_get_child(Dem *d);
static Node *pop_type_and_get_any_generic(Dem *d);
static Node *demangle_builtin_type(Dem *d);
static Node *demangle_any_generic_type(Dem *d, SwiftNodeKind kind);
static Node *demangle_extension_context(Dem *d);
static Node *demangle_plain_function(Dem *d);
static Node *pop_function_type(Dem *d, SwiftNodeKind kind, bool has_clang_type);
static Node *pop_function_params(Dem *d, SwiftNodeKind kind);
static Node *pop_function_param_labels(Dem *d, Node *type);
static Node *pop_tuple(Dem *d);
static Node *pop_type_list(Dem *d);
static Node *pop_pack(Dem *d);
static Node *pop_sil_pack(Dem *d);
static Node *pop_protocol(Dem *d);
static Node *demangle_bound_generic_type(Dem *d);
static Node *demangle_bound_generic_args(Dem *d, Node *nominal, const SwiftNodeVec *type_lists, size_t type_list_idx, unsigned depth);
static Node *pop_any_protocol_conformance_list(Dem *d);
static Node *pop_retroactive_conformances(Dem *d);
static Node *demangle_retroactive_conformance(Dem *d);
static Node *demangle_impl_param_convention(Dem *d, SwiftNodeKind conv_kind);
static Node *demangle_impl_result_convention(Dem *d, SwiftNodeKind conv_kind);
static Node *demangle_impl_parameter_sending(Dem *d);
static Node *demangle_impl_parameter_result_differentiability(Dem *d);
static Node *demangle_impl_function_type(Dem *d);
static Node *demangle_clang_type(Dem *d);
static Node *demangle_metatype(Dem *d);
static Node *demangle_private_context_descriptor(Dem *d);
static Node *demangle_archetype(Dem *d);
static Node *demangle_associated_type_simple(Dem *d, Node *generic_param_idx);
static Node *demangle_associated_type_compound(Dem *d, Node *generic_param_idx);
static Node *demangle_extended_existential_shape(Dem *d, char kind);
static Node *demangle_symbolic_extended_existential_type(Dem *d);
static Node *pop_assoc_type_name(Dem *d);
static Node *pop_assoc_type_path(Dem *d);
static Node *get_dependent_generic_param_type(Dem *d, int depth, int index);
static Node *demangle_generic_param_index(Dem *d);
static Node *pop_protocol_conformance(Dem *d);
static Node *demangle_retroactive_protocol_conformance_ref(Dem *d);
static Node *pop_any_protocol_conformance(Dem *d);
static Node *demangle_concrete_protocol_conformance(Dem *d);
static Node *demangle_pack_protocol_conformance(Dem *d);
static Node *pop_dependent_protocol_conformance(Dem *d);
static Node *demangle_dependent_protocol_conformance_root(Dem *d);
static Node *demangle_dependent_protocol_conformance_inherited(Dem *d);
static Node *pop_dependent_associated_conformance(Dem *d);
static Node *demangle_dependent_protocol_conformance_associated(Dem *d);
static Node *demangle_thunk_or_specialization(Dem *d);
static Node *demangle_generic_specialization(Dem *d, SwiftNodeKind spec_kind, Node *dropped_arguments);
static Node *demangle_generic_specialization_with_dropped_arguments(Dem *d);
static Node *demangle_function_specialization(Dem *d);
static Node *demangle_func_spec_param(Dem *d, SwiftNodeKind kind);
static Node *add_func_spec_param_number(Dem *d, Node *param, unsigned kind);
static Node *demangle_spec_attributes(Dem *d, SwiftNodeKind spec_kind);
static Node *demangle_witness(Dem *d);
static Node *demangle_special_type(Dem *d);
static Node *demangle_metatype_representation(Dem *d);
static Node *demangle_accessor(Dem *d, Node *child_node);
static Node *demangle_function_entity(Dem *d);
static Node *demangle_entity(Dem *d, SwiftNodeKind kind);
static Node *demangle_variable(Dem *d);
static Node *demangle_subscript(Dem *d);
static Node *demangle_protocol_list(Dem *d);
static Node *demangle_protocol_list_type(Dem *d);
static Node *demangle_generic_signature(Dem *d, bool has_param_counts);
static Node *demangle_generic_requirement(Dem *d);
static Node *demangle_generic_type(Dem *d);
static Node *demangle_value_witness(Dem *d);
static Node *demangle_macro_expansion(Dem *d);
static Node *demangle_type_mangling(Dem *d);
static Node *demangle_symbolic_reference(Dem *d, unsigned char raw_kind);
static Node *demangle_type_annotation(Dem *d);
static Node *demangle_auto_diff_function_or_simple_thunk(Dem *d, SwiftNodeKind node_kind);
static Node *demangle_auto_diff_function_kind(Dem *d);
static Node *demangle_auto_diff_subset_parameters_thunk(Dem *d);
static Node *demangle_auto_diff_self_reordering_reabstraction_thunk(Dem *d);
static Node *demangle_differentiability_witness(Dem *d);
static Node *demangle_index_subset(Dem *d);
static Node *demangle_differentiable_function_type(Dem *d);
static Node *demangle_constrained_existential_requirement_list(Dem *d);
static bool demangle_bound_generics(Dem *d, SwiftNodeVec *type_list_list, Node **retroactive_conformances);
static Node *demangle_integer_type(Dem *d);

/* ------------------------------------------------------------------------ */
/* Demangler entry points                                                   */
/* ------------------------------------------------------------------------ */

void swift_demangler_init(SwiftDemangler *dem) {
	memset(dem, 0, sizeof(*dem));
	swift_arena_init(&dem->arena);
}

void swift_demangler_fini(SwiftDemangler *dem) {
	swift_arena_fini(&dem->arena);
	memset(dem, 0, sizeof(*dem));
}

typedef struct demangle_state_s {
	SwiftNodeVec node_stack;
	SwiftNodeVec substitutions;
	size_t num_words;
	SwiftStr text;
	size_t pos;
	bool failed;
} DemangleState;

/* DemangleInitRAII: saves the state and resets the demangler for a new job */
static void demangle_state_push(Dem *d, DemangleState *state, SwiftStr mangled_name) {
	state->node_stack = d->node_stack;
	state->substitutions = d->substitutions;
	state->num_words = d->num_words;
	state->text = d->text;
	state->pos = d->pos;
	state->failed = d->arena.failed;
	d->arena.failed = false;
	swift_node_vec_init(&d->node_stack, ARENA(d), 16);
	swift_node_vec_init(&d->substitutions, ARENA(d), 16);
	d->num_words = 0;
	d->text = mangled_name;
	d->pos = 0;
}

static void demangle_state_pop(Dem *d, const DemangleState *state) {
	d->node_stack = state->node_stack;
	d->substitutions = state->substitutions;
	d->num_words = state->num_words;
	d->text = state->text;
	d->pos = state->pos;
	d->arena.failed = state->failed;
}

static Node *demangle_symbol_impl(Dem *d, SwiftStr mangled_name) {
	size_t prefix_length;
	Node *top_level, *suffix, *parent, *func_attr;

	// Demangle old-style class and protocol names, which are still used in the
	// ObjC metadata.
	if (next_if_str(d, "_Tt")) {
		return swift_demangle_old_symbol_as_node(d->text, ARENA(d));
	}

	prefix_length = swift_get_mangling_prefix_length(mangled_name);
	if (prefix_length == 0) {
		return NULL;
	}

	if (swift_str_starts_with(mangled_name, "$e")) {
		d->flavor = SWIFT_MANGLING_FLAVOR_EMBEDDED;
	}

	d->is_old_function_type_mangling = swift_is_old_function_type_mangling(mangled_name);
	d->pos += prefix_length;

	if (!parse_and_push_nodes(d)) {
		return NULL;
	}

	top_level = create_node(d, NK_Global);
	suffix = pop_node_kind(d, NK_Suffix);

	parent = top_level;
	while ((func_attr = pop_node_pred(d, swift_is_function_attr))) {
		node_add(d, parent, func_attr);
		if (func_attr->kind == NK_PartialApplyForwarder ||
			func_attr->kind == NK_PartialApplyObjCForwarder) {
			parent = func_attr;
		}
	}
	for (size_t i = 0; i < d->node_stack.len; i++) {
		Node *nd = d->node_stack.items[i];
		if (nd->kind == NK_Type) {
			node_add(d, parent, swift_node_first_child(nd));
		} else {
			node_add(d, parent, nd);
		}
	}
	if (suffix) {
		node_add(d, top_level, suffix);
	}
	if (top_level->num_children == 0) {
		return NULL;
	}
	return top_level;
}

SwiftNode *swift_demangler_demangle_symbol(SwiftDemangler *dem, SwiftStr mangled_name) {
	DemangleState state;
	Node *result;

	demangle_state_push(dem, &state, mangled_name);
	result = demangle_symbol_impl(dem, mangled_name);
	if (dem->arena.failed) {
		result = NULL;
	}
	demangle_state_pop(dem, &state);
	return result;
}

static Node *demangle_type_impl(Dem *d) {
	Node *result;
	if (!parse_and_push_nodes(d)) {
		return NULL;
	}
	result = pop_node(d);
	// The result is only valid if it was the only node on the stack.
	if (pop_node(d)) {
		return NULL;
	}
	return result;
}

SwiftNode *swift_demangler_demangle_type(SwiftDemangler *dem, SwiftStr mangled_name) {
	DemangleState state;
	Node *result;

	demangle_state_push(dem, &state, mangled_name);
	result = demangle_type_impl(dem);
	if (dem->arena.failed) {
		result = NULL;
	}
	demangle_state_pop(dem, &state);
	return result;
}

static bool parse_and_push_nodes(Dem *d) {
	size_t text_size = d->text.len;
	while (d->pos < text_size) {
		// Programs may look up a type by NUL-terminated name with an excessive
		// length. Keep them working by returning success if we encounter a NUL in
		// the middle of the string where an operator is expected.
		if (peek_char(d) == '\0') {
			return true;
		}
		Node *node = demangle_operator(d);
		if (!node || ARENA(d)->failed) {
			return false;
		}
		push_node(d, node);
	}
	return true;
}

/* ------------------------------------------------------------------------ */
/* Opaque return types                                                      */
/* ------------------------------------------------------------------------ */

/*
 * Associate any OpaqueReturnType nodes with the declaration whose opaque
 * return type they refer back to.
 * The OpaqueReturnTypeParent node text is never printed, so the parent
 * node gets an empty text.
 */
static void set_parent_for_opaque_return_type_nodes_impl(Dem *d, Node *root) {
	// Iterative depth first walk (with an explicit stack in the arena) since
	// the tree depth is controlled by the input.
	SwiftNodeVec todo;
	swift_node_vec_init(&todo, ARENA(d), 16);
	swift_node_vec_push(&todo, ARENA(d), root);
	while (todo.len && !ARENA(d)->failed) {
		Node *visited = swift_node_vec_pop(&todo);
		if (!visited) {
			continue;
		}
		if (visited->kind == NK_OpaqueReturnType) {
			// If this node is not already parented, parent it.
			if (swift_node_has_children(visited) &&
				swift_node_last_child(visited)->kind == NK_OpaqueReturnTypeParent) {
				continue;
			}
			node_add(d, visited, create_node_cstr(d, NK_OpaqueReturnTypeParent, ""));
			continue;
		}

		// If this node is one that may in turn define its own opaque return type,
		// stop recursion, since any opaque return type nodes underneath would refer
		// to the nested declaration rather than the one we're looking at.
		if (visited->kind == NK_Function ||
			visited->kind == NK_Variable ||
			visited->kind == NK_Subscript) {
			continue;
		}

		// Push in reverse order to visit the children in their original order.
		for (size_t i = visited->num_children; i-- > 0;) {
			swift_node_vec_push(&todo, ARENA(d), visited->children[i]);
		}
	}
}

static Node *set_parent_for_opaque_return_type_nodes(Dem *d, Node *parent, Node *visited) {
	if (!parent || !visited) {
		return NULL;
	}
	set_parent_for_opaque_return_type_nodes_impl(d, visited);
	return parent;
}

/* ------------------------------------------------------------------------ */
/* Demangler                                                                */
/* ------------------------------------------------------------------------ */

static Node *demangle_type_mangling(Dem *d) {
	Node *type = pop_node_kind(d, NK_Type);
	Node *label_list = pop_function_param_labels(d, type);
	Node *type_mangling = create_node(d, NK_TypeMangling);

	add_child(d, type_mangling, label_list);
	type_mangling = add_child(d, type_mangling, type);
	return type_mangling;
}

static Node *demangle_symbolic_reference(Dem *d, unsigned char raw_kind) {
	// The symbolic reference is a 4-byte machine integer encoded in the following
	// four bytes.
	if (d->pos + 4 > d->text.len) {
		return NULL;
	}
	d->pos += 4;

	switch (raw_kind) {
	case 0x01: /* Context, direct */
	case 0x02: /* Context, indirect */
	case 0x09: /* AccessorFunctionReference */
	case 0x0a: /* UniqueExtendedExistentialTypeShape */
	case 0x0b: /* NonUniqueExtendedExistentialTypeShape */
	case 0x0c: /* ObjectiveCProtocol */
		break;
	default:
		// These are all currently reserved but unused.
		return NULL;
	}

	// There is no symbolic reference resolver, thus refuse to demangle further.
	return NULL;
}

static Node *demangle_type_annotation(Dem *d) {
	switch (next_char(d)) {
	case 'a':
		return create_node(d, NK_AsyncAnnotation);
	case 'A':
		return create_node(d, NK_IsolatedAnyFunctionType);
	case 'b':
		return create_node(d, NK_ConcurrentFunctionType);
	case 'c':
		return create_with_child(d, NK_GlobalActorFunctionType, pop_type_and_get_child(d));
	case 'C':
		return create_node(d, NK_NonIsolatedCallerFunctionType);
	case 'i':
		return create_type(d, create_with_child(d, NK_Isolated, pop_type_and_get_child(d)));
	case 'j':
		return demangle_differentiable_function_type(d);
	case 'k':
		return create_type(d, create_with_child(d, NK_NoDerivative, pop_type_and_get_child(d)));
	case 'K':
		if (!d->node_stack.len || d->node_stack.items[d->node_stack.len - 1]->kind != NK_Type) {
			// Legacy (pre Swift 5.5 release) async annotation: a bare 'Y'
			// followed by the throws annotation ('K'), i.e. "YKF".
			push_back(d);
			return create_node(d, NK_AsyncAnnotation);
		}
		return create_with_child(d, NK_TypedThrowsAnnotation, pop_type_and_get_child(d));
	case 'F':
		// Legacy (pre Swift 5.5 release) async annotation: a bare 'Y'
		// directly followed by the function type ('F'), i.e. "YF".
		push_back(d);
		return create_node(d, NK_AsyncAnnotation);
	case 't':
		return create_type(d, create_with_child(d, NK_CompileTimeLiteral, pop_type_and_get_child(d)));
	case 'g':
		return create_type(d, create_with_child(d, NK_ConstValue, pop_type_and_get_child(d)));
	case 'T':
		return create_node(d, NK_SendingResultFunctionType);
	case 'u':
		return create_type(d, create_with_child(d, NK_Sending, pop_type_and_get_child(d)));
	default:
		return NULL;
	}
}

static Node *demangle_operator(Dem *d) {
	unsigned char c;
recur:
	c = (unsigned char)next_char(d);
	switch (c) {
	case 0xFF:
		// A 0xFF byte is used as alignment padding for symbolic references
		// when the platform toolchain has alignment restrictions for the
		// relocations that form the reference value. It can be skipped.
		goto recur;
	case 1:
	case 2:
	case 3:
	case 4:
	case 5:
	case 6:
	case 7:
	case 8:
	case 9:
	case 0xA:
	case 0xB:
	case 0xC:
		return demangle_symbolic_reference(d, c);
	case 'A': return demangle_multi_substitutions(d);
	case 'B': return demangle_builtin_type(d);
	case 'C': return demangle_any_generic_type(d, NK_Class);
	case 'D': return demangle_type_mangling(d);
	case 'E': return demangle_extension_context(d);
	case 'F': return demangle_plain_function(d);
	case 'G': return demangle_bound_generic_type(d);
	case 'H':
		switch (next_char(d)) {
		case 'A': return demangle_dependent_protocol_conformance_associated(d);
		case 'C': return demangle_concrete_protocol_conformance(d);
		case 'D': return demangle_dependent_protocol_conformance_root(d);
		case 'I': return demangle_dependent_protocol_conformance_inherited(d);
		case 'P':
			return create_with_child(d, NK_ProtocolConformanceRefInTypeModule, pop_protocol(d));
		case 'p':
			return create_with_child(d, NK_ProtocolConformanceRefInProtocolModule, pop_protocol(d));
		case 'X': return demangle_pack_protocol_conformance(d);

		// Runtime records (type/protocol/conformance/function)
		case 'c':
			return create_with_child(d, NK_ProtocolConformanceDescriptorRecord, pop_protocol_conformance(d));
		case 'n':
			return create_with_popped_type(d, NK_NominalTypeDescriptorRecord);
		case 'o':
			return create_with_child(d, NK_OpaqueTypeDescriptorRecord, pop_node(d));
		case 'r':
			return create_with_child(d, NK_ProtocolDescriptorRecord, pop_protocol(d));
		case 'F':
			return create_node(d, NK_AccessibleFunctionRecord);
		default:
			push_back(d);
			push_back(d);
			return demangle_identifier(d);
		}
	case 'I': return demangle_impl_function_type(d);
	case 'K': return create_node(d, NK_ThrowsAnnotation);
	case 'L': return demangle_local_identifier(d);
	case 'M': return demangle_metatype(d);
	case 'N': return create_with_child(d, NK_TypeMetadata, pop_node_kind(d, NK_Type));
	case 'O': return demangle_any_generic_type(d, NK_Enum);
	case 'P': return demangle_any_generic_type(d, NK_Protocol);
	case 'Q': return demangle_archetype(d);
	case 'R': return demangle_generic_requirement(d);
	case 'S': return demangle_standard_substitution(d);
	case 'T': return demangle_thunk_or_specialization(d);
	case 'V': return demangle_any_generic_type(d, NK_Structure);
	case 'W': return demangle_witness(d);
	case 'X': return demangle_special_type(d);
	case 'Y': return demangle_type_annotation(d);
	case 'Z': return create_with_child(d, NK_Static, pop_node_pred(d, is_entity));
	case 'a': return demangle_any_generic_type(d, NK_TypeAlias);
	case 'c': return pop_function_type(d, NK_FunctionType, false);
	case 'd': return create_node(d, NK_VariadicMarker);
	case 'f': return demangle_function_entity(d);
	case 'g': return demangle_retroactive_conformance(d);
	case 'h': return create_type(d, create_with_child(d, NK_Shared, pop_type_and_get_child(d)));
	case 'i': return demangle_subscript(d);
	case 'l': return demangle_generic_signature(d, /*has_param_counts*/ false);
	case 'm': return create_type(d, create_with_child(d, NK_Metatype, pop_node_kind(d, NK_Type)));
	case 'n': return create_type(d, create_with_child(d, NK_Owned, pop_type_and_get_child(d)));
	case 'o': return demangle_operator_identifier(d);
	case 'p': return demangle_protocol_list_type(d);
	case 'q': return create_type(d, demangle_generic_param_index(d));
	case 'r': return demangle_generic_signature(d, /*has_param_counts*/ true);
	case 's': return create_node_cstr(d, NK_Module, SWIFT_STDLIB_NAME);
	case 't': return pop_tuple(d);
	case 'u': return demangle_generic_type(d);
	case 'v': return demangle_variable(d);
	case 'w': return demangle_value_witness(d);
	case 'x': return create_type(d, get_dependent_generic_param_type(d, 0, 0));
	case 'y': return create_node(d, NK_EmptyList);
	case 'z': return create_type(d, create_with_child(d, NK_InOut, pop_type_and_get_child(d)));
	case '_': return create_node(d, NK_FirstElementMarker);
	case '.':
		// IRGen still uses '.<n>' to disambiguate partial apply thunks and
		// outlined copy functions. We treat such a suffix as "unmangled suffix".
		push_back(d);
		return create_node_text(d, NK_Suffix, consume_all(d));
	case '$': return demangle_integer_type(d);
	default:
		push_back(d);
		return demangle_identifier(d);
	}
}

/*
 * Returns the natural number at the current position or -1000 on error.
 * The arithmetic uses 32 bit signed integer semantics.
 */
static int demangle_natural(Dem *d) {
	int32_t num = 0;
	if (!swift_is_digit(peek_char(d))) {
		return -1000;
	}
	for (;;) {
		char c = peek_char(d);
		if (!swift_is_digit(c)) {
			return num;
		}
		int32_t new_num = (int32_t)(uint32_t)((uint32_t)num * 10u + (uint32_t)(c - '0'));
		if (new_num < num) {
			return -1000;
		}
		num = new_num;
		next_char(d);
	}
}

static int demangle_index(Dem *d) {
	if (next_if(d, '_')) {
		return 0;
	}
	int num = demangle_natural(d);
	if (num >= 0 && next_if(d, '_')) {
		return num + 1;
	}
	return -1000;
}

static Node *demangle_index_as_node(Dem *d) {
	int idx = demangle_index(d);
	if (idx >= 0) {
		return create_node_index(d, NK_Number, (uint64_t)idx);
	}
	return NULL;
}

static Node *demangle_multi_substitutions(Dem *d) {
	int repeat_count = -1;
	for (;;) {
		char c = next_char(d);
		if (c == 0) {
			// End of text.
			return NULL;
		}
		if (swift_is_lower_letter(c)) {
			// It's a substitution with an index < 26.
			Node *nd = push_multi_substitutions(d, repeat_count, (size_t)(c - 'a'));
			if (!nd) {
				return NULL;
			}
			push_node(d, nd);
			repeat_count = -1;
			// A lowercase letter indicates that there are more substitutions to
			// follow.
			continue;
		}
		if (swift_is_upper_letter(c)) {
			// The last substitution.
			return push_multi_substitutions(d, repeat_count, (size_t)(c - 'A'));
		}
		if (c == '_') {
			// The previously demangled number is actually not a repeat count but
			// the large (> 26) index of a substitution. Because it's an index we
			// have to add 27 and not 26.
			unsigned idx = (unsigned)repeat_count + 27u;
			if (idx >= d->substitutions.len) {
				return NULL;
			}
			return d->substitutions.items[idx];
		}
		push_back(d);
		// Not a letter? Then it can only be a natural number which might be the
		// repeat count or a large (> 26) substitution index.
		repeat_count = demangle_natural(d);
		if (repeat_count < 0) {
			return NULL;
		}
	}
}

static Node *push_multi_substitutions(Dem *d, int repeat_count, size_t subst_idx) {
	if (subst_idx >= d->substitutions.len) {
		return NULL;
	}
	if (repeat_count > MAX_REPEAT_COUNT) {
		return NULL;
	}
	Node *nd = d->substitutions.items[subst_idx];
	while (repeat_count-- > 1) {
		push_node(d, nd);
	}
	return nd;
}

static Node *create_swift_type(Dem *d, SwiftNodeKind type_kind, const char *name) {
	return create_type(d, create_with_children2(d, type_kind, create_node_cstr(d, NK_Module, SWIFT_STDLIB_NAME), create_node_cstr(d, NK_Identifier, name)));
}

static Node *demangle_standard_substitution(Dem *d) {
	switch (next_char(d)) {
	case 'o':
		return create_node_cstr(d, NK_Module, SWIFT_MANGLING_MODULE_OBJC);
	case 'C':
		return create_node_cstr(d, NK_Module, SWIFT_MANGLING_MODULE_CLANG_IMPORTER);
	case 'g': {
		Node *optional_ty = create_type(d, create_with_children2(d, NK_BoundGenericEnum, create_swift_type(d, NK_Enum, "Optional"), create_with_child(d, NK_TypeList, pop_node_kind(d, NK_Type))));
		add_substitution(d, optional_ty);
		return optional_ty;
	}
	default: {
		push_back(d);
		int repeat_count = demangle_natural(d);
		if (repeat_count > MAX_REPEAT_COUNT) {
			return NULL;
		}
		bool second_level_substitution = next_if(d, 'c');
		Node *nd = create_standard_substitution(d, next_char(d), second_level_substitution);
		if (nd) {
			while (repeat_count-- > 1) {
				push_node(d, nd);
			}
			return nd;
		}
		return NULL;
	}
	}
}

typedef struct standard_type_s {
	SwiftNodeKind kind;
	char mangling;
	const char *name;
} StandardType;

/* Standard types */
static const StandardType standard_types[] = {
	{ NK_Structure, 'A', "AutoreleasingUnsafeMutablePointer" },
	{ NK_Structure, 'a', "Array" },
	{ NK_Structure, 'b', "Bool" },
	{ NK_Structure, 'D', "Dictionary" },
	{ NK_Structure, 'd', "Double" },
	{ NK_Structure, 'f', "Float" },
	{ NK_Structure, 'h', "Set" },
	{ NK_Structure, 'I', "DefaultIndices" },
	{ NK_Structure, 'i', "Int" },
	{ NK_Structure, 'J', "Character" },
	{ NK_Structure, 'N', "ClosedRange" },
	{ NK_Structure, 'n', "Range" },
	{ NK_Structure, 'O', "ObjectIdentifier" },
	{ NK_Structure, 'P', "UnsafePointer" },
	{ NK_Structure, 'p', "UnsafeMutablePointer" },
	{ NK_Structure, 'R', "UnsafeBufferPointer" },
	{ NK_Structure, 'r', "UnsafeMutableBufferPointer" },
	{ NK_Structure, 'S', "String" },
	{ NK_Structure, 's', "Substring" },
	{ NK_Structure, 'u', "UInt" },
	{ NK_Structure, 'V', "UnsafeRawPointer" },
	{ NK_Structure, 'v', "UnsafeMutableRawPointer" },
	{ NK_Structure, 'W', "UnsafeRawBufferPointer" },
	{ NK_Structure, 'w', "UnsafeMutableRawBufferPointer" },
	{ NK_Enum, 'q', "Optional" },
	{ NK_Protocol, 'B', "BinaryFloatingPoint" },
	{ NK_Protocol, 'E', "Encodable" },
	{ NK_Protocol, 'e', "Decodable" },
	{ NK_Protocol, 'F', "FloatingPoint" },
	{ NK_Protocol, 'G', "RandomNumberGenerator" },
	{ NK_Protocol, 'H', "Hashable" },
	{ NK_Protocol, 'j', "Numeric" },
	{ NK_Protocol, 'K', "BidirectionalCollection" },
	{ NK_Protocol, 'k', "RandomAccessCollection" },
	{ NK_Protocol, 'L', "Comparable" },
	{ NK_Protocol, 'l', "Collection" },
	{ NK_Protocol, 'M', "MutableCollection" },
	{ NK_Protocol, 'm', "RangeReplaceableCollection" },
	{ NK_Protocol, 'Q', "Equatable" },
	{ NK_Protocol, 'T', "Sequence" },
	{ NK_Protocol, 't', "IteratorProtocol" },
	{ NK_Protocol, 'U', "UnsignedInteger" },
	{ NK_Protocol, 'X', "RangeExpression" },
	{ NK_Protocol, 'x', "Strideable" },
	{ NK_Protocol, 'Y', "RawRepresentable" },
	{ NK_Protocol, 'y', "StringProtocol" },
	{ NK_Protocol, 'Z', "SignedInteger" },
	{ NK_Protocol, 'z', "BinaryInteger" },
};

/* Standard concurrency types */
static const StandardType standard_types_concurrency[] = {
	{ NK_Protocol, 'A', "Actor" },
	{ NK_Structure, 'C', "CheckedContinuation" },
	{ NK_Structure, 'c', "UnsafeContinuation" },
	{ NK_Structure, 'E', "CancellationError" },
	{ NK_Structure, 'e', "UnownedSerialExecutor" },
	{ NK_Protocol, 'F', "Executor" },
	{ NK_Protocol, 'f', "SerialExecutor" },
	{ NK_Structure, 'G', "TaskGroup" },
	{ NK_Structure, 'g', "ThrowingTaskGroup" },
	{ NK_Protocol, 'h', "TaskExecutor" },
	{ NK_Protocol, 'I', "AsyncIteratorProtocol" },
	{ NK_Protocol, 'i', "AsyncSequence" },
	{ NK_Structure, 'J', "UnownedJob" },
	{ NK_Class, 'M', "MainActor" },
	{ NK_Structure, 'P', "TaskPriority" },
	{ NK_Structure, 'S', "AsyncStream" },
	{ NK_Structure, 's', "AsyncThrowingStream" },
	{ NK_Structure, 'T', "Task" },
	{ NK_Structure, 't', "UnsafeCurrentTask" },
};

static Node *create_standard_substitution(Dem *d, char subst, bool second_level) {
	if (!second_level) {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(standard_types); i++) {
			if (standard_types[i].mangling == subst) {
				return create_swift_type(d, standard_types[i].kind, standard_types[i].name);
			}
		}
	} else {
		for (size_t i = 0; i < RZ_ARRAY_SIZE(standard_types_concurrency); i++) {
			if (standard_types_concurrency[i].mangling == subst) {
				return create_swift_type(d, standard_types_concurrency[i].kind, standard_types_concurrency[i].name);
			}
		}
	}
	return NULL;
}

static Node *demangle_identifier(Dem *d) {
	bool has_word_substs = false;
	bool is_punycoded = false;
	char c = peek_char(d);
	SwiftCharVec identifier = { NULL, 0, 0 };
	if (!swift_is_digit(c)) {
		return NULL;
	}
	if (c == '0') {
		next_char(d);
		if (peek_char(d) == '0') {
			next_char(d);
			is_punycoded = true;
		} else {
			has_word_substs = true;
		}
	}
	do {
		while (has_word_substs && swift_is_letter(peek_char(d))) {
			char ch = next_char(d);
			size_t word_idx;
			if (swift_is_lower_letter(ch)) {
				word_idx = (size_t)(ch - 'a');
			} else {
				word_idx = (size_t)(ch - 'A');
				has_word_substs = false;
			}
			if (word_idx >= d->num_words) {
				return NULL;
			}
			swift_char_vec_append(&identifier, ARENA(d), d->words[word_idx]);
		}
		if (next_if(d, '0')) {
			break;
		}
		int num_chars = demangle_natural(d);
		if (num_chars <= 0) {
			return NULL;
		}
		if (is_punycoded) {
			next_if(d, '_');
		}
		if (d->pos + (size_t)num_chars > d->text.len) {
			return NULL;
		}
		SwiftStr slice = swift_str_n(d->text.ptr + d->pos, (size_t)num_chars);
		if (is_punycoded) {
			if (!swift_punycode_decode_utf8(slice, &identifier, ARENA(d))) {
				return NULL;
			}
		} else {
			swift_char_vec_append(&identifier, ARENA(d), slice);
			size_t word_start_pos = SIZE_MAX;
			for (size_t idx = 0, end = slice.len; idx <= end; idx++) {
				char ch = idx < end ? slice.ptr[idx] : 0;
				if (word_start_pos != SIZE_MAX && swift_is_word_end(ch, slice.ptr[idx - 1])) {
					if (idx - word_start_pos >= 2 && d->num_words < SWIFT_MAX_NUM_WORDS) {
						d->words[d->num_words++] = swift_str_n(slice.ptr + word_start_pos, idx - word_start_pos);
					}
					word_start_pos = SIZE_MAX;
				}
				if (word_start_pos == SIZE_MAX && swift_is_word_start(ch)) {
					word_start_pos = idx;
				}
			}
		}
		d->pos += (size_t)num_chars;
	} while (has_word_substs);

	if (!identifier.len) {
		return NULL;
	}
	Node *ident = create_node_vec(d, NK_Identifier, &identifier);
	add_substitution(d, ident);
	return ident;
}

static Node *demangle_operator_identifier(Dem *d) {
	static const char op_char_table[] = "& @/= >    <*!|+?%-~   ^ .";
	SwiftCharVec op_str = { NULL, 0, 0 };
	Node *ident = pop_node_kind(d, NK_Identifier);
	if (!ident) {
		return NULL;
	}
	for (size_t i = 0; i < ident->text.len; i++) {
		signed char c = (signed char)ident->text.ptr[i];
		if (c < 0) {
			// Pass through Unicode characters.
			swift_char_vec_push(&op_str, ARENA(d), (char)c);
			continue;
		}
		if (!swift_is_lower_letter((char)c)) {
			return NULL;
		}
		char o = op_char_table[c - 'a'];
		if (o == ' ') {
			return NULL;
		}
		swift_char_vec_push(&op_str, ARENA(d), o);
	}
	switch (next_char(d)) {
	case 'i': return create_node_vec(d, NK_InfixOperator, &op_str);
	case 'p': return create_node_vec(d, NK_PrefixOperator, &op_str);
	case 'P': return create_node_vec(d, NK_PostfixOperator, &op_str);
	default: return NULL;
	}
}

static Node *demangle_local_identifier(Dem *d) {
	if (next_if(d, 'L')) {
		Node *discriminator = pop_node_kind(d, NK_Identifier);
		Node *name = pop_node_pred(d, is_decl_name);
		return create_with_children2(d, NK_PrivateDeclName, discriminator, name);
	}
	if (next_if(d, 'l')) {
		Node *discriminator = pop_node_kind(d, NK_Identifier);
		return create_with_child(d, NK_PrivateDeclName, discriminator);
	}
	if ((peek_char(d) >= 'a' && peek_char(d) <= 'j') ||
		(peek_char(d) >= 'A' && peek_char(d) <= 'J')) {
		char related_entity_kind = next_char(d);
		Node *kind_nd = create_node_text(d, NK_Identifier, swift_str_n(&related_entity_kind, 1));
		Node *name = pop_node(d);
		Node *result = create_node(d, NK_RelatedEntityDeclName);
		add_child(d, result, kind_nd);
		return add_child(d, result, name);
	}
	Node *discriminator = demangle_index_as_node(d);
	Node *name = pop_node_pred(d, is_decl_name);
	return create_with_children2(d, NK_LocalDeclName, discriminator, name);
}

static Node *pop_module(Dem *d) {
	Node *ident = pop_node_kind(d, NK_Identifier);
	if (ident) {
		return change_kind(d, ident, NK_Module);
	}
	return pop_node_kind(d, NK_Module);
}

static Node *pop_context(Dem *d) {
	Node *mod = pop_module(d);
	if (mod) {
		return mod;
	}
	Node *ty = pop_node_kind(d, NK_Type);
	if (ty) {
		if (ty->num_children != 1) {
			return NULL;
		}
		Node *child = swift_node_first_child(ty);
		if (!swift_is_context(child->kind)) {
			return NULL;
		}
		return child;
	}
	return pop_node_pred(d, swift_is_context);
}

static Node *pop_type_and_get_child(Dem *d) {
	Node *ty = pop_node_kind(d, NK_Type);
	if (!ty || ty->num_children != 1) {
		return NULL;
	}
	return swift_node_first_child(ty);
}

static Node *pop_type_and_get_any_generic(Dem *d) {
	Node *child = pop_type_and_get_child(d);
	if (child && is_any_generic(child->kind)) {
		return child;
	}
	return NULL;
}

static Node *builtin_name_with_size(Dem *d, const char *prefix, int size) {
	SwiftCharVec name = { NULL, 0, 0 };
	swift_char_vec_append_c(&name, ARENA(d), prefix);
	swift_char_vec_append_int(&name, ARENA(d), size);
	return create_node_vec(d, NK_BuiltinTypeName, &name);
}

static Node *demangle_builtin_type(Dem *d) {
	Node *ty = NULL;
	const int max_type_size = 4096; // a very conservative upper bound
	switch (next_char(d)) {
	case 'b':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_BRIDGEOBJECT);
		break;
	case 'B':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_UNSAFEVALUEBUFFER);
		break;
	case 'e':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_EXECUTOR);
		break;
	case 'f': {
		int size = demangle_index(d) - 1;
		if (size <= 0 || size > max_type_size) {
			return NULL;
		}
		ty = builtin_name_with_size(d, SWIFT_BUILTIN_TYPE_NAME_FLOAT, size);
		break;
	}
	case 'i': {
		int size = demangle_index(d) - 1;
		if (size <= 0 || size > max_type_size) {
			return NULL;
		}
		ty = builtin_name_with_size(d, SWIFT_BUILTIN_TYPE_NAME_INT, size);
		break;
	}
	case 'I':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_INTLITERAL);
		break;
	case 'v': {
		int elts = demangle_index(d) - 1;
		if (elts <= 0 || elts > max_type_size) {
			return NULL;
		}
		Node *elt_type = pop_type_and_get_child(d);
		if (!elt_type || elt_type->kind != NK_BuiltinTypeName ||
			!swift_str_starts_with(elt_type->text, SWIFT_BUILTIN_TYPE_NAME_PREFIX)) {
			return NULL;
		}
		SwiftCharVec name = { NULL, 0, 0 };
		swift_char_vec_append_c(&name, ARENA(d), SWIFT_BUILTIN_TYPE_NAME_VEC);
		swift_char_vec_append_int(&name, ARENA(d), elts);
		swift_char_vec_push(&name, ARENA(d), 'x');
		swift_char_vec_append(&name, ARENA(d),
			swift_str_drop_front(elt_type->text, strlen(SWIFT_BUILTIN_TYPE_NAME_PREFIX)));
		ty = create_node_vec(d, NK_BuiltinTypeName, &name);
		break;
	}
	case 'V': {
		Node *element = pop_node_kind(d, NK_Type);
		if (!element) {
			return NULL;
		}
		Node *size = pop_node_kind(d, NK_Type);
		if (!size) {
			return NULL;
		}
		ty = create_node(d, NK_BuiltinFixedArray);
		node_add(d, ty, size);
		node_add(d, ty, element);
		break;
	}
	case 'O':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_UNKNOWNOBJECT);
		break;
	case 'o':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_NATIVEOBJECT);
		break;
	case 'p':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_RAWPOINTER);
		break;
	case 'j':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_JOB);
		break;
	case 'D':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_DEFAULTACTORSTORAGE);
		break;
	case 'd':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_NONDEFAULTDISTRIBUTEDACTORSTORAGE);
		break;
	case 'c':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_RAWUNSAFECONTINUATION);
		break;
	case 't':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_SILTOKEN);
		break;
	case 'w':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_WORD);
		break;
	case 'P':
		ty = create_node_cstr(d, NK_BuiltinTypeName, SWIFT_BUILTIN_TYPE_NAME_PACKINDEX);
		break;
	case 'T':
		ty = create_node(d, NK_BuiltinTupleType);
		break;
	default:
		return NULL;
	}
	return create_type(d, ty);
}

static Node *demangle_any_generic_type(Dem *d, SwiftNodeKind kind) {
	Node *name = pop_node_pred(d, is_decl_name);
	Node *ctx = pop_context(d);
	Node *nty = create_type(d, create_with_children2(d, kind, ctx, name));
	add_substitution(d, nty);
	return nty;
}

static Node *demangle_extension_context(Dem *d) {
	Node *gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	Node *module = pop_module(d);
	Node *type = pop_type_and_get_any_generic(d);
	Node *ext = create_with_children2(d, NK_Extension, module, type);
	if (gen_sig) {
		ext = add_child(d, ext, gen_sig);
	}
	return ext;
}

static Node *demangle_plain_function(Dem *d) {
	Node *gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	Node *type = pop_function_type(d, NK_FunctionType, false);
	Node *label_list = pop_function_param_labels(d, type);

	if (gen_sig) {
		type = create_type(d, create_with_children2(d, NK_DependentGenericType, gen_sig, type));
	}

	Node *name = pop_node_pred(d, is_decl_name);
	Node *ctx = pop_context(d);

	Node *result = label_list
		? create_with_children4(d, NK_Function, ctx, name, label_list, type)
		: create_with_children3(d, NK_Function, ctx, name, type);

	result = set_parent_for_opaque_return_type_nodes(d, result, type);
	return result;
}

static Node *pop_function_type(Dem *d, SwiftNodeKind kind, bool has_clang_type) {
	Node *func_type = create_node(d, kind);

	// Demangle a C function type if the function node kind says that
	// one follows.
	Node *clang_type = NULL;
	if (has_clang_type) {
		clang_type = demangle_clang_type(d);
	}
	add_child(d, func_type, clang_type);

	// The components of function-signature. Note that these need to be
	// popped in the reverse of the order they're mangled.

	// sending-result?
	add_child(d, func_type, pop_node_kind(d, NK_SendingResultFunctionType));
	// function-isolation?
	add_child(d, func_type, pop_node_pred(d, is_function_isolation));
	// differentiable?
	add_child(d, func_type, pop_node_kind(d, NK_DifferentiableFunctionType));
	// throws?
	add_child(d, func_type, pop_node_pred(d, is_throws_annotation));
	// sendable?
	add_child(d, func_type, pop_node_kind(d, NK_ConcurrentFunctionType));
	// async?
	add_child(d, func_type, pop_node_kind(d, NK_AsyncAnnotation));
	// params-type
	func_type = add_child(d, func_type, pop_function_params(d, NK_ArgumentTuple));
	// result-type
	func_type = add_child(d, func_type, pop_function_params(d, NK_ReturnType));

	return create_type(d, func_type);
}

static Node *pop_function_params(Dem *d, SwiftNodeKind kind) {
	Node *params_type = NULL;
	if (pop_node_kind(d, NK_EmptyList)) {
		params_type = create_type(d, create_node(d, NK_Tuple));
	} else {
		params_type = pop_node_kind(d, NK_Type);
	}
	return create_with_child(d, kind, params_type);
}

static SwiftNodeKind child_kind_or_count(const Node *node, size_t idx) {
	const Node *child = swift_node_child(node, idx);
	return child ? child->kind : NK_COUNT_;
}

static Node *get_label(Dem *d, Node *params, size_t idx) {
	// Old-style function type mangling has labels as part of the argument.
	if (d->is_old_function_type_mangling) {
		Node *param = swift_node_child(params, idx);
		if (!param) {
			return NULL;
		}
		for (size_t i = 0; i < param->num_children; i++) {
			Node *child = param->children[i];
			if (child->kind == NK_TupleElementName) {
				swift_node_remove_child_at(param, i);
				return create_node_text(d, NK_Identifier, child->text);
			}
		}
		return create_node(d, NK_FirstElementMarker);
	}
	return pop_node(d);
}

static Node *pop_function_param_labels(Dem *d, Node *type) {
	if (!d->is_old_function_type_mangling && pop_node_kind(d, NK_EmptyList)) {
		return create_node(d, NK_LabelList);
	}

	if (!type || type->kind != NK_Type) {
		return NULL;
	}

	Node *func_type = swift_node_first_child(type);
	if (!func_type) {
		return NULL;
	}
	if (func_type->kind == NK_DependentGenericType) {
		Node *child = swift_node_child(func_type, 1);
		func_type = child ? swift_node_first_child(child) : NULL;
		if (!func_type) {
			return NULL;
		}
	}

	if (func_type->kind != NK_FunctionType && func_type->kind != NK_NoEscapeFunctionType) {
		return NULL;
	}

	size_t first_child_idx = 0;
	if (child_kind_or_count(func_type, first_child_idx) == NK_SendingResultFunctionType) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_GlobalActorFunctionType) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_IsolatedAnyFunctionType) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_NonIsolatedCallerFunctionType) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_DifferentiableFunctionType) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_ThrowsAnnotation ||
		child_kind_or_count(func_type, first_child_idx) == NK_TypedThrowsAnnotation) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_ConcurrentFunctionType) {
		++first_child_idx;
	}
	if (child_kind_or_count(func_type, first_child_idx) == NK_AsyncAnnotation) {
		++first_child_idx;
	}
	Node *parameter_type = swift_node_child(func_type, first_child_idx);
	if (!parameter_type) {
		return NULL;
	}

	Node *params_type = swift_node_first_child(parameter_type);
	Node *params = params_type ? swift_node_first_child(params_type) : NULL;
	if (!params) {
		return NULL;
	}
	size_t num_params = params->kind == NK_Tuple ? params->num_children : 1;

	if (num_params == 0) {
		return NULL;
	}

	Node *label_list = create_node(d, NK_LabelList);
	Node *tuple = params;

	if (d->is_old_function_type_mangling && (!tuple || tuple->kind != NK_Tuple)) {
		return label_list;
	}

	bool has_labels = false;
	for (size_t i = 0; i != num_params; ++i) {
		Node *label = get_label(d, tuple, i);
		if (!label) {
			return NULL;
		}
		if (label->kind != NK_Identifier && label->kind != NK_FirstElementMarker) {
			return NULL;
		}
		node_add(d, label_list, label);
		has_labels |= label->kind != NK_FirstElementMarker;
	}

	// Old style label mangling can produce label list without
	// actual labels, we need to support that case specifically.
	if (!has_labels) {
		return create_node(d, NK_LabelList);
	}

	if (!d->is_old_function_type_mangling) {
		swift_node_reverse_children(label_list, 0);
	}
	return label_list;
}

/* Pops "_"-terminated list of types into root (tuple/pack/type list) */
static bool pop_type_elements(Dem *d, Node *root) {
	if (!pop_node_kind(d, NK_EmptyList)) {
		bool first_elem = false;
		do {
			first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
			Node *ty = pop_node_kind(d, NK_Type);
			if (!ty) {
				return false;
			}
			node_add(d, root, ty);
		} while (!first_elem);
		swift_node_reverse_children(root, 0);
	}
	return true;
}

static Node *pop_tuple(Dem *d) {
	Node *root = create_node(d, NK_Tuple);

	if (!pop_node_kind(d, NK_EmptyList)) {
		bool first_elem = false;
		do {
			first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
			Node *tuple_elmt = create_node(d, NK_TupleElement);
			add_child(d, tuple_elmt, pop_node_kind(d, NK_VariadicMarker));
			Node *ident = pop_node_kind(d, NK_Identifier);
			if (ident) {
				node_add(d, tuple_elmt, create_node_text(d, NK_TupleElementName, ident->text));
			}
			Node *ty = pop_node_kind(d, NK_Type);
			if (!ty) {
				return NULL;
			}
			node_add(d, tuple_elmt, ty);
			node_add(d, root, tuple_elmt);
		} while (!first_elem);

		swift_node_reverse_children(root, 0);
	}
	return create_type(d, root);
}

static Node *pop_pack(Dem *d) {
	Node *root = create_node(d, NK_Pack);
	if (!pop_type_elements(d, root)) {
		return NULL;
	}
	return create_type(d, root);
}

static Node *pop_sil_pack(Dem *d) {
	Node *root;
	switch (next_char(d)) {
	case 'd':
		root = create_node(d, NK_SILPackDirect);
		break;
	case 'i':
		root = create_node(d, NK_SILPackIndirect);
		break;
	default:
		return NULL;
	}
	if (!pop_type_elements(d, root)) {
		return NULL;
	}
	return create_type(d, root);
}

static Node *pop_type_list(Dem *d) {
	Node *root = create_node(d, NK_TypeList);
	if (!pop_type_elements(d, root)) {
		return NULL;
	}
	return root;
}

static Node *pop_protocol(Dem *d) {
	Node *type = pop_node_kind(d, NK_Type);
	if (type) {
		if (type->num_children < 1) {
			return NULL;
		}
		if (!is_protocol_node(type)) {
			return NULL;
		}
		return type;
	}

	Node *symbolic_ref = pop_node_kind(d, NK_ProtocolSymbolicReference);
	if (symbolic_ref) {
		return symbolic_ref;
	}
	symbolic_ref = pop_node_kind(d, NK_ObjectiveCProtocolSymbolicReference);
	if (symbolic_ref) {
		return symbolic_ref;
	}

	Node *name = pop_node_pred(d, is_decl_name);
	Node *ctx = pop_context(d);
	Node *proto = create_with_children2(d, NK_Protocol, ctx, name);
	return create_type(d, proto);
}

static Node *pop_any_protocol_conformance_list(Dem *d) {
	Node *conformance_list = create_node(d, NK_AnyProtocolConformanceList);
	if (!pop_node_kind(d, NK_EmptyList)) {
		bool first_elem = false;
		do {
			first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
			Node *any_conformance = pop_any_protocol_conformance(d);
			if (!any_conformance) {
				return NULL;
			}
			node_add(d, conformance_list, any_conformance);
		} while (!first_elem);

		swift_node_reverse_children(conformance_list, 0);
	}
	return conformance_list;
}

static Node *pop_any_protocol_conformance(Dem *d) {
	return pop_node_pred(d, is_any_protocol_conformance);
}

static Node *demangle_retroactive_protocol_conformance_ref(Dem *d) {
	Node *module = pop_module(d);
	Node *proto = pop_protocol(d);
	return create_with_children2(d, NK_ProtocolConformanceRefInOtherModule, proto, module);
}

static Node *demangle_concrete_protocol_conformance(Dem *d) {
	Node *conditional_conformance_list = pop_any_protocol_conformance_list(d);

	Node *conformance_ref = pop_node_kind(d, NK_ProtocolConformanceRefInTypeModule);
	if (!conformance_ref) {
		conformance_ref = pop_node_kind(d, NK_ProtocolConformanceRefInProtocolModule);
	}
	if (!conformance_ref) {
		conformance_ref = demangle_retroactive_protocol_conformance_ref(d);
	}

	Node *type = pop_node_kind(d, NK_Type);
	return create_with_children3(d, NK_ConcreteProtocolConformance,
		type, conformance_ref, conditional_conformance_list);
}

static Node *demangle_pack_protocol_conformance(Dem *d) {
	Node *pattern_conformance_list = pop_any_protocol_conformance_list(d);
	return create_with_child(d, NK_PackProtocolConformance, pattern_conformance_list);
}

static Node *pop_dependent_protocol_conformance(Dem *d) {
	return pop_node_pred(d, is_dependent_protocol_conformance);
}

static Node *demangle_dependent_protocol_conformance_root(Dem *d) {
	Node *index = demangle_dependent_conformance_index(d);
	Node *protocol = pop_protocol(d);
	Node *dependent_type = pop_node_kind(d, NK_Type);
	return create_with_children3(d, NK_DependentProtocolConformanceRoot, dependent_type, protocol, index);
}

static Node *demangle_dependent_protocol_conformance_inherited(Dem *d) {
	Node *index = demangle_dependent_conformance_index(d);
	Node *protocol = pop_protocol(d);
	Node *nested = pop_dependent_protocol_conformance(d);
	return create_with_children3(d, NK_DependentProtocolConformanceInherited, nested, protocol, index);
}

static Node *pop_dependent_associated_conformance(Dem *d) {
	Node *protocol = pop_protocol(d);
	Node *dependent_type = pop_node_kind(d, NK_Type);
	return create_with_children2(d, NK_DependentAssociatedConformance, dependent_type, protocol);
}

static Node *demangle_dependent_protocol_conformance_associated(Dem *d) {
	Node *index = demangle_dependent_conformance_index(d);
	Node *associated_conformance = pop_dependent_associated_conformance(d);
	Node *nested = pop_dependent_protocol_conformance(d);
	return create_with_children3(d, NK_DependentProtocolConformanceAssociated,
		nested, associated_conformance, index);
}

static Node *demangle_dependent_conformance_index(Dem *d) {
	int index = demangle_index(d);
	// index < 0 indicates a demangling error.
	// index == 0 is ill-formed by the (originally buggy) use of this production.
	if (index <= 0) {
		return NULL;
	}
	// index == 1 indicates an unknown index.
	if (index == 1) {
		return create_node(d, NK_UnknownIndex);
	}
	// Remove the index adjustment.
	return create_node_index(d, NK_Index, (uint64_t)((unsigned)index - 2u));
}

static Node *demangle_retroactive_conformance(Dem *d) {
	Node *index = demangle_index_as_node(d);
	Node *conformance = pop_any_protocol_conformance(d);
	return create_with_children2(d, NK_RetroactiveConformance, index, conformance);
}

static Node *pop_retroactive_conformances(Dem *d) {
	Node *conformances_node = NULL;
	Node *conformance;
	while ((conformance = pop_node_kind(d, NK_RetroactiveConformance))) {
		if (!conformances_node) {
			conformances_node = create_node(d, NK_TypeList);
		}
		node_add(d, conformances_node, conformance);
	}
	if (conformances_node) {
		swift_node_reverse_children(conformances_node, 0);
	}
	return conformances_node;
}

static bool demangle_bound_generics(Dem *d, SwiftNodeVec *type_list_list, Node **retroactive_conformances) {
	*retroactive_conformances = pop_retroactive_conformances(d);
	for (;;) {
		Node *tlist = create_node(d, NK_TypeList);
		Node *ty;
		swift_node_vec_push(type_list_list, ARENA(d), tlist);
		while ((ty = pop_node_kind(d, NK_Type))) {
			node_add(d, tlist, ty);
		}
		swift_node_reverse_children(tlist, 0);

		if (pop_node_kind(d, NK_EmptyList)) {
			break;
		}
		if (!pop_node_kind(d, NK_FirstElementMarker)) {
			return false;
		}
	}
	return true;
}

static Node *demangle_bound_generic_type(Dem *d) {
	Node *retroactive_conformances;
	SwiftNodeVec type_list_list;
	swift_node_vec_init(&type_list_list, ARENA(d), 4);

	if (!demangle_bound_generics(d, &type_list_list, &retroactive_conformances)) {
		return NULL;
	}

	Node *nominal = pop_type_and_get_any_generic(d);
	if (!nominal) {
		return NULL;
	}
	Node *bound_node = demangle_bound_generic_args(d, nominal, &type_list_list, 0, 0);
	if (!bound_node) {
		return NULL;
	}
	add_child(d, bound_node, retroactive_conformances);
	Node *nty = create_type(d, bound_node);
	add_substitution(d, nty);
	return nty;
}

static Node *demangle_bound_generic_args(Dem *d, Node *nominal, const SwiftNodeVec *type_lists, size_t type_list_idx, unsigned depth) {
	if (!nominal || depth > SWIFT_DEMANGLER_MAX_DEPTH) {
		return NULL;
	}
	if (type_list_idx >= type_lists->len) {
		return NULL;
	}

	// Associate a context symbolic reference with all remaining generic
	// arguments.
	if (nominal->kind == NK_TypeSymbolicReference || nominal->kind == NK_ProtocolSymbolicReference) {
		Node *remaining_type_list = create_node(d, NK_TypeList);
		for (size_t i = type_lists->len; i-- > type_list_idx;) {
			Node *list = type_lists->items[i];
			for (size_t j = 0; j < list->num_children; j++) {
				node_add(d, remaining_type_list, list->children[j]);
			}
		}
		return create_with_children2(d, NK_BoundGenericOtherNominalType,
			create_type(d, nominal), remaining_type_list);
	}

	// Generic arguments for the outermost type come first.
	if (nominal->num_children == 0) {
		return NULL;
	}
	Node *context = swift_node_first_child(nominal);

	bool consumes_generic_args = node_consumes_generic_args(nominal);

	Node *args = type_lists->items[type_list_idx];

	if (consumes_generic_args) {
		++type_list_idx;
	}

	if (type_list_idx < type_lists->len) {
		Node *bound_parent = NULL;
		if (context->kind == NK_Extension) {
			bound_parent = demangle_bound_generic_args(d, swift_node_child(context, 1), type_lists, type_list_idx, depth + 1);
			bound_parent = create_with_children2(d, NK_Extension, swift_node_first_child(context), bound_parent);
			if (context->num_children == 3) {
				// Add the generic signature of the extension context.
				add_child(d, bound_parent, swift_node_child(context, 2));
			}
		} else {
			bound_parent = demangle_bound_generic_args(d, context, type_lists, type_list_idx, depth + 1);
		}
		// Rebuild this type with the new parent type, which may have
		// had its generic arguments applied.
		Node *new_nominal = create_with_child(d, nominal->kind, bound_parent);
		if (!new_nominal) {
			return NULL;
		}

		// Append remaining children of the origin nominal.
		for (size_t i = 1; i < nominal->num_children; ++i) {
			add_child(d, new_nominal, swift_node_child(nominal, i));
		}
		nominal = new_nominal;
	}
	if (!consumes_generic_args) {
		return nominal;
	}

	// If there were no arguments at this level there is nothing left
	// to do.
	if (args->num_children == 0) {
		return nominal;
	}

	SwiftNodeKind kind;
	switch (nominal->kind) {
	case NK_Class:
		kind = NK_BoundGenericClass;
		break;
	case NK_Structure:
		kind = NK_BoundGenericStructure;
		break;
	case NK_Enum:
		kind = NK_BoundGenericEnum;
		break;
	case NK_Protocol:
		kind = NK_BoundGenericProtocol;
		break;
	case NK_OtherNominalType:
		kind = NK_BoundGenericOtherNominalType;
		break;
	case NK_TypeAlias:
		kind = NK_BoundGenericTypeAlias;
		break;
	case NK_Function:
	case NK_Constructor:
		// Well, not really a nominal type.
		return create_with_children2(d, NK_BoundGenericFunction, nominal, args);
	default:
		return NULL;
	}
	return create_with_children2(d, kind, create_type(d, nominal), args);
}

static Node *demangle_impl_param_convention(Dem *d, SwiftNodeKind conv_kind) {
	const char *attr = NULL;
	switch (next_char(d)) {
	case 'i': attr = "@in"; break;
	case 'c': attr = "@in_constant"; break;
	case 'l': attr = "@inout"; break;
	case 'b': attr = "@inout_aliasable"; break;
	case 'n': attr = "@in_guaranteed"; break;
	case 'X': attr = "@in_cxx"; break;
	case 'x': attr = "@owned"; break;
	case 'g': attr = "@guaranteed"; break;
	case 'e': attr = "@deallocating"; break;
	case 'y': attr = "@unowned"; break;
	case 'v': attr = "@pack_owned"; break;
	case 'p': attr = "@pack_guaranteed"; break;
	case 'm': attr = "@pack_inout"; break;
	default:
		push_back(d);
		return NULL;
	}
	return create_with_child(d, conv_kind, create_node_cstr(d, NK_ImplConvention, attr));
}

static Node *demangle_impl_result_convention(Dem *d, SwiftNodeKind conv_kind) {
	const char *attr = NULL;
	switch (next_char(d)) {
	case 'r': attr = "@out"; break;
	case 'o': attr = "@owned"; break;
	case 'd': attr = "@unowned"; break;
	case 'u': attr = "@unowned_inner_pointer"; break;
	case 'a': attr = "@autoreleased"; break;
	case 'k': attr = "@pack_out"; break;
	default:
		push_back(d);
		return NULL;
	}
	return create_with_child(d, conv_kind, create_node_cstr(d, NK_ImplConvention, attr));
}

static Node *demangle_impl_parameter_sending(Dem *d) {
	// Empty string represents default differentiability.
	if (!next_if(d, 'T')) {
		return NULL;
	}
	return create_node_cstr(d, NK_ImplParameterSending, "sending");
}

static Node *demangle_impl_parameter_result_differentiability(Dem *d) {
	// Empty string represents default differentiability.
	const char *attr = "";
	if (next_if(d, 'w')) {
		attr = "@noDerivative";
	}
	return create_node_cstr(d, NK_ImplParameterResultDifferentiability, attr);
}

static Node *demangle_clang_type(Dem *d) {
	int num_chars = demangle_natural(d);
	if (num_chars <= 0 || d->pos + (size_t)num_chars > d->text.len) {
		return NULL;
	}
	SwiftStr mangled_clang_type = swift_str_n(d->text.ptr + d->pos, (size_t)num_chars);
	d->pos += (size_t)num_chars;
	return create_node_text(d, NK_ClangType, mangled_clang_type);
}

static Node *demangle_impl_function_type(Dem *d) {
	Node *type = create_node(d, NK_ImplFunctionType);

	if (next_if(d, 's')) {
		SwiftNodeVec substitutions = { NULL, 0, 0 };
		Node *substitution_retro_conformances;
		if (!demangle_bound_generics(d, &substitutions, &substitution_retro_conformances)) {
			return NULL;
		}

		Node *sig = pop_node_kind(d, NK_DependentGenericSignature);
		if (!sig) {
			return NULL;
		}

		Node *subs_node = create_node(d, NK_ImplPatternSubstitutions);
		node_add(d, subs_node, sig);
		if (substitutions.len < 1) {
			return NULL;
		}
		node_add(d, subs_node, substitutions.items[0]);
		if (substitution_retro_conformances) {
			node_add(d, subs_node, substitution_retro_conformances);
		}
		node_add(d, type, subs_node);
	}

	if (next_if(d, 'I')) {
		SwiftNodeVec substitutions = { NULL, 0, 0 };
		Node *substitution_retro_conformances;
		if (!demangle_bound_generics(d, &substitutions, &substitution_retro_conformances)) {
			return NULL;
		}

		Node *subs_node = create_node(d, NK_ImplInvocationSubstitutions);
		if (substitutions.len != 1) {
			return NULL;
		}
		node_add(d, subs_node, substitutions.items[0]);
		if (substitution_retro_conformances) {
			node_add(d, subs_node, substitution_retro_conformances);
		}
		node_add(d, type, subs_node);
	}

	Node *gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	if (gen_sig && next_if(d, 'P')) {
		gen_sig = change_kind(d, gen_sig, NK_DependentPseudogenericSignature);
	}

	if (next_if(d, 'e')) {
		node_add(d, type, create_node(d, NK_ImplEscaping));
	}

	if (next_if(d, 'A')) {
		node_add(d, type, create_node(d, NK_ImplErasedIsolation));
	}

	switch (peek_char(d)) {
	case 'd': /* normal */
	case 'l': /* linear */
	case 'f': /* forward */
	case 'r': /* reverse */
		node_add(d, type, create_node_index(d, NK_ImplDifferentiabilityKind, (uint64_t)(unsigned char)next_char(d)));
		break;
	default:
		break;
	}

	const char *c_attr = NULL;
	switch (next_char(d)) {
	case 'y': c_attr = "@callee_unowned"; break;
	case 'g': c_attr = "@callee_guaranteed"; break;
	case 'x': c_attr = "@callee_owned"; break;
	case 't': c_attr = "@convention(thin)"; break;
	default: return NULL;
	}
	node_add(d, type, create_node_cstr(d, NK_ImplConvention, c_attr));

	const char *f_conv = NULL;
	bool has_clang_type = false;
	switch (next_char(d)) {
	case 'B': f_conv = "block"; break;
	case 'C': f_conv = "c"; break;
	case 'z': {
		switch (next_char(d)) {
		case 'B':
			has_clang_type = true;
			f_conv = "block";
			break;
		case 'C':
			has_clang_type = true;
			f_conv = "c";
			break;
		default:
			push_back(d);
			push_back(d);
			break;
		}
		break;
	}
	case 'M': f_conv = "method"; break;
	case 'O': f_conv = "objc_method"; break;
	case 'K': f_conv = "closure"; break;
	case 'W': f_conv = "witness_method"; break;
	default: push_back(d); break;
	}
	if (f_conv) {
		Node *f_attr_node = create_node(d, NK_ImplFunctionConvention);
		node_add(d, f_attr_node, create_node_cstr(d, NK_ImplFunctionConventionName, f_conv));
		if (has_clang_type) {
			add_child(d, f_attr_node, demangle_clang_type(d));
		}
		node_add(d, type, f_attr_node);
	}

	const char *coro_attr = NULL;
	if (next_if(d, 'A')) {
		coro_attr = "yield_once";
	} else if (next_if(d, 'I')) {
		coro_attr = "yield_once_2";
	} else if (next_if(d, 'G')) {
		coro_attr = "yield_many";
	}
	if (coro_attr) {
		node_add(d, type, create_node_cstr(d, NK_ImplCoroutineKind, coro_attr));
	}

	if (next_if(d, 'h')) {
		node_add(d, type, create_node_cstr(d, NK_ImplFunctionAttribute, "@Sendable"));
	}
	if (next_if(d, 'H')) {
		node_add(d, type, create_node_cstr(d, NK_ImplFunctionAttribute, "@async"));
	}
	if (next_if(d, 'T')) {
		node_add(d, type, create_node(d, NK_ImplSendingResult));
	}

	add_child(d, type, gen_sig);

	size_t num_types_to_add = 0;
	Node *param;
	while ((param = demangle_impl_param_convention(d, NK_ImplParameter))) {
		type = add_child(d, type, param);
		Node *diff = demangle_impl_parameter_result_differentiability(d);
		if (diff) {
			param = add_child(d, param, diff);
		}
		Node *sending = demangle_impl_parameter_sending(d);
		if (sending) {
			param = add_child(d, param, sending);
		}
		++num_types_to_add;
	}

	Node *result;
	while ((result = demangle_impl_result_convention(d, NK_ImplResult))) {
		type = add_child(d, type, result);
		Node *diff = demangle_impl_parameter_result_differentiability(d);
		if (diff) {
			result = add_child(d, result, diff);
		}
		++num_types_to_add;
	}
	while (next_if(d, 'Y')) {
		Node *yield_result = demangle_impl_param_convention(d, NK_ImplYield);
		if (!yield_result) {
			return NULL;
		}
		type = add_child(d, type, yield_result);
		++num_types_to_add;
	}
	if (next_if(d, 'z')) {
		Node *error_result = demangle_impl_result_convention(d, NK_ImplErrorResult);
		if (!error_result) {
			return NULL;
		}
		type = add_child(d, type, error_result);
		++num_types_to_add;
	}
	if (!next_if(d, '_')) {
		return NULL;
	}
	if (!type) {
		return NULL;
	}

	for (size_t idx = 0; idx < num_types_to_add; ++idx) {
		Node *conv_ty = pop_node_kind(d, NK_Type);
		if (!conv_ty || idx >= type->num_children) {
			return NULL;
		}
		node_add(d, type->children[type->num_children - idx - 1], conv_ty);
	}

	return create_type(d, type);
}

static Node *demangle_metatype(Dem *d) {
	switch (next_char(d)) {
	case 'a':
		return create_with_popped_type(d, NK_TypeMetadataAccessFunction);
	case 'A':
		return create_with_child(d, NK_ReflectionMetadataAssocTypeDescriptor, pop_protocol_conformance(d));
	case 'b':
		return create_with_popped_type(d, NK_CanonicalSpecializedGenericTypeMetadataAccessFunction);
	case 'B':
		return create_with_child(d, NK_ReflectionMetadataBuiltinDescriptor, pop_node_kind(d, NK_Type));
	case 'c':
		return create_with_child(d, NK_ProtocolConformanceDescriptor, pop_protocol_conformance(d));
	case 'C': {
		Node *ty = pop_node_kind(d, NK_Type);
		if (!ty || !swift_node_child(ty, 0) || !is_any_generic(swift_node_child(ty, 0)->kind)) {
			return NULL;
		}
		return create_with_child(d, NK_ReflectionMetadataSuperclassDescriptor, swift_node_child(ty, 0));
	}
	case 'D':
		return create_with_popped_type(d, NK_TypeMetadataDemanglingCache);
	case 'f':
		return create_with_popped_type(d, NK_FullTypeMetadata);
	case 'F':
		return create_with_child(d, NK_ReflectionMetadataFieldDescriptor, pop_node_kind(d, NK_Type));
	case 'g':
		return create_with_child(d, NK_OpaqueTypeDescriptorAccessor, pop_node(d));
	case 'h':
		return create_with_child(d, NK_OpaqueTypeDescriptorAccessorImpl, pop_node(d));
	case 'i':
		return create_with_popped_type(d, NK_TypeMetadataInstantiationFunction);
	case 'I':
		return create_with_popped_type(d, NK_TypeMetadataInstantiationCache);
	case 'j':
		return create_with_child(d, NK_OpaqueTypeDescriptorAccessorKey, pop_node(d));
	case 'J':
		return create_with_child(d, NK_NoncanonicalSpecializedGenericTypeMetadataCache, pop_node(d));
	case 'k':
		return create_with_child(d, NK_OpaqueTypeDescriptorAccessorVar, pop_node(d));
	case 'K':
		return create_with_child(d, NK_MetadataInstantiationCache, pop_node(d));
	case 'l':
		return create_with_popped_type(d, NK_TypeMetadataSingletonInitializationCache);
	case 'L':
		return create_with_popped_type(d, NK_TypeMetadataLazyCache);
	case 'm':
		return create_with_popped_type(d, NK_Metaclass);
	case 'M':
		return create_with_popped_type(d, NK_CanonicalSpecializedGenericMetaclass);
	case 'n':
		return create_with_popped_type(d, NK_NominalTypeDescriptor);
	case 'N':
		return create_with_popped_type(d, NK_NoncanonicalSpecializedGenericTypeMetadata);
	case 'o':
		return create_with_popped_type(d, NK_ClassMetadataBaseOffset);
	case 'p':
		return create_with_child(d, NK_ProtocolDescriptor, pop_protocol(d));
	case 'P':
		return create_with_popped_type(d, NK_GenericTypeMetadataPattern);
	case 'q':
		return create_with_child(d, NK_Uniquable, pop_node(d));
	case 'Q':
		return create_with_child(d, NK_OpaqueTypeDescriptor, pop_node(d));
	case 'r':
		return create_with_popped_type(d, NK_TypeMetadataCompletionFunction);
	case 's':
		return create_with_popped_type(d, NK_ObjCResilientClassStub);
	case 'S':
		return create_with_child(d, NK_ProtocolSelfConformanceDescriptor, pop_protocol(d));
	case 't':
		return create_with_popped_type(d, NK_FullObjCResilientClassStub);
	case 'u':
		return create_with_popped_type(d, NK_MethodLookupFunction);
	case 'U':
		return create_with_popped_type(d, NK_ObjCMetadataUpdateFunction);
	case 'V':
		return create_with_child(d, NK_PropertyDescriptor, pop_node_pred(d, is_entity));
	case 'X':
		return demangle_private_context_descriptor(d);
	case 'z':
		return create_with_popped_type(d, NK_CanonicalPrespecializedGenericTypeCachingOnceToken);
	default:
		return NULL;
	}
}

static Node *demangle_private_context_descriptor(Dem *d) {
	switch (next_char(d)) {
	case 'E': {
		Node *extension = pop_context(d);
		if (!extension) {
			return NULL;
		}
		return create_with_child(d, NK_ExtensionDescriptor, extension);
	}
	case 'M': {
		Node *module = pop_module(d);
		if (!module) {
			return NULL;
		}
		return create_with_child(d, NK_ModuleDescriptor, module);
	}
	case 'Y': {
		Node *discriminator = pop_node(d);
		if (!discriminator) {
			return NULL;
		}
		Node *context = pop_context(d);
		if (!context) {
			return NULL;
		}
		Node *node = create_node(d, NK_AnonymousDescriptor);
		node_add(d, node, context);
		node_add(d, node, discriminator);
		return node;
	}
	case 'X': {
		Node *context = pop_context(d);
		if (!context) {
			return NULL;
		}
		return create_with_child(d, NK_AnonymousDescriptor, context);
	}
	case 'A': {
		Node *path = pop_assoc_type_path(d);
		if (!path) {
			return NULL;
		}
		Node *base = pop_node_kind(d, NK_Type);
		if (!base) {
			return NULL;
		}
		return create_with_children2(d, NK_AssociatedTypeGenericParamRef, base, path);
	}
	default:
		return NULL;
	}
}

static Node *demangle_archetype(Dem *d) {
	switch (next_char(d)) {
	case 'a': {
		Node *ident = pop_node_kind(d, NK_Identifier);
		Node *arche_ty = pop_type_and_get_child(d);
		Node *assoc_ty = create_type(d, create_with_children2(d, NK_AssociatedTypeRef, arche_ty, ident));
		add_substitution(d, assoc_ty);
		return assoc_ty;
	}
	case 'O': {
		Node *defining_context = pop_context(d);
		return create_with_child(d, NK_OpaqueReturnTypeOf, defining_context);
	}
	case 'o': {
		int index = demangle_index(d);
		SwiftNodeVec bound_generic_args = { NULL, 0, 0 };
		Node *retroactive_conformances;
		if (!demangle_bound_generics(d, &bound_generic_args, &retroactive_conformances)) {
			return NULL;
		}
		Node *name = pop_node(d);
		if (!name) {
			return NULL;
		}
		Node *opaque = create_with_children2(d, NK_OpaqueType, name,
			create_node_index(d, NK_Index, (uint64_t)(int64_t)index));
		Node *bound_generics = create_node(d, NK_TypeList);
		for (size_t i = bound_generic_args.len; i-- > 0;) {
			node_add(d, bound_generics, bound_generic_args.items[i]);
		}
		node_add(d, opaque, bound_generics);
		if (retroactive_conformances) {
			node_add(d, opaque, retroactive_conformances);
		}
		Node *opaque_ty = create_type(d, opaque);
		add_substitution(d, opaque_ty);
		return opaque_ty;
	}
	case 'r': {
		return create_type(d, create_node(d, NK_OpaqueReturnType));
	}
	case 'R': {
		int ordinal = demangle_index(d);
		if (ordinal < 0) {
			return NULL;
		}
		return create_type(d, create_with_child(d, NK_OpaqueReturnType, create_node_index(d, NK_OpaqueReturnTypeIndex, (uint64_t)ordinal)));
	}
	case 'x': {
		Node *t = demangle_associated_type_simple(d, NULL);
		add_substitution(d, t);
		return t;
	}
	case 'X': {
		Node *t = demangle_associated_type_compound(d, NULL);
		add_substitution(d, t);
		return t;
	}
	case 'y': {
		Node *t = demangle_associated_type_simple(d, demangle_generic_param_index(d));
		add_substitution(d, t);
		return t;
	}
	case 'Y': {
		Node *t = demangle_associated_type_compound(d, demangle_generic_param_index(d));
		add_substitution(d, t);
		return t;
	}
	case 'z': {
		Node *t = demangle_associated_type_simple(d, get_dependent_generic_param_type(d, 0, 0));
		add_substitution(d, t);
		return t;
	}
	case 'Z': {
		Node *t = demangle_associated_type_compound(d, get_dependent_generic_param_type(d, 0, 0));
		add_substitution(d, t);
		return t;
	}
	case 'p': {
		Node *count_ty = pop_type_and_get_child(d);
		Node *pattern_ty = pop_type_and_get_child(d);
		return create_type(d, create_with_children2(d, NK_PackExpansion, pattern_ty, count_ty));
	}
	case 'e': {
		Node *pack_ty = pop_type_and_get_child(d);
		int level = demangle_index(d);
		if (level < 0) {
			return NULL;
		}
		return create_type(d, create_with_children2(d, NK_PackElement, pack_ty, create_node_index(d, NK_PackElementLevel, (uint64_t)level)));
	}
	case 'P':
		return pop_pack(d);
	case 'S':
		return pop_sil_pack(d);
	default:
		return NULL;
	}
}

static Node *demangle_associated_type_simple(Dem *d, Node *base) {
	Node *at_name = pop_assoc_type_name(d);
	Node *base_ty;
	if (base) {
		base_ty = create_type(d, base);
	} else {
		base_ty = pop_node_kind(d, NK_Type);
	}
	return create_type(d, create_with_children2(d, NK_DependentMemberType, base_ty, at_name));
}

static Node *demangle_associated_type_compound(Dem *d, Node *base) {
	SwiftNodeVec assoc_ty_names;
	bool first_elem = false;
	Node *base_ty, *assoc_ty;
	swift_node_vec_init(&assoc_ty_names, ARENA(d), 4);
	do {
		first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
		Node *assoc_ty_name = pop_assoc_type_name(d);
		if (!assoc_ty_name) {
			return NULL;
		}
		swift_node_vec_push(&assoc_ty_names, ARENA(d), assoc_ty_name);
	} while (!first_elem);

	if (base) {
		base_ty = create_type(d, base);
	} else {
		base_ty = pop_node_kind(d, NK_Type);
	}

	while ((assoc_ty = swift_node_vec_pop(&assoc_ty_names))) {
		Node *dep_ty = create_node(d, NK_DependentMemberType);
		dep_ty = add_child(d, dep_ty, base_ty);
		base_ty = create_type(d, add_child(d, dep_ty, assoc_ty));
	}
	return base_ty;
}

static Node *pop_assoc_type_name(Dem *d) {
	Node *proto = pop_node_kind(d, NK_Type);
	if (proto && !is_protocol_node(proto)) {
		return NULL;
	}

	// If we haven't seen a protocol, check for a symbolic reference.
	if (!proto) {
		proto = pop_node_kind(d, NK_ProtocolSymbolicReference);
	}
	if (!proto) {
		proto = pop_node_kind(d, NK_ObjectiveCProtocolSymbolicReference);
	}

	Node *id = pop_node_kind(d, NK_Identifier);
	Node *assoc_ty = create_with_child(d, NK_DependentAssociatedTypeRef, id);
	add_child(d, assoc_ty, proto);
	return assoc_ty;
}

static Node *pop_assoc_type_path(Dem *d) {
	Node *assoc_type_path = create_node(d, NK_AssocTypePath);
	bool first_elem = false;
	do {
		first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
		Node *assoc_ty = pop_assoc_type_name(d);
		if (!assoc_ty) {
			return NULL;
		}
		node_add(d, assoc_type_path, assoc_ty);
	} while (!first_elem);
	swift_node_reverse_children(assoc_type_path, 0);
	return assoc_type_path;
}

static Node *get_dependent_generic_param_type(Dem *d, int depth, int index) {
	if (depth < 0 || index < 0) {
		return NULL;
	}
	Node *param_ty = create_node(d, NK_DependentGenericParamType);
	node_add(d, param_ty, create_node_index(d, NK_Index, (uint64_t)depth));
	node_add(d, param_ty, create_node_index(d, NK_Index, (uint64_t)index));
	return param_ty;
}

static Node *demangle_generic_param_index(Dem *d) {
	if (next_if(d, 'd')) {
		int depth = demangle_index(d) + 1;
		int index = demangle_index(d);
		return get_dependent_generic_param_type(d, depth, index);
	}
	if (next_if(d, 'z')) {
		return get_dependent_generic_param_type(d, 0, 0);
	}
	if (next_if(d, 's')) {
		return create_node(d, NK_ConstrainedExistentialSelf);
	}
	return get_dependent_generic_param_type(d, 0, demangle_index(d) + 1);
}

static Node *pop_protocol_conformance(Dem *d) {
	Node *gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	Node *module = pop_module(d);
	Node *proto = pop_protocol(d);
	Node *type = pop_node_kind(d, NK_Type);
	Node *ident = NULL;
	if (!type) {
		// Property behavior conformance
		ident = pop_node_kind(d, NK_Identifier);
		type = pop_node_kind(d, NK_Type);
	}
	if (gen_sig) {
		type = create_type(d, create_with_children2(d, NK_DependentGenericType, gen_sig, type));
	}
	Node *conf = create_with_children3(d, NK_ProtocolConformance, type, proto, module);
	add_child(d, conf, ident);
	return conf;
}

/* Pops the types (and optional decl / signature) of a key path thunk */
static Node *demangle_key_path_thunk(Dem *d, SwiftNodeKind node_kind) {
	bool is_serialized = next_if(d, 'q');
	SwiftNodeVec types = { NULL, 0, 0 };
	Node *result;

	Node *node = pop_node(d);
	if (!node || node->kind != NK_Type) {
		return NULL;
	}
	do {
		swift_node_vec_push(&types, ARENA(d), node);
		node = pop_node(d);
	} while (node && node->kind == NK_Type);

	if (node) {
		if (node->kind == NK_DependentGenericSignature) {
			Node *decl = pop_node(d);
			if (!decl) {
				return NULL;
			}
			result = create_with_children2(d, node_kind, decl, /*sig*/ node);
		} else {
			result = create_with_child(d, node_kind, /*decl*/ node);
		}
	} else {
		return NULL;
	}
	for (size_t i = types.len; i-- > 0;) {
		node_add(d, result, types.items[i]);
	}
	if (is_serialized) {
		node_add(d, result, create_node(d, NK_IsSerialized));
	}
	return result;
}

static Node *demangle_thunk_or_specialization(Dem *d) {
	char c = next_char(d);
	switch (c) {
	// Thunks that are from a thunk inst. We take the TT namespace.
	case 'T': {
		switch (next_char(d)) {
		case 'I':
			return create_with_child(d, NK_SILThunkIdentity, pop_node_pred(d, is_entity));
		default:
			return NULL;
		}
	}
	case 'c': return create_with_child(d, NK_CurryThunk, pop_node_pred(d, is_entity));
	case 'j': return create_with_child(d, NK_DispatchThunk, pop_node_pred(d, is_entity));
	case 'q': return create_with_child(d, NK_MethodDescriptor, pop_node_pred(d, is_entity));
	case 'o': return create_node(d, NK_ObjCAttribute);
	case 'O': return create_node(d, NK_NonObjCAttribute);
	case 'D': return create_node(d, NK_DynamicAttribute);
	case 'd': return create_node(d, NK_DirectMethodReferenceAttribute);
	case 'E': return create_node(d, NK_DistributedThunk);
	case 'F': return create_node(d, NK_DistributedAccessor);
	case 'a': return create_node(d, NK_PartialApplyObjCForwarder);
	case 'A': return create_node(d, NK_PartialApplyForwarder);
	case 'm': return create_node(d, NK_MergedFunction);
	case 'X': return create_node(d, NK_DynamicallyReplaceableFunctionVar);
	case 'x': return create_node(d, NK_DynamicallyReplaceableFunctionKey);
	case 'I': return create_node(d, NK_DynamicallyReplaceableFunctionImpl);
	case 'Y':
	case 'Q': {
		Node *discriminator = demangle_index_as_node(d);
		return create_with_child(d,
			c == 'Q' ? NK_AsyncAwaitResumePartialFunction : /*'Y'*/ NK_AsyncSuspendResumePartialFunction,
			discriminator);
	}
	case 'C': {
		Node *type = pop_node_kind(d, NK_Type);
		return create_with_child(d, NK_CoroutineContinuationPrototype, type);
	}
	case 'z':
	case 'Z': {
		Node *flag_mode = demangle_index_as_node(d);
		Node *sig = pop_node_kind(d, NK_DependentGenericSignature);
		Node *result_type = pop_node_kind(d, NK_Type);
		Node *impl_type = pop_node_kind(d, NK_Type);
		Node *node = create_with_children3(d,
			c == 'z' ? NK_ObjCAsyncCompletionHandlerImpl : NK_PredefinedObjCAsyncCompletionHandlerImpl,
			impl_type, result_type, flag_mode);
		if (sig) {
			add_child(d, node, sig);
		}
		return node;
	}
	case 'V': {
		Node *base = pop_node_pred(d, is_entity);
		Node *derived = pop_node_pred(d, is_entity);
		return create_with_children2(d, NK_VTableThunk, derived, base);
	}
	case 'W': {
		Node *entity = pop_node_pred(d, is_entity);
		Node *conf = pop_protocol_conformance(d);
		return create_with_children2(d, NK_ProtocolWitness, conf, entity);
	}
	case 'S':
		return create_with_child(d, NK_ProtocolSelfConformanceWitness, pop_node_pred(d, is_entity));
	case 'R':
	case 'r':
	case 'y': {
		SwiftNodeKind kind;
		if (c == 'R') {
			kind = NK_ReabstractionThunkHelper;
		} else if (c == 'y') {
			kind = NK_ReabstractionThunkHelperWithSelf;
		} else {
			kind = NK_ReabstractionThunk;
		}
		Node *thunk = create_node(d, kind);
		Node *gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
		if (gen_sig) {
			add_child(d, thunk, gen_sig);
		}
		if (kind == NK_ReabstractionThunkHelperWithSelf) {
			add_child(d, thunk, pop_node_kind(d, NK_Type));
		}
		add_child(d, thunk, pop_node_kind(d, NK_Type));
		add_child(d, thunk, pop_node_kind(d, NK_Type));
		return thunk;
	}
	case 'g':
		return demangle_generic_specialization(d, NK_GenericSpecialization, NULL);
	case 'G':
		return demangle_generic_specialization(d, NK_GenericSpecializationNotReAbstracted, NULL);
	case 'B':
		return demangle_generic_specialization(d, NK_GenericSpecializationInResilienceDomain, NULL);
	case 't':
		return demangle_generic_specialization_with_dropped_arguments(d);
	case 's':
		return demangle_generic_specialization(d, NK_GenericSpecializationPrespecialized, NULL);
	case 'i':
		return demangle_generic_specialization(d, NK_InlinedGenericFunction, NULL);
	case 'p': {
		Node *spec = demangle_spec_attributes(d, NK_GenericPartialSpecialization);
		Node *param = create_with_child(d, NK_GenericSpecializationParam, pop_node_kind(d, NK_Type));
		return add_child(d, spec, param);
	}
	case 'P': {
		Node *spec = demangle_spec_attributes(d, NK_GenericPartialSpecializationNotReAbstracted);
		Node *param = create_with_child(d, NK_GenericSpecializationParam, pop_node_kind(d, NK_Type));
		return add_child(d, spec, param);
	}
	case 'f':
		return demangle_function_specialization(d);
	case 'K':
	case 'k': {
		SwiftNodeKind node_kind;
		if (next_if_str(d, "mu")) {
			node_kind = NK_KeyPathUnappliedMethodThunkHelper;
		} else if (next_if_str(d, "MA")) {
			node_kind = NK_KeyPathAppliedMethodThunkHelper;
		} else {
			node_kind = c == 'K' ? NK_KeyPathGetterThunkHelper : NK_KeyPathSetterThunkHelper;
		}
		return demangle_key_path_thunk(d, node_kind);
	}
	case 'l': {
		Node *assoc_type_name = pop_assoc_type_name(d);
		if (!assoc_type_name) {
			return NULL;
		}
		return create_with_child(d, NK_AssociatedTypeDescriptor, assoc_type_name);
	}
	case 'L':
		return create_with_child(d, NK_ProtocolRequirementsBaseDescriptor, pop_protocol(d));
	case 'M':
		return create_with_child(d, NK_DefaultAssociatedTypeMetadataAccessor, pop_assoc_type_name(d));
	case 'n': {
		Node *requirement_ty = pop_protocol(d);
		Node *conforming_type = pop_assoc_type_path(d);
		Node *proto_ty = pop_node_kind(d, NK_Type);
		return create_with_children3(d, NK_AssociatedConformanceDescriptor,
			proto_ty, conforming_type, requirement_ty);
	}
	case 'N': {
		Node *requirement_ty = pop_protocol(d);
		Node *assoc_type_path = pop_assoc_type_path(d);
		Node *proto_ty = pop_node_kind(d, NK_Type);
		return create_with_children3(d, NK_DefaultAssociatedConformanceAccessor,
			proto_ty, assoc_type_path, requirement_ty);
	}
	case 'b': {
		Node *requirement_ty = pop_protocol(d);
		Node *proto_ty = pop_node_kind(d, NK_Type);
		return create_with_children2(d, NK_BaseConformanceDescriptor, proto_ty, requirement_ty);
	}
	case 'H':
	case 'h': {
		SwiftNodeKind node_kind = c == 'H' ? NK_KeyPathEqualsThunkHelper : NK_KeyPathHashThunkHelper;
		bool is_serialized = next_if(d, 'q');
		Node *generic_sig = NULL;
		SwiftNodeVec types = { NULL, 0, 0 };

		Node *node = pop_node(d);
		if (node) {
			if (node->kind == NK_DependentGenericSignature) {
				generic_sig = node;
			} else if (node->kind == NK_Type) {
				swift_node_vec_push(&types, ARENA(d), node);
			} else {
				return NULL;
			}
		} else {
			return NULL;
		}

		while ((node = pop_node(d))) {
			if (node->kind != NK_Type) {
				return NULL;
			}
			swift_node_vec_push(&types, ARENA(d), node);
		}

		Node *result = create_node(d, node_kind);
		for (size_t i = types.len; i-- > 0;) {
			node_add(d, result, types.items[i]);
		}
		if (generic_sig) {
			node_add(d, result, generic_sig);
		}
		if (is_serialized) {
			node_add(d, result, create_node(d, NK_IsSerialized));
		}
		return result;
	}
	case 'v': {
		int idx = demangle_index(d);
		if (idx < 0) {
			return NULL;
		}
		if (next_char(d) == 'r') {
			return create_node_index(d, NK_OutlinedReadOnlyObject, (uint64_t)idx);
		}
		return create_node_index(d, NK_OutlinedVariable, (uint64_t)idx);
	}
	case 'e': {
		SwiftCharVec params = { NULL, 0, 0 };
		if (!demangle_bridged_method_params(d, &params) || !params.len) {
			return NULL;
		}
		return create_node_vec(d, NK_OutlinedBridgedMethod, &params);
	}
	case 'u': return create_node(d, NK_AsyncFunctionPointer);
	case 'U': {
		Node *global_actor = pop_node_kind(d, NK_Type);
		if (!global_actor) {
			return NULL;
		}
		Node *reabstraction = pop_node(d);
		if (!reabstraction) {
			return NULL;
		}
		Node *node = create_node(d, NK_ReabstractionThunkHelperWithGlobalActor);
		node_add(d, node, reabstraction);
		node_add(d, node, global_actor);
		return node;
	}
	case 'J':
		switch (peek_char(d)) {
		case 'S':
			next_char(d);
			return demangle_auto_diff_subset_parameters_thunk(d);
		case 'O':
			next_char(d);
			return demangle_auto_diff_self_reordering_reabstraction_thunk(d);
		case 'V':
			next_char(d);
			return demangle_auto_diff_function_or_simple_thunk(d, NK_AutoDiffDerivativeVTableThunk);
		default:
			return demangle_auto_diff_function_or_simple_thunk(d, NK_AutoDiffFunction);
		}
	case 'w':
		switch (next_char(d)) {
		case 'b': return create_node(d, NK_BackDeploymentThunk);
		case 'B': return create_node(d, NK_BackDeploymentFallback);
		case 'c': return create_node(d, NK_CoroFunctionPointer);
		case 'd': return create_node(d, NK_DefaultOverride);
		case 'S': return create_node(d, NK_HasSymbolQuery);
		default: return NULL;
		}
	default:
		return NULL;
	}
}

static Node *demangle_auto_diff_function_or_simple_thunk(Dem *d, SwiftNodeKind node_kind) {
	Node *result = create_node(d, node_kind);
	Node *original_node;
	while ((original_node = pop_node(d))) {
		result = add_child(d, result, original_node);
	}
	swift_node_reverse_children(result, 0);
	Node *kind = demangle_auto_diff_function_kind(d);
	result = add_child(d, result, kind);
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'p')) {
		return NULL;
	}
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'r')) {
		return NULL;
	}
	return result;
}

static Node *demangle_auto_diff_function_kind(Dem *d) {
	char kind = next_char(d);
	if (kind != 'f' && kind != 'r' && kind != 'd' && kind != 'p') {
		return NULL;
	}
	return create_node_index(d, NK_AutoDiffFunctionKind, (uint64_t)(unsigned char)kind);
}

static Node *demangle_auto_diff_subset_parameters_thunk(Dem *d) {
	Node *result = create_node(d, NK_AutoDiffSubsetParametersThunk);
	Node *node;
	while ((node = pop_node(d))) {
		result = add_child(d, result, node);
	}
	swift_node_reverse_children(result, 0);
	Node *kind = demangle_auto_diff_function_kind(d);
	result = add_child(d, result, kind);
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'p')) {
		return NULL;
	}
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'r')) {
		return NULL;
	}
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'P')) {
		return NULL;
	}
	return result;
}

static Node *demangle_auto_diff_self_reordering_reabstraction_thunk(Dem *d) {
	Node *result = create_node(d, NK_AutoDiffSelfReorderingReabstractionThunk);
	add_child(d, result, pop_node_kind(d, NK_DependentGenericSignature));
	result = add_child(d, result, pop_node_kind(d, NK_Type));
	result = add_child(d, result, pop_node_kind(d, NK_Type));
	if (result) {
		swift_node_reverse_children(result, 0);
	}
	result = add_child(d, result, demangle_auto_diff_function_kind(d));
	return result;
}

static Node *demangle_differentiability_witness(Dem *d) {
	Node *result = create_node(d, NK_DifferentiabilityWitness);
	Node *optional_gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	Node *node;
	char kind;
	while ((node = pop_node(d))) {
		result = add_child(d, result, node);
	}
	swift_node_reverse_children(result, 0);
	switch (next_char(d)) {
	case 'f': kind = 'f'; break; /* Forward */
	case 'r': kind = 'r'; break; /* Reverse */
	case 'd': kind = 'd'; break; /* Normal */
	case 'l': kind = 'l'; break; /* Linear */
	default: return NULL;
	}
	result = add_child(d, result, create_node_index(d, NK_Index, (uint64_t)(unsigned char)kind));
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'p')) {
		return NULL;
	}
	result = add_child(d, result, demangle_index_subset(d));
	if (!next_if(d, 'r')) {
		return NULL;
	}
	add_child(d, result, optional_gen_sig);
	return result;
}

static Node *demangle_index_subset(Dem *d) {
	size_t start = d->pos;
	for (char c = peek_char(d); c == 'S' || c == 'U'; c = peek_char(d)) {
		next_char(d);
	}
	if (d->pos == start) {
		return NULL;
	}
	return create_node_text(d, NK_IndexSubset, swift_str_n(d->text.ptr + start, d->pos - start));
}

static Node *demangle_differentiable_function_type(Dem *d) {
	char kind;
	switch (next_char(d)) {
	case 'f': kind = 'f'; break;
	case 'r': kind = 'r'; break;
	case 'd': kind = 'd'; break;
	case 'l': kind = 'l'; break;
	default: return NULL;
	}
	return create_node_index(d, NK_DifferentiableFunctionType, (uint64_t)(unsigned char)kind);
}

/* Returns false on failure */
static bool demangle_bridged_method_params(Dem *d, SwiftCharVec *out) {
	if (next_if(d, '_')) {
		return false;
	}
	char kind = next_char(d);
	switch (kind) {
	case 'o':
	case 'p':
	case 'a':
	case 'm':
		swift_char_vec_push(out, ARENA(d), kind);
		break;
	default:
		return false;
	}
	while (!next_if(d, '_')) {
		char c = next_char(d);
		if (c != 'n' && c != 'b' && c != 'g') {
			return false;
		}
		swift_char_vec_push(out, ARENA(d), c);
	}
	return true;
}

static Node *demangle_generic_specialization(Dem *d, SwiftNodeKind spec_kind, Node *dropped_arguments) {
	Node *spec = demangle_spec_attributes(d, spec_kind);
	if (!spec) {
		return NULL;
	}
	if (dropped_arguments) {
		for (size_t i = 0; i < dropped_arguments->num_children; i++) {
			node_add(d, spec, dropped_arguments->children[i]);
		}
	}
	Node *ty_list = pop_type_list(d);
	if (!ty_list) {
		return NULL;
	}
	for (size_t i = 0; i < ty_list->num_children; i++) {
		node_add(d, spec, create_with_child(d, NK_GenericSpecializationParam, ty_list->children[i]));
	}
	return spec;
}

static Node *demangle_generic_specialization_with_dropped_arguments(Dem *d) {
	push_back(d);
	Node *tmp = create_node(d, NK_GenericSpecialization);
	while (next_if(d, 't')) {
		int n = demangle_natural(d);
		add_child(d, tmp, create_node_index(d, NK_DroppedArgument, n < 0 ? 0 : (uint64_t)n + 1));
	}
	SwiftNodeKind spec_kind;
	switch (next_char(d)) {
	case 'g': spec_kind = NK_GenericSpecialization; break;
	case 'G': spec_kind = NK_GenericSpecializationNotReAbstracted; break;
	case 'B': spec_kind = NK_GenericSpecializationInResilienceDomain; break;
	default: return NULL;
	}
	return demangle_generic_specialization(d, spec_kind, tmp);
}

static Node *demangle_function_specialization(Dem *d) {
	Node *spec = demangle_spec_attributes(d, NK_FunctionSignatureSpecialization);
	while (spec && !next_if(d, '_')) {
		spec = add_child(d, spec, demangle_func_spec_param(d, NK_FunctionSignatureSpecializationParam));
	}
	if (!next_if(d, 'n')) {
		spec = add_child(d, spec, demangle_func_spec_param(d, NK_FunctionSignatureSpecializationReturn));
	}
	if (!spec) {
		return NULL;
	}

	// Add the required parameters in reverse order.
	for (size_t idx = 0, num = spec->num_children; idx < num; ++idx) {
		Node *param = spec->children[num - idx - 1];
		if (param->kind != NK_FunctionSignatureSpecializationParam) {
			continue;
		}
		if (param->num_children == 0) {
			continue;
		}
		Node *kind_nd = swift_node_first_child(param);
		uint64_t param_kind = kind_nd->index;
		switch (param_kind) {
		case FSSPK_ConstantPropFunction:
		case FSSPK_ConstantPropGlobal:
		case FSSPK_ConstantPropString:
		case FSSPK_ConstantPropKeyPath:
		case FSSPK_ClosureProp: {
			size_t fixed_children = param->num_children;
			Node *ty;
			while ((ty = pop_node_kind(d, NK_Type))) {
				if (param_kind != FSSPK_ClosureProp && param_kind != FSSPK_ConstantPropKeyPath) {
					return NULL;
				}
				param = add_child(d, param, ty);
			}
			Node *name = pop_node_kind(d, NK_Identifier);
			if (!name) {
				return NULL;
			}
			SwiftStr text = name->text;
			if (param_kind == FSSPK_ConstantPropString && text.len && text.ptr[0] == '_') {
				// A '_' escapes a leading digit or '_' of a string constant.
				text = swift_str_drop_front(text, 1);
			}
			add_child(d, param, create_node_text(d, NK_FunctionSignatureSpecializationParamPayload, text));
			swift_node_reverse_children(param, fixed_children);
			break;
		}
		default:
			break;
		}
	}
	return spec;
}

static Node *create_param_kind(Dem *d, unsigned value) {
	return create_node_index(d, NK_FunctionSignatureSpecializationParamKind, value);
}

static Node *demangle_func_spec_param(Dem *d, SwiftNodeKind kind) {
	Node *param = create_node(d, kind);
	switch (next_char(d)) {
	case 'n':
		return param;
	case 'c':
		// Consumes an identifier and multiple type parameters.
		// The parameters will be added later.
		return add_child(d, param, create_param_kind(d, FSSPK_ClosureProp));
	case 'p': {
		switch (next_char(d)) {
		case 'f':
			// Consumes an identifier parameter, which will be added later.
			return add_child(d, param, create_param_kind(d, FSSPK_ConstantPropFunction));
		case 'g':
			// Consumes an identifier parameter, which will be added later.
			return add_child(d, param, create_param_kind(d, FSSPK_ConstantPropGlobal));
		case 'i':
			return add_func_spec_param_number(d, param, FSSPK_ConstantPropInteger);
		case 'd':
			return add_func_spec_param_number(d, param, FSSPK_ConstantPropFloat);
		case 's': {
			// Consumes an identifier parameter (the string constant),
			// which will be added later.
			const char *encoding = NULL;
			switch (next_char(d)) {
			case 'b': encoding = "u8"; break;
			case 'w': encoding = "u16"; break;
			case 'c': encoding = "objc"; break;
			default: return NULL;
			}
			add_child(d, param, create_param_kind(d, FSSPK_ConstantPropString));
			return add_child(d, param, create_node_cstr(d, NK_FunctionSignatureSpecializationParamPayload, encoding));
		}
		case 'k':
			// Consumes two types and a SHA1 identifier.
			return add_child(d, param, create_param_kind(d, FSSPK_ConstantPropKeyPath));
		default:
			return NULL;
		}
	}
	case 'e': {
		unsigned value = FSSPK_ExistentialToGeneric;
		if (next_if(d, 'D')) {
			value |= FSSPK_Dead;
		}
		if (next_if(d, 'G')) {
			value |= FSSPK_OwnedToGuaranteed;
		}
		if (next_if(d, 'O')) {
			value |= FSSPK_GuaranteedToOwned;
		}
		if (next_if(d, 'X')) {
			value |= FSSPK_SROA;
		}
		return add_child(d, param, create_param_kind(d, value));
	}
	case 'd': {
		unsigned value = FSSPK_Dead;
		if (next_if(d, 'G')) {
			value |= FSSPK_OwnedToGuaranteed;
		}
		if (next_if(d, 'O')) {
			value |= FSSPK_GuaranteedToOwned;
		}
		if (next_if(d, 'X')) {
			value |= FSSPK_SROA;
		}
		return add_child(d, param, create_param_kind(d, value));
	}
	case 'g': {
		unsigned value = FSSPK_OwnedToGuaranteed;
		if (next_if(d, 'X')) {
			value |= FSSPK_SROA;
		}
		return add_child(d, param, create_param_kind(d, value));
	}
	case 'o': {
		unsigned value = FSSPK_GuaranteedToOwned;
		if (next_if(d, 'X')) {
			value |= FSSPK_SROA;
		}
		return add_child(d, param, create_param_kind(d, value));
	}
	case 'x':
		return add_child(d, param, create_param_kind(d, FSSPK_SROA));
	case 'i':
		return add_child(d, param, create_param_kind(d, FSSPK_BoxToValue));
	case 's':
		return add_child(d, param, create_param_kind(d, FSSPK_BoxToStack));
	case 'r':
		return add_child(d, param, create_param_kind(d, FSSPK_InOutToOut));
	default:
		return NULL;
	}
}

static Node *add_func_spec_param_number(Dem *d, Node *param, unsigned kind) {
	node_add(d, param, create_param_kind(d, kind));
	size_t start = d->pos;
	while (swift_is_digit(peek_char(d))) {
		next_char(d);
	}
	if (d->pos == start) {
		return NULL;
	}
	return add_child(d, param, create_node_text(d, NK_FunctionSignatureSpecializationParamPayload, swift_str_n(d->text.ptr + start, d->pos - start)));
}

static Node *demangle_spec_attributes(Dem *d, SwiftNodeKind spec_kind) {
	bool is_serialized = next_if(d, 'q');
	bool async_removed = next_if(d, 'a');

	int pass_id = (int)next_char(d) - '0';
	if (pass_id < 0 || pass_id >= MAX_SPECIALIZATION_PASS) {
		return NULL;
	}

	Node *spec_nd = create_node(d, spec_kind);
	if (is_serialized) {
		node_add(d, spec_nd, create_node(d, NK_IsSerialized));
	}
	if (async_removed) {
		node_add(d, spec_nd, create_node(d, NK_AsyncRemoved));
	}
	node_add(d, spec_nd, create_node_index(d, NK_SpecializationPassID, (uint64_t)pass_id));
	return spec_nd;
}

static Node *demangle_outlined_no_vw(Dem *d, SwiftNodeKind kind) {
	Node *sig = pop_node_kind(d, NK_DependentGenericSignature);
	if (sig) {
		return create_with_children2(d, kind, pop_node_kind(d, NK_Type), sig);
	}
	return create_with_child(d, kind, pop_node_kind(d, NK_Type));
}

static Node *demangle_outlined_enum(Dem *d, SwiftNodeKind kind) {
	Node *enum_case_idx = demangle_index_as_node(d);
	Node *sig = pop_node_kind(d, NK_DependentGenericSignature);
	if (sig) {
		return create_with_children3(d, kind, pop_node_kind(d, NK_Type), sig, enum_case_idx);
	}
	return create_with_children2(d, kind, pop_node_kind(d, NK_Type), enum_case_idx);
}

static Node *demangle_witness(Dem *d) {
	char c = next_char(d);
	switch (c) {
	case 'C':
		return create_with_child(d, NK_EnumCase, pop_node_pred(d, is_entity));
	case 'V':
		return create_with_child(d, NK_ValueWitnessTable, pop_node_kind(d, NK_Type));
	case 'v': {
		unsigned directness;
		switch (next_char(d)) {
		case 'd': directness = DIRECTNESS_DIRECT; break;
		case 'i': directness = DIRECTNESS_INDIRECT; break;
		default: return NULL;
		}
		return create_with_children2(d, NK_FieldOffset,
			create_node_index(d, NK_Directness, directness),
			pop_node_pred(d, is_entity));
	}
	case 'S':
		return create_with_child(d, NK_ProtocolSelfConformanceWitnessTable, pop_protocol(d));
	case 'P':
		return create_with_child(d, NK_ProtocolWitnessTable, pop_protocol_conformance(d));
	case 'p':
		return create_with_child(d, NK_ProtocolWitnessTablePattern, pop_protocol_conformance(d));
	case 'G':
		return create_with_child(d, NK_GenericProtocolWitnessTable, pop_protocol_conformance(d));
	case 'I':
		return create_with_child(d, NK_GenericProtocolWitnessTableInstantiationFunction, pop_protocol_conformance(d));
	case 'r':
		return create_with_child(d, NK_ResilientProtocolWitnessTable, pop_protocol_conformance(d));
	case 'l': {
		Node *conf = pop_protocol_conformance(d);
		Node *type = pop_node_kind(d, NK_Type);
		return create_with_children2(d, NK_LazyProtocolWitnessTableAccessor, type, conf);
	}
	case 'L': {
		Node *conf = pop_protocol_conformance(d);
		Node *type = pop_node_kind(d, NK_Type);
		return create_with_children2(d, NK_LazyProtocolWitnessTableCacheVariable, type, conf);
	}
	case 'a':
		return create_with_child(d, NK_ProtocolWitnessTableAccessor, pop_protocol_conformance(d));
	case 't': {
		Node *name = pop_node_pred(d, is_decl_name);
		Node *conf = pop_protocol_conformance(d);
		return create_with_children2(d, NK_AssociatedTypeMetadataAccessor, conf, name);
	}
	case 'T': {
		Node *proto_ty = pop_node_kind(d, NK_Type);
		Node *conforming_type = pop_assoc_type_path(d);
		Node *conf = pop_protocol_conformance(d);
		return create_with_children3(d, NK_AssociatedTypeWitnessTableAccessor, conf, conforming_type, proto_ty);
	}
	case 'b': {
		Node *proto_ty = pop_node_kind(d, NK_Type);
		Node *conf = pop_protocol_conformance(d);
		return create_with_children2(d, NK_BaseWitnessTableAccessor, conf, proto_ty);
	}
	case 'O': {
		switch (next_char(d)) {
		case 'C': return demangle_outlined_no_vw(d, NK_OutlinedInitializeWithCopyNoValueWitness);
		case 'D': return demangle_outlined_no_vw(d, NK_OutlinedAssignWithTakeNoValueWitness);
		case 'F': return demangle_outlined_no_vw(d, NK_OutlinedAssignWithCopyNoValueWitness);
		case 'H': return demangle_outlined_no_vw(d, NK_OutlinedDestroyNoValueWitness);
		case 'y': return demangle_outlined_no_vw(d, NK_OutlinedCopy);
		case 'e': return demangle_outlined_no_vw(d, NK_OutlinedConsume);
		case 'r': return demangle_outlined_no_vw(d, NK_OutlinedRetain);
		case 's': return demangle_outlined_no_vw(d, NK_OutlinedRelease);
		case 'b': return demangle_outlined_no_vw(d, NK_OutlinedInitializeWithTake);
		case 'c': return demangle_outlined_no_vw(d, NK_OutlinedInitializeWithCopy);
		case 'd': return demangle_outlined_no_vw(d, NK_OutlinedAssignWithTake);
		case 'f': return demangle_outlined_no_vw(d, NK_OutlinedAssignWithCopy);
		case 'h': return demangle_outlined_no_vw(d, NK_OutlinedDestroy);
		case 'g': return demangle_outlined_no_vw(d, NK_OutlinedEnumGetTag);
		case 'i': return demangle_outlined_enum(d, NK_OutlinedEnumTagStore);
		case 'j': return demangle_outlined_enum(d, NK_OutlinedEnumProjectDataForLoad);
		default: return NULL;
		}
	}
	case 'Z':
	case 'z': {
		Node *decl_list = create_node(d, NK_GlobalVariableOnceDeclList);
		SwiftNodeVec vars = { NULL, 0, 0 };
		while (pop_node_kind(d, NK_FirstElementMarker)) {
			Node *identifier = pop_node_pred(d, is_decl_name);
			if (!identifier) {
				return NULL;
			}
			swift_node_vec_push(&vars, ARENA(d), identifier);
		}
		for (size_t i = vars.len; i-- > 0;) {
			node_add(d, decl_list, vars.items[i]);
		}
		Node *context = pop_context(d);
		if (!context) {
			return NULL;
		}
		SwiftNodeKind kind = c == 'Z' ? NK_GlobalVariableOnceFunction : NK_GlobalVariableOnceToken;
		return create_with_children2(d, kind, context, decl_list);
	}
	case 'J':
		return demangle_differentiability_witness(d);
	default:
		return NULL;
	}
}

static Node *demangle_special_type(Dem *d) {
	char special_char = next_char(d);
	switch (special_char) {
	case 'E':
		return pop_function_type(d, NK_NoEscapeFunctionType, false);
	case 'A':
		return pop_function_type(d, NK_EscapingAutoClosureType, false);
	case 'f':
		return pop_function_type(d, NK_ThinFunctionType, false);
	case 'K':
		return pop_function_type(d, NK_AutoClosureType, false);
	case 'U':
		return pop_function_type(d, NK_UncurriedFunctionType, false);
	case 'L':
		return pop_function_type(d, NK_EscapingObjCBlock, false);
	case 'B':
		return pop_function_type(d, NK_ObjCBlock, false);
	case 'C':
		return pop_function_type(d, NK_CFunctionPointer, false);
	case 'g':
	case 'G':
		return demangle_extended_existential_shape(d, special_char);
	case 'j':
		return demangle_symbolic_extended_existential_type(d);
	case 'z':
		switch (next_char(d)) {
		case 'B':
			return pop_function_type(d, NK_ObjCBlock, true);
		case 'C':
			return pop_function_type(d, NK_CFunctionPointer, true);
		default:
			return NULL;
		}
	case 'o':
		return create_type(d, create_with_child(d, NK_Unowned, pop_node_kind(d, NK_Type)));
	case 'u':
		return create_type(d, create_with_child(d, NK_Unmanaged, pop_node_kind(d, NK_Type)));
	case 'w':
		return create_type(d, create_with_child(d, NK_Weak, pop_node_kind(d, NK_Type)));
	case 'b':
		return create_type(d, create_with_child(d, NK_SILBoxType, pop_node_kind(d, NK_Type)));
	case 'D':
		return create_type(d, create_with_child(d, NK_DynamicSelf, pop_node_kind(d, NK_Type)));
	case 'M': {
		Node *mtr = demangle_metatype_representation(d);
		Node *type = pop_node_kind(d, NK_Type);
		return create_type(d, create_with_children2(d, NK_Metatype, mtr, type));
	}
	case 'm': {
		Node *mtr = demangle_metatype_representation(d);
		Node *type = pop_node_kind(d, NK_Type);
		return create_type(d, create_with_children2(d, NK_ExistentialMetatype, mtr, type));
	}
	case 'P': {
		Node *reqs = demangle_constrained_existential_requirement_list(d);
		Node *base = pop_node_kind(d, NK_Type);
		return create_type(d, create_with_children2(d, NK_ConstrainedExistential, base, reqs));
	}
	case 'p':
		return create_type(d, create_with_child(d, NK_ExistentialMetatype, pop_node_kind(d, NK_Type)));
	case 'c': {
		Node *superclass = pop_node_kind(d, NK_Type);
		Node *protocols = demangle_protocol_list(d);
		return create_type(d, create_with_children2(d, NK_ProtocolListWithClass, protocols, superclass));
	}
	case 'l': {
		Node *protocols = demangle_protocol_list(d);
		return create_type(d, create_with_child(d, NK_ProtocolListWithAnyObject, protocols));
	}
	case 'X':
	case 'x': {
		// SIL box types.
		Node *signature = NULL, *generic_args = NULL;
		if (special_char == 'X') {
			signature = pop_node_kind(d, NK_DependentGenericSignature);
			if (!signature) {
				return NULL;
			}
			generic_args = pop_type_list(d);
			if (!generic_args) {
				return NULL;
			}
		}

		Node *field_types = pop_type_list(d);
		if (!field_types) {
			return NULL;
		}
		// Build layout.
		Node *layout = create_node(d, NK_SILBoxLayout);
		for (size_t i = 0, e = field_types->num_children; i < e; ++i) {
			Node *field_type = field_types->children[i];
			bool is_mutable = false;
			Node *first = swift_node_child(field_type, 0);
			// 'inout' typelist mangling is used to represent mutable fields.
			if (first && first->kind == NK_InOut) {
				is_mutable = true;
				field_type = create_type(d, swift_node_child(first, 0));
			}
			Node *field = create_node(d, is_mutable ? NK_SILBoxMutableField : NK_SILBoxImmutableField);
			node_add(d, field, field_type);
			node_add(d, layout, field);
		}
		Node *box_ty = create_node(d, NK_SILBoxTypeWithLayout);
		node_add(d, box_ty, layout);
		if (signature) {
			node_add(d, box_ty, signature);
			node_add(d, box_ty, generic_args);
		}
		return create_type(d, box_ty);
	}
	case 'Y':
		return demangle_any_generic_type(d, NK_OtherNominalType);
	case 'Z': {
		Node *types = pop_type_list(d);
		Node *name = pop_node_kind(d, NK_Identifier);
		Node *parent = pop_context(d);
		Node *anon = create_node(d, NK_AnonymousContext);
		anon = add_child(d, anon, name);
		anon = add_child(d, anon, parent);
		anon = add_child(d, anon, types);
		return anon;
	}
	case 'e':
		return create_type(d, create_node(d, NK_ErrorType));
	case 'S':
		// Sugared type for debugger.
		switch (next_char(d)) {
		case 'q':
			return create_type(d, create_with_child(d, NK_SugaredOptional, pop_node_kind(d, NK_Type)));
		case 'a':
			return create_type(d, create_with_child(d, NK_SugaredArray, pop_node_kind(d, NK_Type)));
		case 'A': {
			Node *element = pop_node_kind(d, NK_Type);
			Node *count = pop_node_kind(d, NK_Type);
			return create_type(d, create_with_children2(d, NK_SugaredInlineArray, count, element));
		}
		case 'D': {
			Node *value = pop_node_kind(d, NK_Type);
			Node *key = pop_node_kind(d, NK_Type);
			return create_type(d, create_with_children2(d, NK_SugaredDictionary, key, value));
		}
		case 'p':
			return create_type(d, create_with_child(d, NK_SugaredParen, pop_node_kind(d, NK_Type)));
		default:
			return NULL;
		}
	default:
		return NULL;
	}
}

static Node *demangle_symbolic_extended_existential_type(Dem *d) {
	Node *retroactive_conformances = pop_retroactive_conformances(d);
	Node *args = create_node(d, NK_TypeList);
	Node *ty;
	while ((ty = pop_node_kind(d, NK_Type))) {
		node_add(d, args, ty);
	}
	swift_node_reverse_children(args, 0);

	Node *shape = pop_node(d);
	if (!shape) {
		return NULL;
	}
	if (shape->kind != NK_UniqueExtendedExistentialTypeShapeSymbolicReference &&
		shape->kind != NK_NonUniqueExtendedExistentialTypeShapeSymbolicReference) {
		return NULL;
	}

	Node *existential_type;
	if (!retroactive_conformances) {
		existential_type = create_with_children2(d, NK_SymbolicExtendedExistentialType, shape, args);
	} else {
		existential_type = create_with_children3(d, NK_SymbolicExtendedExistentialType, shape, args, retroactive_conformances);
	}
	return create_type(d, existential_type);
}

static Node *demangle_extended_existential_shape(Dem *d, char node_kind) {
	Node *type = pop_node_kind(d, NK_Type);
	Node *gen_sig = NULL;
	if (node_kind == 'G') {
		gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	}
	if (gen_sig) {
		return create_with_children2(d, NK_ExtendedExistentialTypeShape, gen_sig, type);
	}
	return create_with_child(d, NK_ExtendedExistentialTypeShape, type);
}

static Node *demangle_metatype_representation(Dem *d) {
	switch (next_char(d)) {
	case 't':
		return create_node_cstr(d, NK_MetatypeRepresentation, "@thin");
	case 'T':
		return create_node_cstr(d, NK_MetatypeRepresentation, "@thick");
	case 'o':
		return create_node_cstr(d, NK_MetatypeRepresentation, "@objc_metatype");
	default:
		return NULL;
	}
}

static Node *demangle_accessor(Dem *d, Node *child_node) {
	SwiftNodeKind kind;
	switch (next_char(d)) {
	case 'm': kind = NK_MaterializeForSet; break;
	case 's': kind = NK_Setter; break;
	case 'g': kind = NK_Getter; break;
	case 'G': kind = NK_GlobalGetter; break;
	case 'w': kind = NK_WillSet; break;
	case 'W': kind = NK_DidSet; break;
	case 'r': kind = NK_ReadAccessor; break;
	case 'y': kind = NK_Read2Accessor; break;
	case 'M': kind = NK_ModifyAccessor; break;
	case 'x': kind = NK_Modify2Accessor; break;
	case 'i': kind = NK_InitAccessor; break;
	case 'a':
		switch (next_char(d)) {
		case 'O': kind = NK_OwningMutableAddressor; break;
		case 'o': kind = NK_NativeOwningMutableAddressor; break;
		case 'P': kind = NK_NativePinningMutableAddressor; break;
		case 'u': kind = NK_UnsafeMutableAddressor; break;
		default: return NULL;
		}
		break;
	case 'l':
		switch (next_char(d)) {
		case 'O': kind = NK_OwningAddressor; break;
		case 'o': kind = NK_NativeOwningAddressor; break;
		case 'p': kind = NK_NativePinningAddressor; break;
		case 'u': kind = NK_UnsafeAddressor; break;
		default: return NULL;
		}
		break;
	case 'p': // Pseudo-accessor referring to the variable/subscript itself
		return child_node;
	default:
		return NULL;
	}
	return create_with_child(d, kind, child_node);
}

typedef enum entity_args_e {
	ARGS_NONE,
	ARGS_TYPE_AND_MAYBE_PRIVATE_NAME,
	ARGS_TYPE_AND_INDEX,
	ARGS_INDEX,
} EntityArgs;

static Node *demangle_function_entity(Dem *d) {
	EntityArgs args;
	SwiftNodeKind kind = NK_EmptyList;
	switch (next_char(d)) {
	case 'D':
		args = ARGS_NONE;
		kind = NK_Deallocator;
		break;
	case 'd':
		args = ARGS_NONE;
		kind = NK_Destructor;
		break;
	case 'Z':
		args = ARGS_NONE;
		kind = NK_IsolatedDeallocator;
		break;
	case 'E':
		args = ARGS_NONE;
		kind = NK_IVarDestroyer;
		break;
	case 'e':
		args = ARGS_NONE;
		kind = NK_IVarInitializer;
		break;
	case 'i':
		args = ARGS_NONE;
		kind = NK_Initializer;
		break;
	case 'C':
		args = ARGS_TYPE_AND_MAYBE_PRIVATE_NAME;
		kind = NK_Allocator;
		break;
	case 'c':
		args = ARGS_TYPE_AND_MAYBE_PRIVATE_NAME;
		kind = NK_Constructor;
		break;
	case 'U':
		args = ARGS_TYPE_AND_INDEX;
		kind = NK_ExplicitClosure;
		break;
	case 'u':
		args = ARGS_TYPE_AND_INDEX;
		kind = NK_ImplicitClosure;
		break;
	case 'A':
		args = ARGS_INDEX;
		kind = NK_DefaultArgumentInitializer;
		break;
	case 'm': return demangle_entity(d, NK_Macro);
	case 'M': return demangle_macro_expansion(d);
	case 'p': return demangle_entity(d, NK_GenericTypeParamDecl);
	case 'P':
		args = ARGS_NONE;
		kind = NK_PropertyWrapperBackingInitializer;
		break;
	case 'W':
		args = ARGS_NONE;
		kind = NK_PropertyWrapperInitFromProjectedValue;
		break;
	default: return NULL;
	}

	Node *name_or_index = NULL, *param_type = NULL, *label_list = NULL;
	switch (args) {
	case ARGS_NONE:
		break;
	case ARGS_TYPE_AND_MAYBE_PRIVATE_NAME:
		name_or_index = pop_node_kind(d, NK_PrivateDeclName);
		param_type = pop_node_kind(d, NK_Type);
		label_list = pop_function_param_labels(d, param_type);
		break;
	case ARGS_TYPE_AND_INDEX:
		name_or_index = demangle_index_as_node(d);
		param_type = pop_node_kind(d, NK_Type);
		break;
	case ARGS_INDEX:
		name_or_index = demangle_index_as_node(d);
		break;
	}
	Node *entity = create_with_child(d, kind, pop_context(d));
	switch (args) {
	case ARGS_NONE:
		break;
	case ARGS_INDEX:
		entity = add_child(d, entity, name_or_index);
		break;
	case ARGS_TYPE_AND_MAYBE_PRIVATE_NAME:
		add_child(d, entity, label_list);
		entity = add_child(d, entity, param_type);
		add_child(d, entity, name_or_index);
		break;
	case ARGS_TYPE_AND_INDEX:
		entity = add_child(d, entity, name_or_index);
		entity = add_child(d, entity, param_type);
		break;
	}
	return entity;
}

static Node *demangle_entity(Dem *d, SwiftNodeKind kind) {
	Node *type = pop_node_kind(d, NK_Type);
	Node *label_list = pop_function_param_labels(d, type);
	Node *name = pop_node_pred(d, is_decl_name);
	Node *context = pop_context(d);
	Node *result = label_list
		? create_with_children4(d, kind, context, name, label_list, type)
		: create_with_children3(d, kind, context, name, type);
	return set_parent_for_opaque_return_type_nodes(d, result, type);
}

static Node *demangle_variable(Dem *d) {
	Node *variable = demangle_entity(d, NK_Variable);
	return demangle_accessor(d, variable);
}

static Node *demangle_subscript(Dem *d) {
	Node *private_name = pop_node_kind(d, NK_PrivateDeclName);
	Node *type = pop_node_kind(d, NK_Type);
	Node *label_list = pop_function_param_labels(d, type);
	Node *context = pop_context(d);

	if (!type) {
		return NULL;
	}

	Node *subscript = create_node(d, NK_Subscript);
	subscript = add_child(d, subscript, context);
	add_child(d, subscript, label_list);
	subscript = add_child(d, subscript, type);
	add_child(d, subscript, private_name);

	subscript = set_parent_for_opaque_return_type_nodes(d, subscript, type);
	return demangle_accessor(d, subscript);
}

static Node *demangle_protocol_list(Dem *d) {
	Node *type_list = create_node(d, NK_TypeList);
	Node *proto_list = create_with_child(d, NK_ProtocolList, type_list);
	if (!pop_node_kind(d, NK_EmptyList)) {
		bool first_elem = false;
		do {
			first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
			Node *proto = pop_protocol(d);
			if (!proto) {
				return NULL;
			}
			node_add(d, type_list, proto);
		} while (!first_elem);
		swift_node_reverse_children(type_list, 0);
	}
	return proto_list;
}

static Node *demangle_protocol_list_type(Dem *d) {
	Node *proto_list = demangle_protocol_list(d);
	return create_type(d, proto_list);
}

static Node *demangle_constrained_existential_requirement_list(Dem *d) {
	Node *req_list = create_node(d, NK_ConstrainedExistentialRequirementList);
	bool first_elem = false;
	do {
		first_elem = pop_node_kind(d, NK_FirstElementMarker) != NULL;
		Node *req = pop_node_pred(d, is_requirement);
		if (!req) {
			return NULL;
		}
		node_add(d, req_list, req);
	} while (!first_elem);
	swift_node_reverse_children(req_list, 0);
	return req_list;
}

static Node *demangle_generic_signature(Dem *d, bool has_param_counts) {
	Node *sig = create_node(d, NK_DependentGenericSignature);
	Node *req;
	if (has_param_counts) {
		while (!next_if(d, 'l')) {
			int count = 0;
			if (!next_if(d, 'z')) {
				count = demangle_index(d) + 1;
			}
			if (count < 0) {
				return NULL;
			}
			node_add(d, sig, create_node_index(d, NK_DependentGenericParamCount, (uint64_t)count));
		}
	} else {
		node_add(d, sig, create_node_index(d, NK_DependentGenericParamCount, 1));
	}
	size_t num_counts = sig->num_children;
	while ((req = pop_node_pred(d, is_requirement))) {
		node_add(d, sig, req);
	}
	swift_node_reverse_children(sig, num_counts);
	return sig;
}

typedef enum req_type_kind_e {
	REQ_TYPE_GENERIC,
	REQ_TYPE_ASSOC,
	REQ_TYPE_COMPOUND_ASSOC,
	REQ_TYPE_SUBSTITUTION,
} ReqTypeKind;

typedef enum req_constraint_kind_e {
	REQ_PROTOCOL,
	REQ_BASE_CLASS,
	REQ_SAME_TYPE,
	REQ_SAME_SHAPE,
	REQ_LAYOUT,
	REQ_PACK_MARKER,
	REQ_INVERSE,
	REQ_VALUE_MARKER,
} ReqConstraintKind;

static Node *demangle_generic_requirement(Dem *d) {
	ReqTypeKind type_kind;
	ReqConstraintKind constraint_kind;
	Node *inverse_kind = NULL;

	switch (next_char(d)) {
	case 'V':
		constraint_kind = REQ_VALUE_MARKER;
		type_kind = REQ_TYPE_GENERIC;
		break;
	case 'v':
		constraint_kind = REQ_PACK_MARKER;
		type_kind = REQ_TYPE_GENERIC;
		break;
	case 'c':
		constraint_kind = REQ_BASE_CLASS;
		type_kind = REQ_TYPE_ASSOC;
		break;
	case 'C':
		constraint_kind = REQ_BASE_CLASS;
		type_kind = REQ_TYPE_COMPOUND_ASSOC;
		break;
	case 'b':
		constraint_kind = REQ_BASE_CLASS;
		type_kind = REQ_TYPE_GENERIC;
		break;
	case 'B':
		constraint_kind = REQ_BASE_CLASS;
		type_kind = REQ_TYPE_SUBSTITUTION;
		break;
	case 't':
		constraint_kind = REQ_SAME_TYPE;
		type_kind = REQ_TYPE_ASSOC;
		break;
	case 'T':
		constraint_kind = REQ_SAME_TYPE;
		type_kind = REQ_TYPE_COMPOUND_ASSOC;
		break;
	case 's':
		constraint_kind = REQ_SAME_TYPE;
		type_kind = REQ_TYPE_GENERIC;
		break;
	case 'S':
		constraint_kind = REQ_SAME_TYPE;
		type_kind = REQ_TYPE_SUBSTITUTION;
		break;
	case 'm':
		constraint_kind = REQ_LAYOUT;
		type_kind = REQ_TYPE_ASSOC;
		break;
	case 'M':
		constraint_kind = REQ_LAYOUT;
		type_kind = REQ_TYPE_COMPOUND_ASSOC;
		break;
	case 'l':
		constraint_kind = REQ_LAYOUT;
		type_kind = REQ_TYPE_GENERIC;
		break;
	case 'L':
		constraint_kind = REQ_LAYOUT;
		type_kind = REQ_TYPE_SUBSTITUTION;
		break;
	case 'p':
		constraint_kind = REQ_PROTOCOL;
		type_kind = REQ_TYPE_ASSOC;
		break;
	case 'P':
		constraint_kind = REQ_PROTOCOL;
		type_kind = REQ_TYPE_COMPOUND_ASSOC;
		break;
	case 'Q':
		constraint_kind = REQ_PROTOCOL;
		type_kind = REQ_TYPE_SUBSTITUTION;
		break;
	case 'h':
		constraint_kind = REQ_SAME_SHAPE;
		type_kind = REQ_TYPE_GENERIC;
		break;
	case 'i':
		constraint_kind = REQ_INVERSE;
		type_kind = REQ_TYPE_GENERIC;
		inverse_kind = demangle_index_as_node(d);
		if (!inverse_kind) {
			return NULL;
		}
		break;
	case 'I':
		constraint_kind = REQ_INVERSE;
		type_kind = REQ_TYPE_SUBSTITUTION;
		inverse_kind = demangle_index_as_node(d);
		if (!inverse_kind) {
			return NULL;
		}
		break;
	default:
		constraint_kind = REQ_PROTOCOL;
		type_kind = REQ_TYPE_GENERIC;
		push_back(d);
		break;
	}

	Node *constr_ty = NULL;
	switch (type_kind) {
	case REQ_TYPE_GENERIC:
		constr_ty = create_type(d, demangle_generic_param_index(d));
		break;
	case REQ_TYPE_ASSOC:
		constr_ty = demangle_associated_type_simple(d, demangle_generic_param_index(d));
		add_substitution(d, constr_ty);
		break;
	case REQ_TYPE_COMPOUND_ASSOC:
		constr_ty = demangle_associated_type_compound(d, demangle_generic_param_index(d));
		add_substitution(d, constr_ty);
		break;
	case REQ_TYPE_SUBSTITUTION:
		constr_ty = pop_node_kind(d, NK_Type);
		break;
	}

	switch (constraint_kind) {
	case REQ_VALUE_MARKER:
		return create_with_children2(d, NK_DependentGenericParamValueMarker, constr_ty, pop_node_kind(d, NK_Type));
	case REQ_PACK_MARKER:
		return create_with_child(d, NK_DependentGenericParamPackMarker, constr_ty);
	case REQ_PROTOCOL:
		return create_with_children2(d, NK_DependentGenericConformanceRequirement, constr_ty, pop_protocol(d));
	case REQ_INVERSE:
		return create_with_children2(d, NK_DependentGenericInverseConformanceRequirement, constr_ty, inverse_kind);
	case REQ_BASE_CLASS:
		return create_with_children2(d, NK_DependentGenericConformanceRequirement, constr_ty, pop_node_kind(d, NK_Type));
	case REQ_SAME_TYPE:
		return create_with_children2(d, NK_DependentGenericSameTypeRequirement, constr_ty, pop_node_kind(d, NK_Type));
	case REQ_SAME_SHAPE:
		return create_with_children2(d, NK_DependentGenericSameShapeRequirement, constr_ty, pop_node_kind(d, NK_Type));
	case REQ_LAYOUT: {
		char c = next_char(d);
		Node *size = NULL;
		Node *alignment = NULL;
		const char *name = NULL;
		if (c == 'U') {
			name = "U";
		} else if (c == 'R') {
			name = "R";
		} else if (c == 'N') {
			name = "N";
		} else if (c == 'C') {
			name = "C";
		} else if (c == 'D') {
			name = "D";
		} else if (c == 'T') {
			name = "T";
		} else if (c == 'B') {
			name = "B";
		} else if (c == 'E') {
			size = demangle_index_as_node(d);
			if (!size) {
				return NULL;
			}
			alignment = demangle_index_as_node(d);
			name = "E";
		} else if (c == 'e') {
			size = demangle_index_as_node(d);
			if (!size) {
				return NULL;
			}
			name = "e";
		} else if (c == 'M') {
			size = demangle_index_as_node(d);
			if (!size) {
				return NULL;
			}
			alignment = demangle_index_as_node(d);
			name = "M";
		} else if (c == 'm') {
			size = demangle_index_as_node(d);
			if (!size) {
				return NULL;
			}
			name = "m";
		} else if (c == 'S') {
			size = demangle_index_as_node(d);
			if (!size) {
				return NULL;
			}
			name = "S";
		} else {
			// Unknown layout constraint.
			return NULL;
		}

		Node *name_node = create_node_cstr(d, NK_Identifier, name);
		Node *layout_requirement = create_with_children2(d, NK_DependentGenericLayoutRequirement, constr_ty, name_node);
		if (size) {
			add_child(d, layout_requirement, size);
		}
		if (alignment) {
			add_child(d, layout_requirement, alignment);
		}
		return layout_requirement;
	}
	}
	return NULL;
}

static Node *demangle_generic_type(Dem *d) {
	Node *gen_sig = pop_node_kind(d, NK_DependentGenericSignature);
	Node *ty = pop_node_kind(d, NK_Type);
	return create_type(d, create_with_children2(d, NK_DependentGenericType, gen_sig, ty));
}

/* Value witness codes: the index in this table is the value witness kind */
static const char value_witness_codes[][3] = {
	"al",
	"ca",
	"ta",
	"de",
	"xx",
	"XX",
	"Xx",
	"CP",
	"Cp",
	"cp",
	"Tk",
	"tk",
	"pr",
	"TK",
	"Cc",
	"Tt",
	"tT",
	"xs",
	"xg",
	"ug",
	"up",
	"ui",
	"et",
	"st",
};

int swift_value_witness_from_code(SwiftStr code) {
	for (size_t i = 0; i < RZ_ARRAY_SIZE(value_witness_codes); i++) {
		if (swift_str_eq_c(code, value_witness_codes[i])) {
			return (int)i;
		}
	}
	return -1;
}

static Node *demangle_value_witness(Dem *d) {
	char code[2];
	code[0] = next_char(d);
	code[1] = next_char(d);
	int kind = swift_value_witness_from_code(swift_str_n(code, 2));
	if (kind < 0) {
		return NULL;
	}
	Node *vw = create_node(d, NK_ValueWitness);
	add_child(d, vw, create_node_index(d, NK_Index, (uint64_t)kind));
	return add_child(d, vw, pop_node_kind(d, NK_Type));
}

static bool is_macro_expansion_node_kind(SwiftNodeKind kind) {
	return kind == NK_AccessorAttachedMacroExpansion ||
		kind == NK_MemberAttributeAttachedMacroExpansion ||
		kind == NK_FreestandingMacroExpansion ||
		kind == NK_MemberAttachedMacroExpansion ||
		kind == NK_PeerAttachedMacroExpansion ||
		kind == NK_ConformanceAttachedMacroExpansion ||
		kind == NK_ExtensionAttachedMacroExpansion ||
		kind == NK_MacroExpansionLoc;
}

static Node *demangle_macro_expansion(Dem *d) {
	SwiftNodeKind kind;
	bool is_attached;
	bool is_freestanding;
	switch (next_char(d)) {
	/* attached macro roles */
	case 'a':
		kind = NK_AccessorAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'r':
		kind = NK_MemberAttributeAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'm':
		kind = NK_MemberAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'p':
		kind = NK_PeerAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'c':
		kind = NK_ConformanceAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'e':
		kind = NK_ExtensionAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'q':
		kind = NK_PreambleAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'b':
		kind = NK_BodyAttachedMacroExpansion;
		is_attached = true;
		is_freestanding = false;
		break;
	case 'f':
		kind = NK_FreestandingMacroExpansion;
		is_attached = false;
		is_freestanding = true;
		break;
	case 'u':
		kind = NK_MacroExpansionUniqueName;
		is_attached = false;
		is_freestanding = false;
		break;
	case 'X': {
		kind = NK_MacroExpansionLoc;
		int line = demangle_index(d);
		int col = demangle_index(d);
		Node *line_node = create_node_index(d, NK_Index, (uint64_t)(int64_t)line);
		Node *col_node = create_node_index(d, NK_Index, (uint64_t)(int64_t)col);
		Node *buffer = pop_node_kind(d, NK_Identifier);
		Node *module = pop_node_kind(d, NK_Identifier);
		return create_with_children4(d, kind, module, buffer, line_node, col_node);
	}
	default:
		return NULL;
	}

	Node *macro_name = pop_node_kind(d, NK_Identifier);
	Node *private_discriminator = NULL;
	if (is_freestanding) {
		private_discriminator = pop_node_kind(d, NK_PrivateDeclName);
	}
	Node *attached_name = NULL;
	if (is_attached) {
		attached_name = pop_node_pred(d, is_decl_name);
	}
	Node *context = pop_node_pred(d, is_macro_expansion_node_kind);
	if (!context) {
		context = pop_context(d);
	}
	Node *discriminator = demangle_index_as_node(d);
	Node *result;
	if (is_attached && attached_name) {
		result = create_with_children4(d, kind, context, attached_name, macro_name, discriminator);
	} else {
		result = create_with_children3(d, kind, context, macro_name, discriminator);
	}
	if (private_discriminator) {
		if (!result) {
			swift_arena_fail(ARENA(d));
			return NULL;
		}
		node_add(d, result, private_discriminator);
	}
	return result;
}

static Node *demangle_integer_type(Dem *d) {
	Node *integer = NULL;
	switch (peek_char(d)) {
	case 'n':
		next_char(d);
		integer = create_node_index(d, NK_NegativeInteger, (uint64_t)(int64_t)(-demangle_index(d)));
		break;
	default:
		integer = create_node_index(d, NK_Integer, (uint64_t)(int64_t)demangle_index(d));
		break;
	}
	return create_type(d, integer);
}
