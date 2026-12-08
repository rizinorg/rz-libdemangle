// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef SWIFT_PRINTER_H
#define SWIFT_PRINTER_H

#include "swift_node.h"

#define SWIFT_PRINTER_MAX_DEPTH 256u

/**
 * Printing options. Use swift_demangle_options_default()
 * to get the same defaults as the swift demangler.
 */
typedef struct swift_demangle_options_s {
	bool synthesize_sugar_on_types;
	bool qualify_entities;
	bool display_extension_contexts;
	bool display_unmangled_suffix;
	bool display_module_names;
	bool display_generic_specializations;
	bool display_protocol_conformances;
	bool display_where_clauses;
	bool display_entity_types;
	bool display_local_name_contexts;
	bool shorten_partial_apply;
	bool shorten_thunk;
	bool shorten_value_witness;
	bool shorten_archetype;
	bool show_private_discriminators;
	bool show_function_argument_types;
	bool display_debugger_generated_module;
	bool display_stdlib_module;
	bool display_objc_module;
	bool print_for_type_name;
	bool show_async_resume_partial;
	bool show_closure_signature;
	/** Module name that is not printed as context (empty by default) */
	const char *hiding_current_module;
} SwiftDemangleOptions;

/** Returns the default demangle options. */
SwiftDemangleOptions swift_demangle_options_default(void);

/**
 * Writes the name of a generic parameter (A, B, ..., Z, BA, ...; plus the
 * depth when not zero) into the buffer.
 */
void swift_generic_parameter_name(SwiftStrBuf *sb, uint64_t depth, uint64_t index);

/**
 * Prints a node tree into a heap allocated string.
 * @return the string (caller frees it) or NULL when the tree is invalid,
 *         when the output is empty or on allocation failure.
 */
char *swift_node_to_string(SwiftNode *root, const SwiftDemangleOptions *options);

/** Like swift_node_to_string(), starting at the given printer depth. */
char *swift_node_to_string_at_depth(SwiftNode *root, const SwiftDemangleOptions *options, unsigned depth);

#endif /* SWIFT_PRINTER_H */
