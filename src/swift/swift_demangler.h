// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef SWIFT_DEMANGLER_H
#define SWIFT_DEMANGLER_H

#include "swift_node.h"
#include "swift_objc_style.h"

#define SWIFT_MAX_NUM_WORDS       26
#define SWIFT_DEMANGLER_MAX_DEPTH 1024u

typedef enum swift_mangling_flavor_e {
	SWIFT_MANGLING_FLAVOR_DEFAULT = 0, /* ABI stable $s prefix */
	SWIFT_MANGLING_FLAVOR_EMBEDDED, /* embedded swift $e prefix */
} SwiftManglingFlavor;

/**
 * Demangler state. The arena owns all the nodes created while demangling;
 * they stay valid until swift_demangler_fini() is called.
 */
typedef struct swift_demangler_s {
	SwiftArena arena;
	SwiftStr text;
	size_t pos;
	bool is_old_function_type_mangling;
	SwiftManglingFlavor flavor;
	SwiftNodeVec node_stack;
	SwiftNodeVec substitutions;
	SwiftStr words[SWIFT_MAX_NUM_WORDS];
	size_t num_words;
} SwiftDemangler;

void swift_demangler_init(SwiftDemangler *dem);
void swift_demangler_fini(SwiftDemangler *dem);

/**
 * Demangles a symbol (with prefix) into a node tree.
 * Old style "_T" symbols are forwarded to the old demangler.
 * @return the root node (owned by the demangler) or NULL on failure.
 */
SwiftNode *swift_demangler_demangle_symbol(SwiftDemangler *dem, SwiftStr mangled_name);

/**
 * Demangles a type mangling (without prefix) into a node tree.
 * @return the root node (owned by the demangler) or NULL on failure.
 */
SwiftNode *swift_demangler_demangle_type(SwiftDemangler *dem, SwiftStr mangled_name);

/** Returns the length of the new mangling prefix or 0 when there is none. */
size_t swift_get_mangling_prefix_length(SwiftStr mangled_name);
/** True if the name starts with a known new mangling prefix. */
bool swift_is_mangled_name(SwiftStr mangled_name);
/** True if the name starts with "_T" (old mangling). */
bool swift_is_old_function_type_mangling(SwiftStr mangled_name);
/** True if the name is a swift symbol (old or new mangling). */
bool swift_is_swift_symbol(SwiftStr mangled_name);

/**
 * Demangles a swift mangled string of the given length.
 * @param  mangled_name Mangled string (input, does not need to be zero terminated)
 * @param  length       Mangled string length
 * @return              heap allocated demangled string (caller frees it) or NULL
 *                      when the demangling fails for any reason.
 */
char *swift_demangle_symbol_as_string(const char *mangled_name, size_t length);

/**
 * Like swift_demangle_symbol_as_string(), for a symbol nested in another one
 * and printed at the given printer depth; returns NULL past the max depth.
 */
char *swift_demangle_symbol_as_string_at_depth(const char *mangled_name, size_t length, unsigned depth);

#endif /* SWIFT_DEMANGLER_H */
