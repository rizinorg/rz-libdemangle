// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#include "demangler_util.h"
#include "swift_demangler.h"
#include "swift_objc_style.h"
#include "swift_printer.h"
#include <string.h>
#include <rz_libdemangle.h>

/* Demangles a symbol (old or new mangling) into a node tree */
static SwiftNode *demangle_symbol_as_node(SwiftDemangler *dem, SwiftStr mangled_name) {
	if (swift_is_mangled_name(mangled_name)) {
		return swift_demangler_demangle_symbol(dem, mangled_name);
	}
	return swift_demangle_old_symbol_as_node(mangled_name, &dem->arena);
}

char *swift_demangle_symbol_as_string(const char *mangled_name, size_t length) {
	return swift_demangle_symbol_as_string_at_depth(mangled_name, length, 0);
}

char *swift_demangle_symbol_as_string_at_depth(const char *mangled_name, size_t length, unsigned depth) {
	SwiftDemangler dem;
	SwiftNode *root;
	char *demangled = NULL;

	if (!mangled_name || depth > SWIFT_PRINTER_MAX_DEPTH) {
		return NULL;
	}
	swift_demangler_init(&dem);
	root = demangle_symbol_as_node(&dem, swift_str_n(mangled_name, length));
	if (root) {
		SwiftDemangleOptions options = swift_demangle_options_default();
		demangled = swift_node_to_string_at_depth(root, &options, depth);
	}
	swift_demangler_fini(&dem);
	return demangled;
}

static bool swift_is_symbol(const char *mangled_name) {
	return swift_is_swift_symbol(swift_str(mangled_name));
}

DEM_LIB_EXPORT char *libdemangle_handler_swift(const char *symbol, RzDemangleOpts opts) {
	(void)opts;
	if (!symbol) {
		return NULL;
	}
	if (symbol[0] == '_' && symbol[1] == '_') {
		// skip the first '_' as it may be added by rizin
		symbol++;
	}
	if (!swift_is_symbol(symbol)) {
		return NULL;
	}
	return swift_demangle_symbol_as_string(symbol, strlen(symbol));
}
