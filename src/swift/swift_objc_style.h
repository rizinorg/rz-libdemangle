// SPDX-FileCopyrightText: 2026 deroad <deroad@kumo.xn--q9jyb4c>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef SWIFT_OBJC_STYLE_H
#define SWIFT_OBJC_STYLE_H

#include "swift_node.h"

/**
 * Demangles a symbol in the old mangling scheme (_T...).
 * @param  mangled_name Mangled name (with the _T prefix)
 * @param  arena        Arena owning the created nodes
 * @return              Global node or NULL on failure
 */
SwiftNode *swift_demangle_old_symbol_as_node(SwiftStr mangled_name, SwiftArena *arena);

/**
 * Returns the ValueWitnessKind of a two chars value witness code or -1.
 */
int swift_value_witness_from_code(SwiftStr code);

#endif /* SWIFT_OBJC_STYLE_H */
