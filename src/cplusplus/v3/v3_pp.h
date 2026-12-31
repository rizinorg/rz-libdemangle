// SPDX-FileCopyrightText: 2025-2026 RizinOrg <info@rizin.re>
// SPDX-FileCopyrightText: 2025-2026 Billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#ifndef RZ_LIBDEMANGLE_V3_PP_H
#define RZ_LIBDEMANGLE_V3_PP_H
#include "types.h"

#define AST_PP_MAX_DEPTH      256
#define AST_PP_MAX_CALLS      100000
#define AST_PP_MAX_OUTPUT_LEN (1024 * 1024)

// Pretty-print context to track formatting state
typedef struct {
	CpDemOptions opts;
	int paren_depth; // Current parenthesis nesting depth
	bool inside_template; // Whether we're inside template arguments

	ut32 current_pack_index;
	ut32 current_pack_max;

	int recursion_depth; // Guard against infinite recursion in AST printing
	size_t total_calls; // Guard against exponential DAG traversal in AST printing
	bool overflow; // Set when pretty-printing exceeds depth, call, or output limits

	const void *resolving_fwd_ref; // Currently resolving FWD_TEMPLATE_REF (cycle detection)
} PPContext;

static inline void PPContext_init(PPContext *ctx, CpDemOptions options) {
	if (!ctx) {
		return;
	}
	ctx->opts = options;
	ctx->paren_depth = 0;
	ctx->inside_template = false;
	ctx->current_pack_index = UT32_MAX;
	ctx->current_pack_max = UT32_MAX;
	ctx->recursion_depth = 0;
	ctx->total_calls = 0;
	ctx->overflow = false;
	ctx->resolving_fwd_ref = NULL;
}

void ast_pp(NodeRef node, DemString *out, PPContext *ctx);
void pp_cv_qualifiers(CvQualifiers qualifiers, DemString *out, PPContext *ctx);
void pp_ref_qualifiers(RefQualifiers qualifiers, DemString *out, PPContext *ctx);

#endif // RZ_LIBDEMANGLE_V3_PP_H
