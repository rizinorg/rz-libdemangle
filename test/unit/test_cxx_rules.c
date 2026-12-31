// SPDX-FileCopyrightText: 2025 billow <billow.fun@gmail.com>
// SPDX-License-Identifier: LGPL-3.0-only

#include "rz-minunit.h"
#include "../../src/cplusplus/v3/v3.h"
#include "../../src/cplusplus/demangle.h"

/**
 * Regression test for heap-buffer-overflow in parse_base36.
 *
 * parse_base36() used to read p->cur[sz] without checking whether
 * p->cur + sz < p->end, causing an out-of-bounds read when the
 * mangled input ends with base36 characters (0-9, A-Z) inside a
 * substitution reference (e.g. "S0" without a trailing "_").
 *
 * Additionally, strchr(base, '\0') returns non-NULL (it matches the
 * NUL terminator of the base string), so even encountering '\0' at
 * the buffer boundary did not stop the loop.
 *
 * These inputs must be handled gracefully (return NULL) without
 * reading past the buffer.
 */
bool test_parse_base36_oob(void) {
	// "NS0" -> rule_type -> rule_class_enum_type -> rule_name ->
	//   rule_nested_name (N) -> rule_substitution (S) ->
	//   parse_seq_id -> parse_base36 reads "0" then would read OOB.
	char *r = cp_demangle_v3_type("NS0", DEM_OPT_ALL);
	mu_assert_null(r, "NS0 should fail gracefully");

	// Substitution ref ending with uppercase base36 chars
	r = cp_demangle_v3_type("NSA", DEM_OPT_ALL);
	mu_assert_null(r, "NSA should fail gracefully");

	// Multiple base36 digits running to end of string
	r = cp_demangle_v3_type("NS1Z", DEM_OPT_ALL);
	mu_assert_null(r, "NS1Z should fail gracefully");

	// Bare substitution at top level
	r = cp_demangle_v3_type("S0", DEM_OPT_ALL);
	mu_assert_null(r, "S0 should fail gracefully");

	// Also test via cp_demangle (the full entry point, tries v3 type as fallback)
	r = cp_demangle("S0", DEM_OPT_ALL);
	mu_assert_null(r, "cp_demangle S0 should fail gracefully");

	r = cp_demangle("NS0", DEM_OPT_ALL);
	mu_assert_null(r, "cp_demangle NS0 should fail gracefully");

	mu_end;
}

/**
 * Regression test for a double-free in template parameter scope cleanup.
 *
 * Template-template parameter declarations keep an in-progress scope in a
 * heap-allocated VecNodeRef while template_params also needs a snapshot for
 * TL references. The snapshot must not share the same .data allocation,
 * because nested template argument parsing can clear template_params while
 * the outer heap vector is still alive.
 */
bool test_template_param_scope_double_free(void) {
	const char *input = "U1TIegePOlJiF1TIgePOlJiTtTtTyTtTtTyQ1TIe0OFOF1TILZ00IFOF1TIgePOlJiTtTtTyQ";
	char *r = cp_demangle(input, DEM_OPT_ALL);
	mu_assert_null(r, "template param scope input should fail gracefully");

	r = cp_demangle_v3_type(input, DEM_OPT_ALL);
	mu_assert_null(r, "template param scope type input should fail gracefully");

	mu_end;
}

/**
 * Regression test for exponential DAG traversal / output blowup in ast_pp().
 *
 * Substitution references share AST nodes from the context arena, so a compact
 * Itanium v3 symbol (~250 bytes) can build a shallow diamond DAG of depth 30
 * whose pretty-printed expansion has 2^30 copies of the inner template args.
 * ast_pp() must abort cleanly and return NULL once its call or output budget
 * is exceeded, while small valid substitution chains continue to demangle.
 */
bool test_ast_pp_exponential_substitution_blowup(void) {
	// Small valid diamond substitution chain (depth 2) must still succeed
	const char *small = "_Z1f1A1BIS_S_ES0_IS1_S1_ES0_IS2_S2_E";
	char *r = cp_demangle_v3(small, DEM_OPT_ALL);
	mu_assert_notnull(r, "small valid diamond substitution should succeed");
	mu_assert_streq(r, "f(A, B<A, A>, B<B<A, A>, B<A, A>>, B<B<B<A, A>, B<A, A>>, B<B<A, A>, B<A, A>>>)",
		"small valid diamond substitution output mismatch");
	free(r);

	// Depth-30 diamond substitution DAG (~280 bytes input, 2^30 expanded nodes)
	const char *bomb =
		"_Z1f1A1BIS_S_E"
		"S0_IS1_S1_ES0_IS2_S2_ES0_IS3_S3_ES0_IS4_S4_ES0_IS5_S5_E"
		"S0_IS6_S6_ES0_IS7_S7_ES0_IS8_S8_ES0_IS9_S9_ES0_ISA_SA_E"
		"S0_ISB_SB_ES0_ISC_SC_ES0_ISD_SD_ES0_ISE_SE_ES0_ISF_SF_E"
		"S0_ISG_SG_ES0_ISH_SH_ES0_ISI_SI_ES0_ISJ_SJ_ES0_ISK_SK_E"
		"S0_ISL_SL_ES0_ISM_SM_ES0_ISN_SN_ES0_ISO_SO_ES0_ISP_SP_E"
		"S0_ISQ_SQ_ES0_ISR_SR_ES0_ISS_SS_ES0_IST_ST_ES0_ISU_SU_E";

	r = cp_demangle_v3(bomb, DEM_OPT_ALL);
	mu_assert_null(r, "exponential substitution DAG should abort cleanly (DEM_OPT_ALL)");

	// With DEM_OPT_SIMPLE, function parameters are omitted so bomb demangles to "f()"
	r = cp_demangle_v3(bomb, DEM_OPT_SIMPLE);
	mu_assert_notnull(r, "DEM_OPT_SIMPLE should omit parameter DAG and succeed");
	free(r);

	// Template-name diamond substitution DAG triggers even under DEM_OPT_SIMPLE
	const char *tpl_bomb =
		"_Z1fI1A1BIS_S_E"
		"S0_IS1_S1_ES0_IS2_S2_ES0_IS3_S3_ES0_IS4_S4_ES0_IS5_S5_E"
		"S0_IS6_S6_ES0_IS7_S7_ES0_IS8_S8_ES0_IS9_S9_ES0_ISA_SA_E"
		"S0_ISB_SB_ES0_ISC_SC_ES0_ISD_SD_ES0_ISE_SE_ES0_ISF_SF_E"
		"S0_ISG_SG_ES0_ISH_SH_ES0_ISI_SI_ES0_ISJ_SJ_ES0_ISK_SK_E"
		"S0_ISL_SL_ES0_ISM_SM_ES0_ISN_SN_ES0_ISO_SO_ES0_ISP_SP_E"
		"S0_ISQ_SQ_ES0_ISR_SR_ES0_ISS_SS_ES0_IST_ST_ES0_ISU_SU_EEvv";

	r = cp_demangle_v3(tpl_bomb, DEM_OPT_ALL);
	mu_assert_null(r, "template-name exponential DAG should abort cleanly (DEM_OPT_ALL)");

	r = cp_demangle_v3(tpl_bomb, DEM_OPT_SIMPLE);
	mu_assert_null(r, "template-name exponential DAG should abort cleanly (DEM_OPT_SIMPLE)");

	r = cp_demangle(bomb, DEM_OPT_ALL);
	mu_assert_null(r, "cp_demangle should abort cleanly on exponential substitution DAG");

	// Bare-type diamond substitution DAG via cp_demangle_v3_type
	const char *bare_bomb =
		"F1A1BIS_S_E"
		"S0_IS1_S1_ES0_IS2_S2_ES0_IS3_S3_ES0_IS4_S4_ES0_IS5_S5_E"
		"S0_IS6_S6_ES0_IS7_S7_ES0_IS8_S8_ES0_IS9_S9_ES0_ISA_SA_E"
		"S0_ISB_SB_ES0_ISC_SC_ES0_ISD_SD_ES0_ISE_SE_ES0_ISF_SF_E"
		"S0_ISG_SG_ES0_ISH_SH_ES0_ISI_SI_ES0_ISJ_SJ_ES0_ISK_SK_E"
		"S0_ISL_SL_ES0_ISM_SM_ES0_ISN_SN_ES0_ISO_SO_ES0_ISP_SP_E"
		"S0_ISQ_SQ_ES0_ISR_SR_ES0_ISS_SS_ES0_IST_ST_ES0_ISU_SU_EE";

	r = cp_demangle_v3_type(bare_bomb, DEM_OPT_ALL);
	mu_assert_null(r, "cp_demangle_v3_type should abort cleanly on exponential substitution DAG");

	mu_end;
}

int all_tests() {
	mu_run_test(test_parse_base36_oob);
	mu_run_test(test_template_param_scope_double_free);
	mu_run_test(test_ast_pp_exponential_substitution_blowup);

	return tests_passed != tests_run;
}

mu_main(all_tests);
