/*
 * C11 ABI verification harness for libcipherrep_ffi.
 * Exercises all exported symbols, buffer ownership rules, error tables,
 * fail-closed D3/D4 operations, and conformance execution.
 */

#include "cipherrep.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_version_and_tables(void) {
    assert(cr_abi_version() == CR_ABI_VERSION);
    assert(strcmp(cr_error_code_str(CR_OK), "OK") == 0);
    assert(strcmp(cr_error_code_str(CR_ERR_INVALID_ENCODING), "INVALID_ENCODING") == 0);
    assert(strcmp(cr_error_code_str(CR_ERR_CAPABILITY_UNAVAILABLE), "CAPABILITY_UNAVAILABLE") == 0);
    assert(strcmp(cr_error_code_str(CR_ERR_AUTHORIZATION_ALREADY_CONSUMED), "AUTHORIZATION_ALREADY_CONSUMED") == 0);
    assert(strcmp(cr_error_category(CR_ERR_AUTHORIZATION_ALREADY_CONSUMED), "CONFLICT") == 0);
    assert(strcmp(cr_error_category(CR_ERR_CAPABILITY_UNAVAILABLE), "CAPABILITY_UNAVAILABLE") == 0);
    assert(strcmp(cr_error_category(CR_ERR_EXPIRED_PRESENTATION), "STALE") == 0);
    assert(strcmp(cr_status_str(CR_STATUS_VALID), "VALID") == 0);
    assert(strcmp(cr_status_str(CR_STATUS_CONTINUE), "CONTINUE") == 0);
    assert(strcmp(cr_status_str(999), "UNKNOWN") == 0);
}

static cr_diversity_result_t poisoned_diversity_result(void) {
    cr_diversity_result_t res;
    memset(&res, 0xAA, sizeof(res));
    res.struct_size = sizeof(res);
    return res;
}

static void assert_diversity_zeroed(const cr_diversity_result_t *res) {
    assert(res->status == 0 && res->reason == 0 && !res->mock);
    assert(res->unique_counterparties == 0 && res->repeat_counterparties == 0);
    assert(res->saturated_depth == 0 && res->total_ratings == 0);
}

static void assert_diversity_metrics_zero(const cr_diversity_result_t *res) {
    assert(res->unique_counterparties == 0 && res->repeat_counterparties == 0);
    assert(res->saturated_depth == 0 && res->total_ratings == 0);
}

static void test_evaluate_diversity(const cr_client_t *client) {
    const cr_str_t native = {(const uint8_t *)"native", 6};
    const cr_str_t imported = {(const uint8_t *)"imported", 8};
    const cr_str_t id = {(const uint8_t *)"cp-a", 4};
    const cr_diversity_contribution_t rows[] = {
        {sizeof(cr_diversity_contribution_t), id, 90, native},
    };
    const cr_diversity_input_t base = {
        .struct_size = sizeof(cr_diversity_input_t),
        .contributions = rows,
        .contributions_count = 1,
        .min_unique_counterparties = 1,
        .repeat_k = 2,
        .min_repeat_counterparties = 0,
        .per_counterparty_cap = 1,
        .min_saturated_depth = 1,
        .min_total_ratings = 1,
    };
    cr_diversity_result_t res = poisoned_diversity_result();
    assert(cr_evaluate_diversity(client, &base, &res) == CR_OK);
    assert(res.status == CR_STATUS_CONTINUE && res.status != CR_STATUS_VALID && res.reason == 0 && res.mock);
    assert(res.unique_counterparties == 1 && res.repeat_counterparties == 0);
    assert(res.saturated_depth == 1 && res.total_ratings == 1);

    /* Non-native provenance fails closed with INVALID / INVALID_ELIGIBILITY and zeroed metrics */
    const char *non_native[] = {"imported", "legacy", "external", "wrapped"};
    for (size_t i = 0; i < sizeof(non_native) / sizeof(non_native[0]); i++) {
        const cr_str_t prov = {(const uint8_t *)non_native[i], strlen(non_native[i])};
        const cr_diversity_contribution_t bad_rows[] = {
            {sizeof(cr_diversity_contribution_t), id, 90, prov},
        };
        cr_diversity_input_t in = base;
        in.contributions = bad_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_OK);
        assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ELIGIBILITY && res.mock);
        assert_diversity_metrics_zero(&res);
    }

    /* Encoding errors precede non-native eligibility errors */
    {
        const cr_str_t bogus = {(const uint8_t *)"bogus", 5};
        const cr_str_t empty_id = {(const uint8_t *)"", 0};
        const cr_diversity_contribution_t unknown_prov_rows[] = {
            {sizeof(cr_diversity_contribution_t), id, 90, imported},
            {sizeof(cr_diversity_contribution_t), id, 90, bogus},
        };
        cr_diversity_input_t in = base;
        in.contributions = unknown_prov_rows;
        in.contributions_count = 2;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_OK);
        assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING && res.mock);
        assert_diversity_metrics_zero(&res);

        const cr_diversity_contribution_t bad_rating_rows[] = {
            {sizeof(cr_diversity_contribution_t), id, 90, imported},
            {sizeof(cr_diversity_contribution_t), id, 101, native},
        };
        in.contributions = bad_rating_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_OK);
        assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING && res.mock);
        assert_diversity_metrics_zero(&res);

        const cr_diversity_contribution_t empty_id_rows[] = {
            {sizeof(cr_diversity_contribution_t), id, 90, imported},
            {sizeof(cr_diversity_contribution_t), empty_id, 90, native},
        };
        in.contributions = empty_id_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_OK);
        assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING && res.mock);
        assert_diversity_metrics_zero(&res);
    }

    /* Overflow / range boundaries on ratings and policy thresholds */
    const int64_t bad_ratings[] = {-1, 101, ((int64_t)1 << 53), INT64_MAX, INT64_MIN};
    for (size_t i = 0; i < sizeof(bad_ratings) / sizeof(bad_ratings[0]); i++) {
        const cr_diversity_contribution_t range_rows[] = {
            {sizeof(cr_diversity_contribution_t), id, bad_ratings[i], native},
        };
        cr_diversity_input_t in = base;
        in.contributions = range_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_OK);
        assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING && res.mock);
        assert_diversity_metrics_zero(&res);
    }
    {
        cr_diversity_input_t bad_pols[7];
        for (size_t i = 0; i < 7; i++) {
            bad_pols[i] = base;
        }
        bad_pols[0].min_unique_counterparties = 0;
        bad_pols[1].repeat_k = 1;
        bad_pols[2].min_repeat_counterparties = -1;
        bad_pols[3].per_counterparty_cap = 0;
        bad_pols[4].min_saturated_depth = 0;
        bad_pols[5].min_total_ratings = 0;
        bad_pols[6].min_total_ratings = ((int64_t)1 << 53);
        for (size_t i = 0; i < 7; i++) {
            res = poisoned_diversity_result();
            assert(cr_evaluate_diversity(client, &bad_pols[i], &res) == CR_OK);
            assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING && res.mock);
            assert_diversity_metrics_zero(&res);
        }
    }

    /* Embedded NUL and invalid UTF-8 fail closed at the C ABI boundary */
    {
        static const uint8_t nul_id_bytes[] = "cp\0a";
        static const uint8_t bad_utf8_bytes[] = {0xff, 0xfe};
        const cr_diversity_contribution_t nul_rows[] = {
            {sizeof(cr_diversity_contribution_t), {nul_id_bytes, 4}, 90, native},
        };
        const cr_diversity_contribution_t utf8_rows[] = {
            {sizeof(cr_diversity_contribution_t), id, 90, {bad_utf8_bytes, 2}},
        };
        cr_diversity_input_t in = base;
        in.contributions = nul_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_ERR_INVALID_ENCODING);
        assert_diversity_zeroed(&res);

        in.contributions = utf8_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &in, &res) == CR_ERR_INVALID_ENCODING);
        assert_diversity_zeroed(&res);
    }

    /* max_list_length and max_input_bytes enforcement */
    {
        const cr_init_config_t tight_cfg = {
            .struct_size = sizeof(cr_init_config_t),
            .supported_major = 1,
            .max_input_bytes = 12,
            .max_list_length = 1,
        };
        cr_client_t *tight = NULL;
        assert(cr_init(&tight_cfg, &tight) == CR_OK);

        const cr_diversity_contribution_t two_rows[] = {
            {sizeof(cr_diversity_contribution_t), {(const uint8_t *)"a", 1}, 90, native},
            {sizeof(cr_diversity_contribution_t), {(const uint8_t *)"b", 1}, 90, native},
        };
        cr_diversity_input_t over_list = base;
        over_list.contributions = two_rows;
        over_list.contributions_count = 2;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(tight, &over_list, &res) == CR_ERR_INVALID_INPUT);
        assert_diversity_zeroed(&res);

        const cr_diversity_contribution_t at_bytes_rows[] = {
            {sizeof(cr_diversity_contribution_t), {(const uint8_t *)"cp-123", 6}, 90, native},
        };
        const cr_diversity_contribution_t over_bytes_rows[] = {
            {sizeof(cr_diversity_contribution_t), {(const uint8_t *)"cp-1234", 7}, 90, native},
        };
        cr_diversity_input_t byte_in = base;
        byte_in.contributions = at_bytes_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(tight, &byte_in, &res) == CR_OK);
        assert(res.status == CR_STATUS_CONTINUE);

        byte_in.contributions = over_bytes_rows;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(tight, &byte_in, &res) == CR_ERR_INVALID_INPUT);
        assert_diversity_zeroed(&res);

        cr_handle_free(tight);
    }

    /* NULL pointer and invalid struct_size checks */
    res = poisoned_diversity_result();
    assert(cr_evaluate_diversity(NULL, &base, &res) == CR_ERR_INVALID_INPUT);
    assert_diversity_zeroed(&res);

    res = poisoned_diversity_result();
    assert(cr_evaluate_diversity(client, NULL, &res) == CR_ERR_INVALID_INPUT);
    assert_diversity_zeroed(&res);

    assert(cr_evaluate_diversity(client, &base, NULL) == CR_ERR_INVALID_INPUT);

    {
        cr_diversity_input_t null_rows = base;
        null_rows.contributions = NULL;
        null_rows.contributions_count = 1;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &null_rows, &res) == CR_ERR_INVALID_INPUT);
        assert_diversity_zeroed(&res);

        size_t undersized = sizeof(size_t);
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, (const cr_diversity_input_t *)&undersized, &res) == CR_ERR_INVALID_INPUT);
        assert_diversity_zeroed(&res);

        const cr_diversity_contribution_t bad_row_sz[] = {
            {1, id, 90, native},
        };
        cr_diversity_input_t bad_row_in = base;
        bad_row_in.contributions = bad_row_sz;
        res = poisoned_diversity_result();
        assert(cr_evaluate_diversity(client, &bad_row_in, &res) == CR_ERR_INVALID_INPUT);
        assert_diversity_zeroed(&res);

        cr_diversity_result_t bad_out = {.struct_size = 1};
        assert(cr_evaluate_diversity(client, &base, &bad_out) == CR_ERR_INVALID_INPUT);
    }
}

static void test_all_operations(void) {
    const char *known[] = {"policy-id", "audience"};
    const char *caps[] = {"clock", "storage"};
    cr_init_config_t cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 1024 * 1024,
        .max_list_length = 1000,
        .known_critical_fields = known,
        .known_critical_count = 2,
        .capabilities = caps,
        .capabilities_count = 2,
    };

    cr_client_t *client = NULL;
    assert(cr_init(&cfg, &client) == CR_OK);
    assert(client != NULL);

    /* NULL and bad struct_size safety */
    cr_init_config_t bad_cfg = cfg;
    bad_cfg.struct_size = 1;
    cr_client_t *bad_client = NULL;
    assert(cr_init(&bad_cfg, &bad_client) == CR_ERR_INVALID_INPUT);
    assert(bad_client == NULL);

    /* Version negotiation */
    cr_verification_result_t vres = {.struct_size = sizeof(cr_verification_result_t)};
    const char *crit_ok[] = {"policy-id"};
    assert(cr_negotiate_version(client, 1, 5, crit_ok, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_CONTINUE);
    assert(vres.reason == 0);
    assert(vres.mock == true);

    const char *crit_bad[] = {"future-ext"};
    assert(cr_negotiate_version(client, 1, 0, crit_bad, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_UNSUPPORTED);
    assert(vres.reason == CR_ERR_UNSUPPORTED_CRITICAL_FIELD);

    assert(cr_negotiate_version(client, 2, 0, crit_bad, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_UNSUPPORTED);
    assert(vres.reason == CR_ERR_UNSUPPORTED_VERSION);

    /* Policy load + caller-allocated out-buffer cr_policy_id */
    const char *policy_json =
        "{\"policy_id\":\"market-trade-v1\",\"domain_id\":\"marketplace.trade\","
        "\"audience_id\":\"verifier-1\",\"allowed_suites\":[\"suite-a\"],"
        "\"threshold\":90,\"minimum_count\":2,\"max_snapshot_age\":100,"
        "\"protocol_major\":1}";
    cr_policy_t *policy = NULL;
    assert(cr_policy_load(client, (const uint8_t *)policy_json, strlen(policy_json), &policy) == CR_OK);
    assert(policy != NULL);

    /* Duplicate-key JSON rejected */
    const char *dup_json =
        "{\"policy_id\":\"a\",\"policy_id\":\"b\",\"domain_id\":\"d\",\"audience_id\":\"v\","
        "\"allowed_suites\":[],\"threshold\":50,\"minimum_count\":1,\"max_snapshot_age\":0}";
    cr_policy_t *dup_pol = NULL;
    assert(cr_policy_load(client, (const uint8_t *)dup_json, strlen(dup_json), &dup_pol) == CR_ERR_INVALID_ENCODING);
    assert(dup_pol == NULL);

    /* Caller-allocated out-buffer sizing protocol */
    size_t needed = 0;
    char tiny[4] = {'X', 'X', 'X', 'X'};
    assert(cr_policy_id(policy, tiny, sizeof(tiny), &needed) == CR_ERR_BUFFER_TOO_SMALL);
    assert(tiny[0] == 'X'); /* wrote nothing on BUFFER_TOO_SMALL */
    assert(needed == strlen("market-trade-v1") + 1);
    char id_buf[64];
    size_t written = 0;
    assert(cr_policy_id(policy, id_buf, sizeof(id_buf), &written) == CR_OK);
    assert(written == strlen("market-trade-v1"));
    assert(strcmp(id_buf, "market-trade-v1") == 0);

    /* Mock R0 evaluate_policy */
    const int64_t ratings_ok[] = {90, 95};
    assert(cr_evaluate_policy(client, policy, ratings_ok, 2, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_VALID);
    assert(vres.reason == 0);
    assert(vres.mock == true);

    const int64_t ratings_low[] = {80, 85};
    assert(cr_evaluate_policy(client, policy, ratings_low, 2, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_INVALID);
    assert(vres.reason == CR_ERR_POLICY_MISMATCH);

    /* Policy binding */
    cr_presented_binding_t binding = {
        .struct_size = sizeof(cr_presented_binding_t),
        .policy_id = "market-trade-v1",
        .domain_id = "marketplace.trade",
        .suite_id = "suite-a",
        .audience_id = "verifier-1",
    };
    assert(cr_check_policy_binding(client, policy, &binding, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_CONTINUE);

    binding.suite_id = "suite-unknown";
    assert(cr_check_policy_binding(client, policy, &binding, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_UNSUPPORTED);
    assert(vres.reason == CR_ERR_UNSUPPORTED_SUITE);

    /* Freshness */
    cr_freshness_presentation_t pres = {
        .struct_size = sizeof(cr_freshness_presentation_t),
        .issued_at = 1000,
        .expires_at = 2000,
        .snapshot_time = 1450,
        .challenge_id = "c-new",
    };
    const char *seen[] = {"c-old"};
    assert(cr_check_freshness(client, policy, &pres, 1500, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_CONTINUE);

    pres.challenge_id = "c-old";
    assert(cr_check_freshness(client, policy, &pres, 1500, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_INVALID);
    assert(vres.reason == CR_ERR_REPLAYED_CHALLENGE);

    /* Lifecycle */
    cr_lifecycle_event_t lev = {
        .struct_size = sizeof(cr_lifecycle_event_t),
        .machine = "authorization",
        .current_state = "created",
        .event = "issued",
    };
    cr_lifecycle_result_t lres = {.struct_size = sizeof(cr_lifecycle_result_t)};
    assert(cr_lifecycle_apply_event(client, &lev, &lres) == CR_OK);
    assert(lres.next_state.data != NULL);
    assert(strcmp((const char *)lres.next_state.data, "issued") == 0);
    assert(lres.idempotent_replay == false);
    cr_free_buffer(lres.next_state);

    lev.current_state = "consumed";
    lev.event = "consumed";
    assert(cr_lifecycle_apply_event(client, &lev, &lres) == CR_ERR_AUTHORIZATION_ALREADY_CONSUMED);
    assert(lres.next_state.data == NULL);

    /* Blocked D3/D4 operations ALWAYS fail closed */
    const uint8_t opaque[] = {0xde, 0xad, 0xbe, 0xef};
    cr_presentation_input_t p_in = {
        .struct_size = sizeof(cr_presentation_input_t),
        .presentation_bytes = opaque,
        .presentation_len = sizeof(opaque),
        .challenge_bytes = opaque,
        .challenge_len = sizeof(opaque),
        .audience = "verifier-1",
        .snapshot_id = "snap-1",
        .snapshot_epoch = 1,
        .snapshot_policy_version = "v1",
        .now_unix_seconds = 1700000000,
    };
    assert(cr_verify_presentation(client, policy, &p_in, &vres) == CR_ERR_CAPABILITY_UNAVAILABLE);

    cr_credential_input_t c_in = {
        .struct_size = sizeof(cr_credential_input_t),
        .credential_bytes = opaque,
        .credential_len = sizeof(opaque),
    };
    assert(cr_validate_credential(client, &c_in, &vres) == CR_ERR_CAPABILITY_UNAVAILABLE);

    /* Conformance run: P05-lifecycle */
    const char *fx =
        "{\"fixture_id\":\"life-auth-double-consume\",\"profile\":\"P05-lifecycle\","
        "\"input\":{\"machine\":\"authorization\",\"events\":[\"issued\",\"consumed\",\"consumed\"]}}";
    cr_conformance_result_t cres = {.struct_size = sizeof(cr_conformance_result_t)};
    assert(cr_conformance_run(client, "P05-lifecycle", (const uint8_t *)fx, strlen(fx), &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "life-auth-double-consume") == 0);
    assert(cres.status == CR_STATUS_INVALID);
    assert(cres.reason == CR_ERR_DUPLICATE_AUTHORIZATION);
    assert(cres.final_state.data == NULL);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    /* Conformance run: P10-pipeline (all-pass yields CONTINUE, never VALID) */
    const char *fx_pipe =
        "{\"fixture_id\":\"pipe-c-abi-pass\",\"profile\":\"P10-pipeline\",\"input\":{"
        "\"version\":{\"local\":{\"major\":1,\"known_critical\":[\"policy-id\"]},"
        "\"message\":{\"major\":1,\"minor\":0,\"critical\":[\"policy-id\"]}},"
        "\"policy\":{\"verifier\":{\"policy_id\":\"p1\",\"domain_id\":\"d1\","
        "\"allowed_suites\":[\"s1\"],\"audience_id\":\"a1\"},"
        "\"presentation\":{\"policy_id\":\"p1\",\"domain_id\":\"d1\","
        "\"suite_id\":\"s1\",\"audience_id\":\"a1\"}},"
        "\"freshness\":{\"now\":1500,\"verifier\":{\"max_snapshot_age\":100,"
        "\"seen_challenges\":[\"c-old\"]},\"presentation\":{\"issued_at\":1000,"
        "\"expires_at\":2000,\"snapshot_time\":1450,\"challenge_id\":\"c-new\"}},"
        "\"arithmetic\":{\"ratings\":[90,95],\"threshold\":90,\"minimum_count\":2}}}";
    assert(cr_conformance_run(client, "P10-pipeline", (const uint8_t *)fx_pipe, strlen(fx_pipe), &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "pipe-c-abi-pass") == 0);
    assert(cres.status == CR_STATUS_CONTINUE);
    assert(cres.reason == 0);
    assert(cres.final_state.data == NULL);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    /* Conformance run: CR-COM-retention */
    const char *fx_ret =
        "{\"fixture_id\":\"ret-c-abi-purge\",\"profile\":\"CR-COM-retention\",\"input\":{"
        "\"record_class\":\"conversational_message\",\"policy\":{\"mode\":\"after_send\",\"ttl\":60},"
        "\"sent_at\":1000,\"read_at\":null,\"now\":1060,\"requested_action\":\"purge\"}}";
    assert(cr_conformance_run(client, "CR-COM-retention", (const uint8_t *)fx_ret, strlen(fx_ret), &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "ret-c-abi-purge") == 0);
    assert(cres.status == CR_STATUS_CONTINUE);
    assert(cres.reason == 0);
    assert(cres.final_state.data != NULL);
    assert(strcmp((const char *)cres.final_state.data, "purged") == 0);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    /* Conformance run: P11-diversity-confidence (all-pass yields CONTINUE, never VALID) */
    const char *fx_div_pass =
        "{\"fixture_id\":\"div-c-abi-pass\",\"profile\":\"P11-diversity-confidence\",\"kind\":\"diversity-mock\","
        "\"input\":{\"policy\":{\"min_unique_counterparties\":2,\"repeat_k\":2,"
        "\"min_repeat_counterparties\":2,\"per_counterparty_cap\":2,\"min_saturated_depth\":4,"
        "\"min_total_ratings\":4},\"contributions\":["
        "{\"counterparty_id\":\"cp-1\",\"rating\":90,\"provenance\":\"native\"},"
        "{\"counterparty_id\":\"cp-1\",\"rating\":85,\"provenance\":\"native\"},"
        "{\"counterparty_id\":\"cp-2\",\"rating\":80,\"provenance\":\"native\"},"
        "{\"counterparty_id\":\"cp-2\",\"rating\":75,\"provenance\":\"native\"}]}}";
    assert(cr_conformance_run(
               client, "P11-diversity-confidence", (const uint8_t *)fx_div_pass, strlen(fx_div_pass), &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "div-c-abi-pass") == 0);
    assert(cres.status == CR_STATUS_CONTINUE);
    assert(cres.status != CR_STATUS_VALID);
    assert(cres.reason == 0);
    assert(cres.final_state.data == NULL);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    const char *fx_div_non_native =
        "{\"fixture_id\":\"div-c-abi-imported\",\"profile\":\"P11-diversity-confidence\",\"kind\":\"diversity-mock\","
        "\"input\":{\"policy\":{\"min_unique_counterparties\":1,\"repeat_k\":2,"
        "\"min_repeat_counterparties\":0,\"per_counterparty_cap\":2,\"min_saturated_depth\":1,"
        "\"min_total_ratings\":1},\"contributions\":["
        "{\"counterparty_id\":\"cp-1\",\"rating\":90,\"provenance\":\"imported\"}]}}";
    assert(cr_conformance_run(
               client,
               "P11-diversity-confidence",
               (const uint8_t *)fx_div_non_native,
               strlen(fx_div_non_native),
               &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "div-c-abi-imported") == 0);
    assert(cres.status == CR_STATUS_INVALID);
    assert(cres.reason == CR_ERR_INVALID_ELIGIBILITY);
    assert(cres.final_state.data == NULL);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    /* Conformance run: P13-claim-scope (all-pass yields CONTINUE, never VALID) */
    const char *fx_scope_pass =
        "{\"fixture_id\":\"scope-c-abi-pass\",\"profile\":\"P13-claim-scope\",\"kind\":\"claim-scope-mock\","
        "\"input\":{\"declared\":{\"domain_id\":\"marketplace.trade\",\"policy_id\":\"policy-r0-v0\","
        "\"epoch_id\":\"epoch-2026-12\",\"accepted_issuers\":[\"issuer-a\"],"
        "\"expected_count\":1,\"expected_digest\":\"fda0c15f7497fbd2\"},"
        "\"contributions\":[{\"domain_id\":\"marketplace.trade\",\"policy_id\":\"policy-r0-v0\","
        "\"epoch_id\":\"epoch-2026-12\",\"issuer_id\":\"issuer-a\",\"auth_ref\":\"auth-001\","
        "\"provenance\":\"native\",\"contribution_digest\":\"0123456789abcdef\"}]}}";
    assert(cr_conformance_run(
               client,
               "P13-claim-scope",
               (const uint8_t *)fx_scope_pass,
               strlen(fx_scope_pass),
               &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "scope-c-abi-pass") == 0);
    assert(cres.status == CR_STATUS_CONTINUE);
    assert(cres.status != CR_STATUS_VALID);
    assert(cres.reason == 0);
    assert(cres.final_state.data == NULL);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    const char *fx_scope_mismatch =
        "{\"fixture_id\":\"scope-c-abi-agg\",\"profile\":\"P13-claim-scope\",\"kind\":\"claim-scope-mock\","
        "\"input\":{\"declared\":{\"domain_id\":\"marketplace.trade\",\"policy_id\":\"policy-r0-v0\","
        "\"epoch_id\":\"epoch-2026-12\",\"accepted_issuers\":[\"issuer-a\"],"
        "\"expected_count\":2,\"expected_digest\":\"fda0c15f7497fbd2\"},"
        "\"contributions\":[{\"domain_id\":\"marketplace.trade\",\"policy_id\":\"policy-r0-v0\","
        "\"epoch_id\":\"epoch-2026-12\",\"issuer_id\":\"issuer-a\",\"auth_ref\":\"auth-001\","
        "\"provenance\":\"native\",\"contribution_digest\":\"0123456789abcdef\"}]}}";
    assert(cr_conformance_run(
               client,
               "P13-claim-scope",
               (const uint8_t *)fx_scope_mismatch,
               strlen(fx_scope_mismatch),
               &cres) == CR_OK);
    assert(strcmp((const char *)cres.fixture_id.data, "scope-c-abi-agg") == 0);
    assert(cres.status == CR_STATUS_INVALID);
    assert(cres.reason == CR_ERR_AGGREGATE_MISMATCH);
    assert(cres.final_state.data == NULL);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    /* Undecided B15 lifecycle machines (snapshot, presentation) fail closed with CAPABILITY_UNAVAILABLE */
    lev.machine = "snapshot";
    lev.current_state = "collecting";
    lev.event = "committed";
    assert(cr_lifecycle_apply_event(client, &lev, &lres) == CR_ERR_CAPABILITY_UNAVAILABLE);
    assert(lres.next_state.data == NULL);

    lev.machine = "presentation";
    lev.current_state = "requested";
    lev.event = "generated";
    assert(cr_lifecycle_apply_event(client, &lev, &lres) == CR_ERR_CAPABILITY_UNAVAILABLE);
    assert(lres.next_state.data == NULL);

    /* AUD-006: Embedded NUL in policy JSON IDs rejected at cr_policy_load with INVALID_ENCODING */
    const char *nul_policy_json =
        "{\"policy_id\":\"market-trade-v1\\u0000spoofed\",\"domain_id\":\"marketplace.trade\","
        "\"audience_id\":\"verifier-1\",\"allowed_suites\":[\"suite-a\"],"
        "\"threshold\":90,\"minimum_count\":2,\"max_snapshot_age\":100}";
    cr_policy_t *nul_pol = NULL;
    assert(cr_policy_load(client, (const uint8_t *)nul_policy_json, strlen(nul_policy_json), &nul_pol) ==
           CR_ERR_INVALID_ENCODING);
    assert(nul_pol == NULL);

    /* AUD-006: Conformance policy binding with embedded NUL never returns CONTINUE,
     * and challenge_id with embedded NUL does not collide with pre-NUL prefix. */
    const char *fx_nul_bind =
        "{\"fixture_id\":\"nul-bind-check\",\"profile\":\"P02-policy-binding\",\"input\":{"
        "\"verifier\":{\"policy_id\":\"market-trade-v1\",\"domain_id\":\"marketplace.trade\","
        "\"allowed_suites\":[\"suite-a\"],\"audience_id\":\"verifier-1\"},"
        "\"presentation\":{\"policy_id\":\"market-trade-v1\\u0000spoofed\",\"domain_id\":\"marketplace.trade\","
        "\"suite_id\":\"suite-a\",\"audience_id\":\"verifier-1\"}}}";
    assert(cr_conformance_run(client, "P02-policy-binding", (const uint8_t *)fx_nul_bind, strlen(fx_nul_bind), &cres) ==
           CR_OK);
    assert(cres.status == CR_STATUS_INVALID);
    assert(cres.reason == CR_ERR_POLICY_MISMATCH);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    const char *fx_nul_fresh =
        "{\"fixture_id\":\"nul-fresh-check\",\"profile\":\"P02-freshness\",\"input\":{"
        "\"now\":1500,\"verifier\":{\"max_snapshot_age\":100,\"seen_challenges\":[\"c-old\"]},"
        "\"presentation\":{\"issued_at\":1000,\"expires_at\":2000,\"snapshot_time\":1450,"
        "\"challenge_id\":\"c-old\\u0000distinct\"}}}";
    assert(cr_conformance_run(client, "P02-freshness", (const uint8_t *)fx_nul_fresh, strlen(fx_nul_fresh), &cres) ==
           CR_OK);
    assert(cres.status == CR_STATUS_CONTINUE);
    assert(cres.reason == 0);
    cr_free_buffer(cres.fixture_id);
    cr_free_buffer(cres.final_state);

    /* AUD-007: Undersized struct_size, misaligned pointer, and pre-limit bounds */
    size_t tiny_struct_size = sizeof(size_t);
    cr_client_t *small_client = NULL;
    assert(cr_init((const cr_init_config_t *)&tiny_struct_size, &small_client) == CR_ERR_INVALID_INPUT);
    assert(small_client == NULL);

    uint8_t unaligned_buf[256];
    memset(unaligned_buf, 0, sizeof(unaligned_buf));
    assert(cr_init((const cr_init_config_t *)(unaligned_buf + 1), &small_client) == CR_ERR_INVALID_INPUT);
    assert(small_client == NULL);

    cr_init_config_t tight_cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 256,
        .max_list_length = 2,
        .known_critical_fields = NULL,
        .known_critical_count = 0,
        .capabilities = NULL,
        .capabilities_count = 0,
    };
    cr_client_t *tight = NULL;
    assert(cr_init(&tight_cfg, &tight) == CR_OK);
    assert(tight != NULL);

    /* Exceeding max_list_length on seen_challenges fails closed before allocation */
    const char *three_seen[] = {"c-1", "c-2", "c-3"};
    pres.challenge_id = "c-new";
    assert(cr_check_freshness(tight, policy, &pres, 1500, three_seen, 3, &vres) == CR_ERR_INVALID_INPUT);

    /* Exceeding max_input_bytes on policy_json fails closed before allocation */
    const uint8_t dummy_byte = '{';
    cr_policy_t *over_pol = NULL;
    assert(cr_policy_load(tight, &dummy_byte, 257, &over_pol) == CR_ERR_INVALID_INPUT);
    assert(over_pol == NULL);

    /* Exceeding max_list_length on ratings fails closed before slice creation */
    const int64_t dummy_rating = 90;
    assert(cr_evaluate_policy(tight, policy, &dummy_rating, 3, &vres) == CR_ERR_INVALID_INPUT);
    assert(cr_evaluate_policy(tight, policy, &dummy_rating, SIZE_MAX / 2, &vres) == CR_ERR_INVALID_INPUT);

    cr_handle_free(tight);

    /* Null frees are safe no-ops */
    cr_buffer_t empty = {.data = NULL, .len = 0};
    cr_free_buffer(empty);
    cr_policy_free(NULL);
    test_evaluate_diversity(client);
    cr_handle_free(NULL);

    cr_policy_free(policy);
    cr_handle_free(client);
}

static cr_str_t cr_str_cstr(const char *s) {
    cr_str_t out = {
        .data = (const uint8_t *)s,
        .len = strlen(s),
    };
    return out;
}

static void test_evaluate_pipeline_and_retention(void) {
    const char *known[] = {"policy-id", "audience"};
    const char *caps[] = {"clock", "storage"};
    cr_init_config_t cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 1024 * 1024,
        .max_list_length = 1000,
        .known_critical_fields = known,
        .known_critical_count = 2,
        .capabilities = caps,
        .capabilities_count = 2,
    };

    cr_client_t *client = NULL;
    assert(cr_init(&cfg, &client) == CR_OK);
    assert(client != NULL);

    const char *policy_json =
        "{\"policy_id\":\"market-trade-v1\",\"domain_id\":\"marketplace.trade\","
        "\"audience_id\":\"verifier-1\",\"allowed_suites\":[\"suite-a\"],"
        "\"threshold\":90,\"minimum_count\":2,\"max_snapshot_age\":100,"
        "\"protocol_major\":1}";
    cr_policy_t *policy = NULL;
    assert(cr_policy_load(client, (const uint8_t *)policy_json, strlen(policy_json), &policy) == CR_OK);
    assert(policy != NULL);

    cr_str_t crits[] = {cr_str_cstr("policy-id")};
    cr_str_t auth_events[] = {cr_str_cstr("issued"), cr_str_cstr("consumed")};
    cr_str_t contrib_events[] = {cr_str_cstr("validated"), cr_str_cstr("included")};
    cr_lifecycle_trace_t traces[] = {
        {
            .struct_size = sizeof(cr_lifecycle_trace_t),
            .machine = cr_str_cstr("authorization"),
            .events = auth_events,
            .events_count = 2,
        },
        {
            .struct_size = sizeof(cr_lifecycle_trace_t),
            .machine = cr_str_cstr("contribution"),
            .events = contrib_events,
            .events_count = 2,
        },
    };
    const int64_t ratings_ok[] = {90, 95};
    cr_str_t seen[] = {cr_str_cstr("c-old")};

    cr_pipeline_input_t base = {
        .struct_size = sizeof(cr_pipeline_input_t),
        .version_major = 1,
        .version_minor = 0,
        .critical_fields = crits,
        .critical_count = 1,
        .policy_id = cr_str_cstr("market-trade-v1"),
        .domain_id = cr_str_cstr("marketplace.trade"),
        .suite_id = cr_str_cstr("suite-a"),
        .audience_id = cr_str_cstr("verifier-1"),
        .issued_at = 1000,
        .expires_at = 2000,
        .snapshot_time = 1450,
        .challenge_id = cr_str_cstr("c-new"),
        .now = 1500,
        .lifecycle_traces = traces,
        .lifecycle_traces_count = 2,
        .ratings = ratings_ok,
        .ratings_len = 2,
    };

    cr_verification_result_t vres = {.struct_size = sizeof(cr_verification_result_t)};

    /* 1. All-pass yields CONTINUE (NEVER VALID) */
    assert(cr_evaluate_pipeline(client, policy, &base, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_CONTINUE);
    assert(vres.status != CR_STATUS_VALID);
    assert(vres.reason == 0);
    assert(vres.mock == true);

    /* 2. Version gate failure precedes policy/freshness/lifecycle/arithmetic */
    cr_pipeline_input_t bad_ver = base;
    bad_ver.version_major = 2;
    bad_ver.audience_id = cr_str_cstr("wrong-aud");
    bad_ver.now = 2500;
    assert(cr_evaluate_pipeline(client, policy, &bad_ver, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_UNSUPPORTED);
    assert(vres.reason == CR_ERR_UNSUPPORTED_VERSION);

    cr_str_t unknown_crit[] = {cr_str_cstr("unknown-ext")};
    cr_pipeline_input_t bad_crit = base;
    bad_crit.critical_fields = unknown_crit;
    bad_crit.critical_count = 1;
    assert(cr_evaluate_pipeline(client, policy, &bad_crit, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_UNSUPPORTED);
    assert(vres.reason == CR_ERR_UNSUPPORTED_CRITICAL_FIELD);

    /* 3. Policy binding failure precedes freshness */
    cr_pipeline_input_t bad_suite = base;
    bad_suite.suite_id = cr_str_cstr("suite-unknown");
    bad_suite.now = 2500;
    assert(cr_evaluate_pipeline(client, policy, &bad_suite, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_UNSUPPORTED);
    assert(vres.reason == CR_ERR_UNSUPPORTED_SUITE);

    cr_pipeline_input_t bad_aud = base;
    bad_aud.audience_id = cr_str_cstr("verifier-other");
    assert(cr_evaluate_pipeline(client, policy, &bad_aud, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_INVALID);
    assert(vres.reason == CR_ERR_AUDIENCE_MISMATCH);

    /* 4. Freshness failure (expired & replay) precedes lifecycle/arithmetic */
    cr_pipeline_input_t expired = base;
    expired.now = 2000;
    assert(cr_evaluate_pipeline(client, policy, &expired, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_STALE);
    assert(vres.reason == CR_ERR_EXPIRED_PRESENTATION);

    cr_pipeline_input_t replayed = base;
    replayed.challenge_id = cr_str_cstr("c-old");
    assert(cr_evaluate_pipeline(client, policy, &replayed, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_INVALID);
    assert(vres.reason == CR_ERR_REPLAYED_CHALLENGE);

    /* 5. Lifecycle failure precedes arithmetic */
    cr_str_t dup_auth_events[] = {cr_str_cstr("issued"), cr_str_cstr("consumed"), cr_str_cstr("consumed")};
    cr_lifecycle_trace_t dup_trace[] = {
        {
            .struct_size = sizeof(cr_lifecycle_trace_t),
            .machine = cr_str_cstr("authorization"),
            .events = dup_auth_events,
            .events_count = 3,
        },
    };
    const int64_t ratings_low[] = {10, 20};
    cr_pipeline_input_t dup_lc = base;
    dup_lc.lifecycle_traces = dup_trace;
    dup_lc.lifecycle_traces_count = 1;
    dup_lc.ratings = ratings_low;
    dup_lc.ratings_len = 2;
    assert(cr_evaluate_pipeline(client, policy, &dup_lc, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_INVALID);
    assert(vres.reason == CR_ERR_DUPLICATE_AUTHORIZATION);

    /* B15 undecided machine in pipeline lifecycle trace fails closed with CAPABILITY_UNAVAILABLE */
    cr_str_t snap_events[] = {cr_str_cstr("committed")};
    cr_lifecycle_trace_t b15_trace[] = {
        {
            .struct_size = sizeof(cr_lifecycle_trace_t),
            .machine = cr_str_cstr("snapshot"),
            .events = snap_events,
            .events_count = 1,
        },
    };
    cr_pipeline_input_t b15_in = base;
    b15_in.lifecycle_traces = b15_trace;
    b15_in.lifecycle_traces_count = 1;
    assert(cr_evaluate_pipeline(client, policy, &b15_in, seen, 1, &vres) == CR_ERR_CAPABILITY_UNAVAILABLE);

    /* 6. Arithmetic failure when all earlier stages pass */
    cr_pipeline_input_t low_arith = base;
    low_arith.ratings = ratings_low;
    low_arith.ratings_len = 2;
    assert(cr_evaluate_pipeline(client, policy, &low_arith, seen, 1, &vres) == CR_OK);
    assert(vres.status == CR_STATUS_INVALID);
    assert(vres.reason == CR_ERR_POLICY_MISMATCH);

    /* 7. AUD-006: embedded NUL and invalid UTF-8 rejected with CR_ERR_INVALID_ENCODING */
    static const uint8_t nul_pol[] = "market-trade-v1\0spoofed";
    cr_pipeline_input_t nul_in = base;
    nul_in.policy_id = (cr_str_t){.data = nul_pol, .len = sizeof(nul_pol) - 1};
    assert(cr_evaluate_pipeline(client, policy, &nul_in, seen, 1, &vres) == CR_ERR_INVALID_ENCODING);

    static const uint8_t nul_chal[] = "c-old\0distinct";
    cr_pipeline_input_t nul_chal_in = base;
    nul_chal_in.challenge_id = (cr_str_t){.data = nul_chal, .len = sizeof(nul_chal) - 1};
    assert(cr_evaluate_pipeline(client, policy, &nul_chal_in, seen, 1, &vres) == CR_ERR_INVALID_ENCODING);

    cr_str_t nul_seen[] = {{.data = nul_chal, .len = sizeof(nul_chal) - 1}};
    assert(cr_evaluate_pipeline(client, policy, &base, nul_seen, 1, &vres) == CR_ERR_INVALID_ENCODING);

    static const uint8_t bad_utf8[] = {0xff, 0xfe};
    cr_pipeline_input_t bad_utf8_in = base;
    bad_utf8_in.domain_id = (cr_str_t){.data = bad_utf8, .len = sizeof(bad_utf8)};
    assert(cr_evaluate_pipeline(client, policy, &bad_utf8_in, seen, 1, &vres) == CR_ERR_INVALID_ENCODING);

    /* 8. AUD-007: bad struct_size (including undersized stack object), misaligned pointer, over-limit */
    size_t undersized = sizeof(size_t);
    assert(cr_evaluate_pipeline(client, policy, (const cr_pipeline_input_t *)&undersized, seen, 1, &vres) ==
           CR_ERR_INVALID_INPUT);

    cr_verification_result_t bad_out = {.struct_size = 1};
    assert(cr_evaluate_pipeline(client, policy, &base, seen, 1, &bad_out) == CR_ERR_INVALID_INPUT);

    cr_pipeline_input_t bad_trace_sz = base;
    bad_trace_sz.lifecycle_traces = (const cr_lifecycle_trace_t *)&undersized;
    bad_trace_sz.lifecycle_traces_count = 1;
    assert(cr_evaluate_pipeline(client, policy, &bad_trace_sz, seen, 1, &vres) == CR_ERR_INVALID_INPUT);

    cr_init_config_t tight_cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 256,
        .max_list_length = 2,
        .known_critical_fields = NULL,
        .known_critical_count = 0,
        .capabilities = NULL,
        .capabilities_count = 0,
    };
    cr_client_t *tight = NULL;
    assert(cr_init(&tight_cfg, &tight) == CR_OK);

    const uint8_t dummy_byte = 'x';
    cr_pipeline_input_t over_bytes = base;
    over_bytes.policy_id = (cr_str_t){.data = &dummy_byte, .len = 257};
    assert(cr_evaluate_pipeline(tight, policy, &over_bytes, NULL, 0, &vres) == CR_ERR_INVALID_INPUT);

    /* Over max_list_length on seen_challenges and ratings rejected before allocation */
    assert(cr_evaluate_pipeline(tight, policy, &base, seen, 3, &vres) == CR_ERR_INVALID_INPUT);
    cr_pipeline_input_t over_ratings = base;
    over_ratings.ratings_len = 3;
    assert(cr_evaluate_pipeline(tight, policy, &over_ratings, NULL, 0, &vres) == CR_ERR_INVALID_INPUT);

    /* 9. cr_evaluate_retention: AfterSend, AfterRead, NoExpiry, and ReputationEvidence preservation */
    cr_retention_result_t rres = {.struct_size = sizeof(cr_retention_result_t)};

    /* AfterSend before boundary: Evaluate -> retained, Purge -> INVALID / INVALID_TRANSITION */
    cr_retention_input_t ret_as_before = {
        .struct_size = sizeof(cr_retention_input_t),
        .record_class = cr_str_cstr("conversational_message"),
        .policy_mode = CR_EXPIRY_AFTER_SEND,
        .policy_ttl = 60,
        .sent_at = 1000,
        .has_read_at = false,
        .read_at = 0,
        .now = 1059,
        .requested_action = cr_str_cstr("evaluate"),
    };
    assert(cr_evaluate_retention(client, &ret_as_before, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_CONTINUE);
    assert(rres.status != CR_STATUS_VALID);
    assert(rres.reason == 0);
    assert(rres.mock == true);
    assert(rres.final_state.data != NULL);
    assert(strcmp((const char *)rres.final_state.data, "retained") == 0);
    cr_free_buffer(rres.final_state);

    cr_retention_input_t ret_as_early_purge = ret_as_before;
    ret_as_early_purge.requested_action = cr_str_cstr("purge");
    assert(cr_evaluate_retention(client, &ret_as_early_purge, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_INVALID);
    assert(rres.reason == CR_ERR_INVALID_TRANSITION);
    assert(rres.final_state.data == NULL);

    /* AfterSend at boundary: Evaluate -> expired_purge_eligible, Purge -> purged */
    cr_retention_input_t ret_as_at = ret_as_before;
    ret_as_at.now = 1060;
    assert(cr_evaluate_retention(client, &ret_as_at, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_CONTINUE);
    assert(rres.final_state.data != NULL);
    assert(strcmp((const char *)rres.final_state.data, "expired_purge_eligible") == 0);
    cr_free_buffer(rres.final_state);

    ret_as_at.requested_action = cr_str_cstr("purge");
    assert(cr_evaluate_retention(client, &ret_as_at, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_CONTINUE);
    assert(rres.final_state.data != NULL);
    assert(strcmp((const char *)rres.final_state.data, "purged") == 0);
    cr_free_buffer(rres.final_state);

    /* AfterRead: unread stays retained, read + ttl reaches boundary and purges */
    cr_retention_input_t ret_ar = {
        .struct_size = sizeof(cr_retention_input_t),
        .record_class = cr_str_cstr("conversational_message"),
        .policy_mode = CR_EXPIRY_AFTER_READ,
        .policy_ttl = 30,
        .sent_at = 1000,
        .has_read_at = false,
        .read_at = 0,
        .now = 5000,
        .requested_action = cr_str_cstr("evaluate"),
    };
    assert(cr_evaluate_retention(client, &ret_ar, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_CONTINUE);
    assert(rres.final_state.data != NULL);
    assert(strcmp((const char *)rres.final_state.data, "retained") == 0);
    cr_free_buffer(rres.final_state);

    ret_ar.has_read_at = true;
    ret_ar.read_at = 1020;
    ret_ar.now = 1050;
    ret_ar.requested_action = cr_str_cstr("purge");
    assert(cr_evaluate_retention(client, &ret_ar, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_CONTINUE);
    assert(rres.final_state.data != NULL);
    assert(strcmp((const char *)rres.final_state.data, "purged") == 0);
    cr_free_buffer(rres.final_state);

    /* ReputationEvidence: NoExpiry evaluate -> retained; expiry policy or purge -> INVALID / POLICY_MISMATCH */
    cr_retention_input_t ev_eval = {
        .struct_size = sizeof(cr_retention_input_t),
        .record_class = cr_str_cstr("reputation_evidence"),
        .policy_mode = CR_EXPIRY_NO_EXPIRY,
        .policy_ttl = 0,
        .sent_at = 1000,
        .has_read_at = false,
        .read_at = 0,
        .now = 5000,
        .requested_action = cr_str_cstr("evaluate"),
    };
    assert(cr_evaluate_retention(client, &ev_eval, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_CONTINUE);
    assert(rres.final_state.data != NULL);
    assert(strcmp((const char *)rres.final_state.data, "retained") == 0);
    cr_free_buffer(rres.final_state);

    cr_retention_input_t ev_expiry = ev_eval;
    ev_expiry.policy_mode = CR_EXPIRY_AFTER_SEND;
    ev_expiry.policy_ttl = 60;
    assert(cr_evaluate_retention(client, &ev_expiry, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_INVALID);
    assert(rres.reason == CR_ERR_POLICY_MISMATCH);
    assert(rres.final_state.data == NULL);

    cr_retention_input_t ev_purge = ev_eval;
    ev_purge.requested_action = cr_str_cstr("purge");
    assert(cr_evaluate_retention(client, &ev_purge, &rres) == CR_OK);
    assert(rres.status == CR_STATUS_INVALID);
    assert(rres.reason == CR_ERR_POLICY_MISMATCH);
    assert(rres.final_state.data == NULL);

    /* Retention FFI safety: embedded NUL, invalid UTF-8, bad struct_size, over-limit */
    static const uint8_t nul_rc[] = "conversational_message\0x";
    cr_retention_input_t ret_nul = ev_eval;
    ret_nul.record_class = (cr_str_t){.data = nul_rc, .len = sizeof(nul_rc) - 1};
    assert(cr_evaluate_retention(client, &ret_nul, &rres) == CR_ERR_INVALID_ENCODING);
    assert(rres.final_state.data == NULL);

    cr_retention_input_t ret_utf8 = ev_eval;
    ret_utf8.requested_action = (cr_str_t){.data = bad_utf8, .len = sizeof(bad_utf8)};
    assert(cr_evaluate_retention(client, &ret_utf8, &rres) == CR_ERR_INVALID_ENCODING);

    assert(cr_evaluate_retention(client, (const cr_retention_input_t *)&undersized, &rres) == CR_ERR_INVALID_INPUT);
    cr_retention_result_t bad_rres = {.struct_size = 1};
    assert(cr_evaluate_retention(client, &ev_eval, &bad_rres) == CR_ERR_INVALID_INPUT);

    cr_retention_input_t ret_over = ev_eval;
    ret_over.record_class = (cr_str_t){.data = &dummy_byte, .len = 257};
    assert(cr_evaluate_retention(tight, &ret_over, &rres) == CR_ERR_INVALID_INPUT);

    cr_handle_free(tight);
    cr_policy_free(policy);
    cr_handle_free(client);
}

/* W4-AUD-004: Verify C11 bool matches Rust u8 ABI layout (1 byte, alignment 1). */
_Static_assert(sizeof(bool) == sizeof(uint8_t), "C11 bool must match Rust u8 size");
_Static_assert(_Alignof(bool) == _Alignof(uint8_t), "C11 bool must match Rust u8 alignment");

static void test_wave4_security_regressions(void) {
    /* W4-AUD-004: Uninitialized 0xAA-poisoned output structs & foreign bool bytes */
    cr_init_config_t cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 1024 * 1024,
        .max_list_length = 256,
        .known_critical_fields = NULL,
        .known_critical_count = 0,
        .capabilities = NULL,
        .capabilities_count = 0,
    };
    cr_client_t *client;
    memset(&client, 0xAA, sizeof(client));
    assert(cr_init(&cfg, &client) == CR_OK);
    assert(client != NULL);

    const char *policy_json =
        "{\"policy_id\":\"market-trade-v1\",\"domain_id\":\"marketplace.trade\","
        "\"audience_id\":\"verifier-1\",\"allowed_suites\":[\"suite-a\"],"
        "\"threshold\":90,\"minimum_count\":1,\"max_snapshot_age\":100,"
        "\"protocol_major\":1}";
    cr_policy_t *policy;
    memset(&policy, 0xAA, sizeof(policy));
    assert(cr_policy_load(client, (const uint8_t *)policy_json, strlen(policy_json), &policy) == CR_OK);
    assert(policy != NULL);

    size_t needed;
    memset(&needed, 0xAA, sizeof(needed));
    assert(cr_policy_id(policy, NULL, 0, &needed) == CR_ERR_BUFFER_TOO_SMALL);
    assert(needed == strlen("market-trade-v1") + 1);

    /* Poisoned out-struct on blocked D3/D4 cr_verify_presentation & cr_validate_credential */
    cr_verification_result_t poisoned_vres;
    memset(&poisoned_vres, 0xAA, sizeof(poisoned_vres));
    poisoned_vres.struct_size = sizeof(poisoned_vres);
    cr_presentation_input_t p_in = {
        .struct_size = sizeof(cr_presentation_input_t),
        .presentation_bytes = NULL,
        .presentation_len = 0,
        .challenge_bytes = NULL,
        .challenge_len = 0,
        .audience = "verifier-1",
        .snapshot_id = "snap-1",
        .snapshot_epoch = 1,
        .snapshot_policy_version = "v1",
        .now_unix_seconds = 1700000000,
    };
    assert(cr_verify_presentation(client, policy, &p_in, &poisoned_vres) == CR_ERR_CAPABILITY_UNAVAILABLE);
    assert(poisoned_vres.status == 0);
    assert(poisoned_vres.reason == 0);
    assert(poisoned_vres.mock == false);

    memset(&poisoned_vres, 0xAA, sizeof(poisoned_vres));
    poisoned_vres.struct_size = sizeof(poisoned_vres);
    cr_credential_input_t c_in = {
        .struct_size = sizeof(cr_credential_input_t),
        .credential_bytes = NULL,
        .credential_len = 0,
    };
    assert(cr_validate_credential(client, &c_in, &poisoned_vres) == CR_ERR_CAPABILITY_UNAVAILABLE);
    assert(poisoned_vres.status == 0);
    assert(poisoned_vres.reason == 0);
    assert(poisoned_vres.mock == false);

    /* Poisoned out-struct on cr_negotiate_version, cr_lifecycle_apply_event, cr_conformance_run */
    memset(&poisoned_vres, 0xAA, sizeof(poisoned_vres));
    poisoned_vres.struct_size = sizeof(poisoned_vres);
    assert(cr_negotiate_version(client, 1, 0, NULL, 0, &poisoned_vres) == CR_OK);
    assert(poisoned_vres.status == CR_STATUS_CONTINUE);
    assert(poisoned_vres.reason == 0);
    assert(poisoned_vres.mock == true);

    cr_lifecycle_event_t lev = {
        .struct_size = sizeof(cr_lifecycle_event_t),
        .machine = "authorization",
        .current_state = "created",
        .event = "issued",
    };
    cr_lifecycle_result_t poisoned_lres;
    memset(&poisoned_lres, 0xAA, sizeof(poisoned_lres));
    poisoned_lres.struct_size = sizeof(poisoned_lres);
    assert(cr_lifecycle_apply_event(client, &lev, &poisoned_lres) == CR_OK);
    assert(poisoned_lres.next_state.data != NULL);
    assert(poisoned_lres.idempotent_replay == false);
    cr_free_buffer(poisoned_lres.next_state);

    const char *fx =
        "{\"fixture_id\":\"c-poison-check\",\"profile\":\"P05-lifecycle\","
        "\"input\":{\"machine\":\"authorization\",\"events\":[\"issued\"]}}";
    cr_conformance_result_t poisoned_cres;
    memset(&poisoned_cres, 0xAA, sizeof(poisoned_cres));
    poisoned_cres.struct_size = sizeof(poisoned_cres);
    assert(cr_conformance_run(client, "P05-lifecycle", (const uint8_t *)fx, strlen(fx), &poisoned_cres) == CR_OK);
    assert(poisoned_cres.status == CR_STATUS_CONTINUE);
    assert(poisoned_cres.reason == 0);
    assert(poisoned_cres.fixture_id.data != NULL);
    assert(poisoned_cres.final_state.data != NULL);
    cr_free_buffer(poisoned_cres.fixture_id);
    cr_free_buffer(poisoned_cres.final_state);

    /* Foreign non-boolean has_read_at byte (2 and 0xAA) rejected with CR_ERR_INVALID_ENCODING */
    cr_retention_input_t bad_bool_in = {
        .struct_size = sizeof(cr_retention_input_t),
        .record_class = cr_str_cstr("conversational_message"),
        .policy_mode = CR_EXPIRY_AFTER_READ,
        .policy_ttl = 30,
        .sent_at = 1000,
        .has_read_at = false,
        .read_at = 1010,
        .now = 1050,
        .requested_action = cr_str_cstr("evaluate"),
    };
    const uint8_t bad_bytes[] = {2, 0xAA};
    for (size_t i = 0; i < sizeof(bad_bytes); i++) {
        memcpy(&bad_bool_in.has_read_at, &bad_bytes[i], sizeof(uint8_t));
        cr_retention_result_t poisoned_rres;
        memset(&poisoned_rres, 0xAA, sizeof(poisoned_rres));
        poisoned_rres.struct_size = sizeof(poisoned_rres);
        assert(cr_evaluate_retention(client, &bad_bool_in, &poisoned_rres) == CR_ERR_INVALID_ENCODING);
        assert(poisoned_rres.status == 0);
        assert(poisoned_rres.reason == 0);
        assert(poisoned_rres.final_state.data == NULL);
        assert(poisoned_rres.mock == false);
    }

    /* W4-AUD-015: CR_EXPIRY_NO_EXPIRY rejects non-zero policy_ttl with INVALID / INVALID_ENCODING */
    const int64_t bad_ttls[] = {60, -1};
    for (size_t i = 0; i < sizeof(bad_ttls) / sizeof(bad_ttls[0]); i++) {
        cr_retention_input_t no_exp_bad = {
            .struct_size = sizeof(cr_retention_input_t),
            .record_class = cr_str_cstr("conversational_message"),
            .policy_mode = CR_EXPIRY_NO_EXPIRY,
            .policy_ttl = bad_ttls[i],
            .sent_at = 1000,
            .has_read_at = false,
            .read_at = 0,
            .now = 1500,
            .requested_action = cr_str_cstr("evaluate"),
        };
        cr_retention_result_t rres;
        memset(&rres, 0xAA, sizeof(rres));
        rres.struct_size = sizeof(rres);
        assert(cr_evaluate_retention(client, &no_exp_bad, &rres) == CR_OK);
        assert(rres.status == CR_STATUS_INVALID);
        assert(rres.reason == CR_ERR_INVALID_ENCODING);
        assert(rres.final_state.data == NULL);
        assert(rres.mock == true);
    }

    /* W4-AUD-005: Quadratic empty CrStr events (max_list x max_list) rejected fail-closed without OOM */
    const size_t max_list = 256;
    cr_str_t *empty_events = calloc(max_list, sizeof(cr_str_t));
    cr_lifecycle_trace_t *quad_traces = calloc(max_list, sizeof(cr_lifecycle_trace_t));
    assert(empty_events != NULL && quad_traces != NULL);
    for (size_t i = 0; i < max_list; i++) {
        quad_traces[i].struct_size = sizeof(cr_lifecycle_trace_t);
        quad_traces[i].machine = cr_str_cstr("authorization");
        quad_traces[i].events = empty_events;
        quad_traces[i].events_count = max_list;
    }
    const int64_t ratings_one[] = {95};
    cr_pipeline_input_t quad_in = {
        .struct_size = sizeof(cr_pipeline_input_t),
        .version_major = 1,
        .version_minor = 0,
        .critical_fields = NULL,
        .critical_count = 0,
        .policy_id = cr_str_cstr("market-trade-v1"),
        .domain_id = cr_str_cstr("marketplace.trade"),
        .suite_id = cr_str_cstr("suite-a"),
        .audience_id = cr_str_cstr("verifier-1"),
        .issued_at = 1000,
        .expires_at = 2000,
        .snapshot_time = 1450,
        .challenge_id = cr_str_cstr("c-new"),
        .now = 1500,
        .lifecycle_traces = quad_traces,
        .lifecycle_traces_count = max_list,
        .ratings = ratings_one,
        .ratings_len = 1,
    };
    memset(&poisoned_vres, 0xAA, sizeof(poisoned_vres));
    poisoned_vres.struct_size = sizeof(poisoned_vres);
    assert(cr_evaluate_pipeline(client, policy, &quad_in, NULL, 0, &poisoned_vres) == CR_ERR_INVALID_INPUT);
    assert(poisoned_vres.status == 0);
    assert(poisoned_vres.reason == 0);
    assert(poisoned_vres.mock == false);
    free(quad_traces);
    free(empty_events);

    /* W4-AUD-005: cr_init enforces max_input_bytes on known_critical_fields */
    const char *long_crit[] = {"this-label-exceeds-eight-bytes"};
    cr_init_config_t over_cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 8,
        .max_list_length = 16,
        .known_critical_fields = long_crit,
        .known_critical_count = 1,
        .capabilities = NULL,
        .capabilities_count = 0,
    };
    cr_client_t *over_client;
    memset(&over_client, 0xAA, sizeof(over_client));
    assert(cr_init(&over_cfg, &over_client) == CR_ERR_INVALID_INPUT);
    assert(over_client == NULL);

    cr_policy_free(policy);
    cr_handle_free(client);
}

static cr_client_t *make_limited_client(int64_t max_input_bytes, int64_t max_list_length) {
    const cr_init_config_t cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = max_input_bytes,
        .max_list_length = max_list_length,
    };
    cr_client_t *client = NULL;
    assert(cr_init(&cfg, &client) == CR_OK);
    return client;
}

static cr_policy_t *load_test_policy(const cr_client_t *client, const char *json) {
    cr_policy_t *policy = NULL;
    assert(cr_policy_load(client, (const uint8_t *)json, strlen(json), &policy) == CR_OK);
    return policy;
}

#define TEST_POLICY_JSON                                                              \
    "{\"policy_id\":\"market-trade-v1\",\"domain_id\":\"marketplace.trade\","         \
    "\"audience_id\":\"verifier-1\",\"allowed_suites\":[\"suite-a\"],"                \
    "\"threshold\":90,\"minimum_count\":1,\"max_snapshot_age\":100,"                  \
    "\"protocol_major\":1}"

static cr_verification_detail_t poisoned_detail(void) {
    cr_verification_detail_t detail;
    memset(&detail, 0xAA, sizeof(detail));
    detail.struct_size = sizeof(detail);
    return detail;
}

static void assert_detail(const cr_verification_detail_t *d, int32_t status, int32_t reason,
                          uint32_t checks) {
    assert(d->status == status);
    assert(d->reason == reason);
    assert(d->checks_passed == checks);
    assert(d->mock == true);
    assert(d->reserved[0] == 0 && d->reserved[1] == 0);
}

/* Limit and argument errors are return codes; only bad UTF-8 is a verdict. */
static void test_binding_and_freshness_argument_errors(void) {
    cr_client_t *client = make_limited_client(4096, 16);
    cr_client_t *tiny = make_limited_client(8, 16);
    cr_client_t *small = make_limited_client(16, 16);
    cr_policy_t *policy = load_test_policy(client, TEST_POLICY_JSON);

    cr_presented_binding_t binding = {
        .struct_size = sizeof(cr_presented_binding_t),
        .policy_id = "market-trade-v1",
        .domain_id = "marketplace.trade",
        .suite_id = "suite-a",
        .audience_id = "verifier-1",
    };
    cr_verification_result_t res = {.struct_size = sizeof(res)};
    assert(cr_check_policy_binding(tiny, policy, &binding, &res) == CR_ERR_INVALID_INPUT);
    assert(res.status == 0 && res.reason == 0 && !res.mock);

    binding.policy_id = NULL;
    assert(cr_check_policy_binding(client, policy, &binding, &res) == CR_ERR_INVALID_INPUT);
    assert(res.status == 0);

    binding.policy_id = "\xff";
    assert(cr_check_policy_binding(client, policy, &binding, &res) == CR_OK);
    assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING);

    /* An over-limit field wins over an earlier bad-UTF-8 field. */
    assert(cr_check_policy_binding(tiny, policy, &binding, &res) == CR_ERR_INVALID_INPUT);

    cr_freshness_presentation_t pres = {
        .struct_size = sizeof(cr_freshness_presentation_t),
        .issued_at = 1000,
        .expires_at = 2000,
        .snapshot_time = 1450,
        .challenge_id = "a-challenge-over-eight",
    };
    assert(cr_check_freshness(tiny, policy, &pres, 1500, NULL, 0, &res) == CR_ERR_INVALID_INPUT);
    assert(res.status == 0 && res.reason == 0 && !res.mock);

    /* The seen list leaves 4 bytes; a 5-byte challenge does not fit. */
    const char *seen[] = {"c-old-000000"};
    pres.challenge_id = "c-new";
    assert(cr_check_freshness(small, policy, &pres, 1500, seen, 1, &res) == CR_ERR_INVALID_INPUT);
    assert(cr_check_freshness(client, policy, &pres, 1500, seen, 1, &res) == CR_OK);
    assert(res.status == CR_STATUS_CONTINUE);

    pres.challenge_id = NULL;
    assert(cr_check_freshness(client, policy, &pres, 1500, NULL, 0, &res) == CR_ERR_INVALID_INPUT);

    pres.challenge_id = "\xff";
    assert(cr_check_freshness(client, policy, &pres, 1500, NULL, 0, &res) == CR_OK);
    assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING);

    pres.challenge_id = "";
    assert(cr_check_freshness(client, policy, &pres, 1500, NULL, 0, &res) == CR_OK);
    assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING);

    /* An empty seen entry is a malformed replay list, as in the pipeline. */
    const char *seen_empty[] = {"c-old", ""};
    pres.challenge_id = "c-new";
    assert(cr_check_freshness(client, policy, &pres, 1500, seen_empty, 2, &res) == CR_OK);
    assert(res.status == CR_STATUS_INVALID && res.reason == CR_ERR_INVALID_ENCODING);

    cr_policy_free(policy);
    cr_handle_free(small);
    cr_handle_free(tiny);
    cr_handle_free(client);
}

/* struct_size is how the library tells the two result structs apart. */
_Static_assert(sizeof(cr_verification_detail_t) != sizeof(cr_verification_result_t),
               "detail and result structs must differ in size");

static void test_verification_detail(void) {
    cr_client_t *client = make_limited_client(4096, 16);
    cr_policy_t *policy = load_test_policy(client, TEST_POLICY_JSON);
    cr_verification_detail_t d = poisoned_detail();

    assert(cr_negotiate_version_ex(client, 1, 0, NULL, 0, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_CONTINUE, 0, CR_CHECK_VERSION_GATE);
    assert(cr_negotiate_version_ex(client, 2, 0, NULL, 0, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_UNSUPPORTED, CR_ERR_UNSUPPORTED_VERSION, 0);

    const int64_t pass[] = {95};
    const int64_t fail[] = {10};
    assert(cr_evaluate_policy_ex(client, policy, pass, 1, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_VALID, 0, CR_CHECK_MOCK_R0);
    assert(cr_evaluate_policy_ex(client, policy, fail, 1, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_INVALID, CR_ERR_POLICY_MISMATCH, 0);

    cr_presented_binding_t binding = {
        .struct_size = sizeof(cr_presented_binding_t),
        .policy_id = "market-trade-v1",
        .domain_id = "marketplace.trade",
        .suite_id = "suite-a",
        .audience_id = "verifier-1",
    };
    assert(cr_check_policy_binding_ex(client, policy, &binding, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_CONTINUE, 0, CR_CHECK_POLICY_BINDING);
    binding.audience_id = "other";
    assert(cr_check_policy_binding_ex(client, policy, &binding, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_INVALID, CR_ERR_AUDIENCE_MISMATCH, 0);

    cr_freshness_presentation_t pres = {
        .struct_size = sizeof(cr_freshness_presentation_t),
        .issued_at = 1000,
        .expires_at = 2000,
        .snapshot_time = 1450,
        .challenge_id = "c-new",
    };
    assert(cr_check_freshness_ex(client, policy, &pres, 1500, NULL, 0, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_CONTINUE, 0, CR_CHECK_FRESHNESS);
    const char *seen[] = {"c-new"};
    assert(cr_check_freshness_ex(client, policy, &pres, 1500, seen, 1, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_INVALID, CR_ERR_REPLAYED_CHALLENGE, 0);

    const cr_str_t issued[] = {cr_str_cstr("issued")};
    const cr_lifecycle_trace_t traces[] = {
        {sizeof(cr_lifecycle_trace_t), cr_str_cstr("authorization"), issued, 1},
    };
    cr_pipeline_input_t input = {
        .struct_size = sizeof(cr_pipeline_input_t),
        .version_major = 1,
        .policy_id = cr_str_cstr("market-trade-v1"),
        .domain_id = cr_str_cstr("marketplace.trade"),
        .suite_id = cr_str_cstr("suite-a"),
        .audience_id = cr_str_cstr("verifier-1"),
        .issued_at = 1000,
        .expires_at = 2000,
        .snapshot_time = 1450,
        .challenge_id = cr_str_cstr("c-new"),
        .now = 1500,
        .ratings = pass,
        .ratings_len = 1,
    };
    const uint32_t untraced = CR_CHECK_VERSION_GATE | CR_CHECK_POLICY_BINDING |
                              CR_CHECK_FRESHNESS | CR_CHECK_MOCK_R0;
    assert(cr_evaluate_pipeline_ex(client, policy, &input, NULL, 0, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_CONTINUE, 0, untraced);
    input.lifecycle_traces = traces;
    input.lifecycle_traces_count = 1;
    assert(cr_evaluate_pipeline_ex(client, policy, &input, NULL, 0, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_CONTINUE, 0, untraced | CR_CHECK_LIFECYCLE);
    input.ratings = fail;
    assert(cr_evaluate_pipeline_ex(client, policy, &input, NULL, 0, &d) == CR_OK);
    assert_detail(&d, CR_STATUS_INVALID, CR_ERR_POLICY_MISMATCH, 0);

    /* Errors leave the detail cleared; the struct size is checked before anything is written. */
    d = poisoned_detail();
    assert(cr_evaluate_policy_ex(client, NULL, pass, 1, &d) == CR_ERR_INVALID_INPUT);
    assert(d.status == 0 && d.reason == 0 && d.checks_passed == 0 && !d.mock);
    assert(d.reserved[0] == 0 && d.reserved[1] == 0);

    /* Passing one result struct where the other is expected is refused, both ways. */
    cr_verification_result_t wrong = {.struct_size = sizeof(wrong)};
    assert(cr_negotiate_version_ex(client, 2, 0, NULL, 0, (cr_verification_detail_t *)&wrong) ==
           CR_ERR_INVALID_INPUT);
    assert(wrong.status == 0 && wrong.reason == 0 && !wrong.mock);
    d = poisoned_detail();
    assert(cr_negotiate_version(client, 2, 0, NULL, 0, (cr_verification_result_t *)&d) ==
           CR_ERR_INVALID_INPUT);
    assert(d.checks_passed == 0xAAAAAAAAu);
    d.struct_size = sizeof(cr_verification_result_t) - 1;
    assert(cr_evaluate_policy_ex(client, policy, pass, 1, &d) == CR_ERR_INVALID_INPUT);
    assert(cr_evaluate_policy_ex(client, policy, pass, 1, NULL) == CR_ERR_INVALID_INPUT);

    cr_policy_free(policy);
    cr_handle_free(client);
}

/* The typed replay must agree with the P05 fixture runner. */
static void check_replay(const cr_client_t *client, const char *machine, const cr_str_t *events,
                         size_t count, int32_t status, int32_t reason, const char *final_state) {
    cr_lifecycle_replay_result_t res;
    memset(&res, 0xAA, sizeof(res));
    res.struct_size = sizeof(res);
    assert(cr_lifecycle_replay(client, cr_str_cstr(machine), events, count, &res) == CR_OK);
    assert(res.status == status);
    assert(res.reason == reason);
    if (final_state == NULL) {
        assert(res.final_state.data == NULL && res.final_state.len == 0);
    } else {
        assert(strcmp((const char *)res.final_state.data, final_state) == 0);
    }

    char fixture[512];
    int len = snprintf(fixture, sizeof(fixture),
                       "{\"fixture_id\":\"c-replay\",\"profile\":\"P05-lifecycle\","
                       "\"input\":{\"machine\":\"%s\",\"events\":[",
                       machine);
    for (size_t i = 0; i < count; i++) {
        len += snprintf(fixture + len, sizeof(fixture) - (size_t)len, "%s\"%.*s\"",
                        i ? "," : "", (int)events[i].len, (const char *)events[i].data);
    }
    len += snprintf(fixture + len, sizeof(fixture) - (size_t)len, "]}}");
    cr_conformance_result_t run = {.struct_size = sizeof(run)};
    assert(cr_conformance_run(client, NULL, (const uint8_t *)fixture, (size_t)len, &run) == CR_OK);
    assert(run.status == status && run.reason == reason);
    assert((run.final_state.data == NULL) == (final_state == NULL));
    cr_free_buffer(run.fixture_id);
    cr_free_buffer(run.final_state);
    cr_free_buffer(res.final_state);
}

static void test_lifecycle_replay(void) {
    cr_client_t *client = make_limited_client(4096, 4);
    const cr_str_t consume[] = {cr_str_cstr("issued"), cr_str_cstr("consumed"),
                                cr_str_cstr("consumed")};
    const cr_str_t unknown[] = {cr_str_cstr("no-such-event")};

    check_replay(client, "authorization", consume, 2, CR_STATUS_CONTINUE, 0, "consumed");
    check_replay(client, "authorization", consume, 3, CR_STATUS_INVALID,
                 CR_ERR_DUPLICATE_AUTHORIZATION, NULL);
    check_replay(client, "authorization", consume + 1, 1, CR_STATUS_INVALID,
                 CR_ERR_INVALID_TRANSITION, NULL);
    check_replay(client, "contribution", unknown, 1, CR_STATUS_INVALID,
                 CR_ERR_INVALID_ENCODING, NULL);
    check_replay(client, "authorization", NULL, 0, CR_STATUS_CONTINUE, 0, "created");

    cr_lifecycle_replay_result_t res = {.struct_size = sizeof(res)};
    assert(cr_lifecycle_replay(client, cr_str_cstr("snapshot"), NULL, 0, &res) ==
           CR_ERR_CAPABILITY_UNAVAILABLE);
    assert(res.status == 0 && res.final_state.data == NULL);
    assert(cr_lifecycle_replay(client, cr_str_cstr("presentation"), NULL, 0, &res) ==
           CR_ERR_CAPABILITY_UNAVAILABLE);
    assert(cr_lifecycle_replay(client, cr_str_cstr("other"), NULL, 0, &res) ==
           CR_ERR_INVALID_INPUT);
    assert(cr_lifecycle_replay(client, cr_str_cstr("authorization"), NULL, 1, &res) ==
           CR_ERR_INVALID_INPUT);
    const cr_str_t too_many[5] = {consume[0], consume[0], consume[0], consume[0], consume[0]};
    assert(cr_lifecycle_replay(client, cr_str_cstr("authorization"), too_many, 5, &res) ==
           CR_ERR_INVALID_INPUT);
    cr_client_t *tiny = make_limited_client(16, 4);
    assert(cr_lifecycle_replay(tiny, cr_str_cstr("authorization"), consume, 1, &res) ==
           CR_ERR_INVALID_INPUT);
    res.struct_size = 1;
    assert(cr_lifecycle_replay(client, cr_str_cstr("authorization"), NULL, 0, &res) ==
           CR_ERR_INVALID_INPUT);

    cr_handle_free(tiny);
    cr_handle_free(client);
}

static void test_metadata_getters(void) {
    const char *caps[] = {"clock", "mock:r0"};
    const cr_init_config_t cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 3,
        .max_input_bytes = 4096,
        .max_list_length = 7,
        .capabilities = caps,
        .capabilities_count = 2,
    };
    cr_client_t *client = NULL;
    assert(cr_init(&cfg, &client) == CR_OK);

    cr_client_info_t cinfo;
    memset(&cinfo, 0xAA, sizeof(cinfo));
    cinfo.struct_size = sizeof(cinfo);
    assert(cr_client_info(client, &cinfo) == CR_OK);
    assert(cinfo.supported_major == 3 && cinfo.max_input_bytes == 4096);
    assert(cinfo.max_list_length == 7 && cinfo.capability_count == 2);
    assert(cr_client_info(NULL, &cinfo) == CR_ERR_INVALID_INPUT);
    assert(cinfo.supported_major == 0 && cinfo.capability_count == 0);
    cinfo.struct_size = 1;
    assert(cr_client_info(client, &cinfo) == CR_ERR_INVALID_INPUT);

    char buf[64];
    size_t n = 0;
    assert(cr_client_capability(client, 0, NULL, 0, &n) == CR_ERR_BUFFER_TOO_SMALL);
    assert(n == 6);
    assert(cr_client_capability(client, 0, buf, sizeof(buf), &n) == CR_OK);
    assert(n == 5 && strcmp(buf, "clock") == 0);
    assert(cr_client_capability(client, 1, buf, sizeof(buf), &n) == CR_OK);
    assert(n == 7 && strcmp(buf, "mock:r0") == 0);
    assert(cr_client_capability(client, 2, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    assert(n == 0);
    assert(cr_client_capability(NULL, 0, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    assert(cr_client_capability(client, 0, buf, sizeof(buf), NULL) == CR_ERR_INVALID_INPUT);

    /* Multibyte identifiers, with two suites and with none. */
    cr_policy_t *policy = load_test_policy(
        client, "{\"policy_id\":\"p\",\"domain_id\":\"d\xc3\xa9\",\"audience_id\":\"v\xe2\x82\xac\","
                "\"allowed_suites\":[\"suite-a\",\"s\xc3\xbc\"],\"threshold\":75,"
                "\"minimum_count\":3,\"max_snapshot_age\":60,\"protocol_major\":3}");
    cr_policy_info_t pinfo;
    memset(&pinfo, 0xAA, sizeof(pinfo));
    pinfo.struct_size = sizeof(pinfo);
    assert(cr_policy_info(policy, &pinfo) == CR_OK);
    assert(pinfo.threshold == 75 && pinfo.minimum_count == 3);
    assert(pinfo.max_snapshot_age == 60 && pinfo.allowed_suite_count == 2);
    assert(cr_policy_info(NULL, &pinfo) == CR_ERR_INVALID_INPUT);
    assert(pinfo.threshold == 0 && pinfo.allowed_suite_count == 0);
    pinfo.struct_size = 1;
    assert(cr_policy_info(policy, &pinfo) == CR_ERR_INVALID_INPUT);

    memset(buf, 'X', sizeof(buf));
    assert(cr_policy_domain_id(policy, buf, 3, &n) == CR_ERR_BUFFER_TOO_SMALL);
    assert(n == 4 && buf[0] == 'X');
    assert(cr_policy_domain_id(policy, buf, sizeof(buf), &n) == CR_OK);
    assert(n == 3 && strcmp(buf, "d\xc3\xa9") == 0);
    assert(cr_policy_audience_id(policy, buf, sizeof(buf), &n) == CR_OK);
    assert(n == 4 && strcmp(buf, "v\xe2\x82\xac") == 0);
    assert(cr_policy_allowed_suite(policy, 0, buf, sizeof(buf), &n) == CR_OK);
    assert(strcmp(buf, "suite-a") == 0);
    assert(cr_policy_allowed_suite(policy, 1, buf, sizeof(buf), &n) == CR_OK);
    assert(n == 3 && strcmp(buf, "s\xc3\xbc") == 0);
    assert(cr_policy_allowed_suite(policy, 2, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    assert(n == 0);
    assert(cr_policy_domain_id(NULL, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    assert(cr_policy_audience_id(NULL, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    assert(cr_policy_allowed_suite(NULL, 0, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    cr_policy_free(policy);

    policy = load_test_policy(
        client, "{\"policy_id\":\"p\",\"domain_id\":\"d\",\"audience_id\":\"v\",\"allowed_suites\":[],"
                "\"threshold\":75,\"minimum_count\":1,\"max_snapshot_age\":0,\"protocol_major\":3}");
    pinfo.struct_size = sizeof(pinfo);
    assert(cr_policy_info(policy, &pinfo) == CR_OK);
    assert(pinfo.allowed_suite_count == 0);
    assert(cr_policy_allowed_suite(policy, 0, buf, sizeof(buf), &n) == CR_ERR_INVALID_INPUT);
    cr_policy_free(policy);
    cr_handle_free(client);
}

int main(void) {
    test_version_and_tables();
    test_all_operations();
    test_evaluate_pipeline_and_retention();
    test_wave4_security_regressions();
    test_binding_and_freshness_argument_errors();
    test_verification_detail();
    test_lifecycle_replay();
    test_metadata_getters();
    printf("PASS: sdk/c/test_c_abi.c verified all C ABI operations and safety checks\n");
    return 0;
}
