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
    cr_handle_free(NULL);

    cr_policy_free(policy);
    cr_handle_free(client);
}

int main(void) {
    test_version_and_tables();
    test_all_operations();
    printf("PASS: sdk/c/test_c_abi.c verified all C ABI operations and safety checks\n");
    return 0;
}
