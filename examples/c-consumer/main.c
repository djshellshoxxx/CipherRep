/*
 * Standalone external C11 consumer for the CipherRep installed C ABI prefix
 * (NONCRYPTOGRAPHIC / MOCK / PROVISIONAL).
 *
 * Consumes ONLY `#include <cipherrep.h>` from an installed prefix (via
 * `tools/install_native.py` and `pkg-config cipherrep`). Prints a
 * machine-readable JSON summary with `"mode": "MOCK"`. Never authorizes real
 * claims; D3/D4 operations always fail closed with CR_ERR_CAPABILITY_UNAVAILABLE.
 */

#include <cipherrep.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static cr_str_t make_str(const char *s) {
    cr_str_t out;
    out.data = (const uint8_t *)s;
    out.len = strlen(s);
    return out;
}

static bool buf_equals(cr_buffer_t buf, const char *expected) {
    size_t want_len = strlen(expected);
    return buf.data != NULL && buf.len == want_len && memcmp(buf.data, expected, want_len) == 0;
}

#define REQUIRE(cond, msg)                                  \
    do {                                                    \
        if (!(cond)) {                                      \
            fprintf(stderr, "c-consumer error: %s\n", msg); \
            rc = 1;                                         \
            goto cleanup;                                   \
        }                                                   \
    } while (0)

int main(void) {
    int rc = 0;
    cr_client_t *handle = NULL;
    cr_policy_t *policy = NULL;

    cr_lifecycle_result_t step1;
    memset(&step1, 0, sizeof(step1));
    cr_lifecycle_result_t step2;
    memset(&step2, 0, sizeof(step2));
    cr_lifecycle_result_t step3;
    memset(&step3, 0, sizeof(step3));
    cr_lifecycle_replay_result_t replay_ok;
    memset(&replay_ok, 0, sizeof(replay_ok));
    cr_lifecycle_replay_result_t replay_dup;
    memset(&replay_dup, 0, sizeof(replay_dup));
    cr_retention_result_t conv_res;
    memset(&conv_res, 0, sizeof(conv_res));
    cr_retention_result_t ev_eval;
    memset(&ev_eval, 0, sizeof(ev_eval));
    cr_retention_result_t ev_purge;
    memset(&ev_purge, 0, sizeof(ev_purge));

    REQUIRE(cr_abi_version() == CR_ABI_VERSION, "unexpected CR_ABI_VERSION");

    const char *known_critical[] = {"policy-id", "audience"};
    const char *capabilities[] = {"clock", "storage"};
    cr_init_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.struct_size = sizeof(cfg);
    cfg.supported_major = 1;
    cfg.max_input_bytes = 1024 * 1024;
    cfg.max_list_length = 10000;
    cfg.known_critical_fields = known_critical;
    cfg.known_critical_count = 2;
    cfg.capabilities = capabilities;
    cfg.capabilities_count = 2;

    REQUIRE(cr_init(&cfg, &handle) == CR_OK && handle != NULL, "cr_init failed");

    const char *msg_critical[] = {"policy-id"};
    cr_verification_result_t ver;
    memset(&ver, 0, sizeof(ver));
    ver.struct_size = sizeof(ver);
    REQUIRE(cr_negotiate_version(handle, 1, 0, msg_critical, 1, &ver) == CR_OK, "cr_negotiate_version failed");
    REQUIRE(ver.status == CR_STATUS_CONTINUE && ver.reason == 0, "version gate did not return CONTINUE");

    const char *policy_json =
        "{"
        "\"policy_id\":\"market-trade-v1\","
        "\"domain_id\":\"marketplace.trade\","
        "\"audience_id\":\"verifier-1\","
        "\"allowed_suites\":[\"suite-a\",\"suite-b\"],"
        "\"threshold\":90,"
        "\"minimum_count\":20,"
        "\"max_snapshot_age\":100,"
        "\"protocol_major\":1"
        "}";
    REQUIRE(
        cr_policy_load(handle, (const uint8_t *)policy_json, strlen(policy_json), &policy) == CR_OK &&
            policy != NULL,
        "cr_policy_load failed"
    );

    char policy_id[64];
    size_t policy_id_len = 0;
    REQUIRE(
        cr_policy_id(policy, policy_id, sizeof(policy_id), &policy_id_len) == CR_OK &&
            strcmp(policy_id, "market-trade-v1") == 0,
        "unexpected loaded policy_id"
    );

    /* MOCK R0 pass & fail */
    int64_t ratings_pass[20];
    int64_t ratings_fail[20];
    for (size_t i = 0; i < 20; i++) {
        ratings_pass[i] = 90;
        ratings_fail[i] = 90;
    }
    ratings_fail[19] = 89;

    cr_verification_result_t r0_pass;
    memset(&r0_pass, 0, sizeof(r0_pass));
    r0_pass.struct_size = sizeof(r0_pass);
    REQUIRE(cr_evaluate_policy(handle, policy, ratings_pass, 20, &r0_pass) == CR_OK, "cr_evaluate_policy pass failed");
    bool r0_pass_authorizes = (r0_pass.status == CR_STATUS_VALID && !r0_pass.mock);
    REQUIRE(r0_pass.status == CR_STATUS_VALID && r0_pass.mock && !r0_pass_authorizes, "expected MOCK R0 pass");

    cr_verification_result_t r0_fail;
    memset(&r0_fail, 0, sizeof(r0_fail));
    r0_fail.struct_size = sizeof(r0_fail);
    REQUIRE(cr_evaluate_policy(handle, policy, ratings_fail, 20, &r0_fail) == CR_OK, "cr_evaluate_policy fail failed");
    REQUIRE(
        r0_fail.status == CR_STATUS_INVALID && r0_fail.reason == CR_ERR_POLICY_MISMATCH && r0_fail.mock,
        "expected MOCK R0 fail with POLICY_MISMATCH"
    );

    /* Policy binding */
    cr_presented_binding_t binding;
    memset(&binding, 0, sizeof(binding));
    binding.struct_size = sizeof(binding);
    binding.policy_id = "market-trade-v1";
    binding.domain_id = "marketplace.trade";
    binding.suite_id = "suite-a";
    binding.audience_id = "verifier-1";

    cr_verification_result_t bind_res;
    memset(&bind_res, 0, sizeof(bind_res));
    bind_res.struct_size = sizeof(bind_res);
    REQUIRE(cr_check_policy_binding(handle, policy, &binding, &bind_res) == CR_OK, "cr_check_policy_binding failed");
    REQUIRE(bind_res.status == CR_STATUS_CONTINUE, "policy binding did not return CONTINUE");

    /* Freshness + replay detection */
    const char *seen_c[] = {"c-old"};
    cr_freshness_presentation_t fresh_pres;
    memset(&fresh_pres, 0, sizeof(fresh_pres));
    fresh_pres.struct_size = sizeof(fresh_pres);
    fresh_pres.issued_at = 1000;
    fresh_pres.expires_at = 2000;
    fresh_pres.snapshot_time = 1450;
    fresh_pres.challenge_id = "c-new";

    cr_verification_result_t fresh_res;
    memset(&fresh_res, 0, sizeof(fresh_res));
    fresh_res.struct_size = sizeof(fresh_res);
    REQUIRE(
        cr_check_freshness(handle, policy, &fresh_pres, 1500, seen_c, 1, &fresh_res) == CR_OK,
        "cr_check_freshness failed"
    );
    REQUIRE(fresh_res.status == CR_STATUS_CONTINUE, "freshness check did not return CONTINUE");

    cr_freshness_presentation_t replay_pres = fresh_pres;
    replay_pres.challenge_id = "c-old";
    cr_verification_result_t replay_res;
    memset(&replay_res, 0, sizeof(replay_res));
    replay_res.struct_size = sizeof(replay_res);
    REQUIRE(
        cr_check_freshness(handle, policy, &replay_pres, 1500, seen_c, 1, &replay_res) == CR_OK,
        "cr_check_freshness replay failed"
    );
    bool replay_detected =
        (replay_res.status == CR_STATUS_INVALID && replay_res.reason == CR_ERR_REPLAYED_CHALLENGE);
    REQUIRE(replay_detected, "replay detection failed");

    /* Lifecycle apply event + double-consume rejection */
    cr_lifecycle_event_t ev1;
    memset(&ev1, 0, sizeof(ev1));
    ev1.struct_size = sizeof(ev1);
    ev1.machine = "authorization";
    ev1.current_state = "created";
    ev1.event = "issued";
    step1.struct_size = sizeof(step1);
    REQUIRE(cr_lifecycle_apply_event(handle, &ev1, &step1) == CR_OK, "lifecycle step1 failed");
    REQUIRE(buf_equals(step1.next_state, "issued"), "expected state 'issued'");

    cr_lifecycle_event_t ev2;
    memset(&ev2, 0, sizeof(ev2));
    ev2.struct_size = sizeof(ev2);
    ev2.machine = "authorization";
    ev2.current_state = "issued";
    ev2.event = "consumed";
    step2.struct_size = sizeof(step2);
    REQUIRE(cr_lifecycle_apply_event(handle, &ev2, &step2) == CR_OK, "lifecycle step2 failed");
    REQUIRE(buf_equals(step2.next_state, "consumed"), "expected state 'consumed'");

    cr_lifecycle_event_t ev3;
    memset(&ev3, 0, sizeof(ev3));
    ev3.struct_size = sizeof(ev3);
    ev3.machine = "authorization";
    ev3.current_state = "consumed";
    ev3.event = "consumed";
    step3.struct_size = sizeof(step3);
    int32_t double_rc = cr_lifecycle_apply_event(handle, &ev3, &step3);
    bool double_blocked = (double_rc == CR_ERR_AUTHORIZATION_ALREADY_CONSUMED);
    REQUIRE(double_blocked, "expected CR_ERR_AUTHORIZATION_ALREADY_CONSUMED");

    /* Lifecycle replay (contribution valid path + authorization double-consume rejection) */
    cr_str_t contrib_events[] = {make_str("validated"), make_str("included"), make_str("revoked")};
    replay_ok.struct_size = sizeof(replay_ok);
    REQUIRE(
        cr_lifecycle_replay(handle, make_str("contribution"), contrib_events, 3, &replay_ok) == CR_OK,
        "cr_lifecycle_replay contribution failed"
    );
    REQUIRE(
        replay_ok.status == CR_STATUS_CONTINUE && replay_ok.reason == 0 &&
            buf_equals(replay_ok.final_state, "revoked"),
        "cr_lifecycle_replay contribution did not reach 'revoked'"
    );

    cr_str_t dup_events[] = {make_str("issued"), make_str("consumed"), make_str("consumed")};
    replay_dup.struct_size = sizeof(replay_dup);
    REQUIRE(
        cr_lifecycle_replay(handle, make_str("authorization"), dup_events, 3, &replay_dup) == CR_OK,
        "cr_lifecycle_replay double-consume failed"
    );
    REQUIRE(
        replay_dup.status == CR_STATUS_INVALID && replay_dup.reason == CR_ERR_DUPLICATE_AUTHORIZATION &&
            replay_dup.final_state.data == NULL,
        "cr_lifecycle_replay double-consume was not rejected with DUPLICATE_AUTHORIZATION"
    );

    /* Noncryptographic P10 pipeline via typed C ABI (must emit CONTINUE, never VALID) */
    cr_str_t pipe_crit[] = {make_str("policy-id")};
    cr_str_t pipe_seen[] = {make_str("c-old")};
    cr_str_t trace_events[] = {make_str("issued"), make_str("consumed")};
    cr_lifecycle_trace_t trace;
    memset(&trace, 0, sizeof(trace));
    trace.struct_size = sizeof(trace);
    trace.machine = make_str("authorization");
    trace.events = trace_events;
    trace.events_count = 2;

    cr_pipeline_input_t pipe_in;
    memset(&pipe_in, 0, sizeof(pipe_in));
    pipe_in.struct_size = sizeof(pipe_in);
    pipe_in.version_major = 1;
    pipe_in.version_minor = 0;
    pipe_in.critical_fields = pipe_crit;
    pipe_in.critical_count = 1;
    pipe_in.policy_id = make_str("market-trade-v1");
    pipe_in.domain_id = make_str("marketplace.trade");
    pipe_in.suite_id = make_str("suite-a");
    pipe_in.audience_id = make_str("verifier-1");
    pipe_in.issued_at = 1000;
    pipe_in.expires_at = 2000;
    pipe_in.snapshot_time = 1450;
    pipe_in.challenge_id = make_str("c-new");
    pipe_in.now = 1500;
    pipe_in.lifecycle_traces = &trace;
    pipe_in.lifecycle_traces_count = 1;
    pipe_in.ratings = ratings_pass;
    pipe_in.ratings_len = 20;

    cr_verification_result_t pipe_res;
    memset(&pipe_res, 0, sizeof(pipe_res));
    pipe_res.struct_size = sizeof(pipe_res);
    REQUIRE(
        cr_evaluate_pipeline(handle, policy, &pipe_in, pipe_seen, 1, &pipe_res) == CR_OK,
        "cr_evaluate_pipeline failed"
    );
    REQUIRE(
        pipe_res.status == CR_STATUS_CONTINUE && pipe_res.reason == 0 && pipe_res.mock,
        "cr_evaluate_pipeline must emit CONTINUE with mock=true"
    );

    /* P11 counterparty diversity & native-provenance eligibility (CONTINUE, never VALID) */
    cr_diversity_contribution_t div_rows[7];
    memset(div_rows, 0, sizeof(div_rows));
    const char *div_ids[7] = {"cp-a", "cp-a", "cp-a", "cp-b", "cp-b", "cp-c", "cp-ext"};
    const int64_t div_ratings[7] = {90, 85, 80, 75, 70, 65, 100};
    const char *div_provs[7] = {"native", "native", "native", "native", "native", "native", "external"};
    for (size_t i = 0; i < 7; i++) {
        div_rows[i].struct_size = sizeof(cr_diversity_contribution_t);
        div_rows[i].counterparty_id = make_str(div_ids[i]);
        div_rows[i].rating = div_ratings[i];
        div_rows[i].provenance = make_str(div_provs[i]);
    }

    cr_diversity_input_t div_in;
    memset(&div_in, 0, sizeof(div_in));
    div_in.struct_size = sizeof(div_in);
    div_in.contributions = div_rows;
    div_in.contributions_count = 6;
    div_in.min_unique_counterparties = 3;
    div_in.repeat_k = 2;
    div_in.min_repeat_counterparties = 2;
    div_in.per_counterparty_cap = 2;
    div_in.min_saturated_depth = 5;
    div_in.min_total_ratings = 6;

    cr_diversity_result_t div_pass;
    memset(&div_pass, 0, sizeof(div_pass));
    div_pass.struct_size = sizeof(div_pass);
    REQUIRE(cr_evaluate_diversity(handle, &div_in, &div_pass) == CR_OK, "cr_evaluate_diversity pass failed");
    REQUIRE(
        div_pass.status == CR_STATUS_CONTINUE && div_pass.reason == 0 && div_pass.mock &&
            div_pass.unique_counterparties == 3 && div_pass.repeat_counterparties == 2 &&
            div_pass.saturated_depth == 5 && div_pass.total_ratings == 6,
        "cr_evaluate_diversity did not return expected CONTINUE metrics"
    );

    div_in.contributions_count = 7;
    cr_diversity_result_t div_ext;
    memset(&div_ext, 0, sizeof(div_ext));
    div_ext.struct_size = sizeof(div_ext);
    REQUIRE(cr_evaluate_diversity(handle, &div_in, &div_ext) == CR_OK, "cr_evaluate_diversity external failed");
    REQUIRE(
        div_ext.status == CR_STATUS_INVALID && div_ext.reason == CR_ERR_INVALID_ELIGIBILITY && div_ext.mock,
        "cr_evaluate_diversity did not reject external provenance with INVALID_ELIGIBILITY"
    );

    /* CR-COM-001 retention via typed C ABI */
    cr_retention_input_t conv_in;
    memset(&conv_in, 0, sizeof(conv_in));
    conv_in.struct_size = sizeof(conv_in);
    conv_in.record_class = make_str("conversational_message");
    conv_in.policy_mode = CR_EXPIRY_AFTER_SEND;
    conv_in.policy_ttl = 60;
    conv_in.sent_at = 1000;
    conv_in.has_read_at = true;
    conv_in.read_at = 1020;
    conv_in.now = 1061;
    conv_in.requested_action = make_str("purge");

    conv_res.struct_size = sizeof(conv_res);
    REQUIRE(cr_evaluate_retention(handle, &conv_in, &conv_res) == CR_OK, "cr_evaluate_retention conv failed");
    bool conversational_purged =
        (conv_res.status == CR_STATUS_CONTINUE && buf_equals(conv_res.final_state, "purged") && conv_res.mock);
    REQUIRE(conversational_purged, "expected conversational message purge");

    cr_retention_input_t ev_in;
    memset(&ev_in, 0, sizeof(ev_in));
    ev_in.struct_size = sizeof(ev_in);
    ev_in.record_class = make_str("reputation_evidence");
    ev_in.policy_mode = CR_EXPIRY_NO_EXPIRY;
    ev_in.policy_ttl = 0;
    ev_in.sent_at = 1000;
    ev_in.has_read_at = false;
    ev_in.read_at = 0;
    ev_in.now = 5000;
    ev_in.requested_action = make_str("evaluate");

    ev_eval.struct_size = sizeof(ev_eval);
    REQUIRE(cr_evaluate_retention(handle, &ev_in, &ev_eval) == CR_OK, "cr_evaluate_retention evidence eval failed");

    ev_in.requested_action = make_str("purge");
    ev_purge.struct_size = sizeof(ev_purge);
    REQUIRE(cr_evaluate_retention(handle, &ev_in, &ev_purge) == CR_OK, "cr_evaluate_retention evidence purge failed");

    bool evidence_preserved =
        (ev_eval.status == CR_STATUS_CONTINUE && buf_equals(ev_eval.final_state, "retained") &&
         ev_purge.status == CR_STATUS_INVALID && ev_purge.reason == CR_ERR_POLICY_MISMATCH &&
         ev_purge.final_state.data == NULL);
    REQUIRE(evidence_preserved, "ReputationEvidence was not preserved");

    /* Blocked D3/D4 cryptographic operations must fail closed */
    const uint8_t opaque_pres[] = "opaque-presentation";
    const uint8_t nonce[] = "nonce";
    cr_presentation_input_t vp_in;
    memset(&vp_in, 0, sizeof(vp_in));
    vp_in.struct_size = sizeof(vp_in);
    vp_in.presentation_bytes = opaque_pres;
    vp_in.presentation_len = sizeof(opaque_pres) - 1;
    vp_in.challenge_bytes = nonce;
    vp_in.challenge_len = sizeof(nonce) - 1;
    vp_in.audience = "verifier-1";
    vp_in.snapshot_id = "snap-1";
    vp_in.snapshot_epoch = 1;
    vp_in.snapshot_policy_version = "v1";
    vp_in.now_unix_seconds = 1700000000;

    cr_verification_result_t vp_res;
    memset(&vp_res, 0, sizeof(vp_res));
    vp_res.struct_size = sizeof(vp_res);
    int32_t vp_rc = cr_verify_presentation(handle, policy, &vp_in, &vp_res);
    REQUIRE(vp_rc == CR_ERR_CAPABILITY_UNAVAILABLE, "cr_verify_presentation did not fail closed");

    const uint8_t opaque_cred[] = "opaque-credential";
    cr_credential_input_t vc_in;
    memset(&vc_in, 0, sizeof(vc_in));
    vc_in.struct_size = sizeof(vc_in);
    vc_in.credential_bytes = opaque_cred;
    vc_in.credential_len = sizeof(opaque_cred) - 1;

    cr_verification_result_t vc_res;
    memset(&vc_res, 0, sizeof(vc_res));
    vc_res.struct_size = sizeof(vc_res);
    int32_t vc_rc = cr_validate_credential(handle, &vc_in, &vc_res);
    REQUIRE(vc_rc == CR_ERR_CAPABILITY_UNAVAILABLE, "cr_validate_credential did not fail closed");

    printf(
        "{"
        "\"consumer\":\"c\","
        "\"mode\":\"MOCK\","
        "\"authorizes_claim\":false,"
        "\"version_gate\":\"%s\","
        "\"policy_id\":\"%s\","
        "\"r0_pass_status\":\"%s\","
        "\"r0_pass_mock\":%s,"
        "\"r0_pass_authorizes_claim\":%s,"
        "\"r0_fail_reason\":\"%s\","
        "\"policy_binding\":\"%s\","
        "\"freshness\":\"%s\","
        "\"replay_detected\":%s,"
        "\"lifecycle_next_state\":\"%s\","
        "\"lifecycle_double_consume_blocked\":%s,"
        "\"lifecycle_replay_final_state\":\"%s\","
        "\"pipeline_status\":\"%s\","
        "\"diversity_gate\":\"%s\","
        "\"conversational_purged\":%s,"
        "\"evidence_preserved\":%s,"
        "\"d3_d4_blocked\":true,"
        "\"verify_presentation_code\":\"%s\","
        "\"validate_credential_code\":\"%s\""
        "}\n",
        cr_status_str(ver.status),
        policy_id,
        cr_status_str(r0_pass.status),
        r0_pass.mock ? "true" : "false",
        r0_pass_authorizes ? "true" : "false",
        cr_error_code_str(r0_fail.reason),
        cr_status_str(bind_res.status),
        cr_status_str(fresh_res.status),
        replay_detected ? "true" : "false",
        (const char *)step2.next_state.data,
        double_blocked ? "true" : "false",
        (const char *)replay_ok.final_state.data,
        cr_status_str(pipe_res.status),
        cr_status_str(div_pass.status),
        conversational_purged ? "true" : "false",
        evidence_preserved ? "true" : "false",
        cr_error_code_str(vp_rc),
        cr_error_code_str(vc_rc)
    );

cleanup:
    cr_free_buffer(step1.next_state);
    cr_free_buffer(step2.next_state);
    cr_free_buffer(step3.next_state);
    cr_free_buffer(replay_ok.final_state);
    cr_free_buffer(replay_dup.final_state);
    cr_free_buffer(conv_res.final_state);
    cr_free_buffer(ev_eval.final_state);
    cr_free_buffer(ev_purge.final_state);
    if (policy != NULL) {
        cr_policy_free(policy);
    }
    if (handle != NULL) {
        cr_handle_free(handle);
    }
    return rc;
}
