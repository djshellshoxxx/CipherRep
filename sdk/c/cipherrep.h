/*
 * CipherRep Portable C11 ABI Header (PROVISIONAL / NONCRYPTOGRAPHIC)
 *
 * Contract source: sdk/contracts/contract.v0.json
 * Target mapping:  sdk/contracts/targets/c-abi.md
 *
 * Noncryptographic: cr_verify_presentation and cr_validate_credential always
 * fail closed with CR_ERR_CAPABILITY_UNAVAILABLE pending owner decisions D3 and D4.
 * Secret zeroization hooks are blocked by D3; no zeroization guarantee is stated.
 */

#ifndef CIPHERREP_H
#define CIPHERREP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Packed C ABI version (v0.0.1). */
#define CR_ABI_VERSION 0x00000001u

/* ---- Return / error codes (int32_t) ----------------------------------- */

#define CR_OK                                 0
#define CR_ERR_BUFFER_TOO_SMALL              -1
#define CR_ERR_INTERNAL_PANIC                -2

#define CR_ERR_INVALID_ENCODING               1
#define CR_ERR_INVALID_SIGNATURE              2
#define CR_ERR_INVALID_PROOF                  3
#define CR_ERR_INVALID_ELIGIBILITY            4
#define CR_ERR_DUPLICATE_AUTHORIZATION        5
#define CR_ERR_AGGREGATE_MISMATCH             6
#define CR_ERR_INCOMPLETE_SNAPSHOT            7
#define CR_ERR_POLICY_MISMATCH                8
#define CR_ERR_AUDIENCE_MISMATCH              9
#define CR_ERR_EXPIRED_PRESENTATION          10
#define CR_ERR_REVOKED_CREDENTIAL            11
#define CR_ERR_UNSUPPORTED_VERSION           12
#define CR_ERR_UNSUPPORTED_SUITE             13
#define CR_ERR_UNSUPPORTED_CRITICAL_FIELD    14
#define CR_ERR_STALE_SNAPSHOT                15
#define CR_ERR_TRUST_DATA_UNAVAILABLE        16
#define CR_ERR_INVALID_TRANSITION            17
#define CR_ERR_NOT_YET_VALID                 18
#define CR_ERR_REPLAYED_CHALLENGE            19
#define CR_ERR_INVALID_INPUT                 20
#define CR_ERR_CAPABILITY_UNAVAILABLE        21
#define CR_ERR_AUTHORIZATION_ALREADY_CONSUMED 22

/* ---- Verifier outcome statuses (int32_t) ------------------------------ */

#define CR_STATUS_VALID                       1
#define CR_STATUS_INVALID                     2
#define CR_STATUS_UNSUPPORTED                 3
#define CR_STATUS_STALE                       4
#define CR_STATUS_INDETERMINATE               5
/** Gate/fixture-only pass: later checks pending; NEVER authorizes a claim. */
#define CR_STATUS_CONTINUE                    6

/* ---- Opaque handle types (incomplete structs) ------------------------- */

typedef struct cr_client cr_client_t;
typedef struct cr_policy cr_policy_t;

/* ---- Library-allocated buffer ----------------------------------------- */

/**
 * Library-allocated UTF-8 buffer. When data != NULL, data[len] == '\0'.
 * Release every non-NULL buffer with cr_free_buffer().
 */
typedef struct cr_buffer {
    uint8_t *data;
    size_t len;
} cr_buffer_t;

/* ---- Versioned caller-owned structs ----------------------------------- */

typedef struct cr_init_config {
    size_t struct_size; /**< Must equal sizeof(cr_init_config_t). */
    int64_t supported_major;
    int64_t max_input_bytes;
    int64_t max_list_length;
    const char *const *known_critical_fields;
    size_t known_critical_count;
    const char *const *capabilities;
    size_t capabilities_count;
} cr_init_config_t;

typedef struct cr_verification_result {
    size_t struct_size; /**< Must equal sizeof(cr_verification_result_t). */
    int32_t status;     /**< CR_STATUS_* */
    int32_t reason;     /**< 0 if absent, else CR_ERR_* */
    bool mock;          /**< true for noncryptographic mock evaluation */
} cr_verification_result_t;

typedef struct cr_presented_binding {
    size_t struct_size; /**< Must equal sizeof(cr_presented_binding_t). */
    const char *policy_id;
    const char *domain_id;
    const char *suite_id;
    const char *audience_id;
} cr_presented_binding_t;

typedef struct cr_freshness_presentation {
    size_t struct_size; /**< Must equal sizeof(cr_freshness_presentation_t). */
    int64_t issued_at;
    int64_t expires_at;
    int64_t snapshot_time;
    const char *challenge_id;
} cr_freshness_presentation_t;

typedef struct cr_lifecycle_event {
    size_t struct_size; /**< Must equal sizeof(cr_lifecycle_event_t). */
    const char *machine;       /**< "authorization"|"contribution"|"snapshot"|"presentation" */
    const char *current_state;
    const char *event;
} cr_lifecycle_event_t;

typedef struct cr_lifecycle_result {
    size_t struct_size;     /**< Must equal sizeof(cr_lifecycle_result_t). */
    cr_buffer_t next_state; /**< Library-allocated; release with cr_free_buffer(). */
    bool idempotent_replay;
} cr_lifecycle_result_t;

typedef struct cr_presentation_input {
    size_t struct_size; /**< Must equal sizeof(cr_presentation_input_t). */
    const uint8_t *presentation_bytes;
    size_t presentation_len;
    const uint8_t *challenge_bytes;
    size_t challenge_len;
    const char *audience;
    const char *snapshot_id;
    int64_t snapshot_epoch;
    const char *snapshot_policy_version;
    int64_t now_unix_seconds;
} cr_presentation_input_t;

typedef struct cr_credential_input {
    size_t struct_size; /**< Must equal sizeof(cr_credential_input_t). */
    const uint8_t *credential_bytes;
    size_t credential_len;
} cr_credential_input_t;

typedef struct cr_conformance_result {
    size_t struct_size;      /**< Must equal sizeof(cr_conformance_result_t). */
    cr_buffer_t fixture_id;  /**< Library-allocated; release with cr_free_buffer(). */
    int32_t status;          /**< CR_STATUS_* */
    int32_t reason;          /**< 0 if absent, else CR_ERR_* */
    cr_buffer_t final_state; /**< Library-allocated (NULL if absent); release with cr_free_buffer(). */
} cr_conformance_result_t;

/* ---- Exported functions ----------------------------------------------- */

uint32_t cr_abi_version(void);

int32_t cr_init(const cr_init_config_t *config, cr_client_t **out_handle);
void cr_handle_free(cr_client_t *handle);

int32_t cr_policy_load(
    const cr_client_t *handle,
    const uint8_t *policy_json,
    size_t policy_json_len,
    cr_policy_t **out_policy
);

/**
 * Caller-allocated out-buffer query for a policy's ID.
 * If out_buf == NULL or out_cap < strlen(id) + 1, writes nothing to out_buf,
 * sets *out_len = strlen(id) + 1, and returns CR_ERR_BUFFER_TOO_SMALL.
 * On success, copies NUL-terminated UTF-8 into out_buf and sets *out_len = strlen(id).
 */
int32_t cr_policy_id(
    const cr_policy_t *policy,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
);

void cr_policy_free(cr_policy_t *policy);

int32_t cr_negotiate_version(
    const cr_client_t *handle,
    int64_t major,
    int64_t minor,
    const char *const *critical_fields,
    size_t critical_count,
    cr_verification_result_t *out_result
);

int32_t cr_evaluate_policy(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const int64_t *ratings,
    size_t ratings_len,
    cr_verification_result_t *out_result
);

int32_t cr_check_policy_binding(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_presented_binding_t *presented,
    cr_verification_result_t *out_result
);

int32_t cr_check_freshness(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_freshness_presentation_t *presentation,
    int64_t now,
    const char *const *seen_challenges,
    size_t seen_count,
    cr_verification_result_t *out_result
);

int32_t cr_lifecycle_apply_event(
    const cr_client_t *handle,
    const cr_lifecycle_event_t *event,
    cr_lifecycle_result_t *out_result
);

/** BLOCKED by D3 and D4: always returns CR_ERR_CAPABILITY_UNAVAILABLE. */
int32_t cr_verify_presentation(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_presentation_input_t *input,
    cr_verification_result_t *out_result
);

/** BLOCKED by D3 and D4: always returns CR_ERR_CAPABILITY_UNAVAILABLE. */
int32_t cr_validate_credential(
    const cr_client_t *handle,
    const cr_credential_input_t *input,
    cr_verification_result_t *out_result
);

int32_t cr_conformance_run(
    const cr_client_t *handle,
    const char *profile,
    const uint8_t *fixture_json,
    size_t fixture_json_len,
    cr_conformance_result_t *out_result
);

const char *cr_error_code_str(int32_t code);
const char *cr_error_category(int32_t code);
const char *cr_status_str(int32_t status);

void cr_free_buffer(cr_buffer_t buf);

#ifdef __cplusplus
}
#endif

#endif /* CIPHERREP_H */
