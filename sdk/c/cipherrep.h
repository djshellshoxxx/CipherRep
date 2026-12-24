/*
 * CipherRep Portable C11 ABI Header (PROVISIONAL / NONCRYPTOGRAPHIC)
 *
 * Contract source: sdk/contracts/contract.v0.json
 * Target mapping:  sdk/contracts/targets/c-abi.md
 *
 * Noncryptographic: cr_verify_presentation and cr_validate_credential always
 * fail closed with CR_ERR_CAPABILITY_UNAVAILABLE pending owner decisions D3 and D4.
 * Secret zeroization hooks are blocked by D3; no zeroization guarantee is stated.
 *
 * ABI compatibility rule (PROVISIONAL): cr_abi_version() changes only when an existing
 * function signature, struct layout, constant value or ownership rule changes. Adding
 * functions, structs, constants or codes keeps it. Existing structs never grow; new
 * fields come with a new struct and a new function. A matching version therefore does
 * not show that a library has every function declared here: an older library lacks later
 * additions, and a missing symbol fails when the consumer links or loads.
 *
 * Thread safety: operations take handles as const pointers and only read them, so calls
 * may run concurrently on one client or one policy. Each call needs its own out-parameters.
 * cr_handle_free() and cr_policy_free() must not overlap any call that uses the same
 * handle, and the handle must not be used afterwards. The library does not check this.
 *
 * Resource limits: each caller string costs its byte length, minimum 1, against
 * max_input_bytes, summed over the strings of one call (NUL terminators are not counted).
 * The policy document, the fixture document and the conformance profile name are each
 * bounded on their own. Lists are bounded by max_list_length. Exceeding a limit returns
 * CR_ERR_INVALID_INPUT.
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

/* ---- Passed-check bits (uint32_t), in pipeline order ------------------ */

#define CR_CHECK_VERSION_GATE               0x01u /* "version_gate" */
#define CR_CHECK_POLICY_BINDING             0x02u /* "policy_binding" */
#define CR_CHECK_FRESHNESS                  0x04u /* "freshness" */
#define CR_CHECK_LIFECYCLE                  0x08u /* "lifecycle" */
#define CR_CHECK_MOCK_R0                    0x10u /* "mock_r0_arithmetic" */

/* ---- Retention expiry policy modes (int32_t) -------------------------- */

#define CR_EXPIRY_NO_EXPIRY                   0
#define CR_EXPIRY_AFTER_SEND                  1
#define CR_EXPIRY_AFTER_READ                  2

/* ---- Opaque handle types (incomplete structs) ------------------------- */

typedef struct cr_client cr_client_t;
typedef struct cr_policy cr_policy_t;

/* ---- Library-allocated buffer & caller-owned UTF-8 view --------------- */

/**
 * Library-allocated UTF-8 buffer. When data != NULL, data[len] == '\0'.
 * Release every non-NULL buffer with cr_free_buffer().
 */
typedef struct cr_buffer {
    uint8_t *data;
    size_t len;
} cr_buffer_t;

/**
 * Caller-owned UTF-8 string view (pointer + byte length).
 * Must be valid UTF-8 and MUST NOT contain embedded NUL ('\0') bytes.
 * When len == 0, data may be NULL.
 */
typedef struct cr_str {
    const uint8_t *data;
    size_t len;
} cr_str_t;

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

/** cr_verification_result_t plus the checks passed by the call; filled by the *_ex functions. */
typedef struct cr_verification_detail {
    size_t struct_size;     /**< Must equal sizeof(cr_verification_detail_t). */
    int32_t status;         /**< CR_STATUS_* */
    int32_t reason;         /**< 0 if absent, else CR_ERR_* */
    uint32_t checks_passed; /**< CR_CHECK_* bits; 0 unless the call passed. */
    bool mock;              /**< true for noncryptographic mock evaluation */
    uint32_t reserved[2];   /**< Zeroed on output; keeps the size distinct from the result struct. */
} cr_verification_detail_t;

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

typedef struct cr_lifecycle_replay_result {
    size_t struct_size;      /**< Must equal sizeof(cr_lifecycle_replay_result_t). */
    int32_t status;          /**< CR_STATUS_CONTINUE or CR_STATUS_INVALID (never CR_STATUS_VALID) */
    int32_t reason;          /**< 0 if absent, else CR_ERR_* */
    cr_buffer_t final_state; /**< Library-allocated (NULL if absent); release with cr_free_buffer(). */
} cr_lifecycle_replay_result_t;

typedef struct cr_client_info {
    size_t struct_size; /**< Must equal sizeof(cr_client_info_t). */
    uint64_t supported_major;
    uint64_t max_input_bytes;
    uint64_t max_list_length;
    size_t capability_count; /**< Valid indexes for cr_client_capability(). */
} cr_client_info_t;

typedef struct cr_policy_info {
    size_t struct_size; /**< Must equal sizeof(cr_policy_info_t). */
    int64_t threshold;
    int64_t minimum_count;
    uint64_t max_snapshot_age;
    size_t allowed_suite_count; /**< Valid indexes for cr_policy_allowed_suite(). */
} cr_policy_info_t;

typedef struct cr_lifecycle_trace {
    size_t struct_size;     /**< Must equal sizeof(cr_lifecycle_trace_t). */
    cr_str_t machine;       /**< "authorization"|"contribution"|"snapshot"|"presentation" */
    const cr_str_t *events; /**< Event sequence replayed from machine's initial state. */
    size_t events_count;
} cr_lifecycle_trace_t;

typedef struct cr_pipeline_input {
    size_t struct_size; /**< Must equal sizeof(cr_pipeline_input_t). */
    int64_t version_major;
    int64_t version_minor;
    const cr_str_t *critical_fields;
    size_t critical_count;
    cr_str_t policy_id;
    cr_str_t domain_id;
    cr_str_t suite_id;
    cr_str_t audience_id;
    int64_t issued_at;
    int64_t expires_at;
    int64_t snapshot_time;
    cr_str_t challenge_id;
    int64_t now;
    const cr_lifecycle_trace_t *lifecycle_traces;
    size_t lifecycle_traces_count;
    const int64_t *ratings;
    size_t ratings_len;
} cr_pipeline_input_t;

typedef struct cr_retention_input {
    size_t struct_size;       /**< Must equal sizeof(cr_retention_input_t). */
    cr_str_t record_class;    /**< "conversational_message" | "reputation_evidence" */
    int32_t policy_mode;      /**< CR_EXPIRY_NO_EXPIRY | CR_EXPIRY_AFTER_SEND | CR_EXPIRY_AFTER_READ */
    int64_t policy_ttl;       /**< Must be 0 for CR_EXPIRY_NO_EXPIRY; used for AFTER_SEND or AFTER_READ. */
    int64_t sent_at;
    bool has_read_at;         /**< 1-byte ABI bool (0 or 1; raw bytes > 1 rejected with CR_ERR_INVALID_ENCODING). */
    int64_t read_at;          /**< Used when has_read_at is true. */
    int64_t now;
    cr_str_t requested_action; /**< "evaluate" | "purge" */
} cr_retention_input_t;

typedef struct cr_retention_result {
    size_t struct_size;      /**< Must equal sizeof(cr_retention_result_t). */
    int32_t status;          /**< CR_STATUS_CONTINUE or CR_STATUS_INVALID (never CR_STATUS_VALID) */
    int32_t reason;          /**< 0 if absent, else CR_ERR_* */
    cr_buffer_t final_state; /**< Library-allocated (NULL if absent); release with cr_free_buffer(). */
    bool mock;               /**< true (1) for noncryptographic local retention model */
} cr_retention_result_t;

typedef struct cr_diversity_contribution {
    size_t struct_size;       /**< Must equal sizeof(cr_diversity_contribution_t). */
    cr_str_t counterparty_id; /**< Opaque identifier, compared verbatim. */
    int64_t rating;           /**< 0..100 inclusive. */
    cr_str_t provenance;      /**< "native", "imported", "legacy", "external", "wrapped". */
} cr_diversity_contribution_t;

typedef struct cr_diversity_input {
    size_t struct_size;       /**< Must equal sizeof(cr_diversity_input_t). */
    const cr_diversity_contribution_t *contributions;
    size_t contributions_count;
    int64_t min_unique_counterparties;
    int64_t repeat_k;
    int64_t min_repeat_counterparties;
    int64_t per_counterparty_cap;
    int64_t min_saturated_depth;
    int64_t min_total_ratings;
} cr_diversity_input_t;

typedef struct cr_diversity_result {
    size_t struct_size;       /**< Must equal sizeof(cr_diversity_result_t). */
    int32_t status;           /**< CONTINUE or INVALID; never VALID. */
    int32_t reason;           /**< 0 if absent, else CR_ERR_*. */
    uint64_t unique_counterparties;
    uint64_t repeat_counterparties;
    uint64_t saturated_depth;
    uint64_t total_ratings;
    bool mock;                /**< true (1) for noncryptographic candidate metrics */
} cr_diversity_result_t;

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

/** Bound domain ID, with the buffer protocol of cr_policy_id(). */
int32_t cr_policy_domain_id(
    const cr_policy_t *policy,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
);

/** Bound audience ID, with the buffer protocol of cr_policy_id(). */
int32_t cr_policy_audience_id(
    const cr_policy_t *policy,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
);

/**
 * Allowed suite label at index, with the buffer protocol of cr_policy_id().
 * index >= allowed_suite_count returns CR_ERR_INVALID_INPUT and sets *out_len = 0.
 */
int32_t cr_policy_allowed_suite(
    const cr_policy_t *policy,
    size_t index,
    char *out_buf,
    size_t out_cap,
    size_t *out_len
);

int32_t cr_policy_info(const cr_policy_t *policy, cr_policy_info_t *out_info);

int32_t cr_client_info(const cr_client_t *handle, cr_client_info_t *out_info);

/**
 * Declared capability label at index, with the buffer protocol of cr_policy_id().
 * index >= capability_count returns CR_ERR_INVALID_INPUT and sets *out_len = 0.
 */
int32_t cr_client_capability(
    const cr_client_t *handle,
    size_t index,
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

/**
 * A NULL or over-limit field is returned as CR_ERR_INVALID_INPUT. A field that is not
 * valid UTF-8 returns CR_OK with INVALID / CR_ERR_INVALID_ENCODING.
 */
int32_t cr_check_policy_binding(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_presented_binding_t *presented,
    cr_verification_result_t *out_result
);

/**
 * A NULL or over-limit challenge_id is returned as CR_ERR_INVALID_INPUT. A challenge_id
 * that is not valid UTF-8 returns CR_OK with INVALID / CR_ERR_INVALID_ENCODING.
 */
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

/**
 * Evaluate the full P10 noncryptographic verification pipeline against a loaded policy
 * and caller-supplied seen_challenges list. All-pass yields CR_STATUS_CONTINUE (never CR_STATUS_VALID).
 * The lifecycle gate checks only that every step is legal. A trace that ends revoked, rejected,
 * superseded or expired passes it (owner item OD-S1 is open). cr_lifecycle_replay reports the end state.
 * The call does not check where the ratings come from. cr_evaluate_diversity answers
 * INVALID_ELIGIBILITY for contributions whose caller-declared label is not native. Labels are
 * declared by the caller, not proven.
 */
int32_t cr_evaluate_pipeline(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_pipeline_input_t *input,
    const cr_str_t *seen_challenges,
    size_t seen_count,
    cr_verification_result_t *out_result
);

/*
 * The *_ex functions take the same inputs and return the same codes as the functions
 * they are named after, and also report the passed checks.
 */
int32_t cr_negotiate_version_ex(
    const cr_client_t *handle,
    int64_t major,
    int64_t minor,
    const char *const *critical_fields,
    size_t critical_count,
    cr_verification_detail_t *out_result
);

int32_t cr_evaluate_policy_ex(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const int64_t *ratings,
    size_t ratings_len,
    cr_verification_detail_t *out_result
);

int32_t cr_check_policy_binding_ex(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_presented_binding_t *presented,
    cr_verification_detail_t *out_result
);

int32_t cr_check_freshness_ex(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_freshness_presentation_t *presentation,
    int64_t now,
    const char *const *seen_challenges,
    size_t seen_count,
    cr_verification_detail_t *out_result
);

int32_t cr_evaluate_pipeline_ex(
    const cr_client_t *handle,
    const cr_policy_t *policy,
    const cr_pipeline_input_t *input,
    const cr_str_t *seen_challenges,
    size_t seen_count,
    cr_verification_detail_t *out_result
);

/**
 * Replay events from a machine's initial state. A refused sequence returns CR_OK with
 * INVALID and a reason (a second consume is CR_ERR_DUPLICATE_AUTHORIZATION). An unknown
 * machine returns CR_ERR_INVALID_INPUT; "snapshot" and "presentation" return
 * CR_ERR_CAPABILITY_UNAVAILABLE pending owner decision B15.
 * On success, out_result->final_state MUST be released with cr_free_buffer().
 */
int32_t cr_lifecycle_replay(
    const cr_client_t *handle,
    cr_str_t machine,
    const cr_str_t *events,
    size_t events_count,
    cr_lifecycle_replay_result_t *out_result
);

/**
 * Evaluate CR-COM-001 message expiry and evidence retention rules.
 * On success, out_result->final_state MUST be released with cr_free_buffer().
 * Never emits CR_STATUS_VALID.
 */
int32_t cr_evaluate_retention(
    const cr_client_t *handle,
    const cr_retention_input_t *input,
    cr_retention_result_t *out_result
);

/**
 * Evaluate P11-diversity-confidence candidate metrics (PROVISIONAL, noncryptographic).
 * Passing returns CR_STATUS_CONTINUE, never CR_STATUS_VALID. The result owns no buffers.
 * Identifier and provenance bytes count toward max_input_bytes.
 */
int32_t cr_evaluate_diversity(
    const cr_client_t *handle,
    const cr_diversity_input_t *input,
    cr_diversity_result_t *out_result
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
