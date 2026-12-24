//! Portable C ABI bindings over [`cipherrep_sdk`].
//!
//! Layer: `composition` (PROVISIONAL; ADR-0010 Decision 3).
//!
//! Every `extern "C"` entrypoint:
//! - checks pointer nullability, slice lengths, UTF-8 validity, and struct sizes;
//! - wraps execution in [`std::panic::catch_unwind`] so no panic unwinds across FFI;
//! - delegates all protocol logic to [`cipherrep_sdk`] (zero reimplementation);
//! - fails closed with `CR_ERR_CAPABILITY_UNAVAILABLE` on D3/D4-blocked operations.
//!
//! Noncryptographic: no cryptographic suite is selected or linked.

use std::ffi::{CStr, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::slice;

use cipherrep_sdk::{
    ClientConfig, ClientHandle, CredentialInput, DiversityContribution, DiversityPolicy,
    DiversityResult, ExpiryPolicy, FreshnessPresentation, LifecycleEventInput, LifecycleMachine,
    OpaqueBytes, PipelineInput, PipelineLifecycleTrace, PolicyHandle, PresentationInput,
    PresentedBindingInput, Provenance, RecordClass, ResourceLimits, RetentionAction,
    RetentionInput, RetentionResult, SdkErrorCode, SliceReplayStore, SnapshotRef,
    VerificationResult, VerifierStatus, VersionClaim, check_freshness, check_policy_binding,
    conformance_run_bytes, evaluate_diversity, evaluate_pipeline, evaluate_policy,
    evaluate_retention, init, is_safe_int, lifecycle_apply_event, lifecycle_replay, load_policy,
    negotiate_version, validate_credential, verify_presentation,
};

/// Packed C ABI version (`0x0000_0001` = v0.0.1).
pub const CR_ABI_VERSION: u32 = 0x0000_0001;

/// Return code for success.
pub const CR_OK: i32 = 0;

/// Return code when a caller-allocated output buffer is too small.
pub const CR_ERR_BUFFER_TOO_SMALL: i32 = -1;

/// Defense-in-depth sentinel returned if an unexpected panic is caught at the FFI boundary.
pub const CR_ERR_INTERNAL_PANIC: i32 = -2;

/// Retention expiry policy mode: record does not expire automatically.
pub const CR_EXPIRY_NO_EXPIRY: i32 = 0;

/// Retention expiry policy mode: expires at half-open boundary `now >= sent_at + ttl`.
pub const CR_EXPIRY_AFTER_SEND: i32 = 1;

/// Retention expiry policy mode: expires at half-open boundary `now >= read_at + ttl`.
pub const CR_EXPIRY_AFTER_READ: i32 = 2;

/// Passed-check bit for the `"version_gate"` label.
pub const CR_CHECK_VERSION_GATE: u32 = 0x01;

/// Passed-check bit for the `"policy_binding"` label.
pub const CR_CHECK_POLICY_BINDING: u32 = 0x02;

/// Passed-check bit for the `"freshness"` label.
pub const CR_CHECK_FRESHNESS: u32 = 0x04;

/// Passed-check bit for the `"lifecycle"` label.
pub const CR_CHECK_LIFECYCLE: u32 = 0x08;

/// Passed-check bit for the `"mock_r0_arithmetic"` label.
pub const CR_CHECK_MOCK_R0: u32 = 0x10;

/// Opaque verifier client handle (incomplete type in C).
pub struct CrClient {
    inner: ClientHandle,
}

/// Opaque loaded policy handle (incomplete type in C).
pub struct CrPolicy {
    inner: PolicyHandle,
}

/// Library-allocated UTF-8 buffer returned by C ABI calls.
///
/// When `data` is non-NULL, the library allocated `len + 1` bytes with a trailing
/// NUL byte at `data[len]`. Callers MUST release non-NULL buffers via [`cr_free_buffer`].
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CrBuffer {
    /// Pointer to UTF-8 bytes, or NULL if absent.
    pub data: *mut u8,
    /// Byte length excluding the trailing NUL terminator.
    pub len: usize,
}

/// Caller-owned UTF-8 string view (pointer + byte length).
///
/// Must be valid UTF-8 and must not contain embedded NUL (`\0`) bytes.
/// When `len == 0`, `data` may be NULL.
#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct CrStr {
    /// Pointer to UTF-8 bytes, or NULL iff `len == 0`.
    pub data: *const u8,
    /// Byte length (must not exceed configured `max_input_bytes`).
    pub len: usize,
}

/// Explicit configuration for [`cr_init`].
#[repr(C)]
pub struct CrInitConfig {
    /// Must equal `sizeof(cr_init_config_t)`.
    pub struct_size: usize,
    /// Supported protocol major version (non-negative I-JSON safe integer).
    pub supported_major: i64,
    /// Maximum input payload length in bytes (`>= 1`).
    pub max_input_bytes: i64,
    /// Maximum list length (`>= 0`).
    pub max_list_length: i64,
    /// Optional array of NUL-terminated UTF-8 known critical field labels.
    pub known_critical_fields: *const *const c_char,
    /// Element count of `known_critical_fields`.
    pub known_critical_count: usize,
    /// Optional array of NUL-terminated UTF-8 capability labels.
    pub capabilities: *const *const c_char,
    /// Element count of `capabilities`.
    pub capabilities_count: usize,
}

/// Verification or gate evaluation result returned via out-parameter.
#[repr(C)]
pub struct CrVerificationResult {
    /// Must equal `sizeof(cr_verification_result_t)`.
    pub struct_size: usize,
    /// Outcome status (`CR_STATUS_*`).
    pub status: i32,
    /// Reason code (`0` if none, else `CR_ERR_*`).
    pub reason: i32,
    /// `1` when produced by noncryptographic mock evaluation, `0` otherwise (`bool` in C11).
    pub mock: u8,
}

/// [`CrVerificationResult`] plus passed checks, filled by the `*_ex` functions.
#[repr(C)]
pub struct CrVerificationDetail {
    /// Must equal `sizeof(cr_verification_detail_t)`.
    pub struct_size: usize,
    /// Outcome status (`CR_STATUS_*`).
    pub status: i32,
    /// Reason code (`0` if none, else `CR_ERR_*`).
    pub reason: i32,
    /// `CR_CHECK_*` bits; `0` unless the call passed.
    pub checks_passed: u32,
    /// `1` when produced by noncryptographic mock evaluation, `0` otherwise (`bool` in C11).
    pub mock: u8,
    /// Zeroed on output. Keeps this struct a different size from [`CrVerificationResult`], so
    /// the `struct_size` check rejects one passed where the other is expected.
    pub reserved: [u32; 2],
}

/// Result of [`cr_lifecycle_replay`].
#[repr(C)]
pub struct CrLifecycleReplayResult {
    /// Must equal `sizeof(cr_lifecycle_replay_result_t)`.
    pub struct_size: usize,
    /// `CR_STATUS_CONTINUE` or `CR_STATUS_INVALID`; never `CR_STATUS_VALID`.
    pub status: i32,
    /// Reason code (`0` if absent, else `CR_ERR_*`).
    pub reason: i32,
    /// Final state label, else NULL buffer; release with [`cr_free_buffer`].
    pub final_state: CrBuffer,
}

/// Client configuration reported by [`cr_client_info`].
#[repr(C)]
pub struct CrClientInfo {
    /// Must equal `sizeof(cr_client_info_t)`.
    pub struct_size: usize,
    /// Supported protocol major version.
    pub supported_major: u64,
    /// Configured maximum input length in bytes.
    pub max_input_bytes: u64,
    /// Configured maximum list length.
    pub max_list_length: u64,
    /// Number of declared capability labels.
    pub capability_count: usize,
}

/// Policy values reported by [`cr_policy_info`].
#[repr(C)]
pub struct CrPolicyInfo {
    /// Must equal `sizeof(cr_policy_info_t)`.
    pub struct_size: usize,
    /// R0 threshold.
    pub threshold: i64,
    /// R0 minimum rating count.
    pub minimum_count: i64,
    /// Maximum acceptable snapshot age in ticks.
    pub max_snapshot_age: u64,
    /// Number of allowed suite labels.
    pub allowed_suite_count: usize,
}

/// Presented policy binding fields passed to [`cr_check_policy_binding`].
#[repr(C)]
pub struct CrPresentedBinding {
    /// Must equal `sizeof(cr_presented_binding_t)`.
    pub struct_size: usize,
    /// Presented policy identifier (UTF-8 NUL-terminated).
    pub policy_id: *const c_char,
    /// Presented domain identifier (UTF-8 NUL-terminated).
    pub domain_id: *const c_char,
    /// Presented suite identifier (UTF-8 NUL-terminated).
    pub suite_id: *const c_char,
    /// Presented audience identifier (UTF-8 NUL-terminated).
    pub audience_id: *const c_char,
}

/// Presentation timing and challenge fields passed to [`cr_check_freshness`].
#[repr(C)]
pub struct CrFreshnessPresentation {
    /// Must equal `sizeof(cr_freshness_presentation_t)`.
    pub struct_size: usize,
    /// Issuance time tick.
    pub issued_at: i64,
    /// Expiry time tick (`> issued_at`).
    pub expires_at: i64,
    /// Snapshot timestamp tick.
    pub snapshot_time: i64,
    /// Challenge identifier (UTF-8 NUL-terminated).
    pub challenge_id: *const c_char,
}

/// Single explicit lifecycle event request passed to [`cr_lifecycle_apply_event`].
#[repr(C)]
pub struct CrLifecycleEvent {
    /// Must equal `sizeof(cr_lifecycle_event_t)`.
    pub struct_size: usize,
    /// Machine name (`"authorization"`, `"contribution"`, `"snapshot"`, `"presentation"`).
    pub machine: *const c_char,
    /// Current state label.
    pub current_state: *const c_char,
    /// Event label to apply.
    pub event: *const c_char,
}

/// Result of [`cr_lifecycle_apply_event`].
#[repr(C)]
pub struct CrLifecycleResult {
    /// Must equal `sizeof(cr_lifecycle_result_t)`.
    pub struct_size: usize,
    /// Next state label; caller must release with [`cr_free_buffer`].
    pub next_state: CrBuffer,
    /// Always `0` (`false`) in v0 (`bool` in C11).
    pub idempotent_replay: u8,
}

/// Single lifecycle precondition trace checked in stage 4 of [`cr_evaluate_pipeline`].
#[repr(C)]
pub struct CrLifecycleTrace {
    /// Must equal `sizeof(cr_lifecycle_trace_t)`.
    pub struct_size: usize,
    /// Machine label (`"authorization"`, `"contribution"`, `"snapshot"`, `"presentation"`).
    pub machine: CrStr,
    /// Event sequence replayed from the machine's initial state.
    pub events: *const CrStr,
    /// Element count of `events`.
    pub events_count: usize,
}

/// Typed input to [`cr_evaluate_pipeline`] (`P10-pipeline`, PROVISIONAL).
#[repr(C)]
pub struct CrPipelineInput {
    /// Must equal `sizeof(cr_pipeline_input_t)`.
    pub struct_size: usize,
    /// Incoming protocol major version (non-negative I-JSON safe integer).
    pub version_major: i64,
    /// Incoming protocol minor version (non-negative I-JSON safe integer).
    pub version_minor: i64,
    /// Critical extension field labels carried by the message.
    pub critical_fields: *const CrStr,
    /// Element count of `critical_fields`.
    pub critical_count: usize,
    /// Presented policy identifier.
    pub policy_id: CrStr,
    /// Presented domain identifier.
    pub domain_id: CrStr,
    /// Presented suite identifier.
    pub suite_id: CrStr,
    /// Presented audience identifier.
    pub audience_id: CrStr,
    /// Presentation issuance time tick.
    pub issued_at: i64,
    /// Presentation expiry time tick (`> issued_at`).
    pub expires_at: i64,
    /// Presentation snapshot timestamp tick.
    pub snapshot_time: i64,
    /// Presentation challenge identifier.
    pub challenge_id: CrStr,
    /// Caller-supplied current evaluation tick (no ambient clock).
    pub now: i64,
    /// Optional lifecycle precondition traces checked in order.
    pub lifecycle_traces: *const CrLifecycleTrace,
    /// Element count of `lifecycle_traces`.
    pub lifecycle_traces_count: usize,
    /// Synthetic ratings evaluated against the loaded policy's R0 threshold and minimum count.
    pub ratings: *const i64,
    /// Element count of `ratings`.
    pub ratings_len: usize,
}

/// Typed input to [`cr_evaluate_retention`] (`CR-COM-retention`, PROVISIONAL).
#[repr(C)]
pub struct CrRetentionInput {
    /// Must equal `sizeof(cr_retention_input_t)`.
    pub struct_size: usize,
    /// Record class (`"conversational_message"` or `"reputation_evidence"`).
    pub record_class: CrStr,
    /// Expiry policy mode (`CR_EXPIRY_NO_EXPIRY`, `CR_EXPIRY_AFTER_SEND`, `CR_EXPIRY_AFTER_READ`).
    pub policy_mode: i32,
    /// Expiry TTL in ticks (must be `0` for `CR_EXPIRY_NO_EXPIRY`; used when `AFTER_SEND` or `AFTER_READ`).
    pub policy_ttl: i64,
    /// Tick when the record was sent or created.
    pub sent_at: i64,
    /// `1` when `read_at` is present, `0` otherwise (`bool` in C11; values `> 1` rejected with `CR_ERR_INVALID_ENCODING`).
    pub has_read_at: u8,
    /// Optional tick when a conversational message was read (used iff `has_read_at == 1`).
    pub read_at: i64,
    /// Caller-supplied current evaluation tick (no ambient clock).
    pub now: i64,
    /// Requested action (`"evaluate"` or `"purge"`).
    pub requested_action: CrStr,
}

/// Result of [`cr_evaluate_retention`] (`CR-COM-retention`, PROVISIONAL).
#[repr(C)]
pub struct CrRetentionResult {
    /// Must equal `sizeof(cr_retention_result_t)`.
    pub struct_size: usize,
    /// Outcome status (`CR_STATUS_CONTINUE` or `CR_STATUS_INVALID`; never `CR_STATUS_VALID`).
    pub status: i32,
    /// Reason code (`0` if absent, else `CR_ERR_*`).
    pub reason: i32,
    /// Resulting retention state if present, else NULL buffer; release with [`cr_free_buffer`].
    pub final_state: CrBuffer,
    /// Always `1` (`true`) in v0 (noncryptographic local retention model; `bool` in C11).
    pub mock: u8,
}

/// One rating row passed to [`cr_evaluate_diversity`].
#[repr(C)]
pub struct CrDiversityContribution {
    /// Must equal `sizeof(cr_diversity_contribution_t)`.
    pub struct_size: usize,
    /// Opaque counterparty identifier, compared verbatim.
    pub counterparty_id: CrStr,
    /// Rating on the inclusive `0..=100` scale.
    pub rating: i64,
    /// Issuance provenance label (only `"native"` is eligible).
    pub provenance: CrStr,
}

/// Typed input to [`cr_evaluate_diversity`] (`P11-diversity-confidence`, PROVISIONAL).
#[repr(C)]
pub struct CrDiversityInput {
    /// Must equal `sizeof(cr_diversity_input_t)`.
    pub struct_size: usize,
    /// Rating rows (NULL only when `contributions_count == 0`).
    pub contributions: *const CrDiversityContribution,
    /// Element count of `contributions`.
    pub contributions_count: usize,
    /// Minimum distinct native counterparties.
    pub min_unique_counterparties: i64,
    /// Repeat threshold `k`.
    pub repeat_k: i64,
    /// Minimum repeat counterparties.
    pub min_repeat_counterparties: i64,
    /// Per-counterparty cap toward saturated depth.
    pub per_counterparty_cap: i64,
    /// Minimum saturated depth.
    pub min_saturated_depth: i64,
    /// Minimum total native ratings.
    pub min_total_ratings: i64,
}

/// Result of [`cr_evaluate_diversity`]. Owns no buffers.
#[repr(C)]
pub struct CrDiversityResult {
    /// Must equal `sizeof(cr_diversity_result_t)`.
    pub struct_size: usize,
    /// `CR_STATUS_CONTINUE` or `CR_STATUS_INVALID`; never `CR_STATUS_VALID`.
    pub status: i32,
    /// Reason code (`0` if absent, else `CR_ERR_*`).
    pub reason: i32,
    /// Distinct native counterparties.
    pub unique_counterparties: u64,
    /// Counterparties with at least `repeat_k` ratings.
    pub repeat_counterparties: u64,
    /// Capped rating depth.
    pub saturated_depth: u64,
    /// Total native ratings.
    pub total_ratings: u64,
    /// Always `1` in v0 (`bool` in C11).
    pub mock: u8,
}

/// Input to blocked operation [`cr_verify_presentation`].
#[repr(C)]
pub struct CrPresentationInput {
    /// Must equal `sizeof(cr_presentation_input_t)`.
    pub struct_size: usize,
    /// Opaque presentation bytes (never parsed before D3/D4).
    pub presentation_bytes: *const u8,
    /// Byte length of `presentation_bytes`.
    pub presentation_len: usize,
    /// Challenge bytes.
    pub challenge_bytes: *const u8,
    /// Byte length of `challenge_bytes`.
    pub challenge_len: usize,
    /// Audience identifier.
    pub audience: *const c_char,
    /// Snapshot identifier.
    pub snapshot_id: *const c_char,
    /// Snapshot epoch number.
    pub snapshot_epoch: i64,
    /// Snapshot policy version label.
    pub snapshot_policy_version: *const c_char,
    /// Caller-supplied current Unix seconds.
    pub now_unix_seconds: i64,
}

/// Input to blocked operation [`cr_validate_credential`].
#[repr(C)]
pub struct CrCredentialInput {
    /// Must equal `sizeof(cr_credential_input_t)`.
    pub struct_size: usize,
    /// Opaque credential bytes (never parsed before D3/D4).
    pub credential_bytes: *const u8,
    /// Byte length of `credential_bytes`.
    pub credential_len: usize,
}

/// Result of [`cr_conformance_run`].
#[repr(C)]
pub struct CrConformanceResult {
    /// Must equal `sizeof(cr_conformance_result_t)`.
    pub struct_size: usize,
    /// Fixture ID string; caller must release with [`cr_free_buffer`].
    pub fixture_id: CrBuffer,
    /// Outcome status (`CR_STATUS_*`).
    pub status: i32,
    /// Reason code (`0` if none, else `CR_ERR_*`).
    pub reason: i32,
    /// Final lifecycle state if present, else NULL buffer; caller must release with [`cr_free_buffer`].
    pub final_state: CrBuffer,
}

/// Versioned C ABI struct whose first field is `struct_size: usize`.
trait SizedFfiStruct: Sized {
    /// Read `struct_size` directly from a raw pointer without forming `&Self`.
    ///
    /// # Safety
    /// `raw` must be non-NULL and point to at least `size_of::<usize>()` readable bytes.
    unsafe fn read_struct_size(raw: *const Self) -> usize;
}

macro_rules! impl_sized_ffi_struct {
    ($($ty:ty),+ $(,)?) => {
        $(
            impl SizedFfiStruct for $ty {
                unsafe fn read_struct_size(raw: *const Self) -> usize {
                    // SAFETY: Caller guarantees `raw` is non-NULL and `struct_size` is readable.
                    // Using `addr_of!` + `read_unaligned` avoids creating `&Self` before validating
                    // that the caller-provided buffer is at least `size_of::<Self>()` bytes.
                    unsafe { ptr::read_unaligned(ptr::addr_of!((*raw).struct_size)) }
                }
            }
        )+
    };
}

impl_sized_ffi_struct!(
    CrInitConfig,
    CrVerificationResult,
    CrPresentedBinding,
    CrFreshnessPresentation,
    CrLifecycleEvent,
    CrLifecycleResult,
    CrLifecycleTrace,
    CrPipelineInput,
    CrRetentionInput,
    CrRetentionResult,
    CrDiversityContribution,
    CrDiversityInput,
    CrDiversityResult,
    CrPresentationInput,
    CrCredentialInput,
    CrConformanceResult,
    CrVerificationDetail,
    CrLifecycleReplayResult,
    CrClientInfo,
    CrPolicyInfo,
);

// The header lets one client or policy be shared by concurrent calls.
const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<CrClient>();
    assert_send_sync::<CrPolicy>();
};

fn is_aligned_for<T>(raw: *const T) -> bool {
    (raw as usize).is_multiple_of(align_of::<T>())
}

unsafe fn checked_handle_ref<'a, T>(raw: *const T) -> Result<&'a T, i32> {
    if raw.is_null() || !is_aligned_for(raw) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL, properly aligned for `T`, and caller guarantees handle liveness.
    Ok(unsafe { &*raw })
}

fn checked_out_ptr<T>(raw: *mut T) -> Result<*mut T, i32> {
    if raw.is_null() || !is_aligned_for(raw.cast_const()) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    Ok(raw)
}

/// Validate a caller-owned input struct pointer (`non-NULL`, aligned, matching `struct_size`)
/// WITHOUT constructing `&T` (used when optional fields such as `read_at` may be uninitialized
/// or when an operation is blocked and should not touch input fields).
///
/// # Safety
/// `raw` must be NULL or point to at least `size_of::<usize>()` readable bytes, and if
/// `struct_size == size_of::<T>()`, to `size_of::<T>()` allocated bytes.
unsafe fn checked_in_struct_ptr<T: SizedFfiStruct>(raw: *const T) -> Result<*const T, i32> {
    if raw.is_null() || !is_aligned_for(raw) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL and aligned; reading `struct_size` via `read_unaligned` does
    // not create `&T` prior to verifying `struct_size == size_of::<T>()`.
    let declared_size = unsafe { T::read_struct_size(raw) };
    if declared_size != size_of::<T>() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    Ok(raw)
}

unsafe fn checked_struct_ref<'a, T: SizedFfiStruct>(raw: *const T) -> Result<&'a T, i32> {
    // SAFETY: `checked_in_struct_ptr` validates non-NULL, alignment, and `struct_size`.
    let valid = unsafe { checked_in_struct_ptr(raw)? };
    // SAFETY: `valid` is non-NULL, properly aligned for `T`, and declared `size_of::<T>()` bytes.
    // All input structs use only primitive integers/pointers/u8 (no Rust `bool` validity UB).
    Ok(unsafe { &*valid })
}

/// Validate a caller-owned output struct pointer (`non-NULL`, aligned, matching `struct_size`)
/// WITHOUT constructing `&mut T` over uninitialized C caller memory.
///
/// # Safety
/// `raw` must be NULL or point to at least `size_of::<usize>()` readable bytes, and if
/// `struct_size == size_of::<T>()`, to `size_of::<T>()` writable bytes.
unsafe fn checked_out_struct_ptr<T: SizedFfiStruct>(raw: *mut T) -> Result<*mut T, i32> {
    if raw.is_null() || !is_aligned_for(raw.cast_const()) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL and aligned; reading `struct_size` via `read_unaligned`
    // avoids forming `&T` or `&mut T` over potentially uninitialized output fields.
    let declared_size = unsafe { T::read_struct_size(raw.cast_const()) };
    if declared_size != size_of::<T>() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    Ok(raw)
}

unsafe fn checked_struct_array<'a, T: SizedFfiStruct>(
    raw: *const T,
    count: usize,
    max_count: usize,
) -> Result<Vec<&'a T>, i32> {
    if count > max_count {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    if raw.is_null() || !is_aligned_for(raw) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    let Some(byte_len) = count.checked_mul(size_of::<T>()) else {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    };
    if byte_len > isize::MAX as usize {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // Validate EVERY element's `struct_size` via `read_unaligned` BEFORE allocating the Vec.
    for idx in 0..count {
        // SAFETY: `raw` is non-NULL, aligned, and `count * size_of::<T>() <= isize::MAX`.
        let elem_ptr = unsafe { raw.add(idx) };
        let declared_size = unsafe { T::read_struct_size(elem_ptr) };
        if declared_size != size_of::<T>() {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
    }
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        // SAFETY: Every element's `struct_size` matched `size_of::<T>()` above, and `raw` is aligned.
        out.push(unsafe { &*raw.add(idx) });
    }
    Ok(out)
}

unsafe fn checked_slice<'a, T>(raw: *const T, len: usize) -> Result<&'a [T], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if raw.is_null() || !is_aligned_for(raw) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    let Some(byte_len) = len.checked_mul(size_of::<T>()) else {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    };
    if byte_len > isize::MAX as usize {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL, properly aligned for `T`, `len * size_of::<T>() <= isize::MAX`,
    // and caller guarantees `len` readable `T` entries for the call duration.
    Ok(unsafe { slice::from_raw_parts(raw, len) })
}

fn empty_buffer() -> CrBuffer {
    CrBuffer {
        data: ptr::null_mut(),
        len: 0,
    }
}

fn alloc_utf8_buffer(text: String) -> CrBuffer {
    let mut bytes = text.into_bytes();
    let len = bytes.len();
    bytes.push(0);
    let boxed: Box<[u8]> = bytes.into_boxed_slice();
    let data = Box::into_raw(boxed) as *mut u8;
    CrBuffer { data, len }
}

/// Scan a NUL-terminated C string up to `max_bytes` bytes without unbounded `strlen`.
///
/// Returns the byte length excluding the NUL terminator, or `CR_ERR_INVALID_INPUT` if
/// `ptr` is NULL or no NUL byte is found within `max_bytes`.
fn scan_c_str_len_bounded(ptr: *const c_char, max_bytes: usize) -> Result<usize, i32> {
    if ptr.is_null() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    let base = ptr.cast::<u8>();
    let mut len: usize = 0;
    loop {
        // SAFETY: Caller passed a non-NULL NUL-terminated C string pointer; we stop at NUL
        // or once `len` exceeds `max_bytes`.
        let byte = unsafe { *base.add(len) };
        if byte == 0 {
            return Ok(len);
        }
        len = len
            .checked_add(1)
            .ok_or_else(|| SdkErrorCode::InvalidInput.numeric_code())?;
        if len > max_bytes || len > isize::MAX as usize {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
    }
}

fn read_c_str_budget(ptr: *const c_char, remaining_bytes: &mut usize) -> Result<String, i32> {
    if ptr.is_null() || *remaining_bytes == 0 {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    let len = scan_c_str_len_bounded(ptr, *remaining_bytes)?;
    let cost = len.max(1);
    if cost > *remaining_bytes {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `len` bytes before the observed NUL byte are readable and `len <= isize::MAX`.
    let bytes = unsafe { slice::from_raw_parts(ptr.cast::<u8>(), len) };
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(SdkErrorCode::InvalidEncoding.numeric_code());
    };
    *remaining_bytes -= cost;
    Ok(text.to_owned())
}

fn read_c_str_array_budget(
    arr: *const *const c_char,
    count: usize,
    max_count: usize,
    remaining_bytes: &mut usize,
) -> Result<Vec<String>, i32> {
    if count > max_count || count > *remaining_bytes {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: `checked_slice` validates non-NULL, alignment, and `isize::MAX` byte-length bound.
    let ptrs = unsafe { checked_slice(arr, count)? };
    // Pre-pass: verify all pointers and total accounting cost fit within `remaining_bytes`
    // BEFORE calling `Vec::with_capacity(count)`.
    let mut trial_remaining = *remaining_bytes;
    for &p in ptrs {
        if p.is_null() || trial_remaining == 0 {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
        let len = scan_c_str_len_bounded(p, trial_remaining)?;
        let cost = len.max(1);
        if cost > trial_remaining {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
        trial_remaining -= cost;
    }
    let mut out = Vec::with_capacity(count);
    for &p in ptrs {
        out.push(read_c_str_budget(p, remaining_bytes)?);
    }
    Ok(out)
}

fn read_cr_str_budget(view: CrStr, remaining_bytes: &mut usize) -> Result<String, i32> {
    let cost = view.len.max(1);
    if cost > *remaining_bytes {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `checked_slice` validates non-NULL (for len > 0), alignment, and `isize::MAX`.
    let bytes = unsafe { checked_slice(view.data, view.len)? };
    if bytes.contains(&0) {
        return Err(SdkErrorCode::InvalidEncoding.numeric_code());
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Err(SdkErrorCode::InvalidEncoding.numeric_code());
    };
    *remaining_bytes -= cost;
    Ok(text.to_owned())
}

fn read_cr_str_array_budget(
    arr: *const CrStr,
    count: usize,
    max_count: usize,
    remaining_bytes: &mut usize,
) -> Result<Vec<String>, i32> {
    if count > max_count || count > *remaining_bytes {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    // SAFETY: `checked_slice` validates non-NULL (for count > 0), alignment, and `isize::MAX`.
    let views = unsafe { checked_slice(arr, count)? };
    // Pre-pass: verify pointer validity and cumulative non-zero per-element cost fit within
    // `remaining_bytes` BEFORE calling `Vec::with_capacity(count)`.
    let mut trial_remaining = *remaining_bytes;
    for &view in views {
        let cost = view.len.max(1);
        if cost > trial_remaining {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
        // SAFETY: Validates non-NULL (when len > 0), alignment, and `isize::MAX` without allocating.
        let _ = unsafe { checked_slice(view.data, view.len)? };
        trial_remaining -= cost;
    }
    let mut out = Vec::with_capacity(count);
    for &view in views {
        out.push(read_cr_str_budget(view, remaining_bytes)?);
    }
    Ok(out)
}

fn read_bytes<'a>(ptr: *const u8, len: usize, max_bytes: usize) -> Result<&'a [u8], i32> {
    if len > max_bytes {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `checked_slice` validates non-NULL, alignment, and `isize::MAX` byte-length bound.
    unsafe { checked_slice(ptr, len) }
}

unsafe fn write_verification_result_fields(
    out: *mut CrVerificationResult,
    status: i32,
    reason: i32,
    mock: bool,
) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).status).write(status);
        ptr::addr_of_mut!((*out).reason).write(reason);
        ptr::addr_of_mut!((*out).mock).write(u8::from(mock));
    }
}

unsafe fn init_verification_result(out: *mut CrVerificationResult) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        write_verification_result_fields(out, 0, 0, false);
    }
}

unsafe fn write_verification_result(out: *mut CrVerificationResult, res: &VerificationResult) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        write_verification_result_fields(
            out,
            res.status.numeric_code(),
            res.reason.map_or(0, SdkErrorCode::numeric_code),
            res.mock,
        );
    }
}

fn checks_mask(checks: &[String]) -> Result<u32, i32> {
    checks.iter().try_fold(0, |mask, label| {
        let bit = match label.as_str() {
            "version_gate" => CR_CHECK_VERSION_GATE,
            "policy_binding" => CR_CHECK_POLICY_BINDING,
            "freshness" => CR_CHECK_FRESHNESS,
            "lifecycle" => CR_CHECK_LIFECYCLE,
            "mock_r0_arithmetic" => CR_CHECK_MOCK_R0,
            // A label with no bit is a library defect; dropping it would under-report.
            _ => return Err(CR_ERR_INTERNAL_PANIC),
        };
        Ok(mask | bit)
    })
}

/// Out-struct shapes a verification outcome can be written to.
trait VerificationOut: SizedFfiStruct {
    /// # Safety
    /// `out` must have passed `checked_out_struct_ptr`.
    unsafe fn init(out: *mut Self);

    /// # Safety
    /// `out` must have passed `checked_out_struct_ptr`.
    unsafe fn write(out: *mut Self, res: &VerificationResult) -> Result<(), i32>;
}

impl VerificationOut for CrVerificationResult {
    unsafe fn init(out: *mut Self) {
        // SAFETY: Forwarded caller contract.
        unsafe { init_verification_result(out) };
    }

    unsafe fn write(out: *mut Self, res: &VerificationResult) -> Result<(), i32> {
        // SAFETY: Forwarded caller contract.
        unsafe { write_verification_result(out, res) };
        Ok(())
    }
}

unsafe fn write_verification_detail_fields(
    out: *mut CrVerificationDetail,
    status: i32,
    reason: i32,
    checks_passed: u32,
    mock: bool,
) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).status).write(status);
        ptr::addr_of_mut!((*out).reason).write(reason);
        ptr::addr_of_mut!((*out).checks_passed).write(checks_passed);
        ptr::addr_of_mut!((*out).mock).write(u8::from(mock));
        ptr::addr_of_mut!((*out).reserved).write([0; 2]);
    }
}

impl VerificationOut for CrVerificationDetail {
    unsafe fn init(out: *mut Self) {
        // SAFETY: Forwarded caller contract.
        unsafe { write_verification_detail_fields(out, 0, 0, 0, false) };
    }

    unsafe fn write(out: *mut Self, res: &VerificationResult) -> Result<(), i32> {
        let checks = checks_mask(&res.checks_passed)?;
        // SAFETY: Forwarded caller contract.
        unsafe {
            write_verification_detail_fields(
                out,
                res.status.numeric_code(),
                res.reason.map_or(0, SdkErrorCode::numeric_code),
                checks,
                res.mock,
            );
        }
        Ok(())
    }
}

/// Validate and clear `out_result`, run one operation and write its outcome.
///
/// # Safety
/// `out_result` must satisfy the `checked_out_struct_ptr` contract.
unsafe fn emit_verification<T: VerificationOut>(
    out_result: *mut T,
    op: impl FnOnce() -> Result<VerificationResult, i32>,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates non-NULL, alignment, and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { T::init(out) };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        match op().and_then(|res| unsafe { T::write(out, &res) }) {
            Ok(()) => CR_OK,
            Err(code) => code,
        }
    })
}

unsafe fn write_lifecycle_result(
    out: *mut CrLifecycleResult,
    next_state: CrBuffer,
    idempotent_replay: bool,
) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).next_state).write(next_state);
        ptr::addr_of_mut!((*out).idempotent_replay).write(u8::from(idempotent_replay));
    }
}

unsafe fn init_lifecycle_result(out: *mut CrLifecycleResult) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        write_lifecycle_result(out, empty_buffer(), false);
    }
}

unsafe fn init_retention_result(out: *mut CrRetentionResult) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).status).write(0);
        ptr::addr_of_mut!((*out).reason).write(0);
        ptr::addr_of_mut!((*out).final_state).write(empty_buffer());
        ptr::addr_of_mut!((*out).mock).write(0);
    }
}

unsafe fn write_retention_result(out: *mut CrRetentionResult, res: &RetentionResult) {
    let final_state = res
        .state
        .map_or_else(empty_buffer, |s| alloc_utf8_buffer(s.as_str().to_owned()));
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).status).write(res.status.numeric_code());
        ptr::addr_of_mut!((*out).reason).write(res.reason.map_or(0, SdkErrorCode::numeric_code));
        ptr::addr_of_mut!((*out).final_state).write(final_state);
        ptr::addr_of_mut!((*out).mock).write(u8::from(res.mock));
    }
}

unsafe fn write_diversity_result(out: *mut CrDiversityResult, res: Option<&DiversityResult>) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`. `None` zero-initializes.
    unsafe {
        ptr::addr_of_mut!((*out).status).write(res.map_or(0, |r| r.status.numeric_code()));
        ptr::addr_of_mut!((*out).reason).write(
            res.and_then(|r| r.reason)
                .map_or(0, SdkErrorCode::numeric_code),
        );
        ptr::addr_of_mut!((*out).unique_counterparties)
            .write(res.map_or(0, |r| r.unique_counterparties));
        ptr::addr_of_mut!((*out).repeat_counterparties)
            .write(res.map_or(0, |r| r.repeat_counterparties));
        ptr::addr_of_mut!((*out).saturated_depth).write(res.map_or(0, |r| r.saturated_depth));
        ptr::addr_of_mut!((*out).total_ratings).write(res.map_or(0, |r| r.total_ratings));
        ptr::addr_of_mut!((*out).mock).write(res.map_or(0, |r| u8::from(r.mock)));
    }
}

unsafe fn init_conformance_result(out: *mut CrConformanceResult) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).fixture_id).write(empty_buffer());
        ptr::addr_of_mut!((*out).status).write(0);
        ptr::addr_of_mut!((*out).reason).write(0);
        ptr::addr_of_mut!((*out).final_state).write(empty_buffer());
    }
}

unsafe fn write_conformance_result(
    out: *mut CrConformanceResult,
    fixture_id: CrBuffer,
    status: i32,
    reason: i32,
    final_state: CrBuffer,
) {
    // SAFETY: Caller validated `out` via `checked_out_struct_ptr`.
    unsafe {
        ptr::addr_of_mut!((*out).fixture_id).write(fixture_id);
        ptr::addr_of_mut!((*out).status).write(status);
        ptr::addr_of_mut!((*out).reason).write(reason);
        ptr::addr_of_mut!((*out).final_state).write(final_state);
    }
}

fn ffi_guard<F: FnOnce() -> i32>(f: F) -> i32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(CR_ERR_INTERNAL_PANIC)
}

/// Return the packed C ABI version (`0x0000_0001`).
#[unsafe(no_mangle)]
pub extern "C" fn cr_abi_version() -> u32 {
    CR_ABI_VERSION
}

/// Initialize a verifier client handle from explicit configuration.
///
/// # Safety
/// `config` must point to a readable `CrInitConfig` with `struct_size == sizeof(cr_init_config_t)`,
/// and `out_handle` must point to writable storage for a `*mut CrClient`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_init(
    config: *const CrInitConfig,
    out_handle: *mut *mut CrClient,
) -> i32 {
    ffi_guard(|| {
        let out_slot = match checked_out_ptr(out_handle) {
            Ok(slot) => slot,
            Err(code) => return code,
        };
        // SAFETY: `out_slot` is non-NULL, aligned, and writable; `ptr::write` avoids forming `&mut`.
        unsafe { out_slot.write(ptr::null_mut()) };

        // SAFETY: `checked_struct_ref` validates non-NULL, alignment, and `struct_size`.
        let cfg = match unsafe { checked_struct_ref(config) } {
            Ok(c) => c,
            Err(code) => return code,
        };
        // Validate scalar bounds BEFORE reading any C string arrays (W4-AUD-005).
        if !is_safe_int(cfg.supported_major) || cfg.supported_major < 0 {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        if !is_safe_int(cfg.max_input_bytes) || cfg.max_input_bytes < 1 {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        if !is_safe_int(cfg.max_list_length) || cfg.max_list_length < 0 {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        let Ok(max_input_bytes) = usize::try_from(cfg.max_input_bytes) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let Ok(max_list_length) = usize::try_from(cfg.max_list_length) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let mut remaining_bytes = max_input_bytes;
        let known_critical_fields = match read_c_str_array_budget(
            cfg.known_critical_fields,
            cfg.known_critical_count,
            max_list_length,
            &mut remaining_bytes,
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let capabilities = match read_c_str_array_budget(
            cfg.capabilities,
            cfg.capabilities_count,
            max_list_length,
            &mut remaining_bytes,
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let sdk_cfg = ClientConfig {
            supported_major: cfg.supported_major,
            known_critical_fields,
            capabilities,
            limits: ResourceLimits::new(cfg.max_input_bytes, cfg.max_list_length),
        };
        match init(sdk_cfg) {
            Ok(handle) => {
                let boxed = Box::new(CrClient { inner: handle });
                // SAFETY: `out_slot` validated by `checked_out_ptr`.
                unsafe { out_slot.write(Box::into_raw(boxed)) };
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Release a client handle allocated by [`cr_init`]. NULL is a no-op.
///
/// # Safety
/// `handle` must be NULL or a live pointer previously returned by [`cr_init`]
/// and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_handle_free(handle: *mut CrClient) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !handle.is_null() && is_aligned_for(handle.cast_const()) {
            // SAFETY: Pointer was allocated via `Box::into_raw` in `cr_init`.
            let _ = unsafe { Box::from_raw(handle) };
        }
    }));
}

/// Copy a string owned by a handle into a caller buffer (the [`cr_policy_id`] protocol).
///
/// `select` returning `None` (index out of range) yields `CR_ERR_INVALID_INPUT`.
///
/// # Safety
/// `handle` must be NULL or live; `out_len` must be NULL or writable; a non-NULL `out_buf`
/// must point to at least `out_cap` writable bytes.
unsafe fn copy_handle_str<T>(
    handle: *const T,
    out_buf: *mut c_char,
    out_cap: usize,
    out_len: *mut usize,
    select: impl FnOnce(&T) -> Option<&str>,
) -> i32 {
    ffi_guard(|| {
        let len_slot = match checked_out_ptr(out_len) {
            Ok(slot) => slot,
            Err(code) => return code,
        };
        // SAFETY: `len_slot` is non-NULL, aligned, and writable; `ptr::write` avoids forming `&mut`.
        unsafe { len_slot.write(0) };

        // SAFETY: `checked_handle_ref` validates non-NULL and alignment.
        let owner = match unsafe { checked_handle_ref(handle) } {
            Ok(h) => h,
            Err(code) => return code,
        };
        let Some(text) = select(owner) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let bytes = text.as_bytes();
        if bytes.contains(&0) {
            return SdkErrorCode::InvalidEncoding.numeric_code();
        }
        let Some(required) = bytes.len().checked_add(1) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        if required > isize::MAX as usize {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        if out_buf.is_null() || out_cap < required {
            // SAFETY: `len_slot` validated by `checked_out_ptr`.
            unsafe { len_slot.write(required) };
            return CR_ERR_BUFFER_TOO_SMALL;
        }
        // SAFETY: `out_buf` is non-NULL and has capacity >= `bytes.len() + 1` bytes.
        unsafe {
            ptr::copy_nonoverlapping(bytes.as_ptr(), out_buf.cast::<u8>(), bytes.len());
            *out_buf.add(bytes.len()) = 0;
            len_slot.write(bytes.len());
        }
        CR_OK
    })
}

/// Parse and bind a UTF-8 I-JSON policy document into an opaque policy handle.
///
/// Rejects embedded NUL (`\0`) bytes inside policy identifiers with
/// `CR_ERR_INVALID_ENCODING` so NUL-terminated C ABI callers can never observe
/// truncated opaque identifiers.
///
/// # Safety
/// `handle` must be a live client handle; `policy_json` must point to `policy_json_len`
/// readable bytes (or NULL if `policy_json_len == 0`); `out_policy` must be writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_load(
    handle: *const CrClient,
    policy_json: *const u8,
    policy_json_len: usize,
    out_policy: *mut *mut CrPolicy,
) -> i32 {
    ffi_guard(|| {
        let out_slot = match checked_out_ptr(out_policy) {
            Ok(slot) => slot,
            Err(code) => return code,
        };
        // SAFETY: `out_slot` is non-NULL, aligned, and writable; `ptr::write` avoids forming `&mut`.
        unsafe { out_slot.write(ptr::null_mut()) };

        // SAFETY: `checked_handle_ref` validates non-NULL and alignment.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let bytes = match read_bytes(policy_json, policy_json_len, client.max_input_bytes()) {
            Ok(b) => b,
            Err(code) => return code,
        };
        let Ok(text) = std::str::from_utf8(bytes) else {
            return SdkErrorCode::InvalidEncoding.numeric_code();
        };
        match load_policy(client, text) {
            Ok(policy) => {
                if policy.policy_id().contains('\0')
                    || policy.domain_id().contains('\0')
                    || policy.audience_id().contains('\0')
                    || policy.allowed_suites().iter().any(|s| s.contains('\0'))
                {
                    return SdkErrorCode::InvalidEncoding.numeric_code();
                }
                let boxed = Box::new(CrPolicy { inner: policy });
                // SAFETY: `out_slot` validated by `checked_out_ptr`.
                unsafe { out_slot.write(Box::into_raw(boxed)) };
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Copy the NUL-terminated UTF-8 policy ID into a caller-allocated buffer.
///
/// If `out_buf` is NULL or `out_cap < strlen(policy_id) + 1`, writes nothing to `out_buf`,
/// writes the required buffer capacity (`strlen(policy_id) + 1`) to `*out_len`, and returns
/// [`CR_ERR_BUFFER_TOO_SMALL`]. On success, writes NUL-terminated UTF-8 into `out_buf` and
/// sets `*out_len` to `strlen(policy_id)`.
///
/// # Safety
/// `policy` must be a live handle; `out_len` must be writable; if `out_buf` is non-NULL it must
/// point to at least `out_cap` writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_id(
    policy: *const CrPolicy,
    out_buf: *mut c_char,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        copy_handle_str(policy, out_buf, out_cap, out_len, |p| {
            Some(p.inner.policy_id())
        })
    }
}

/// Copy the bound domain ID using the [`cr_policy_id`] buffer protocol.
///
/// # Safety
/// Same contract as [`cr_policy_id`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_domain_id(
    policy: *const CrPolicy,
    out_buf: *mut c_char,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        copy_handle_str(policy, out_buf, out_cap, out_len, |p| {
            Some(p.inner.domain_id())
        })
    }
}

/// Copy the bound audience ID using the [`cr_policy_id`] buffer protocol.
///
/// # Safety
/// Same contract as [`cr_policy_id`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_audience_id(
    policy: *const CrPolicy,
    out_buf: *mut c_char,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        copy_handle_str(policy, out_buf, out_cap, out_len, |p| {
            Some(p.inner.audience_id())
        })
    }
}

/// Copy the allowed suite label at `index` using the [`cr_policy_id`] buffer protocol.
///
/// An out-of-range `index` returns `CR_ERR_INVALID_INPUT` with `*out_len == 0`.
///
/// # Safety
/// Same contract as [`cr_policy_id`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_allowed_suite(
    policy: *const CrPolicy,
    index: usize,
    out_buf: *mut c_char,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        copy_handle_str(policy, out_buf, out_cap, out_len, |p| {
            p.inner.allowed_suites().get(index).map(String::as_str)
        })
    }
}

/// Report the numeric values bound to a policy and its allowed suite count.
///
/// # Safety
/// `policy` must be a live handle; `out_info` must be writable with a matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_info(
    policy: *const CrPolicy,
    out_info: *mut CrPolicyInfo,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_info) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe {
            ptr::addr_of_mut!((*out).threshold).write(0);
            ptr::addr_of_mut!((*out).minimum_count).write(0);
            ptr::addr_of_mut!((*out).max_snapshot_age).write(0);
            ptr::addr_of_mut!((*out).allowed_suite_count).write(0);
        }
        // SAFETY: Pointer and alignment checks precede dereference.
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe {
            ptr::addr_of_mut!((*out).threshold).write(pol.threshold());
            ptr::addr_of_mut!((*out).minimum_count).write(pol.minimum_count());
            ptr::addr_of_mut!((*out).max_snapshot_age).write(pol.max_snapshot_age());
            ptr::addr_of_mut!((*out).allowed_suite_count).write(pol.allowed_suites().len());
        }
        CR_OK
    })
}

/// Report a client's supported major version, limits and capability count.
///
/// # Safety
/// `handle` must be a live handle; `out_info` must be writable with a matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_client_info(
    handle: *const CrClient,
    out_info: *mut CrClientInfo,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_info) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe {
            ptr::addr_of_mut!((*out).supported_major).write(0);
            ptr::addr_of_mut!((*out).max_input_bytes).write(0);
            ptr::addr_of_mut!((*out).max_list_length).write(0);
            ptr::addr_of_mut!((*out).capability_count).write(0);
        }
        // SAFETY: Pointer and alignment checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe {
            ptr::addr_of_mut!((*out).supported_major).write(client.supported_major());
            ptr::addr_of_mut!((*out).max_input_bytes).write(client.max_input_bytes() as u64);
            ptr::addr_of_mut!((*out).max_list_length).write(client.max_list_length() as u64);
            ptr::addr_of_mut!((*out).capability_count).write(client.capabilities().len());
        }
        CR_OK
    })
}

/// Copy the declared capability label at `index` using the [`cr_policy_id`] buffer protocol.
///
/// An out-of-range `index` returns `CR_ERR_INVALID_INPUT` with `*out_len == 0`.
///
/// # Safety
/// `handle` must be a live client handle; `out_buf` and `out_len` as for [`cr_policy_id`].
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_client_capability(
    handle: *const CrClient,
    index: usize,
    out_buf: *mut c_char,
    out_cap: usize,
    out_len: *mut usize,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        copy_handle_str(handle, out_buf, out_cap, out_len, |c| {
            c.inner.capabilities().get(index).map(String::as_str)
        })
    }
}

/// Release a policy handle allocated by [`cr_policy_load`]. NULL is a no-op.
///
/// # Safety
/// `policy` must be NULL or a live pointer previously returned by [`cr_policy_load`]
/// and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_policy_free(policy: *mut CrPolicy) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !policy.is_null() && is_aligned_for(policy.cast_const()) {
            // SAFETY: Pointer was allocated via `Box::into_raw` in `cr_policy_load`.
            let _ = unsafe { Box::from_raw(policy) };
        }
    }));
}

/// # Safety
/// Same pointer contract as [`cr_negotiate_version`], excluding `out_result`.
unsafe fn negotiate_version_inner(
    handle: *const CrClient,
    major: i64,
    minor: i64,
    critical_fields: *const *const c_char,
    critical_count: usize,
) -> Result<VerificationResult, i32> {
    // SAFETY: `checked_handle_ref` validates non-NULL and alignment.
    let client = &unsafe { checked_handle_ref(handle) }?.inner;
    let mut remaining_bytes = client.max_input_bytes();
    let crits = read_c_str_array_budget(
        critical_fields,
        critical_count,
        client.max_list_length(),
        &mut remaining_bytes,
    )?;
    let refs: Vec<&str> = crits.iter().map(String::as_str).collect();
    negotiate_version(client, major, minor, &refs).map_err(|err| err.code().numeric_code())
}

/// Negotiate an incoming protocol version and critical field list.
///
/// # Safety
/// `handle` must be live; `critical_fields` must point to `critical_count` valid C strings
/// (or NULL if `critical_count == 0`); `out_result` must have `struct_size == sizeof(cr_verification_result_t)`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_negotiate_version(
    handle: *const CrClient,
    major: i64,
    minor: i64,
    critical_fields: *const *const c_char,
    critical_count: usize,
    out_result: *mut CrVerificationResult,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            negotiate_version_inner(handle, major, minor, critical_fields, critical_count)
        })
    }
}

/// [`cr_negotiate_version`] that also reports the passed checks.
///
/// # Safety
/// Same contract as [`cr_negotiate_version`], with `out_result` a `CrVerificationDetail`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_negotiate_version_ex(
    handle: *const CrClient,
    major: i64,
    minor: i64,
    critical_fields: *const *const c_char,
    critical_count: usize,
    out_result: *mut CrVerificationDetail,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            negotiate_version_inner(handle, major, minor, critical_fields, critical_count)
        })
    }
}

/// # Safety
/// Same pointer contract as [`cr_evaluate_policy`], excluding `out_result`.
unsafe fn evaluate_policy_inner(
    handle: *const CrClient,
    policy: *const CrPolicy,
    ratings: *const i64,
    ratings_len: usize,
) -> Result<VerificationResult, i32> {
    // SAFETY: Pointer and alignment checks precede dereference.
    let client = &unsafe { checked_handle_ref(handle) }?.inner;
    let pol = &unsafe { checked_handle_ref(policy) }?.inner;
    if ratings_len > client.max_list_length() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `checked_slice` validates non-NULL, alignment, and `isize::MAX` byte-length bound.
    let ratings_slice = unsafe { checked_slice(ratings, ratings_len) }?;
    evaluate_policy(client, pol, ratings_slice).map_err(|err| err.code().numeric_code())
}

/// Evaluate the noncryptographic MOCK R0 arithmetic policy over `ratings`.
///
/// # Safety
/// `handle` and `policy` must be live; `ratings` must point to `ratings_len` `int64_t` values
/// (or NULL if `ratings_len == 0`); `out_result` must be writable with valid `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_evaluate_policy(
    handle: *const CrClient,
    policy: *const CrPolicy,
    ratings: *const i64,
    ratings_len: usize,
    out_result: *mut CrVerificationResult,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            evaluate_policy_inner(handle, policy, ratings, ratings_len)
        })
    }
}

/// [`cr_evaluate_policy`] that also reports the passed checks.
///
/// # Safety
/// Same contract as [`cr_evaluate_policy`], with `out_result` a `CrVerificationDetail`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_evaluate_policy_ex(
    handle: *const CrClient,
    policy: *const CrPolicy,
    ratings: *const i64,
    ratings_len: usize,
    out_result: *mut CrVerificationDetail,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            evaluate_policy_inner(handle, policy, ratings, ratings_len)
        })
    }
}

/// # Safety
/// Same pointer contract as [`cr_check_policy_binding`], excluding `out_result`.
unsafe fn check_policy_binding_inner(
    handle: *const CrClient,
    policy: *const CrPolicy,
    presented: *const CrPresentedBinding,
) -> Result<VerificationResult, i32> {
    // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
    let client = &unsafe { checked_handle_ref(handle) }?.inner;
    let pol = &unsafe { checked_handle_ref(policy) }?.inner;
    let p = unsafe { checked_struct_ref(presented) }?;
    let mut remaining_bytes = client.max_input_bytes();
    let fields = [p.policy_id, p.domain_id, p.suite_id, p.audience_id]
        .map(|field| read_c_str_budget(field, &mut remaining_bytes));
    // A NULL or over-limit field is the caller's error even when another is bad UTF-8.
    let invalid_encoding = SdkErrorCode::InvalidEncoding.numeric_code();
    if let Some(&code) = fields
        .iter()
        .filter_map(|field| field.as_ref().err())
        .find(|&&code| code != invalid_encoding)
    {
        return Err(code);
    }
    let [Ok(policy_id), Ok(domain_id), Ok(suite_id), Ok(audience_id)] = fields else {
        let res = VerificationResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::InvalidEncoding),
            policy_id: Some(pol.policy_id().to_owned()),
            checks_passed: Vec::new(),
            mock: true,
        };
        return Ok(res);
    };
    let input = PresentedBindingInput {
        policy_id,
        domain_id,
        suite_id,
        audience_id,
    };
    check_policy_binding(client, pol, &input).map_err(|err| err.code().numeric_code())
}

/// Check presentation policy binding against a loaded policy handle.
///
/// # Safety
/// `handle`, `policy`, `presented`, and `out_result` must be valid pointers with matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_check_policy_binding(
    handle: *const CrClient,
    policy: *const CrPolicy,
    presented: *const CrPresentedBinding,
    out_result: *mut CrVerificationResult,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            check_policy_binding_inner(handle, policy, presented)
        })
    }
}

/// [`cr_check_policy_binding`] that also reports the passed checks.
///
/// # Safety
/// Same contract as [`cr_check_policy_binding`], with `out_result` a `CrVerificationDetail`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_check_policy_binding_ex(
    handle: *const CrClient,
    policy: *const CrPolicy,
    presented: *const CrPresentedBinding,
    out_result: *mut CrVerificationDetail,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            check_policy_binding_inner(handle, policy, presented)
        })
    }
}

/// # Safety
/// Same pointer contract as [`cr_check_freshness`], excluding `out_result`.
unsafe fn check_freshness_inner(
    handle: *const CrClient,
    policy: *const CrPolicy,
    presentation: *const CrFreshnessPresentation,
    now: i64,
    seen_challenges: *const *const c_char,
    seen_count: usize,
) -> Result<VerificationResult, i32> {
    // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
    let client = &unsafe { checked_handle_ref(handle) }?.inner;
    let pol = &unsafe { checked_handle_ref(policy) }?.inner;
    let p = unsafe { checked_struct_ref(presentation) }?;
    let mut remaining_bytes = client.max_input_bytes();
    let seen = read_c_str_array_budget(
        seen_challenges,
        seen_count,
        client.max_list_length(),
        &mut remaining_bytes,
    )?;
    let seen_refs: Vec<&str> = seen.iter().map(String::as_str).collect();
    let challenge_id = match read_c_str_budget(p.challenge_id, &mut remaining_bytes) {
        Ok(s) => s,
        // The core rejects the empty ID as INVALID / INVALID_ENCODING.
        Err(code) if code == SdkErrorCode::InvalidEncoding.numeric_code() => String::new(),
        Err(code) => return Err(code),
    };
    let pres = FreshnessPresentation {
        issued_at: p.issued_at,
        expires_at: p.expires_at,
        snapshot_time: p.snapshot_time,
        challenge_id,
    };
    let store = SliceReplayStore(&seen_refs);
    check_freshness(client, pol, &pres, now, &store).map_err(|err| err.code().numeric_code())
}

/// Check presentation freshness and replay against caller-supplied `now` and `seen_challenges`.
///
/// # Safety
/// `handle`, `policy`, `presentation`, and `out_result` must be valid pointers with matching `struct_size`;
/// `seen_challenges` must point to `seen_count` valid C strings (or NULL if `seen_count == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_check_freshness(
    handle: *const CrClient,
    policy: *const CrPolicy,
    presentation: *const CrFreshnessPresentation,
    now: i64,
    seen_challenges: *const *const c_char,
    seen_count: usize,
    out_result: *mut CrVerificationResult,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            check_freshness_inner(
                handle,
                policy,
                presentation,
                now,
                seen_challenges,
                seen_count,
            )
        })
    }
}

/// [`cr_check_freshness`] that also reports the passed checks.
///
/// # Safety
/// Same contract as [`cr_check_freshness`], with `out_result` a `CrVerificationDetail`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_check_freshness_ex(
    handle: *const CrClient,
    policy: *const CrPolicy,
    presentation: *const CrFreshnessPresentation,
    now: i64,
    seen_challenges: *const *const c_char,
    seen_count: usize,
    out_result: *mut CrVerificationDetail,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            check_freshness_inner(
                handle,
                policy,
                presentation,
                now,
                seen_challenges,
                seen_count,
            )
        })
    }
}

/// Apply one explicit lifecycle event to a state machine instance.
///
/// On success, `out_result->next_state` is library-allocated and MUST be freed with [`cr_free_buffer`].
///
/// # Safety
/// `handle`, `event`, and `out_result` must be valid pointers with matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_lifecycle_apply_event(
    handle: *const CrClient,
    event: *const CrLifecycleEvent,
    out_result: *mut CrLifecycleResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { init_lifecycle_result(out) };

        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let ev = match unsafe { checked_struct_ref(event) } {
            Ok(e) => e,
            Err(code) => return code,
        };

        let mut remaining_bytes = client.max_input_bytes();
        let machine_str = match read_c_str_budget(ev.machine, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let Some(machine) = LifecycleMachine::from_label(&machine_str) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let current_state = match read_c_str_budget(ev.current_state, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let event_str = match read_c_str_budget(ev.event, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let req = LifecycleEventInput {
            machine,
            current_state,
            event: event_str,
        };
        match lifecycle_apply_event(client, &req) {
            Ok(res) => {
                // SAFETY: `out` validated by `checked_out_struct_ptr`.
                unsafe {
                    write_lifecycle_result(
                        out,
                        alloc_utf8_buffer(res.next_state),
                        res.idempotent_replay,
                    );
                }
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// # Safety
/// Same pointer contract as [`cr_evaluate_pipeline`], excluding `out_result`.
unsafe fn evaluate_pipeline_inner(
    handle: *const CrClient,
    policy: *const CrPolicy,
    input: *const CrPipelineInput,
    seen_challenges: *const CrStr,
    seen_count: usize,
) -> Result<VerificationResult, i32> {
    // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
    let client = &unsafe { checked_handle_ref(handle) }?.inner;
    let pol = &unsafe { checked_handle_ref(policy) }?.inner;
    let inp = unsafe { checked_struct_ref(input) }?;

    let max_list = client.max_list_length();
    let mut remaining_bytes = client.max_input_bytes();

    if seen_count > max_list
        || inp.critical_count > max_list
        || inp.lifecycle_traces_count > max_list
        || inp.ratings_len > max_list
    {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }

    let critical_fields = read_cr_str_array_budget(
        inp.critical_fields,
        inp.critical_count,
        max_list,
        &mut remaining_bytes,
    )?;
    let policy_id = read_cr_str_budget(inp.policy_id, &mut remaining_bytes)?;
    let domain_id = read_cr_str_budget(inp.domain_id, &mut remaining_bytes)?;
    let suite_id = read_cr_str_budget(inp.suite_id, &mut remaining_bytes)?;
    let audience_id = read_cr_str_budget(inp.audience_id, &mut remaining_bytes)?;
    let challenge_id = read_cr_str_budget(inp.challenge_id, &mut remaining_bytes)?;
    let seen =
        read_cr_str_array_budget(seen_challenges, seen_count, max_list, &mut remaining_bytes)?;

    // Each lifecycle trace consumes at least 1 byte for its `machine` CrStr.
    if inp.lifecycle_traces_count > remaining_bytes {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `checked_struct_array` checks count <= max_list, alignment, bounds, and
    // EVERY element's `struct_size` before allocating.
    let trace_refs = unsafe {
        checked_struct_array(inp.lifecycle_traces, inp.lifecycle_traces_count, max_list)
    }?;

    // Pre-allocation aggregate DoS guard (W4-AUD-005): cap total lifecycle events across ALL
    // traces at `max_list` AND verify minimum byte accounting fits within `remaining_bytes`
    // BEFORE allocating `lifecycle_traces` or any per-trace `Vec<String>`.
    let mut total_events: usize = 0;
    let mut min_traces_budget: usize = 0;
    for trace in &trace_refs {
        let Some(next_events) = total_events.checked_add(trace.events_count) else {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        };
        if next_events > max_list {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
        total_events = next_events;

        let machine_cost = trace.machine.len.max(1);
        let Some(step_cost) = machine_cost.checked_add(trace.events_count) else {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        };
        let Some(next_budget) = min_traces_budget.checked_add(step_cost) else {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        };
        if next_budget > remaining_bytes {
            return Err(SdkErrorCode::InvalidInput.numeric_code());
        }
        min_traces_budget = next_budget;
    }

    let mut lifecycle_traces = Vec::with_capacity(trace_refs.len());
    let mut unknown_machine = false;
    for trace in trace_refs {
        let machine_str = read_cr_str_budget(trace.machine, &mut remaining_bytes)?;
        let events = read_cr_str_array_budget(
            trace.events,
            trace.events_count,
            max_list,
            &mut remaining_bytes,
        )?;
        if let Some(machine) = LifecycleMachine::from_label(&machine_str) {
            lifecycle_traces.push(PipelineLifecycleTrace { machine, events });
        } else {
            unknown_machine = true;
        }
    }

    // SAFETY: `checked_slice` validates non-NULL (for len > 0), alignment, and `isize::MAX`.
    let ratings_slice = unsafe { checked_slice(inp.ratings, inp.ratings_len) }?;

    if unknown_machine || seen.iter().any(String::is_empty) {
        let res = VerificationResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::InvalidEncoding),
            policy_id: Some(pol.policy_id().to_owned()),
            checks_passed: Vec::new(),
            mock: true,
        };
        return Ok(res);
    }

    let sdk_input = PipelineInput {
        version: VersionClaim {
            major: inp.version_major,
            minor: inp.version_minor,
            critical_fields,
        },
        presented_binding: PresentedBindingInput {
            policy_id,
            domain_id,
            suite_id,
            audience_id,
        },
        presentation: FreshnessPresentation {
            issued_at: inp.issued_at,
            expires_at: inp.expires_at,
            snapshot_time: inp.snapshot_time,
            challenge_id,
        },
        now: inp.now,
        lifecycle_traces,
        ratings: ratings_slice.to_vec(),
    };
    let seen_refs: Vec<&str> = seen.iter().map(String::as_str).collect();
    let store = SliceReplayStore(&seen_refs);

    match evaluate_pipeline(client, pol, &sdk_input, &store) {
        Ok(res) => {
            // Non-overclaim defense-in-depth: P10 pipeline must never emit CR_STATUS_VALID.
            if matches!(res.status, VerifierStatus::Valid) {
                return Err(CR_ERR_INTERNAL_PANIC);
            }
            Ok(res)
        }
        Err(err) => Err(err.code().numeric_code()),
    }
}

/// Replay events from a lifecycle machine's initial state.
///
/// `machine` and `events` share one `max_input_bytes` budget. An unknown machine returns
/// `CR_ERR_INVALID_INPUT`; `snapshot` and `presentation` return
/// `CR_ERR_CAPABILITY_UNAVAILABLE` (B15). On success, `out_result->final_state` is
/// library-allocated (or `{ NULL, 0 }` when absent) and MUST be released via
/// [`cr_free_buffer`]. Never emits `CR_STATUS_VALID`.
///
/// # Safety
/// `handle` must be live; `machine` and each of the `events_count` views in `events` must be
/// readable; `out_result` must be writable with a matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_lifecycle_replay(
    handle: *const CrClient,
    machine: CrStr,
    events: *const CrStr,
    events_count: usize,
    out_result: *mut CrLifecycleReplayResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe {
            ptr::addr_of_mut!((*out).status).write(0);
            ptr::addr_of_mut!((*out).reason).write(0);
            ptr::addr_of_mut!((*out).final_state).write(empty_buffer());
        }

        // SAFETY: Pointer and alignment checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let mut remaining_bytes = client.max_input_bytes();
        let machine_str = match read_cr_str_budget(machine, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let Some(machine) = LifecycleMachine::from_label(&machine_str) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let events = match read_cr_str_array_budget(
            events,
            events_count,
            client.max_list_length(),
            &mut remaining_bytes,
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let refs: Vec<&str> = events.iter().map(String::as_str).collect();
        match lifecycle_replay(client, machine, &refs) {
            Ok(res) => {
                // Non-overclaim defense-in-depth: replay never emits CR_STATUS_VALID.
                if matches!(res.status, VerifierStatus::Valid) {
                    return CR_ERR_INTERNAL_PANIC;
                }
                // SAFETY: `out` validated by `checked_out_struct_ptr`.
                unsafe {
                    ptr::addr_of_mut!((*out).status).write(res.status.numeric_code());
                    ptr::addr_of_mut!((*out).reason)
                        .write(res.reason.map_or(0, SdkErrorCode::numeric_code));
                    ptr::addr_of_mut!((*out).final_state)
                        .write(res.final_state.map_or_else(empty_buffer, alloc_utf8_buffer));
                }
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Evaluate the full P10 noncryptographic verification pipeline against a loaded [`CrPolicy`]
/// and caller-supplied `seen_challenges`.
///
/// Enforces pre-allocation `max_input_bytes` and `max_list_length` limits (including aggregate
/// lifecycle event counts across all traces and non-zero per-element byte accounting), rejects
/// embedded NUL bytes and invalid UTF-8 with `CR_ERR_INVALID_ENCODING`, validates `struct_size`
/// on all versioned structs before dereferencing, and NEVER returns `CR_STATUS_VALID` (all-pass
/// yields `CR_STATUS_CONTINUE`).
///
/// # Safety
/// `handle`, `policy`, `input`, and `out_result` must be valid pointers with matching
/// `struct_size`. Every non-empty slice pointer inside `input` and `seen_challenges` must
/// remain valid and readable for the call duration.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_evaluate_pipeline(
    handle: *const CrClient,
    policy: *const CrPolicy,
    input: *const CrPipelineInput,
    seen_challenges: *const CrStr,
    seen_count: usize,
    out_result: *mut CrVerificationResult,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            evaluate_pipeline_inner(handle, policy, input, seen_challenges, seen_count)
        })
    }
}

/// [`cr_evaluate_pipeline`] that also reports the passed checks.
///
/// # Safety
/// Same contract as [`cr_evaluate_pipeline`], with `out_result` a `CrVerificationDetail`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_evaluate_pipeline_ex(
    handle: *const CrClient,
    policy: *const CrPolicy,
    input: *const CrPipelineInput,
    seen_challenges: *const CrStr,
    seen_count: usize,
    out_result: *mut CrVerificationDetail,
) -> i32 {
    // SAFETY: Forwarded caller contract.
    unsafe {
        emit_verification(out_result, || {
            evaluate_pipeline_inner(handle, policy, input, seen_challenges, seen_count)
        })
    }
}

/// Evaluate CR-COM-001 message expiry and evidence retention rules (`CR-COM-retention`).
///
/// On success, `out_result->final_state` is library-allocated (or `{ NULL, 0 }` when absent)
/// and MUST be released via [`cr_free_buffer`]. Never emits `CR_STATUS_VALID`.
///
/// Rejects non-boolean `has_read_at` bytes (`> 1`) with `CR_ERR_INVALID_ENCODING` (W4-AUD-004)
/// and rejects non-zero `policy_ttl` under `CR_EXPIRY_NO_EXPIRY` with `INVALID / INVALID_ENCODING`
/// (W4-AUD-015).
///
/// # Safety
/// `handle`, `input`, and `out_result` must be valid pointers with matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_evaluate_retention(
    handle: *const CrClient,
    input: *const CrRetentionInput,
    out_result: *mut CrRetentionResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { init_retention_result(out) };

        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let inp = match unsafe { checked_in_struct_ptr(input) } {
            Ok(v) => v,
            Err(code) => return code,
        };

        // Read `has_read_at` via raw pointer before touching `read_at` (so an uninitialized
        // `read_at` when `has_read_at == 0` never triggers UB) and strictly reject bytes > 1.
        // SAFETY: `inp` is non-NULL, aligned, and validated `struct_size == size_of::<CrRetentionInput>()`.
        let raw_has_read_at = unsafe { ptr::addr_of!((*inp).has_read_at).read() };
        let has_read_at = match raw_has_read_at {
            0 => false,
            1 => true,
            _ => return SdkErrorCode::InvalidEncoding.numeric_code(),
        };
        // SAFETY: `inp` validated by `checked_in_struct_ptr`; `read_at` is only read when `has_read_at == true`.
        let (
            record_class_view,
            requested_action_view,
            policy_mode,
            policy_ttl,
            sent_at,
            read_at,
            now,
        ) = unsafe {
            (
                ptr::addr_of!((*inp).record_class).read(),
                ptr::addr_of!((*inp).requested_action).read(),
                ptr::addr_of!((*inp).policy_mode).read(),
                ptr::addr_of!((*inp).policy_ttl).read(),
                ptr::addr_of!((*inp).sent_at).read(),
                if has_read_at {
                    Some(ptr::addr_of!((*inp).read_at).read())
                } else {
                    None
                },
                ptr::addr_of!((*inp).now).read(),
            )
        };

        let mut remaining_bytes = client.max_input_bytes();
        let record_class_str = match read_cr_str_budget(record_class_view, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let action_str = match read_cr_str_budget(requested_action_view, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };

        let invalid_enc = RetentionResult {
            status: VerifierStatus::Invalid,
            reason: Some(SdkErrorCode::InvalidEncoding),
            state: None,
            mock: true,
        };

        let Some(record_class) = RecordClass::from_label(&record_class_str) else {
            // SAFETY: `out` validated by `checked_out_struct_ptr`.
            unsafe { write_retention_result(out, &invalid_enc) };
            return CR_OK;
        };
        let Some(requested_action) = RetentionAction::from_label(&action_str) else {
            // SAFETY: `out` validated by `checked_out_struct_ptr`.
            unsafe { write_retention_result(out, &invalid_enc) };
            return CR_OK;
        };
        let policy = match policy_mode {
            CR_EXPIRY_NO_EXPIRY => {
                if policy_ttl != 0 {
                    // SAFETY: `out` validated by `checked_out_struct_ptr`.
                    unsafe { write_retention_result(out, &invalid_enc) };
                    return CR_OK;
                }
                ExpiryPolicy::NoExpiry
            }
            CR_EXPIRY_AFTER_SEND => ExpiryPolicy::AfterSend { ttl: policy_ttl },
            CR_EXPIRY_AFTER_READ => ExpiryPolicy::AfterRead { ttl: policy_ttl },
            _ => {
                // SAFETY: `out` validated by `checked_out_struct_ptr`.
                unsafe { write_retention_result(out, &invalid_enc) };
                return CR_OK;
            }
        };

        let sdk_input = RetentionInput {
            record_class,
            policy,
            sent_at,
            read_at,
            now,
            requested_action,
        };
        match evaluate_retention(client, &sdk_input) {
            Ok(res) => {
                // Non-overclaim defense-in-depth: retention evaluation never emits CR_STATUS_VALID.
                if matches!(res.status, VerifierStatus::Valid) {
                    return CR_ERR_INTERNAL_PANIC;
                }
                // SAFETY: `out` validated by `checked_out_struct_ptr`.
                unsafe { write_retention_result(out, &res) };
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Evaluate candidate diversity metrics (`P11-diversity-confidence`, PROVISIONAL).
///
/// All string bytes (identifiers and provenance labels) count toward `max_input_bytes`, and the
/// row count is bounded by `max_list_length`. An unknown provenance label yields
/// `INVALID / INVALID_ENCODING`. Never emits `CR_STATUS_VALID`.
///
/// # Safety
/// `handle`, `input`, and `out_result` must be valid pointers with matching `struct_size`, and
/// `input->contributions` must hold `contributions_count` rows.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_evaluate_diversity(
    handle: *const CrClient,
    input: *const CrDiversityInput,
    out_result: *mut CrDiversityResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { write_diversity_result(out, None) };

        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let inp = match unsafe { checked_struct_ref(input) } {
            Ok(v) => v,
            Err(code) => return code,
        };

        let mut remaining_bytes = client.max_input_bytes();
        // Every row costs at least one budget byte: bound the count before allocating.
        if inp.contributions_count > remaining_bytes {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: Validates pointer, alignment, count bound, and each element's `struct_size`.
        let rows = match unsafe {
            checked_struct_array(
                inp.contributions,
                inp.contributions_count,
                client.max_list_length(),
            )
        } {
            Ok(v) => v,
            Err(code) => return code,
        };

        let mut contributions = Vec::with_capacity(rows.len());
        let mut unknown_provenance = false;
        for row in rows {
            let counterparty_id =
                match read_cr_str_budget(row.counterparty_id, &mut remaining_bytes) {
                    Ok(s) => s,
                    Err(code) => return code,
                };
            let label = match read_cr_str_budget(row.provenance, &mut remaining_bytes) {
                Ok(s) => s,
                Err(code) => return code,
            };
            match Provenance::from_label(&label) {
                Some(provenance) => contributions.push(DiversityContribution {
                    counterparty_id,
                    rating: row.rating,
                    provenance,
                }),
                None => unknown_provenance = true,
            }
        }
        if unknown_provenance {
            let invalid_enc = DiversityResult {
                status: VerifierStatus::Invalid,
                reason: Some(SdkErrorCode::InvalidEncoding),
                unique_counterparties: 0,
                repeat_counterparties: 0,
                saturated_depth: 0,
                total_ratings: 0,
                mock: true,
            };
            // SAFETY: `out` validated by `checked_out_struct_ptr`.
            unsafe { write_diversity_result(out, Some(&invalid_enc)) };
            return CR_OK;
        }

        let policy = DiversityPolicy {
            min_unique_counterparties: inp.min_unique_counterparties,
            repeat_k: inp.repeat_k,
            min_repeat_counterparties: inp.min_repeat_counterparties,
            per_counterparty_cap: inp.per_counterparty_cap,
            min_saturated_depth: inp.min_saturated_depth,
            min_total_ratings: inp.min_total_ratings,
        };
        match evaluate_diversity(client, &contributions, &policy) {
            Ok(res) => {
                // Non-overclaim defense-in-depth: never emits CR_STATUS_VALID.
                if matches!(res.status, VerifierStatus::Valid) {
                    return CR_ERR_INTERNAL_PANIC;
                }
                // SAFETY: `out` validated by `checked_out_struct_ptr`.
                unsafe { write_diversity_result(out, Some(&res)) };
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Verify a cryptographic presentation (**BLOCKED BY D3 AND D4 — ALWAYS FAILS CLOSED**).
///
/// # Safety
/// `handle`, `policy`, `input`, and `out_result` must be valid pointers with matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_verify_presentation(
    handle: *const CrClient,
    policy: *const CrPolicy,
    input: *const CrPresentationInput,
    out_result: *mut CrVerificationResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // Initialize every output field via `addr_of_mut!` even on blocked/error paths (W4-AUD-004).
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { init_verification_result(out) };

        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        if let Err(code) = unsafe { checked_in_struct_ptr(input) } {
            return code;
        }
        // Never parse opaque presentation bytes before D3/D4; fail closed via SDK core.
        let dummy_req = PresentationInput {
            presentation: OpaqueBytes::from_bytes(Vec::new()),
            challenge: Vec::new(),
            audience: String::new(),
            snapshot: SnapshotRef {
                snapshot_id: String::new(),
                epoch: 0,
                policy_version: String::new(),
            },
            now_unix_seconds: 0,
        };
        match verify_presentation(client, pol, &dummy_req) {
            Ok(_) => SdkErrorCode::CapabilityUnavailable.numeric_code(),
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Validate a cryptographic credential (**BLOCKED BY D3 AND D4 — ALWAYS FAILS CLOSED**).
///
/// # Safety
/// `handle`, `input`, and `out_result` must be valid pointers with matching `struct_size`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_validate_credential(
    handle: *const CrClient,
    input: *const CrCredentialInput,
    out_result: *mut CrVerificationResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // Initialize every output field via `addr_of_mut!` even on blocked/error paths (W4-AUD-004).
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { init_verification_result(out) };

        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        if let Err(code) = unsafe { checked_in_struct_ptr(input) } {
            return code;
        }
        let dummy_req = CredentialInput {
            credential_bytes: OpaqueBytes::from_bytes(Vec::new()),
        };
        match validate_credential(client, &dummy_req) {
            Ok(_) => SdkErrorCode::CapabilityUnavailable.numeric_code(),
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Execute a single noncryptographic conformance fixture through the Rust core.
///
/// Pass `profile == NULL` or `""` to select the profile declared in `fixture_json`.
/// On success, `out_result->fixture_id` and `out_result->final_state` MUST be freed with
/// [`cr_free_buffer`].
///
/// # Safety
/// `handle` and `out_result` must be valid; `fixture_json` must point to `fixture_json_len`
/// readable bytes (or NULL if `fixture_json_len == 0`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_conformance_run(
    handle: *const CrClient,
    profile: *const c_char,
    fixture_json: *const u8,
    fixture_json_len: usize,
    out_result: *mut CrConformanceResult,
) -> i32 {
    ffi_guard(|| {
        // SAFETY: `checked_out_struct_ptr` validates pointers and `struct_size` without `&mut`.
        let out = match unsafe { checked_out_struct_ptr(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        // SAFETY: `out` validated by `checked_out_struct_ptr`.
        unsafe { init_conformance_result(out) };

        // SAFETY: Pointer and alignment checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };

        let mut profile_budget = client.max_input_bytes();
        let profile_str = if profile.is_null() {
            String::new()
        } else {
            match read_c_str_budget(profile, &mut profile_budget) {
                Ok(s) => s,
                Err(code) => return code,
            }
        };
        let bytes = match read_bytes(fixture_json, fixture_json_len, client.max_input_bytes()) {
            Ok(b) => b,
            Err(code) => return code,
        };
        match conformance_run_bytes(client, &profile_str, bytes) {
            Ok(res) => {
                // SAFETY: `out` validated by `checked_out_struct_ptr`.
                unsafe {
                    write_conformance_result(
                        out,
                        alloc_utf8_buffer(res.fixture_id),
                        res.status.numeric_code(),
                        res.reason.map_or(0, SdkErrorCode::numeric_code),
                        res.final_state.map_or_else(empty_buffer, alloc_utf8_buffer),
                    );
                }
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Map a numeric C ABI error code to its canonical static ASCII string (never NULL).
#[unsafe(no_mangle)]
pub extern "C" fn cr_error_code_str(code: i32) -> *const c_char {
    let s: &'static CStr = match code {
        CR_OK => c"OK",
        CR_ERR_BUFFER_TOO_SMALL => c"BUFFER_TOO_SMALL",
        CR_ERR_INTERNAL_PANIC => c"INTERNAL_PANIC",
        1 => c"INVALID_ENCODING",
        2 => c"INVALID_SIGNATURE",
        3 => c"INVALID_PROOF",
        4 => c"INVALID_ELIGIBILITY",
        5 => c"DUPLICATE_AUTHORIZATION",
        6 => c"AGGREGATE_MISMATCH",
        7 => c"INCOMPLETE_SNAPSHOT",
        8 => c"POLICY_MISMATCH",
        9 => c"AUDIENCE_MISMATCH",
        10 => c"EXPIRED_PRESENTATION",
        11 => c"REVOKED_CREDENTIAL",
        12 => c"UNSUPPORTED_VERSION",
        13 => c"UNSUPPORTED_SUITE",
        14 => c"UNSUPPORTED_CRITICAL_FIELD",
        15 => c"STALE_SNAPSHOT",
        16 => c"TRUST_DATA_UNAVAILABLE",
        17 => c"INVALID_TRANSITION",
        18 => c"NOT_YET_VALID",
        19 => c"REPLAYED_CHALLENGE",
        20 => c"INVALID_INPUT",
        21 => c"CAPABILITY_UNAVAILABLE",
        22 => c"AUTHORIZATION_ALREADY_CONSUMED",
        _ => c"UNKNOWN",
    };
    s.as_ptr()
}

/// Map a numeric C ABI error code to its CR-ENG-002 category string (never NULL).
#[unsafe(no_mangle)]
pub extern "C" fn cr_error_category(code: i32) -> *const c_char {
    let s: &'static CStr = match SdkErrorCode::from_numeric_code(code).map(SdkErrorCode::category) {
        Some(cipherrep_sdk::ErrorCategory::InvalidInput) => c"INVALID_INPUT",
        Some(cipherrep_sdk::ErrorCategory::Unsupported) => c"UNSUPPORTED",
        Some(cipherrep_sdk::ErrorCategory::Stale) => c"STALE",
        Some(cipherrep_sdk::ErrorCategory::Indeterminate) => c"INDETERMINATE",
        Some(cipherrep_sdk::ErrorCategory::Conflict) => c"CONFLICT",
        Some(cipherrep_sdk::ErrorCategory::CapabilityUnavailable) => c"CAPABILITY_UNAVAILABLE",
        None => c"UNKNOWN",
    };
    s.as_ptr()
}

/// Map a numeric C ABI status code (`CR_STATUS_*`) to its canonical label (never NULL).
#[unsafe(no_mangle)]
pub extern "C" fn cr_status_str(status: i32) -> *const c_char {
    let s: &'static CStr = match status {
        1 => c"VALID",
        2 => c"INVALID",
        3 => c"UNSUPPORTED",
        4 => c"STALE",
        5 => c"INDETERMINATE",
        6 => c"CONTINUE",
        _ => c"UNKNOWN",
    };
    s.as_ptr()
}

/// Release a library-allocated [`CrBuffer`]. NULL `data` is a safe no-op.
///
/// # Safety
/// `buf` must be either `{ NULL, 0 }` or an exact `CrBuffer` previously returned by
/// this library and not yet freed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cr_free_buffer(buf: CrBuffer) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if !buf.data.is_null()
            && let Some(alloc_len) = buf.len.checked_add(1)
        {
            // SAFETY: `alloc_utf8_buffer` allocated exactly `len + 1` bytes via `Box<[u8]>`.
            let _ = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(buf.data, alloc_len)) };
        }
    }));
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn make_client(max_input_bytes: i64, max_list_length: i64) -> *mut CrClient {
        let cfg = CrInitConfig {
            struct_size: size_of::<CrInitConfig>(),
            supported_major: 1,
            max_input_bytes,
            max_list_length,
            known_critical_fields: ptr::null(),
            known_critical_count: 0,
            capabilities: ptr::null(),
            capabilities_count: 0,
        };
        let mut handle: *mut CrClient = ptr::null_mut();
        // SAFETY: Valid local config and output slot.
        let rc = unsafe { cr_init(&cfg, &mut handle) };
        assert_eq!(rc, CR_OK);
        assert!(!handle.is_null());
        handle
    }

    #[test]
    fn error_code_and_category_tables_cover_all_22_codes() {
        for &code in SdkErrorCode::ALL {
            let num = code.numeric_code();
            // SAFETY: Static NUL-terminated C strings returned by library.
            let got_code = unsafe { CStr::from_ptr(cr_error_code_str(num)) }
                .to_str()
                .unwrap();
            // SAFETY: Static NUL-terminated C strings returned by library.
            let got_cat = unsafe { CStr::from_ptr(cr_error_category(num)) }
                .to_str()
                .unwrap();
            assert_eq!(got_code, code.as_str());
            assert_eq!(got_cat, code.category().as_str());
        }
    }

    #[test]
    fn check_labels_map_to_bits_and_unknown_labels_fail() {
        let labels = [
            "version_gate",
            "policy_binding",
            "freshness",
            "lifecycle",
            "mock_r0_arithmetic",
        ]
        .map(str::to_owned);
        assert_eq!(checks_mask(&labels), Ok(0x1f));
        assert_eq!(checks_mask(&[]), Ok(0));
        assert_eq!(
            checks_mask(&["later_gate".to_owned()]),
            Err(CR_ERR_INTERNAL_PANIC)
        );
    }

    #[test]
    fn abi_version_is_v0_0_1() {
        assert_eq!(cr_abi_version(), 0x0000_0001);
    }

    #[test]
    fn undersized_and_misaligned_structs_rejected_without_ub() {
        // Undersized allocation: only `size_of::<usize>()` bytes on stack, holding wrong struct_size.
        let undersized: usize = size_of::<usize>();
        let mut handle: *mut CrClient = ptr::null_mut();
        // SAFETY: `cr_init` reads only `struct_size` via `read_unaligned` before forming `&CrInitConfig`.
        let rc = unsafe { cr_init((&undersized as *const usize).cast(), &mut handle) };
        assert_eq!(rc, SdkErrorCode::InvalidInput.numeric_code());
        assert!(handle.is_null());

        // Misaligned pointer rejected before reading struct_size.
        let buf = [0_u8; 256];
        let misaligned = unsafe { buf.as_ptr().add(1) };
        let rc_align = unsafe { cr_init(misaligned.cast(), &mut handle) };
        assert_eq!(rc_align, SdkErrorCode::InvalidInput.numeric_code());
        assert!(handle.is_null());

        // checked_slice rejects misaligned pointers and byte length > isize::MAX.
        let misaligned_i64: *const i64 = misaligned.cast();
        assert_eq!(
            unsafe { checked_slice(misaligned_i64, 1) },
            Err(SdkErrorCode::InvalidInput.numeric_code())
        );
        let valid_i64 = 0_i64;
        assert_eq!(
            unsafe { checked_slice(&valid_i64, usize::MAX / 2) },
            Err(SdkErrorCode::InvalidInput.numeric_code())
        );
    }

    #[test]
    fn pre_limit_bounds_and_embedded_nul_policy_ids_fail_closed() {
        let client = make_client(64, 2);

        // Oversized policy_json_len rejected BEFORE reading/allocating bytes (even with dummy non-null ptr).
        let dummy = 0_u8;
        let mut pol: *mut CrPolicy = ptr::null_mut();
        let rc_big = unsafe { cr_policy_load(client, &dummy, 65, &mut pol) };
        assert_eq!(rc_big, SdkErrorCode::InvalidInput.numeric_code());
        assert!(pol.is_null());

        // Oversized critical_count and ratings_len rejected BEFORE reading/allocating slices.
        let mut vres = CrVerificationResult {
            struct_size: size_of::<CrVerificationResult>(),
            status: 0,
            reason: 0,
            mock: 0,
        };
        let dummy_cstr_ptr: *const c_char = c"a".as_ptr();
        let rc_crit = unsafe { cr_negotiate_version(client, 1, 0, &dummy_cstr_ptr, 3, &mut vres) };
        assert_eq!(rc_crit, SdkErrorCode::InvalidInput.numeric_code());

        // Load a valid policy with a larger limit client, test embedded NUL rejection and seen_count limit.
        unsafe { cr_handle_free(client) };
        let client2 = make_client(4096, 2);

        let nul_policy = br#"{"policy_id":"market-trade-v1\u0000spoofed","domain_id":"d","audience_id":"a","allowed_suites":["s"],"threshold":50,"minimum_count":1,"max_snapshot_age":10}"#;
        let rc_nul =
            unsafe { cr_policy_load(client2, nul_policy.as_ptr(), nul_policy.len(), &mut pol) };
        assert_eq!(rc_nul, SdkErrorCode::InvalidEncoding.numeric_code());
        assert!(pol.is_null());

        let good_policy = br#"{"policy_id":"p1","domain_id":"d","audience_id":"a","allowed_suites":["s"],"threshold":50,"minimum_count":1,"max_snapshot_age":10}"#;
        let rc_ok =
            unsafe { cr_policy_load(client2, good_policy.as_ptr(), good_policy.len(), &mut pol) };
        assert_eq!(rc_ok, CR_OK);

        // Oversized seen_count (> max_list_length = 2) rejected before allocating.
        let pres = CrFreshnessPresentation {
            struct_size: size_of::<CrFreshnessPresentation>(),
            issued_at: 100,
            expires_at: 200,
            snapshot_time: 150,
            challenge_id: c"c-new".as_ptr(),
        };
        let rc_seen =
            unsafe { cr_check_freshness(client2, pol, &pres, 150, &dummy_cstr_ptr, 3, &mut vres) };
        assert_eq!(rc_seen, SdkErrorCode::InvalidInput.numeric_code());

        // Oversized ratings_len (> max_list_length = 2) rejected before reading slice.
        let rating = 90_i64;
        let rc_rat = unsafe { cr_evaluate_policy(client2, pol, &rating, 3, &mut vres) };
        assert_eq!(rc_rat, SdkErrorCode::InvalidInput.numeric_code());

        unsafe {
            cr_policy_free(pol);
            cr_handle_free(client2);
        }
    }

    fn cr_str(bytes: &[u8]) -> CrStr {
        CrStr {
            data: bytes.as_ptr(),
            len: bytes.len(),
        }
    }

    fn make_client_with_critical(max_input_bytes: i64, max_list_length: i64) -> *mut CrClient {
        let known = [c"policy-id".as_ptr()];
        let cfg = CrInitConfig {
            struct_size: size_of::<CrInitConfig>(),
            supported_major: 1,
            max_input_bytes,
            max_list_length,
            known_critical_fields: known.as_ptr(),
            known_critical_count: known.len(),
            capabilities: ptr::null(),
            capabilities_count: 0,
        };
        let mut handle: *mut CrClient = ptr::null_mut();
        let rc = unsafe { cr_init(&cfg, &mut handle) };
        assert_eq!(rc, CR_OK);
        handle
    }

    #[test]
    fn evaluate_pipeline_stages_security_invariants_and_non_overclaim() {
        let client = make_client_with_critical(4096, 32);
        let policy_json = br#"{"policy_id":"market-trade-v1","domain_id":"marketplace.trade","audience_id":"verifier-1","allowed_suites":["suite-a"],"threshold":90,"minimum_count":2,"max_snapshot_age":100,"protocol_major":1}"#;
        let mut pol: *mut CrPolicy = ptr::null_mut();
        assert_eq!(
            unsafe { cr_policy_load(client, policy_json.as_ptr(), policy_json.len(), &mut pol) },
            CR_OK
        );

        let crits = [cr_str(b"policy-id")];
        let auth_events = [cr_str(b"issued"), cr_str(b"consumed")];
        let traces = [CrLifecycleTrace {
            struct_size: size_of::<CrLifecycleTrace>(),
            machine: cr_str(b"authorization"),
            events: auth_events.as_ptr(),
            events_count: auth_events.len(),
        }];
        let ratings = [90_i64, 95_i64];
        let seen = [cr_str(b"c-old")];

        let base_input = CrPipelineInput {
            struct_size: size_of::<CrPipelineInput>(),
            version_major: 1,
            version_minor: 0,
            critical_fields: crits.as_ptr(),
            critical_count: crits.len(),
            policy_id: cr_str(b"market-trade-v1"),
            domain_id: cr_str(b"marketplace.trade"),
            suite_id: cr_str(b"suite-a"),
            audience_id: cr_str(b"verifier-1"),
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: cr_str(b"c-new"),
            now: 1500,
            lifecycle_traces: traces.as_ptr(),
            lifecycle_traces_count: traces.len(),
            ratings: ratings.as_ptr(),
            ratings_len: ratings.len(),
        };

        let mut vres = CrVerificationResult {
            struct_size: size_of::<CrVerificationResult>(),
            status: 0,
            reason: 0,
            mock: 0,
        };

        // 1. All-pass yields CONTINUE (never VALID)
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    &base_input,
                    seen.as_ptr(),
                    seen.len(),
                    &mut vres,
                )
            },
            CR_OK
        );
        assert_eq!(vres.status, VerifierStatus::Continue.numeric_code());
        assert_ne!(vres.status, VerifierStatus::Valid.numeric_code());
        assert_eq!(vres.reason, 0);
        assert_eq!(vres.mock, 1);

        // 2. Embedded NUL in policy_id, challenge_id, and seen_challenges rejected with INVALID_ENCODING
        let mut nul_pol_in = CrPipelineInput {
            policy_id: cr_str(b"market-trade-v1\0spoofed"),
            ..base_input
        };
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    &nul_pol_in,
                    seen.as_ptr(),
                    seen.len(),
                    &mut vres,
                )
            },
            SdkErrorCode::InvalidEncoding.numeric_code()
        );
        assert_eq!(vres.status, 0);

        nul_pol_in.policy_id = cr_str(b"market-trade-v1");
        nul_pol_in.challenge_id = cr_str(b"c-old\0distinct");
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    &nul_pol_in,
                    seen.as_ptr(),
                    seen.len(),
                    &mut vres,
                )
            },
            SdkErrorCode::InvalidEncoding.numeric_code()
        );

        let nul_seen = [cr_str(b"c-old\0x")];
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    &base_input,
                    nul_seen.as_ptr(),
                    nul_seen.len(),
                    &mut vres,
                )
            },
            SdkErrorCode::InvalidEncoding.numeric_code()
        );

        // Invalid UTF-8 rejected with INVALID_ENCODING
        let bad_utf8_in = CrPipelineInput {
            audience_id: cr_str(&[0xff, 0xfe]),
            ..base_input
        };
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    &bad_utf8_in,
                    seen.as_ptr(),
                    seen.len(),
                    &mut vres,
                )
            },
            SdkErrorCode::InvalidEncoding.numeric_code()
        );

        // 3. Undersized struct_size & misaligned pointer rejected without UB (input, trace, output)
        let undersized: usize = size_of::<usize>();
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    (&undersized as *const usize).cast(),
                    seen.as_ptr(),
                    seen.len(),
                    &mut vres,
                )
            },
            SdkErrorCode::InvalidInput.numeric_code()
        );
        let bad_trace_in = CrPipelineInput {
            lifecycle_traces: (&undersized as *const usize).cast(),
            lifecycle_traces_count: 1,
            ..base_input
        };
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(
                    client,
                    pol,
                    &bad_trace_in,
                    seen.as_ptr(),
                    seen.len(),
                    &mut vres,
                )
            },
            SdkErrorCode::InvalidInput.numeric_code()
        );

        // 4. B15 undecided machine in trace fails closed with CAPABILITY_UNAVAILABLE
        let snap_events = [cr_str(b"committed")];
        let b15_trace = [CrLifecycleTrace {
            struct_size: size_of::<CrLifecycleTrace>(),
            machine: cr_str(b"snapshot"),
            events: snap_events.as_ptr(),
            events_count: snap_events.len(),
        }];
        let b15_in = CrPipelineInput {
            lifecycle_traces: b15_trace.as_ptr(),
            lifecycle_traces_count: 1,
            ..base_input
        };
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(client, pol, &b15_in, seen.as_ptr(), seen.len(), &mut vres)
            },
            SdkErrorCode::CapabilityUnavailable.numeric_code()
        );

        // 5. Pre-allocation max_input_bytes & max_list_length checks on tight client
        let tight = make_client_with_critical(128, 2);
        let dummy_byte = b'a';
        let over_str_in = CrPipelineInput {
            policy_id: CrStr {
                data: &dummy_byte,
                len: 129,
            },
            ..base_input
        };
        assert_eq!(
            unsafe { cr_evaluate_pipeline(tight, pol, &over_str_in, ptr::null(), 0, &mut vres) },
            SdkErrorCode::InvalidInput.numeric_code()
        );
        assert_eq!(
            unsafe { cr_evaluate_pipeline(tight, pol, &base_input, seen.as_ptr(), 3, &mut vres) },
            SdkErrorCode::InvalidInput.numeric_code()
        );
        let over_ratings_in = CrPipelineInput {
            ratings_len: 3,
            ..base_input
        };
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(tight, pol, &over_ratings_in, ptr::null(), 0, &mut vres)
            },
            SdkErrorCode::InvalidInput.numeric_code()
        );

        unsafe {
            cr_handle_free(tight);
            cr_policy_free(pol);
            cr_handle_free(client);
        }
    }

    #[test]
    fn evaluate_diversity_typed_gate_and_ffi_safety() {
        let client = make_client(256, 16);
        let row = |id: &'static [u8], prov: &'static [u8]| CrDiversityContribution {
            struct_size: size_of::<CrDiversityContribution>(),
            counterparty_id: cr_str(id),
            rating: 90,
            provenance: cr_str(prov),
        };
        let rows = [
            row(b"cp-a", b"native"),
            row(b"cp-a", b"native"),
            row(b"cp-b", b"native"),
        ];
        let input = |rows: *const CrDiversityContribution, count| CrDiversityInput {
            struct_size: size_of::<CrDiversityInput>(),
            contributions: rows,
            contributions_count: count,
            min_unique_counterparties: 2,
            repeat_k: 2,
            min_repeat_counterparties: 1,
            per_counterparty_cap: 1,
            min_saturated_depth: 2,
            min_total_ratings: 3,
        };
        let mut res = CrDiversityResult {
            struct_size: size_of::<CrDiversityResult>(),
            status: 0,
            reason: 0,
            unique_counterparties: 0,
            repeat_counterparties: 0,
            saturated_depth: 0,
            total_ratings: 0,
            mock: 0,
        };
        let ok = input(rows.as_ptr(), 3);
        assert_eq!(
            unsafe { cr_evaluate_diversity(client, &ok, &mut res) },
            CR_OK
        );
        assert_eq!(res.status, VerifierStatus::Continue.numeric_code());
        assert_eq!((res.reason, res.mock), (0, 1));
        assert_eq!(
            (
                res.unique_counterparties,
                res.repeat_counterparties,
                res.saturated_depth,
                res.total_ratings
            ),
            (2, 1, 2, 3)
        );

        // Unknown provenance fails closed as an encoding rejection.
        let bad = [row(b"cp-a", b"unknown")];
        assert_eq!(
            unsafe { cr_evaluate_diversity(client, &input(bad.as_ptr(), 1), &mut res) },
            CR_OK
        );
        assert_eq!(res.status, VerifierStatus::Invalid.numeric_code());
        assert_eq!(res.reason, SdkErrorCode::InvalidEncoding.numeric_code());
        assert_eq!(res.total_ratings, 0);

        // Hostile pointers, counts and struct sizes are rejected before dereference.
        let invalid = SdkErrorCode::InvalidInput.numeric_code();
        for hostile in [
            input(ptr::null(), 1),
            input(rows.as_ptr(), 17),
            input(rows.as_ptr(), usize::MAX),
        ] {
            assert_eq!(
                unsafe { cr_evaluate_diversity(client, &hostile, &mut res) },
                invalid
            );
        }
        let mut short = [row(b"cp-a", b"native")];
        short[0].struct_size = 8;
        assert_eq!(
            unsafe { cr_evaluate_diversity(client, &input(short.as_ptr(), 1), &mut res) },
            invalid
        );
        assert_eq!(
            unsafe { cr_evaluate_diversity(client, ptr::null(), &mut res) },
            invalid
        );
        unsafe { cr_handle_free(client) };
    }

    #[test]
    fn evaluate_retention_enforces_evidence_separation_and_ffi_safety() {
        let client = make_client(256, 16);
        let mut rres = CrRetentionResult {
            struct_size: size_of::<CrRetentionResult>(),
            status: 0,
            reason: 0,
            final_state: empty_buffer(),
            mock: 0,
        };

        // Conversational message AfterSend purge at boundary -> CONTINUE / "purged"
        let conv_purge = CrRetentionInput {
            struct_size: size_of::<CrRetentionInput>(),
            record_class: cr_str(b"conversational_message"),
            policy_mode: CR_EXPIRY_AFTER_SEND,
            policy_ttl: 60,
            sent_at: 1000,
            has_read_at: 0,
            read_at: 0,
            now: 1060,
            requested_action: cr_str(b"purge"),
        };
        assert_eq!(
            unsafe { cr_evaluate_retention(client, &conv_purge, &mut rres) },
            CR_OK
        );
        assert_eq!(rres.status, VerifierStatus::Continue.numeric_code());
        assert_eq!(rres.reason, 0);
        assert_eq!(rres.mock, 1);
        assert!(!rres.final_state.data.is_null());
        let state_str = unsafe {
            std::str::from_utf8(slice::from_raw_parts(
                rres.final_state.data,
                rres.final_state.len,
            ))
            .unwrap()
        };
        assert_eq!(state_str, "purged");
        unsafe { cr_free_buffer(rres.final_state) };

        // ReputationEvidence purge rejected with INVALID / POLICY_MISMATCH and NULL final_state
        let ev_purge = CrRetentionInput {
            struct_size: size_of::<CrRetentionInput>(),
            record_class: cr_str(b"reputation_evidence"),
            policy_mode: CR_EXPIRY_NO_EXPIRY,
            policy_ttl: 0,
            sent_at: 1000,
            has_read_at: 0,
            read_at: 0,
            now: 5000,
            requested_action: cr_str(b"purge"),
        };
        assert_eq!(
            unsafe { cr_evaluate_retention(client, &ev_purge, &mut rres) },
            CR_OK
        );
        assert_eq!(rres.status, VerifierStatus::Invalid.numeric_code());
        assert_eq!(rres.reason, SdkErrorCode::PolicyMismatch.numeric_code());
        assert!(rres.final_state.data.is_null());

        // Embedded NUL & invalid UTF-8 rejected with INVALID_ENCODING
        let nul_in = CrRetentionInput {
            record_class: cr_str(b"conversational_message\0x"),
            ..conv_purge
        };
        assert_eq!(
            unsafe { cr_evaluate_retention(client, &nul_in, &mut rres) },
            SdkErrorCode::InvalidEncoding.numeric_code()
        );
        assert!(rres.final_state.data.is_null());

        let bad_utf8 = CrRetentionInput {
            requested_action: cr_str(&[0xff]),
            ..conv_purge
        };
        assert_eq!(
            unsafe { cr_evaluate_retention(client, &bad_utf8, &mut rres) },
            SdkErrorCode::InvalidEncoding.numeric_code()
        );

        // Undersized struct_size & oversized input rejected without UB
        let undersized: usize = size_of::<usize>();
        assert_eq!(
            unsafe {
                cr_evaluate_retention(client, (&undersized as *const usize).cast(), &mut rres)
            },
            SdkErrorCode::InvalidInput.numeric_code()
        );
        let dummy_byte = b'x';
        let oversized = CrRetentionInput {
            record_class: CrStr {
                data: &dummy_byte,
                len: 257,
            },
            ..conv_purge
        };
        assert_eq!(
            unsafe { cr_evaluate_retention(client, &oversized, &mut rres) },
            SdkErrorCode::InvalidInput.numeric_code()
        );

        unsafe { cr_handle_free(client) };
    }

    #[test]
    fn w4_aud_004_poisoned_out_structs_and_foreign_bool_bytes_safe() {
        // 1. Poisoned MaybeUninit handle / policy / usize out-slots initialized cleanly via ptr::write
        let cfg = CrInitConfig {
            struct_size: size_of::<CrInitConfig>(),
            supported_major: 1,
            max_input_bytes: 4096,
            max_list_length: 32,
            known_critical_fields: ptr::null(),
            known_critical_count: 0,
            capabilities: ptr::null(),
            capabilities_count: 0,
        };
        let mut raw_client = std::mem::MaybeUninit::<*mut CrClient>::uninit();
        let client = unsafe {
            ptr::write_bytes(raw_client.as_mut_ptr(), 0xAA, 1);
            assert_eq!(cr_init(&cfg, raw_client.as_mut_ptr()), CR_OK);
            raw_client.assume_init()
        };
        assert!(!client.is_null());

        let policy_json = br#"{"policy_id":"p1","domain_id":"d","audience_id":"a","allowed_suites":["s"],"threshold":50,"minimum_count":1,"max_snapshot_age":10}"#;
        let mut raw_pol = std::mem::MaybeUninit::<*mut CrPolicy>::uninit();
        let pol = unsafe {
            ptr::write_bytes(raw_pol.as_mut_ptr(), 0xAA, 1);
            assert_eq!(
                cr_policy_load(
                    client,
                    policy_json.as_ptr(),
                    policy_json.len(),
                    raw_pol.as_mut_ptr()
                ),
                CR_OK
            );
            raw_pol.assume_init()
        };
        assert!(!pol.is_null());

        let mut raw_len = std::mem::MaybeUninit::<usize>::uninit();
        unsafe {
            ptr::write_bytes(raw_len.as_mut_ptr(), 0xAA, 1);
            assert_eq!(
                cr_policy_id(pol, ptr::null_mut(), 0, raw_len.as_mut_ptr()),
                CR_ERR_BUFFER_TOO_SMALL
            );
            assert_eq!(raw_len.assume_init(), 3);
        }

        // 2. Poisoned MaybeUninit<CrVerificationResult> on blocked ops (D3/D4) & live ops
        let p_in = CrPresentationInput {
            struct_size: size_of::<CrPresentationInput>(),
            presentation_bytes: ptr::null(),
            presentation_len: 0,
            challenge_bytes: ptr::null(),
            challenge_len: 0,
            audience: c"a".as_ptr(),
            snapshot_id: c"s".as_ptr(),
            snapshot_epoch: 1,
            snapshot_policy_version: c"v1".as_ptr(),
            now_unix_seconds: 1000,
        };
        let mut raw_pres = std::mem::MaybeUninit::<CrVerificationResult>::uninit();
        unsafe {
            ptr::write_bytes(raw_pres.as_mut_ptr(), 0xAA, 1);
            ptr::addr_of_mut!((*raw_pres.as_mut_ptr()).struct_size)
                .write(size_of::<CrVerificationResult>());
            let rc = cr_verify_presentation(client, pol, &p_in, raw_pres.as_mut_ptr());
            assert_eq!(rc, SdkErrorCode::CapabilityUnavailable.numeric_code());
            let out = raw_pres.assume_init();
            assert_eq!(out.status, 0);
            assert_eq!(out.reason, 0);
            assert_eq!(out.mock, 0);
        }

        let c_in = CrCredentialInput {
            struct_size: size_of::<CrCredentialInput>(),
            credential_bytes: ptr::null(),
            credential_len: 0,
        };
        let mut raw_cred = std::mem::MaybeUninit::<CrVerificationResult>::uninit();
        unsafe {
            ptr::write_bytes(raw_cred.as_mut_ptr(), 0xAA, 1);
            ptr::addr_of_mut!((*raw_cred.as_mut_ptr()).struct_size)
                .write(size_of::<CrVerificationResult>());
            let rc = cr_validate_credential(client, &c_in, raw_cred.as_mut_ptr());
            assert_eq!(rc, SdkErrorCode::CapabilityUnavailable.numeric_code());
            let out = raw_cred.assume_init();
            assert_eq!(out.status, 0);
            assert_eq!(out.reason, 0);
            assert_eq!(out.mock, 0);
        }

        // Poisoned CrVerificationResult on cr_negotiate_version
        let mut raw_ver = std::mem::MaybeUninit::<CrVerificationResult>::uninit();
        unsafe {
            ptr::write_bytes(raw_ver.as_mut_ptr(), 0xAA, 1);
            ptr::addr_of_mut!((*raw_ver.as_mut_ptr()).struct_size)
                .write(size_of::<CrVerificationResult>());
            assert_eq!(
                cr_negotiate_version(client, 1, 0, ptr::null(), 0, raw_ver.as_mut_ptr()),
                CR_OK
            );
            let out = raw_ver.assume_init();
            assert_eq!(out.status, VerifierStatus::Continue.numeric_code());
            assert_eq!(out.reason, 0);
            assert_eq!(out.mock, 1);
        }

        // 3. Poisoned CrLifecycleResult on cr_lifecycle_apply_event
        let lev = CrLifecycleEvent {
            struct_size: size_of::<CrLifecycleEvent>(),
            machine: c"authorization".as_ptr(),
            current_state: c"created".as_ptr(),
            event: c"issued".as_ptr(),
        };
        let mut raw_lc = std::mem::MaybeUninit::<CrLifecycleResult>::uninit();
        unsafe {
            ptr::write_bytes(raw_lc.as_mut_ptr(), 0xAA, 1);
            ptr::addr_of_mut!((*raw_lc.as_mut_ptr()).struct_size)
                .write(size_of::<CrLifecycleResult>());
            assert_eq!(
                cr_lifecycle_apply_event(client, &lev, raw_lc.as_mut_ptr()),
                CR_OK
            );
            let out = raw_lc.assume_init();
            assert!(!out.next_state.data.is_null());
            assert_eq!(out.idempotent_replay, 0);
            cr_free_buffer(out.next_state);
        }

        // 4. Poisoned CrRetentionResult + foreign non-boolean `has_read_at` bytes (2, 0xAA, 255)
        for bad_bool in [2_u8, 0xAA_u8, 255_u8] {
            let bad_in = CrRetentionInput {
                struct_size: size_of::<CrRetentionInput>(),
                record_class: cr_str(b"conversational_message"),
                policy_mode: CR_EXPIRY_AFTER_READ,
                policy_ttl: 30,
                sent_at: 1000,
                has_read_at: bad_bool,
                read_at: 1010,
                now: 1050,
                requested_action: cr_str(b"evaluate"),
            };
            let mut raw_ret = std::mem::MaybeUninit::<CrRetentionResult>::uninit();
            unsafe {
                ptr::write_bytes(raw_ret.as_mut_ptr(), 0xAA, 1);
                ptr::addr_of_mut!((*raw_ret.as_mut_ptr()).struct_size)
                    .write(size_of::<CrRetentionResult>());
                let rc = cr_evaluate_retention(client, &bad_in, raw_ret.as_mut_ptr());
                assert_eq!(
                    rc,
                    SdkErrorCode::InvalidEncoding.numeric_code(),
                    "has_read_at={bad_bool}"
                );
                let out = raw_ret.assume_init();
                assert_eq!(out.status, 0);
                assert_eq!(out.reason, 0);
                assert!(out.final_state.data.is_null());
                assert_eq!(out.mock, 0);
            }
        }

        // 5. Uninitialized `read_at` field when `has_read_at == 0` succeeds without reading `read_at`
        let mut uninit_ret_in = std::mem::MaybeUninit::<CrRetentionInput>::uninit();
        let mut raw_ret_ok = std::mem::MaybeUninit::<CrRetentionResult>::uninit();
        unsafe {
            let p = uninit_ret_in.as_mut_ptr();
            ptr::addr_of_mut!((*p).struct_size).write(size_of::<CrRetentionInput>());
            ptr::addr_of_mut!((*p).record_class).write(cr_str(b"conversational_message"));
            ptr::addr_of_mut!((*p).policy_mode).write(CR_EXPIRY_AFTER_READ);
            ptr::addr_of_mut!((*p).policy_ttl).write(30);
            ptr::addr_of_mut!((*p).sent_at).write(1000);
            ptr::addr_of_mut!((*p).has_read_at).write(0);
            // Deliberately leave `read_at` uninitialized!
            ptr::addr_of_mut!((*p).now).write(5000);
            ptr::addr_of_mut!((*p).requested_action).write(cr_str(b"evaluate"));

            ptr::write_bytes(raw_ret_ok.as_mut_ptr(), 0xAA, 1);
            ptr::addr_of_mut!((*raw_ret_ok.as_mut_ptr()).struct_size)
                .write(size_of::<CrRetentionResult>());
            assert_eq!(
                cr_evaluate_retention(client, uninit_ret_in.as_ptr(), raw_ret_ok.as_mut_ptr()),
                CR_OK
            );
            let out = raw_ret_ok.assume_init();
            assert_eq!(out.status, VerifierStatus::Continue.numeric_code());
            assert_eq!(out.mock, 1);
            assert!(!out.final_state.data.is_null());
            cr_free_buffer(out.final_state);
        }

        // 6. Poisoned CrConformanceResult on cr_conformance_run
        let fx = br#"{"fixture_id":"poison-check","profile":"P05-lifecycle","input":{"machine":"authorization","events":["issued"]}}"#;
        let mut raw_conf = std::mem::MaybeUninit::<CrConformanceResult>::uninit();
        unsafe {
            ptr::write_bytes(raw_conf.as_mut_ptr(), 0xAA, 1);
            ptr::addr_of_mut!((*raw_conf.as_mut_ptr()).struct_size)
                .write(size_of::<CrConformanceResult>());
            assert_eq!(
                cr_conformance_run(
                    client,
                    c"P05-lifecycle".as_ptr(),
                    fx.as_ptr(),
                    fx.len(),
                    raw_conf.as_mut_ptr()
                ),
                CR_OK
            );
            let out = raw_conf.assume_init();
            assert_eq!(out.status, VerifierStatus::Continue.numeric_code());
            assert_eq!(out.reason, 0);
            assert!(!out.fixture_id.data.is_null());
            assert!(!out.final_state.data.is_null());
            cr_free_buffer(out.fixture_id);
            cr_free_buffer(out.final_state);
        }

        unsafe {
            cr_policy_free(pol);
            cr_handle_free(client);
        }
    }

    #[test]
    fn w4_aud_005_quadratic_empty_events_and_cr_init_budget_rejected() {
        // 1. Default-scale quadratic empty CrStr attack: 10_000 traces x 10_000 empty events
        //    must fail closed with INVALID_INPUT without allocating 2.4 GiB of String headers.
        let max_list = 10_000_usize;
        let client = make_client(1024 * 1024, max_list as i64);
        let policy_json = br#"{"policy_id":"market-trade-v1","domain_id":"marketplace.trade","audience_id":"verifier-1","allowed_suites":["suite-a"],"threshold":90,"minimum_count":1,"max_snapshot_age":100,"protocol_major":1}"#;
        let mut pol: *mut CrPolicy = ptr::null_mut();
        assert_eq!(
            unsafe { cr_policy_load(client, policy_json.as_ptr(), policy_json.len(), &mut pol) },
            CR_OK
        );

        let empty_events = vec![
            CrStr {
                data: ptr::null(),
                len: 0,
            };
            max_list
        ];
        let traces: Vec<CrLifecycleTrace> = (0..max_list)
            .map(|_| CrLifecycleTrace {
                struct_size: size_of::<CrLifecycleTrace>(),
                machine: cr_str(b"authorization"),
                events: empty_events.as_ptr(),
                events_count: empty_events.len(),
            })
            .collect();
        let ratings = [95_i64];
        let base_quad = CrPipelineInput {
            struct_size: size_of::<CrPipelineInput>(),
            version_major: 1,
            version_minor: 0,
            critical_fields: ptr::null(),
            critical_count: 0,
            policy_id: cr_str(b"market-trade-v1"),
            domain_id: cr_str(b"marketplace.trade"),
            suite_id: cr_str(b"suite-a"),
            audience_id: cr_str(b"verifier-1"),
            issued_at: 1000,
            expires_at: 2000,
            snapshot_time: 1450,
            challenge_id: cr_str(b"c-new"),
            now: 1500,
            lifecycle_traces: traces.as_ptr(),
            lifecycle_traces_count: traces.len(),
            ratings: ratings.as_ptr(),
            ratings_len: ratings.len(),
        };
        let mut vres = CrVerificationResult {
            struct_size: size_of::<CrVerificationResult>(),
            status: 0,
            reason: 0,
            mock: 0,
        };
        let rc =
            unsafe { cr_evaluate_pipeline(client, pol, &base_quad, ptr::null(), 0, &mut vres) };
        assert_eq!(rc, SdkErrorCode::InvalidInput.numeric_code());

        // 2. Non-zero per-element cost: 100 empty CrStr events exceed tight max_input_bytes = 96
        //    even though count <= max_list_length (256) and byte length sum is 0.
        let tight = make_client(96, 256);
        let one_trace = [CrLifecycleTrace {
            struct_size: size_of::<CrLifecycleTrace>(),
            machine: cr_str(b"authorization"),
            events: empty_events.as_ptr(),
            events_count: 100,
        }];
        let tight_in = CrPipelineInput {
            lifecycle_traces: one_trace.as_ptr(),
            lifecycle_traces_count: one_trace.len(),
            ..base_quad
        };
        assert_eq!(
            unsafe { cr_evaluate_pipeline(tight, pol, &tight_in, ptr::null(), 0, &mut vres) },
            SdkErrorCode::InvalidInput.numeric_code()
        );

        // 3. checked_struct_array validates EVERY element's struct_size (not just element 0).
        let mixed_traces = [
            CrLifecycleTrace {
                struct_size: size_of::<CrLifecycleTrace>(),
                machine: cr_str(b"authorization"),
                events: ptr::null(),
                events_count: 0,
            },
            CrLifecycleTrace {
                struct_size: 1,
                machine: cr_str(b"authorization"),
                events: ptr::null(),
                events_count: 0,
            },
        ];
        let bad_second_trace_in = CrPipelineInput {
            lifecycle_traces: mixed_traces.as_ptr(),
            lifecycle_traces_count: mixed_traces.len(),
            ..base_quad
        };
        assert_eq!(
            unsafe {
                cr_evaluate_pipeline(client, pol, &bad_second_trace_in, ptr::null(), 0, &mut vres)
            },
            SdkErrorCode::InvalidInput.numeric_code()
        );

        // 4. cr_init enforces max_input_bytes on known_critical_fields and capabilities, AND
        //    validates scalar config fields BEFORE touching string arrays.
        let long_field = c"this-field-exceeds-eight-bytes";
        let known = [long_field.as_ptr()];
        let over_cfg = CrInitConfig {
            struct_size: size_of::<CrInitConfig>(),
            supported_major: 1,
            max_input_bytes: 8,
            max_list_length: 16,
            known_critical_fields: known.as_ptr(),
            known_critical_count: known.len(),
            capabilities: ptr::null(),
            capabilities_count: 0,
        };
        let mut over_handle: *mut CrClient = ptr::null_mut();
        assert_eq!(
            unsafe { cr_init(&over_cfg, &mut over_handle) },
            SdkErrorCode::InvalidInput.numeric_code()
        );
        assert!(over_handle.is_null());

        let bad_major_cfg = CrInitConfig {
            struct_size: size_of::<CrInitConfig>(),
            supported_major: -1,
            max_input_bytes: 1024,
            max_list_length: 16,
            // Invalid UTF-8 would return INVALID_ENCODING if read before `supported_major` validation.
            known_critical_fields: [c"\xff".as_ptr()].as_ptr(),
            known_critical_count: 1,
            capabilities: ptr::null(),
            capabilities_count: 0,
        };
        assert_eq!(
            unsafe { cr_init(&bad_major_cfg, &mut over_handle) },
            SdkErrorCode::InvalidInput.numeric_code()
        );
        assert!(over_handle.is_null());

        unsafe {
            cr_handle_free(tight);
            cr_policy_free(pol);
            cr_handle_free(client);
        }
    }

    #[test]
    fn w4_aud_015_retention_no_expiry_rejects_nonzero_ttl() {
        let client = make_client(256, 16);
        let mut rres = CrRetentionResult {
            struct_size: size_of::<CrRetentionResult>(),
            status: 0,
            reason: 0,
            final_state: empty_buffer(),
            mock: 0,
        };
        for bad_ttl in [60_i64, -1_i64, cipherrep_sdk::MAX_SAFE_INT + 1] {
            let inp = CrRetentionInput {
                struct_size: size_of::<CrRetentionInput>(),
                record_class: cr_str(b"conversational_message"),
                policy_mode: CR_EXPIRY_NO_EXPIRY,
                policy_ttl: bad_ttl,
                sent_at: 1000,
                has_read_at: 0,
                read_at: 0,
                now: 1500,
                requested_action: cr_str(b"evaluate"),
            };
            assert_eq!(
                unsafe { cr_evaluate_retention(client, &inp, &mut rres) },
                CR_OK
            );
            assert_eq!(
                rres.status,
                VerifierStatus::Invalid.numeric_code(),
                "ttl={bad_ttl}"
            );
            assert_eq!(
                rres.reason,
                SdkErrorCode::InvalidEncoding.numeric_code(),
                "ttl={bad_ttl}"
            );
            assert!(rres.final_state.data.is_null());
        }
        unsafe { cr_handle_free(client) };
    }
}
