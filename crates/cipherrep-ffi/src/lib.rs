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
    ClientConfig, ClientHandle, CredentialInput, ExpiryPolicy, FreshnessPresentation,
    LifecycleEventInput, LifecycleMachine, OpaqueBytes, PipelineInput, PipelineLifecycleTrace,
    PolicyHandle, PresentationInput, PresentedBindingInput, RecordClass, ResourceLimits,
    RetentionAction, RetentionInput, RetentionResult, SdkErrorCode, SliceReplayStore, SnapshotRef,
    VerificationResult, VerifierStatus, VersionClaim, check_freshness, check_policy_binding,
    conformance_run_bytes, evaluate_pipeline, evaluate_policy, evaluate_retention, init,
    is_safe_int, lifecycle_apply_event, load_policy, negotiate_version, validate_credential,
    verify_presentation,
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
    /// True when produced by noncryptographic mock evaluation.
    pub mock: bool,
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
    /// Always `false` in v0.
    pub idempotent_replay: bool,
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
    /// Expiry TTL in ticks (used when `policy_mode` is `AFTER_SEND` or `AFTER_READ`).
    pub policy_ttl: i64,
    /// Tick when the record was sent or created.
    pub sent_at: i64,
    /// True when `read_at` is present.
    pub has_read_at: bool,
    /// Optional tick when a conversational message was read (used iff `has_read_at` is true).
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
    /// Always `true` in v0 (noncryptographic local retention model).
    pub mock: bool,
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
    CrPresentationInput,
    CrCredentialInput,
    CrConformanceResult,
);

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

unsafe fn checked_out_ptr<'a, T>(raw: *mut T) -> Result<&'a mut T, i32> {
    if raw.is_null() || !is_aligned_for(raw.cast_const()) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL, properly aligned for `T`, and caller guarantees writable storage.
    Ok(unsafe { &mut *raw })
}

unsafe fn checked_struct_ref<'a, T: SizedFfiStruct>(raw: *const T) -> Result<&'a T, i32> {
    if raw.is_null() || !is_aligned_for(raw) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL and aligned; reading `struct_size` via `read_unaligned` does
    // not create `&T` prior to verifying `struct_size == size_of::<T>()`.
    let declared_size = unsafe { T::read_struct_size(raw) };
    if declared_size != size_of::<T>() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL, properly aligned for `T`, and declared `size_of::<T>()` bytes.
    Ok(unsafe { &*raw })
}

unsafe fn checked_struct_mut<'a, T: SizedFfiStruct>(raw: *mut T) -> Result<&'a mut T, i32> {
    if raw.is_null() || !is_aligned_for(raw.cast_const()) {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL and aligned; reading `struct_size` via `read_unaligned` does
    // not create `&mut T` prior to verifying `struct_size == size_of::<T>()`.
    let declared_size = unsafe { T::read_struct_size(raw.cast_const()) };
    if declared_size != size_of::<T>() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `raw` is non-NULL, properly aligned for `T`, writable, and declared `size_of::<T>()`.
    Ok(unsafe { &mut *raw })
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
    // Validate element 0 via `read_unaligned` before allocating the Vec.
    // SAFETY: `raw` is non-NULL and aligned; `checked_struct_ref` checks `struct_size` first.
    let first = unsafe { checked_struct_ref(raw)? };
    let mut out = Vec::with_capacity(count);
    out.push(first);
    for idx in 1..count {
        // SAFETY: `count * size_of::<T>() <= isize::MAX`; `checked_struct_ref` checks `struct_size`.
        let elem = unsafe { checked_struct_ref(raw.add(idx))? };
        out.push(elem);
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

fn read_c_str(ptr: *const c_char) -> Result<String, i32> {
    if ptr.is_null() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: Caller passed a non-NULL NUL-terminated C string pointer for the call duration.
    let cstr = unsafe { CStr::from_ptr(ptr) };
    cstr.to_str()
        .map(str::to_owned)
        .map_err(|_| SdkErrorCode::InvalidEncoding.numeric_code())
}

fn read_c_str_array(
    arr: *const *const c_char,
    count: usize,
    max_count: usize,
) -> Result<Vec<String>, i32> {
    if count > max_count {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `checked_slice` validates non-NULL, alignment, and `isize::MAX` byte-length bound.
    let ptrs = unsafe { checked_slice(arr, count)? };
    let mut out = Vec::with_capacity(count);
    for &p in ptrs {
        out.push(read_c_str(p)?);
    }
    Ok(out)
}

fn read_cr_str_budget(view: CrStr, remaining_bytes: &mut usize) -> Result<String, i32> {
    if view.len > *remaining_bytes {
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
    *remaining_bytes -= view.len;
    Ok(text.to_owned())
}

fn read_cr_str_array_budget(
    arr: *const CrStr,
    count: usize,
    max_count: usize,
    remaining_bytes: &mut usize,
) -> Result<Vec<String>, i32> {
    if count > max_count {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: `checked_slice` validates non-NULL (for count > 0), alignment, and `isize::MAX`.
    let views = unsafe { checked_slice(arr, count)? };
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

fn write_verification_result(out: &mut CrVerificationResult, res: &VerificationResult) {
    out.status = res.status.numeric_code();
    out.reason = res.reason.map_or(0, SdkErrorCode::numeric_code);
    out.mock = res.mock;
}

fn write_retention_result(out: &mut CrRetentionResult, res: &RetentionResult) {
    out.status = res.status.numeric_code();
    out.reason = res.reason.map_or(0, SdkErrorCode::numeric_code);
    out.final_state = res
        .state
        .map_or_else(empty_buffer, |s| alloc_utf8_buffer(s.as_str().to_owned()));
    out.mock = res.mock;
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
        // SAFETY: `checked_out_ptr` validates non-NULL and alignment.
        let out_slot = match unsafe { checked_out_ptr(out_handle) } {
            Ok(slot) => slot,
            Err(code) => return code,
        };
        *out_slot = ptr::null_mut();

        // SAFETY: `checked_struct_ref` validates non-NULL, alignment, and `struct_size`.
        let cfg = match unsafe { checked_struct_ref(config) } {
            Ok(c) => c,
            Err(code) => return code,
        };
        if !is_safe_int(cfg.max_list_length) || cfg.max_list_length < 0 {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        let Ok(max_list_length) = usize::try_from(cfg.max_list_length) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let known_critical_fields = match read_c_str_array(
            cfg.known_critical_fields,
            cfg.known_critical_count,
            max_list_length,
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let capabilities =
            match read_c_str_array(cfg.capabilities, cfg.capabilities_count, max_list_length) {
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
                *out_slot = Box::into_raw(boxed);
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
        // SAFETY: `checked_out_ptr` validates non-NULL and alignment.
        let out_slot = match unsafe { checked_out_ptr(out_policy) } {
            Ok(slot) => slot,
            Err(code) => return code,
        };
        *out_slot = ptr::null_mut();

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
                *out_slot = Box::into_raw(boxed);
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
    ffi_guard(|| {
        // SAFETY: `checked_handle_ref` and `checked_out_ptr` validate non-NULL and alignment.
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        let len_slot = match unsafe { checked_out_ptr(out_len) } {
            Ok(slot) => slot,
            Err(code) => return code,
        };
        let id_bytes = pol.policy_id().as_bytes();
        if id_bytes.contains(&0) {
            return SdkErrorCode::InvalidEncoding.numeric_code();
        }
        let Some(required) = id_bytes.len().checked_add(1) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        if required > isize::MAX as usize {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        if out_buf.is_null() || out_cap < required {
            *len_slot = required;
            return CR_ERR_BUFFER_TOO_SMALL;
        }
        // SAFETY: `out_buf` is non-NULL and has capacity >= `id_bytes.len() + 1` bytes.
        unsafe {
            ptr::copy_nonoverlapping(id_bytes.as_ptr(), out_buf.cast::<u8>(), id_bytes.len());
            *out_buf.add(id_bytes.len()) = 0;
        }
        *len_slot = id_bytes.len();
        CR_OK
    })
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
    ffi_guard(|| {
        // SAFETY: `checked_handle_ref` and `checked_struct_mut` validate pointers and `struct_size`.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let crits =
            match read_c_str_array(critical_fields, critical_count, client.max_list_length()) {
                Ok(v) => v,
                Err(code) => return code,
            };
        let refs: Vec<&str> = crits.iter().map(String::as_str).collect();
        match negotiate_version(client, major, minor, &refs) {
            Ok(res) => {
                write_verification_result(out, &res);
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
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
    ffi_guard(|| {
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        if ratings_len > client.max_list_length() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `checked_slice` validates non-NULL, alignment, and `isize::MAX` byte-length bound.
        let ratings_slice = match unsafe { checked_slice(ratings, ratings_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };
        match evaluate_policy(client, pol, ratings_slice) {
            Ok(res) => {
                write_verification_result(out, &res);
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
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
    ffi_guard(|| {
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        let p = match unsafe { checked_struct_ref(presented) } {
            Ok(v) => v,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let (Ok(policy_id), Ok(domain_id), Ok(suite_id), Ok(audience_id)) = (
            read_c_str(p.policy_id),
            read_c_str(p.domain_id),
            read_c_str(p.suite_id),
            read_c_str(p.audience_id),
        ) else {
            let res = VerificationResult {
                status: VerifierStatus::Invalid,
                reason: Some(SdkErrorCode::InvalidEncoding),
                policy_id: None,
                checks_passed: Vec::new(),
                mock: true,
            };
            write_verification_result(out, &res);
            return CR_OK;
        };
        let input = PresentedBindingInput {
            policy_id,
            domain_id,
            suite_id,
            audience_id,
        };
        match check_policy_binding(client, pol, &input) {
            Ok(res) => {
                write_verification_result(out, &res);
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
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
    ffi_guard(|| {
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        let p = match unsafe { checked_struct_ref(presentation) } {
            Ok(v) => v,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        let seen = match read_c_str_array(seen_challenges, seen_count, client.max_list_length()) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let seen_refs: Vec<&str> = seen.iter().map(String::as_str).collect();
        let challenge_id = read_c_str(p.challenge_id).unwrap_or_default();
        let pres = FreshnessPresentation {
            issued_at: p.issued_at,
            expires_at: p.expires_at,
            snapshot_time: p.snapshot_time,
            challenge_id,
        };
        let store = SliceReplayStore(&seen_refs);
        match check_freshness(client, pol, &pres, now, &store) {
            Ok(res) => {
                write_verification_result(out, &res);
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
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
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let ev = match unsafe { checked_struct_ref(event) } {
            Ok(e) => e,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        out.next_state = empty_buffer();
        out.idempotent_replay = false;

        let machine_str = match read_c_str(ev.machine) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let Some(machine) = LifecycleMachine::from_label(&machine_str) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        let current_state = match read_c_str(ev.current_state) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let event_str = match read_c_str(ev.event) {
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
                out.next_state = alloc_utf8_buffer(res.next_state);
                out.idempotent_replay = res.idempotent_replay;
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Evaluate the full P10 noncryptographic verification pipeline against a loaded [`CrPolicy`]
/// and caller-supplied `seen_challenges`.
///
/// Enforces pre-allocation `max_input_bytes` and `max_list_length` limits, rejects embedded
/// NUL bytes and invalid UTF-8 with `CR_ERR_INVALID_ENCODING`, validates `struct_size` on all
/// versioned structs before dereferencing, and NEVER returns `CR_STATUS_VALID` (all-pass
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
    ffi_guard(|| {
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        out.status = 0;
        out.reason = 0;
        out.mock = true;

        let inp = match unsafe { checked_struct_ref(input) } {
            Ok(v) => v,
            Err(code) => return code,
        };

        let max_list = client.max_list_length();
        let mut remaining_bytes = client.max_input_bytes();

        if seen_count > max_list
            || inp.critical_count > max_list
            || inp.lifecycle_traces_count > max_list
            || inp.ratings_len > max_list
        {
            return SdkErrorCode::InvalidInput.numeric_code();
        }

        let critical_fields = match read_cr_str_array_budget(
            inp.critical_fields,
            inp.critical_count,
            max_list,
            &mut remaining_bytes,
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let policy_id = match read_cr_str_budget(inp.policy_id, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let domain_id = match read_cr_str_budget(inp.domain_id, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let suite_id = match read_cr_str_budget(inp.suite_id, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let audience_id = match read_cr_str_budget(inp.audience_id, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let challenge_id = match read_cr_str_budget(inp.challenge_id, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let seen = match read_cr_str_array_budget(
            seen_challenges,
            seen_count,
            max_list,
            &mut remaining_bytes,
        ) {
            Ok(v) => v,
            Err(code) => return code,
        };

        // SAFETY: `checked_struct_array` checks count <= max_list, alignment, bounds, and `struct_size`.
        let trace_refs = match unsafe {
            checked_struct_array(inp.lifecycle_traces, inp.lifecycle_traces_count, max_list)
        } {
            Ok(v) => v,
            Err(code) => return code,
        };
        let mut lifecycle_traces = Vec::with_capacity(trace_refs.len());
        let mut unknown_machine = false;
        for trace in trace_refs {
            let machine_str = match read_cr_str_budget(trace.machine, &mut remaining_bytes) {
                Ok(s) => s,
                Err(code) => return code,
            };
            let events = match read_cr_str_array_budget(
                trace.events,
                trace.events_count,
                max_list,
                &mut remaining_bytes,
            ) {
                Ok(v) => v,
                Err(code) => return code,
            };
            if let Some(machine) = LifecycleMachine::from_label(&machine_str) {
                lifecycle_traces.push(PipelineLifecycleTrace { machine, events });
            } else {
                unknown_machine = true;
            }
        }

        // SAFETY: `checked_slice` validates non-NULL (for len > 0), alignment, and `isize::MAX`.
        let ratings_slice = match unsafe { checked_slice(inp.ratings, inp.ratings_len) } {
            Ok(s) => s,
            Err(code) => return code,
        };

        if unknown_machine || seen.iter().any(String::is_empty) {
            let res = VerificationResult {
                status: VerifierStatus::Invalid,
                reason: Some(SdkErrorCode::InvalidEncoding),
                policy_id: Some(pol.policy_id().to_owned()),
                checks_passed: Vec::new(),
                mock: true,
            };
            write_verification_result(out, &res);
            return CR_OK;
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
                    return CR_ERR_INTERNAL_PANIC;
                }
                write_verification_result(out, &res);
                CR_OK
            }
            Err(err) => err.code().numeric_code(),
        }
    })
}

/// Evaluate CR-COM-001 message expiry and evidence retention rules (`CR-COM-retention`).
///
/// On success, `out_result->final_state` is library-allocated (or `{ NULL, 0 }` when absent)
/// and MUST be released via [`cr_free_buffer`]. Never emits `CR_STATUS_VALID`.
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
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        out.status = 0;
        out.reason = 0;
        out.final_state = empty_buffer();
        out.mock = true;

        let inp = match unsafe { checked_struct_ref(input) } {
            Ok(v) => v,
            Err(code) => return code,
        };

        let mut remaining_bytes = client.max_input_bytes();
        let record_class_str = match read_cr_str_budget(inp.record_class, &mut remaining_bytes) {
            Ok(s) => s,
            Err(code) => return code,
        };
        let action_str = match read_cr_str_budget(inp.requested_action, &mut remaining_bytes) {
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
            write_retention_result(out, &invalid_enc);
            return CR_OK;
        };
        let Some(requested_action) = RetentionAction::from_label(&action_str) else {
            write_retention_result(out, &invalid_enc);
            return CR_OK;
        };
        let policy = match inp.policy_mode {
            CR_EXPIRY_NO_EXPIRY => ExpiryPolicy::NoExpiry,
            CR_EXPIRY_AFTER_SEND => ExpiryPolicy::AfterSend {
                ttl: inp.policy_ttl,
            },
            CR_EXPIRY_AFTER_READ => ExpiryPolicy::AfterRead {
                ttl: inp.policy_ttl,
            },
            _ => {
                write_retention_result(out, &invalid_enc);
                return CR_OK;
            }
        };

        let sdk_input = RetentionInput {
            record_class,
            policy,
            sent_at: inp.sent_at,
            read_at: inp.has_read_at.then_some(inp.read_at),
            now: inp.now,
            requested_action,
        };
        match evaluate_retention(client, &sdk_input) {
            Ok(res) => {
                // Non-overclaim defense-in-depth: retention evaluation never emits CR_STATUS_VALID.
                if matches!(res.status, VerifierStatus::Valid) {
                    return CR_ERR_INTERNAL_PANIC;
                }
                write_retention_result(out, &res);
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
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let pol = match unsafe { checked_handle_ref(policy) } {
            Ok(p) => &p.inner,
            Err(code) => return code,
        };
        let inp = match unsafe { checked_struct_ref(input) } {
            Ok(v) => v,
            Err(code) => return code,
        };
        if let Err(code) = unsafe { checked_struct_mut(out_result) } {
            return code;
        }
        // Never parse opaque presentation bytes before D3/D4; fail closed via SDK core.
        let dummy_req = PresentationInput {
            presentation: OpaqueBytes::from_bytes(Vec::new()),
            challenge: Vec::new(),
            audience: String::new(),
            snapshot: SnapshotRef {
                snapshot_id: String::new(),
                epoch: inp.snapshot_epoch,
                policy_version: String::new(),
            },
            now_unix_seconds: inp.now_unix_seconds,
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
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        if let Err(code) = unsafe { checked_struct_ref(input) } {
            return code;
        }
        if let Err(code) = unsafe { checked_struct_mut(out_result) } {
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
        // SAFETY: Pointer, alignment, and `struct_size` checks precede dereference.
        let client = match unsafe { checked_handle_ref(handle) } {
            Ok(c) => &c.inner,
            Err(code) => return code,
        };
        let out = match unsafe { checked_struct_mut(out_result) } {
            Ok(o) => o,
            Err(code) => return code,
        };
        out.fixture_id = empty_buffer();
        out.status = 0;
        out.reason = 0;
        out.final_state = empty_buffer();

        let profile_str = if profile.is_null() {
            String::new()
        } else {
            match read_c_str(profile) {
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
                out.fixture_id = alloc_utf8_buffer(res.fixture_id);
                out.status = res.status.numeric_code();
                out.reason = res.reason.map_or(0, SdkErrorCode::numeric_code);
                out.final_state = res.final_state.map_or_else(empty_buffer, alloc_utf8_buffer);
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
            mock: false,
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
            mock: false,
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
        assert!(vres.mock);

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
    fn evaluate_retention_enforces_evidence_separation_and_ffi_safety() {
        let client = make_client(256, 16);
        let mut rres = CrRetentionResult {
            struct_size: size_of::<CrRetentionResult>(),
            status: 0,
            reason: 0,
            final_state: empty_buffer(),
            mock: false,
        };

        // Conversational message AfterSend purge at boundary -> CONTINUE / "purged"
        let conv_purge = CrRetentionInput {
            struct_size: size_of::<CrRetentionInput>(),
            record_class: cr_str(b"conversational_message"),
            policy_mode: CR_EXPIRY_AFTER_SEND,
            policy_ttl: 60,
            sent_at: 1000,
            has_read_at: false,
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
        assert!(rres.mock);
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
            has_read_at: false,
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
}
