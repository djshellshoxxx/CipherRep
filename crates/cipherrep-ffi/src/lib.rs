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
    ClientConfig, ClientHandle, CredentialInput, FreshnessPresentation, LifecycleEventInput,
    LifecycleMachine, OpaqueBytes, PolicyHandle, PresentationInput, PresentedBindingInput,
    ResourceLimits, SdkErrorCode, SliceReplayStore, SnapshotRef, VerificationResult,
    VerifierStatus, check_freshness, check_policy_binding, conformance_run_bytes, evaluate_policy,
    init, lifecycle_apply_event, load_policy_document, negotiate_version, validate_credential,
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

fn read_c_str_array(arr: *const *const c_char, count: usize) -> Result<Vec<String>, i32> {
    if count == 0 {
        return Ok(Vec::new());
    }
    if arr.is_null() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: Caller guarantees `arr` points to `count` valid `const char *` entries for the call.
    let ptrs = unsafe { slice::from_raw_parts(arr, count) };
    let mut out = Vec::with_capacity(count);
    for &p in ptrs {
        out.push(read_c_str(p)?);
    }
    Ok(out)
}

fn read_bytes<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], i32> {
    if len == 0 {
        return Ok(&[]);
    }
    if ptr.is_null() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: Caller guarantees `ptr` points to `len` readable bytes for the call duration.
    Ok(unsafe { slice::from_raw_parts(ptr, len) })
}

fn write_verification_result(
    out_ptr: *mut CrVerificationResult,
    res: &VerificationResult,
) -> Result<(), i32> {
    if out_ptr.is_null() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    // SAFETY: Caller provided a writable, properly aligned `CrVerificationResult` struct.
    let out = unsafe { &mut *out_ptr };
    if out.struct_size != size_of::<CrVerificationResult>() {
        return Err(SdkErrorCode::InvalidInput.numeric_code());
    }
    out.status = res.status.numeric_code();
    out.reason = res.reason.map_or(0, SdkErrorCode::numeric_code);
    out.mock = res.mock;
    Ok(())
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
        if config.is_null() || out_handle.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: Caller guarantees `out_handle` is valid for writes.
        unsafe {
            *out_handle = ptr::null_mut();
        }
        // SAFETY: Caller guarantees `config` is valid for reads.
        let cfg = unsafe { &*config };
        if cfg.struct_size != size_of::<CrInitConfig>() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        let known_critical_fields =
            match read_c_str_array(cfg.known_critical_fields, cfg.known_critical_count) {
                Ok(v) => v,
                Err(code) => return code,
            };
        let capabilities = match read_c_str_array(cfg.capabilities, cfg.capabilities_count) {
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
                // SAFETY: `out_handle` was validated non-NULL above.
                unsafe {
                    *out_handle = Box::into_raw(boxed);
                }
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
        if !handle.is_null() {
            // SAFETY: Pointer was allocated via `Box::into_raw` in `cr_init`.
            let _ = unsafe { Box::from_raw(handle) };
        }
    }));
}

/// Parse and bind a UTF-8 I-JSON policy document into an opaque policy handle.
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
        if handle.is_null() || out_policy.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `out_policy` is non-NULL and caller-owned.
        unsafe {
            *out_policy = ptr::null_mut();
        }
        let bytes = match read_bytes(policy_json, policy_json_len) {
            Ok(b) => b,
            Err(code) => return code,
        };
        // SAFETY: `handle` is non-NULL and live for the duration of this call.
        let client = unsafe { &(*handle).inner };
        let doc = cipherrep_sdk::PolicyDocument {
            encoding: cipherrep_sdk::PolicyEncoding::JsonUtf8,
            document: bytes.to_vec(),
        };
        match load_policy_document(client, &doc) {
            Ok(policy) => {
                let boxed = Box::new(CrPolicy { inner: policy });
                // SAFETY: `out_policy` is non-NULL and writable.
                unsafe {
                    *out_policy = Box::into_raw(boxed);
                }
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
        if policy.is_null() || out_len.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `policy` is a live policy handle.
        let id_bytes = unsafe { (*policy).inner.policy_id().as_bytes() };
        let Some(required) = id_bytes.len().checked_add(1) else {
            return SdkErrorCode::InvalidInput.numeric_code();
        };
        if out_buf.is_null() || out_cap < required {
            // SAFETY: `out_len` is non-NULL and writable.
            unsafe {
                *out_len = required;
            }
            return CR_ERR_BUFFER_TOO_SMALL;
        }
        // SAFETY: `out_buf` has capacity >= `id_bytes.len() + 1` bytes.
        unsafe {
            ptr::copy_nonoverlapping(id_bytes.as_ptr(), out_buf.cast::<u8>(), id_bytes.len());
            *out_buf.add(id_bytes.len()) = 0;
            *out_len = id_bytes.len();
        }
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
        if !policy.is_null() {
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
        if handle.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        let crits = match read_c_str_array(critical_fields, critical_count) {
            Ok(v) => v,
            Err(code) => return code,
        };
        let refs: Vec<&str> = crits.iter().map(String::as_str).collect();
        // SAFETY: `handle` is non-NULL and live for the call.
        let client = unsafe { &(*handle).inner };
        match negotiate_version(client, major, minor, &refs) {
            Ok(res) => match write_verification_result(out_result, &res) {
                Ok(()) => CR_OK,
                Err(code) => code,
            },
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
        if handle.is_null() || policy.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        let ratings_slice: &[i64] = if ratings_len == 0 {
            &[]
        } else if ratings.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        } else {
            // SAFETY: Caller guarantees `ratings` points to `ratings_len` readable `i64` values.
            unsafe { slice::from_raw_parts(ratings, ratings_len) }
        };
        // SAFETY: `handle` and `policy` are live handles.
        let client = unsafe { &(*handle).inner };
        // SAFETY: `policy` is a live handle.
        let pol = unsafe { &(*policy).inner };
        match evaluate_policy(client, pol, ratings_slice) {
            Ok(res) => match write_verification_result(out_result, &res) {
                Ok(()) => CR_OK,
                Err(code) => code,
            },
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
        if handle.is_null() || policy.is_null() || presented.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `presented` is non-NULL and caller-owned.
        let p = unsafe { &*presented };
        if p.struct_size != size_of::<CrPresentedBinding>() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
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
            return match write_verification_result(out_result, &res) {
                Ok(()) => CR_OK,
                Err(code) => code,
            };
        };
        let input = PresentedBindingInput {
            policy_id,
            domain_id,
            suite_id,
            audience_id,
        };
        // SAFETY: `handle` and `policy` are live handles.
        let client = unsafe { &(*handle).inner };
        // SAFETY: `policy` is a live handle.
        let pol = unsafe { &(*policy).inner };
        match check_policy_binding(client, pol, &input) {
            Ok(res) => match write_verification_result(out_result, &res) {
                Ok(()) => CR_OK,
                Err(code) => code,
            },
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
        if handle.is_null() || policy.is_null() || presentation.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `presentation` is non-NULL and caller-owned.
        let p = unsafe { &*presentation };
        if p.struct_size != size_of::<CrFreshnessPresentation>() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        let seen = match read_c_str_array(seen_challenges, seen_count) {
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
        // SAFETY: `handle` and `policy` are live handles.
        let client = unsafe { &(*handle).inner };
        // SAFETY: `policy` is a live handle.
        let pol = unsafe { &(*policy).inner };
        let store = SliceReplayStore(&seen_refs);
        match check_freshness(client, pol, &pres, now, &store) {
            Ok(res) => match write_verification_result(out_result, &res) {
                Ok(()) => CR_OK,
                Err(code) => code,
            },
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
        if handle.is_null() || event.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `event` and `out_result` are non-NULL and caller-owned.
        let ev = unsafe { &*event };
        // SAFETY: `out_result` is writable.
        let out = unsafe { &mut *out_result };
        if ev.struct_size != size_of::<CrLifecycleEvent>()
            || out.struct_size != size_of::<CrLifecycleResult>()
        {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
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
        // SAFETY: `handle` is live for the call.
        let client = unsafe { &(*handle).inner };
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
        if handle.is_null() || policy.is_null() || input.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `input` and `out_result` are non-NULL and caller-owned.
        let inp = unsafe { &*input };
        // SAFETY: `out_result` is readable for `struct_size`.
        let out_sz = unsafe { (*out_result).struct_size };
        if inp.struct_size != size_of::<CrPresentationInput>()
            || out_sz != size_of::<CrVerificationResult>()
        {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // Never parse opaque presentation bytes before D3/D4; fail closed via SDK core.
        // SAFETY: `handle` and `policy` are live handles.
        let client = unsafe { &(*handle).inner };
        // SAFETY: `policy` is a live handle.
        let pol = unsafe { &(*policy).inner };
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
        if handle.is_null() || input.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `input` and `out_result` are non-NULL and caller-owned.
        let inp = unsafe { &*input };
        // SAFETY: `out_result` is readable for `struct_size`.
        let out_sz = unsafe { (*out_result).struct_size };
        if inp.struct_size != size_of::<CrCredentialInput>()
            || out_sz != size_of::<CrVerificationResult>()
        {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `handle` is live.
        let client = unsafe { &(*handle).inner };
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
        if handle.is_null() || out_result.is_null() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
        // SAFETY: `out_result` is non-NULL and writable.
        let out = unsafe { &mut *out_result };
        if out.struct_size != size_of::<CrConformanceResult>() {
            return SdkErrorCode::InvalidInput.numeric_code();
        }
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
        let bytes = match read_bytes(fixture_json, fixture_json_len) {
            Ok(b) => b,
            Err(code) => return code,
        };
        // SAFETY: `handle` is live for the call.
        let client = unsafe { &(*handle).inner };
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
}
