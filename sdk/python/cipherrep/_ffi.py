"""Low-level ctypes loader for the CipherRep C ABI (libcipherrep_ffi).

Stdlib only. Does not reimplement protocol logic; delegates directly to the
compiled Rust C ABI library (sdk/c/cipherrep.h).
"""

from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path

CR_ABI_VERSION = 0x00000001
CR_OK = 0
CR_ERR_BUFFER_TOO_SMALL = -1
CR_ERR_INTERNAL_PANIC = -2

CR_EXPIRY_NO_EXPIRY = 0
CR_EXPIRY_AFTER_SEND = 1
CR_EXPIRY_AFTER_READ = 2

# CR_CHECK_* bits in ascending order, which is the order the checks run.
CR_CHECKS = (
    (0x01, "version_gate"),
    (0x02, "policy_binding"),
    (0x04, "freshness"),
    (0x08, "lifecycle"),
    (0x10, "mock_r0_arithmetic"),
)


class LibraryLoadError(RuntimeError):
    """The shared library is missing, incompatible or lacks a required symbol."""


class CrBuffer(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("len", ctypes.c_size_t),
    ]


class CrStr(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.POINTER(ctypes.c_uint8)),
        ("len", ctypes.c_size_t),
    ]


class CrInitConfig(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("supported_major", ctypes.c_int64),
        ("max_input_bytes", ctypes.c_int64),
        ("max_list_length", ctypes.c_int64),
        ("known_critical_fields", ctypes.POINTER(ctypes.c_char_p)),
        ("known_critical_count", ctypes.c_size_t),
        ("capabilities", ctypes.POINTER(ctypes.c_char_p)),
        ("capabilities_count", ctypes.c_size_t),
    ]


class CrVerificationResult(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("status", ctypes.c_int32),
        ("reason", ctypes.c_int32),
        ("mock", ctypes.c_bool),
    ]


class CrVerificationDetail(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("status", ctypes.c_int32),
        ("reason", ctypes.c_int32),
        ("checks_passed", ctypes.c_uint32),
        ("mock", ctypes.c_bool),
        ("reserved", ctypes.c_uint32 * 2),
    ]


class CrLifecycleReplayResult(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("status", ctypes.c_int32),
        ("reason", ctypes.c_int32),
        ("final_state", CrBuffer),
    ]


class CrClientInfo(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("supported_major", ctypes.c_uint64),
        ("max_input_bytes", ctypes.c_uint64),
        ("max_list_length", ctypes.c_uint64),
        ("capability_count", ctypes.c_size_t),
    ]


class CrPolicyInfo(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("threshold", ctypes.c_int64),
        ("minimum_count", ctypes.c_int64),
        ("max_snapshot_age", ctypes.c_uint64),
        ("allowed_suite_count", ctypes.c_size_t),
    ]


class CrPresentedBinding(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("policy_id", ctypes.c_char_p),
        ("domain_id", ctypes.c_char_p),
        ("suite_id", ctypes.c_char_p),
        ("audience_id", ctypes.c_char_p),
    ]


class CrFreshnessPresentation(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("issued_at", ctypes.c_int64),
        ("expires_at", ctypes.c_int64),
        ("snapshot_time", ctypes.c_int64),
        ("challenge_id", ctypes.c_char_p),
    ]


class CrLifecycleEvent(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("machine", ctypes.c_char_p),
        ("current_state", ctypes.c_char_p),
        ("event", ctypes.c_char_p),
    ]


class CrLifecycleResult(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("next_state", CrBuffer),
        ("idempotent_replay", ctypes.c_bool),
    ]


class CrLifecycleTrace(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("machine", CrStr),
        ("events", ctypes.POINTER(CrStr)),
        ("events_count", ctypes.c_size_t),
    ]


class CrPipelineInput(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("version_major", ctypes.c_int64),
        ("version_minor", ctypes.c_int64),
        ("critical_fields", ctypes.POINTER(CrStr)),
        ("critical_count", ctypes.c_size_t),
        ("policy_id", CrStr),
        ("domain_id", CrStr),
        ("suite_id", CrStr),
        ("audience_id", CrStr),
        ("issued_at", ctypes.c_int64),
        ("expires_at", ctypes.c_int64),
        ("snapshot_time", ctypes.c_int64),
        ("challenge_id", CrStr),
        ("now", ctypes.c_int64),
        ("lifecycle_traces", ctypes.POINTER(CrLifecycleTrace)),
        ("lifecycle_traces_count", ctypes.c_size_t),
        ("ratings", ctypes.POINTER(ctypes.c_int64)),
        ("ratings_len", ctypes.c_size_t),
    ]


class CrRetentionInput(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("record_class", CrStr),
        ("policy_mode", ctypes.c_int32),
        ("policy_ttl", ctypes.c_int64),
        ("sent_at", ctypes.c_int64),
        ("has_read_at", ctypes.c_bool),
        ("read_at", ctypes.c_int64),
        ("now", ctypes.c_int64),
        ("requested_action", CrStr),
    ]


class CrRetentionResult(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("status", ctypes.c_int32),
        ("reason", ctypes.c_int32),
        ("final_state", CrBuffer),
        ("mock", ctypes.c_bool),
    ]


class CrDiversityContribution(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("counterparty_id", CrStr),
        ("rating", ctypes.c_int64),
        ("provenance", CrStr),
    ]


class CrDiversityInput(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("contributions", ctypes.POINTER(CrDiversityContribution)),
        ("contributions_count", ctypes.c_size_t),
        ("min_unique_counterparties", ctypes.c_int64),
        ("repeat_k", ctypes.c_int64),
        ("min_repeat_counterparties", ctypes.c_int64),
        ("per_counterparty_cap", ctypes.c_int64),
        ("min_saturated_depth", ctypes.c_int64),
        ("min_total_ratings", ctypes.c_int64),
    ]


class CrDiversityResult(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("status", ctypes.c_int32),
        ("reason", ctypes.c_int32),
        ("unique_counterparties", ctypes.c_uint64),
        ("repeat_counterparties", ctypes.c_uint64),
        ("saturated_depth", ctypes.c_uint64),
        ("total_ratings", ctypes.c_uint64),
        ("mock", ctypes.c_bool),
    ]


class CrPresentationInput(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("presentation_bytes", ctypes.POINTER(ctypes.c_uint8)),
        ("presentation_len", ctypes.c_size_t),
        ("challenge_bytes", ctypes.POINTER(ctypes.c_uint8)),
        ("challenge_len", ctypes.c_size_t),
        ("audience", ctypes.c_char_p),
        ("snapshot_id", ctypes.c_char_p),
        ("snapshot_epoch", ctypes.c_int64),
        ("snapshot_policy_version", ctypes.c_char_p),
        ("now_unix_seconds", ctypes.c_int64),
    ]


class CrCredentialInput(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("credential_bytes", ctypes.POINTER(ctypes.c_uint8)),
        ("credential_len", ctypes.c_size_t),
    ]


class CrConformanceResult(ctypes.Structure):
    _fields_ = [
        ("struct_size", ctypes.c_size_t),
        ("fixture_id", CrBuffer),
        ("status", ctypes.c_int32),
        ("reason", ctypes.c_int32),
        ("final_state", CrBuffer),
    ]


def _default_lib_name() -> str:
    if sys.platform == "darwin":
        return "libcipherrep_ffi.dylib"
    if sys.platform == "win32":
        return "cipherrep_ffi.dll"
    return "libcipherrep_ffi.so"


def resolve_library_path(library_path: str | Path | None = None) -> Path:
    """Resolve the path to libcipherrep_ffi.

    Precedence:
    1. Explicit `library_path` argument passed by caller.
    2. Opt-in loader override `CIPHERREP_FFI_LIB` (test/installation locator only;
       never read by core protocol configuration).
    3. The library bundled in an installed wheel, under `_native/`.
    4. In a repository checkout, `target/{debug,release}/`.
    5. The bare library name, for the system loader to find.
    """
    if library_path is not None:
        return Path(library_path)
    env_path = os.environ.get("CIPHERREP_FFI_LIB")
    if env_path:
        return Path(env_path)
    lib_name = _default_lib_name()
    module = Path(__file__).resolve()
    bundled = module.parent / "_native" / lib_name
    if bundled.is_file():
        return bundled
    # Only trust target/ in this repository: an installed package can sit at any
    # depth, including one with fewer than four parents.
    parents = module.parents
    if len(parents) > 3 and (parents[3] / "crates" / "cipherrep-ffi").is_dir():
        for profile in ("debug", "release"):
            candidate = parents[3] / "target" / profile / lib_name
            if candidate.is_file():
                return candidate
    return Path(lib_name)


def load_library(library_path: str | Path | None = None) -> ctypes.CDLL:
    """Load libcipherrep_ffi, bind exact C signatures, and verify CR_ABI_VERSION.

    Raises LibraryLoadError when the library cannot be used. A matching ABI version does
    not show that every symbol exists, so a missing symbol is reported separately.
    """
    path = resolve_library_path(library_path)
    try:
        lib = ctypes.CDLL(str(path))
        _bind(lib, path)
    except OSError as exc:
        raise LibraryLoadError(f"cannot load libcipherrep_ffi from {path}: {exc}") from exc
    except AttributeError as exc:
        raise LibraryLoadError(f"libcipherrep_ffi at {path} lacks a required symbol: {exc}") from exc
    return lib


def _bind(lib: ctypes.CDLL, path: Path) -> None:
    lib.cr_abi_version.argtypes = []
    lib.cr_abi_version.restype = ctypes.c_uint32

    abi = lib.cr_abi_version()
    if abi != CR_ABI_VERSION:
        raise LibraryLoadError(
            f"incompatible libcipherrep_ffi ABI version at {path}: "
            f"expected 0x{CR_ABI_VERSION:08x}, got 0x{abi:08x}"
        )

    lib.cr_init.argtypes = [ctypes.POINTER(CrInitConfig), ctypes.POINTER(ctypes.c_void_p)]
    lib.cr_init.restype = ctypes.c_int32

    lib.cr_handle_free.argtypes = [ctypes.c_void_p]
    lib.cr_handle_free.restype = None

    lib.cr_policy_load.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    lib.cr_policy_load.restype = ctypes.c_int32

    lib.cr_policy_id.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    lib.cr_policy_id.restype = ctypes.c_int32

    lib.cr_policy_free.argtypes = [ctypes.c_void_p]
    lib.cr_policy_free.restype = None

    lib.cr_negotiate_version.argtypes = [
        ctypes.c_void_p,
        ctypes.c_int64,
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_size_t,
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_negotiate_version.restype = ctypes.c_int32

    lib.cr_evaluate_policy.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_int64),
        ctypes.c_size_t,
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_evaluate_policy.restype = ctypes.c_int32

    lib.cr_check_policy_binding.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(CrPresentedBinding),
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_check_policy_binding.restype = ctypes.c_int32

    lib.cr_check_freshness.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(CrFreshnessPresentation),
        ctypes.c_int64,
        ctypes.POINTER(ctypes.c_char_p),
        ctypes.c_size_t,
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_check_freshness.restype = ctypes.c_int32

    lib.cr_lifecycle_apply_event.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(CrLifecycleEvent),
        ctypes.POINTER(CrLifecycleResult),
    ]
    lib.cr_lifecycle_apply_event.restype = ctypes.c_int32

    lib.cr_evaluate_pipeline.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(CrPipelineInput),
        ctypes.POINTER(CrStr),
        ctypes.c_size_t,
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_evaluate_pipeline.restype = ctypes.c_int32

    lib.cr_evaluate_retention.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(CrRetentionInput),
        ctypes.POINTER(CrRetentionResult),
    ]
    lib.cr_evaluate_retention.restype = ctypes.c_int32

    lib.cr_evaluate_diversity.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(CrDiversityInput),
        ctypes.POINTER(CrDiversityResult),
    ]
    lib.cr_evaluate_diversity.restype = ctypes.c_int32

    lib.cr_verify_presentation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.POINTER(CrPresentationInput),
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_verify_presentation.restype = ctypes.c_int32

    lib.cr_validate_credential.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(CrCredentialInput),
        ctypes.POINTER(CrVerificationResult),
    ]
    lib.cr_validate_credential.restype = ctypes.c_int32

    lib.cr_conformance_run.argtypes = [
        ctypes.c_void_p,
        ctypes.c_char_p,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_size_t,
        ctypes.POINTER(CrConformanceResult),
    ]
    lib.cr_conformance_run.restype = ctypes.c_int32

    lib.cr_error_code_str.argtypes = [ctypes.c_int32]
    lib.cr_error_code_str.restype = ctypes.c_char_p

    lib.cr_error_category.argtypes = [ctypes.c_int32]
    lib.cr_error_category.restype = ctypes.c_char_p

    lib.cr_status_str.argtypes = [ctypes.c_int32]
    lib.cr_status_str.restype = ctypes.c_char_p

    lib.cr_free_buffer.argtypes = [CrBuffer]
    lib.cr_free_buffer.restype = None

    # The *_ex functions mirror the arguments of the functions above, with a detail result.
    detail = ctypes.POINTER(CrVerificationDetail)
    for name in (
        "cr_negotiate_version",
        "cr_evaluate_policy",
        "cr_check_policy_binding",
        "cr_check_freshness",
        "cr_evaluate_pipeline",
    ):
        ex = getattr(lib, f"{name}_ex")
        ex.argtypes = [*getattr(lib, name).argtypes[:-1], detail]
        ex.restype = ctypes.c_int32

    lib.cr_lifecycle_replay.argtypes = [
        ctypes.c_void_p,
        CrStr,
        ctypes.POINTER(CrStr),
        ctypes.c_size_t,
        ctypes.POINTER(CrLifecycleReplayResult),
    ]
    lib.cr_lifecycle_replay.restype = ctypes.c_int32

    out_str = [ctypes.c_char_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    for getter in (lib.cr_policy_domain_id, lib.cr_policy_audience_id):
        getter.argtypes = [ctypes.c_void_p, *out_str]
        getter.restype = ctypes.c_int32
    for getter in (lib.cr_policy_allowed_suite, lib.cr_client_capability):
        getter.argtypes = [ctypes.c_void_p, ctypes.c_size_t, *out_str]
        getter.restype = ctypes.c_int32

    lib.cr_policy_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(CrPolicyInfo)]
    lib.cr_policy_info.restype = ctypes.c_int32
    lib.cr_client_info.argtypes = [ctypes.c_void_p, ctypes.POINTER(CrClientInfo)]
    lib.cr_client_info.restype = ctypes.c_int32


def free_buffer(lib: ctypes.CDLL, buf: CrBuffer) -> None:
    """Release a library-allocated CrBuffer at most once, clearing it in place."""
    if not buf.data:
        buf.data = None
        buf.len = 0
        return
    owned = CrBuffer(data=buf.data, len=buf.len)
    buf.data = None
    buf.len = 0
    lib.cr_free_buffer(owned)


def consume_utf8_buffer(lib: ctypes.CDLL, buf: CrBuffer) -> str | None:
    """Copy a library-allocated CrBuffer into a Python str and immediately free it once."""
    if not buf.data:
        buf.data = None
        buf.len = 0
        return None
    try:
        raw = ctypes.string_at(buf.data, buf.len)
        return raw.decode("utf-8")
    finally:
        free_buffer(lib, buf)


def make_u8_buffer(raw: bytes) -> tuple[ctypes.Array | None, int]:
    """Create a ctypes uint8 array view for raw byte payloads (preserving embedded NUL bytes)."""
    if not raw:
        return None, 0
    arr = (ctypes.c_uint8 * len(raw)).from_buffer_copy(raw)
    return arr, len(raw)


def make_cr_str(raw: bytes) -> tuple[CrStr, ctypes.Array | None]:
    """Create a CrStr view over validated UTF-8 bytes; caller keeps returned array alive."""
    if b"\x00" in raw:
        raise ValueError("embedded NUL byte is not permitted in CrStr")
    arr, length = make_u8_buffer(raw)
    return CrStr(data=arr, len=length), arr


def make_cr_str_array(
    items: list[bytes] | tuple[bytes, ...],
) -> tuple[ctypes.Array | None, int, list[ctypes.Array | None]]:
    """Build a ctypes CrStr array holding views over validated UTF-8 byte buffers."""
    if not items:
        return None, 0, []
    views: list[CrStr] = []
    keepalive: list[ctypes.Array | None] = []
    for item in items:
        view, arr = make_cr_str(item)
        views.append(view)
        keepalive.append(arr)
    arr_struct = (CrStr * len(views))(*views)
    return arr_struct, len(views), keepalive


def make_c_str_array(items: list[bytes] | tuple[bytes, ...]) -> tuple[ctypes.Array | None, int, list[bytes]]:
    """Build a ctypes char* array holding pre-validated UTF-8 byte strings (no embedded NUL)."""
    if not items:
        return None, 0, []
    encoded: list[bytes] = []
    for item in items:
        if b"\x00" in item:
            raise ValueError("embedded NUL byte is not permitted in C string array")
        encoded.append(item)
    arr = (ctypes.c_char_p * len(encoded))(*encoded)
    return arr, len(encoded), encoded
