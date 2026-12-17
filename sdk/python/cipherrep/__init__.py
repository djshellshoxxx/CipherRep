"""CipherRep Python SDK binding over the portable C ABI (PROVISIONAL / NONCRYPTOGRAPHIC).

Contract source: sdk/contracts/contract.v0.json
Target mapping:  sdk/contracts/targets/python.md

Thin stdlib-only ctypes wrapper over libcipherrep_ffi. Does not reimplement
protocol logic or cryptography in Python. verify_presentation and
validate_credential always fail closed with CapabilityUnavailableError (D3, D4).
"""

from __future__ import annotations

import ctypes
from collections.abc import Sequence
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from ._ffi import (
    CR_ERR_BUFFER_TOO_SMALL,
    CR_OK,
    CrConformanceResult,
    CrCredentialInput,
    CrFreshnessPresentation,
    CrInitConfig,
    CrLifecycleEvent,
    CrLifecycleResult,
    CrPresentationInput,
    CrPresentedBinding,
    CrVerificationResult,
    consume_utf8_buffer,
    load_library,
    make_c_str_array,
)

MAX_SAFE_INT = (1 << 53) - 1
MIN_SAFE_INT = -MAX_SAFE_INT


class VerifierStatus(str, Enum):
    """Primary verifier outcome statuses plus gate-only CONTINUE."""

    VALID = "VALID"
    INVALID = "INVALID"
    UNSUPPORTED = "UNSUPPORTED"
    STALE = "STALE"
    INDETERMINATE = "INDETERMINATE"
    CONTINUE = "CONTINUE"


class ErrorCategory(str, Enum):
    """CR-ENG-002 error categories (PROVISIONAL)."""

    INVALID_INPUT = "INVALID_INPUT"
    UNSUPPORTED = "UNSUPPORTED"
    STALE = "STALE"
    INDETERMINATE = "INDETERMINATE"
    CONFLICT = "CONFLICT"
    CAPABILITY_UNAVAILABLE = "CAPABILITY_UNAVAILABLE"


class ErrorCode(str, Enum):
    """Closed 22-code contract error vocabulary (sdk/contracts/contract.v0.json)."""

    INVALID_ENCODING = "INVALID_ENCODING"
    INVALID_SIGNATURE = "INVALID_SIGNATURE"
    INVALID_PROOF = "INVALID_PROOF"
    INVALID_ELIGIBILITY = "INVALID_ELIGIBILITY"
    DUPLICATE_AUTHORIZATION = "DUPLICATE_AUTHORIZATION"
    AGGREGATE_MISMATCH = "AGGREGATE_MISMATCH"
    INCOMPLETE_SNAPSHOT = "INCOMPLETE_SNAPSHOT"
    POLICY_MISMATCH = "POLICY_MISMATCH"
    AUDIENCE_MISMATCH = "AUDIENCE_MISMATCH"
    EXPIRED_PRESENTATION = "EXPIRED_PRESENTATION"
    REVOKED_CREDENTIAL = "REVOKED_CREDENTIAL"
    UNSUPPORTED_VERSION = "UNSUPPORTED_VERSION"
    UNSUPPORTED_SUITE = "UNSUPPORTED_SUITE"
    UNSUPPORTED_CRITICAL_FIELD = "UNSUPPORTED_CRITICAL_FIELD"
    STALE_SNAPSHOT = "STALE_SNAPSHOT"
    TRUST_DATA_UNAVAILABLE = "TRUST_DATA_UNAVAILABLE"
    INVALID_TRANSITION = "INVALID_TRANSITION"
    NOT_YET_VALID = "NOT_YET_VALID"
    REPLAYED_CHALLENGE = "REPLAYED_CHALLENGE"
    INVALID_INPUT = "INVALID_INPUT"
    CAPABILITY_UNAVAILABLE = "CAPABILITY_UNAVAILABLE"
    AUTHORIZATION_ALREADY_CONSUMED = "AUTHORIZATION_ALREADY_CONSUMED"


class LifecycleMachine(str, Enum):
    """Lifecycle state machines defined by contract.v0.json."""

    AUTHORIZATION = "authorization"
    CONTRIBUTION = "contribution"
    SNAPSHOT = "snapshot"
    PRESENTATION = "presentation"


class CipherRepError(Exception):
    """Base SDK exception exposing closed contract code and CR-ENG-002 category."""

    def __init__(
        self,
        code: ErrorCode,
        category: ErrorCategory,
        message: str = "",
        blocked_by: tuple[str, ...] = (),
    ) -> None:
        self.code = code
        self.category = category
        self.blocked_by = blocked_by
        detail = message or f"{code.value} [{category.value}]"
        super().__init__(detail)


class InvalidInputError(CipherRepError):
    """CR-ENG-002 INVALID_INPUT category error."""


class UnsupportedError(CipherRepError):
    """CR-ENG-002 UNSUPPORTED category error."""


class StaleError(CipherRepError):
    """CR-ENG-002 STALE category error."""


class IndeterminateError(CipherRepError):
    """CR-ENG-002 INDETERMINATE category error."""


class ConflictError(CipherRepError):
    """CR-ENG-002 CONFLICT category error."""


class CapabilityUnavailableError(CipherRepError):
    """CR-ENG-002 CAPABILITY_UNAVAILABLE category error."""


_CATEGORY_EXCEPTION: dict[ErrorCategory, type[CipherRepError]] = {
    ErrorCategory.INVALID_INPUT: InvalidInputError,
    ErrorCategory.UNSUPPORTED: UnsupportedError,
    ErrorCategory.STALE: StaleError,
    ErrorCategory.INDETERMINATE: IndeterminateError,
    ErrorCategory.CONFLICT: ConflictError,
    ErrorCategory.CAPABILITY_UNAVAILABLE: CapabilityUnavailableError,
}

_STATUS_BY_NUM: dict[int, VerifierStatus] = {
    1: VerifierStatus.VALID,
    2: VerifierStatus.INVALID,
    3: VerifierStatus.UNSUPPORTED,
    4: VerifierStatus.STALE,
    5: VerifierStatus.INDETERMINATE,
    6: VerifierStatus.CONTINUE,
}


def _check_safe_int(value: int, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (MIN_SAFE_INT <= value <= MAX_SAFE_INT):
        raise InvalidInputError(
            ErrorCode.INVALID_INPUT,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} must be an integer within the I-JSON safe range",
        )
    return value


def _decode_error_code(lib: ctypes.CDLL, code_num: int) -> ErrorCode:
    raw = lib.cr_error_code_str(code_num)
    label = raw.decode("ascii") if raw else "INVALID_INPUT"
    try:
        return ErrorCode(label)
    except ValueError:
        return ErrorCode.INVALID_INPUT


def _decode_category(lib: ctypes.CDLL, code_num: int) -> ErrorCategory:
    raw = lib.cr_error_category(code_num)
    label = raw.decode("ascii") if raw else "INVALID_INPUT"
    try:
        return ErrorCategory(label)
    except ValueError:
        return ErrorCategory.INVALID_INPUT


def _raise_for_rc(lib: ctypes.CDLL, rc: int, *, blocked_by: tuple[str, ...] = ()) -> None:
    if rc == CR_OK:
        return
    code = _decode_error_code(lib, rc)
    cat = _decode_category(lib, rc)
    exc_cls = _CATEGORY_EXCEPTION.get(cat, CipherRepError)
    raise exc_cls(code, cat, blocked_by=blocked_by)


@dataclass(frozen=True)
class ResourceLimits:
    """Explicit deployment-defined resource limits."""

    max_input_bytes: int
    max_list_length: int


@dataclass(frozen=True)
class ClientConfig:
    """Explicit verifier initialization config; no implicit global or env reads."""

    supported_major: int
    capabilities: list[str]
    limits: ResourceLimits
    known_critical_fields: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class VerificationResult:
    """Verifier outcome returned as a value (never coerced to bool)."""

    status: VerifierStatus
    reason: ErrorCode | None
    mock: bool = True

    @property
    def authorizes_claim(self) -> bool:
        """True only for non-mock cryptographic VALID (always False in v0)."""
        return self.status is VerifierStatus.VALID and not self.mock


@dataclass(frozen=True)
class PresentedBinding:
    """Presentation policy-binding fields."""

    policy_id: str
    domain_id: str
    suite_id: str
    audience_id: str


@dataclass(frozen=True)
class FreshnessPresentation:
    """Presentation timing and challenge fields."""

    issued_at: int
    expires_at: int
    snapshot_time: int
    challenge_id: str


@dataclass(frozen=True)
class LifecycleEvent:
    """Single explicit lifecycle transition event."""

    machine: LifecycleMachine | str
    current_state: str
    event: str


@dataclass(frozen=True)
class LifecycleResult:
    """Result of applying one explicit lifecycle event."""

    next_state: str
    idempotent_replay: bool


@dataclass(frozen=True)
class SnapshotRef:
    """Snapshot metadata reference."""

    snapshot_id: str
    epoch: int
    policy_version: str


@dataclass(frozen=True)
class PresentationInput:
    """Input to blocked verify_presentation (opaque bytes unparsed until D3/D4)."""

    presentation: bytes
    challenge: bytes
    audience: str
    snapshot: SnapshotRef
    now_unix_seconds: int


@dataclass(frozen=True)
class CredentialInput:
    """Input to blocked validate_credential (opaque bytes unparsed until D3/D4)."""

    credential_bytes: bytes


@dataclass(frozen=True)
class ConformanceResult:
    """Per-fixture conformance result matching the Rust reference runner."""

    fixture_id: str
    status: VerifierStatus
    reason: ErrorCode | None
    final_state: str | None


class ClientHandle:
    """Opaque verifier client handle with explicit close() and context-manager support."""

    def __init__(self, lib: ctypes.CDLL, ptr: ctypes.c_void_p) -> None:
        self._lib = lib
        self._ptr: ctypes.c_void_p | None = ptr

    def _require_ptr(self) -> ctypes.c_void_p:
        if self._ptr is None:
            raise InvalidInputError(
                ErrorCode.INVALID_INPUT,
                ErrorCategory.INVALID_INPUT,
                "ClientHandle has already been closed",
            )
        return self._ptr

    def close(self) -> None:
        """Release the underlying C client handle."""
        if self._ptr is not None:
            ptr = self._ptr
            self._ptr = None
            self._lib.cr_handle_free(ptr)

    def __enter__(self) -> ClientHandle:
        self._require_ptr()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class PolicyHandle:
    """Opaque immutable policy handle with explicit close() and context-manager support."""

    def __init__(self, lib: ctypes.CDLL, ptr: ctypes.c_void_p, policy_id: str) -> None:
        self._lib = lib
        self._ptr: ctypes.c_void_p | None = ptr
        self._policy_id = policy_id

    @property
    def policy_id(self) -> str:
        """Bound policy identifier."""
        return self._policy_id

    def _require_ptr(self) -> ctypes.c_void_p:
        if self._ptr is None:
            raise InvalidInputError(
                ErrorCode.INVALID_INPUT,
                ErrorCategory.INVALID_INPUT,
                "PolicyHandle has already been closed",
            )
        return self._ptr

    def close(self) -> None:
        """Release the underlying C policy handle."""
        if self._ptr is not None:
            ptr = self._ptr
            self._ptr = None
            self._lib.cr_policy_free(ptr)

    def __enter__(self) -> PolicyHandle:
        self._require_ptr()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def _parse_verification_result(lib: ctypes.CDLL, raw: CrVerificationResult) -> VerificationResult:
    status = _STATUS_BY_NUM.get(raw.status, VerifierStatus.INVALID)
    reason = _decode_error_code(lib, raw.reason) if raw.reason != 0 else None
    return VerificationResult(status=status, reason=reason, mock=bool(raw.mock))


def init(config: ClientConfig, *, library_path: str | Path | None = None) -> ClientHandle:
    """Create a ClientHandle from explicit configuration."""
    major = _check_safe_int(config.supported_major, "supported_major")
    max_bytes = _check_safe_int(config.limits.max_input_bytes, "max_input_bytes")
    max_list = _check_safe_int(config.limits.max_list_length, "max_list_length")

    lib = load_library(library_path)
    known_arr, known_len, _krefs = make_c_str_array(list(config.known_critical_fields))
    caps_arr, caps_len, _crefs = make_c_str_array(list(config.capabilities))

    c_cfg = CrInitConfig(
        struct_size=ctypes.sizeof(CrInitConfig),
        supported_major=major,
        max_input_bytes=max_bytes,
        max_list_length=max_list,
        known_critical_fields=known_arr,
        known_critical_count=known_len,
        capabilities=caps_arr,
        capabilities_count=caps_len,
    )
    out_ptr = ctypes.c_void_p()
    rc = lib.cr_init(ctypes.byref(c_cfg), ctypes.byref(out_ptr))
    _raise_for_rc(lib, rc, blocked_by=("D3", "D4") if rc == 21 else ())
    return ClientHandle(lib, out_ptr)


def handle_release(handle: ClientHandle | PolicyHandle) -> None:
    """Release an opaque ClientHandle or PolicyHandle."""
    handle.close()


def load_policy(handle: ClientHandle, policy_json: str | bytes) -> PolicyHandle:
    """Parse and bind a UTF-8 I-JSON policy document into an immutable PolicyHandle."""
    ptr = handle._require_ptr()
    lib = handle._lib
    raw = policy_json.encode("utf-8") if isinstance(policy_json, str) else bytes(policy_json)
    out_policy = ctypes.c_void_p()
    rc = lib.cr_policy_load(ptr, raw, len(raw), ctypes.byref(out_policy))
    _raise_for_rc(lib, rc)

    needed = ctypes.c_size_t(0)
    id_rc = lib.cr_policy_id(out_policy, None, 0, ctypes.byref(needed))
    if id_rc != CR_ERR_BUFFER_TOO_SMALL:
        lib.cr_policy_free(out_policy)
        _raise_for_rc(lib, id_rc)
    buf = ctypes.create_string_buffer(needed.value)
    actual = ctypes.c_size_t(0)
    id_rc2 = lib.cr_policy_id(out_policy, buf, needed.value, ctypes.byref(actual))
    if id_rc2 != CR_OK:
        lib.cr_policy_free(out_policy)
        _raise_for_rc(lib, id_rc2)
    policy_id = buf.raw[: actual.value].decode("utf-8")
    return PolicyHandle(lib, out_policy, policy_id)


def negotiate_version(
    handle: ClientHandle,
    major: int,
    minor: int,
    critical_fields: Sequence[str] = (),
) -> VerificationResult:
    """Check an incoming protocol version and critical field list."""
    ptr = handle._require_ptr()
    lib = handle._lib
    c_major = _check_safe_int(major, "major")
    c_minor = _check_safe_int(minor, "minor")
    crit_arr, crit_len, _refs = make_c_str_array(list(critical_fields))
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    rc = lib.cr_negotiate_version(ptr, c_major, c_minor, crit_arr, crit_len, ctypes.byref(out))
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out)


def evaluate_policy(
    handle: ClientHandle,
    policy: PolicyHandle,
    ratings: Sequence[int],
) -> VerificationResult:
    """Evaluate noncryptographic MOCK R0 arithmetic over ratings (never authorizes a real claim)."""
    c_ptr = handle._require_ptr()
    p_ptr = policy._require_ptr()
    lib = handle._lib
    checked = [_check_safe_int(r, "rating") for r in ratings]
    arr = (ctypes.c_int64 * len(checked))(*checked) if checked else None
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    rc = lib.cr_evaluate_policy(c_ptr, p_ptr, arr, len(checked), ctypes.byref(out))
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out)


def check_policy_binding(
    handle: ClientHandle,
    policy: PolicyHandle,
    presented: PresentedBinding,
) -> VerificationResult:
    """Check presentation policy binding against a loaded PolicyHandle."""
    c_ptr = handle._require_ptr()
    p_ptr = policy._require_ptr()
    lib = handle._lib
    c_pres = CrPresentedBinding(
        struct_size=ctypes.sizeof(CrPresentedBinding),
        policy_id=presented.policy_id.encode("utf-8"),
        domain_id=presented.domain_id.encode("utf-8"),
        suite_id=presented.suite_id.encode("utf-8"),
        audience_id=presented.audience_id.encode("utf-8"),
    )
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    rc = lib.cr_check_policy_binding(c_ptr, p_ptr, ctypes.byref(c_pres), ctypes.byref(out))
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out)


def check_freshness(
    handle: ClientHandle,
    policy: PolicyHandle,
    presentation: FreshnessPresentation,
    now: int,
    seen_challenges: Sequence[str] = (),
) -> VerificationResult:
    """Check presentation freshness and replay against caller-supplied now and seen_challenges."""
    c_ptr = handle._require_ptr()
    p_ptr = policy._require_ptr()
    lib = handle._lib
    c_now = _check_safe_int(now, "now")
    c_iat = _check_safe_int(presentation.issued_at, "issued_at")
    c_exp = _check_safe_int(presentation.expires_at, "expires_at")
    c_snap = _check_safe_int(presentation.snapshot_time, "snapshot_time")
    c_pres = CrFreshnessPresentation(
        struct_size=ctypes.sizeof(CrFreshnessPresentation),
        issued_at=c_iat,
        expires_at=c_exp,
        snapshot_time=c_snap,
        challenge_id=presentation.challenge_id.encode("utf-8"),
    )
    seen_arr, seen_len, _refs = make_c_str_array(list(seen_challenges))
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    rc = lib.cr_check_freshness(
        c_ptr, p_ptr, ctypes.byref(c_pres), c_now, seen_arr, seen_len, ctypes.byref(out)
    )
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out)


def lifecycle_apply_event(handle: ClientHandle, event: LifecycleEvent) -> LifecycleResult:
    """Apply one explicit lifecycle event to a state machine instance."""
    c_ptr = handle._require_ptr()
    lib = handle._lib
    machine = event.machine.value if isinstance(event.machine, LifecycleMachine) else str(event.machine)
    c_ev = CrLifecycleEvent(
        struct_size=ctypes.sizeof(CrLifecycleEvent),
        machine=machine.encode("utf-8"),
        current_state=event.current_state.encode("utf-8"),
        event=event.event.encode("utf-8"),
    )
    out = CrLifecycleResult(struct_size=ctypes.sizeof(CrLifecycleResult))
    rc = lib.cr_lifecycle_apply_event(c_ptr, ctypes.byref(c_ev), ctypes.byref(out))
    try:
        _raise_for_rc(lib, rc)
        next_state = consume_utf8_buffer(lib, out.next_state) or ""
        return LifecycleResult(next_state=next_state, idempotent_replay=bool(out.idempotent_replay))
    except Exception:
        lib.cr_free_buffer(out.next_state)
        raise


def verify_presentation(
    handle: ClientHandle,
    policy: PolicyHandle,
    inp: PresentationInput,
) -> VerificationResult:
    """BLOCKED by D3 and D4: always fails closed with CapabilityUnavailableError."""
    c_ptr = handle._require_ptr()
    p_ptr = policy._require_ptr()
    lib = handle._lib
    p_buf = (ctypes.c_uint8 * len(inp.presentation))(*inp.presentation) if inp.presentation else None
    c_buf = (ctypes.c_uint8 * len(inp.challenge))(*inp.challenge) if inp.challenge else None
    c_in = CrPresentationInput(
        struct_size=ctypes.sizeof(CrPresentationInput),
        presentation_bytes=p_buf,
        presentation_len=len(inp.presentation),
        challenge_bytes=c_buf,
        challenge_len=len(inp.challenge),
        audience=inp.audience.encode("utf-8"),
        snapshot_id=inp.snapshot.snapshot_id.encode("utf-8"),
        snapshot_epoch=_check_safe_int(inp.snapshot.epoch, "epoch"),
        snapshot_policy_version=inp.snapshot.policy_version.encode("utf-8"),
        now_unix_seconds=_check_safe_int(inp.now_unix_seconds, "now_unix_seconds"),
    )
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    rc = lib.cr_verify_presentation(c_ptr, p_ptr, ctypes.byref(c_in), ctypes.byref(out))
    _raise_for_rc(lib, rc, blocked_by=("D3", "D4"))
    raise CapabilityUnavailableError(
        ErrorCode.CAPABILITY_UNAVAILABLE,
        ErrorCategory.CAPABILITY_UNAVAILABLE,
        blocked_by=("D3", "D4"),
    )


def validate_credential(handle: ClientHandle, inp: CredentialInput) -> VerificationResult:
    """BLOCKED by D3 and D4: always fails closed with CapabilityUnavailableError."""
    c_ptr = handle._require_ptr()
    lib = handle._lib
    c_buf = (ctypes.c_uint8 * len(inp.credential_bytes))(*inp.credential_bytes) if inp.credential_bytes else None
    c_in = CrCredentialInput(
        struct_size=ctypes.sizeof(CrCredentialInput),
        credential_bytes=c_buf,
        credential_len=len(inp.credential_bytes),
    )
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    rc = lib.cr_validate_credential(c_ptr, ctypes.byref(c_in), ctypes.byref(out))
    _raise_for_rc(lib, rc, blocked_by=("D3", "D4"))
    raise CapabilityUnavailableError(
        ErrorCode.CAPABILITY_UNAVAILABLE,
        ErrorCategory.CAPABILITY_UNAVAILABLE,
        blocked_by=("D3", "D4"),
    )


def conformance_run(
    handle: ClientHandle,
    profile: str,
    fixture_json: str | bytes,
) -> ConformanceResult:
    """Execute one noncryptographic conformance fixture through the Rust C ABI."""
    c_ptr = handle._require_ptr()
    lib = handle._lib
    raw = fixture_json.encode("utf-8") if isinstance(fixture_json, str) else bytes(fixture_json)
    c_prof = profile.encode("utf-8") if profile else None
    out = CrConformanceResult(struct_size=ctypes.sizeof(CrConformanceResult))
    rc = lib.cr_conformance_run(c_ptr, c_prof, raw, len(raw), ctypes.byref(out))
    try:
        _raise_for_rc(lib, rc)
        fixture_id = consume_utf8_buffer(lib, out.fixture_id) or ""
        final_state = consume_utf8_buffer(lib, out.final_state)
        status = _STATUS_BY_NUM.get(out.status, VerifierStatus.INVALID)
        reason = _decode_error_code(lib, out.reason) if out.reason != 0 else None
        return ConformanceResult(
            fixture_id=fixture_id,
            status=status,
            reason=reason,
            final_state=final_state,
        )
    except Exception:
        lib.cr_free_buffer(out.fixture_id)
        lib.cr_free_buffer(out.final_state)
        raise


__all__ = [
    "MAX_SAFE_INT",
    "MIN_SAFE_INT",
    "CapabilityUnavailableError",
    "CipherRepError",
    "ClientConfig",
    "ClientHandle",
    "ConflictError",
    "ConformanceResult",
    "CredentialInput",
    "ErrorCategory",
    "ErrorCode",
    "FreshnessPresentation",
    "IndeterminateError",
    "InvalidInputError",
    "LifecycleEvent",
    "LifecycleMachine",
    "LifecycleResult",
    "PolicyHandle",
    "PresentationInput",
    "PresentedBinding",
    "ResourceLimits",
    "SnapshotRef",
    "StaleError",
    "UnsupportedError",
    "VerificationResult",
    "VerifierStatus",
    "check_freshness",
    "check_policy_binding",
    "conformance_run",
    "evaluate_policy",
    "handle_release",
    "init",
    "lifecycle_apply_event",
    "load_policy",
    "negotiate_version",
    "validate_credential",
    "verify_presentation",
]
