"""CipherRep Python SDK binding over the portable C ABI (PROVISIONAL / NONCRYPTOGRAPHIC).

Contract source: sdk/contracts/contract.v0.json
Target mapping:  sdk/contracts/targets/python.md

Thin stdlib-only ctypes wrapper over libcipherrep_ffi. Does not reimplement
protocol logic or cryptography in Python. verify_presentation and
validate_credential always fail closed with CapabilityUnavailableError (D3, D4).
"""

from __future__ import annotations

import ctypes
import threading
from collections.abc import Callable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from ._ffi import (
    CR_CHECKS,
    CR_ERR_BUFFER_TOO_SMALL,
    CR_EXPIRY_AFTER_READ,
    CR_EXPIRY_AFTER_SEND,
    CR_EXPIRY_NO_EXPIRY,
    CR_OK,
    CrClientInfo,
    CrConformanceResult,
    CrCredentialInput,
    CrFreshnessPresentation,
    CrInitConfig,
    CrLifecycleEvent,
    CrLifecycleReplayResult,
    CrLifecycleResult,
    CrLifecycleTrace,
    CrPipelineInput,
    CrPolicyInfo,
    CrPresentationInput,
    CrPresentedBinding,
    CrRetentionInput,
    CrRetentionResult,
    CrDiversityContribution,
    CrDiversityInput,
    CrDiversityResult,
    CrVerificationDetail,
    CrVerificationResult,
    LibraryLoadError,
    consume_utf8_buffer,
    free_buffer,
    load_library,
    make_c_str_array,
    make_cr_str,
    make_cr_str_array,
    make_u8_buffer,
)

MAX_SAFE_INT = (1 << 53) - 1
MIN_SAFE_INT = -MAX_SAFE_INT

# Profiles accepted by conformance_run; mirrors the Rust facade's KNOWN_PROFILES.
KNOWN_PROFILES: tuple[str, ...] = (
    "R0-arithmetic",
    "P06-version-gate",
    "P02-policy-binding",
    "P02-freshness",
    "P05-lifecycle",
    "P10-pipeline",
    "CR-COM-retention",
    "P11-diversity-confidence",
    "P13-claim-scope",
)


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


class RecordClass(str, Enum):
    """Record class separating conversational messages from reputation evidence (CR-COM-001)."""

    CONVERSATIONAL_MESSAGE = "conversational_message"
    REPUTATION_EVIDENCE = "reputation_evidence"


class ExpiryMode(str, Enum):
    """Participant-configured local expiry policy mode (CR-COM-retention)."""

    NO_EXPIRY = "no_expiry"
    AFTER_SEND = "after_send"
    AFTER_READ = "after_read"


class RetentionAction(str, Enum):
    """Action requested during CR-COM-retention evaluation."""

    EVALUATE = "evaluate"
    PURGE = "purge"


class RetentionState(str, Enum):
    """Resulting state of the CR-COM-001 messaging retention state machine."""

    RETAINED = "retained"
    EXPIRED_PURGE_ELIGIBLE = "expired_purge_eligible"
    PURGED = "purged"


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


class NativeLibraryError(RuntimeError):
    """The native library failed or returned a value this binding does not know.

    This reports a library defect or mismatch, not bad caller input, so it is outside the
    contract error vocabulary and is not a CipherRepError. `rc` is the unexpected number,
    or 0 when the unknown value is a text label.
    """

    def __init__(self, rc: int, message: str = "") -> None:
        self.rc = rc
        super().__init__(message or f"libcipherrep_ffi returned an unexpected value: {rc}")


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


def _coerce_i64_or_unsafe(value: int, field_name: str) -> int:
    """Pass exact safe ints to C; map unsafe ints to MAX_SAFE_INT+1 so core returns INVALID_ENCODING."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} must be an integer",
        )
    if MIN_SAFE_INT <= value <= MAX_SAFE_INT:
        return value
    return MAX_SAFE_INT + 1


def _encode_c_str(value: str, field_name: str) -> bytes:
    """Encode a Python str for NUL-terminated C ABI, rejecting embedded NUL and lone surrogates."""
    if not isinstance(value, str):
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} must be a string",
        )
    if "\x00" in value:
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} must not contain embedded NUL bytes",
        )
    try:
        return value.encode("utf-8")
    except UnicodeEncodeError:
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} contains invalid UTF-8 / lone surrogates",
        ) from None


def _encode_utf8_payload(payload: str | bytes, field_name: str) -> bytes:
    """Encode a UTF-8 JSON/byte payload, mapping lone surrogates to INVALID_ENCODING."""
    if isinstance(payload, str):
        try:
            return payload.encode("utf-8")
        except UnicodeEncodeError:
            raise InvalidInputError(
                ErrorCode.INVALID_ENCODING,
                ErrorCategory.INVALID_INPUT,
                f"{field_name} contains invalid UTF-8 / lone surrogates",
            ) from None
    if isinstance(payload, (bytes, bytearray, memoryview)):
        return bytes(payload)
    raise InvalidInputError(
        ErrorCode.INVALID_INPUT,
        ErrorCategory.INVALID_INPUT,
        f"{field_name} must be str or bytes",
    )


def _refuse_iterator(items: object, field_name: str) -> None:
    """Refuse a one-shot iterator: used a second time it is empty and nothing would be checked."""
    if isinstance(items, Iterator):
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} must be a list or tuple, not an iterator",
        )


def _encode_c_strs(items: Sequence[str], field_name: str) -> list[bytes]:
    """Encode a list of strings. A lone string would iterate as its characters, so refuse it."""
    if isinstance(items, (str, bytes, bytearray, memoryview)):
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            f"{field_name} must be a list of strings, not a single string",
        )
    _refuse_iterator(items, field_name)
    return [_encode_c_str(s, field_name) for s in items]


def _make_checked_c_str_array(
    items: Sequence[str],
    field_name: str,
) -> tuple[ctypes.Array | None, int, list[bytes]]:
    return make_c_str_array(_encode_c_strs(items, field_name))


def _decode_error_code(lib: ctypes.CDLL, code_num: int) -> ErrorCode:
    raw = lib.cr_error_code_str(code_num)
    try:
        return ErrorCode(raw.decode("ascii"))
    except (AttributeError, ValueError):
        raise NativeLibraryError(code_num) from None


def _decode_category(lib: ctypes.CDLL, code_num: int) -> ErrorCategory:
    raw = lib.cr_error_category(code_num)
    try:
        return ErrorCategory(raw.decode("ascii"))
    except (AttributeError, ValueError):
        raise NativeLibraryError(code_num) from None


def _decode_status(status_num: int) -> VerifierStatus:
    status = _STATUS_BY_NUM.get(status_num)
    if status is None:
        raise NativeLibraryError(status_num, f"unknown verifier status: {status_num}")
    return status


def _decode_checks(bits: int) -> tuple[str, ...]:
    known = sum(bit for bit, _ in CR_CHECKS)
    if bits & ~known:
        raise NativeLibraryError(bits, f"unknown passed-check bits: 0x{bits:x}")
    return tuple(label for bit, label in CR_CHECKS if bits & bit)


def _raise_for_rc(lib: ctypes.CDLL, rc: int, *, blocked_by: tuple[str, ...] = ()) -> None:
    if rc == CR_OK:
        return
    if rc < 0:
        raise NativeLibraryError(rc)
    code = _decode_error_code(lib, rc)
    cat = _decode_category(lib, rc)
    exc_cls = _CATEGORY_EXCEPTION.get(cat, CipherRepError)
    raise exc_cls(code, cat, blocked_by=blocked_by)


def _read_string(lib: ctypes.CDLL, getter: Callable[..., int], *args: object) -> str:
    """Read one string getter: probe for the size, then copy by length."""
    needed = ctypes.c_size_t(0)
    rc = getter(*args, None, 0, ctypes.byref(needed))
    if rc != CR_ERR_BUFFER_TOO_SMALL:
        _raise_for_rc(lib, rc)
        raise NativeLibraryError(rc, "string getter accepted a zero-length buffer")
    buf = ctypes.create_string_buffer(needed.value)
    actual = ctypes.c_size_t(0)
    _raise_for_rc(lib, getter(*args, buf, needed.value, ctypes.byref(actual)))
    return buf.raw[: actual.value].decode("utf-8")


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
    checks_passed: tuple[str, ...] = ()
    policy_id: str | None = None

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
class LifecycleReplayResult:
    """Result of replaying an event list from a machine's initial state (never VALID)."""

    status: VerifierStatus
    reason: ErrorCode | None
    final_state: str | None


@dataclass(frozen=True)
class VersionDecision:
    """Outcome of the version gate for one VersionClaim."""

    accepted: bool
    reason_code: ErrorCode | None


@dataclass(frozen=True)
class VersionClaim:
    """Incoming protocol version header."""

    major: int
    minor: int
    critical_fields: Sequence[str] = ()


@dataclass(frozen=True)
class PipelineLifecycleTrace:
    """Single lifecycle precondition trace checked in stage 4 of evaluate_pipeline."""

    machine: LifecycleMachine | str
    events: Sequence[str] = ()


@dataclass(frozen=True)
class PipelineInput:
    """Typed input to evaluate_pipeline (P10-pipeline, PROVISIONAL)."""

    version: VersionClaim
    presented_binding: PresentedBinding
    presentation: FreshnessPresentation
    now: int
    ratings: Sequence[int]
    lifecycle_traces: Sequence[PipelineLifecycleTrace] = ()


@dataclass(frozen=True)
class ExpiryPolicy:
    """Participant-configured local expiry policy (CR-COM-retention, PROVISIONAL)."""

    mode: ExpiryMode | str
    ttl: int | None = None

    @classmethod
    def no_expiry(cls) -> ExpiryPolicy:
        """Record does not expire automatically."""
        return cls(mode=ExpiryMode.NO_EXPIRY, ttl=None)

    @classmethod
    def after_send(cls, ttl: int) -> ExpiryPolicy:
        """Record expires at half-open boundary now >= sent_at + ttl."""
        return cls(mode=ExpiryMode.AFTER_SEND, ttl=ttl)

    @classmethod
    def after_read(cls, ttl: int) -> ExpiryPolicy:
        """Record expires at half-open boundary now >= read_at + ttl once read."""
        return cls(mode=ExpiryMode.AFTER_READ, ttl=ttl)


@dataclass(frozen=True)
class RetentionInput:
    """Typed input to evaluate_retention (CR-COM-retention, PROVISIONAL)."""

    record_class: RecordClass | str
    policy: ExpiryPolicy
    sent_at: int
    now: int
    requested_action: RetentionAction | str
    read_at: int | None = None


@dataclass(frozen=True)
class RetentionResult:
    """Result of evaluate_retention (noncryptographic; never emits VALID or authorizes a claim)."""

    status: VerifierStatus
    reason: ErrorCode | None
    state: RetentionState | None
    mock: bool = True

    @property
    def authorizes_claim(self) -> bool:
        """Always False: local retention evaluation never authorizes a CipherRep claim."""
        return False


class Provenance(str, Enum):
    """Issuance provenance; only NATIVE is eligible (P11, PROVISIONAL)."""

    NATIVE = "native"
    IMPORTED = "imported"
    LEGACY = "legacy"
    EXTERNAL = "external"
    WRAPPED = "wrapped"


@dataclass(frozen=True)
class DiversityContribution:
    """One rating row. The counterparty id is omitted from repr."""

    counterparty_id: str = field(repr=False)
    rating: int
    provenance: Provenance | str


@dataclass(frozen=True)
class DiversityPolicy:
    """Candidate diversity thresholds (P11, PROVISIONAL)."""

    min_unique_counterparties: int
    repeat_k: int
    min_repeat_counterparties: int
    per_counterparty_cap: int
    min_saturated_depth: int
    min_total_ratings: int


@dataclass(frozen=True)
class DiversityResult:
    """Candidate integer metrics; not fraud probabilities, never proof of non-collusion."""

    status: VerifierStatus
    reason: ErrorCode | None
    unique_counterparties: int
    repeat_counterparties: int
    saturated_depth: int
    total_ratings: int
    mock: bool = True

    @property
    def authorizes_claim(self) -> bool:
        """Always False: diversity checks never authorize a CipherRep claim."""
        return False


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


class _Handle:
    """Owns one native pointer; close() waits for calls in flight before freeing it."""

    def __init__(self, lib: ctypes.CDLL, ptr: ctypes.c_void_p, free: Callable[..., None]) -> None:
        self._lib = lib
        self._ptr: ctypes.c_void_p | None = ptr
        self._free = free
        self._cond = threading.Condition()
        self._in_flight = 0
        self._closed = False

    def _require_ptr(self) -> ctypes.c_void_p:
        ptr = self._ptr
        if ptr is None or self._closed:
            raise InvalidInputError(
                ErrorCode.INVALID_INPUT,
                ErrorCategory.INVALID_INPUT,
                f"{type(self).__name__} has already been closed",
            )
        return ptr

    @contextmanager
    def _borrow(self) -> Iterator[ctypes.c_void_p]:
        """Hold the pointer alive for one native call."""
        with self._cond:
            ptr = self._require_ptr()
            self._in_flight += 1
        try:
            yield ptr
        finally:
            with self._cond:
                self._in_flight -= 1
                if not self._in_flight:
                    self._cond.notify_all()

    def close(self) -> None:
        """Refuse new calls, wait for calls in flight, then release the native handle."""
        with self._cond:
            self._closed = True
            # The pointer stays on the object until the wait is over, so that a close()
            # interrupted here can be retried.
            self._cond.wait_for(lambda: not self._in_flight)
            ptr, self._ptr = self._ptr, None
        if ptr is not None:
            self._free(ptr)


class ClientHandle(_Handle):
    """Opaque verifier client handle with explicit close() and context-manager support."""

    def __init__(
        self,
        lib: ctypes.CDLL,
        ptr: ctypes.c_void_p,
        *,
        supported_major: int = 0,
        limits: ResourceLimits | None = None,
        capabilities: tuple[str, ...] = (),
    ) -> None:
        super().__init__(lib, ptr, lib.cr_handle_free)
        self._supported_major = supported_major
        self._limits = limits or ResourceLimits(0, 0)
        self._capabilities = capabilities

    @property
    def supported_major(self) -> int:
        """Protocol major version the client accepts."""
        return self._supported_major

    @property
    def limits(self) -> ResourceLimits:
        """Resource limits the client enforces."""
        return self._limits

    @property
    def capabilities(self) -> tuple[str, ...]:
        """Capability labels declared at init."""
        return self._capabilities

    def __enter__(self) -> ClientHandle:
        self._require_ptr()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


class PolicyHandle(_Handle):
    """Opaque immutable policy handle with explicit close() and context-manager support."""

    def __init__(
        self,
        lib: ctypes.CDLL,
        ptr: ctypes.c_void_p,
        policy_id: str,
        *,
        domain_id: str = "",
        audience_id: str = "",
        allowed_suites: tuple[str, ...] = (),
        threshold: int = 0,
        minimum_count: int = 0,
        max_snapshot_age: int = 0,
    ) -> None:
        super().__init__(lib, ptr, lib.cr_policy_free)
        self._policy_id = policy_id
        self._domain_id = domain_id
        self._audience_id = audience_id
        self._allowed_suites = allowed_suites
        self._threshold = threshold
        self._minimum_count = minimum_count
        self._max_snapshot_age = max_snapshot_age

    @property
    def policy_id(self) -> str:
        """Bound policy identifier."""
        return self._policy_id

    @property
    def domain_id(self) -> str:
        """Bound domain identifier."""
        return self._domain_id

    @property
    def audience_id(self) -> str:
        """Bound audience identifier."""
        return self._audience_id

    @property
    def allowed_suites(self) -> tuple[str, ...]:
        """Allow-listed suite labels."""
        return self._allowed_suites

    @property
    def threshold(self) -> int:
        """Rating threshold."""
        return self._threshold

    @property
    def minimum_count(self) -> int:
        """Minimum number of ratings."""
        return self._minimum_count

    @property
    def max_snapshot_age(self) -> int:
        """Maximum accepted snapshot age."""
        return self._max_snapshot_age

    def __enter__(self) -> PolicyHandle:
        self._require_ptr()
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()


def _require_open(value: object, kind: type[_Handle], name: str) -> None:
    """Refuse a closed handle, and one of the other kind: the library cannot tell them apart."""
    if not isinstance(value, kind):
        raise InvalidInputError(
            ErrorCode.INVALID_INPUT,
            ErrorCategory.INVALID_INPUT,
            f"{name} must be a {kind.__name__}",
        )
    value._require_ptr()


def _parse_verification_result(
    lib: ctypes.CDLL,
    raw: CrVerificationDetail,
    policy_id: str | None = None,
) -> VerificationResult:
    return VerificationResult(
        status=_decode_status(raw.status),
        reason=_decode_error_code(lib, raw.reason) if raw.reason != 0 else None,
        mock=bool(raw.mock),
        checks_passed=_decode_checks(raw.checks_passed),
        policy_id=policy_id,
    )


def _decode_retention_state(label: str) -> RetentionState:
    try:
        return RetentionState(label)
    except ValueError:
        raise NativeLibraryError(0, f"libcipherrep_ffi returned an unknown retention state: {label!r}") from None


def init(config: ClientConfig, *, library_path: str | Path | None = None) -> ClientHandle:
    """Create a ClientHandle from explicit configuration."""
    major = _check_safe_int(config.supported_major, "supported_major")
    max_bytes = _check_safe_int(config.limits.max_input_bytes, "max_input_bytes")
    max_list = _check_safe_int(config.limits.max_list_length, "max_list_length")

    known_arr, known_len, _krefs = _make_checked_c_str_array(
        config.known_critical_fields, "known_critical_fields"
    )
    caps_arr, caps_len, _crefs = _make_checked_c_str_array(config.capabilities, "capabilities")

    try:
        lib = load_library(library_path)
    except LibraryLoadError as exc:
        raise CapabilityUnavailableError(
            ErrorCode.CAPABILITY_UNAVAILABLE,
            ErrorCategory.CAPABILITY_UNAVAILABLE,
            str(exc),
        ) from exc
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
    try:
        info = CrClientInfo(struct_size=ctypes.sizeof(CrClientInfo))
        _raise_for_rc(lib, lib.cr_client_info(out_ptr, ctypes.byref(info)))
        return ClientHandle(
            lib,
            out_ptr,
            supported_major=info.supported_major,
            limits=ResourceLimits(info.max_input_bytes, info.max_list_length),
            capabilities=tuple(
                _read_string(lib, lib.cr_client_capability, out_ptr, i) for i in range(info.capability_count)
            ),
        )
    except BaseException:
        lib.cr_handle_free(out_ptr)
        raise


def handle_release(handle: ClientHandle | PolicyHandle) -> None:
    """Release an opaque ClientHandle or PolicyHandle."""
    handle.close()


def load_policy(handle: ClientHandle, policy_json: str | bytes) -> PolicyHandle:
    """Parse and bind a UTF-8 I-JSON policy document into an immutable PolicyHandle."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    raw = _encode_utf8_payload(policy_json, "policy_json")
    raw_buf, raw_len = make_u8_buffer(raw)
    out_policy = ctypes.c_void_p()
    with handle._borrow() as ptr:
        rc = lib.cr_policy_load(ptr, raw_buf, raw_len, ctypes.byref(out_policy))
    _raise_for_rc(lib, rc)

    try:
        info = CrPolicyInfo(struct_size=ctypes.sizeof(CrPolicyInfo))
        _raise_for_rc(lib, lib.cr_policy_info(out_policy, ctypes.byref(info)))
        return PolicyHandle(
            lib,
            out_policy,
            _read_string(lib, lib.cr_policy_id, out_policy),
            domain_id=_read_string(lib, lib.cr_policy_domain_id, out_policy),
            audience_id=_read_string(lib, lib.cr_policy_audience_id, out_policy),
            allowed_suites=tuple(
                _read_string(lib, lib.cr_policy_allowed_suite, out_policy, i)
                for i in range(info.allowed_suite_count)
            ),
            threshold=info.threshold,
            minimum_count=info.minimum_count,
            max_snapshot_age=info.max_snapshot_age,
        )
    except BaseException:
        lib.cr_policy_free(out_policy)
        raise


def negotiate_version(
    handle: ClientHandle,
    major: int,
    minor: int,
    critical_fields: Sequence[str] = (),
) -> VerificationResult:
    """Check an incoming protocol version and critical field list."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    # Unsafe integers go to the library, which applies its limits before rejecting them.
    c_major = _coerce_i64_or_unsafe(major, "major")
    c_minor = _coerce_i64_or_unsafe(minor, "minor")
    crit_arr, crit_len, _refs = _make_checked_c_str_array(critical_fields, "critical_fields")
    out = CrVerificationDetail(struct_size=ctypes.sizeof(CrVerificationDetail))
    with handle._borrow() as c_ptr:
        rc = lib.cr_negotiate_version_ex(c_ptr, c_major, c_minor, crit_arr, crit_len, ctypes.byref(out))
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out)


def negotiate_version_claim(handle: ClientHandle, claim: VersionClaim) -> VersionDecision:
    """Run negotiate_version over a VersionClaim and reduce it to accept or reject."""
    result = negotiate_version(handle, claim.major, claim.minor, claim.critical_fields)
    return VersionDecision(accepted=result.status is VerifierStatus.CONTINUE, reason_code=result.reason)


def evaluate_policy(
    handle: ClientHandle,
    policy: PolicyHandle,
    ratings: Sequence[int],
) -> VerificationResult:
    """Evaluate noncryptographic MOCK R0 arithmetic over ratings (never authorizes a real claim)."""
    _require_open(handle, ClientHandle, "handle")
    _require_open(policy, PolicyHandle, "policy")
    lib = handle._lib
    _refuse_iterator(ratings, "ratings")
    checked = [_coerce_i64_or_unsafe(r, "rating") for r in ratings]
    arr = (ctypes.c_int64 * len(checked))(*checked) if checked else None
    out = CrVerificationDetail(struct_size=ctypes.sizeof(CrVerificationDetail))
    with handle._borrow() as c_ptr, policy._borrow() as p_ptr:
        rc = lib.cr_evaluate_policy_ex(c_ptr, p_ptr, arr, len(checked), ctypes.byref(out))
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out, policy.policy_id)


def check_policy_binding(
    handle: ClientHandle,
    policy: PolicyHandle,
    presented: PresentedBinding,
) -> VerificationResult:
    """Check presentation policy binding against a loaded PolicyHandle."""
    _require_open(handle, ClientHandle, "handle")
    _require_open(policy, PolicyHandle, "policy")
    lib = handle._lib
    c_pres = CrPresentedBinding(
        struct_size=ctypes.sizeof(CrPresentedBinding),
        policy_id=_encode_c_str(presented.policy_id, "policy_id"),
        domain_id=_encode_c_str(presented.domain_id, "domain_id"),
        suite_id=_encode_c_str(presented.suite_id, "suite_id"),
        audience_id=_encode_c_str(presented.audience_id, "audience_id"),
    )
    out = CrVerificationDetail(struct_size=ctypes.sizeof(CrVerificationDetail))
    with handle._borrow() as c_ptr, policy._borrow() as p_ptr:
        rc = lib.cr_check_policy_binding_ex(c_ptr, p_ptr, ctypes.byref(c_pres), ctypes.byref(out))
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out, policy.policy_id)


def check_freshness(
    handle: ClientHandle,
    policy: PolicyHandle,
    presentation: FreshnessPresentation,
    now: int,
    seen_challenges: Sequence[str] = (),
) -> VerificationResult:
    """Check presentation freshness and replay against caller-supplied now and seen_challenges."""
    _require_open(handle, ClientHandle, "handle")
    _require_open(policy, PolicyHandle, "policy")
    lib = handle._lib
    c_now = _coerce_i64_or_unsafe(now, "now")
    c_iat = _coerce_i64_or_unsafe(presentation.issued_at, "issued_at")
    c_exp = _coerce_i64_or_unsafe(presentation.expires_at, "expires_at")
    c_snap = _coerce_i64_or_unsafe(presentation.snapshot_time, "snapshot_time")
    c_challenge = _encode_c_str(presentation.challenge_id, "challenge_id")
    seen_arr, seen_len, _refs = _make_checked_c_str_array(seen_challenges, "seen_challenges")
    c_pres = CrFreshnessPresentation(
        struct_size=ctypes.sizeof(CrFreshnessPresentation),
        issued_at=c_iat,
        expires_at=c_exp,
        snapshot_time=c_snap,
        challenge_id=c_challenge,
    )
    out = CrVerificationDetail(struct_size=ctypes.sizeof(CrVerificationDetail))
    with handle._borrow() as c_ptr, policy._borrow() as p_ptr:
        rc = lib.cr_check_freshness_ex(
            c_ptr, p_ptr, ctypes.byref(c_pres), c_now, seen_arr, seen_len, ctypes.byref(out)
        )
    _raise_for_rc(lib, rc)
    return _parse_verification_result(lib, out, policy.policy_id)


def lifecycle_apply_event(handle: ClientHandle, event: LifecycleEvent) -> LifecycleResult:
    """Apply one explicit lifecycle event to a state machine instance."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    machine = event.machine.value if isinstance(event.machine, LifecycleMachine) else str(event.machine)
    c_ev = CrLifecycleEvent(
        struct_size=ctypes.sizeof(CrLifecycleEvent),
        machine=_encode_c_str(machine, "machine"),
        current_state=_encode_c_str(event.current_state, "current_state"),
        event=_encode_c_str(event.event, "event"),
    )
    out = CrLifecycleResult(struct_size=ctypes.sizeof(CrLifecycleResult))
    with handle._borrow() as c_ptr:
        rc = lib.cr_lifecycle_apply_event(c_ptr, ctypes.byref(c_ev), ctypes.byref(out))
    try:
        _raise_for_rc(lib, rc, blocked_by=("B15",) if rc == 21 else ())
        next_state = consume_utf8_buffer(lib, out.next_state) or ""
        return LifecycleResult(next_state=next_state, idempotent_replay=bool(out.idempotent_replay))
    except Exception:
        free_buffer(lib, out.next_state)
        raise


def _make_checked_cr_str_array(
    items: Sequence[str],
    field_name: str,
) -> tuple[ctypes.Array | None, int, list[ctypes.Array | None]]:
    return make_cr_str_array(_encode_c_strs(items, field_name))


def lifecycle_replay(
    handle: ClientHandle,
    machine: LifecycleMachine | str,
    events: Sequence[str] = (),
) -> LifecycleReplayResult:
    """Replay events from a machine's initial state (a refused sequence is returned as INVALID)."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    machine_val = machine.value if isinstance(machine, LifecycleMachine) else machine
    m_view, _m_buf = make_cr_str(_encode_c_str(machine_val, "machine"))
    if isinstance(events, (str, bytes, bytearray, memoryview)):
        # Shared fixture life-events-not-list: a replay reports this as its result.
        return LifecycleReplayResult(VerifierStatus.INVALID, ErrorCode.INVALID_ENCODING, None)
    ev_arr, ev_len, _ev_refs = _make_checked_cr_str_array(events, "events")
    out = CrLifecycleReplayResult(struct_size=ctypes.sizeof(CrLifecycleReplayResult))
    with handle._borrow() as c_ptr:
        rc = lib.cr_lifecycle_replay(c_ptr, m_view, ev_arr, ev_len, ctypes.byref(out))
    try:
        _raise_for_rc(lib, rc, blocked_by=("B15",) if rc == 21 else ())
        return LifecycleReplayResult(
            status=_decode_status(out.status),
            reason=_decode_error_code(lib, out.reason) if out.reason != 0 else None,
            final_state=consume_utf8_buffer(lib, out.final_state),
        )
    finally:
        free_buffer(lib, out.final_state)


def evaluate_pipeline(
    handle: ClientHandle,
    policy: PolicyHandle,
    pipeline_input: PipelineInput,
    seen_challenges: Sequence[str] = (),
) -> VerificationResult:
    """Evaluate the full P10 noncryptographic verification pipeline (all-pass yields CONTINUE, never VALID).

    The lifecycle gate checks only that every step is legal. A trace that ends revoked,
    rejected, superseded or expired passes it (owner item OD-S1 is open). lifecycle_replay
    reports the end state.

    The call does not check where the ratings come from. evaluate_diversity answers
    INVALID_ELIGIBILITY for contributions whose caller-declared label is not native. Labels
    are declared by the caller, not proven.
    """
    _require_open(handle, ClientHandle, "handle")
    _require_open(policy, PolicyHandle, "policy")
    lib = handle._lib

    keepalive: list[object] = []

    crit_arr, crit_len, crit_refs = _make_checked_cr_str_array(
        pipeline_input.version.critical_fields, "critical_fields"
    )
    keepalive.extend((crit_arr, crit_refs))

    pol_view, pol_buf = make_cr_str(_encode_c_str(pipeline_input.presented_binding.policy_id, "policy_id"))
    dom_view, dom_buf = make_cr_str(_encode_c_str(pipeline_input.presented_binding.domain_id, "domain_id"))
    suite_view, suite_buf = make_cr_str(_encode_c_str(pipeline_input.presented_binding.suite_id, "suite_id"))
    aud_view, aud_buf = make_cr_str(_encode_c_str(pipeline_input.presented_binding.audience_id, "audience_id"))
    chal_view, chal_buf = make_cr_str(_encode_c_str(pipeline_input.presentation.challenge_id, "challenge_id"))
    keepalive.extend((pol_buf, dom_buf, suite_buf, aud_buf, chal_buf))

    seen_arr, seen_len, seen_refs = _make_checked_cr_str_array(seen_challenges, "seen_challenges")
    keepalive.extend((seen_arr, seen_refs))

    c_traces_list: list[CrLifecycleTrace] = []
    _refuse_iterator(pipeline_input.lifecycle_traces, "lifecycle_traces")
    for trace in pipeline_input.lifecycle_traces:
        machine_val = trace.machine.value if isinstance(trace.machine, LifecycleMachine) else trace.machine
        m_view, m_buf = make_cr_str(_encode_c_str(machine_val, "machine"))
        ev_arr, ev_len, ev_refs = _make_checked_cr_str_array(trace.events, "events")
        keepalive.extend((m_buf, ev_arr, ev_refs))
        c_traces_list.append(
            CrLifecycleTrace(
                struct_size=ctypes.sizeof(CrLifecycleTrace),
                machine=m_view,
                events=ev_arr,
                events_count=ev_len,
            )
        )
    traces_arr = (CrLifecycleTrace * len(c_traces_list))(*c_traces_list) if c_traces_list else None
    keepalive.append(traces_arr)

    _refuse_iterator(pipeline_input.ratings, "ratings")
    checked_ratings = [_coerce_i64_or_unsafe(r, "rating") for r in pipeline_input.ratings]
    ratings_arr = (ctypes.c_int64 * len(checked_ratings))(*checked_ratings) if checked_ratings else None
    keepalive.append(ratings_arr)

    c_in = CrPipelineInput(
        struct_size=ctypes.sizeof(CrPipelineInput),
        version_major=_coerce_i64_or_unsafe(pipeline_input.version.major, "major"),
        version_minor=_coerce_i64_or_unsafe(pipeline_input.version.minor, "minor"),
        critical_fields=crit_arr,
        critical_count=crit_len,
        policy_id=pol_view,
        domain_id=dom_view,
        suite_id=suite_view,
        audience_id=aud_view,
        issued_at=_coerce_i64_or_unsafe(pipeline_input.presentation.issued_at, "issued_at"),
        expires_at=_coerce_i64_or_unsafe(pipeline_input.presentation.expires_at, "expires_at"),
        snapshot_time=_coerce_i64_or_unsafe(pipeline_input.presentation.snapshot_time, "snapshot_time"),
        challenge_id=chal_view,
        now=_coerce_i64_or_unsafe(pipeline_input.now, "now"),
        lifecycle_traces=traces_arr,
        lifecycle_traces_count=len(c_traces_list),
        ratings=ratings_arr,
        ratings_len=len(checked_ratings),
    )
    out = CrVerificationDetail(struct_size=ctypes.sizeof(CrVerificationDetail))
    with handle._borrow() as c_ptr, policy._borrow() as p_ptr:
        rc = lib.cr_evaluate_pipeline_ex(c_ptr, p_ptr, ctypes.byref(c_in), seen_arr, seen_len, ctypes.byref(out))
    _ = keepalive
    _raise_for_rc(lib, rc, blocked_by=("B15",) if rc == 21 else ())
    return _parse_verification_result(lib, out, policy.policy_id)


def evaluate_retention(handle: ClientHandle, retention_input: RetentionInput) -> RetentionResult:
    """Evaluate CR-COM-001 message expiry and evidence retention rules (never emits VALID)."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib

    rc_val = (
        retention_input.record_class.value
        if isinstance(retention_input.record_class, RecordClass)
        else retention_input.record_class
    )
    act_val = (
        retention_input.requested_action.value
        if isinstance(retention_input.requested_action, RetentionAction)
        else retention_input.requested_action
    )
    mode_val = (
        retention_input.policy.mode.value
        if isinstance(retention_input.policy.mode, ExpiryMode)
        else retention_input.policy.mode
    )
    # Validate all string labels for embedded NUL / lone surrogates before FFI.
    rc_view, rc_buf = make_cr_str(_encode_c_str(rc_val, "record_class"))
    act_view, act_buf = make_cr_str(_encode_c_str(act_val, "requested_action"))
    _encode_c_str(mode_val, "policy.mode")

    policy_ttl = 0
    if mode_val == ExpiryMode.NO_EXPIRY.value:
        policy_mode = CR_EXPIRY_NO_EXPIRY if retention_input.policy.ttl is None else -1
    elif mode_val == ExpiryMode.AFTER_SEND.value:
        if retention_input.policy.ttl is None:
            policy_mode = -1
        else:
            policy_mode = CR_EXPIRY_AFTER_SEND
            policy_ttl = _coerce_i64_or_unsafe(retention_input.policy.ttl, "ttl")
    elif mode_val == ExpiryMode.AFTER_READ.value:
        if retention_input.policy.ttl is None:
            policy_mode = -1
        else:
            policy_mode = CR_EXPIRY_AFTER_READ
            policy_ttl = _coerce_i64_or_unsafe(retention_input.policy.ttl, "ttl")
    else:
        policy_mode = -1

    has_read_at = retention_input.read_at is not None
    read_at = _coerce_i64_or_unsafe(retention_input.read_at, "read_at") if retention_input.read_at is not None else 0

    c_in = CrRetentionInput(
        struct_size=ctypes.sizeof(CrRetentionInput),
        record_class=rc_view,
        policy_mode=policy_mode,
        policy_ttl=policy_ttl,
        sent_at=_coerce_i64_or_unsafe(retention_input.sent_at, "sent_at"),
        has_read_at=has_read_at,
        read_at=read_at,
        now=_coerce_i64_or_unsafe(retention_input.now, "now"),
        requested_action=act_view,
    )
    out = CrRetentionResult(struct_size=ctypes.sizeof(CrRetentionResult))
    with handle._borrow() as c_ptr:
        rc = lib.cr_evaluate_retention(c_ptr, ctypes.byref(c_in), ctypes.byref(out))
    _ = (rc_buf, act_buf)
    try:
        _raise_for_rc(lib, rc)
        state_str = consume_utf8_buffer(lib, out.final_state)
        state = _decode_retention_state(state_str) if state_str is not None else None
        status = _decode_status(out.status)
        reason = _decode_error_code(lib, out.reason) if out.reason != 0 else None
        return RetentionResult(
            status=status,
            reason=reason,
            state=state,
            mock=bool(out.mock),
        )
    except Exception:
        free_buffer(lib, out.final_state)
        raise


def evaluate_diversity(
    handle: ClientHandle,
    contributions: Sequence[DiversityContribution],
    policy: DiversityPolicy,
) -> DiversityResult:
    """Evaluate P11 candidate diversity metrics (passing is CONTINUE, never VALID)."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    _refuse_iterator(contributions, "contributions")
    if isinstance(contributions, (str, bytes, bytearray, memoryview)) or not isinstance(contributions, Sequence):
        raise InvalidInputError(
            ErrorCode.INVALID_ENCODING,
            ErrorCategory.INVALID_INPUT,
            "contributions must be a sequence of DiversityContribution",
        )

    rows = (CrDiversityContribution * len(contributions))()
    buffers: list[object] = []
    for row, item in zip(rows, contributions):
        label = item.provenance.value if isinstance(item.provenance, Provenance) else item.provenance
        id_view, id_buf = make_cr_str(_encode_c_str(item.counterparty_id, "counterparty_id"))
        prov_view, prov_buf = make_cr_str(_encode_c_str(label, "provenance"))
        buffers += (id_buf, prov_buf)
        row.struct_size = ctypes.sizeof(CrDiversityContribution)
        row.counterparty_id = id_view
        row.rating = _coerce_i64_or_unsafe(item.rating, "rating")
        row.provenance = prov_view

    c_in = CrDiversityInput(
        struct_size=ctypes.sizeof(CrDiversityInput),
        contributions=rows if contributions else None,
        contributions_count=len(rows),
        **{
            name: _coerce_i64_or_unsafe(getattr(policy, name), name)
            for name in DiversityPolicy.__dataclass_fields__
        },
    )
    out = CrDiversityResult(struct_size=ctypes.sizeof(CrDiversityResult))
    with handle._borrow() as c_ptr:
        rc = lib.cr_evaluate_diversity(c_ptr, ctypes.byref(c_in), ctypes.byref(out))
    _ = (rows, buffers)
    _raise_for_rc(lib, rc)
    return DiversityResult(
        status=_decode_status(out.status),
        reason=_decode_error_code(lib, out.reason) if out.reason != 0 else None,
        unique_counterparties=out.unique_counterparties,
        repeat_counterparties=out.repeat_counterparties,
        saturated_depth=out.saturated_depth,
        total_ratings=out.total_ratings,
        mock=bool(out.mock),
    )


def verify_presentation(
    handle: ClientHandle,
    policy: PolicyHandle,
    inp: PresentationInput,
) -> VerificationResult:
    """BLOCKED by D3 and D4: always fails closed with CapabilityUnavailableError."""
    _require_open(handle, ClientHandle, "handle")
    _require_open(policy, PolicyHandle, "policy")
    lib = handle._lib
    # Skip copying opaque presentation/challenge byte payloads for unconditionally blocked D3/D4 ops.
    c_in = CrPresentationInput(
        struct_size=ctypes.sizeof(CrPresentationInput),
        presentation_bytes=None,
        presentation_len=0,
        challenge_bytes=None,
        challenge_len=0,
        audience=_encode_c_str(inp.audience, "audience"),
        snapshot_id=_encode_c_str(inp.snapshot.snapshot_id, "snapshot_id"),
        snapshot_epoch=_coerce_i64_or_unsafe(inp.snapshot.epoch, "epoch"),
        snapshot_policy_version=_encode_c_str(inp.snapshot.policy_version, "policy_version"),
        now_unix_seconds=_coerce_i64_or_unsafe(inp.now_unix_seconds, "now_unix_seconds"),
    )
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    with handle._borrow() as c_ptr, policy._borrow() as p_ptr:
        rc = lib.cr_verify_presentation(c_ptr, p_ptr, ctypes.byref(c_in), ctypes.byref(out))
    _raise_for_rc(lib, rc, blocked_by=("D3", "D4"))
    raise CapabilityUnavailableError(
        ErrorCode.CAPABILITY_UNAVAILABLE,
        ErrorCategory.CAPABILITY_UNAVAILABLE,
        blocked_by=("D3", "D4"),
    )


def validate_credential(handle: ClientHandle, inp: CredentialInput) -> VerificationResult:
    """BLOCKED by D3 and D4: always fails closed with CapabilityUnavailableError."""
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    _ = inp
    # Skip copying opaque credential byte payloads for unconditionally blocked D3/D4 ops.
    c_in = CrCredentialInput(
        struct_size=ctypes.sizeof(CrCredentialInput),
        credential_bytes=None,
        credential_len=0,
    )
    out = CrVerificationResult(struct_size=ctypes.sizeof(CrVerificationResult))
    with handle._borrow() as c_ptr:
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
    _require_open(handle, ClientHandle, "handle")
    lib = handle._lib
    raw = _encode_utf8_payload(fixture_json, "fixture_json")
    raw_buf, raw_len = make_u8_buffer(raw)
    c_prof = _encode_c_str(profile, "profile") if profile else None
    out = CrConformanceResult(struct_size=ctypes.sizeof(CrConformanceResult))
    with handle._borrow() as c_ptr:
        rc = lib.cr_conformance_run(c_ptr, c_prof, raw_buf, raw_len, ctypes.byref(out))
    try:
        _raise_for_rc(lib, rc)
        fixture_id = consume_utf8_buffer(lib, out.fixture_id) or ""
        final_state = consume_utf8_buffer(lib, out.final_state)
        status = _decode_status(out.status)
        reason = _decode_error_code(lib, out.reason) if out.reason != 0 else None
        return ConformanceResult(
            fixture_id=fixture_id,
            status=status,
            reason=reason,
            final_state=final_state,
        )
    except Exception:
        free_buffer(lib, out.fixture_id)
        free_buffer(lib, out.final_state)
        raise


__all__ = [
    "MAX_SAFE_INT",
    "MIN_SAFE_INT",
    "KNOWN_PROFILES",
    "CapabilityUnavailableError",
    "CipherRepError",
    "ClientConfig",
    "ClientHandle",
    "ConflictError",
    "ConformanceResult",
    "CredentialInput",
    "ErrorCategory",
    "ErrorCode",
    "ExpiryMode",
    "ExpiryPolicy",
    "FreshnessPresentation",
    "IndeterminateError",
    "InvalidInputError",
    "LifecycleEvent",
    "LifecycleMachine",
    "LifecycleReplayResult",
    "LifecycleResult",
    "NativeLibraryError",
    "PipelineInput",
    "PipelineLifecycleTrace",
    "PolicyHandle",
    "PresentationInput",
    "PresentedBinding",
    "RecordClass",
    "ResourceLimits",
    "RetentionAction",
    "RetentionInput",
    "RetentionResult",
    "RetentionState",
    "SnapshotRef",
    "StaleError",
    "UnsupportedError",
    "VerificationResult",
    "VerifierStatus",
    "VersionClaim",
    "VersionDecision",
    "check_freshness",
    "check_policy_binding",
    "conformance_run",
    "DiversityContribution",
    "DiversityPolicy",
    "DiversityResult",
    "Provenance",
    "evaluate_diversity",
    "evaluate_pipeline",
    "evaluate_policy",
    "evaluate_retention",
    "handle_release",
    "init",
    "lifecycle_apply_event",
    "lifecycle_replay",
    "load_policy",
    "negotiate_version",
    "negotiate_version_claim",
    "validate_credential",
    "verify_presentation",
]
