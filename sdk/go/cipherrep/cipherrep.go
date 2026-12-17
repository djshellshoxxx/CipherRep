// Package cipherrep provides idiomatic Go cgo bindings over the portable
// CipherRep C ABI (sdk/c/cipherrep.h / libcipherrep_ffi).
//
// Status: PROVISIONAL / NONCRYPTOGRAPHIC.
// Contract source: sdk/contracts/contract.v0.json.
// Target mapping: sdk/contracts/targets/go.md.
//
// Limitations:
//   - Requires cgo (CGO_ENABLED=1); does not build with CGO_ENABLED=0.
//   - Synchronous API only in v0 (context.Context cancellation not supported).
//   - VerifyPresentation and ValidateCredential always fail closed with
//     CodeCapabilityUnavailable (blocked by owner decisions D3 and D4).
//   - Secret zeroization is blocked by D3; no zeroization guarantee is made.
package cipherrep

/*
#cgo CFLAGS: -I../../c
#cgo LDFLAGS: -lcipherrep_ffi
#include "cipherrep.h"
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"unicode/utf8"
	"unsafe"
)

const (
	// MaxSafeInt is the largest I-JSON safe integer (2^53 - 1).
	MaxSafeInt int64 = (1 << 53) - 1
	// MinSafeInt is the smallest I-JSON safe integer (-(2^53 - 1)).
	MinSafeInt int64 = -MaxSafeInt
)

// VerifierStatus is the primary verifier outcome status (plus gate-only CONTINUE).
type VerifierStatus string

const (
	StatusValid         VerifierStatus = "VALID"
	StatusInvalid       VerifierStatus = "INVALID"
	StatusUnsupported   VerifierStatus = "UNSUPPORTED"
	StatusStale         VerifierStatus = "STALE"
	StatusIndeterminate VerifierStatus = "INDETERMINATE"
	// StatusContinue is gate/fixture-only and NEVER authorizes a claim.
	StatusContinue VerifierStatus = "CONTINUE"
)

// ErrorCategory is the CR-ENG-002 error category (PROVISIONAL).
type ErrorCategory string

const (
	CategoryInvalidInput          ErrorCategory = "INVALID_INPUT"
	CategoryUnsupported           ErrorCategory = "UNSUPPORTED"
	CategoryStale                 ErrorCategory = "STALE"
	CategoryIndeterminate         ErrorCategory = "INDETERMINATE"
	CategoryConflict              ErrorCategory = "CONFLICT"
	CategoryCapabilityUnavailable ErrorCategory = "CAPABILITY_UNAVAILABLE"
)

// ErrorCode is the closed 22-code contract error vocabulary.
type ErrorCode string

const (
	CodeInvalidEncoding              ErrorCode = "INVALID_ENCODING"
	CodeInvalidSignature             ErrorCode = "INVALID_SIGNATURE"
	CodeInvalidProof                 ErrorCode = "INVALID_PROOF"
	CodeInvalidEligibility           ErrorCode = "INVALID_ELIGIBILITY"
	CodeDuplicateAuthorization       ErrorCode = "DUPLICATE_AUTHORIZATION"
	CodeAggregateMismatch            ErrorCode = "AGGREGATE_MISMATCH"
	CodeIncompleteSnapshot           ErrorCode = "INCOMPLETE_SNAPSHOT"
	CodePolicyMismatch               ErrorCode = "POLICY_MISMATCH"
	CodeAudienceMismatch             ErrorCode = "AUDIENCE_MISMATCH"
	CodeExpiredPresentation          ErrorCode = "EXPIRED_PRESENTATION"
	CodeRevokedCredential            ErrorCode = "REVOKED_CREDENTIAL"
	CodeUnsupportedVersion           ErrorCode = "UNSUPPORTED_VERSION"
	CodeUnsupportedSuite             ErrorCode = "UNSUPPORTED_SUITE"
	CodeUnsupportedCriticalField     ErrorCode = "UNSUPPORTED_CRITICAL_FIELD"
	CodeStaleSnapshot                ErrorCode = "STALE_SNAPSHOT"
	CodeTrustDataUnavailable         ErrorCode = "TRUST_DATA_UNAVAILABLE"
	CodeInvalidTransition            ErrorCode = "INVALID_TRANSITION"
	CodeNotYetValid                  ErrorCode = "NOT_YET_VALID"
	CodeReplayedChallenge            ErrorCode = "REPLAYED_CHALLENGE"
	CodeInvalidInput                 ErrorCode = "INVALID_INPUT"
	CodeCapabilityUnavailable        ErrorCode = "CAPABILITY_UNAVAILABLE"
	CodeAuthorizationAlreadyConsumed ErrorCode = "AUTHORIZATION_ALREADY_CONSUMED"
)

// AllErrorCodes lists all 22 contract error codes in contract.v0.json order.
var AllErrorCodes = []ErrorCode{
	CodeInvalidEncoding,
	CodeInvalidSignature,
	CodeInvalidProof,
	CodeInvalidEligibility,
	CodeDuplicateAuthorization,
	CodeAggregateMismatch,
	CodeIncompleteSnapshot,
	CodePolicyMismatch,
	CodeAudienceMismatch,
	CodeExpiredPresentation,
	CodeRevokedCredential,
	CodeUnsupportedVersion,
	CodeUnsupportedSuite,
	CodeUnsupportedCriticalField,
	CodeStaleSnapshot,
	CodeTrustDataUnavailable,
	CodeInvalidTransition,
	CodeNotYetValid,
	CodeReplayedChallenge,
	CodeInvalidInput,
	CodeCapabilityUnavailable,
	CodeAuthorizationAlreadyConsumed,
}

// LifecycleMachine names one of the four contract lifecycle state machines.
type LifecycleMachine string

const (
	MachineAuthorization LifecycleMachine = "authorization"
	MachineContribution  LifecycleMachine = "contribution"
	MachineSnapshot      LifecycleMachine = "snapshot"
	MachinePresentation  LifecycleMachine = "presentation"
)

// Category sentinel errors for errors.Is matching.
var (
	ErrInvalidInput          = errors.New("cipherrep: INVALID_INPUT")
	ErrUnsupported           = errors.New("cipherrep: UNSUPPORTED")
	ErrStale                 = errors.New("cipherrep: STALE")
	ErrIndeterminate         = errors.New("cipherrep: INDETERMINATE")
	ErrConflict              = errors.New("cipherrep: CONFLICT")
	ErrCapabilityUnavailable = errors.New("cipherrep: CAPABILITY_UNAVAILABLE")
)

func categorySentinel(cat ErrorCategory) error {
	switch cat {
	case CategoryInvalidInput:
		return ErrInvalidInput
	case CategoryUnsupported:
		return ErrUnsupported
	case CategoryStale:
		return ErrStale
	case CategoryIndeterminate:
		return ErrIndeterminate
	case CategoryConflict:
		return ErrConflict
	case CategoryCapabilityUnavailable:
		return ErrCapabilityUnavailable
	default:
		return ErrInvalidInput
	}
}

// SDKError represents a structured error from the CipherRep SDK.
type SDKError struct {
	Code      ErrorCode
	Category  ErrorCategory
	BlockedBy []string
	Message   string
}

func (e *SDKError) Error() string {
	if len(e.BlockedBy) > 0 {
		return fmt.Sprintf("%s [%s] (blocked by %v): %s", e.Code, e.Category, e.BlockedBy, e.Message)
	}
	if e.Message != "" {
		return fmt.Sprintf("%s [%s]: %s", e.Code, e.Category, e.Message)
	}
	return fmt.Sprintf("%s [%s]", e.Code, e.Category)
}

// Unwrap returns the CR-ENG-002 category sentinel for errors.Is.
func (e *SDKError) Unwrap() error {
	return categorySentinel(e.Category)
}

// ResourceLimits holds explicit deployment-defined limits.
type ResourceLimits struct {
	MaxInputBytes int64
	MaxListLength int64
}

// ClientConfig holds explicit initialization parameters; no globals or env vars are read.
type ClientConfig struct {
	SupportedMajor      int64
	KnownCriticalFields []string
	Capabilities        []string
	Limits              ResourceLimits
}

// VerificationResult is returned as a value (never coerced to bool).
type VerificationResult struct {
	Status VerifierStatus
	Reason *ErrorCode
	Mock   bool
}

// AuthorizesClaim returns true only for non-mock cryptographic VALID (always false in v0).
func (r VerificationResult) AuthorizesClaim() bool {
	return r.Status == StatusValid && !r.Mock
}

// PresentedBinding holds presentation policy-binding identifiers.
type PresentedBinding struct {
	PolicyID   string
	DomainID   string
	SuiteID    string
	AudienceID string
}

// FreshnessPresentation holds presentation timing and challenge identifiers.
type FreshnessPresentation struct {
	IssuedAt     int64
	ExpiresAt    int64
	SnapshotTime int64
	ChallengeID  string
}

// LifecycleEvent is a single explicit lifecycle event request.
type LifecycleEvent struct {
	Machine      LifecycleMachine
	CurrentState string
	Event        string
}

// LifecycleResult is the outcome of a single explicit lifecycle transition.
type LifecycleResult struct {
	NextState        string
	IdempotentReplay bool
}

// SnapshotRef references an authenticated snapshot.
type SnapshotRef struct {
	SnapshotID    string
	Epoch         int64
	PolicyVersion string
}

// PresentationInput is the input to blocked operation VerifyPresentation.
type PresentationInput struct {
	Presentation   []byte
	Challenge      []byte
	Audience       string
	Snapshot       SnapshotRef
	NowUnixSeconds int64
}

// CredentialInput is the input to blocked operation ValidateCredential.
type CredentialInput struct {
	CredentialBytes []byte
}

// ConformanceResult is the per-fixture output of ConformanceRun.
type ConformanceResult struct {
	FixtureID  string
	Status     VerifierStatus
	Reason     *ErrorCode
	FinalState *string
}

// Client is an opaque verifier client handle; callers must invoke Close().
type Client struct {
	ptr *C.cr_client_t
}

// Policy is an opaque immutable policy handle; callers must invoke Close().
type Policy struct {
	ptr      *C.cr_policy_t
	policyID string
}

// PolicyID returns the bound policy identifier.
func (p *Policy) PolicyID() string {
	if p == nil {
		return ""
	}
	return p.policyID
}

// Close releases the underlying C client handle. Safe to call repeatedly.
func (c *Client) Close() error {
	if c == nil || c.ptr == nil {
		return nil
	}
	ptr := c.ptr
	c.ptr = nil
	C.cr_handle_free(ptr)
	return nil
}

// Close releases the underlying C policy handle. Safe to call repeatedly.
func (p *Policy) Close() error {
	if p == nil || p.ptr == nil {
		return nil
	}
	ptr := p.ptr
	p.ptr = nil
	C.cr_policy_free(ptr)
	return nil
}

// HandleRelease explicitly releases a Client or Policy handle.
func HandleRelease(h io.Closer) error {
	if h == nil {
		return nil
	}
	return h.Close()
}

func checkSafeInt(v int64, name string) error {
	if v < MinSafeInt || v > MaxSafeInt {
		return &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  name + " outside I-JSON safe integer range",
		}
	}
	return nil
}

func checkSafeIntEncoding(v int64, name string) error {
	if v < MinSafeInt || v > MaxSafeInt {
		return &SDKError{
			Code:     CodeInvalidEncoding,
			Category: CategoryInvalidInput,
			Message:  name + " outside I-JSON safe integer range",
		}
	}
	return nil
}

func checkSliceLenInt32(n int, name string) error {
	if n < 0 || int64(n) > math.MaxInt32 {
		return &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  name + " length exceeds int32 bound",
		}
	}
	return nil
}

func validateCString(s, name string) error {
	if strings.IndexByte(s, 0) >= 0 {
		return &SDKError{
			Code:     CodeInvalidEncoding,
			Category: CategoryInvalidInput,
			Message:  name + " must not contain embedded NUL bytes",
		}
	}
	if !utf8.ValidString(s) {
		return &SDKError{
			Code:     CodeInvalidEncoding,
			Category: CategoryInvalidInput,
			Message:  name + " is not valid UTF-8",
		}
	}
	if err := checkSliceLenInt32(len(s), name); err != nil {
		return err
	}
	return nil
}

func cStringChecked(s, name string) (*C.char, error) {
	if err := validateCString(s, name); err != nil {
		return nil, err
	}
	cs := C.CString(s)
	if cs == nil {
		return nil, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "native allocation failed for " + name,
		}
	}
	return cs, nil
}

func errorFromCode(rc C.int32_t, blockers ...string) error {
	if rc == C.CR_OK {
		return nil
	}
	code := ErrorCode(C.GoString(C.cr_error_code_str(rc)))
	cat := ErrorCategory(C.GoString(C.cr_error_category(rc)))
	return &SDKError{
		Code:      code,
		Category:  cat,
		BlockedBy: blockers,
	}
}

func statusFromC(st C.int32_t) VerifierStatus {
	return VerifierStatus(C.GoString(C.cr_status_str(st)))
}

func reasonFromC(r C.int32_t) *ErrorCode {
	if r == 0 {
		return nil
	}
	code := ErrorCode(C.GoString(C.cr_error_code_str(r)))
	return &code
}

func consumeBuffer(buf C.cr_buffer_t) (*string, error) {
	if buf.data == nil {
		return nil, nil
	}
	defer C.cr_free_buffer(buf)
	if uint64(buf.len) > math.MaxInt32 {
		return nil, &SDKError{
			Code:     CodeInvalidEncoding,
			Category: CategoryInvalidInput,
			Message:  "native buffer length exceeds int32 bound",
		}
	}
	b := C.GoBytes(unsafe.Pointer(buf.data), C.int(buf.len))
	s := string(b)
	return &s, nil
}

// allocCStrArray validates and allocates a C array of C strings; caller MUST call cleanup on success.
func allocCStrArray(items []string, name string) (**C.char, C.size_t, func(), error) {
	n := len(items)
	if n == 0 {
		return nil, 0, func() {}, nil
	}
	if err := checkSliceLenInt32(n, name); err != nil {
		return nil, 0, func() {}, err
	}
	for _, s := range items {
		if err := validateCString(s, name); err != nil {
			return nil, 0, func() {}, err
		}
	}
	ptrSize := unsafe.Sizeof((*C.char)(nil))
	if uint64(n) > math.MaxUint64/uint64(ptrSize) {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  name + " array size overflows",
		}
	}
	raw := C.malloc(C.size_t(n) * C.size_t(ptrSize))
	if raw == nil {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "native allocation failed for " + name,
		}
	}
	cArr := unsafe.Slice((**C.char)(raw), n)
	for i, s := range items {
		cs := C.CString(s)
		if cs == nil {
			for j := 0; j < i; j++ {
				C.free(unsafe.Pointer(cArr[j]))
			}
			C.free(raw)
			return nil, 0, func() {}, &SDKError{
				Code:     CodeInvalidInput,
				Category: CategoryInvalidInput,
				Message:  "native allocation failed for " + name,
			}
		}
		cArr[i] = cs
	}
	cleanup := func() {
		for _, p := range cArr {
			C.free(unsafe.Pointer(p))
		}
		C.free(raw)
	}
	return (**C.char)(raw), C.size_t(n), cleanup, nil
}

func (c *Client) requireHandle() (*C.cr_client_t, error) {
	if c == nil || c.ptr == nil {
		return nil, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "client handle is closed",
		}
	}
	return c.ptr, nil
}

func (p *Policy) requireHandle() (*C.cr_policy_t, error) {
	if p == nil || p.ptr == nil {
		return nil, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "policy handle is closed",
		}
	}
	return p.ptr, nil
}

// Init creates a new Client handle from explicit configuration.
func Init(cfg ClientConfig) (*Client, error) {
	if C.cr_abi_version() != C.CR_ABI_VERSION {
		return nil, &SDKError{
			Code:     CodeCapabilityUnavailable,
			Category: CategoryCapabilityUnavailable,
			Message:  "incompatible libcipherrep_ffi ABI version",
		}
	}
	if err := checkSafeInt(cfg.SupportedMajor, "supported_major"); err != nil {
		return nil, err
	}
	if err := checkSafeInt(cfg.Limits.MaxInputBytes, "max_input_bytes"); err != nil {
		return nil, err
	}
	if err := checkSafeInt(cfg.Limits.MaxListLength, "max_list_length"); err != nil {
		return nil, err
	}

	knownPtr, knownCount, freeKnown, err := allocCStrArray(cfg.KnownCriticalFields, "known_critical_fields")
	if err != nil {
		return nil, err
	}
	defer freeKnown()
	capsPtr, capsCount, freeCaps, err := allocCStrArray(cfg.Capabilities, "capabilities")
	if err != nil {
		return nil, err
	}
	defer freeCaps()

	cCfg := C.cr_init_config_t{
		struct_size:           C.size_t(unsafe.Sizeof(C.cr_init_config_t{})),
		supported_major:       C.int64_t(cfg.SupportedMajor),
		max_input_bytes:       C.int64_t(cfg.Limits.MaxInputBytes),
		max_list_length:       C.int64_t(cfg.Limits.MaxListLength),
		known_critical_fields: knownPtr,
		known_critical_count:  knownCount,
		capabilities:          capsPtr,
		capabilities_count:    capsCount,
	}
	var handle *C.cr_client_t
	rc := C.cr_init(&cCfg, &handle)
	if rc != C.CR_OK {
		if rc == C.CR_ERR_CAPABILITY_UNAVAILABLE {
			return nil, errorFromCode(rc, "D3", "D4")
		}
		return nil, errorFromCode(rc)
	}
	return &Client{ptr: handle}, nil
}

// NegotiateVersion checks an incoming protocol version and critical field list.
func (c *Client) NegotiateVersion(major, minor int64, criticalFields []string) (VerificationResult, error) {
	h, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	if err := checkSafeIntEncoding(major, "major"); err != nil {
		return VerificationResult{}, err
	}
	if err := checkSafeIntEncoding(minor, "minor"); err != nil {
		return VerificationResult{}, err
	}
	critPtr, critCount, freeCrit, err := allocCStrArray(criticalFields, "critical_fields")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeCrit()

	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_negotiate_version(h, C.int64_t(major), C.int64_t(minor), critPtr, critCount, &out)
	if rc != C.CR_OK {
		return VerificationResult{}, errorFromCode(rc)
	}
	return VerificationResult{
		Status: statusFromC(out.status),
		Reason: reasonFromC(out.reason),
		Mock:   bool(out.mock),
	}, nil
}

// LoadPolicy parses and binds a strict UTF-8 I-JSON policy document.
func (c *Client) LoadPolicy(policyJSON []byte) (*Policy, error) {
	h, err := c.requireHandle()
	if err != nil {
		return nil, err
	}
	if err := checkSliceLenInt32(len(policyJSON), "policy_json"); err != nil {
		return nil, err
	}
	var bytesPtr *C.uint8_t
	if len(policyJSON) > 0 {
		bytesPtr = (*C.uint8_t)(unsafe.Pointer(&policyJSON[0]))
	}
	var pol *C.cr_policy_t
	rc := C.cr_policy_load(h, bytesPtr, C.size_t(len(policyJSON)), &pol)
	if rc != C.CR_OK {
		return nil, errorFromCode(rc)
	}
	var needed C.size_t
	idRC := C.cr_policy_id(pol, nil, 0, &needed)
	if idRC != C.CR_ERR_BUFFER_TOO_SMALL {
		C.cr_policy_free(pol)
		if idRC == C.CR_OK {
			return nil, &SDKError{
				Code:     CodeInvalidEncoding,
				Category: CategoryInvalidInput,
				Message:  "unexpected CR_OK on policy ID size probe",
			}
		}
		return nil, errorFromCode(idRC)
	}
	if needed == 0 || uint64(needed) > math.MaxInt32 {
		C.cr_policy_free(pol)
		return nil, &SDKError{
			Code:     CodeInvalidEncoding,
			Category: CategoryInvalidInput,
			Message:  "invalid policy ID buffer size",
		}
	}
	buf := make([]byte, int(needed))
	var written C.size_t
	idRC2 := C.cr_policy_id(pol, (*C.char)(unsafe.Pointer(&buf[0])), needed, &written)
	if idRC2 != C.CR_OK {
		C.cr_policy_free(pol)
		return nil, errorFromCode(idRC2)
	}
	if written > needed {
		C.cr_policy_free(pol)
		return nil, &SDKError{
			Code:     CodeInvalidEncoding,
			Category: CategoryInvalidInput,
			Message:  "invalid policy ID written length",
		}
	}
	return &Policy{
		ptr:      pol,
		policyID: string(buf[:int(written)]),
	}, nil
}

// EvaluatePolicy evaluates noncryptographic MOCK R0 arithmetic over ratings.
func (c *Client) EvaluatePolicy(policy *Policy, ratings []int64) (VerificationResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	ph, err := policy.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	if err := checkSliceLenInt32(len(ratings), "ratings"); err != nil {
		return VerificationResult{}, err
	}
	var ratingsPtr *C.int64_t
	var cRatings []C.int64_t
	if len(ratings) > 0 {
		cRatings = make([]C.int64_t, len(ratings))
		for i, r := range ratings {
			cRatings[i] = C.int64_t(r)
		}
		ratingsPtr = &cRatings[0]
	}
	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_evaluate_policy(ch, ph, ratingsPtr, C.size_t(len(ratings)), &out)
	if rc != C.CR_OK {
		return VerificationResult{}, errorFromCode(rc)
	}
	return VerificationResult{
		Status: statusFromC(out.status),
		Reason: reasonFromC(out.reason),
		Mock:   bool(out.mock),
	}, nil
}

// CheckPolicyBinding checks presentation binding fields against a loaded Policy.
func (c *Client) CheckPolicyBinding(policy *Policy, presented PresentedBinding) (VerificationResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	ph, err := policy.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	cPol, err := cStringChecked(presented.PolicyID, "policy_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cPol))
	cDom, err := cStringChecked(presented.DomainID, "domain_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cDom))
	cSuite, err := cStringChecked(presented.SuiteID, "suite_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cSuite))
	cAud, err := cStringChecked(presented.AudienceID, "audience_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cAud))

	cPres := C.cr_presented_binding_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_presented_binding_t{})),
		policy_id:   cPol,
		domain_id:   cDom,
		suite_id:    cSuite,
		audience_id: cAud,
	}
	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_check_policy_binding(ch, ph, &cPres, &out)
	if rc != C.CR_OK {
		return VerificationResult{}, errorFromCode(rc)
	}
	return VerificationResult{
		Status: statusFromC(out.status),
		Reason: reasonFromC(out.reason),
		Mock:   bool(out.mock),
	}, nil
}

// CheckFreshness checks presentation freshness and replay against caller-supplied now and seenChallenges.
func (c *Client) CheckFreshness(policy *Policy, pres FreshnessPresentation, now int64, seenChallenges []string) (VerificationResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	ph, err := policy.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	cChallenge, err := cStringChecked(pres.ChallengeID, "challenge_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cChallenge))
	seenPtr, seenCount, freeSeen, err := allocCStrArray(seenChallenges, "seen_challenges")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeSeen()

	cPres := C.cr_freshness_presentation_t{
		struct_size:   C.size_t(unsafe.Sizeof(C.cr_freshness_presentation_t{})),
		issued_at:     C.int64_t(pres.IssuedAt),
		expires_at:    C.int64_t(pres.ExpiresAt),
		snapshot_time: C.int64_t(pres.SnapshotTime),
		challenge_id:  cChallenge,
	}
	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_check_freshness(ch, ph, &cPres, C.int64_t(now), seenPtr, seenCount, &out)
	if rc != C.CR_OK {
		return VerificationResult{}, errorFromCode(rc)
	}
	return VerificationResult{
		Status: statusFromC(out.status),
		Reason: reasonFromC(out.reason),
		Mock:   bool(out.mock),
	}, nil
}

// LifecycleApplyEvent applies one explicit lifecycle event to a state machine instance.
func (c *Client) LifecycleApplyEvent(ev LifecycleEvent) (LifecycleResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return LifecycleResult{}, err
	}
	cMachine, err := cStringChecked(string(ev.Machine), "machine")
	if err != nil {
		return LifecycleResult{}, err
	}
	defer C.free(unsafe.Pointer(cMachine))
	cState, err := cStringChecked(ev.CurrentState, "current_state")
	if err != nil {
		return LifecycleResult{}, err
	}
	defer C.free(unsafe.Pointer(cState))
	cEvent, err := cStringChecked(ev.Event, "event")
	if err != nil {
		return LifecycleResult{}, err
	}
	defer C.free(unsafe.Pointer(cEvent))

	cEv := C.cr_lifecycle_event_t{
		struct_size:   C.size_t(unsafe.Sizeof(C.cr_lifecycle_event_t{})),
		machine:       cMachine,
		current_state: cState,
		event:         cEvent,
	}
	out := C.cr_lifecycle_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_lifecycle_result_t{})),
	}
	rc := C.cr_lifecycle_apply_event(ch, &cEv, &out)
	if rc != C.CR_OK {
		C.cr_free_buffer(out.next_state)
		if rc == C.CR_ERR_CAPABILITY_UNAVAILABLE {
			return LifecycleResult{}, errorFromCode(rc, "B15")
		}
		return LifecycleResult{}, errorFromCode(rc)
	}
	next, err := consumeBuffer(out.next_state)
	if err != nil {
		return LifecycleResult{}, err
	}
	nextStr := ""
	if next != nil {
		nextStr = *next
	}
	return LifecycleResult{
		NextState:        nextStr,
		IdempotentReplay: bool(out.idempotent_replay),
	}, nil
}

// VerifyPresentation is BLOCKED by D3 and D4 and always fails closed.
func (c *Client) VerifyPresentation(policy *Policy, in PresentationInput) (VerificationResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	ph, err := policy.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	if err := checkSliceLenInt32(len(in.Presentation), "presentation"); err != nil {
		return VerificationResult{}, err
	}
	if err := checkSliceLenInt32(len(in.Challenge), "challenge"); err != nil {
		return VerificationResult{}, err
	}
	var presPtr, chalPtr *C.uint8_t
	if len(in.Presentation) > 0 {
		rawPres := C.CBytes(in.Presentation)
		if rawPres == nil {
			return VerificationResult{}, &SDKError{
				Code:     CodeInvalidInput,
				Category: CategoryInvalidInput,
				Message:  "native allocation failed for presentation",
			}
		}
		defer C.free(rawPres)
		presPtr = (*C.uint8_t)(rawPres)
	}
	if len(in.Challenge) > 0 {
		rawChal := C.CBytes(in.Challenge)
		if rawChal == nil {
			return VerificationResult{}, &SDKError{
				Code:     CodeInvalidInput,
				Category: CategoryInvalidInput,
				Message:  "native allocation failed for challenge",
			}
		}
		defer C.free(rawChal)
		chalPtr = (*C.uint8_t)(rawChal)
	}
	cAud, err := cStringChecked(in.Audience, "audience")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cAud))
	cSnapID, err := cStringChecked(in.Snapshot.SnapshotID, "snapshot_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cSnapID))
	cSnapVer, err := cStringChecked(in.Snapshot.PolicyVersion, "policy_version")
	if err != nil {
		return VerificationResult{}, err
	}
	defer C.free(unsafe.Pointer(cSnapVer))

	cIn := C.cr_presentation_input_t{
		struct_size:             C.size_t(unsafe.Sizeof(C.cr_presentation_input_t{})),
		presentation_bytes:      presPtr,
		presentation_len:        C.size_t(len(in.Presentation)),
		challenge_bytes:         chalPtr,
		challenge_len:           C.size_t(len(in.Challenge)),
		audience:                cAud,
		snapshot_id:             cSnapID,
		snapshot_epoch:          C.int64_t(in.Snapshot.Epoch),
		snapshot_policy_version: cSnapVer,
		now_unix_seconds:        C.int64_t(in.NowUnixSeconds),
	}
	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_verify_presentation(ch, ph, &cIn, &out)
	if rc == C.CR_OK {
		return VerificationResult{}, &SDKError{
			Code:      CodeCapabilityUnavailable,
			Category:  CategoryCapabilityUnavailable,
			BlockedBy: []string{"D3", "D4"},
			Message:   "verify_presentation is blocked pending D3 and D4",
		}
	}
	return VerificationResult{}, errorFromCode(rc, "D3", "D4")
}

// ValidateCredential is BLOCKED by D3 and D4 and always fails closed.
func (c *Client) ValidateCredential(in CredentialInput) (VerificationResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	if err := checkSliceLenInt32(len(in.CredentialBytes), "credential_bytes"); err != nil {
		return VerificationResult{}, err
	}
	var credPtr *C.uint8_t
	if len(in.CredentialBytes) > 0 {
		rawCred := C.CBytes(in.CredentialBytes)
		if rawCred == nil {
			return VerificationResult{}, &SDKError{
				Code:     CodeInvalidInput,
				Category: CategoryInvalidInput,
				Message:  "native allocation failed for credential_bytes",
			}
		}
		defer C.free(rawCred)
		credPtr = (*C.uint8_t)(rawCred)
	}
	cIn := C.cr_credential_input_t{
		struct_size:      C.size_t(unsafe.Sizeof(C.cr_credential_input_t{})),
		credential_bytes: credPtr,
		credential_len:   C.size_t(len(in.CredentialBytes)),
	}
	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_validate_credential(ch, &cIn, &out)
	if rc == C.CR_OK {
		return VerificationResult{}, &SDKError{
			Code:      CodeCapabilityUnavailable,
			Category:  CategoryCapabilityUnavailable,
			BlockedBy: []string{"D3", "D4"},
			Message:   "validate_credential is blocked pending D3 and D4",
		}
	}
	return VerificationResult{}, errorFromCode(rc, "D3", "D4")
}

// ConformanceRun executes one noncryptographic fixture document through the Rust C ABI.
func (c *Client) ConformanceRun(profile string, fixtureJSON []byte) (ConformanceResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return ConformanceResult{}, err
	}
	if err := checkSliceLenInt32(len(fixtureJSON), "fixture_json"); err != nil {
		return ConformanceResult{}, err
	}
	var cProf *C.char
	if profile != "" {
		var err error
		cProf, err = cStringChecked(profile, "profile")
		if err != nil {
			return ConformanceResult{}, err
		}
		defer C.free(unsafe.Pointer(cProf))
	}
	var bytesPtr *C.uint8_t
	if len(fixtureJSON) > 0 {
		bytesPtr = (*C.uint8_t)(unsafe.Pointer(&fixtureJSON[0]))
	}
	out := C.cr_conformance_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_conformance_result_t{})),
	}
	rc := C.cr_conformance_run(ch, cProf, bytesPtr, C.size_t(len(fixtureJSON)), &out)
	if rc != C.CR_OK {
		C.cr_free_buffer(out.fixture_id)
		C.cr_free_buffer(out.final_state)
		return ConformanceResult{}, errorFromCode(rc)
	}
	fid, fidErr := consumeBuffer(out.fixture_id)
	fstate, fstateErr := consumeBuffer(out.final_state)
	if fidErr != nil {
		return ConformanceResult{}, fidErr
	}
	if fstateErr != nil {
		return ConformanceResult{}, fstateErr
	}
	fidStr := ""
	if fid != nil {
		fidStr = *fid
	}
	return ConformanceResult{
		FixtureID:  fidStr,
		Status:     statusFromC(out.status),
		Reason:     reasonFromC(out.reason),
		FinalState: fstate,
	}, nil
}
