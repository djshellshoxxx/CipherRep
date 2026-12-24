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

// VersionClaim holds an incoming protocol version header.
type VersionClaim struct {
	Major          int64
	Minor          int64
	CriticalFields []string
}

// PipelineLifecycleTrace is one lifecycle precondition trace checked in stage 4 of EvaluatePipeline.
type PipelineLifecycleTrace struct {
	Machine LifecycleMachine
	Events  []string
}

// PipelineInput is the typed input to EvaluatePipeline (P10-pipeline, PROVISIONAL).
type PipelineInput struct {
	Version          VersionClaim
	PresentedBinding PresentedBinding
	Presentation     FreshnessPresentation
	Now              int64
	LifecycleTraces  []PipelineLifecycleTrace
	Ratings          []int64
}

// RecordClass separates conversational messages from required reputation evidence (CR-COM-001).
type RecordClass string

const (
	RecordClassConversationalMessage RecordClass = "conversational_message"
	RecordClassReputationEvidence    RecordClass = "reputation_evidence"
)

// ExpiryMode names a participant-configured local expiry policy mode (CR-COM-retention).
type ExpiryMode string

const (
	ExpiryModeNoExpiry  ExpiryMode = "no_expiry"
	ExpiryModeAfterSend ExpiryMode = "after_send"
	ExpiryModeAfterRead ExpiryMode = "after_read"
)

// ExpiryPolicy configures participant local expiry (CR-COM-retention).
type ExpiryPolicy struct {
	Mode ExpiryMode
	TTL  int64
}

// RetentionAction names the action requested during retention evaluation.
type RetentionAction string

const (
	RetentionActionEvaluate RetentionAction = "evaluate"
	RetentionActionPurge    RetentionAction = "purge"
)

// RetentionState is the resulting state of the CR-COM-001 messaging retention state machine.
type RetentionState string

const (
	RetentionStateRetained             RetentionState = "retained"
	RetentionStateExpiredPurgeEligible RetentionState = "expired_purge_eligible"
	RetentionStatePurged               RetentionState = "purged"
)

// RetentionInput is the typed input to EvaluateRetention (CR-COM-retention, PROVISIONAL).
type RetentionInput struct {
	RecordClass     RecordClass
	Policy          ExpiryPolicy
	SentAt          int64
	ReadAt          *int64
	Now             int64
	RequestedAction RetentionAction
}

// RetentionResult is the outcome of EvaluateRetention (never emits StatusValid).
type RetentionResult struct {
	Status VerifierStatus
	Reason *ErrorCode
	State  *RetentionState
	Mock   bool
}

// AuthorizesClaim always returns false: local retention evaluation never authorizes a claim.
func (r RetentionResult) AuthorizesClaim() bool {
	return false
}

// Provenance is the issuance provenance of a rating; only native is eligible (P11, PROVISIONAL).
type Provenance string

const (
	ProvenanceNative   Provenance = "native"
	ProvenanceImported Provenance = "imported"
	ProvenanceLegacy   Provenance = "legacy"
	ProvenanceExternal Provenance = "external"
	ProvenanceWrapped  Provenance = "wrapped"
)

// DiversityContribution is one rating row. Formatting redacts CounterpartyID.
type DiversityContribution struct {
	CounterpartyID string
	Rating         int64
	Provenance     Provenance
}

// String redacts the counterparty identifier.
func (d DiversityContribution) String() string {
	return fmt.Sprintf("{CounterpartyID:[REDACTED; %d bytes] Rating:%d Provenance:%s}", len(d.CounterpartyID), d.Rating, d.Provenance)
}

// GoString redacts the counterparty identifier under %#v.
func (d DiversityContribution) GoString() string {
	return d.String()
}

// DiversityPolicy holds candidate diversity thresholds (P11, PROVISIONAL).
type DiversityPolicy struct {
	MinUniqueCounterparties int64
	RepeatK                 int64
	MinRepeatCounterparties int64
	PerCounterpartyCap      int64
	MinSaturatedDepth       int64
	MinTotalRatings         int64
}

// DiversityResult holds candidate integer metrics; not fraud probabilities or proof of non-collusion.
type DiversityResult struct {
	Status               VerifierStatus
	Reason               *ErrorCode
	UniqueCounterparties uint64
	RepeatCounterparties uint64
	SaturatedDepth       uint64
	TotalRatings         uint64
	Mock                 bool
}

// AuthorizesClaim always returns false: diversity checks never authorize a claim.
func (r DiversityResult) AuthorizesClaim() bool {
	return false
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

// allocCrStr validates UTF-8/no-NUL/int32 bounds and allocates a C-heap byte buffer for cr_str_t.
func allocCrStr(s, name string) (C.cr_str_t, func(), error) {
	if err := validateCString(s, name); err != nil {
		return C.cr_str_t{}, func() {}, err
	}
	if len(s) == 0 {
		return C.cr_str_t{data: nil, len: 0}, func() {}, nil
	}
	raw := C.CBytes([]byte(s))
	if raw == nil {
		return C.cr_str_t{}, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "native allocation failed for " + name,
		}
	}
	return C.cr_str_t{
		data: (*C.uint8_t)(raw),
		len:  C.size_t(len(s)),
	}, func() { C.free(raw) }, nil
}

// allocCrStrArray validates and allocates a C array of cr_str_t views; caller MUST invoke cleanup.
func allocCrStrArray(items []string, name string) (*C.cr_str_t, C.size_t, func(), error) {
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
	elemSize := unsafe.Sizeof(C.cr_str_t{})
	if uint64(n) > math.MaxUint64/uint64(elemSize) {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  name + " array size overflows",
		}
	}
	raw := C.malloc(C.size_t(n) * C.size_t(elemSize))
	if raw == nil {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "native allocation failed for " + name,
		}
	}
	cArr := unsafe.Slice((*C.cr_str_t)(raw), n)
	for i, s := range items {
		if len(s) == 0 {
			cArr[i] = C.cr_str_t{data: nil, len: 0}
			continue
		}
		buf := C.CBytes([]byte(s))
		if buf == nil {
			for j := 0; j < i; j++ {
				if cArr[j].data != nil {
					C.free(unsafe.Pointer(cArr[j].data))
				}
			}
			C.free(raw)
			return nil, 0, func() {}, &SDKError{
				Code:     CodeInvalidInput,
				Category: CategoryInvalidInput,
				Message:  "native allocation failed for " + name,
			}
		}
		cArr[i] = C.cr_str_t{data: (*C.uint8_t)(buf), len: C.size_t(len(s))}
	}
	cleanup := func() {
		for _, v := range cArr {
			if v.data != nil {
				C.free(unsafe.Pointer(v.data))
			}
		}
		C.free(raw)
	}
	return (*C.cr_str_t)(raw), C.size_t(n), cleanup, nil
}

// allocLifecycleTraces allocates a C array of cr_lifecycle_trace_t structs on the C heap.
func allocLifecycleTraces(traces []PipelineLifecycleTrace) (*C.cr_lifecycle_trace_t, C.size_t, func(), error) {
	n := len(traces)
	if n == 0 {
		return nil, 0, func() {}, nil
	}
	if err := checkSliceLenInt32(n, "lifecycle_traces"); err != nil {
		return nil, 0, func() {}, err
	}
	if n > math.MaxInt/2 {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "lifecycle_traces cleanup capacity overflows",
		}
	}
	elemSize := unsafe.Sizeof(C.cr_lifecycle_trace_t{})
	if uint64(n) > math.MaxUint64/uint64(elemSize) {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "lifecycle_traces array size overflows",
		}
	}
	raw := C.malloc(C.size_t(n) * C.size_t(elemSize))
	if raw == nil {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "native allocation failed for lifecycle_traces",
		}
	}
	cArr := unsafe.Slice((*C.cr_lifecycle_trace_t)(raw), n)
	cleanups := make([]func(), 0, n*2)
	rollback := func() {
		for i := len(cleanups) - 1; i >= 0; i-- {
			cleanups[i]()
		}
		C.free(raw)
	}
	for i, tr := range traces {
		mView, freeM, err := allocCrStr(string(tr.Machine), "machine")
		if err != nil {
			rollback()
			return nil, 0, func() {}, err
		}
		cleanups = append(cleanups, freeM)
		evPtr, evCount, freeEv, err := allocCrStrArray(tr.Events, "events")
		if err != nil {
			rollback()
			return nil, 0, func() {}, err
		}
		cleanups = append(cleanups, freeEv)
		cArr[i] = C.cr_lifecycle_trace_t{
			struct_size:  C.size_t(unsafe.Sizeof(C.cr_lifecycle_trace_t{})),
			machine:      mView,
			events:       evPtr,
			events_count: evCount,
		}
	}
	return (*C.cr_lifecycle_trace_t)(raw), C.size_t(n), rollback, nil
}

// allocInt64Array allocates a C array of int64_t values on the C heap (cgo pointer-rule safe).
func allocInt64Array(values []int64, name string) (*C.int64_t, C.size_t, func(), error) {
	n := len(values)
	if n == 0 {
		return nil, 0, func() {}, nil
	}
	if err := checkSliceLenInt32(n, name); err != nil {
		return nil, 0, func() {}, err
	}
	elemSize := unsafe.Sizeof(C.int64_t(0))
	if uint64(n) > math.MaxUint64/uint64(elemSize) {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  name + " array size overflows",
		}
	}
	raw := C.malloc(C.size_t(n) * C.size_t(elemSize))
	if raw == nil {
		return nil, 0, func() {}, &SDKError{
			Code:     CodeInvalidInput,
			Category: CategoryInvalidInput,
			Message:  "native allocation failed for " + name,
		}
	}
	cArr := unsafe.Slice((*C.int64_t)(raw), n)
	for i, v := range values {
		cArr[i] = C.int64_t(v)
	}
	return (*C.int64_t)(raw), C.size_t(n), func() { C.free(raw) }, nil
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

// EvaluatePipeline runs the full P10 noncryptographic verification pipeline against policy and seenChallenges.
// All-pass yields StatusContinue (never StatusValid).
func (c *Client) EvaluatePipeline(policy *Policy, in PipelineInput, seenChallenges []string) (VerificationResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}
	ph, err := policy.requireHandle()
	if err != nil {
		return VerificationResult{}, err
	}

	critPtr, critCount, freeCrit, err := allocCrStrArray(in.Version.CriticalFields, "critical_fields")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeCrit()

	polView, freePol, err := allocCrStr(in.PresentedBinding.PolicyID, "policy_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freePol()

	domView, freeDom, err := allocCrStr(in.PresentedBinding.DomainID, "domain_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeDom()

	suiteView, freeSuite, err := allocCrStr(in.PresentedBinding.SuiteID, "suite_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeSuite()

	audView, freeAud, err := allocCrStr(in.PresentedBinding.AudienceID, "audience_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeAud()

	chalView, freeChal, err := allocCrStr(in.Presentation.ChallengeID, "challenge_id")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeChal()

	seenPtr, seenCount, freeSeen, err := allocCrStrArray(seenChallenges, "seen_challenges")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeSeen()

	tracesPtr, tracesCount, freeTraces, err := allocLifecycleTraces(in.LifecycleTraces)
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeTraces()

	ratingsPtr, ratingsLen, freeRatings, err := allocInt64Array(in.Ratings, "ratings")
	if err != nil {
		return VerificationResult{}, err
	}
	defer freeRatings()

	cIn := C.cr_pipeline_input_t{
		struct_size:            C.size_t(unsafe.Sizeof(C.cr_pipeline_input_t{})),
		version_major:          C.int64_t(in.Version.Major),
		version_minor:          C.int64_t(in.Version.Minor),
		critical_fields:        critPtr,
		critical_count:         critCount,
		policy_id:              polView,
		domain_id:              domView,
		suite_id:               suiteView,
		audience_id:            audView,
		issued_at:              C.int64_t(in.Presentation.IssuedAt),
		expires_at:             C.int64_t(in.Presentation.ExpiresAt),
		snapshot_time:          C.int64_t(in.Presentation.SnapshotTime),
		challenge_id:           chalView,
		now:                    C.int64_t(in.Now),
		lifecycle_traces:       tracesPtr,
		lifecycle_traces_count: tracesCount,
		ratings:                ratingsPtr,
		ratings_len:            ratingsLen,
	}
	out := C.cr_verification_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_verification_result_t{})),
	}
	rc := C.cr_evaluate_pipeline(ch, ph, &cIn, seenPtr, seenCount, &out)
	if rc != C.CR_OK {
		if rc == C.CR_ERR_CAPABILITY_UNAVAILABLE {
			return VerificationResult{}, errorFromCode(rc, "B15")
		}
		return VerificationResult{}, errorFromCode(rc)
	}
	return VerificationResult{
		Status: statusFromC(out.status),
		Reason: reasonFromC(out.reason),
		Mock:   bool(out.mock),
	}, nil
}

// EvaluateRetention evaluates CR-COM-001 message expiry and evidence retention rules (never emits StatusValid).
func (c *Client) EvaluateRetention(in RetentionInput) (RetentionResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return RetentionResult{}, err
	}

	rcView, freeRC, err := allocCrStr(string(in.RecordClass), "record_class")
	if err != nil {
		return RetentionResult{}, err
	}
	defer freeRC()

	actView, freeAct, err := allocCrStr(string(in.RequestedAction), "requested_action")
	if err != nil {
		return RetentionResult{}, err
	}
	defer freeAct()

	if err := validateCString(string(in.Policy.Mode), "policy.mode"); err != nil {
		return RetentionResult{}, err
	}

	var mode C.int32_t
	switch in.Policy.Mode {
	case ExpiryModeNoExpiry:
		if in.Policy.TTL != 0 {
			mode = -1
		} else {
			mode = C.CR_EXPIRY_NO_EXPIRY
		}
	case ExpiryModeAfterSend:
		mode = C.CR_EXPIRY_AFTER_SEND
	case ExpiryModeAfterRead:
		mode = C.CR_EXPIRY_AFTER_READ
	default:
		mode = -1
	}

	hasReadAt := in.ReadAt != nil
	var readAt int64
	if hasReadAt {
		readAt = *in.ReadAt
	}

	cIn := C.cr_retention_input_t{
		struct_size:      C.size_t(unsafe.Sizeof(C.cr_retention_input_t{})),
		record_class:     rcView,
		policy_mode:      mode,
		policy_ttl:       C.int64_t(in.Policy.TTL),
		sent_at:          C.int64_t(in.SentAt),
		has_read_at:      C.bool(hasReadAt),
		read_at:          C.int64_t(readAt),
		now:              C.int64_t(in.Now),
		requested_action: actView,
	}
	out := C.cr_retention_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_retention_result_t{})),
	}
	rc := C.cr_evaluate_retention(ch, &cIn, &out)
	if rc != C.CR_OK {
		C.cr_free_buffer(out.final_state)
		return RetentionResult{}, errorFromCode(rc)
	}
	stateStr, err := consumeBuffer(out.final_state)
	if err != nil {
		return RetentionResult{}, err
	}
	var statePtr *RetentionState
	if stateStr != nil {
		st := RetentionState(*stateStr)
		statePtr = &st
	}
	return RetentionResult{
		Status: statusFromC(out.status),
		Reason: reasonFromC(out.reason),
		State:  statePtr,
		Mock:   bool(out.mock),
	}, nil
}

// EvaluateDiversity evaluates P11 candidate diversity metrics (passing is CONTINUE, never VALID).
func (c *Client) EvaluateDiversity(contributions []DiversityContribution, policy DiversityPolicy) (DiversityResult, error) {
	ch, err := c.requireHandle()
	if err != nil {
		return DiversityResult{}, err
	}
	n := len(contributions)
	if err := checkSliceLenInt32(n, "contributions"); err != nil {
		return DiversityResult{}, err
	}

	var cRows *C.cr_diversity_contribution_t
	var frees []func()
	defer func() {
		for _, free := range frees {
			free()
		}
	}()
	if n > 0 {
		raw := C.calloc(C.size_t(n), C.size_t(unsafe.Sizeof(C.cr_diversity_contribution_t{})))
		if raw == nil {
			return DiversityResult{}, &SDKError{
				Code:     CodeInvalidInput,
				Category: CategoryInvalidInput,
				Message:  "native allocation failed for contributions",
			}
		}
		frees = append(frees, func() { C.free(raw) })
		cRows = (*C.cr_diversity_contribution_t)(raw)
		cSlice := unsafe.Slice(cRows, n)
		for i, item := range contributions {
			id, freeID, err := allocCrStr(item.CounterpartyID, "counterparty_id")
			if err != nil {
				return DiversityResult{}, err
			}
			frees = append(frees, freeID)
			prov, freeProv, err := allocCrStr(string(item.Provenance), "provenance")
			if err != nil {
				return DiversityResult{}, err
			}
			frees = append(frees, freeProv)
			cSlice[i] = C.cr_diversity_contribution_t{
				struct_size:     C.size_t(unsafe.Sizeof(C.cr_diversity_contribution_t{})),
				counterparty_id: id,
				rating:          C.int64_t(item.Rating),
				provenance:      prov,
			}
		}
	}

	cIn := C.cr_diversity_input_t{
		struct_size:               C.size_t(unsafe.Sizeof(C.cr_diversity_input_t{})),
		contributions:             cRows,
		contributions_count:       C.size_t(n),
		min_unique_counterparties: C.int64_t(policy.MinUniqueCounterparties),
		repeat_k:                  C.int64_t(policy.RepeatK),
		min_repeat_counterparties: C.int64_t(policy.MinRepeatCounterparties),
		per_counterparty_cap:      C.int64_t(policy.PerCounterpartyCap),
		min_saturated_depth:       C.int64_t(policy.MinSaturatedDepth),
		min_total_ratings:         C.int64_t(policy.MinTotalRatings),
	}
	out := C.cr_diversity_result_t{
		struct_size: C.size_t(unsafe.Sizeof(C.cr_diversity_result_t{})),
	}
	if rc := C.cr_evaluate_diversity(ch, &cIn, &out); rc != C.CR_OK {
		return DiversityResult{}, errorFromCode(rc)
	}
	return DiversityResult{
		Status:               statusFromC(out.status),
		Reason:               reasonFromC(out.reason),
		UniqueCounterparties: uint64(out.unique_counterparties),
		RepeatCounterparties: uint64(out.repeat_counterparties),
		SaturatedDepth:       uint64(out.saturated_depth),
		TotalRatings:         uint64(out.total_ratings),
		Mock:                 bool(out.mock),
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

	// Skip copying opaque presentation/challenge byte slices to C heap on unconditionally blocked D3/D4 op.
	cIn := C.cr_presentation_input_t{
		struct_size:             C.size_t(unsafe.Sizeof(C.cr_presentation_input_t{})),
		presentation_bytes:      nil,
		presentation_len:        0,
		challenge_bytes:         nil,
		challenge_len:           0,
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
	// Skip copying opaque credential byte slice to C heap on unconditionally blocked D3/D4 op.
	cIn := C.cr_credential_input_t{
		struct_size:      C.size_t(unsafe.Sizeof(C.cr_credential_input_t{})),
		credential_bytes: nil,
		credential_len:   0,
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
