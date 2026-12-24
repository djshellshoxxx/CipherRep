package cipherrep

import (
	"errors"
	"testing"
)

// A library fault or unknown value must not be reported as the caller's input.
func TestNativeFaultsAreNotInvalidInput(t *testing.T) {
	_, maskErr := checksFromMask(0x20)
	_, _, statusErr := verdictFromC(999, 0)
	_, _, reasonErr := verdictFromC(2, 999)
	for name, err := range map[string]error{
		"internal panic":   errorFromCode(-2),
		"buffer too small": errorFromCode(-1),
		"unknown code":     errorFromCode(999),
		"unknown check":    maskErr,
		"unknown status":   statusErr,
		"unknown reason":   reasonErr,
		"unknown category": &SDKError{Code: CodeInvalidInput, Category: "UNKNOWN"},
	} {
		if !errors.Is(err, ErrNativeLibrary) || errors.Is(err, ErrInvalidInput) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	var native *NativeError
	if !errors.As(errorFromCode(-2), &native) || native.RC != -2 {
		t.Fatalf("expected NativeError with RC -2, got %+v", native)
	}
	// Known bits are removed, so RC names only what the binding does not know.
	_, err := checksFromMask(0x21)
	if !errors.As(err, &native) || native.RC != 0x20 {
		t.Fatalf("expected NativeError with RC 0x20, got %v", err)
	}
	if _, err := retentionStateFromLabel("archived"); !errors.Is(err, ErrNativeLibrary) {
		t.Fatalf("expected a native library error for an unknown state, got %v", err)
	}
	for _, st := range []RetentionState{RetentionStateRetained, RetentionStateExpiredPurgeEligible, RetentionStatePurged} {
		if got, err := retentionStateFromLabel(string(st)); err != nil || got != st {
			t.Fatalf("state %q: got %q, %v", st, got, err)
		}
	}
}

// The native limits run before the version number range, as in the Rust facade.
func TestLimitsApplyBeforeVersionNumberRange(t *testing.T) {
	c, err := Init(ClientConfig{SupportedMajor: 1, Limits: ResourceLimits{MaxInputBytes: 1024}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, v := range [][2]int64{{MaxSafeInt + 1, 0}, {1, MinSafeInt - 1}} {
		var sdkErr *SDKError
		_, err = c.NegotiateVersion(v[0], v[1], []string{"policy-id"})
		if !errors.As(err, &sdkErr) || sdkErr.Code != CodeInvalidInput {
			t.Errorf("%v over the list limit: got %v", v, err)
		}
		_, err = c.NegotiateVersion(v[0], v[1], nil)
		if !errors.As(err, &sdkErr) || sdkErr.Code != CodeInvalidEncoding {
			t.Errorf("%v: got %v", v, err)
		}
	}
}
