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
}
