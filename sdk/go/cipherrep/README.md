# CipherRep Go Binding (PROVISIONAL / NONCRYPTOGRAPHIC)

Thin `cgo` binding over the portable C ABI (`sdk/c/cipherrep.h` / `libcipherrep_ffi`).
Implements the unblocked noncryptographic operations from
[contract.v0.json](../../contracts/contract.v0.json) per
[targets/go.md](../../contracts/targets/go.md).

`cipherrep.h` in this directory is a copy of `sdk/c/cipherrep.h`, so that `go mod vendor`
and module fetches get the header. Edit the `sdk/c` file and copy it here; `TestHeaderMatchesC`
fails when the two differ. The shared library is not part of the module.

A sample policy document and the member table are in [First program](../../README.md#first-program).

## Scope & Declared Limitations

- Requires `CGO_ENABLED=1` and a C toolchain; does not build with `CGO_ENABLED=0`.
- Synchronous API only in v0 (`context.Context` cancellation is not supported).
- Does not reimplement protocol logic or cryptography in Go.
- `VerifyPresentation` and `ValidateCredential` always fail closed with
  `ErrCapabilityUnavailable` citing open owner decisions `D3` and `D4`.
- Secret zeroization is blocked by `D3`; privacy/freshness/revocation claims are blocked by `D5`.

## Results and Metadata

- `VerificationResult.ChecksPassed` names the gates a passing call ran, in check order:
  `version_gate`, `policy_binding`, `freshness`, `lifecycle`, `mock_r0_arithmetic`. It is
  empty when the call did not pass. `PolicyID` is nil for version negotiation.
- Because of the slice field, `VerificationResult` values cannot be compared with `==`.
- `LifecycleReplay` replays an `authorization` or `contribution` event sequence. A refused
  sequence is `INVALID` with a reason. `snapshot` and `presentation` return
  `ErrCapabilityUnavailable` pending `B15`.
- `NegotiateVersionClaim` returns a `VersionDecision`. `Accepted` means the gate returned
  `CONTINUE`.
- `Client` getters: `SupportedMajor`, `Limits`, `Capabilities`. `Policy` getters:
  `PolicyID`, `DomainID`, `AudienceID`, `AllowedSuites`, `Threshold`, `MinimumCount`,
  `MaxSnapshotAge`. They are read once at creation and still answer after `Close`.
- `KnownProfiles` lists the conformance profile labels.

## Errors

A contract error is an `*SDKError` that matches its category sentinel with `errors.Is`.
A negative return code from the native library, or a code, status, reason or check bit
this binding does not know, is a `*NativeError` that matches `ErrNativeLibrary` and no
category sentinel.

## Concurrency

`Client` and `Policy` may be used from several goroutines. `Close` waits for calls in
progress on that handle; calls made after it return the closed-handle error.

## Linking

By default the module links `-lcipherrep_ffi` and the search path comes from `CGO_LDFLAGS`.
With the `cipherrep_pkgconfig` build tag the flags come from the `cipherrep.pc` file of a
local install (Linux only) and `CGO_LDFLAGS` is not needed:

```bash
python3 -I tools/install_native.py --prefix "$PREFIX"
PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig" go build -tags cipherrep_pkgconfig ./...
LD_LIBRARY_PATH="$PREFIX/lib" ./your-program
```

Run `install_native.py` from the repository root and `go build` from your module. The tag
does not set an rpath; using one or `LD_LIBRARY_PATH` is the consumer's choice. The header compiled
against is still the module's copy, so install the library from the same revision.

## Local Use

The module is not published. In your `go.mod`, require it and point it at your checkout of this repository:

```
require github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep v0.0.0

replace github.com/djshellshoxxx/CipherRep/sdk/go/cipherrep => /path/to/CipherRep/sdk/go/cipherrep
```

## Running Tests

Build the C ABI shared library first, then run `go test`:

```bash
cargo build -p cipherrep-ffi --locked
(cd sdk/go/cipherrep && \
  CGO_LDFLAGS="-L$(pwd)/../../../target/debug -lcipherrep_ffi -Wl,-rpath,$(pwd)/../../../target/debug" \
  go test -v ./...)
```
