# CipherRep Go Binding (PROVISIONAL / NONCRYPTOGRAPHIC)

Thin `cgo` binding over the portable C ABI (`sdk/c/cipherrep.h` / `libcipherrep_ffi`).
Implements the unblocked noncryptographic operations from
[contract.v0.json](../../contracts/contract.v0.json) per
[targets/go.md](../../contracts/targets/go.md).

## Scope & Declared Limitations

- Requires `CGO_ENABLED=1` and a C toolchain; does not build with `CGO_ENABLED=0`.
- Synchronous API only in v0 (`context.Context` cancellation is not supported).
- Does not reimplement protocol logic or cryptography in Go.
- `VerifyPresentation` and `ValidateCredential` always fail closed with
  `ErrCapabilityUnavailable` citing open owner decisions `D3` and `D4`.
- Secret zeroization is blocked by `D3`; privacy/freshness/revocation claims are blocked by `D5`.

## Running Tests

Build the C ABI shared library first, then run `go test`:

```bash
cargo build -p cipherrep-ffi --locked
(cd sdk/go/cipherrep && \
  CGO_LDFLAGS="-L$(pwd)/../../../target/debug -lcipherrep_ffi -Wl,-rpath,$(pwd)/../../../target/debug" \
  go test -v ./...)
```
