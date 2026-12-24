# Third-party notices: `cipherrep-dcbor`

The prototype codecs, line tools and harness use no external package in any language: the Rust
`Cargo.lock` holds only the crate itself, `go/go.mod` has no requirements, `js/package.json` has no
dependencies and the Python files import the standard library only.

The `ciborium` comparison is a separate workspace with its own
[notices](oracle-ciborium/THIRD-PARTY-NOTICES.md).

Hex examples in `vectors/` are transcribed from RFC 8949, Appendix A, Appendix F.1 and section 4.2.
