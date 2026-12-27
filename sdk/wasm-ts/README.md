# CipherRep Rust/WASM browser SDK (PROVISIONAL / NONCRYPTOGRAPHIC)

`src/index.mjs` is a thin ES module binding over the real Rust facade
`crates/cipherrep-sdk`, compiled through `crates/cipherrep-wasm`. JavaScript
marshals calls and checks handle lifetimes; it does not implement reputation,
verifier, lifecycle, pipeline, retention, or fixture decisions. The former
JavaScript implementation remains available in Git history.

The compiled artifact must be built locally. There is no JavaScript fallback,
remote runtime code download, npm publication, or deployment in this package.
The project remains **UNLICENSED**, private, MOCK and provisional. D1–D5 remain
open; a successful mock result never authorizes a real reputation claim.

A sample policy document and the member table are in [First program](../README.md#first-program).

## Build and test

Install the repository Rust toolchain with `wasm32-unknown-unknown` and
`wasm-bindgen-cli` exactly `0.2.130`, then run from the repository root:

```sh
python3 tools/build_wasm.py
node --test sdk/wasm-ts/test/sdk.test.mjs sdk/wasm-ts/test/parity.test.mjs
```

The helper checks the CLI version, builds the locked Rust workspace target and
writes generated ESM, WASM and declarations to `sdk/wasm-ts/pkg/`. Generated build
output is untracked; source, Cargo lockfile and the pinned toolchain reproduce it.
To use the package outside this repository, build it, then pack and install the tarball locally. It stays private and UNLICENSED, and is PROVISIONAL / NONCRYPTOGRAPHIC.

```sh
python3 tools/build_wasm.py
mkdir -p /tmp/cipherrep-dist
(cd sdk/wasm-ts && npm pack --offline --pack-destination /tmp/cipherrep-dist)
npm install --offline /tmp/cipherrep-dist/cipherrep-sdk-v0-0.1.0.tgz   # in the consumer project
```

In Node, resolve the WASM file through the `./wasm` export:

```js
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { loadWasm } from '@cipherrep/sdk-v0';

const wasmPath = createRequire(import.meta.url).resolve('@cipherrep/sdk-v0/wasm');
await loadWasm({ moduleOrPath: await readFile(wasmPath) });
```

## Explicit initialization

In a browser served from the same origin as the local generated artifact:

```js
import { loadWasm, init, wasmBackend } from './sdk/wasm-ts/src/index.mjs';
await loadWasm();
console.log(wasmBackend()); // rust-wasm only after successful instantiation
const client = init({
  supportedMajor: 1,
  knownCriticalFields: [],
  capabilities: [],
  limits: { maxInputBytes: 1048576, maxListLength: 10000 },
});
// Existing synchronous contract operations use this Rust-owned client.
client.free();
```

Node consumers pass local bytes explicitly, using `await loadWasm({ moduleOrPath:
readFileSync(wasmPath) })`. Browsers can also supply bytes, a `Response`, or a
`WebAssembly.Module`. Loading creates no implicit client and reads no clock,
configuration, storage, or environment. The loader reports
`CAPABILITY_UNAVAILABLE` when artifacts are missing or corrupt, with the loader's
own error as `cause`; calling `init` before loading fails with the same code. The core operation API stays synchronous.

The v0 SDK ignores extra configuration members. Omitting `knownCriticalFields`
sets it to an empty list, so check its spelling when using untyped JavaScript.
The Reference Studio bridge rejects unknown configuration and limit names. It
accepts `knownCritical` as a local alias and defaults to `["policy-id", "audience"]`.

Raw policy and fixture JSON is passed to Rust unchanged so duplicate keys,
negative zero, unsafe integers, float notation and malformed UTF-8 retain their
strict-parser meaning. `transport.mjs` retains the public strict JSON utility and
error metadata from the original target; it contains no protocol algorithms.

## Lifecycle replay

`lifecycleReplay(client, machine, events)` passes a list of event labels to the
Rust facade and returns `{ status, reason, finalState }`, starting from the
machine's initial state. An empty list reports that state. A second consume
reports `DUPLICATE_AUTHORIZATION`, matching the `P05-lifecycle` fixtures, whereas
`lifecycleApplyEvent` throws `AUTHORIZATION_ALREADY_CONSUMED`.

## Input limits

The WASM adapter throws `INVALID_INPUT` for a request whose JSON transport is far
larger than `limits` allows, before decoding it. This is a coarse bound and not
the `maxInputBytes` budget, which only the Rust facade applies. `lifecycleReplay`,
`evaluatePolicy` and `evaluateDiversity` check `maxListLength` before decoding
list items. Under a `no_expiry` retention policy, a `ttl` other than absent,
`null` or `0` yields `INVALID / INVALID_ENCODING`.

## Capability limits

- `verifyPresentation` and `validateCredential` call the Rust facade and always
  fail with `CAPABILITY_UNAVAILABLE`, recording D3/D4. Their opaque bytes are
  deliberately not decoded while those decisions remain open.
- Undecided `snapshot` and `presentation` lifecycle machines remain unavailable
  under B15. `CONTINUE` and `mock: true` never authorize a claim.
- Handle `free()` drops Rust-owned data, is idempotent, and prevents reuse.
  Foreign or fabricated handles are rejected before crossing into WASM.
- Returned buffers and metadata are copies. No secret zeroization, privacy,
  freshness or revocation guarantee is claimed (D3/D5).
- Experimental communications cryptography is outside this module and is never
  imported. CR-COM retention here is the existing noncryptographic policy model.

Contract: [contract.v0.json](../contracts/contract.v0.json).
Target mapping: [wasm-typescript.md](../contracts/targets/wasm-typescript.md).
