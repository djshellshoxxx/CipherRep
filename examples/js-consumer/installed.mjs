/**
 * Consumer of the installed `@cipherrep/sdk-v0` package (NONCRYPTOGRAPHIC / MOCK).
 *
 * Run it from a directory that has the packed tarball installed. It imports by
 * package name and resolves the WASM file through the `./wasm` export.
 */

import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import {
  CipherRepError,
  handleRelease,
  init,
  loadPolicy,
  loadWasm,
  verifyPresentation,
  wasmBackend,
} from "@cipherrep/sdk-v0";

const wasmPath = createRequire(import.meta.url).resolve("@cipherrep/sdk-v0/wasm");
await loadWasm({ moduleOrPath: await readFile(wasmPath) });

const handle = init({
  supportedMajor: 1,
  knownCriticalFields: [],
  capabilities: [],
  limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
});
const policy = loadPolicy(handle, JSON.stringify({
  policy_id: "market-trade-v1",
  domain_id: "marketplace.trade",
  audience_id: "verifier-1",
  allowed_suites: ["suite-a"],
  threshold: 90,
  minimum_count: 20,
  max_snapshot_age: 100,
  protocol_major: 1,
}));

let code = "NONE";
try {
  verifyPresentation(handle, policy, {
    presentation: new Uint8Array([1]),
    challenge: new Uint8Array([2]),
    audience: "verifier-1",
    snapshot: { snapshotId: "snap-1", epoch: 1, policyVersion: "v1" },
    nowUnixSeconds: 1_700_000_000,
  });
} catch (err) {
  if (!(err instanceof CipherRepError)) throw err;
  code = err.code;
} finally {
  handleRelease(policy);
  handleRelease(handle);
}

console.log(JSON.stringify({ backend: wasmBackend(), verify_presentation_code: code }));
