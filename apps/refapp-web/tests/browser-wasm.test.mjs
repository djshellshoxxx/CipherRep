import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createStudioServer } from "../server.mjs";

async function openStudio(t, { artifactFailure } = {}) {
  const server = createStudioServer();
  if (artifactFailure) {
    const [serve] = server.listeners("request");
    server.off("request", serve);
    server.on("request", (req, res) => {
      if (req.url === "/sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm") {
        if (artifactFailure === "missing") res.writeHead(404).end();
        else res.writeHead(200, { "Content-Type": "application/wasm" }).end("corrupt");
        return;
      }
      serve(req, res);
    });
  }
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));

  const profile = await mkdtemp(join(tmpdir(), "cipherrep-studio-"));
  const chrome = spawn(process.env.CHROME_BIN || "google-chrome", [
    "--headless", "--disable-gpu", "--disable-background-networking",
    "--remote-debugging-pipe", `--user-data-dir=${profile}`, "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"] });
  const closed = new Promise((resolve) => chrome.once("close", resolve));
  t.after(async () => {
    const forceClose = setTimeout(() => chrome.kill("SIGKILL"), 2000);
    try {
      chrome.kill();
      await closed;
    } finally {
      clearTimeout(forceClose);
      await rm(profile, { recursive: true, force: true });
    }
  });
  await once(chrome, "spawn");

  // Chrome's DevTools pipe uses null-delimited JSON messages.
  let nextId = 1;
  let partial = "";
  let stderr = "";
  const pending = new Map();
  const pageEvents = new EventEmitter();
  const rejectPending = (error) => pending.forEach(({ reject }) => reject(error));
  chrome.stdio[2].setEncoding("utf8");
  chrome.stdio[2].on("data", (chunk) => { stderr = (stderr + chunk).slice(-4096); });
  chrome.stdio[3].on("error", rejectPending);
  chrome.stdio[4].on("error", rejectPending);
  chrome.once("close", (code) => rejectPending(new Error(`Chromium exited (${code})\n${stderr}`)));
  chrome.stdio[4].setEncoding("utf8");
  chrome.stdio[4].on("data", (chunk) => {
    const messages = (partial + chunk).split("\0");
    partial = messages.pop();
    for (const message of messages) {
      const { id, error, result, method, sessionId } = JSON.parse(message);
      if (method === "Page.loadEventFired") pageEvents.emit(sessionId);
      const callback = pending.get(id);
      if (!callback) continue;
      pending.delete(id);
      if (error) callback.reject(new Error(error.message));
      else callback.resolve(result);
    }
  });
  async function send(method, params = {}, sessionId) {
    const id = nextId++;
    let timeout;
    try {
      return await new Promise((resolve, reject) => {
        timeout = setTimeout(() => reject(new Error(`Chromium command timed out: ${method}\n${stderr}`)), 5000);
        pending.set(id, { resolve, reject });
        chrome.stdio[3].write(JSON.stringify({ id, method, params, sessionId }) + "\0");
      });
    } finally {
      clearTimeout(timeout);
      pending.delete(id);
    }
  }
  const { targetId } = await send("Target.createTarget", { url: "about:blank" });
  const { sessionId } = await send("Target.attachToTarget", { targetId, flatten: true });
  await send("Page.enable", {}, sessionId);
  await send("Page.addScriptToEvaluateOnNewDocument", { source: `
    globalThis.studioWasmInstances = 0;
    for (const method of ["instantiate", "instantiateStreaming"]) {
      const original = WebAssembly[method];
      WebAssembly[method] = async (...args) => {
        const result = await original(...args);
        if ((result.instance ?? result) instanceof WebAssembly.Instance) studioWasmInstances++;
        return result;
      };
    }
  ` }, sessionId);
  await Promise.all([
    once(pageEvents, sessionId, { signal: AbortSignal.timeout(5000) }),
    send("Page.navigate", { url: `http://127.0.0.1:${server.address().port}/#panel-scenarios` }, sessionId),
  ]);

  async function evaluate(expression) {
    const reply = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
    assert.equal(reply.exceptionDetails, undefined, reply.result.description);
    return reply.result.value;
  }
  const expected = artifactFailure ? "CAPABILITY_UNAVAILABLE" : "Rust/WASM SDK loaded";
  for (let attempt = 0; attempt < 100; attempt++) {
    if (await evaluate(`document.querySelector("#studio-sdk-status")?.textContent.includes(${JSON.stringify(expected)})`)) {
      return evaluate;
    }
    await delay(50);
  }
  assert.fail(`Expected studio status ${expected}, got ${await evaluate(`document.querySelector("#studio-sdk-status")?.textContent`)}`);
}

async function fixture(path) {
  return JSON.parse(await readFile(new URL(`../../../tests/fixtures/${path}.json`, import.meta.url), "utf8"));
}

test("Chromium instantiates the Rust/WASM SDK, matches all 144 approved fixtures, and renders Studio outcomes", { timeout: 20_000 }, async (t) => {
  const evaluate = await openStudio(t);
  assert.equal(await evaluate("studioWasmInstances"), 1);
  const root = new URL("../../../tests/fixtures/", import.meta.url);
  const paths = (await readdir(root, { recursive: true })).map((path) => path.replaceAll("\\", "/"))
    .filter((path) => path.endsWith(".json") && !path.startsWith("schema/")).sort();
  assert.equal(paths.length, 144);
  const documents = await Promise.all(paths.map((path) => readFile(new URL(path, root), "utf8")));
  const expectedFixtures = documents.map((document) => JSON.parse(document));
  const { backend, results } = await evaluate(`(async () => {
    const sdk = await import('/sdk/wasm-ts/src/index.mjs');
    const handle = sdk.init({
      supportedMajor: 1, knownCriticalFields: ['policy-id', 'audience'], capabilities: ['clock', 'storage'],
      limits: { maxInputBytes: 1024 * 1024, maxListLength: 10_000 },
    });
    try {
      const documents = ${JSON.stringify(documents)};
      return { backend: sdk.wasmBackend(), results: documents.map((document) =>
        sdk.conformanceRun(handle, JSON.parse(document).profile, document)) };
    } finally {
      sdk.handleRelease(handle);
    }
  })()`);
  assert.equal(backend, "rust-wasm");
  assert.equal(results.length, expectedFixtures.length);
  results.forEach((res, idx) => {
    const { fixture_id: id, expected } = expectedFixtures[idx];
    assert.equal(res.fixtureId, id);
    assert.equal(res.status, expected.status, id);
    assert.equal(res.reason, expected.reason ?? null, id);
    assert.equal(res.finalState, expected.final_state ?? null, id);
  });

  assert.equal(await evaluate("document.querySelectorAll('#panel-scenarios tbody tr').length"), 25);
  assert.equal(await evaluate(`Array.from(document.querySelectorAll('[role="tabpanel"]')).every(
    panel => panel.contains(document.getElementById(panel.getAttribute('aria-labelledby')))
  )`), true);
  assert.equal(await evaluate(`document.querySelectorAll('[role="tabpanel"]').length`), 6);

  for (const [id, path] of [
    ["DS-001", "arithmetic/arithmetic-spec-pass-1800-of-20"],
    ["DS-007", "freshness/fresh-replayed-challenge"],
    ["DS-015", "lifecycle/life-auth-issue-revoke"],
    ["DS-023", null],
  ]) {
    const envelope = await evaluate(`(() => {
      const panel = document.querySelector('#panel-scenarios');
      const row = Array.from(panel.querySelectorAll('tbody tr')).find(row => row.cells[0].textContent === '${id}');
      row.querySelector('button').click();
      return JSON.parse(panel.querySelector('.json-preview').textContent);
    })()`);
    assert.equal(envelope.mode, "MOCK", id);
    assert.equal(envelope.crypto, "none", id);
    assert.notEqual(envelope.status, "VALID", id);
    const example = path ? await fixture(path) : null;
    assert.equal(envelope.fixture_id, example?.fixture_id ?? null, id);
    if (id === "DS-001") {
      assert.equal(example.expected.status, "VALID");
      assert.equal(envelope.arithmetic_gate, "PASS");
      assert.equal(envelope.authorizesClaim, false);
    } else if (id === "DS-007") {
      assert.equal(envelope.status, example.expected.status);
      assert.equal(envelope.reason, example.expected.reason);
    } else if (id === "DS-015") {
      assert.equal(envelope.lifecycle_gate, example.expected.status);
      assert.equal(envelope.final_state, example.expected.final_state);
    } else {
      assert.equal(envelope.gap, "GAP-C");
      assert.deepEqual(envelope.blockedBy, ["D3", "D4"]);
      assert.equal(envelope.sdk_gate_result.reason, "CAPABILITY_UNAVAILABLE");
    }
  }

  const pipelineRuns = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-verifier"]').click();
    const panel = document.querySelector('#panel-verifier');
    const run = Array.from(panel.querySelectorAll('button')).find(button => button.textContent === 'Run Full P10 Pipeline');
    const machine = document.querySelector('#vf-p10-machine');
    const threshold = document.querySelector('#vf-p10-threshold');
    const minimum = document.querySelector('#vf-p10-mincount');
    return [
      ['authorization', '90', '20'],
      ['snapshot', '90', '20'],
      ['presentation', '90', '20'],
      ['authorization', '90.5', '20'],
      ['authorization', '90', '0'],
      ['authorization', '90', '20.5'],
    ].map(([name, thresholdValue, count]) => {
      machine.value = name;
      threshold.value = thresholdValue;
      minimum.value = count;
      run.click();
      return JSON.parse(panel.querySelector('.json-preview').textContent);
    });
  })()`);
  assert.equal(pipelineRuns[0].status, "CONTINUE");
  for (const blocked of pipelineRuns.slice(1, 3)) {
    assert.equal(blocked.status, "INDETERMINATE");
    assert.equal(blocked.reason, "CAPABILITY_UNAVAILABLE");
    assert.deepEqual(blocked.blockedBy, ["B15"]);
    assert.equal(blocked.authorizesClaim, false);
  }
  for (const invalid of pipelineRuns.slice(3)) {
    assert.equal(invalid.status, "INVALID");
    assert.equal(invalid.reason, "INVALID_INPUT");
    assert.equal(invalid.authorizesClaim, false);
  }
});

for (const artifactFailure of ["missing", "corrupt"]) {
  test(`Chromium keeps the Studio fail-closed with a ${artifactFailure} WASM artifact`, { timeout: 20_000 }, async (t) => {
    const evaluate = await openStudio(t, { artifactFailure });
    assert.equal(await evaluate("studioWasmInstances"), 0);
    assert.equal(await evaluate("document.querySelectorAll('#panel-scenarios tbody tr').length"), 0);
    assert.equal(await evaluate(`Boolean(document.querySelector('[data-panel-target="panel-scenarios"]'))`), true);
    const state = await evaluate(`(async () => {
      const sdk = await import('/sdk/wasm-ts/src/index.mjs');
      let errorCode;
      try { sdk.init({ supportedMajor: 1 }); }
      catch (error) { errorCode = error.code; }
      return { backend: sdk.wasmBackend(), errorCode };
    })()`);
    assert.deepEqual(state, { backend: "unavailable", errorCode: "CAPABILITY_UNAVAILABLE" });
  });
}
