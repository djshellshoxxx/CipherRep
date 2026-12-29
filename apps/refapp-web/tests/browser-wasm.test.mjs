import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { mkdtemp, readFile, readdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { createStudioServer } from "../server.mjs";

// A cold runner can take well over 5 s to start Chromium, load the page or evaluate all fixtures.
const CDP_TIMEOUT_MS = 30_000;

async function openStudio(t, { artifactFailure, overrides = {} } = {}) {
  const server = createStudioServer();
  if (artifactFailure) {
    overrides["/sdk/wasm-ts/pkg/cipherrep_wasm_bg.wasm"] = (res) => {
      if (artifactFailure === "missing") res.writeHead(404).end();
      else res.writeHead(200, { "Content-Type": "application/wasm" }).end("corrupt");
    };
  }
  const [serve] = server.listeners("request");
  server.off("request", serve);
  server.on("request", (req, res) => (overrides[req.url] ? overrides[req.url](res) : serve(req, res)));
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const closeServer = () => new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections();
  });
  t.after(closeServer);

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
  const consoleErrors = [];
  const requests = [];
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
      const { id, error, result, method, params, sessionId } = JSON.parse(message);
      if (method === "Page.loadEventFired") pageEvents.emit(sessionId);
      if (method === "Network.requestWillBeSent") requests.push(params.request.url);
      if (method === "Runtime.consoleAPICalled" && params?.type === "error") {
        consoleErrors.push(params.args?.map((a) => a.value ?? a.description).join(" ") || "console.error");
      }
      if (method === "Runtime.exceptionThrown") {
        consoleErrors.push(params?.exceptionDetails?.text || "uncaught exception");
      }
      const callback = pending.get(id);
      if (!callback) continue;
      pending.delete(id);
      if (error) callback.reject(new Error(error.message));
      else callback.resolve(result);
    }
  });
  async function send(method, params = {}, sessionId, timeoutMs = CDP_TIMEOUT_MS) {
    const id = nextId++;
    let timeout;
    try {
      return await new Promise((resolve, reject) => {
        timeout = setTimeout(() => reject(new Error(`Chromium command timed out: ${method}\n${stderr}`)), timeoutMs);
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
  await send("Runtime.enable", {}, sessionId);
  await send("Network.enable", {}, sessionId);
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
    once(pageEvents, sessionId, { signal: AbortSignal.timeout(CDP_TIMEOUT_MS) }),
    send("Page.navigate", { url: `http://127.0.0.1:${server.address().port}/#panel-scenarios` }, sessionId),
  ]);

  async function evaluate(expression) {
    const reply = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId);
    assert.equal(reply.exceptionDetails, undefined, reply.result.description);
    return reply.result.value;
  }
  evaluate.consoleErrors = consoleErrors;
  evaluate.requests = requests;
  evaluate.origin = `http://127.0.0.1:${server.address().port}`;
  evaluate.closeServer = closeServer;
  evaluate.setViewport = async (width, height) => {
    await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: width < 600 }, sessionId);
    // Media query change listeners run with the next frame.
    await evaluate(`new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))`);
  };
  evaluate.setReducedMotion = () =>
    send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-reduced-motion", value: "reduce" }] }, sessionId);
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

test("Chromium instantiates the Rust/WASM SDK, matches all 204 approved fixtures, and renders Studio outcomes", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  assert.equal(await evaluate("studioWasmInstances"), 1);
  const root = new URL("../../../tests/fixtures/", import.meta.url);
  const paths = (await readdir(root, { recursive: true })).map((path) => path.replaceAll("\\", "/"))
    .filter((path) => path.endsWith(".json") && !path.startsWith("schema/")).sort();
  assert.equal(paths.length, 204);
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
  assert.equal(await evaluate(`document.querySelectorAll('[role="tabpanel"]').length`), 7);
  assert.equal(await evaluate(`document.querySelectorAll('[role="tab"]').length`), 7);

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
  assert.equal(pipelineRuns[0].pipeline_gate, "CONTINUE");
  assert.equal(pipelineRuns[0].status, null);
  for (const blocked of pipelineRuns.slice(1, 3)) {
    assert.equal(blocked.status, "INDETERMINATE");
    assert.equal(blocked.reason, "CAPABILITY_UNAVAILABLE");
    assert.deepEqual(blocked.blockedBy, ["B15"]);
    assert.equal(blocked.authorizesClaim, false);
  }
  for (const invalid of pipelineRuns.slice(3)) {
    assert.equal(invalid.status, "INVALID");
    assert.equal(invalid.authorizesClaim, false);
  }
  // The reason is the SDK's error code: non-integers are an encoding error, a zero count an input error.
  assert.deepEqual(pipelineRuns.slice(3).map((run) => run.reason), ["INVALID_ENCODING", "INVALID_INPUT", "INVALID_ENCODING"]);

  // Undecided lifecycle machines show the B15 block, with no state claim and no events to apply.
  const lifecycleViews = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-lifecycle"]').click();
    const panel = document.querySelector('#panel-lifecycle');
    const select = document.querySelector('#lc-machine-select');
    return ['snapshot', 'presentation'].map((machine) => {
      select.value = machine;
      select.dispatchEvent(new Event('change'));
      return {
        text: panel.textContent,
        envelope: JSON.parse(panel.querySelector('.json-preview').textContent),
        enabledEvents: Array.from(panel.querySelectorAll('button')).filter((b) => b.textContent.startsWith('Apply:') && !b.disabled).length,
      };
    });
  })()`);
  for (const view of lifecycleViews) {
    assert.ok(view.text.includes("blocked: B15"));
    assert.ok(!view.text.includes("Terminal state"));
    assert.ok(!view.text.includes("Current state"));
    assert.equal(view.enabledEvents, 0);
    assert.equal(view.envelope.lifecycle_gate, "INVALID");
    assert.deepEqual(view.envelope.blockedBy, ["B15"]);
  }

  // Interactive custom trace runner replays sequences live in Rust/WASM via lifecycleReplay.
  const customTraces = await evaluate(`(() => {
    const panel = document.querySelector('#panel-lifecycle');
    const select = document.querySelector('#lc-machine-select');
    const trace = document.querySelector('#lc-trace-input');
    const run = document.querySelector('#lc-trace-run-btn');
    select.value = 'authorization';
    select.dispatchEvent(new Event('change'));
    return ['issued, consumed', 'issued, consumed, consumed', 'consumed'].map((seq) => {
      trace.value = seq;
      run.click();
      return JSON.parse(panel.querySelector('.json-preview').textContent);
    });
  })()`);
  assert.equal(customTraces[0].lifecycle_gate, "CONTINUE");
  assert.equal(customTraces[0].final_state, "consumed");
  assert.equal(customTraces[1].lifecycle_gate, "INVALID");
  assert.equal(customTraces[1].reason, "DUPLICATE_AUTHORIZATION");
  assert.equal(customTraces[1].final_state, null);
  assert.equal(customTraces[2].lifecycle_gate, "INVALID");
  assert.equal(customTraces[2].reason, "INVALID_TRANSITION");
  assert.equal(customTraces[2].final_state, null);

  // Empty or out-of-range fields replace the previous result instead of passing or keeping it.
  const badInput = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-reputation"]').click();
    const panel = document.querySelector('#panel-reputation');
    const threshold = document.querySelector('#rep-threshold-input');
    const minimum = document.querySelector('#rep-mincount-input');
    const run = Array.from(panel.querySelectorAll('button')).find((b) => b.textContent === 'Evaluate R0 Policy Gate');
    const reputation = [['', '20'], ['101', '20'], ['90', '0'], ['90', '20']].map(([t, m]) => {
      threshold.value = t;
      minimum.value = m;
      run.click();
      return {
        envelope: JSON.parse(panel.querySelector('.json-preview').textContent),
        text: panel.textContent,
        invalid: Array.from(panel.querySelectorAll('[aria-invalid="true"]')).map((n) => n.id),
      };
    });
    document.querySelector('[data-panel-target="panel-verifier"]').click();
    const verifier = document.querySelector('#panel-verifier');
    const policy = document.querySelector('#vf-ver-policy');
    const previous = policy.value;
    policy.value = '';
    Array.from(verifier.querySelectorAll('button')).find((b) => b.textContent.startsWith('Run Pre-Gates')).click();
    const emptyPolicy = {
      envelope: JSON.parse(verifier.querySelector('.json-preview').textContent),
      invalid: policy.getAttribute('aria-invalid'),
    };
    // A gate preset refills the fields, so their invalid marks go too.
    Array.from(verifier.querySelectorAll('button')).find((b) => b.textContent.startsWith('DS-005:')).click();
    const afterPreset = { value: policy.value, invalid: verifier.querySelectorAll('[aria-invalid="true"]').length };
    policy.value = previous;
    // A rejection that comes back as an envelope marks the empty field too.
    const now = document.querySelector('#vf-now');
    now.value = '';
    document.querySelector('#vf-p10-run-btn').click();
    const emptyNow = now.getAttribute('aria-invalid');
    now.value = '1500';
    document.querySelector('#vf-p10-run-btn').click();
    return { reputation, emptyPolicy, afterPreset, emptyNow, restoredNow: now.getAttribute('aria-invalid') };
  })()`);
  const [emptyThreshold, highThreshold, zeroCount, restored] = badInput.reputation;
  for (const [view, field] of [[emptyThreshold, "rep-threshold-input"], [highThreshold, "rep-threshold-input"], [zeroCount, "rep-mincount-input"]]) {
    assert.equal(view.envelope.status, "INVALID");
    assert.equal(view.envelope.arithmetic_gate, undefined);
    assert.ok(!view.text.includes("Gate Result"));
    assert.deepEqual(view.invalid, [field]);
  }
  assert.equal(emptyThreshold.envelope.reason, "INVALID_ENCODING");
  assert.equal(highThreshold.envelope.reason, "INVALID_INPUT");
  assert.equal(restored.envelope.arithmetic_gate, "PASS");
  assert.deepEqual(restored.invalid, []);
  assert.equal(badInput.emptyPolicy.envelope.status, "INVALID");
  assert.equal(badInput.emptyPolicy.envelope.reason, "INVALID_INPUT");
  assert.equal(badInput.emptyPolicy.invalid, "true");
  assert.deepEqual(badInput.afterPreset, { value: "market-trade-v1", invalid: 0 });
  assert.equal(badInput.emptyNow, "true");
  assert.equal(badInput.restoredNow, null);

  // The P11 section starts empty, shows the integer counts for a preset, rejects non-native provenance, and rejects an empty field.
  const diversity = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-reputation"]').click();
    const section = document.querySelector('#rep-diversity-section');
    const before = section.querySelector('.json-preview');
    const click = (text) => Array.from(section.querySelectorAll('button')).find((b) => b.textContent === text).click();
    const view = () => ({
      envelope: JSON.parse(section.querySelector('.json-preview').textContent),
      counts: Array.from(section.querySelectorAll('dd')).map((n) => n.textContent),
    });
    click('Synthetic preset: 20 counterparties x 5');
    const preset = view();
    click('Synthetic preset: Non-native provenance (external)');
    const externalPreset = view();
    document.querySelector('#rep-div-repeatK').value = '';
    click('Evaluate P11 Diversity Gate');
    return { empty: before === null, preset, externalPreset, rejected: view() };
  })()`);
  assert.equal(diversity.empty, true);
  assert.equal(diversity.preset.envelope.diversity_gate, "CONTINUE");
  assert.equal(diversity.preset.envelope.status, null);
  assert.deepEqual(diversity.preset.counts, ["20", "20", "100", "100"]);
  assert.equal(diversity.externalPreset.envelope.diversity_gate, undefined);
  assert.equal(diversity.externalPreset.envelope.status, "INVALID");
  assert.equal(diversity.externalPreset.envelope.reason, "INVALID_ELIGIBILITY");
  assert.equal(diversity.rejected.envelope.diversity_gate, undefined);
  assert.equal(diversity.rejected.envelope.reason, "INVALID_ENCODING");
  assert.deepEqual(diversity.rejected.counts, []);

  // Exercise Panel 7 (Conformance Fixture Explorer & Offline Bundle Validator) in Chrome
  await evaluate(`document.querySelector('[data-panel-target="panel-conformance"]').click()`);
  let fixtureRowCount = 0;
  for (let attempt = 0; attempt < 100; attempt++) {
    fixtureRowCount = await evaluate(`document.querySelectorAll('#conf-fixture-table tbody tr').length`);
    if (fixtureRowCount === 204) break;
    await delay(50);
  }
  assert.equal(fixtureRowCount, 204, "Panel 7 must load all 204 fixtures from /api/fixtures");

  // Filter by R0-arithmetic and run arithmetic-spec-pass-1800-of-20 live in Rust/WASM
  await evaluate(`(() => {
    document.querySelector('[data-profile-filter="R0-arithmetic"]').click();
    const search = document.querySelector('#conf-search-input');
    search.value = 'arithmetic-spec-pass-1800-of-20';
    search.dispatchEvent(new Event('input', { bubbles: true }));
  })()`);
  assert.equal(await evaluate(`document.querySelectorAll('#conf-fixture-table tbody tr').length`), 1);

  await evaluate(`document.querySelector('#conf-fixture-table tbody tr button').click()`);
  let confState = null;
  for (let attempt = 0; attempt < 100; attempt++) {
    confState = await evaluate(`(() => {
      const panel = document.querySelector('#panel-conformance');
      const row = panel.querySelector('#conf-fixture-table tbody tr');
      const matchText = row?.cells[4]?.textContent?.trim();
      const latencyText = row?.cells[5]?.textContent?.trim();
      const pres = panel.querySelectorAll('.json-preview');
      if (matchText !== 'MATCH' || pres.length < 2) return null;
      return {
        matchText,
        latencyText,
        expectedCell: row.cells[2].textContent.trim(),
        actualCell: row.cells[3].textContent.trim(),
        rawFixture: JSON.parse(pres[1].textContent),
        wasmResult: JSON.parse(pres[0].textContent),
      };
    })()`);
    if (confState) break;
    await delay(50);
  }
  assert.ok(confState, "Panel 7 fixture run must render MATCH and raw/result JSON");
  assert.equal(confState.matchText, "MATCH");
  assert.match(confState.latencyText, /ms$/);
  assert.equal(confState.expectedCell, "VALID / null / null");
  assert.equal(confState.actualCell, "arithmetic_gate: PASS / null / null");
  assert.equal(confState.rawFixture.fixture_id, "arithmetic-spec-pass-1800-of-20");
  assert.equal(confState.wasmResult.mode, "MOCK");
  assert.equal(confState.wasmResult.arithmetic_gate, "PASS");
  assert.equal(confState.wasmResult.status, null);

  // Run Filtered Suite in Rust/WASM on P05-lifecycle (23 fixtures)
  await evaluate(`(() => {
    const search = document.querySelector('#conf-search-input');
    search.value = '';
    search.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('[data-profile-filter="P05-lifecycle"]').click();
    document.querySelector('#conf-run-filtered').click();
  })()`);
  let suiteMatched = false;
  for (let attempt = 0; attempt < 100; attempt++) {
    suiteMatched = await evaluate(`(() => {
      const panel = document.querySelector('#panel-conformance');
      return panel.textContent.includes('Matched: 23/23') && panel.textContent.includes('23 MATCH, 0 MISMATCH');
    })()`);
    if (suiteMatched) break;
    await delay(50);
  }
  assert.equal(suiteMatched, true, "Filtered suite run for P05-lifecycle must report 23/23 MATCH");

  // Reloading the index drops fixture text and results read before it.
  await evaluate(`Array.from(document.querySelectorAll('#panel-conformance button')).find((b) => b.textContent === 'Reload Fixture Index').click()`);
  let resultsCleared = false;
  for (let attempt = 0; attempt < 100; attempt++) {
    resultsCleared = await evaluate(`document.querySelector('#panel-conformance').textContent.includes('Matched: 0/0')`);
    if (resultsCleared) break;
    await delay(50);
  }
  assert.equal(resultsCleared, true);

  // An emptied clock field keeps the last clock value instead of reading as 0.
  const clockText = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-messaging"]').click();
    const input = document.querySelector('#crcom-clock-input');
    input.value = '';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    const text = document.querySelector('#panel-messaging').textContent;
    document.querySelector('[data-panel-target="panel-conformance"]').click();
    return text;
  })()`);
  assert.ok(clockText.includes("now = 1100s"));

  // Do not let the sandbox set readAt before the message's own sentAt.
  const preSend = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-messaging"]').click();
    const input = document.querySelector('#crcom-clock-input');
    input.value = '1000';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    const before = !!document.querySelector('#panel-messaging [data-focus-key="read:msg-002"]');
    input.value = '1010';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    const atSend = !!document.querySelector('#panel-messaging [data-focus-key="read:msg-002"]');
    input.value = '1100';
    input.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('[data-panel-target="panel-conformance"]').click();
    return { before, atSend };
  })()`);
  assert.deepEqual(preSend, { before: false, atSend: true });

  // Exercise Section B Offline Bundle Validator in Chrome
  const validBundleText = await evaluate(`(() => {
    document.querySelector('#conf-load-valid-sample').click();
    return document.querySelector('#panel-conformance').textContent;
  })()`);
  assert.ok(validBundleText.includes("VALID refapp-mock-v0 BUNDLE"));

  const panelChecks = await evaluate(`(() => {
    const input = document.querySelector('#conf-bundle-input');
    const { schema, mode, crypto, suite_id, banner } = JSON.parse(input.value);
    const check = (fields) => {
      input.value = JSON.stringify({ schema, mode, crypto, suite_id, banner, ...fields });
      document.querySelector('#conf-validate-bundle').click();
      return document.querySelector('#panel-conformance').textContent;
    };
    return [
      check({ fixture_id: 'test', status: 'INVALID', reason: 'POLICY_MISMATCH' }),
      check({ fixture_id: 'test', pipeline_gate: 'INVALID', status: 'INVALID' }),
      check({ operation: 'check', status: null, pipeline_gate: 'INVALID' }),
    ];
  })()`);
  assert.match(panelChecks[0], /STUDIO PREVIEW ONLY/);
  assert.match(panelChecks[0], /verify-bundle rejects this shape/);
  assert.doesNotMatch(panelChecks[0], /VALID refapp-mock-v0 BUNDLE/);
  assert.match(panelChecks[1], /REJECTED/);
  assert.match(panelChecks[2], /REJECTED/);

  const forgedBundleText = await evaluate(`(() => {
    document.querySelector('#conf-load-forged-sample').click();
    return document.querySelector('#panel-conformance').textContent;
  })()`);
  assert.ok(forgedBundleText.includes("REJECTED"));
  assert.ok(forgedBundleText.includes('status must NEVER be "VALID"'));

  // Responsive check at 375px and 1280px (zero horizontal overflow)
  for (const [width, height] of [[375, 812], [1280, 800]]) {
    await evaluate.setViewport(width, height);
    const overflow = await evaluate(`document.documentElement.scrollWidth > window.innerWidth`);
    assert.equal(overflow, false, `Horizontal overflow detected at ${width}x${height}`);
  }

  assert.deepEqual(evaluate.consoleErrors, [], `Unexpected console errors: ${evaluate.consoleErrors.join("; ")}`);
});

for (const artifactFailure of ["missing", "corrupt"]) {
  test(`Chromium keeps the Studio fail-closed with a ${artifactFailure} WASM artifact`, { timeout: 60_000 }, async (t) => {
    const evaluate = await openStudio(t, { artifactFailure });
    assert.equal(await evaluate("studioWasmInstances"), 0);
    assert.equal(await evaluate("document.querySelectorAll('#panel-scenarios tbody tr').length"), 0);
    assert.equal(await evaluate(`Boolean(document.querySelector('[data-panel-target="panel-scenarios"]'))`), true);
    const degraded = await evaluate(`(() => {
      document.querySelector('#conf-load-forged-sample').click();
      return {
        report: document.querySelector('#panel-conformance').textContent,
        validSampleDisabled: document.querySelector('#conf-load-valid-sample').disabled,
        retry: document.querySelector('#studio-sdk-retry')?.textContent,
        shortcutDisplay: getComputedStyle(document.querySelector('.shortcut-bar')).display,
        tabs: document.querySelectorAll('[role="tab"]').length,
      };
    })()`);
    assert.ok(degraded.report.includes("REJECTED"));
    assert.ok(degraded.report.includes('status must NEVER be "VALID"'));
    assert.equal(degraded.validSampleDisabled, true);
    assert.equal(degraded.retry, "Retry loading SDK");
    assert.equal(degraded.shortcutDisplay, "none");
    assert.equal(degraded.tabs, 0);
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

test("Chromium keeps the other workbenches and tabs when one panel fails to start", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t, {
    overrides: {
      "/src/panels/messaging.mjs": (res) =>
        res.writeHead(200, { "Content-Type": "application/javascript" })
          .end('export function initMessagingPanel() { throw new Error("injected panel failure"); }'),
    },
  });
  const state = await evaluate(`(() => {
    const panel = document.querySelector('#panel-messaging');
    return {
      alert: panel.querySelector('[role="alert"]')?.textContent,
      labelled: panel.contains(document.getElementById(panel.getAttribute('aria-labelledby'))),
      tabs: document.querySelectorAll('[role="tab"]').length,
      rows: document.querySelectorAll('#panel-scenarios tbody tr').length,
    };
  })()`);
  assert.match(state.alert, /failed to start/);
  assert.equal(state.labelled, true);
  assert.equal(state.tabs, 7);
  assert.equal(state.rows, 25);
  assert.equal(evaluate.consoleErrors.length, 1, evaluate.consoleErrors.join("; "));
});

test("Chromium keeps keyboard focus across re-renders, wires tab ARIA and handles Alt+digit by code", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  // The fixture index loads and announces on its own; wait so it cannot interleave below.
  for (let attempt = 0; attempt < 200; attempt++) {
    if (await evaluate(`document.querySelectorAll('#conf-fixture-table tbody tr').length === 204`)) break;
    await delay(50);
  }

  const aria = await evaluate(`Array.from(document.querySelectorAll('[role="tab"]')).map((tab) => ({
    li: tab.parentElement.getAttribute('role'),
    controls: tab.getAttribute('aria-controls') === tab.dataset.panelTarget,
    id: tab.id === 'tab-' + tab.dataset.panelTarget,
  }))`);
  assert.equal(aria.length, 7);
  for (const tab of aria) assert.deepEqual(tab, { li: "presentation", controls: true, id: true });

  assert.equal(await evaluate(`(() => {
    document.dispatchEvent(new KeyboardEvent('keydown', { altKey: true, code: 'Digit3', key: '£', bubbles: true }));
    return !document.querySelector('#panel-lifecycle').hidden;
  })()`), true);

  // [panel, data-focus-key to activate, where focus must end up]
  const cases = [
    ["panel-onboarding", "step:disclosure", "step:disclosure"],
    ["panel-lifecycle", "event:issued", "event:issued"],
    ["panel-verifier", "store:reset", "store:reset"],
    ["panel-scenarios", "inspect:DS-007", "inspect:DS-007"],
    ["panel-scenarios", "filter:STALE", "filter:STALE"],
    ["panel-conformance", "profile:P05-lifecycle", "profile:P05-lifecycle"],
    ["panel-messaging", "read:msg-002", null],
    ["panel-onboarding", "step:previous", null],
  ];
  for (const [panel, key, expected] of cases) {
    const after = await evaluate(`(async () => {
      document.querySelector('[data-panel-target="${panel}"]').click();
      const button = document.querySelector('#${panel} [data-focus-key="${key}"]');
      if (!button) return 'no control';
      button.focus();
      button.click();
      await new Promise((resolve) => setTimeout(resolve, 0));
      const active = document.activeElement;
      return { key: active.getAttribute('data-focus-key'), inPanel: document.querySelector('#${panel}').contains(active) };
    })()`);
    assert.deepEqual(after, { key: expected, inPanel: true }, `${panel} ${key}`);
  }

  // The same message twice is emptied and written again.
  const spoken = await evaluate(`(async () => {
    const region = document.querySelector('#studio-live-region');
    const seen = [];
    new MutationObserver(() => seen.push(region.textContent)).observe(region, { childList: true });
    const tab = document.querySelector('[data-panel-target="panel-messaging"]');
    const frame = () => new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
    tab.click(); await frame();
    tab.click(); await frame();
    const range = document.querySelector('#crcom-clock-range');
    for (const value of ['1500', '1600']) {
      range.value = value;
      range.dispatchEvent(new Event('input', { bubbles: true }));
    }
    await new Promise((resolve) => setTimeout(resolve, 700));
    return seen.filter(Boolean);
  })()`);
  assert.equal(spoken.length, 3, spoken.join(" | "));
  assert.equal(spoken[0], spoken[1]);
  assert.match(spoken[2], /^Clock set to 1600s; \d+ message\(s\) purged$/);
  assert.deepEqual(evaluate.consoleErrors, []);
});

test("Chromium requests only the local server and keeps typed input out of storage and the URL", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  const marker = "zzmarker7319";
  const observed = await evaluate(`(async () => {
    const marker = '${marker}';
    const open = (id) => document.querySelector('[data-panel-target="' + id + '"]').click();
    const type = (id, value) => {
      const field = document.querySelector(id);
      field.value = value;
      field.dispatchEvent(new Event('input', { bubbles: true }));
    };
    const click = (panel, text) => Array.from(document.querySelectorAll('#' + panel + ' button'))
      .find((b) => b.textContent.startsWith(text)).click();
    document.querySelector('[data-theme-choice="light"]').click();
    open('panel-reputation');
    type('#rep-ratings-input', marker);
    click('panel-reputation', 'Evaluate R0 Policy Gate');
    open('panel-lifecycle');
    type('#lc-holder-seed', marker);
    open('panel-verifier');
    type('#vf-ver-policy', marker);
    type('#vf-cid', marker);
    click('panel-verifier', 'Run & Record Challenge');
    type('#vf-pres-policy', marker);
    click('panel-verifier', 'Run & Record Challenge');
    click('panel-verifier', 'Run Full P10 Pipeline');
    open('panel-conformance');
    type('#conf-bundle-input', JSON.stringify({ note: marker }));
    document.querySelector('#conf-validate-bundle').click();
    open('panel-scenarios');
    let exported;
    const createObjectURL = URL.createObjectURL;
    URL.createObjectURL = (blob) => { exported = blob; return createObjectURL(blob); };
    click('panel-scenarios', 'Export refapp-mock-v0');
    URL.createObjectURL = createObjectURL;
    await new Promise((resolve) => setTimeout(resolve, 500));
    return {
      local: Object.keys(localStorage),
      session: Object.keys(sessionStorage),
      cookie: document.cookie,
      databases: (await indexedDB.databases()).length,
      href: location.href,
      exported: await exported.text(),
    };
  })()`);
  assert.deepEqual(observed.local, []);
  assert.deepEqual(observed.session, ["cdl-refapp-theme"]);
  const sample = new URL("../../../crates/cipherrep-refapp/tests/studio-export.sample.json", import.meta.url);
  assert.equal(`${observed.exported}\n`, await readFile(sample, "utf8"));
  assert.equal(observed.cookie, "");
  assert.equal(observed.databases, 0);
  assert.ok(!observed.href.includes(marker));
  assert.ok(evaluate.requests.some((url) => url.endsWith("cipherrep_wasm_bg.wasm")), "network events were collected");
  const external = evaluate.requests.filter((url) => !url.startsWith(`${evaluate.origin}/`) && !url.startsWith(`blob:${evaluate.origin}/`));
  assert.deepEqual(external, []);
  assert.deepEqual(evaluate.requests.filter((url) => url.includes(marker)), []);

  // With the server gone, the loaded page still validates a bundle and applies a lifecycle event.
  await evaluate.closeServer();
  const offline = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-conformance"]').click();
    document.querySelector('#conf-load-forged-sample').click();
    const report = document.querySelector('#panel-conformance').textContent;
    document.querySelector('[data-panel-target="panel-lifecycle"]').click();
    document.querySelector('#panel-lifecycle [data-focus-key="event:issued"]').click();
    return { report, lifecycle: JSON.parse(document.querySelector('#panel-lifecycle .json-preview').textContent) };
  })()`);
  assert.ok(offline.report.includes("REJECTED"));
  assert.equal(offline.lifecycle.lifecycle_gate, "CONTINUE");
});

test("Chromium keeps results in view after row and preset clicks, with one button name per row", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  await evaluate.setReducedMotion();
  for (let attempt = 0; attempt < 200; attempt++) {
    if (await evaluate(`document.querySelectorAll('#conf-fixture-table tbody tr').length === 204`)) break;
    await delay(50);
  }
  // Top edge of the result box inside the window, and the ID cell and button of one row inside the table box.
  await evaluate(`(() => {
    globalThis.inView = (node) => { const r = node.getBoundingClientRect(); return r.top >= 0 && r.top < innerHeight - 40; };
    globalThis.inBox = (node, box) => {
      const a = node.getBoundingClientRect(), b = box.getBoundingClientRect();
      return a.left >= b.left - 1 && a.right <= b.right + 1;
    };
  })()`);

  for (const [width, height] of [[1280, 900], [390, 844]]) {
    await evaluate.setViewport(width, height);
    for (const [panel, result] of [["panel-scenarios", ".result-panel"], ["panel-conformance", ".two-col .result-panel"]]) {
      const state = await evaluate(`(async () => {
        document.querySelector('[data-panel-target="${panel}"]').click();
        const root = document.querySelector('#${panel}');
        const wrap = () => root.querySelector('.table-wrap');
        const buttons = () => Array.from(wrap().querySelectorAll('tbody button'));
        const names = buttons().map((b) => b.getAttribute('aria-label'));
        const ids = Array.from(wrap().querySelectorAll('tbody tr'), (tr) => tr.querySelector('.row-id').textContent);
        wrap().scrollIntoView();
        const row = buttons()[1].closest('tr');
        const sideBySide = inBox(row.cells[0], wrap()) && inBox(buttons()[1], wrap());
        buttons().at(-1).focus();
        const scrolled = wrap().scrollTop;
        document.activeElement.click();
        const unmoved = wrap().scrollLeft === 0;
        for (let i = 0; i < 100 && !root.querySelector('${result}').textContent.includes(ids.at(-1)); i++) await new Promise((r) => setTimeout(r, 50));
        return {
          unmoved: unmoved && wrap().scrollLeft === 0,
          idReadable: wrap().querySelector('tbody td').getBoundingClientRect().width >= 48,
          names: names.every((name, i) => name?.includes(ids[i])) && new Set(names).size === names.length,
          sideBySide,
          region: [wrap().getAttribute('role'), wrap().tabIndex, Boolean(wrap().getAttribute('aria-label'))],
          capped: wrap().clientHeight < innerHeight && wrap().scrollHeight > wrap().clientHeight,
          kept: scrolled > 0 && Math.abs(wrap().scrollTop - scrolled) < 2,
          focused: document.activeElement === buttons().at(-1),
          resultInView: inView(root.querySelector('${result}')),
        };
      })()`);
      assert.deepEqual(state, {
        unmoved: true, idReadable: true, names: true, sideBySide: true, region: ["region", 0, true], capped: true, kept: true, focused: true, resultInView: true,
      }, `${panel} at ${width}x${height}`);
    }

    // From the top of the page, scroll only as far as the button needs, as a click does.
    for (const [panel, result] of [["panel-scenarios", ".result-panel"], ["panel-conformance", ".two-col .result-panel"]]) {
      const room = await evaluate(`(async () => {
        document.querySelector('[data-panel-target="${panel}"]').click();
        scrollTo(0, 0);
        const root = document.querySelector('#${panel}');
        const box = root.querySelector('${result}');
        const row = root.querySelector('.table-wrap tbody tr:nth-child(3)');
        const id = row.querySelector('.row-id').textContent;
        root.querySelector('.table-wrap').scrollTop = 0;
        row.querySelector('button').scrollIntoView({ block: 'nearest' });
        row.querySelector('button').click();
        for (let i = 0; i < 100 && !box.textContent.includes(id); i++) await new Promise((r) => setTimeout(r, 50));
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        return innerHeight - box.getBoundingClientRect().top;
      })()`);
      assert.ok(room >= 160, `${panel} at ${width}x${height}: ${room} px of the result are in view`);
    }

    // Reduced motion is on, so the result must already be in view when the click handler returns.
    for (const label of ["DS-005:", "DS-021 ", "Test validate_credential", "Preset: P10 Full Pass", "Run Pre-Gates"]) {
      const seen = await evaluate(`(() => {
        document.querySelector('[data-panel-target="panel-verifier"]').click();
        scrollTo(0, 0);
        const panel = document.querySelector('#panel-verifier');
        Array.from(panel.querySelectorAll('button')).find((b) => b.textContent.startsWith('${label}')).click();
        return inView(panel.querySelector('#panel-verifier-body > .result-panel'));
      })()`);
      assert.equal(seen, true, `${label} at ${width}x${height}`);
    }
  }

  const pending = await evaluate(`(() => {
    const read = (panel) => JSON.parse(document.querySelector(panel + ' .result-panel .json-preview').textContent).gate_pending;
    document.querySelector('[data-panel-target="panel-lifecycle"]').click();
    Array.from(document.querySelectorAll('#panel-lifecycle button')).find((b) => b.textContent.startsWith('DS-015')).click();
    return read('#panel-lifecycle');
  })()`);
  assert.deepEqual(pending, ["D5-revocation-and-freshness-policy"]);
  // On a small phone, with only a strip of the result box showing, the verdict must still come into view.
  await evaluate.setViewport(320, 700);
  for (const [panel, result] of [["panel-scenarios", ".result-panel"], ["panel-conformance", ".two-col .result-panel"]]) {
    const below = await evaluate(`(async () => {
      document.querySelector('[data-panel-target="${panel}"]').click();
      const root = document.querySelector('#${panel}');
      const box = root.querySelector('${result}');
      const row = root.querySelector('.table-wrap tbody tr:nth-child(4)');
      const id = row.querySelector('.row-id').textContent;
      scrollBy(0, box.getBoundingClientRect().top - (innerHeight - 162));
      row.querySelector('button').click();
      for (let i = 0; i < 100 && !box.textContent.includes(id); i++) await new Promise((r) => setTimeout(r, 50));
      await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
      return box.querySelector('.result-header').getBoundingClientRect().bottom - innerHeight;
    })()`);
    assert.ok(below <= 1, `${panel} at 320x700: the verdict ends ${below} px below the window`);
  }

  assert.deepEqual(evaluate.consoleErrors, []);
});

test("Chromium marks and names the first bad rating entry, and hints when it cannot tell which input failed", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  const views = await evaluate(`(() => {
    const click = (scope, text) => Array.from(scope.querySelectorAll('button')).find((b) => b.textContent === text).click();
    const read = (id, scope) => {
      const field = document.querySelector('#' + id);
      const described = document.getElementById(field.getAttribute('aria-describedby'));
      return {
        invalid: field.getAttribute('aria-invalid'),
        note: described?.textContent ?? '',
        hint: scope.querySelector('.input-hint:not([hidden])')?.textContent ?? '',
        reason: JSON.parse(scope.querySelector('.json-preview').textContent).reason ?? null,
        injected: document.querySelectorAll('img[data-probe]').length,
      };
    };
    const set = (id, value) => { document.querySelector('#' + id).value = value; };
    const out = {};

    document.querySelector('[data-panel-target="panel-reputation"]').click();
    const rep = document.querySelector('#panel-reputation');
    for (const [name, value] of Object.entries({
      letter: '90, 95, 9O, 88', trailing: '90, 95,', high: '90, 101', markup: '<img data-probe src=x>', good: '90, 95',
    })) {
      set('rep-ratings-input', value);
      click(rep, 'Evaluate R0 Policy Gate');
      out[name] = read('rep-ratings-input', rep);
    }

    const div = document.querySelector('#rep-diversity-section');
    click(div, 'Synthetic preset: 20 counterparties x 5');
    for (const [name, rows] of Object.entries({
      row: 'a,90,native\\n\\nb,9O,native', provenance: 'a,90,nowhere', fixed: 'a,90,native',
    })) {
      set('rep-div-rows', rows);
      click(div, 'Evaluate P11 Diversity Gate');
      out[name] = read('rep-div-rows', div);
    }

    document.querySelector('[data-panel-target="panel-verifier"]').click();
    const ver = document.querySelector('#panel-verifier-body');
    set('vf-p10-ratings', '90, abc');
    click(ver, 'Run Full P10 Pipeline');
    out.pipeline = read('vf-p10-ratings', ver);
    click(ver, 'Preset: P10 Full Pass -> CONTINUE');
    out.preset = read('vf-p10-ratings', ver);
    set('vf-p10-events', 'bogus');
    click(ver, 'Run Full P10 Pipeline');
    out.events = read('vf-p10-ratings', ver);
    return out;
  })()`);
  for (const [name, note] of [
    ["letter", "entry 3: 9O"], ["trailing", "entry 3: (empty)"], ["high", "entry 2: 101"],
    ["markup", "entry 1: <img data-probe src=x>"], ["row", "line 3: 9O"], ["pipeline", "entry 2: abc"],
  ]) {
    assert.equal(views[name].invalid, "true", name);
    assert.ok(views[name].note.endsWith(note), `${name}: ${views[name].note}`);
    assert.equal(views[name].hint, "", name);
    assert.equal(views[name].injected, 0, name);
  }
  for (const name of ["good", "fixed", "preset"]) {
    assert.deepEqual([views[name].invalid, views[name].note, views[name].hint], [null, "", ""], name);
  }
  for (const name of ["provenance", "events"]) {
    assert.equal(views[name].reason, "INVALID_ENCODING", name);
    assert.equal(views[name].invalid, null, name);
    assert.match(views[name].hint, /Check /, name);
  }
  assert.deepEqual(evaluate.consoleErrors, []);
});

async function loadFixtureRows(evaluate) {
  for (let attempt = 0; attempt < 200; attempt++) {
    if (await evaluate(`document.querySelectorAll('#conf-fixture-table tbody tr').length === 204`)) return;
    await delay(50);
  }
  assert.fail("the fixture table did not load");
}

// Rule: on a phone only the first column stays put, and the window left of it must hold the widest
// column that scrolls. No cell is exempt.
test("Chromium leaves room beside the pinned column for every data column on a phone", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  await loadFixtureRows(evaluate);
  await evaluate(`(async () => {
    document.querySelector('[data-panel-target="panel-conformance"]').click();
    document.querySelector('#conf-run-filtered').click();
    for (let i = 0; i < 200 && !document.querySelector('#panel-conformance').textContent.includes('Matched: 204/204'); i++) await new Promise((r) => setTimeout(r, 50));
  })()`);

  for (const width of [390, 360, 320]) {
    await evaluate.setViewport(width, 844);
    for (const panel of ["panel-scenarios", "panel-conformance"]) {
      const state = await evaluate(`(async () => {
        document.querySelector('[data-panel-target="${panel}"]').click();
        await new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)));
        const wrap = document.querySelector('#${panel} .table-wrap');
        const rows = Array.from(wrap.querySelectorAll('tr'));
        const pinnedSide = (cell) => {
          const style = getComputedStyle(cell);
          return style.position === 'sticky' && (style.left !== 'auto' || style.right !== 'auto');
        };
        const pinned = rows.flatMap((row) => Array.from(row.cells).filter(pinnedSide));
        const room = wrap.clientWidth - Math.max(...rows.map((row) => row.cells[0].getBoundingClientRect().width));
        const widest = Math.max(...rows.flatMap((row) => Array.from(row.cells).slice(1)).map((cell) => cell.getBoundingClientRect().width));
        const box = wrap.getBoundingClientRect();
        const buttonsBesideId = Array.from(wrap.querySelectorAll('tbody tr'), (row) => {
          const button = row.querySelector('button');
          const rect = button.getBoundingClientRect();
          return row.cells[0].contains(button) && rect.left >= box.left - 1 && rect.right <= box.right + 1;
        });
        return { onlyFirst: pinned.every((cell) => cell.cellIndex === 0), buttons: buttonsBesideId.every(Boolean), room, widest };
      })()`);
      const where = `${panel} at ${width} px: ${state.room} px left, widest column ${state.widest} px`;
      assert.equal(state.onlyFirst, true, where);
      assert.equal(state.buttons, true, where);
      assert.ok(state.room >= state.widest, where);
    }
  }
  // Wider screens keep the button in its own pinned column.
  await evaluate.setViewport(1280, 900);
  await delay(100);
  assert.deepEqual(await evaluate(`['#panel-scenarios', '#panel-conformance'].map((panel) => {
    const row = document.querySelector(panel + ' .table-wrap tbody tr');
    const last = row.cells[row.cells.length - 1];
    return Boolean(last.querySelector('button')) && getComputedStyle(last).right === '0px';
  })`), [true, true]);
  assert.deepEqual(evaluate.consoleErrors, []);
});

test("Chromium starts a filtered or searched table at the top and keeps the place for the same rows", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  await loadFixtureRows(evaluate);
  const state = await evaluate(`(() => {
    const out = {};
    const open = (panel) => {
      document.querySelector('[data-panel-target="' + panel + '"]').click();
      const root = document.querySelector('#' + panel);
      return { root, wrap: root.querySelector('.table-wrap') };
    };
    const click = (root, selector) => root.querySelector(selector).click();

    let { root, wrap } = open('panel-scenarios');
    wrap.scrollTop = 300;
    click(root, '[data-focus-key="inspect:DS-010"]');
    out.scenariosSameRows = wrap.scrollTop;
    Array.from(root.querySelectorAll('[data-focus-key^="filter:"]')).find((b) => b.textContent === 'arithmetic_gate: PASS').click();
    Array.from(root.querySelectorAll('[data-focus-key^="filter:"]'))[0].click();
    wrap.scrollTop = 300;
    Array.from(root.querySelectorAll('[data-focus-key^="filter:"]')).at(-1).click();
    out.scenariosFiltered = wrap.scrollTop;

    ({ root, wrap } = open('panel-conformance'));
    wrap.scrollTop = 300;
    click(root, '[data-profile-filter="ALL"]');
    out.fixturesSameRows = wrap.scrollTop;
    click(root, '[data-profile-filter="P05-lifecycle"]');
    out.fixturesFiltered = wrap.scrollTop;
    click(root, '[data-profile-filter="ALL"]');
    wrap.scrollTop = 300;
    const search = document.querySelector('#conf-search-input');
    search.value = 'a';
    search.dispatchEvent(new Event('input'));
    out.fixturesSearched = wrap.scrollTop;
    return out;
  })()`);
  assert.deepEqual(state, {
    scenariosSameRows: 300, scenariosFiltered: 0, fixturesSameRows: 300, fixturesFiltered: 0, fixturesSearched: 0,
  });
  assert.deepEqual(evaluate.consoleErrors, []);
});

test("Chromium drops an earlier input hint when another verifier action writes a result", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  const hints = await evaluate(`(() => {
    document.querySelector('[data-panel-target="panel-verifier"]').click();
    const panel = document.querySelector('#panel-verifier-body');
    const click = (label) => Array.from(panel.querySelectorAll('button')).find((b) => b.textContent.startsWith(label)).click();
    const hint = () => panel.querySelector('.input-hint:not([hidden])')?.textContent ?? '';
    const labels = [
      'DS-005:', 'DS-006:', 'DS-007:', 'DS-008:', 'DS-009:', 'DS-010:', 'DS-011:', 'DS-012:', 'DS-013:', 'DS-014:',
      'DS-021 ', 'DS-022 ', 'DS-023 ', 'DS-024 ', 'DS-025 ', 'Test validate_credential', 'Run Pre-Gates', 'Run & Record',
      'Preset: P10 Full Pass', 'Preset: P10 Lifecycle', 'Preset: P10 R0',
    ];
    return labels.map((label) => {
      panel.querySelector('#vf-p10-events').value = 'bogus';
      click('Run Full P10 Pipeline');
      const before = hint();
      click(label);
      return [label, before.startsWith('Check '), hint()];
    });
  })()`);
  for (const [label, hinted, after] of hints) assert.deepEqual([hinted, after], [true, ""], label);
  assert.deepEqual(evaluate.consoleErrors, []);
});

test("Chromium brings a bad rating field and its note into view on a phone", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  await evaluate.setReducedMotion();
  for (const width of [390, 320]) {
    await evaluate.setViewport(width, 844);
    const seen = await evaluate(`(() => {
      document.querySelector('[data-panel-target="panel-verifier"]').click();
      const field = document.querySelector('#vf-p10-ratings');
      field.value = '90, abc';
      scrollTo(0, 0);
      document.querySelector('#vf-p10-run-btn').click();
      return [field, document.getElementById(field.getAttribute('aria-describedby'))].map((node) => {
        const rect = node.getBoundingClientRect();
        return node.textContent !== undefined && rect.height > 0 && rect.top >= 0 && rect.bottom <= innerHeight;
      });
    })()`);
    assert.deepEqual(seen, [true, true], `${width} px`);
    // The field is still marked, but another action's result must still be the thing in view.
    assert.equal(await evaluate(`(() => {
      const panel = document.querySelector('#panel-verifier-body');
      Array.from(panel.querySelectorAll('button')).find((b) => b.textContent.startsWith('DS-021 ')).click();
      const top = panel.querySelector(':scope > .result-panel').getBoundingClientRect().top;
      return top >= 0 && top < innerHeight - 40;
    })()`), true, `${width} px after DS-021`);
  }
  assert.deepEqual(evaluate.consoleErrors, []);
});

test("Chromium prints a failed R0 fixture without arithmetic_gate in panel 7", { timeout: 60_000 }, async (t) => {
  const evaluate = await openStudio(t);
  await loadFixtureRows(evaluate);
  const view = await evaluate(`(async () => {
    document.querySelector('[data-panel-target="panel-conformance"]').click();
    const id = 'arithmetic-spec-fail-1799-of-20';
    const search = document.querySelector('#conf-search-input');
    search.value = id;
    search.dispatchEvent(new Event('input'));
    const panel = document.querySelector('#panel-conformance');
    panel.querySelector('tbody button').click();
    for (let i = 0; i < 100 && !panel.querySelector('.two-col .result-panel .json-preview'); i++) await new Promise((r) => setTimeout(r, 50));
    return {
      cell: panel.querySelector('tbody tr').cells[3].textContent,
      gate: JSON.parse(panel.querySelector('.two-col .result-panel .json-preview').textContent).arithmetic_gate ?? null,
    };
  })()`);
  assert.deepEqual(view, { cell: "status: INVALID / POLICY_MISMATCH / null", gate: null });
  assert.deepEqual(evaluate.consoleErrors, []);
});
