// Input-validation + concurrency hardening tests (16/12/2026 sweep, after
// auth/SSRF/sha/atomic fixes). Each test pins a bug proven against the
// pre-fix code:
//  - action lookup walked the prototype chain, so {type:"constructor"}
//    "executed" and was receipted as a real step;
//  - a null step crashed runTask (server 500, zero receipts);
//  - steps had no count cap, so one 1 MiB body could append ~65k receipts;
//  - isPublicIp accepted hex/compat encodings of private IPv4 in IPv6;
//  - concurrent writeFileAtomic calls to one target shared a single
//    tmp-<pid> path and deleted each other's temp file (19/20 ENOENT);
//  - readBody counted UTF-16 code units, so >1 MiB of multibyte JSON
//    slipped under the 1 MiB body cap.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ReceiptLog } from "../src/receipt.js";
import { runTask, isPublicIp } from "../src/brain.js";
import { writeFileAtomic } from "../src/atomic-write.js";
import { createServer } from "../src/server.js";
import { callConnector } from "../src/connectors.js";

test("prototype-chain action names are rejected, not executed or receipted as steps", async () => {
  const log = new ReceiptLog();
  const r = await runTask(log, { steps: [
    { type: "constructor" }, { type: "toString" },
    { type: "hasOwnProperty" }, { type: "__proto__" }, { type: "valueOf" },
  ] });
  assert.equal(r.status, "partial");
  assert.ok(r.results.every((x) => !x.ok && x.error === "unknown action"));
  assert.equal(log.entries.filter((e) => e.action === "step.rejected").length, 5);
  assert.ok(!log.entries.some((e) => e.action.startsWith("step.constructor")
    || e.action.startsWith("step.toString")));
  assert.equal(log.verify().ok, true);
});

test("malformed steps are rejected and receipted, never crash the task", async () => {
  const log = new ReceiptLog();
  const r = await runTask(log, { steps: [null, "hash", 42, {}, { type: 42 }] });
  assert.equal(r.status, "partial");
  assert.ok(r.results.every((x) => !x.ok));
  assert.equal(log.entries.filter((e) => e.action === "step.rejected").length, 5);
  assert.equal(log.verify().ok, true);
});

test("step count is capped: oversized task refused before any receipt", async () => {
  const log = new ReceiptLog();
  const steps = Array.from({ length: 101 }, () => ({ type: "hash", text: "x" })); // cap is 100
  await assert.rejects(() => runTask(log, { steps }),
    (e) => e.status === 400 && /too many steps/.test(e.message));
  assert.equal(log.entries.length, 0);
});

test("isPublicIp rejects private IPv4 in IPv6 hex/compat/transition encodings", () => {
  for (const ip of [
    "::ffff:7f00:1",              // 127.0.0.1, v4-mapped hex form
    "::ffff:7f00:0001",
    "0:0:0:0:0:ffff:7f00:0001",  // expanded mapped
    "::7f00:1",                   // 127.0.0.1, v4-compatible
    "::127.0.0.1",
    "::a00:1",                    // 10.0.0.1 compatible
    "2002:7f00:1::",              // 6to4 embedding 127.0.0.1
    "2001:0:4136:e378:8000:63bf:3fff:fdd2", // Teredo
  ]) assert.equal(isPublicIp(ip), false, ip);
  // genuinely public addresses must stay public
  for (const ip of ["::ffff:5db8:d822", "2606:4700:4700::1111", "2001:4860:4860::8888", "93.184.216.34"])
    assert.equal(isPublicIp(ip), true, ip);
});

test("concurrent atomic writes to one target all land, final file is one whole payload", async () => {
  const dir = mkdtempSync(join(tmpdir(), "yule-race-"));
  const file = join(dir, "out.jsonl");
  const payloads = Array.from({ length: 20 },
    (_, i) => String.fromCharCode(97 + i).repeat(200_000) + "\n");
  const settled = await Promise.allSettled(payloads.map((p) => writeFileAtomic(file, p)));
  assert.ok(settled.every((s) => s.status === "fulfilled"),
    settled.filter((s) => s.status === "rejected").map((s) => s.reason.code).join(","));
  assert.ok(payloads.includes(readFileSync(file, "utf8")),
    "final file must be exactly one complete payload, never a mix");
  assert.deepEqual(readdirSync(dir), ["out.jsonl"], "no temp residue");
});

test("body cap counts bytes: >1 MiB of multibyte JSON -> 413", async () => {
  const { server } = createServer({ taskToken: "test-token-not-a-secret" });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  try {
    const base = `http://127.0.0.1:${server.address().port}`;
    // 600k 'é' = 600k UTF-16 units but 1.2 MB of UTF-8 on the wire.
    const res = await fetch(`${base}/api/task`, {
      method: "POST",
      headers: { authorization: "Bearer test-token-not-a-secret", connection: "close" },
      body: JSON.stringify({ task: "é".repeat(600_000) }),
    });
    assert.equal(res.status, 413);
  } finally { await new Promise((r) => server.close(r)); }
});

// A gateway that accepts the connection but never answers must not hang a
// task (or the public /api/health) forever: the fetch action has a 10s
// timeout, connector calls had none. Mock fetch behaves like real fetch:
// it only settles when the abort signal fires.
const hangingFetch = (url, opts = {}) => new Promise((_, reject) => {
  if (!opts.signal) return; // no timeout wired: hangs forever (pre-fix)
  opts.signal.addEventListener("abort", () => reject(opts.signal.reason), { once: true });
});
const settlesWithin = (p, ms) => Promise.race([
  p.then(() => "resolved", (e) => `rejected:${e.name}`),
  new Promise((r) => setTimeout(() => r("pending"), ms)),
]);

test("connector call times out instead of hanging on a silent gateway", async () => {
  const outcome = await settlesWithin(
    callConnector("https://gw.invalid", "/repos/o/r/contents/x",
      { fetchImpl: hangingFetch, timeoutMs: 50 }), 1000);
  assert.match(outcome, /^rejected:/, `expected timeout rejection, got ${outcome}`);
});

test("connector list (public /api/health path) times out instead of hanging", async () => {
  const realFetch = globalThis.fetch;
  process.env.CONNECTOR_LIST_URL = "https://gw.invalid/list";
  globalThis.fetch = hangingFetch;
  try {
    // listUrl is captured at module load: fresh instance via query string.
    const fresh = await import("../src/connectors.js?timeout-test=1");
    const outcome = await settlesWithin(fresh.listConnectors({ timeoutMs: 50 }), 1000);
    assert.match(outcome, /^rejected:/, `expected timeout rejection, got ${outcome}`);
  } finally {
    globalThis.fetch = realFetch;
    delete process.env.CONNECTOR_LIST_URL;
  }
});
