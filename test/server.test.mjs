// Server tests: health/task/verify over real HTTP on an ephemeral port,
// invalid JSON -> 400 (no crash), receipts persist + resume across restart.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer, loadLog } from "../src/server.js";

const TOKEN = "test-token-not-a-secret";
const auth = { authorization: `Bearer ${TOKEN}` };
async function withServer(opts, fn) {
  const { server, log } = createServer({ taskToken: TOKEN, ...opts });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { return await fn(base, log); }
  finally { await new Promise((r) => server.close(r)); }
}

test("health, task, receipts, verify end-to-end", async () => {
  await withServer({}, async (base) => {
    const health = await (await fetch(`${base}/api/health`)).json();
    assert.equal(health.ok, true);
    const task = await (await fetch(`${base}/api/task`, {
      method: "POST", headers: { "content-type": "application/json", ...auth },
      body: JSON.stringify({ steps: [{ type: "hash", text: "hello" }] }),
    })).json();
    assert.equal(task.status, "done");
    assert.equal(task.verify.ok, true);
    const receipts = await (await fetch(`${base}/api/receipts`)).json();
    assert.ok(receipts.length >= 4);
    const verify = await (await fetch(`${base}/api/verify`)).json();
    assert.equal(verify.ok, true);
    const exported = await (await fetch(`${base}/api/verify`, {
      method: "POST", body: JSON.stringify(receipts),
    })).json();
    assert.equal(exported.ok, true);
    const page = await (await fetch(`${base}/`)).text();
    assert.match(page, /Yule Log/);
  });
});

test("invalid JSON task -> 400, server stays up", async () => {
  await withServer({}, async (base) => {
    const bad = await fetch(`${base}/api/task`, { method: "POST", headers: auth, body: "{nope" });
    assert.equal(bad.status, 400);
    const health = await (await fetch(`${base}/api/health`)).json();
    assert.equal(health.ok, true);
    const missing = await fetch(`${base}/api/nope`);
    assert.equal(missing.status, 404);
  });
});

test("receipts persist to JSONL and resume after restart", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "yule-data-")), "receipts.jsonl");
  let firstCount;
  await withServer({ log: loadLog(file), receiptFile: file }, async (base, log) => {
    await fetch(`${base}/api/task`, {
      method: "POST", headers: auth, body: JSON.stringify({ task: "persist me" }),
    });
    firstCount = log.entries.length;
  });
  const resumed = loadLog(file);
  assert.equal(resumed.entries.length, firstCount);
  assert.equal(resumed.verify().ok, true);
  await withServer({ log: resumed, receiptFile: file }, async (base, log) => {
    assert.equal(log.entries.length, firstCount + 1); // + boot entry
    const verify = await (await fetch(`${base}/api/verify`)).json();
    assert.equal(verify.ok, true);
  });
});

test("/api/task auth: no/wrong token -> 401, no token configured -> 503, oversized body -> 413", async () => {
  await withServer({}, async (base) => {
    const body = JSON.stringify({ steps: [{ type: "hash", text: "x" }] });
    assert.equal((await fetch(`${base}/api/task`, { method: "POST", body })).status, 401);
    assert.equal((await fetch(`${base}/api/task`, {
      method: "POST", headers: { authorization: "Bearer wrong" }, body })).status, 401);
    assert.equal((await fetch(`${base}/api/task`, {
      method: "POST", headers: { "x-yule-token": TOKEN }, body })).status, 200);
    const big = await fetch(`${base}/api/task`, {
      method: "POST", headers: auth, body: JSON.stringify({ task: "x".repeat(1024 * 1024 + 1) }) });
    assert.equal(big.status, 413);
    // read endpoints stay public for the verify-anywhere pitch
    assert.equal((await fetch(`${base}/api/verify`)).status, 200);
  });
  await withServer({ taskToken: "" }, async (base) => {
    const r = await fetch(`${base}/api/task`, { method: "POST", body: "{}" });
    assert.equal(r.status, 503); // fail closed when YULE_TASK_TOKEN unset
  });
});
