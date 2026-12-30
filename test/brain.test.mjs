// Brain + exported-chain tests (offline; fetch is stubbed).
import test from "node:test";
import assert from "node:assert/strict";
import { ReceiptLog } from "../src/receipt.js";
import { runTask } from "../src/brain.js";

test("runTask hashes + fetches, every step receipted, chain verifies", async () => {
  const log = new ReceiptLog();
  const fetchImpl = async () => ({ status: 200, text: async () => "hello yule" });
  const r = await runTask(log, { steps: [
    { type: "hash", text: "receipt me" },
    { type: "fetch", url: "https://example.com/" },
  ] }, { fetchImpl, fetchAllowlist: ["example.com"],
       resolveImpl: async () => [{ address: "93.184.215.14", family: 4 }] });
  assert.equal(r.status, "done");
  assert.equal(r.results[1].output.bytes, 10);
  assert.equal(r.verify.ok, true);
  assert.ok(log.entries.length >= 4); // received + 2 steps + verified
});

test("unknown action is rejected and receipted, not executed", async () => {
  const log = new ReceiptLog();
  const r = await runTask(log, { steps: [{ type: "shell", cmd: "rm -rf /" }] });
  assert.equal(r.status, "partial");
  assert.equal(log.verify().ok, true);
  assert.ok(log.entries.some((e) => e.action === "step.rejected"));
});

test("exported chain verifies standalone; tampered export fails", async () => {
  const log = new ReceiptLog();
  await runTask(log, "plain text task");
  const exported = JSON.parse(JSON.stringify(log.toJSON()));
  assert.equal(ReceiptLog.verifyEntries(exported).ok, true);
  exported[0].output_hash = "0".repeat(64);
  assert.equal(ReceiptLog.verifyEntries(exported).ok, false);
  assert.throws(() => ReceiptLog.fromJSON(exported), /invalid/);
});

test("fetch SSRF guard: non-allowlisted, private, metadata, http, redirect-to-private all refused", async () => {
  const log = new ReceiptLog();
  let called = 0;
  const fetchImpl = async (url) => {
    called++;
    if (String(url).includes("/redir"))
      return { status: 302, headers: { get: () => "https://169.254.169.254/latest/meta-data/" }, text: async () => "" };
    return { status: 200, headers: { get: () => null }, text: async () => "ok" };
  };
  const pub = async () => [{ address: "93.184.215.14", family: 4 }];
  const opts = { fetchImpl, fetchAllowlist: ["example.com", "169.254.169.254", "internal.example.com"], resolveImpl: pub };
  const r = await runTask(log, { steps: [
    { type: "fetch", url: "https://evil.example.net/" },          // not allowlisted
    { type: "fetch", url: "http://example.com/" },                 // http refused
    { type: "fetch", url: "https://169.254.169.254/latest/" },     // metadata IP, even allowlisted
    { type: "fetch", url: "https://example.com/redir" },            // redirect to metadata
    { type: "fetch", url: "https://user:pass@example.com/" },      // credentials in URL
  ] }, opts);
  assert.equal(r.status, "partial");
  assert.ok(r.results.every((x) => !x.ok));
  assert.equal(called, 1); // only the redirect hop source was ever fetched
  // allowlisted hostname that RESOLVES to a private IP (DNS rebinding shape)
  const r2 = await runTask(new ReceiptLog(),
    { steps: [{ type: "fetch", url: "https://internal.example.com/" }] },
    { fetchImpl, fetchAllowlist: ["internal.example.com"],
      resolveImpl: async () => [{ address: "10.0.0.5", family: 4 }] });
  assert.equal(r2.results[0].ok, false);
  assert.match(r2.results[0].error, /non-public/);
  // no allowlist configured at all -> fetch deny-by-default
  const r3 = await runTask(new ReceiptLog(),
    { steps: [{ type: "fetch", url: "https://example.com/" }] },
    { fetchImpl, fetchAllowlist: [], resolveImpl: pub });
  assert.equal(r3.results[0].ok, false);
});
