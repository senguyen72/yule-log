// Connector publish tests (offline mock stands in for the GitHub connector).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ReceiptLog } from "../src/receipt.js";
import { runTask } from "../src/brain.js";
import { publishReceipts, listConnectors, githubWriteFile } from "../src/connectors.js";

test("mock publish writes JSONL that re-verifies standalone", async () => {
  const dir = mkdtempSync(join(tmpdir(), "yule-mock-"));
  process.env.MOCK_PUBLISH_DIR = dir;
  delete process.env.GITHUB_CONNECTOR_URL;
  try {
    const log = new ReceiptLog();
    const r = await runTask(log, { steps: [{ type: "hash", text: "x" }, { type: "publish" }] });
    assert.equal(r.status, "done");
    assert.equal(r.results[1].output.mode, "mock-local");
    const published = ReceiptLog.fromJSONL(readFileSync(join(dir, "receipts.jsonl"), "utf8"));
    assert.equal(published.verify().ok, true);
    assert.ok(published.entries.length < log.entries.length); // snapshot lags publish/verified
    assert.equal((await listConnectors()).ready[0].name, "github");
  } finally { delete process.env.MOCK_PUBLISH_DIR; }
});

test("publish without any connector configured fails, and is receipted", async () => {
  delete process.env.MOCK_PUBLISH_DIR;
  delete process.env.GITHUB_CONNECTOR_URL;
  const log = new ReceiptLog();
  await assert.rejects(() => publishReceipts(log), /no connector configured/);
  const r = await runTask(log, { steps: [{ type: "publish" }] });
  assert.equal(r.status, "partial");
  assert.equal(log.verify().ok, true);
});

test("mock publish path cannot escape the mock dir", async () => {
  const dir = mkdtempSync(join(tmpdir(), "yule-mock-"));
  process.env.MOCK_PUBLISH_DIR = dir;
  try {
    await assert.rejects(
      () => publishReceipts(new ReceiptLog(), { path: "../escape.jsonl" }),
      /escapes/,
    );
  } finally { delete process.env.MOCK_PUBLISH_DIR; }
});

test("JSONL round-trip; tampered line breaks load", () => {
  const log = new ReceiptLog();
  log.append({ actor: "a", action: "x", input: 1, output: 2 });
  const text = log.toJSONL();
  assert.equal(ReceiptLog.fromJSONL(text).verify().ok, true);
  const tampered = text.replace('"action":"x"', '"action":"y"');
  assert.throws(() => ReceiptLog.fromJSONL(tampered), /invalid/);
});

test("github publish twice: second PUT carries sha from GET (mock Contents API)", async () => {
  process.env.GITHUB_CONNECTOR_URL = "https://gateway.invalid/github";
  try {
    const store = new Map(); // path -> {sha, content}
    const calls = [];
    // Faithful Contents-API mock: PUT update without/with wrong sha -> 422.
    const fetchImpl = async (url, init = {}) => {
      const method = init.method || "GET";
      calls.push(method);
      const reply = (status, obj) => ({ ok: status < 300, status, text: async () => JSON.stringify(obj) });
      if (method === "GET") {
        const cur = store.get(url);
        return cur ? reply(200, { sha: cur.sha }) : reply(404, { message: "Not Found" });
      }
      const body = JSON.parse(init.body);
      const cur = store.get(url);
      if (cur && body.sha !== cur.sha) return reply(422, { message: "sha required/mismatch" });
      if (!cur && body.sha) return reply(422, { message: "sha on create" });
      store.set(url, { sha: `sha-${store.size}-${body.content.length}`, content: body.content });
      return reply(cur ? 200 : 201, { content: { path: "receipts.jsonl" } });
    };
    const log = new ReceiptLog();
    log.append({ actor: "a", action: "x", input: 1, output: 2 });
    const one = await publishReceipts(log, { repo: "owner/yule-log-receipts", fetchImpl });
    assert.equal(one.mode, "github-connector");
    log.append({ actor: "a", action: "y", input: 3, output: 4 });
    const two = await publishReceipts(log, { repo: "owner/yule-log-receipts", fetchImpl });
    assert.equal(two.mode, "github-connector"); // pre-fix code 422s here (no sha)
    assert.deepEqual(calls, ["GET", "PUT", "GET", "PUT"]);
    // repo/path smuggling refused before any gateway call
    await assert.rejects(() => githubWriteFile({ repo: "../evil", path: "r.jsonl", content: "x", message: "m", fetchImpl }), /invalid repo/);
    await assert.rejects(() => githubWriteFile({ repo: "owner/repo", path: "../escape", content: "x", message: "m", fetchImpl }), /invalid publish path/);
  } finally { delete process.env.GITHUB_CONNECTOR_URL; }
});
