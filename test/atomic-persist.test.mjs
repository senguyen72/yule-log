// Atomic persistence tests (audit 15/12 §5.3): receipts.jsonl must never be
// truncated in place — a crash mid-write would corrupt the chain and the
// next boot would fail loud on a demo-killing file. Writes must go to a
// temp file in the same directory and rename over the target, so readers
// only ever see the old complete file or the new complete file.
// Observable signature of rename-vs-truncate on POSIX: the inode changes.
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ReceiptLog } from "../src/receipt.js";
import { createServer, loadLog } from "../src/server.js";
import { publishReceipts } from "../src/connectors.js";

test("receipt persist is atomic: rename replaces inode, no tmp residue, stale tmp cleaned", async () => {
  const dir = mkdtempSync(join(tmpdir(), "yule-atomic-"));
  const file = join(dir, "receipts.jsonl");
  // Boot once so the file exists, then simulate a crashed earlier persist
  // leaving a stale temp file behind.
  const first = createServer({ log: loadLog(file), receiptFile: file, taskToken: "t" });
  const inodeBefore = statSync(file).ino;
  writeFileSync(join(dir, "receipts.jsonl.tmp-999999"), "partial garbage{", "utf8");
  // Second boot appends a boot entry and persists again.
  const second = createServer({ log: loadLog(file), receiptFile: file, taskToken: "t" });
  assert.notEqual(statSync(file).ino, inodeBefore,
    "persist must rename a temp file over the target, not truncate in place");
  assert.deepEqual(readdirSync(dir), ["receipts.jsonl"],
    "no temp files (fresh or stale) may be left behind");
  const resumed = loadLog(file);
  assert.equal(resumed.verify().ok, true);
  assert.equal(resumed.entries.length, second.log.entries.length);
  assert.ok(first.log.entries.length >= 1);
});

test("mock publish write is atomic: rename replaces inode, no tmp residue", async () => {
  const dir = mkdtempSync(join(tmpdir(), "yule-atomic-mock-"));
  process.env.MOCK_PUBLISH_DIR = dir;
  delete process.env.GITHUB_CONNECTOR_URL;
  try {
    const log = new ReceiptLog();
    log.append({ actor: "a", action: "x", input: 1, output: 2 });
    await publishReceipts(log);
    const file = join(dir, "receipts.jsonl");
    const inodeBefore = statSync(file).ino;
    log.append({ actor: "a", action: "y", input: 3, output: 4 });
    await publishReceipts(log);
    assert.notEqual(statSync(file).ino, inodeBefore,
      "mock publish must rename a temp file over the target, not truncate in place");
    assert.deepEqual(readdirSync(dir), ["receipts.jsonl"]);
    assert.equal(loadLog(file).verify().ok, true);
  } finally { delete process.env.MOCK_PUBLISH_DIR; }
});
