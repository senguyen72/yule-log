// Receipt chain tests: append -> verify ok; tamper -> verify fails.
import test from "node:test";
import assert from "node:assert/strict";
import { ReceiptLog, hashValue } from "../src/receipt.js";

test("chain verifies after appends", () => {
  const log = new ReceiptLog();
  log.append({ actor: "agent", action: "fetch", input: { url: "https://example.com" }, output: { status: 200 } });
  log.append({ actor: "agent", action: "check", input: { a: 1 }, output: { ok: true } });
  const v = log.verify();
  assert.equal(v.ok, true);
  assert.equal(v.checked, 2);
});

test("tampering with history breaks verification", () => {
  const log = new ReceiptLog();
  log.append({ actor: "agent", action: "fetch", input: { url: "https://example.com" }, output: { status: 200 } });
  log.append({ actor: "agent", action: "check", input: { a: 1 }, output: { ok: true } });
  log.entries[0].output_hash = hashValue({ status: 404 }); // forged history
  const v = log.verify();
  assert.equal(v.ok, false);
  assert.equal(v.badSeq, 1);
});

test("empty log verifies", () => {
  assert.equal(new ReceiptLog().verify().ok, true);
});

test("exported empty/non-array chain does not verify", () => {
  assert.equal(ReceiptLog.verifyEntries([]).ok, false);
  assert.equal(ReceiptLog.verifyEntries({ not: "a chain" }).ok, false);
  assert.throws(() => ReceiptLog.fromJSON({ not: "a chain" }), /invalid/);
});
