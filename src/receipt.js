// receipt.js — hash-chained receipt log (core of Yule Log).
// Zero dependencies: only node:crypto. Each entry commits to the previous
// entry's hash, so any edit to history breaks verification.
// Entry: { seq, ts, actor, action, input_hash, output_hash, prev_hash, hash }
// hash = sha256(JSON of all other fields, stable key order).
import { createHash } from "node:crypto";

function sha256Hex(s) {
  return createHash("sha256").update(s, "utf8").digest("hex");
}

function hashEntryFields(e) {
  const { seq, ts, actor, action, input_hash, output_hash, prev_hash } = e;
  return sha256Hex(
    JSON.stringify({ seq, ts, actor, action, input_hash, output_hash, prev_hash }),
  );
}

export function hashValue(v) {
  // Hash an arbitrary JSON-able value (input/output payloads).
  return sha256Hex(JSON.stringify(v ?? null));
}

export class ReceiptLog {
  constructor() {
    this.entries = [];
  }

  get head() {
    return this.entries.length ? this.entries[this.entries.length - 1].hash : "GENESIS";
  }

  append({ actor, action, input, output, ts = new Date().toISOString() }) {
    const entry = {
      seq: this.entries.length + 1,
      ts,
      actor,
      action,
      input_hash: hashValue(input),
      output_hash: hashValue(output),
      prev_hash: this.head,
    };
    entry.hash = hashEntryFields(entry);
    this.entries.push(entry);
    return entry;
  }

  // Recompute the whole chain. Returns { ok, checked, badSeq }.
  verify() {
    let prev = "GENESIS";
    for (const [i, e] of this.entries.entries()) {
      // Malformed entries (null/string/number from an untrusted export)
      // fail verification, never throw (audit 17/12: [null] TypeErrored).
      // seq must be exactly i+1: a from-scratch chain starting at seq 999
      // is self-consistent but not a chain this log could have produced.
      if (!e || typeof e !== "object" || Array.isArray(e))
        return { ok: false, checked: i, badSeq: i + 1, reason: "entry not an object" };
      if (e.seq !== i + 1)
        return { ok: false, checked: i, badSeq: i + 1, reason: "seq discontinuity" };
      if (e.prev_hash !== prev) return { ok: false, checked: e.seq, badSeq: e.seq, reason: "prev_hash mismatch" };
      if (e.hash !== hashEntryFields(e)) return { ok: false, checked: e.seq, badSeq: e.seq, reason: "hash mismatch" };
      prev = e.hash;
    }
    return { ok: true, checked: this.entries.length, badSeq: null };
  }

  toJSON() {
    return this.entries;
  }

  // Verify an exported chain (e.g. published to GitHub) without trusting it.
  // A non-array or empty export proves nothing, so it must not verify ok
  // (audit 15/12: POST /api/verify with {} returned ok:true, checked:0).
  static verifyEntries(entries) {
    if (!Array.isArray(entries) || entries.length === 0)
      return { ok: false, checked: 0, badSeq: null, reason: "empty or non-array chain" };
    const log = new ReceiptLog();
    log.entries = entries;
    return log.verify();
  }

  static fromJSON(entries) {
    if (!Array.isArray(entries)) throw new Error("receipt chain invalid: not an array");
    const log = new ReceiptLog();
    log.entries = entries;
    const v = log.verify();
    if (!v.ok) throw new Error(`receipt chain invalid at seq ${v.badSeq}: ${v.reason}`);
    return log;
  }

  // JSONL form: one entry per line. This is what persists on the Sprite's
  // disk (survives sleep/restart) and what gets published via the GitHub
  // connector, so anyone can re-verify the exact same bytes.
  toJSONL() {
    return this.entries.map((e) => JSON.stringify(e)).join("\n") + (this.entries.length ? "\n" : "");
  }

  static fromJSONL(text) {
    const entries = String(text ?? "")
      .split("\n")
      .filter((line) => line.trim() !== "")
      .map((line, i) => {
        try { return JSON.parse(line); }
        catch { throw new Error(`receipt JSONL invalid JSON at line ${i + 1}`); }
      });
    return ReceiptLog.fromJSON(entries); // throws if the chain was tampered with
  }
}
