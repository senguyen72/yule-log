// Edge audit 17/12/2026 (night sweep): body/input shapes, malformed
// request-target, security headers, auth brute-force, DNS/body-stall
// timeouts, GitHub error statuses + concurrent publish, verify-chain
// malformed entries, unicode. Tests marked "pre-fix" pin real bugs proven
// against the 27/27 code; the rest are green regressions kept on purpose.
import test from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { createHash } from "node:crypto";
import { ReceiptLog } from "../src/receipt.js";
import { runTask } from "../src/brain.js";
import { githubWriteFile, publishReceipts } from "../src/connectors.js";
import { createServer } from "../src/server.js";

const TOKEN = "test-token-not-a-secret";
const auth = { authorization: `Bearer ${TOKEN}` };
async function withServer(opts, fn) {
  const { server, log } = createServer({ taskToken: TOKEN, ...opts });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const base = `http://127.0.0.1:${server.address().port}`;
  try { return await fn(base, log, server.address().port); }
  finally { await new Promise((r) => server.close(r)); }
}
const postTask = (base, body, headers = auth) =>
  fetch(`${base}/api/task`, { method: "POST", headers, body });

// Pre-fix: new URL(req.url) sat OUTSIDE the try, so one request with a
// malformed absolute-form target crashed the whole process (unauth DoS).
test("malformed request-target -> 400, server stays up", async () => {
  await withServer({}, async (base, _log, port) => {
    const raw = await new Promise((resolve) => {
      const s = net.connect(port, "127.0.0.1", () =>
        s.write("GET http://[::1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
      let d = "";
      s.on("data", (c) => (d += c));
      s.on("error", () => resolve(d));
      s.on("close", () => resolve(d));
      setTimeout(() => { s.destroy(); resolve(d); }, 3000);
    });
    assert.match(raw, /^HTTP\/1\.1 400/, `expected 400, got: ${raw.slice(0, 80)}`);
    assert.equal((await fetch(`${base}/api/health`)).status, 200);
  });
});

// Pre-fix: body `null` -> 500 (parsed.steps on null); `123`/`"hi"`/`[]`/
// {"steps":"x"}/{"task":{}} silently hashed "[object Object]"/"" as done.
test("task body shape: only {steps:[...]} or {task:string}, else 400", async () => {
  await withServer({}, async (base) => {
    for (const body of ["null", "123", '"hi"', "[]", "true", "{}",
      '{"steps":"x"}', '{"steps":[]}', '{"task":{"a":1}}', '{"task":42}'])
      assert.equal((await postTask(base, body)).status, 400, body);
    assert.equal((await postTask(base, '{"task":"hi"}')).status, 200);
    assert.equal((await postTask(base, '{"steps":[{"type":"hash","text":"hi"}]}')).status, 200);
  });
});

// Pre-fix: verifyEntries([null]) threw TypeError (server masked it as
// 400 "invalid JSON chain"); a from-scratch chain with seq starting at
// 999 verified ok because seq continuity was never checked.
test("verifyEntries: malformed entries and seq gaps fail, never throw", async () => {
  for (const bad of [[null], ["x"], [123], [{}], [[1]]]) {
    const v = ReceiptLog.verifyEntries(bad);
    assert.equal(v.ok, false, JSON.stringify(bad));
  }
  const log = new ReceiptLog();
  log.append({ actor: "a", action: "x", input: 1, output: 2 });
  const e = { ...log.entries[0], seq: 999 };
  e.hash = createHash("sha256").update(JSON.stringify({
    seq: e.seq, ts: e.ts, actor: e.actor, action: e.action,
    input_hash: e.input_hash, output_hash: e.output_hash, prev_hash: e.prev_hash,
  })).digest("hex"); // hash is self-consistent; only seq is wrong
  assert.equal(ReceiptLog.verifyEntries([e]).ok, false);
  assert.equal(ReceiptLog.verifyEntries(log.entries).ok, true);
  await withServer({}, async (base) => {
    const r = await fetch(`${base}/api/verify`, { method: "POST", body: "[null]" });
    assert.equal(r.status, 200);
    assert.equal((await r.json()).ok, false);
    const big = await fetch(`${base}/api/verify`, {
      method: "POST", body: `[${" ".repeat(1024 * 1024)}]`,
    });
    assert.equal(big.status, 413); // public endpoint keeps the 1 MiB cap
  });
});

// Pre-fix: no security headers anywhere; any method/path returned the
// page with 200 (DELETE /whatever/deep -> 200 text/html).
test("security headers + strict method/path routing", async () => {
  await withServer({}, async (base) => {
    const page = await fetch(`${base}/`);
    assert.equal(page.status, 200);
    assert.equal(page.headers.get("x-content-type-options"), "nosniff");
    assert.equal(page.headers.get("referrer-policy"), "no-referrer");
    assert.match(page.headers.get("content-security-policy") || "", /frame-ancestors 'none'/);
    const health = await fetch(`${base}/api/health`);
    assert.equal(health.headers.get("x-content-type-options"), "nosniff");
    assert.equal(health.headers.get("cache-control"), "no-store");
    assert.equal((await fetch(`${base}/api/health`, { method: "POST" })).status, 405);
    assert.equal((await fetch(`${base}/api/task`)).status, 405);
    assert.equal((await fetch(`${base}/whatever/deep`)).status, 404);
    assert.equal((await fetch(`${base}/`, { method: "DELETE" })).status, 405);
    assert.equal((await fetch(`${base}/`, { method: "HEAD" })).status, 200);
    assert.equal((await fetch(`${base}/api/health`, { method: "HEAD" })).status, 200);
  });
});

// Pre-fix: unlimited token guessing. Correct token must still work during
// lockout (attacker must not be able to lock the owner out), and a success
// resets the failure window.
test("failed-auth rate limit: 429 after 30 wrong tokens/min, correct still passes", async () => {
  await withServer({}, async (base) => {
    const body = '{"task":"hi"}';
    for (let i = 0; i < 30; i++)
      assert.equal((await postTask(base, body, { authorization: "Bearer wrong" })).status, 401);
    assert.equal((await postTask(base, body, { authorization: "Bearer wrong" })).status, 429);
    assert.equal((await postTask(base, body)).status, 200); // owner not locked out
    assert.equal((await postTask(base, body, { authorization: "Bearer wrong" })).status, 401); // reset
  });
});

// Green regression: timing-safe compare semantics (prefix/trailing space
// rejected, scheme case-insensitive, x-yule-token fallback).
test("token compare edges", async () => {
  await withServer({}, async (base) => {
    const body = '{"task":"hi"}';
    assert.equal((await postTask(base, body, { authorization: `Bearer ${TOKEN}x` })).status, 401);
    assert.equal((await postTask(base, body, { authorization: `bearer ${TOKEN}` })).status, 200);
    assert.equal((await postTask(base, body, { "x-yule-token": TOKEN })).status, 200);
    assert.equal((await postTask(base, body, { "x-yule-token": TOKEN.slice(0, -1) })).status, 401);
  });
});

// Pre-fix: DNS lookup had no timeout (fetch signal starts after resolve),
// and a body that stalls mid-read hung past the fetch timeout when the
// transport ignored the abort signal. Both must fail the step, receipted.
test("fetch step: hanging DNS and stalling body both time out, receipted", async () => {
  const log1 = new ReceiptLog();
  const r1 = await runTask(log1,
    { steps: [{ type: "fetch", url: "https://example.com/" }] },
    { fetchAllowlist: ["example.com"], fetchTimeoutMs: 50,
      resolveImpl: () => new Promise(() => {}),
      fetchImpl: async () => { throw new Error("must not reach fetch"); } });
  assert.equal(r1.status, "partial");
  assert.match(r1.results[0].error, /timed out/);
  assert.equal(log1.verify().ok, true);

  const log2 = new ReceiptLog();
  const stall = {
    status: 200, headers: { get: () => null },
    body: { getReader: () => ({ read: () => new Promise(() => {}), cancel: async () => {} }) },
  };
  const r2 = await runTask(log2,
    { steps: [{ type: "fetch", url: "https://example.com/" }] },
    { fetchAllowlist: ["example.com"], fetchTimeoutMs: 50,
      resolveImpl: async () => [{ address: "93.184.216.34" }],
      fetchImpl: async () => stall });
  assert.equal(r2.status, "partial");
  assert.match(r2.results[0].error, /timed out/);
  assert.equal(log2.verify().ok, true);
});

// Pre-fix: hash of non-string text coerced via String(), so {a:1} and
// {b:2} collided on "[object Object]"; missing text hashed "".
test("hash step requires string text (no [object Object] collisions)", async () => {
  const log = new ReceiptLog();
  const r = await runTask(log, { steps: [
    { type: "hash", text: { a: 1 } }, { type: "hash", text: { b: 2 } },
    { type: "hash" }, { type: "hash", text: 42 }, { type: "hash", text: "ok" },
  ] });
  assert.deepEqual(r.results.map((x) => x.ok), [false, false, false, false, true]);
  assert.equal(log.verify().ok, true);
});

// Green regression: long unicode/emoji hash is deterministic, chain ok.
test("long emoji/unicode task hashes deterministically", async () => {
  await withServer({}, async (base) => {
    const text = "🎄".repeat(50_000) + "é".repeat(50_000) + "👨‍👩‍👧‍👦";
    const body = JSON.stringify({ steps: [{ type: "hash", text }] });
    const a = await (await postTask(base, body)).json();
    const b = await (await postTask(base, body)).json();
    assert.equal(a.status, "done");
    assert.equal(a.results[0].output.sha256, b.results[0].output.sha256);
    assert.equal(b.verify.ok, true);
  });
});

// Green regression + one fix: GET 401/403/500 must never blind-PUT and
// must preserve status; PUT 409 (sha race) retries once with fresh sha so
// concurrent publishes to the same file both land (pre-fix: one 409s).
test("github errors: no blind PUT on GET failure; PUT 409 retries once", async () => {
  process.env.GITHUB_CONNECTOR_URL = "https://gateway.invalid/github";
  try {
    for (const status of [401, 403, 500]) {
      const calls = [];
      const fetchImpl = async (_url, init = {}) => {
        calls.push(init.method || "GET");
        return { ok: false, status, text: async () => '{"message":"mock"}' };
      };
      await assert.rejects(
        () => githubWriteFile({ repo: "o/r", path: "receipts.jsonl", content: "x", message: "m", fetchImpl }),
        (e) => e.status === status);
      assert.deepEqual(calls, ["GET"], `GET ${status} must not PUT`);
    }
    // invalid JSON on GET 200 -> throw, no PUT
    const calls = [];
    await assert.rejects(() => githubWriteFile({
      repo: "o/r", path: "receipts.jsonl", content: "x", message: "m",
      fetchImpl: async (_u, init = {}) => {
        calls.push(init.method || "GET");
        return { ok: true, status: 200, text: async () => "not json{" };
      },
    }), /invalid JSON/);
    assert.deepEqual(calls, ["GET"]);

    // concurrent publish, same file, sha-checking Contents mock
    const store = new Map(); let shaN = 0;
    const fetchImpl = async (url, init = {}) => {
      const m = init.method || "GET";
      await new Promise((r) => setTimeout(r, 5));
      if (m === "GET") {
        const cur = store.get(url);
        return cur
          ? { ok: true, status: 200, text: async () => JSON.stringify({ sha: cur.sha }) }
          : { ok: false, status: 404, text: async () => "{}" };
      }
      const body = JSON.parse(init.body); const cur = store.get(url);
      if (cur && body.sha !== cur.sha)
        return { ok: false, status: 409, text: async () => '{"message":"sha mismatch"}' };
      store.set(url, { sha: `sha${++shaN}` });
      return { ok: true, status: 200, text: async () => "{}" };
    };
    const mk = () => {
      const l = new ReceiptLog();
      l.append({ actor: "a", action: "x", input: 1, output: 2 });
      return l;
    };
    await publishReceipts(mk(), { repo: "o/r", fetchImpl }); // seed file
    const settled = await Promise.allSettled([
      publishReceipts(mk(), { repo: "o/r", fetchImpl }),
      publishReceipts(mk(), { repo: "o/r", fetchImpl }),
    ]);
    assert.ok(settled.every((s) => s.status === "fulfilled"),
      settled.map((s) => s.status + (s.reason ? `:${s.reason.status}` : "")).join(" | "));
  } finally { delete process.env.GITHUB_CONNECTOR_URL; }
});

// Pre-fix: /api/health 500ed whenever the connector gateway errored, and
// every public health hit triggered a fresh upstream list call.
test("health degrades (not 500) when connector list fails; list is cached", async () => {
  const realFetch = globalThis.fetch;
  process.env.CONNECTOR_LIST_URL = "https://gw.invalid/list";
  let upstream = 0;
  // server.test-style: intercept only the gateway URL, pass localhost through
  globalThis.fetch = (url, opts) => {
    if (String(url).startsWith("https://gw.invalid")) {
      upstream++;
      return Promise.resolve({ ok: false, status: 502, text: async () => "bad gateway" });
    }
    return realFetch(url, opts);
  };
  try {
    await withServer({}, async (base) => {
      const h1 = await fetch(`${base}/api/health`);
      assert.equal(h1.status, 200);
      const body = await h1.json();
      assert.equal(body.ok, true);
      assert.deepEqual(body.connectors.ready, []);
      assert.match(body.connectors.error, /502/);
      await fetch(`${base}/api/health`);
      await fetch(`${base}/api/health`);
      assert.equal(upstream, 1, "health must not amplify into upstream calls");
    });
  } finally {
    globalThis.fetch = realFetch;
    delete process.env.CONNECTOR_LIST_URL;
  }
});

// Pre-fix: publish step without repo (the README example) defaulted to
// "yule-log-receipts" — no owner, so GitHub mode always failed invalid
// repo. Default now comes from YULE_RECEIPTS_REPO; unset fails clearly.
test("publish without repo: YULE_RECEIPTS_REPO default, clear error when unset", async () => {
  process.env.GITHUB_CONNECTOR_URL = "https://gateway.invalid/github";
  const urls = [];
  const fetchImpl = async (url, init = {}) => {
    urls.push(url);
    return (init.method || "GET") === "GET"
      ? { ok: false, status: 404, text: async () => "{}" }
      : { ok: true, status: 201, text: async () => "{}" };
  };
  try {
    delete process.env.YULE_RECEIPTS_REPO;
    await assert.rejects(() => publishReceipts(new ReceiptLog(), { fetchImpl }),
      /YULE_RECEIPTS_REPO/);
    process.env.YULE_RECEIPTS_REPO = "owner/yule-log-receipts";
    const r = await publishReceipts(new ReceiptLog(), { fetchImpl });
    assert.equal(r.mode, "github-connector");
    assert.match(urls.at(-1), /repos\/owner\/yule-log-receipts\/contents\/receipts\.jsonl/);
  } finally {
    delete process.env.GITHUB_CONNECTOR_URL;
    delete process.env.YULE_RECEIPTS_REPO;
  }
});
