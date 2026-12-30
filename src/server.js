// server.js — Yule Log HTTP server. Serves the receipt log on the Sprite's
// public URL (port 8080) + a /verify endpoint anyone can use to re-check
// the hash chain. Zero dependencies.
//
// Receipts persist as JSONL (RECEIPT_FILE, default ../data/receipts.jsonl):
// on a Sprite the disk survives sleep/restart, so the chain resumes instead
// of resetting — and a tampered file fails loudly at boot, never silently.
import http from "node:http";
import { accessSync, constants, existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { writeFileAtomicSync } from "./atomic-write.js";
import { timingSafeEqual } from "node:crypto";
import { fileURLToPath } from "node:url";
import { ReceiptLog } from "./receipt.js";
import { runTask } from "./brain.js";
import { listConnectors } from "./connectors.js";

const MAX_BODY = 1024 * 1024; // 1 MiB: tasks/chains are small; refuse the rest

export function loadLog(receiptFile) {
  if (receiptFile && existsSync(receiptFile)) {
    const text = readFileSync(receiptFile, "utf8");
    if (text.trim()) return ReceiptLog.fromJSONL(text); // throws if tampered
  }
  return new ReceiptLog();
}

// POST /api/task is the only state-changing / outbound-calling endpoint, so
// it fails closed: YULE_TASK_TOKEN must be set (Sprite env / dashboard, never
// in code or chat) and callers must send it as "Authorization: Bearer <token>"
// or "x-yule-token: <token>". No token configured -> 503, wrong token -> 401.
// Read endpoints (health/receipts/verify + page) stay public by design: the
// demo pitch is that anyone can re-verify the chain.
export function createServer({ log = new ReceiptLog(), receiptFile = "",
  taskToken = process.env.YULE_TASK_TOKEN || "" } = {}) {
  const tokenOk = (req) => {
    if (!taskToken) return false;
    const given = (req.headers.authorization || "").replace(/^Bearer\s+/i, "")
      || req.headers["x-yule-token"] || "";
    const a = Buffer.from(String(given)); const b = Buffer.from(taskToken);
    return a.length === b.length && timingSafeEqual(a, b);
  };
  // Failed-auth rate limit (audit 17/12): 30 wrong tokens/min per source
  // address, then 429. A CORRECT token always passes and clears the
  // window, so an attacker guessing cannot lock the owner out. Note the
  // source address is the immediate peer; behind a proxy all callers may
  // share one bucket — the correct-token bypass keeps that safe.
  const AUTH_FAIL_MAX = 30, AUTH_FAIL_WINDOW_MS = 60_000;
  const authFails = new Map(); // addr -> [timestamps]
  const authRateLimited = (req) => {
    const now = Date.now();
    const hits = (authFails.get(req.socket.remoteAddress) || [])
      .filter((t) => now - t < AUTH_FAIL_WINDOW_MS);
    authFails.set(req.socket.remoteAddress, hits);
    return hits.length >= AUTH_FAIL_MAX;
  };
  const recordAuthFail = (req) => {
    const addr = req.socket.remoteAddress;
    authFails.set(addr, [...(authFails.get(addr) || []), Date.now()]);
    if (authFails.size > 1024) // bound memory under address churn
      for (const [k, v] of authFails)
        if (!v.some((t) => Date.now() - t < AUTH_FAIL_WINDOW_MS)) authFails.delete(k);
  };
  const persist = () => {
    if (!receiptFile) return;
    // Atomic tmp+rename (audit §5.3): a crash mid-write must not truncate
    // the chain file and kill the next boot.
    writeFileAtomicSync(receiptFile, log.toJSONL());
  };
  log.append({
    actor: "yule-log", action: "boot",
    input: { sprite: "yule-log" }, output: { ok: true, resumed_entries: log.entries.length },
  });
  persist();

  const readBody = async (req) => {
    // Count BYTES, not UTF-16 units: 600k 'é' is under 1 MiB as a string
    // but 1.2 MB on the wire. Buffer.concat + one decode also keeps a
    // multibyte character split across chunks from corrupting the JSON.
    const chunks = []; let bytes = 0;
    for await (const c of req) {
      bytes += c.length;
      if (bytes > MAX_BODY) throw Object.assign(new Error("body too large"), { status: 413 });
      chunks.push(c);
    }
    return Buffer.concat(chunks).toString("utf8");
  };

  const server = http.createServer(async (req, res) => {
    // Security headers on every response (audit 17/12: none were set).
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("x-frame-options", "DENY");
    const json = (obj, status = 200) => {
      res.statusCode = status;
      res.setHeader("content-type", "application/json");
      res.setHeader("cache-control", "no-store");
      res.end(JSON.stringify(obj));
    };
    try {
      // URL parsing inside the try: a malformed absolute-form target
      // (GET http://[::1) used to throw here uncaught and crash the
      // whole process — one unauthenticated request, total DoS.
      let url;
      try { url = new URL(req.url, `http://${req.headers.host}`); }
      catch { return json({ ok: false, error: "bad request target" }, 400); }
      // HEAD rides the GET routes (health checkers, curl -I); Node
      // discards the body for HEAD responses.
      const route = `${req.method === "HEAD" ? "GET" : req.method} ${url.pathname}`;
      if (route === "GET /api/health") {
        // Health reports the log; a broken connector gateway degrades
        // the connectors field, it does not 500 the whole endpoint.
        let connectors;
        try { connectors = await listConnectors(); }
        catch (e) { connectors = { ready: [], error: e.message }; }
        json({ ok: true, entries: log.entries.length, head: log.head, connectors });
      } else if (route === "GET /api/receipts") {
        json(log.toJSON());
      } else if (route === "GET /api/verify") {
        json(log.verify());
      } else if (route === "POST /api/verify") {
        const body = await readBody(req);
        let parsed;
        try { parsed = JSON.parse(body || "[]"); }
        catch { return json({ ok: false, error: "invalid JSON chain" }, 400); }
        json(ReceiptLog.verifyEntries(parsed)); // ok:false for bad chains
      } else if (route === "POST /api/task") {
        if (!taskToken) return json({ ok: false, error: "task endpoint disabled: YULE_TASK_TOKEN not set" }, 503);
        if (!tokenOk(req)) {
          if (authRateLimited(req)) {
            res.setHeader("retry-after", "60");
            return json({ ok: false, error: "too many failed auth attempts" }, 429);
          }
          recordAuthFail(req);
          return json({ ok: false, error: "unauthorized" }, 401);
        }
        authFails.delete(req.socket.remoteAddress); // success resets window
        const body = await readBody(req);
        let parsed;
        try { parsed = JSON.parse(body || "{}"); }
        catch { return json({ ok: false, error: "invalid JSON" }, 400); }
        // Exactly one task shape: {steps:[non-empty]} or {task:string}.
        // Anything else (null, 123, [], {"steps":"x"}, {"task":{}}) used
        // to 500 on null or silently hash "[object Object]" (audit 17/12).
        const shapeOk = parsed && typeof parsed === "object" && !Array.isArray(parsed)
          && ((Array.isArray(parsed.steps) && parsed.steps.length > 0)
            || typeof parsed.task === "string");
        if (!shapeOk)
          return json({ ok: false, error: "want {steps:[...]} or {task:string}" }, 400);
        const result = await runTask(log, Array.isArray(parsed.steps) ? parsed : parsed.task);
        persist();
        json(result);
      } else if (route === "GET /") {
        res.setHeader("content-type", "text/html; charset=utf-8");
        // Page is self-contained (inline style/script, fetch /api/verify).
        res.setHeader("content-security-policy",
          "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
          + "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'");
        res.end(readFileSync(new URL("../public/index.html", import.meta.url)));
      } else if (["/api/health", "/api/receipts", "/api/verify", "/api/task", "/"]
        .includes(url.pathname)) {
        json({ ok: false, error: "method not allowed" }, 405);
      } else {
        json({ ok: false, error: "not found" }, 404);
      }
    } catch (e) {
      json({ ok: false, error: e.message }, e.status || 500);
    }
  });
  return { server, log };
}

// Sprite file-push trees can be read-only (EACCES on ../data): probe each
// candidate dir for writability, fall back to /home/sprite/yule-data, then
// /tmp/yule-data, instead of crashing at boot.
export function resolveReceiptFile() {
  const candidates = [
    process.env.RECEIPT_FILE,
    process.env.YULE_DATA_DIR && join(process.env.YULE_DATA_DIR, "receipts.jsonl"),
    fileURLToPath(new URL("../data/receipts.jsonl", import.meta.url)),
    "/home/sprite/yule-data/receipts.jsonl",
    "/tmp/yule-data/receipts.jsonl",
  ].filter(Boolean);
  for (const file of candidates) {
    try {
      mkdirSync(dirname(file), { recursive: true });
      accessSync(dirname(file), constants.W_OK);
      return file;
    } catch { /* try next candidate */ }
  }
  return candidates[candidates.length - 1];
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  const PORT = process.env.PORT || 8080;
  const receiptFile = resolveReceiptFile();
  const { server } = createServer({ log: loadLog(receiptFile), receiptFile });
  server.listen(PORT, () => console.log(`yule-log listening on :${PORT}, receipts: ${receiptFile}`));
}
