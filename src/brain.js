// brain.js — task loop: act -> verify -> receipt.
// Deterministic safe actions only (hash text, fetch a public URL and hash
// the body, publish receipts via the GitHub connector). The Gemini
// connector is connected on the Sprite but this code does not call it yet
// (no Gemini planning step as of 29/12/2026); credentials never enter the
// Sprite.
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { ReceiptLog, hashValue } from "./receipt.js";
import { publishReceipts } from "./connectors.js";

// SSRF guard for the fetch action. Fetch is deny-by-default: a host must be
// on the allowlist (YULE_FETCH_ALLOWLIST, comma-separated; "*.example.com"
// matches subdomains only) AND resolve exclusively to public IPs. Private /
// loopback / link-local / reserved / metadata addresses are always refused,
// even if allowlisted, and every redirect hop is re-validated.
export const MAX_FETCH_BYTES = 1024 * 1024;
const FETCH_TIMEOUT_MS = 10_000;
const MAX_REDIRECTS = 3;

export function parseAllowlist(raw) {
  return String(raw ?? "").split(",").map((h) => h.trim().toLowerCase()).filter(Boolean);
}
function hostAllowed(host, allowlist) {
  return allowlist.some((p) => p.startsWith("*.") ? host.endsWith(p.slice(1)) && host !== p.slice(2) : host === p);
}
export function isPublicIp(ip) {
  const v = isIP(ip);
  if (v === 4) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false; // this-net/private/loopback/multicast+reserved
    if (a === 169 && b === 254) return false; // link-local incl. cloud metadata 169.254.169.254
    if (a === 172 && b >= 16 && b <= 31) return false;
    if (a === 192 && (b === 168 || b === 0 || b === 88)) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // CGNAT
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return false; // benchmark/TEST-NET-2
    if (a === 203 && b === 0) return false; // TEST-NET-3
    return true;
  }
  if (v === 6) {
    const g = parseIpv6Groups(ip);
    if (!g) return false;
    const embeddedV4 = () => `${g[6] >> 8}.${g[6] & 255}.${g[7] >> 8}.${g[7] & 255}`;
    // IPv4-mapped ::ffff:0:0/96 and IPv4-compatible ::/96 (incl. :: and ::1):
    // the embedded IPv4 decides, in dotted OR hex form (::ffff:7f00:1 is
    // 127.0.0.1 — a dotted-only regex let the hex form through as "public").
    if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return isPublicIp(embeddedV4());
    if (g.slice(0, 6).every((x) => x === 0)) return isPublicIp(embeddedV4());
    if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return false; // link-local/site-local
    if ((g[0] & 0xfe00) === 0xfc00 || (g[0] >> 8) === 0xff) return false; // ULA/multicast
    if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // documentation
    if (g[0] === 0x0064 && g[1] === 0xff9b) return false; // NAT64 (embeds an IPv4)
    if (g[0] === 0x2001 && g[1] === 0) return false; // Teredo (embeds an IPv4)
    if (g[0] === 0x2002) // 6to4: groups 1-2 are the embedded IPv4
      return isPublicIp(`${g[1] >> 8}.${g[1] & 255}.${g[2] >> 8}.${g[2] & 255}`);
    if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return false; // discard-only 100::/64
    return true;
  }
  return false;
}
// Expand an IPv6 literal to its 8 16-bit groups (handles "::" compression
// and a dotted-IPv4 tail). Returns null on anything unparseable.
function parseIpv6Groups(ip) {
  let h = String(ip).toLowerCase().split("%")[0]; // drop any zone id
  const dotted = h.match(/(\d+\.\d+\.\d+\.\d+)$/);
  if (dotted) {
    const [a, b, c, d] = dotted[1].split(".").map(Number);
    h = h.slice(0, -dotted[1].length) + ((a << 8) | b).toString(16) + ":" + ((c << 8) | d).toString(16);
  }
  const [head, tail] = h.split("::");
  const headParts = head ? head.split(":").filter(Boolean) : [];
  const tailParts = tail ? tail.split(":").filter(Boolean) : [];
  if (tail === undefined && headParts.length !== 8) return null;
  if (headParts.length + tailParts.length > 8) return null;
  const parts = [...headParts,
    ...Array(8 - headParts.length - tailParts.length).fill("0"), ...tailParts];
  const groups = parts.map((p) => parseInt(p, 16));
  return groups.length === 8 && groups.every((x) => Number.isInteger(x) && x >= 0 && x <= 0xffff)
    ? groups : null;
}
// Race a promise against a deadline. The abort signal alone is not a
// bound: it starts only once fetch begins (DNS resolution before it had
// no timeout at all — a hanging resolver hung the task forever, audit
// 17/12), and a transport that ignores the signal can stall the body
// read indefinitely. The underlying operation may linger, but the step
// fails, receipted, on schedule.
function withTimeout(promise, ms, label) {
  let timer;
  return Promise.race([
    promise,
    new Promise((_, reject) => {
      timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}
async function assertFetchUrlAllowed(url, allowlist, resolveImpl, timeoutMs) {
  if (url.protocol !== "https:") throw new Error("fetch: https only");
  if (url.username || url.password) throw new Error("fetch: credentials in URL refused");
  if (url.port && url.port !== "443") throw new Error("fetch: non-standard port refused");
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal"))
    throw new Error("fetch: local/internal host refused");
  if (!hostAllowed(host, allowlist)) throw new Error(`fetch: host not on allowlist (set YULE_FETCH_ALLOWLIST): ${host}`);
  const addrs = isIP(host) ? [{ address: host }]
    : await withTimeout(resolveImpl(host, { all: true, verbatim: true }), timeoutMs, "fetch DNS");
  if (!addrs.length || addrs.some((a) => !isPublicIp(a.address)))
    throw new Error(`fetch: host resolves to non-public address: ${host}`);
}
async function readCapped(res) {
  if (res.body?.getReader) {
    const reader = res.body.getReader(); const chunks = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_FETCH_BYTES) { await reader.cancel().catch(() => {}); throw new Error("fetch: body too large"); }
      chunks.push(Buffer.from(value));
    }
    return Buffer.concat(chunks).toString("utf8");
  }
  const body = await res.text();
  if (Buffer.byteLength(body) > MAX_FETCH_BYTES) throw new Error("fetch: body too large");
  return body;
}

const ACTIONS = {
  // {type:"hash", text} -> sha256 of text (via hashValue). text must be a
  // string: String() coercion made {a:1} and {b:2} collide on
  // "[object Object]" and a missing text silently hash "" (audit 17/12).
  hash: async (step) => {
    if (typeof step.text !== "string") throw new Error("hash: text must be a string");
    return { sha256: hashValue(step.text) };
  },
  // {type:"fetch", url} -> status + body hash + byte length (body not stored).
  // SSRF-guarded: https + allowlisted host + public IPs only, redirects
  // re-validated hop by hop, 10s timeout, 1 MiB body cap.
  fetch: async (step, { fetchImpl, fetchAllowlist, resolveImpl, fetchTimeoutMs }) => {
    let url = new URL(step.url);
    for (let hop = 0; ; hop++) {
      await assertFetchUrlAllowed(url, fetchAllowlist, resolveImpl, fetchTimeoutMs);
      // One deadline per hop covering connect + body read (see withTimeout).
      const hopResult = await withTimeout((async () => {
        const res = await fetchImpl(url, { redirect: "manual", signal: AbortSignal.timeout(fetchTimeoutMs) });
        if ([301, 302, 303, 307, 308].includes(res.status) && res.headers?.get?.("location")) {
          await res.body?.cancel?.().catch(() => {}); // free the socket
          return { redirect: res.headers.get("location") };
        }
        const body = await readCapped(res);
        return { status: res.status, bytes: Buffer.byteLength(body), body_sha256: hashValue(body) };
      })(), fetchTimeoutMs, "fetch");
      if (!hopResult.redirect) return hopResult;
      if (hop >= MAX_REDIRECTS) throw new Error("fetch: too many redirects");
      url = new URL(hopResult.redirect, url);
    }
  },
  // {type:"publish"} -> publish receipt JSONL via GitHub connector
  // (offline: MOCK_PUBLISH_DIR). This is the >=1 Sprites connector step.
  publish: async (step, { log, publishImpl }) =>
    publishImpl(log, { repo: step.repo, path: step.path }),
};

// One task may append at most this many step receipts (+received/verified).
// Without a cap, a single 1 MiB body of minimal steps appends ~65k entries
// and every later persist/verify/receipts read pays for them forever.
export const MAX_TASK_STEPS = 100;

export async function runTask(log, task, { fetchImpl = fetch, publishImpl = publishReceipts,
  fetchAllowlist = parseAllowlist(process.env.YULE_FETCH_ALLOWLIST), resolveImpl = lookup,
  fetchTimeoutMs = FETCH_TIMEOUT_MS } = {}) {
  if (!(log instanceof ReceiptLog)) throw new Error("runTask needs a ReceiptLog");
  const steps = Array.isArray(task?.steps) ? task.steps : [{ type: "hash", text: String(task ?? "") }];
  if (steps.length > MAX_TASK_STEPS)
    throw Object.assign(new Error(`too many steps: ${steps.length} > ${MAX_TASK_STEPS}`), { status: 400 });
  // A step's type is only meaningful on a plain object; anything else
  // (null, string, number, missing/non-string type) is an unknown action
  // to reject + receipt — never a crash (a null step used to throw here,
  // surfacing as a server 500 with zero receipts).
  const stepType = (s) => (s && typeof s === "object" && typeof s.type === "string" ? s.type : null);
  log.append({ actor: "yule-log", action: "task.received",
    input: { steps: steps.map(stepType) }, output: { planned: steps.length } });
  const results = [];
  for (const step of steps) {
    const type = stepType(step);
    // Own-property lookup only: ACTIONS["constructor"]/["toString"] walk the
    // prototype chain and would "execute" + receipt as a real step.
    const fn = type !== null && Object.hasOwn(ACTIONS, type) ? ACTIONS[type] : undefined;
    if (!fn) {
      log.append({ actor: "yule-log", action: "step.rejected",
        input: step ?? null, output: { error: `unknown action: ${type}` } });
      results.push({ type, ok: false, error: "unknown action" });
      continue;
    }
    try {
      const output = await fn(step, { fetchImpl, publishImpl, log, fetchAllowlist, resolveImpl, fetchTimeoutMs });
      log.append({ actor: "yule-log", action: `step.${type}`, input: step, output });
      results.push({ type, ok: true, output });
    } catch (e) {
      log.append({ actor: "yule-log", action: `step.${type}.failed`,
        input: step, output: { error: e.message } });
      results.push({ type, ok: false, error: e.message });
    }
  }
  const verify = log.verify();
  log.append({ actor: "yule-log", action: "task.verified",
    input: { head: log.head }, output: verify });
  return { status: results.every((r) => r.ok) ? "done" : "partial", results, verify: log.verify(), head: log.head };
}
