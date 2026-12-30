// connectors.js — discover + call Sprites connectors from inside a Sprite.
// A Sprite calls the connector gateway URL with NO token attached; Fly.io
// injects the stored credential on the way to the provider, so the key
// never enters the Sprite. (Gateway URLs come from the connector list
// endpoint / Sprite env — never hardcode keys here. As of 29/12/2026 the
// GitHub connector is connected but the first real published receipt is
// still pending; the Gemini connector is connected but not called by this
// code yet.)
//
// Env (set on the Sprite, values are gateway URLs, NOT keys):
//   CONNECTOR_LIST_URL — list endpoint returning available connectors
//   GITHUB_CONNECTOR_URL, GEMINI_CONNECTOR_URL — per-connector gateway URLs
// Local/offline (pre-account): set MOCK_PUBLISH_DIR to a directory and the
// GitHub publish step writes the receipt JSONL there instead, exercising the
// exact same code path minus the gateway call. No key is involved either way.
import { mkdir } from "node:fs/promises";
import { join, resolve, sep } from "node:path";
import { writeFileAtomic } from "./atomic-write.js";

// A gateway that accepts but never answers must fail loud, not hang the
// task (or the public /api/health) forever — same 10s budget as fetch.
const CONNECTOR_TIMEOUT_MS = 10_000;

// /api/health is public, so the connector list must not amplify: cache
// the last outcome (success or failure) briefly and coalesce concurrent
// callers into one upstream request (audit 17/12). Env is read per call,
// not captured at import, so the cache key tracks config changes.
const LIST_CACHE_MS = 15_000;
let listCache = null; // { key, at, promise }
export async function listConnectors({ timeoutMs = CONNECTOR_TIMEOUT_MS, fetchImpl = fetch } = {}) {
  const listUrl = process.env.CONNECTOR_LIST_URL || "";
  if (!listUrl && process.env.MOCK_PUBLISH_DIR)
    return { ready: [{ name: "github", mode: "mock-local" }], note: "MOCK_PUBLISH_DIR set (offline)" };
  if (!listUrl) return { ready: [], note: "CONNECTOR_LIST_URL not set (build week)" };
  if (listCache?.key === listUrl && Date.now() - listCache.at < LIST_CACHE_MS)
    return listCache.promise;
  const promise = (async () => {
    const res = await fetchImpl(listUrl, { signal: AbortSignal.timeout(timeoutMs) });
    if (!res.ok) throw Object.assign(
      new Error(`connector list failed: ${res.status}`), { status: res.status });
    return res.json();
  })();
  listCache = { key: listUrl, at: Date.now(), promise };
  return promise;
}

export async function callConnector(gatewayUrl, path,
  { method = "GET", body, fetchImpl = fetch, timeoutMs = CONNECTOR_TIMEOUT_MS } = {}) {
  const res = await fetchImpl(gatewayUrl + path, {
    method,
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  if (!res.ok) throw Object.assign(
    new Error(`connector call ${method} ${path} failed: ${res.status}`), { status: res.status });
  const text = await res.text();
  // Contents-API GET echoes the file base64'd, so allow more than the
  // 1 MiB fetch cap — but never buffer an unbounded gateway response.
  if (Buffer.byteLength(text) > 8 * 1024 * 1024)
    throw new Error(`connector call ${method} ${path} failed: response too large`);
  if (!text) return null;
  try { return JSON.parse(text); }
  catch { throw new Error(`connector call ${method} ${path} failed: invalid JSON response`); }
}

// GitHub connector (OAuth, built-in): write a receipt file to a repo.
// Contents API semantics: updating an existing file REQUIRES the current
// blob sha, so publish #2 to the same path fails (422) without it. We GET
// first: 200 -> include sha; 404 -> create without sha; anything else is
// an error, never a blind PUT. repo/path are validated + encoded before
// they are spliced into the gateway URL (no traversal / query smuggling).
export async function githubWriteFile({ repo, path, content, message, fetchImpl = fetch }) {
  const base = process.env.GITHUB_CONNECTOR_URL;
  if (!base) throw new Error("GITHUB_CONNECTOR_URL not set (build week)");
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*\/[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(repo ?? ""))
    throw new Error(`invalid repo (want owner/name): ${repo}`);
  const segments = typeof path === "string" ? path.split("/") : [];
  if (!path || typeof path !== "string" || segments.some((seg) => !seg || seg === "." || seg === ".."))
    throw new Error(`invalid publish path: ${path}`);
  const apiPath = `/repos/${repo}/contents/${segments.map(encodeURIComponent).join("/")}`;
  const b64 = Buffer.from(content, "utf8").toString("base64");
  // Two publishes racing the same file both GET the same sha; the loser's
  // PUT 409s (or 422s on sha mismatch). Re-GET and retry exactly once —
  // last writer wins with its own snapshot (audit 17/12). Any other
  // failure (401/403/5xx on GET or PUT) fails loud, never a blind PUT.
  for (let attempt = 0; ; attempt++) {
    let sha;
    try {
      const existing = await callConnector(base, apiPath, { fetchImpl });
      if (existing?.sha) sha = existing.sha;
    } catch (e) {
      if (e.status !== 404) throw e; // 404 = first publish, create; else fail loud
    }
    try {
      return await callConnector(base, apiPath, {
        method: "PUT", fetchImpl,
        body: { message, content: b64, ...(sha ? { sha } : {}) },
      });
    } catch (e) {
      if (attempt === 0 && (e.status === 409 || e.status === 422)) continue;
      throw e;
    }
  }
}

// Publish the receipt chain (JSONL snapshot up to the current head) through
// the GitHub connector. Offline, MOCK_PUBLISH_DIR stands in for the repo so
// the full task -> receipt -> publish -> re-verify loop runs with $0 and no
// account. The publish step's own receipt is appended after publishing, so
// the published snapshot verifies standalone but lags the live chain by the
// publish/verified entries — by design, and visible in the output head.
export async function publishReceipts(log, { repo, path = "receipts.jsonl", fetchImpl } = {}) {
  const content = log.toJSONL();
  const head = log.head;
  if (process.env.GITHUB_CONNECTOR_URL) {
    // No owner can be guessed: step.repo, else YULE_RECEIPTS_REPO env
    // (set on the Sprite in build week), else fail with instructions —
    // the old default "yule-log-receipts" always failed invalid-repo.
    repo = repo || process.env.YULE_RECEIPTS_REPO;
    if (!repo) throw new Error(
      "publish: no repo — pass step.repo or set YULE_RECEIPTS_REPO=owner/name");
    await githubWriteFile({ repo, path, content, message: `receipts up to ${head.slice(0, 12)}`, ...(fetchImpl ? { fetchImpl } : {}) });
    return { mode: "github-connector", repo, path, bytes: Buffer.byteLength(content), head };
  }
  const dir = process.env.MOCK_PUBLISH_DIR;
  if (dir) {
    await mkdir(dir, { recursive: true });
    const file = resolve(join(dir, path));
    if (!file.startsWith(resolve(dir) + sep)) throw new Error("publish path escapes MOCK_PUBLISH_DIR");
    await writeFileAtomic(file, content); // tmp+rename, same as server persist
    return { mode: "mock-local", path: file, bytes: Buffer.byteLength(content), head };
  }
  throw new Error("no connector configured: set GITHUB_CONNECTOR_URL (Sprite) or MOCK_PUBLISH_DIR (offline)");
}
