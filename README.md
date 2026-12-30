# Yule Log — the agent that proves its own work

A personal agent for Fly.io Hack-mas 2026 (26/12/2026–01/01/2027, submit
before 15:00 VN 01/01/2027). Every external step it takes is appended to a
hash-chained receipt log: edit any past entry and verification breaks.
The GitHub Sprites connector is connected for publishing receipts (first
real published receipt still pending as of 29/12/2026), and the chain can
be re-verified via the verify endpoint / exported chain — no trust in the
agent required. Public reachability of the Sprite URL must be re-confirmed
before submission (28/12 smoke noted a private, sign-in service URL), so
this README does not claim the page is open to everyone yet. Ugly Sweater Mode
(deliberately hideous skin) is a toggle on the same entry, never the default.

Zero dependencies, Node >= 24 only (`http`, `crypto`, `fetch` built-ins).

## Run locally (offline, $0, no account)

```bash
cd agent
npm test                 # 39/39 PASS (local 29/12/2026, exit 0; also 39/39 on the Sprite 28/12): receipt chain, brain/SSRF, connectors, server/auth, atomic persist, input/concurrency

# Mock connector = local dir standing in for the GitHub repo, so the full
# task -> receipt -> publish -> re-verify loop runs with no account:
# YULE_TASK_TOKEN is required: /api/task fails closed (503) without it.
# Pick any local value here; on the Sprite set it via env/dashboard only.
YULE_TASK_TOKEN=change-me-local MOCK_PUBLISH_DIR=/tmp/yule-pub PORT=8080 npm start
```

Then, in another terminal:

```bash
curl localhost:8080/api/health
curl -X POST localhost:8080/api/task -H 'content-type: application/json' \
  -H 'authorization: Bearer change-me-local' \
  -d '{"steps":[{"type":"hash","text":"yule"},{"type":"publish"}]}'
curl localhost:8080/api/receipts     # the hash-chained log
curl localhost:8080/api/verify       # {"ok":true,"checked":N,...}
# Verify an exported/published chain without trusting this server:
curl -X POST localhost:8080/api/verify -d @chain.json
```

Open `http://localhost:8080/` for the receipt page + Verify button +
Ugly Sweater Mode toggle.

Actions the brain accepts (anything else is rejected **and** receipted):
`hash` (sha256 of the JSON-encoded text), `fetch` (https URL ->
status/bytes/body-hash, body never stored; SSRF-guarded: host must be on
`YULE_FETCH_ALLOWLIST` (comma-separated, `*.domain` = subdomains) and
resolve only to public IPs — private/metadata/redirect-to-private refused,
10s timeout, 1 MiB cap; no allowlist = fetch disabled), `publish` (receipt
JSONL via connector; GitHub path GETs the current blob `sha` first so
re-publishing the same path updates instead of 422ing — `repo` must be
`owner/name`).

`POST /api/task` requires the `YULE_TASK_TOKEN` (Bearer or `x-yule-token`
header, constant-time compare); unset token = 503, wrong token = 401.
Read endpoints (`/api/health|receipts|verify`, page) need no task token in
the app itself; whether the Sprite URL is reachable without Fly sign-in is
a deployment setting to re-confirm before submission. Request bodies are
capped at 1 MiB (413).

Receipts persist as JSONL at `data/receipts.jsonl` (override with
`RECEIPT_FILE`), so the chain resumes across restarts; a tampered file
fails loudly at boot. The published snapshot lags the live chain by at
least the publish/verified entries (more if steps run after `publish`) —
visible in the publish output head.

## Status on the real Sprite (29/12/2026)

Done: Fly.io Free account (no card, $1 welcome credit to 04/01/2027);
Sprite `yule-log` live with `/api/health` returning `ok:true`; this code
runs on the Sprite with 39/39 tests passing there; GitHub and Gemini
Sprites connectors are connected (credentials stay in Fly.io's gateway,
never in the Sprite, chat, or files).

Not done yet — do not claim otherwise: first real receipt published to
`senguyen72/yule-log-receipts` through the GitHub connector; public
reachability of the Sprite URL re-confirmed; code repo pushed; demo
video; social post; submission. The agent code does not call Gemini yet —
the connector is connected, but no Gemini planning step exists in
`src/brain.js` as of 29/12, so the entry must not claim Gemini-powered
planning until such a step actually runs and is receipted.

Per Hack-mas rules the entry must be built during 26/12–01/01 on a Sprite
using >= 1 Sprites connector; the offline prototype was preparation, and
the entry has since been verified running on the real Sprite (above),
with the real connector publish still to prove.
