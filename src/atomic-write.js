// atomic-write.js — crash-safe file replacement: write a temp file in the
// same directory, fsync it, then rename over the target (atomic on POSIX),
// then fsync the directory so the rename itself is durable. A crash at any
// point leaves either the old complete file or the new complete file —
// never a truncated one (audit 15/12 §5.3: receipts.jsonl was rewritten in
// place, so a crash mid-write corrupted the chain and killed the next boot).
// Stale temp files from a crashed earlier write are cleaned up first —
// but never one an in-flight write in this process is using. Each call gets
// a unique temp name: concurrent writes to the same target (two /api/task
// publishes racing) used to share one tmp-<pid> path and delete each
// other's temp file, failing 19 of 20 writes with ENOENT.
// Single-writer assumption across processes: one process owns each target
// file (true for the Sprite server and the mock publish dir); no
// cross-process locking.
import {
  closeSync, fsyncSync, mkdirSync, openSync, readdirSync, renameSync, rmSync, writeFileSync,
} from "node:fs";
import { mkdir, open, readdir, rename, rm } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { randomUUID } from "node:crypto";

const inFlight = new Set();
const tmpPath = (file) => `${file}.tmp-${process.pid}-${randomUUID()}`;
const isStaleTmp = (file, name) =>
  name.startsWith(`${basename(file)}.tmp-`) && !inFlight.has(join(dirname(file), name));

export function writeFileAtomicSync(file, content) {
  const dir = dirname(file);
  mkdirSync(dir, { recursive: true });
  for (const name of readdirSync(dir))
    if (isStaleTmp(file, name)) rmSync(join(dir, name), { force: true });
  const tmp = tmpPath(file);
  inFlight.add(tmp);
  try {
    writeFileSync(tmp, content, "utf8");
    const fd = openSync(tmp, "r");
    try { fsyncSync(fd); } finally { closeSync(fd); }
    renameSync(tmp, file);
  } finally { inFlight.delete(tmp); }
  try { // directory fsync is best-effort (unsupported on some platforms)
    const dfd = openSync(dir, "r");
    try { fsyncSync(dfd); } finally { closeSync(dfd); }
  } catch { /* rename already atomic; durability of dir entry is a bonus */ }
}

export async function writeFileAtomic(file, content) {
  const dir = dirname(file);
  await mkdir(dir, { recursive: true });
  for (const name of await readdir(dir))
    if (isStaleTmp(file, name)) await rm(join(dir, name), { force: true });
  const tmp = tmpPath(file);
  inFlight.add(tmp); // before the file exists, so a racing cleanup skips it
  try {
    const handle = await open(tmp, "w");
    try {
      await handle.writeFile(content, "utf8");
      await handle.sync();
    } finally { await handle.close(); }
    await rename(tmp, file);
  } finally {
    inFlight.delete(tmp);
    await rm(tmp, { force: true }).catch(() => {}); // no-op after rename
  }
  try {
    const dh = await open(dir, "r");
    try { await dh.sync(); } finally { await dh.close(); }
  } catch { /* best-effort, see sync version */ }
}
