// Runs the Wireshark engine as separate programs with limits on time and memory.
// A capture is hostile input: a decoder that crashes or hangs must only take itself down.
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import crypto from "node:crypto";
import { once } from "node:events";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { Worker } from "node:worker_threads";
import { CORES, engineEnv, tool } from "./config.ts";
import { FIELDS, SEP } from "./fields.ts";

export const MEMORY_LIMIT = 4 * 1024 ** 3;

// Engines are ended with SIGKILL. On a Mac they only take note of a polite SIGTERM, and one that is caught in a loop never gets to it.
/** Watches the memory of every engine process with one helper, and stops the ones over the limit. */
class MemoryWatch {
  /** The measuring script loads a whole capture on purpose. */
  limit = MEMORY_LIMIT;
  private watched = new Map<number, { child: ChildProcess; why: (reason: string) => void }>();
  private helper: ChildProcess | null = null;
  add(child: ChildProcess, why: (reason: string) => void) {
    if (!child.pid) return;
    // Engines give way to whatever the person is doing on this PC.
    try { os.setPriority(child.pid, os.constants.priority.PRIORITY_BELOW_NORMAL); } catch { /* it already ended */ }
    this.watched.set(child.pid, { child, why });
    child.once("exit", () => { this.watched.delete(child.pid!); if (!this.watched.size) this.stop(); });
    if (!this.helper) this.start();
  }
  private start() {
    const script = "while($true){Get-Process tshark,sharkd -ErrorAction SilentlyContinue|ForEach-Object{\"$($_.Id) $($_.PrivateMemorySize64)\"};Start-Sleep -Milliseconds 1500}";
    const h = process.platform === "win32" ? spawn("powershell", ["-NoProfile", "-NonInteractive", "-Command", script], { stdio: ["ignore", "pipe", "ignore"], windowsHide: true })
      : spawn("/bin/sh", ["-c", "while kill -0 $PPID 2>/dev/null; do ps -axo pid=,rss=,comm= | awk '/(tshark|sharkd)$/ {printf \"%d %.0f\\n\", $1, $2*1024}'; sleep 2; done"], { stdio: ["ignore", "pipe", "ignore"] });
    this.helper = h;
    h.on("error", () => { this.helper = null; });
    h.on("exit", () => { if (this.helper === h) this.helper = null; });
    let rest = "";
    h.stdout!.setEncoding("utf8").on("data", (text: string) => {
      const lines = (rest + text).split(/\r?\n/);
      rest = lines.pop()!;
      for (const line of lines) {
        const [pid, bytes] = line.split(" ").map(Number);
        const w = this.watched.get(pid);
        if (w && bytes > this.limit) { w.why(`used more than ${MEMORY_LIMIT / 1024 ** 3} GB of memory`); w.child.kill("SIGKILL"); }
      }
    });
  }
  stop() { this.helper?.kill(); this.helper = null; }
}
const memory = new MemoryWatch();
export const setMemoryLimit = (bytes: number) => { memory.limit = bytes; };

let versionText = "";
export function engineVersion(): string {
  if (!versionText) {
    const r = spawnSync(tool("tshark"), ["--version"], { env: engineEnv(), encoding: "utf8", windowsHide: true });
    versionText = /TShark \(Wireshark\) (.+?)\.?\r?\n/.exec(r.stdout ?? "")?.[1] ?? "unknown";
  }
  return versionText;
}

/** The exact settings behind every stored fact, saved with the results. */
export function decodeSettings() {
  return { engine: engineVersion(), options: [...DECODE_OPTIONS, "--color"], fields: FIELDS.map((f) => f.field), passes: 1 };
}
const DECODE_OPTIONS = ["-n", "-o", "tcp.relative_sequence_numbers:TRUE", "-o", "ip.check_checksum:FALSE", "-o", "tls.desegment_ssl_records:TRUE"];

export interface RunOutcome { ok: boolean; error: string; rows: number }

/** Decodes one part. Rows go straight to a file; progress comes from its last line. */
export function decodePart(part: string, out: string, onProgress: (row: number) => void, signal?: AbortSignal): Promise<RunOutcome> {
  const args = [...DECODE_OPTIONS, "--color", "-r", part, "-T", "fields", "-E", "separator=/t", "-E", `aggregator=${SEP}`, "-E", "occurrence=a", "-e", "frame.number"];
  for (const f of FIELDS) args.push("-e", f.field);
  return runToFile(args, out, onProgress, 15 * 60_000, signal);
}

/**
 * Decodes one part, and does not let a single packet stop it. Some packets, by accident or made for it, send Wireshark's
 * decoder into an endless loop or crash it. Such a packet is found, blanked in the part (blank says where it is and keeps
 * its bytes), and left out of the result. Everything after it is decoded as usual.
 */
export async function decodePartFully(part: string, out: string, onProgress: (row: number) => void, blank: (seq: number) => boolean): Promise<RunOutcome & { skipped: number[] }> {
  const skipped: number[] = [];
  const run = (flush: boolean, stall: number) => {
    const args = [...DECODE_OPTIONS, "--color", "-r", part, ...(flush ? ["-l"] : []), "-T", "fields", "-E", "separator=/t", "-E", `aggregator=${SEP}`, "-E", "occurrence=a", "-e", "frame.number"];
    for (const f of FIELDS) args.push("-e", f.field);
    return runToFile(args, out, onProgress, 15 * 60_000, undefined, stall);
  };
  let r = await run(false, STALL.first);
  // The second look writes every row at once, so the packet after the last row is the one.
  while (!r.ok && skipped.length < STALL.packets) {
    r = await run(true, STALL.again);
    if (r.ok) break;
    const bad = r.rows + 1;
    if (skipped.includes(bad) || !blank(bad)) break;
    skipped.push(bad);
  }
  if (skipped.length) await dropRows(out, new Set(skipped));
  return { ...r, skipped };
}
export const STALL = { first: 30_000, again: 10_000, packets: 25 };

async function dropRows(file: string, rows: Set<number>) {
  const temp = `${file}.tmp`, from = readline.createInterface({ input: fs.createReadStream(file, "latin1"), crlfDelay: Infinity }), to = fs.createWriteStream(temp, "latin1");
  for await (const line of from) if (!rows.has(parseInt(line, 10)) && !to.write(line + "\n")) await once(to, "drain");
  to.end();
  await once(to, "close");
  fs.rmSync(file); fs.renameSync(temp, file);
}

/** One field of every packet of a part. */
export function columnPart(part: string, field: string, out: string): Promise<RunOutcome> {
  return runToFile([...DECODE_OPTIONS, "-r", part, "-T", "fields", "-E", "separator=/t", "-E", `aggregator=${SEP}`, "-E", "occurrence=a", "-e", "frame.number", "-e", field], out, () => {}, 5 * 60_000);
}

/** Field names that begin with some text, as Wireshark's filter field offers them. */
export async function completeField(start: string): Promise<{ f: string; n: string; t: number }[]> {
  if (!/^[\w.-]{1,80}$/.test(start)) return [];
  const r = await sharkd.use("", (s) => s.call("complete", { field: start })).catch(() => null);
  return (r?.field ?? []).slice(0, 400).map((x: any) => ({ f: x.f, n: x.n ?? "", t: x.t ?? 0 }));
}

function runToFile(args: string[], out: string, onProgress: (row: number) => void, timeout: number, signal?: AbortSignal, stall = 0): Promise<RunOutcome> {
  return new Promise((resolve) => {
    const fd = fs.openSync(out, "w");
    const child = spawn(tool("tshark"), args, { env: engineEnv(), stdio: ["ignore", fd, "pipe"], windowsHide: true });
    fs.closeSync(fd);
    let reason = "", errors = "";
    memory.add(child, (r) => { reason = r; });
    const timer = setTimeout(() => { reason = "took too long"; child.kill("SIGKILL"); }, timeout);
    const abort = () => { reason = "stopped"; child.kill("SIGKILL"); };
    signal?.addEventListener("abort", abort, { once: true });
    let seen = 0, moved = Date.now();
    const poll = setInterval(() => {
      const row = lastRow(out);
      if (row !== seen) { seen = row; moved = Date.now(); }
      else if (stall && Date.now() - moved > (seen ? stall : Math.max(stall, 30_000))) { reason = "got stuck"; child.kill("SIGKILL"); }
      onProgress(row);
    }, 250);
    child.stderr!.setEncoding("utf8").on("data", (t: string) => { errors = (errors + t).slice(-2000); });
    child.on("error", (e) => { reason = e.message; });
    child.on("close", (code) => {
      clearTimeout(timer);
      clearInterval(poll);
      signal?.removeEventListener("abort", abort);
      const rows = lastRow(out);
      onProgress(rows);
      const ok = code === 0 && !reason;
      resolve({ ok, rows, error: ok ? "" : reason || errors.trim().split("\n").pop() || `ended with code ${code}` });
    });
  });
}

/** The packet number on the last complete line of a growing result file. */
function lastRow(file: string): number {
  let fd: number;
  try { fd = fs.openSync(file, "r"); } catch { return 0; }
  try {
    const size = fs.fstatSync(fd).size, n = Math.min(size, 65536);
    const b = Buffer.alloc(n);
    fs.readSync(fd, b, 0, n, size - n);
    const end = b.lastIndexOf(10);
    if (end <= 0) return 0;
    const start = b.lastIndexOf(10, end - 1) + 1;
    return parseInt(b.toString("latin1", start, Math.min(end, start + 12)), 10) || 0;
  } finally { fs.closeSync(fd); }
}

/** Runs jobs with at most `width` at once. Each job learns which lane it runs in. */
export async function inParallel<T, R>(jobs: T[], width: number, run: (job: T, lane: number) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(jobs.length);
  let next = 0;
  await Promise.all(Array.from({ length: Math.min(width, jobs.length) }, async (_, lane) => {
    while (next < jobs.length) { const i = next++; out[i] = await run(jobs[i], lane); }
  }));
  return out;
}

/** Filters that only ask for bytes anywhere in the packet. Null for everything else, which the engine answers. */
export function byteSearch(filter: string): { needle: Buffer; nocase: boolean } | null {
  let m = /^frame contains "((?:[^"\\]|\\["\\])+)"$/.exec(filter);
  if (m) return { needle: Buffer.from(m[1].replace(/\\(["\\])/g, "$1")), nocase: false };
  if ((m = /^frame contains ((?:[0-9a-f]{2}:)+(?:[0-9a-f]{2})?)$/i.exec(filter))) return { needle: Buffer.from(m[1].replace(/:/g, ""), "hex"), nocase: false };
  if ((m = /^frame matches "((?:[^"\\]|\\["\\])+)"$/.exec(filter))) {
    const re = m[1].replace(/\\(["\\])/g, "$1");
    if (/^[\x20-\x7e]+$/.test(re) && /^(?:[^.*+?^${}()|[\]\\]|\\[.*+?^${}()|[\]\\])+$/.test(re)) return { needle: Buffer.from(re.replace(/\\(.)/g, "$1")), nocase: true };
  }
  return null;
}
export function searchParts(files: { key: string; file: string; size: number }[], what: { needle: Buffer; nocase: boolean }, width: number): Promise<Map<string, number[]>> {
  const lanes: (typeof files)[] = Array.from({ length: Math.max(1, Math.min(width, files.length)) }, () => []), load = lanes.map(() => 0), out = new Map<string, number[]>();
  for (const f of [...files].sort((a, b) => b.size - a.size)) { const k = load.indexOf(Math.min(...load)); lanes[k].push(f); load[k] += f.size; }
  return Promise.all(lanes.map((l) => new Promise<void>((ok, bad) => { const w = new Worker(new URL("./search-worker.mjs", import.meta.url), { workerData: { files: l, ...what } }); w.on("message", (r) => out.set(r.key, r.rows)); w.on("error", bad); w.on("exit", (code) => (code ? bad(new Error("The search ended early.")) : ok())); }))).then(() => out);
}

/** The payload of each UDP packet that matches, as [packet, hex]. */
export function udpPayloads(file: string, filter: string): Promise<[number, string][]> {
  return new Promise((resolve, reject) => {
    const child = spawn(tool("tshark"), [...DECODE_OPTIONS, "-r", file, "-Y", filter, "-T", "fields", "-E", "occurrence=l", "-e", "frame.number", "-e", "udp.payload"], { env: engineEnv(), stdio: ["ignore", "pipe", "ignore"], windowsHide: true }), out: Buffer[] = [];
    memory.add(child, () => {});
    const timer = setTimeout(() => child.kill("SIGKILL"), 60_000);
    child.stdout!.on("data", (b: Buffer) => out.push(b));
    child.on("error", reject);
    child.on("close", () => { clearTimeout(timer); resolve(Buffer.concat(out).toString("latin1").split(/\r?\n/).flatMap((l): [number, string][] => { const [n, hex] = l.split("\t"); return hex ? [[Number(n), hex.replace(/:/g, "")]] : []; })); });
  });
}

/** Packets of one part that match a display filter, as positions inside the part. */
export async function filterPart(part: string, filter: string): Promise<{ rows: number[]; error: string }> {
  return new Promise((resolve) => {
    const child = spawn(tool("tshark"), [...DECODE_OPTIONS, "-r", part, "-Y", filter, "-T", "fields", "-e", "frame.number"],
      { env: engineEnv(), stdio: ["ignore", "pipe", "pipe"], windowsHide: true });
    let reason = "", errors = "";
    const chunks: Buffer[] = [];
    memory.add(child, (r) => { reason = r; });
    const timer = setTimeout(() => { reason = "took too long"; child.kill("SIGKILL"); }, 5 * 60_000);
    child.stdout!.on("data", (b: Buffer) => chunks.push(b));
    child.stderr!.setEncoding("utf8").on("data", (t: string) => { errors = (errors + t).slice(-2000); });
    child.on("error", (e) => { reason = e.message; });
    child.on("close", (code) => {
      clearTimeout(timer);
      const text = Buffer.concat(chunks).toString("latin1");
      resolve({ rows: text ? text.trimEnd().split("\n").map((x) => parseInt(x, 10)) : [], error: code === 0 && !reason ? "" : reason || errors.trim() || `ended with code ${code}` });
    });
  });
}

/** Removes a working copy. Another program, a virus scanner for example, can hold it for a moment. That must not stop the work. */
export function discard(file: string) { try { fs.rmSync(file, { recursive: true, force: true, maxRetries: 5, retryDelay: 80 }); } catch { /* it goes with the next cleaning */ } }

// sharkd: packet detail, streams and files, always on a small slice ------------------------------

export class SharkdError extends Error { constructor(message: string, readonly code = 0) { super(message); } }
interface Waiting { resolve: (v: any) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }

class Sharkd {
  private child: ChildProcess;
  private waiting = new Map<number, Waiting>();
  private id = 0;
  private rest: Buffer[] = [];
  private reason = "";
  loaded = "";
  dead = false;
  constructor() {
    this.child = spawn(tool("sharkd"), ["-"], { env: engineEnv(), stdio: ["pipe", "pipe", "ignore"], windowsHide: true });
    memory.add(this.child, (r) => { this.reason = r; });
    this.child.stdin!.on("error", () => {});
    this.child.on("error", (e) => { this.reason = e.message; this.end(); });
    this.child.on("exit", () => this.end());
    this.child.stdout!.on("data", (chunk: Buffer) => {
      let from = 0;
      for (let at = chunk.indexOf(10); at >= 0; at = chunk.indexOf(10, from)) {
        this.rest.push(chunk.subarray(from, at));
        const line = Buffer.concat(this.rest).toString("utf8");
        this.rest = [];
        from = at + 1;
        this.line(line);
      }
      if (from < chunk.length) this.rest.push(chunk.subarray(from));
    });
  }
  private end() {
    this.dead = true;
    for (const w of this.waiting.values()) { clearTimeout(w.timer); w.reject(new SharkdError(`The decoder stopped${this.reason ? `: it ${this.reason}` : " on this data"}.`)); }
    this.waiting.clear();
  }
  private line(text: string) {
    let m: any;
    try { m = JSON.parse(text); } catch { return; }
    const w = this.waiting.get(m.id);
    if (!w) return;
    this.waiting.delete(m.id);
    clearTimeout(w.timer);
    if (m.error) w.reject(new SharkdError(m.error.message, m.error.code)); else w.resolve(m.result);
  }
  call(method: string, params?: object, timeout = 20_000): Promise<any> {
    if (this.dead) return Promise.reject(new SharkdError("The decoder is not running."));
    const id = ++this.id, start = performance.now();
    return new Promise((resolve, reject) => {
      if (process.env.WIRETRAIL_LOG) { const done = resolve; resolve = (v: any) => { const ms = performance.now() - start; if (ms > 1000) console.error(method, JSON.stringify(params).slice(0, 120), Math.round(ms), "ms"); done(v); }; }
      const timer = setTimeout(() => { this.reason = "took too long"; this.child.kill("SIGKILL"); }, timeout);
      this.waiting.set(id, { resolve, reject, timer });
      this.child.stdin!.write(JSON.stringify({ jsonrpc: "2.0", id, method, ...(params ? { params } : {}) }) + "\n");
    });
  }
  kill() { this.child.kill("SIGKILL"); }
  /** Memory in use, in bytes. */
  memory() { if (process.platform !== "win32") return Number(spawnSync("ps", ["-o", "rss=", "-p", String(this.child.pid)], { encoding: "utf8" }).stdout) * 1024 || 0; const r = spawnSync("powershell", ["-NoProfile", "-Command", `(Get-Process -Id ${this.child.pid}).PrivateMemorySize64`], { encoding: "utf8", windowsHide: true }); return Number(r.stdout) || 0; }
  quit() { return new Promise<void>((r) => { if (this.dead) return r(); this.child.once("exit", () => r()); this.child.kill("SIGKILL"); }); }
}

/** A few warm decoders. Each remembers its loaded slice, so the next click on it is instant. */
class SharkdPool {
  private idle: Sharkd[] = [];
  private busy = new Set<Sharkd>();
  private queue: (() => void)[] = [];
  constructor(private size: number) {}
  warm() { while (this.idle.length + this.busy.size < Math.min(2, this.size)) this.idle.push(new Sharkd()); }
  async use<T>(file: string, work: (s: Sharkd) => Promise<T>): Promise<T> {
    while (this.busy.size >= this.size) await new Promise<void>((r) => this.queue.push(r));
    this.idle = this.idle.filter((s) => !s.dead);
    let at = this.idle.findIndex((s) => s.loaded === file);
    if (at < 0) at = 0;
    const s = this.idle.splice(at, 1)[0] ?? new Sharkd();
    this.busy.add(s);
    try {
      if (file && s.loaded !== file) {
        s.loaded = "";
        await s.call("load", { file: file.replace(/\\/g, "/") }, 60_000);
        s.loaded = file;
      }
      return await work(s);
    } finally {
      this.busy.delete(s);
      if (!s.dead) this.idle.push(s);
      this.queue.shift()?.();
      setImmediate(() => this.warm());
    }
  }
  /** Closes decoders that hold a file under this path open, so that it can be deleted. */
  async forget(prefix: string) {
    const holding = this.idle.filter((s) => s.loaded.startsWith(prefix));
    this.idle = this.idle.filter((s) => !s.loaded.startsWith(prefix));
    await Promise.all(holding.map((s) => s.quit()));
  }
  stop() { for (const s of [...this.idle, ...this.busy]) s.kill(); }
}
export const sharkd = new SharkdPool(Math.max(2, Math.min(4, CORES)));

/** Asks the engine whether a display filter is valid. Returns "" or the reason why not. */
const checked = new Map<string, string>();
export async function checkFilter(filter: string): Promise<string> {
  if (!filter.trim()) return "";
  const known = checked.get(filter);
  if (known !== undefined) return known;
  const answer = await sharkd.use("", (s) => s.call("check", { filter })).then(() => "", (e) => {
    if (e instanceof SharkdError && e.code) return e.message.replace(/^Filter invalid - /, "");
    throw e;
  });
  if (checked.size > 5000) checked.clear();
  checked.set(filter, answer);
  return answer;
}

/** Closes everything the engine still runs. */
export function stopEngines() { sharkd.stop(); memory.stop(); }

export function sha256File(file: string, onProgress?: (done: number) => void): Promise<string> {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash("sha256");
    let done = 0;
    fs.createReadStream(file, { highWaterMark: 4 << 20 })
      .on("data", (b) => { hash.update(b); done += b.length; onProgress?.(done); })
      .on("error", reject).on("end", () => resolve(hash.digest("hex")));
  });
}
export const shortName = (p: string) => path.basename(p);
