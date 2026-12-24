// Runs a flow in a thread of its own, so that a slow pattern can be stopped and nothing else waits for it.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
import { parentPort, workerData } from "node:worker_threads";
import { compile } from "./expr.ts";
import { line, Runner, sizeOf, type Ctx, type Ev, type Flow, type Tables } from "./flow.ts";

export interface FlowJob { mode: "preview" | "run"; flow: Flow; kind: string; rows: string; total: number; names: [string, string, string][]; tables: Tables; letters: string[]; route?: string; want?: number; dir?: string }
const job = workerData as FlowJob, { flow } = job;
const names = new Map(job.names.map(([i, ip, n]) => [`${i}|${ip}`, n])), any = new Map(job.names.map(([, ip, n]) => [ip, n]));
let id = 1e9;
const ctx: Ctx = { env: { names: (item, ip) => names.get(`${item}|${ip}`) || any.get(ip) || ip }, tables: job.tables, pipelines: flow.pipelines, nextId: () => id++, depth: 0 };

/** Which packets a record came from, as a display filter. */
const refs = new Map<number, [conv: number | null, packet: number | null]>();
function proof(e: Ev): { filter: string; more: number } {
  const convs = new Set<number>(), nums = new Map<number, Set<number>>(), limit = 400;
  let n = 0, more = 0;
  if (job.kind.startsWith("zeek:")) {        // a line of Zeek stands for the packets of its connection
    const lines = e.src.filter((s) => refs.get(s)?.[0] != null), few = lines.slice(0, limit);
    return { filter: !few.length ? "" : few.length === 1 ? `wr.line == ${few[0]}` : `wr.line in {${few.join(", ")}}`, more: lines.length - few.length };
  }
  for (const s of e.src) {
    const r = refs.get(s);
    if (!r) continue;
    if (n >= limit) { more++; continue; }
    if (r[1] !== null) { const item = Math.floor(r[1] / 4294967296), at = nums.get(item) ?? new Set(); if (!at.size) nums.set(item, at); if (!at.has(r[1] % 4294967296)) { at.add(r[1] % 4294967296); n++; } }
    else if (r[0] !== null && !convs.has(r[0])) { convs.add(r[0]); n++; }
  }
  const parts = [...nums].map(([i, l]) => `(wr.item == "${job.letters[i - 1]}" && frame.number ${l.size === 1 ? `== ${[...l][0]}` : `in {${[...l].sort((a, b) => a - b).join(", ")}}`})`);
  if (convs.size) parts.push(convs.size === 1 ? `wr.conv == ${[...convs][0]}` : `wr.conv in {${[...convs].join(", ")}}`);
  return { filter: parts.length === 1 ? parts[0].replace(/^\((.*)\)$/, "$1") : parts.join(" || "), more };
}

const routes = flow.routes.filter((r) => !r.disabled).map((r) => {
  let on: ReturnType<typeof compile> = () => false, error = "";
  try { on = compile(r.filter?.trim() || "true"); } catch (e) { error = (e as Error).message; }
  const p = flow.pipelines.find((x) => x.id === r.pipeline);
  if (r.pipeline && !p) error ||= "Its pipeline is gone";
  return { r, on, error, runner: new Runner(p?.functions ?? [], ctx, job.mode === "preview" && r.id === job.route), in: 0, bytesIn: 0, out: 0, bytesOut: 0, problems: 0 };
});
let count = 0, bytes = 0, lost = 0, lostBytes = 0, seen = 0;
const input: Ev[] = [];

async function* source() {
  for await (const l of readline.createInterface({ input: fs.createReadStream(job.rows, { highWaterMark: 1 << 20 }), crlfDelay: Infinity })) {
    if (!l) continue;
    const row = JSON.parse(l), { __id, __conv, __pkt, __json, ...rest } = row, f: Record<string, any> = {};
    for (const [k, v] of Object.entries(rest)) if (v !== null) f[k] = v;
    if (typeof __json === "string") Object.assign(f, JSON.parse(__json));
    const key = Number(__id);
    if (job.mode === "preview") refs.set(key, [__conv === null || __conv === undefined ? null : Number(__conv), __pkt === null || __pkt === undefined ? null : Number(__pkt)]);
    yield { id: key, f, src: [key] } as Ev;
  }
}
type R = (typeof routes)[number];
function enter(e: Ev, emit: (x: R, out: Ev[]) => void) {
  let hit = false;
  for (const x of routes) {
    let on = false;
    try { on = !x.error && !!x.on(e.f, ctx.env); } catch { x.problems++; }
    if (!on) continue;
    hit = true;
    x.in++; x.bytesIn += sizeOf(e);
    if (job.mode === "preview" && x.r.id === job.route) input.push(e);
    emit(x, x.runner.push(e));
    if (x.r.final) break;
  }
  if (!hit) { lost++; lostBytes += sizeOf(e); }
}
const summary = () => ({ in: count, bytesIn: bytes, unrouted: lost, unroutedBytes: lostBytes, routes: routes.map((x) => ({ id: x.r.id, error: x.error, problems: x.problems, in: x.in, bytesIn: x.bytesIn, out: x.out, bytesOut: x.bytesOut, steps: x.runner.stats })) });

if (job.mode === "preview") {
  const mine = routes.find((x) => x.r.id === job.route), keep = (x: R, out: Ev[]) => { x.out += out.length; for (const e of out) x.bytesOut += sizeOf(e); };
  for await (const e of source()) { count++; bytes += sizeOf(e); enter(e, keep); if (input.length >= job.want!) break; }
  for (const x of routes) keep(x, x.runner.flush());
  const show = (e: Ev) => ({ id: e.id, f: e.f, n: e.src.length, size: sizeOf(e), ...proof(e) }), cut = 300;
  parentPort!.postMessage({ result: { ...summary(), input: input.slice(0, cut).map(show), trace: (mine?.runner.trace ?? []).map((l) => l.slice(0, cut).map(show)), exits: [...(mine?.runner.exits ?? [])] } });
} else {
  const start = performance.now(), outputs = new Map(flow.outputs.map((o) => [o.id, { o, n: 0, bytes: 0, fd: o.type === "discard" ? -1 : fs.openSync(path.join(job.dir!, `${o.id}.${{ csv: "csv", ndjson: "ndjson", splunk: "splunk.json", elastic: "elastic.ndjson" }[o.type]}`), "w"), held: [] as Ev[] }]));
  const records = fs.createWriteStream(path.join(job.dir!, "records.tmp")), links = fs.createWriteStream(path.join(job.dir!, "links.tmp"));
  const buffers = new Map<number, string[]>();
  let n = 0, last = 0;
  const put = (fd: number, text: string) => { let b = buffers.get(fd); if (!b) buffers.set(fd, (b = [])); b.push(text); if (b.length > 2000) { fs.writeSync(fd, b.join("")); b.length = 0; } };
  const emit = (x: R, out: Ev[]) => {
    for (const e of out) {
      x.out++; x.bytesOut += sizeOf(e);
      const w = outputs.get(x.r.output);
      if (!w) continue;
      w.n++;
      if (w.o.type === "discard") continue;
      n++;
      records.write(JSON.stringify({ n, route: x.r.id, output: w.o.id, json: JSON.stringify(e.f) }) + "\n");
      links.write(e.src.map((s) => `${n},${s}\n`).join(""));
      if (w.o.type === "csv") w.held.push(e); else { const t = line(w.o, e, [], job.kind); w.bytes += Buffer.byteLength(t); put(w.fd, t); }
    }
  };
  for await (const e of source()) {
    count++; bytes += sizeOf(e);
    enter(e, emit);
    if (++seen % 500 === 0 && performance.now() - last > 120) { last = performance.now(); parentPort!.postMessage({ progress: { done: count, out: n } }); if (records.writableNeedDrain) await new Promise((r) => records.once("drain", r)); if (links.writableNeedDrain) await new Promise((r) => links.once("drain", r)); }
  }
  for (const x of routes) emit(x, x.runner.flush());
  for (const w of outputs.values()) {
    if (w.o.type === "csv") { const cols = [...new Set(w.held.flatMap((e) => Object.keys(e.f)))], head = cols.join(",") + "\r\n"; w.bytes += Buffer.byteLength(head); put(w.fd, head); for (const e of w.held) { const t = line(w.o, e, cols, job.kind); w.bytes += Buffer.byteLength(t); put(w.fd, t); } }
    if (w.fd >= 0) { const b = buffers.get(w.fd); if (b?.length) fs.writeSync(w.fd, b.join("")); fs.closeSync(w.fd); }
  }
  await Promise.all([records, links].map((s) => new Promise<void>((ok) => s.end(ok))));
  parentPort!.postMessage({ result: { ...summary(), records: n, outputs: [...outputs.values()].map((w) => ({ id: w.o.id, n: w.n, bytes: w.bytes })), seconds: (performance.now() - start) / 1000 } });
}
