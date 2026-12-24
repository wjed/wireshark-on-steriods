// Where the pipeline meets the case: sources, previews, whole runs, and the way back to the packets.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Worker } from "node:worker_threads";
import { CaseError, type Case, type Role } from "./case.ts";
import { quote } from "./facts.ts";
import { FIELDS } from "./fields.ts";
import { FUNCTIONS } from "./expr.ts";
import { SPECS, type Flow, type Tables } from "./flow.ts";
import type { FlowJob } from "./flow-worker.ts";
import { hasZeek } from "./zeek.ts";

const LIMIT = 1_000_000;
const EXTRA = FIELDS.filter((f) => /^(tcp\.flags|dns\.qry\.name|dns\.flags\.response|dns\.a$|http\.(request|host|user_agent|response|cookie)|urlencoded|tls\.handshake\.(ext|ja4)|ftp\.request|smtp\.req|dhcp\.option\.hostname|sip\.(Method|from|to))/.test(f.field)).map((f) => f.column);

/** What can go into a pipeline right now, with counts. */
export async function sources(c: Case) {
  const n = await c.facts.one<{ p: number; v: number }>(`SELECT (SELECT count(*) FROM packets)::INTEGER p, (SELECT count(*) FROM convs)::INTEGER v`).catch(() => ({ p: 0, v: 0 }));
  const out = [{ kind: "packets", label: "Packets", n: n.p, help: "One record for each packet, with the columns of the packet list" }, { kind: "conversations", label: "Conversations", n: n.v, help: "One record for each conversation, worked out by WIREROOM" }];
  if (await hasZeek(c)) for (const r of await c.facts.rows(`SELECT log, count(*)::INTEGER n FROM zeek GROUP BY 1 ORDER BY log <> 'conn', 2 DESC`)) out.push({ kind: `zeek:${r.log}`, label: `Zeek ${r.log}.log`, n: r.n, help: `Lines that Zeek wrote into ${r.log}.log` });
  return out;
}
export const catalog = () => ({ functions: Object.entries(SPECS).map(([id, s]) => ({ id, label: s.label, group: s.group, help: s.help, fields: s.fields })), expressions: Object.values(FUNCTIONS).map((f) => f[0]) });

async function select(c: Case, flow: Flow) {
  const { kind, filter } = flow.source, letter = (col: string) => `CASE ${col} ${c.items.map((i) => `WHEN ${i.id} THEN ${quote(i.letter)}`).join(" ")} END`;
  const where = (await c.where(filter ?? "")).sql;
  if (kind === "packets") return { sql: `SELECT id __id, conv __conv, id __pkt, round(ts/1e9, 6) _time, ${letter("item")} item, num "no", src, dst, sport, dport, col_protocol proto, len, col_info info, ${EXTRA.join(", ")} FROM packets WHERE ${where}`, order: "_time, __id" };
  const some = filter?.trim() ? `conv IN (SELECT conv FROM packets WHERE ${where})` : "true";
  if (kind === "conversations") return { sql: `SELECT conv __id, conv __conv, NULL::BIGINT __pkt, round(t0/1e9, 6) _time, round((t1-t0)/1e9, 6) duration, ${letter("item")} item, a src, aport sport, b dst, bport dport, proto, app, out_bytes, in_bytes, packets, sni, host, ja4, answered, reset FROM convs WHERE ${some}`, order: "_time, __id" };
  if (kind.startsWith("zeek:")) {
    if (!(await hasZeek(c))) throw new CaseError("Zeek has not run on this case yet. Open the Zeek tab first.");
    return { sql: `SELECT id __id, conv __conv, CASE WHEN num IS NOT NULL AND log <> 'conn' THEN item::BIGINT*4294967296 + num END __pkt, round(ts/1e9, 6) _time, ${letter("item")} item, json __json FROM zeek WHERE log = ${quote(kind.slice(5))} AND ${some}`, order: "_time, __id" };
  }
  throw new CaseError("There is no such source.");
}
const names = async (c: Case) => (await c.facts.rows<{ i: number; ip: string; name: string; mac: string; local: boolean }>(`SELECT item i, ip, name, mac, local FROM hosts`)).map((r) => ({ ...r, letter: c.letterOf(r.i) }));
async function setting(c: Case) {
  const hosts = await names(c), seen = await c.facts.rows<{ ip: string; name: string }>(`SELECT ip, arg_max(name, n) AS name FROM ipnames GROUP BY 1`).catch(() => []);
  const tables: Tables = { "case:devices": { columns: ["item", "ip", "name", "mac", "local"], rows: hosts.map((h) => [h.letter, h.ip, h.name ?? "", h.mac ?? "", h.local ? "yes" : "no"]) }, "case:names": { columns: ["ip", "name"], rows: seen.map((x) => [x.ip, x.name]) } };
  return { tables, names: hosts.filter((h) => h.name).map((h): [string, string, string] => [h.letter, h.ip, h.name]) };
}

function start(c: Case, job: FlowJob, limit: number, onProgress?: (p: any) => void): Promise<any> {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL("./flow-worker.mjs", import.meta.url), { workerData: job, resourceLimits: { maxOldGenerationSizeMb: 4096 } });
    const timer = setTimeout(() => { void w.terminate(); reject(new CaseError(`This took longer than ${limit / 1000} seconds and was stopped. A pattern that tries too many ways to match is the usual reason.`)); }, limit);
    w.on("message", (m) => { if (m.result) { clearTimeout(timer); resolve(m.result); } else onProgress?.(m.progress); });
    w.on("error", (e: any) => { clearTimeout(timer); reject(new CaseError(`The pipeline stopped: ${e.message}`)); });
    w.on("exit", () => { clearTimeout(timer); reject(new CaseError("The pipeline stopped without an answer.")); });
  });
}
/** Checks the shape of a flow that came from the page or a file. */
export function cleanFlow(f: any): Flow {
  const s = (v: any, n = 200) => String(v ?? "").slice(0, n), arr = (v: any, n: number) => (Array.isArray(v) ? v.slice(0, n) : []), id = (v: any) => s(v, 40).replace(/[^\w-]/g, "") || crypto.randomBytes(4).toString("hex");
  if (!f || typeof f !== "object") throw new CaseError("That is not a flow.");
  return {
    id: id(f.id), name: s(f.name, 80) || "Flow", note: s(f.note, 600), source: { kind: s(f.source?.kind, 60) || "packets", filter: s(f.source?.filter, 4000) },
    routes: arr(f.routes, 30).map((r) => ({ id: id(r.id), name: s(r.name, 80), filter: s(r.filter, 4000), pipeline: s(r.pipeline, 40), output: s(r.output, 40), final: r.final !== false, disabled: !!r.disabled })),
    pipelines: arr(f.pipelines, 30).map((p) => ({ id: id(p.id), name: s(p.name, 80) || "Pipeline", functions: arr(p.functions, 60).map((x) => ({ key: id(x.key), id: s(x.id, 40), filter: s(x.filter, 4000), disabled: !!x.disabled, final: !!x.final, description: s(x.description, 300), conf: x.conf && typeof x.conf === "object" ? x.conf : {} })) })),
    outputs: arr(f.outputs, 12).map((o) => ({ id: id(o.id), name: s(o.name, 80) || "Output", type: ["ndjson", "csv", "splunk", "elastic", "discard"].includes(o.type) ? o.type : "ndjson" })),
  };
}

const temp = (c: Case, what: string) => path.join(c.dir, "derived", `${what}-${crypto.randomBytes(5).toString("hex")}.ndjson`);
const copy = (sql: string, file: string) => `COPY (${sql}) TO ${quote(file.replace(/\\/g, "/"))} (FORMAT JSON)`;

export async function preview(c: Case, raw: any, route: string, want: number, mode: string) {
  const flow = cleanFlow(raw), q = await select(c, flow), rows = temp(c, "preview"), t = performance.now();
  const total = (await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM (${q.sql})`)).n, room = 20_000;
  // Spread: every so many records over the whole time. First: the beginning.
  const spread = mode === "spread" && total > want;
  try {
    await c.facts.run(copy(spread ? `SELECT * EXCLUDE (__k) FROM (SELECT *, row_number() OVER (ORDER BY ${q.order}) - 1 __k FROM (${q.sql})) WHERE __k % ${Math.max(1, Math.floor(total / Math.min(room, want * 20)))} = 0 ORDER BY ${q.order}` : `SELECT * FROM (${q.sql}) ORDER BY ${q.order} LIMIT ${room}`, rows));
    const r = await start(c, { mode: "preview", flow, kind: flow.source.kind, rows, total, letters: c.items.map((i) => i.letter), route, want: Math.max(1, Math.min(1000, want)), ...(await setting(c)) }, 10_000);
    return { ...r, total, ms: Math.round(performance.now() - t) };
  } finally { fs.rmSync(rows, { force: true }); }
}

let running = false;
export async function runFlow(c: Case, raw: any, role: Role) {
  const flow = cleanFlow(raw), q = await select(c, flow);
  if (running) throw new CaseError("Another flow is running. Wait until it has finished.", 409);
  if (!flow.routes.some((r) => !r.disabled)) throw new CaseError("This flow has no route, so nothing would go anywhere.");
  const total = (await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM (${q.sql})`)).n;
  if (!total) throw new CaseError("This source has no records.");
  if (total > LIMIT) throw new CaseError(`That is ${total.toLocaleString("en-US")} records. A run takes at most ${LIMIT.toLocaleString("en-US")}. Give the source a filter.`);
  const id = new Date().toISOString().replace(/[:.TZ-]/g, "").slice(0, 17), dir = path.join(c.dir, "derived", "flows", id), rows = path.join(dir, "source.tmp"), t = performance.now();
  running = true;
  try {
    fs.mkdirSync(dir, { recursive: true });
    await c.facts.run(copy(`SELECT * FROM (${q.sql}) ORDER BY ${q.order}`, rows));
    const r = await start(c, { mode: "run", flow, kind: flow.source.kind, rows, total, letters: c.items.map((i) => i.letter), dir, ...(await setting(c)) }, 10 * 60_000, (p) => c.emit("event", { type: "flow", ...p, total }));
    const f = (n: string) => quote(path.join(dir, n).replace(/\\/g, "/"));
    if (r.records) {
      await c.facts.run(`INSERT INTO flow_out SELECT ${quote(id)}, ${quote(flow.source.kind)}, n, route, output, json FROM read_json(${f("records.tmp")}, format='newline_delimited', maximum_object_size=67108864, columns={'n':'INTEGER','route':'VARCHAR','output':'VARCHAR','json':'VARCHAR'})`);
      await c.facts.run(`INSERT INTO flow_ref SELECT ${quote(id)}, n, src FROM read_csv(${f("links.tmp")}, header=false, auto_detect=false, columns={'n':'INTEGER','src':'BIGINT'})`);
    }
    for (const x of ["source.tmp", "records.tmp", "links.tmp"]) fs.rmSync(path.join(dir, x), { force: true });
    const run = { id, flow, at: new Date().toISOString(), role, person: c.custody.person, total, ...r, wall: (performance.now() - t) / 1000, files: r.outputs.filter((o: any) => flow.outputs.find((x) => x.id === o.id)!.type !== "discard").map((o: any) => { const name = fs.readdirSync(dir).find((n) => n.startsWith(`${o.id}.`))!; return { output: o.id, name, sha256: crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, name))).digest("hex") }; }) };
    c.put("flowrun", id, run);
    // The last five runs stay. Older ones can be made again from the saved flow.
    const all = c.all("flowrun").sort((a, b) => (a.id < b.id ? 1 : -1));
    for (const old of all.slice(5)) { c.remove("flowrun", old.id); for (const tb of ["flow_out", "flow_ref"]) await c.facts.run(`DELETE FROM ${tb} WHERE run=${quote(old.id)}`); fs.rmSync(path.join(c.dir, "derived", "flows", old.id), { recursive: true, force: true }); }
    c.custody.add(role, "Pipeline run", "", { flow: flow.name, source: flow.source.kind, filter: flow.source.filter, recordsIn: r.in, recordsOut: r.records, files: run.files.map((x: any) => ({ name: x.name, sha256: x.sha256 })) });
    return run;
  } catch (e) { fs.rmSync(dir, { recursive: true, force: true }); throw e; } finally { running = false; }
}
export async function runRecords(c: Case, id: string, output: string, offset: number, limit: number) {
  const run = c.get("flowrun", id);
  if (!run) throw new CaseError("That run is gone.", 404);
  const w = `run=${quote(id)}${output ? ` AND output=${quote(output)}` : ""}`, n = (await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM flow_out WHERE ${w}`)).n;
  const rows = await c.facts.rows(`SELECT n, route, output, json, (SELECT count(*)::INTEGER FROM flow_ref r WHERE r.run=o.run AND r.n=o.n) from_ FROM flow_out o WHERE ${w} ORDER BY n LIMIT ${limit} OFFSET ${offset}`);
  return { total: n, rows: rows.map((r) => ({ n: r.n, route: r.route, output: r.output, from: r.from_, f: JSON.parse(r.json), filter: `wr.out == "${id}/${r.n}"` })) };
}
/** The file one destination received. */
export function runFile(c: Case, id: string, output: string) {
  const f = c.get("flowrun", id)?.files.find((x: any) => x.output === output);
  if (!f) throw new CaseError("There is no such file.", 404);
  return { path: path.join(c.dir, "derived", "flows", path.basename(id), path.basename(f.name)), name: f.name };
}
