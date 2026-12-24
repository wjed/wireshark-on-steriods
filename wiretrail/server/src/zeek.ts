// Runs the real Zeek on the parts behind the authority lock, and ties each log line to its packets.
// Without Zeek on this PC nothing here pretends to be it.
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { hostNames } from "./analysis.ts";
import { CaseError, type Case, type Role } from "./case.ts";
import { CORES, ROOT } from "./config.ts";
import { discard, inParallel } from "./engine.ts";
import { quote } from "./facts.ts";

const exe = process.platform === "win32" ? "zeek.exe" : "zeek";
/** Where Zeek was installed: WIRETRAIL_ZEEK, or a folder "zeek" beside the source tree. */
const HOME = [process.env.WIRETRAIL_ZEEK, path.join(ROOT, "zeek-engine"), path.join(ROOT, "..", "..", "zeek"), "/opt/zeek", "/usr/local/zeek", "/opt/homebrew", "/usr/local", "/usr"].find((d) => d && fs.existsSync(path.join(d, "bin", exe))) ?? "";
const SCRIPT = path.join(ROOT, "zeek", "wiretrail.zeek");
// Zeek asks name servers when a script holds a host name. Never here: Wiretrail sends nothing anywhere.
const env = () => ({ ...process.env, TZ: "UTC", ZEEK_DNS_FAKE: "1", ZEEKPATH: [".", "share/zeek", "share/zeek/policy", "share/zeek/site", "share/zeek/builtin-plugins"].map((x) => (x === "." ? x : path.join(HOME, x))).join(path.delimiter) });
let version = "";
export function zeekVersion() {
  if (!HOME) return "";
  version ||= /version ([\w.+-]+)/.exec(spawnSync(path.join(HOME, "bin", exe), ["--version"], { env: env(), encoding: "utf8", windowsHide: true, timeout: 20_000 }).stdout ?? "")?.[1] ?? "";
  return version;
}

export interface ZeekRun { at: string; version: string; script: string; seconds: number; packets: number; bytes: number; lines: number; logBytes: number; tied: number; tieable: number; logs: { log: string; n: number; bytes: number }[]; notes: string[] }
export const zeekRun = (c: Case) => c.get<ZeekRun>("meta", "zeek");
export const hasZeek = async (c: Case) => !!zeekRun(c);
export const zeekStatus = (c: Case) => ({ installed: !!zeekVersion(), version: zeekVersion(), run: zeekRun(c), working: busy.get(c.info.id) ?? null });

interface Busy { done: number; total: number; lines: number; packets: number; logs: Record<string, number>; phase: string }
const busy = new Map<string, Busy>();

export function startZeek(c: Case, role: Role) {
  if (!zeekVersion()) throw new CaseError("Zeek is not on this PC. The README says how to add it.");
  if (busy.has(c.info.id)) throw new CaseError("Zeek is already running on this case.", 409);
  if (c.phase !== "idle") throw new CaseError("Evidence is being processed. Try again when it has finished.", 409);
  busy.set(c.info.id, { done: 0, total: 0, lines: 0, packets: 0, logs: {}, phase: "zeek" });
  const work = run(c, role).catch((e) => { c.emit("event", { type: "zeek", failed: (e as Error).message }); throw e; }).finally(() => { busy.delete(c.info.id); c.changed("zeek"); });
  work.catch((e) => console.error(e));
  return work;
}

function one(part: string, dir: string): Promise<string> {
  fs.mkdirSync(dir, { recursive: true });
  return new Promise((resolve) => {
    const p = spawn(path.join(HOME, "bin", exe), ["-C", "-r", part, SCRIPT], { cwd: dir, env: env(), stdio: ["ignore", "ignore", "pipe"], windowsHide: true });
    try { if (p.pid) os.setPriority(p.pid, os.constants.priority.PRIORITY_BELOW_NORMAL); } catch { /* it already ended */ }
    let err = "", why = "";
    const timer = setTimeout(() => { why = "took too long"; p.kill(); }, 10 * 60_000);
    p.stderr!.setEncoding("utf8").on("data", (t: string) => { err = (err + t).slice(-3000); });
    p.on("error", (e) => { why = e.message; });
    p.on("close", (code) => { clearTimeout(timer); resolve(code === 0 && !why ? "" : why || err.trim().split("\n").filter((l) => !/^\s*$/.test(l)).pop() || `ended with code ${code}`); });
  });
}

const tsv = (v: unknown) => (v === null || v === undefined ? "" : String(v).replace(/[\t\r\n]/g, " "));
async function run(c: Case, role: Role) {
  const b = busy.get(c.info.id)!, start = performance.now(), base = path.join(c.dir, "derived", `zeek-${crypto.randomBytes(4).toString("hex")}`), push = () => c.emit("event", { type: "zeek", ...b });
  fs.mkdirSync(base, { recursive: true });
  const jobs = c.items.filter((i) => i.split).flatMap((i) => i.split!.parts.filter((p) => p.packets).map((p) => ({ i, p }))).sort((x, y) => y.p.packets - x.p.packets);
  b.total = jobs.length;
  push();
  const notes: string[] = [], file = path.join(base, "lines.tsv"), out = fs.createWriteStream(file), sizes = new Map<string, { n: number; bytes: number }>();
  let id = 0;
  await inParallel(jobs, CORES, async ({ i, p }) => {
    const dir = path.join(base, `${i.id}-${p.file.replace(/\D+/g, "")}`), problem = await one(path.join(c.partDir(i), p.file), dir);
    if (problem) notes.push(`Item ${i.letter}, ${p.file}: ${problem}`);
    for (const f of fs.readdirSync(dir).filter((x) => x.endsWith(".log"))) {
      const log = f.slice(0, -4);
      if (["packet_filter", "loaded_scripts", "stats", "capture_loss", "reporter", "telemetry"].includes(log)) { if (log === "reporter") for (const l of fs.readFileSync(path.join(dir, f), "utf8").split("\n").slice(0, 3)) if (l) notes.push(`Item ${i.letter}: ${JSON.parse(l).message ?? l}`); continue; }
      const s = sizes.get(log) ?? { n: 0, bytes: 0 };
      sizes.set(log, s);
      for await (const l of readline.createInterface({ input: fs.createReadStream(path.join(dir, f)), crlfDelay: Infinity })) {
        if (!l) continue;
        const r = JSON.parse(l), uid = r.uid ?? r.conn_uids?.[0] ?? r.uids?.[0];
        s.n++; s.bytes += Buffer.byteLength(l) + 1; b.lines++;
        b.logs[log] = s.n;
        if (!out.write([++id, i.id, Number(p.file.replace(/\D+/g, "")), log, Math.round(Number(r.ts) * 1e6) * 1000 || "", tsv(uid), tsv(r["id.orig_h"]), tsv(r["id.orig_p"]), tsv(r["id.resp_h"]), tsv(r["id.resp_p"]), tsv(r.proto), l.replace(/\t/g, " ")].join("\t") + "\n")) await new Promise((ok) => out.once("drain", ok));
      }
    }
    discard(dir);
    b.done++; b.packets += p.packets;
    push();
  });
  await new Promise<void>((ok) => out.end(ok));
  if (!id && notes.length) throw new CaseError(`Zeek wrote nothing. ${notes[0]}`);
  b.phase = "tie"; push();
  const f = c.facts, types = { id: "BIGINT", item: "INTEGER", part: "SMALLINT", log: "VARCHAR", ts: "BIGINT", uid: "VARCHAR", oh: "VARCHAR", op: "INTEGER", rh: "VARCHAR", rp: "INTEGER", proto: "VARCHAR", json: "VARCHAR" };
  await f.run(`CREATE OR REPLACE TABLE zl AS SELECT * FROM read_csv(${quote(file.replace(/\\/g, "/"))}, header=false, auto_detect=false, delim='\t', quote='', escape='', nullstr='', strict_mode=false, max_line_size=33554432, columns={${Object.entries(types).map(([k, t]) => `'${k}':'${t}'`).join(",")}})`);
  discard(base);
  // A connection in Zeek is a conversation here when addresses, ports and protocol agree and the time falls inside.
  // Several of them can share one conversation. Then each reaches to the beginning of the next. Zeek's duration
  // cannot be used for that: it leaves out the last acknowledgment, although that packet is counted.
  // Every part was read alone, so Zeek's uid only counts together with item and part.
  await f.run(`CREATE OR REPLACE TABLE zc AS SELECT item, part, uid, conv, w0, CASE WHEN stream THEN COALESCE(lead(w0) OVER (PARTITION BY conv ORDER BY w0) - 1, 9223372036854775807) ELSE w1 END w1 FROM (SELECT item, part, uid, arg_max(conv, t0) conv, min(w0) w0, max(w1) w1, bool_or(z_proto IN ('tcp','udp')) stream FROM (
      SELECT z.item, z.part, z.uid, z.proto z_proto, c.conv, c.t0, z.ts - 3000 w0, z.ts + CAST(round(COALESCE(TRY_CAST(regexp_extract(z.json, '"duration":([0-9.eE+-]+)', 1) AS DOUBLE), 0) * 1e6) AS BIGINT) * 1000 + 3000 w1 FROM zl z JOIN convs c ON c.item=z.item AND z.ts BETWEEN c.t0-1000 AND c.t1+1000 AND ((c.a=z.oh AND c.b=z.rh) OR (c.a=z.rh AND c.b=z.oh))
        AND (z.proto NOT IN ('tcp','udp') OR (c.proto=z.proto AND ((c.a=z.oh AND c.aport=z.op AND c.bport=z.rp) OR (c.a=z.rh AND c.aport=z.rp AND c.bport=z.op))))
      WHERE z.log='conn') GROUP BY 1,2,3)`);
  await f.run(`CREATE OR REPLACE TABLE zk AS SELECT z.id, z.item, z.part, z.log, z.ts, z.uid, zc.conv, zc.w0, zc.w1, z.json FROM zl z LEFT JOIN zc USING (item, part, uid)`);
  // Zeek stamps a line with the time of the packet that caused it. That names the packet.
  await f.run(`DELETE FROM zeek`);
  await f.run(`INSERT INTO zeek SELECT z.id, z.item, z.part, z.log, z.ts, z.uid, z.conv, n.num, z.w0, z.w1, z.json FROM zk z LEFT JOIN (SELECT z.id, min(p.num) num FROM zk z JOIN packets p ON p.conv=z.conv AND p.ts//1000 = z.ts//1000 GROUP BY 1) n USING (id) ORDER BY z.log, z.ts, z.id`);
  for (const t of ["zl", "zc", "zk"]) await f.run(`DROP TABLE ${t}`);
  const tied = await f.one<{ a: number; b: number }>(`SELECT count(*) FILTER (uid IS NOT NULL)::INTEGER a, count(*) FILTER (conv IS NOT NULL)::INTEGER b FROM zeek`);
  const result: ZeekRun = { at: new Date().toISOString(), version: zeekVersion(), script: crypto.createHash("sha256").update(fs.readFileSync(SCRIPT)).digest("hex"), seconds: (performance.now() - start) / 1000, packets: b.packets, bytes: (await f.one<{ b: number }>(`SELECT sum(len)::BIGINT b FROM packets`)).b, lines: id, logBytes: [...sizes.values()].reduce((a, s) => a + s.bytes, 0), tieable: tied.a, tied: tied.b, logs: [...sizes].map(([log, s]) => ({ log, ...s })).sort((x, y) => Number(y.log === "conn") - Number(x.log === "conn") || y.n - x.n), notes: notes.slice(0, 20) };
  c.put("meta", "zeek", result);
  c.custody.add(role, "Zeek run on the released packets", "", { version: result.version, packets: result.packets, lines: result.lines, logs: Object.fromEntries(result.logs.map((l) => [l.log, l.n])) });
  c.emit("event", { type: "zeek", finished: true });
  return result;
}

export async function zeekLines(c: Case, log: string, filter: string, search: string, offset: number, limit: number, conv = 0) {
  if (!zeekRun(c)) throw new CaseError("Zeek has not run on this case yet.");
  const w = [log ? `log=${quote(log)}` : "true"], t = performance.now();
  if (conv) w.push(`conv=${conv}`);
  if (filter) w.push(`conv IN (SELECT conv FROM packets WHERE ${(await c.where(filter)).sql})`);
  if (search) w.push(`contains(lower(json), ${quote(search.toLowerCase())})`);
  const where = w.join(" AND "), [n, rows] = await Promise.all([c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM zeek WHERE ${where}`), c.facts.rows(`SELECT id, item, log, conv, num, json FROM zeek WHERE ${where} ORDER BY ts, id LIMIT ${limit} OFFSET ${offset}`)]);
  return { total: n.n, ms: Math.round(performance.now() - t), rows: rows.map((r) => ({ id: r.id, item: c.letterOf(r.item), log: r.log, conv: r.conv, num: r.num, f: JSON.parse(r.json), size: Buffer.byteLength(r.json) })) };
}

/** Where a value in a log line can be seen in the packets. Only fields whose origin is certain are listed. */
const FROM: Record<string, Record<string, [string, string]>> = {
  "*": { ts: ["Time of the packet that made Zeek write this line", ""], uid: ["Zeek's own name for this connection. It links the logs.", ""], "id.orig_h": ["Sender of the first packet", "ip.src"], "id.orig_p": ["Port of the sender", "tcp.srcport"], "id.resp_h": ["Receiver of the first packet", "ip.dst"], "id.resp_p": ["Port of the receiver", "tcp.dstport"] },
  conn: { proto: ["Protocol number in the IP header", "ip.proto"], service: ["Recognized from the content, not from the port", ""], duration: ["From the first packet to the last one that did more than acknowledge", ""], orig_bytes: ["Data sent by the side that began, from TCP sequence numbers or UDP lengths", "tcp.len"], resp_bytes: ["Data sent by the other side", "tcp.len"], conn_state: ["SF: opened and closed normally. S0: no answer. REJ: refused. RSTO, RSTR: reset by one side. OTH: no beginning seen", "tcp.flags"], history: ["One letter per kind of event: S SYN, H SYN+ACK, A ACK, D data, F FIN, R reset. Capital: the side that began", "tcp.flags"], orig_pkts: ["Packets from the side that began", ""], resp_pkts: ["Packets from the other side", ""], orig_ip_bytes: ["Total length fields of their IP headers added up", "ip.len"], resp_ip_bytes: ["Total length fields of their IP headers added up", "ip.len"], missed_bytes: ["Bytes missing in the capture, from gaps in the sequence numbers", "tcp.seq"], community_id: ["A hash of addresses, ports and protocol that other tools can work out too", ""], orig_l2_addr: ["Hardware address of the sender", "eth.src"], resp_l2_addr: ["Hardware address of the receiver", "eth.dst"] },
  dns: { trans_id: ["Transaction number of question and answer", "dns.id"], query: ["The name that was asked for", "dns.qry.name"], qtype_name: ["Kind of record asked for", "dns.qry.type"], rcode_name: ["Result in the answer", "dns.flags.rcode"], answers: ["Records in the answer", "dns.resp.name"], rtt: ["Answer minus question", "dns.time"], TTLs: ["How long the answer may be kept", "dns.resp.ttl"] },
  http: { method: ["Method of the request", "http.request.method"], host: ["Host header", "http.host"], uri: ["Address asked for", "http.request.uri"], user_agent: ["User-Agent header", "http.user_agent"], status_code: ["Status of the answer", "http.response.code"], status_msg: ["Words of the answer", "http.response.phrase"], response_body_len: ["Length of the content that came back", "http.content_length"], request_body_len: ["Length of the content sent", "http.content_length"], referrer: ["Referer header", "http.referer"], resp_mime_types: ["Recognized from the first bytes of the content", ""], version: ["HTTP version", "http.request.version"] },
  ssl: { server_name: ["Name in the ClientHello", "tls.handshake.extensions_server_name"], version: ["Version both sides agreed on", "tls.handshake.version"], cipher: ["Cipher the server chose", "tls.handshake.ciphersuite"], curve: ["Key exchange group", "tls.handshake.extensions_key_share_group"], resumed: ["An earlier session was taken up again", ""], established: ["The handshake finished", ""] },
  files: { mime_type: ["Recognized from the first bytes", ""], md5: ["Hash of the content", ""], sha1: ["Hash of the content", ""], sha256: [`Hash of the content. The same as ${APP}'s if both saw the whole file`, ""], seen_bytes: ["Bytes of the file in the capture", ""], source: ["Protocol that carried the file", ""] },
  ftp: { user: ["Login name", "ftp.request.arg"], command: ["Command", "ftp.request.command"], arg: ["What the command was about", "ftp.request.arg"], reply_code: ["Answer of the server", "ftp.response.code"] },
  smtp: { mailfrom: ["Sender on the envelope", "smtp.req.parameter"], rcptto: ["Receivers on the envelope", "smtp.req.parameter"], subject: ["Subject line", "imf.subject"], from: ["From line", "imf.from"], to: ["To line", "imf.to"] },
  dhcp: { mac: ["Hardware address of the device", "dhcp.hw.mac_addr"], host_name: ["Name the device gave", "dhcp.option.hostname"], assigned_addr: ["Address it was given", "dhcp.ip.your"] },
};

/** One line, field by field: where it comes from, and Wiretrail's own count where there is one. */
export async function zeekLine(c: Case, id: number) {
  const r = await c.facts.one(`SELECT id, item, part::INTEGER part, log, ts::VARCHAR ts, uid, conv, num, w0::VARCHAR w0, w1::VARCHAR w1, json FROM zeek WHERE id=${id}`);
  if (!r) throw new CaseError("There is no such line.", 404);
  const f = JSON.parse(r.json), letter = c.letterOf(r.item), names = await hostNames(c), udp = f.proto === "udp" || r.log === "dns" || r.log === "dhcp";
  const own: Record<string, any> = {};
  let packets: any = null;
  if (r.conv !== null) {
    packets = await c.facts.one(`SELECT count(*)::INTEGER n, sum(len)::BIGINT bytes, (min(ts)/1e6)::DOUBLE t0, (max(ts)/1e6)::DOUBLE t1 FROM packets WHERE conv=${r.conv} AND ts BETWEEN ${r.w0} AND ${r.w1}`);
    if (r.log === "conn") {
      // The same packets, counted by the other engine.
      const s = await c.facts.one(`SELECT count(*) FILTER (src=${quote(f["id.orig_h"])})::INTEGER a, count(*) FILTER (src<>${quote(f["id.orig_h"])})::INTEGER b, sum(tcp_len) FILTER (src=${quote(f["id.orig_h"])} AND tcp_analysis_retransmission IS NULL)::BIGINT x, sum(tcp_len) FILTER (src<>${quote(f["id.orig_h"])} AND tcp_analysis_retransmission IS NULL)::BIGINT y  FROM packets WHERE conv=${r.conv} AND ts BETWEEN ${r.w0} AND ${r.w1}`);
      own.orig_pkts = s.a; own.resp_pkts = s.b;
      if (f.proto === "tcp") { own.orig_bytes = s.x ?? 0; own.resp_bytes = s.y ?? 0; }
    }
  }
  const agree = (k: string) => (k in own ? { value: own[k], same: own[k] === (f[k] ?? 0) } : null);
  const others = r.uid ? await c.facts.rows(`SELECT id, log FROM zeek WHERE item=${r.item} AND part=${r.part} AND uid=${quote(r.uid)} AND id<>${id} ORDER BY ts, id LIMIT 60`) : [];
  return {
    id, filter: r.conv !== null ? `wr.line == ${id}` : "", item: letter, log: r.log, conv: r.conv, num: r.num, json: r.json, size: Buffer.byteLength(r.json), packets, others,
    client: f["id.orig_h"] ? names(r.item, f["id.orig_h"]) : "", server: f["id.resp_h"] ? names(r.item, f["id.resp_h"]) : "",
    fields: Object.entries(f).map(([k, v]) => { const m = FROM[r.log]?.[k] ?? FROM["*"][k], field = m?.[1] && udp ? m[1].replace("tcp.srcport", "udp.srcport").replace("tcp.dstport", "udp.dstport").replace("tcp.len", "udp.length") : m?.[1] ?? ""; return { key: k, value: v, what: m?.[0] ?? "", field, own: agree(k) }; }),
  };
}

/** One conversation through every stage: bytes, packets, log lines. The pipeline's part is asked for separately. */
export async function trace(c: Case, conv: number) {
  const v = await c.facts.one(`SELECT conv, item, a, b, aport, bport, proto, app, packets, bytes, (t0/1e6)::DOUBLE t0, (t1/1e6)::DOUBLE t1, sni, host FROM convs WHERE conv=${conv}`);
  if (!v) throw new CaseError("There is no such conversation.", 404);
  const names = await hostNames(c), rows = await c.facts.rows(`SELECT num, (ts/1e6)::DOUBLE t, src, dst, len, caplen, col_protocol proto, col_info info, color_rule rule, flag::INTEGER flag FROM packets WHERE conv=${conv} ORDER BY ts, id LIMIT 60`);
  const lines = zeekRun(c) ? (await zeekLines(c, "", "", "", 0, 60, conv)) : null;
  return { conv, item: c.letterOf(v.item), a: v.a, b: v.b, an: names(v.item, v.a), bn: names(v.item, v.b), aport: v.aport, bport: v.bport, proto: v.proto, app: v.app, packets: v.packets, bytes: v.bytes, t0: v.t0, t1: v.t1, name: v.sni ?? v.host ?? "", rows, lines, filter: `wr.conv == ${conv}` };
}
