// Works out who was there, what moved, and what is worth a look. Runs when processing ends.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Case } from "./case.ts";
import { findTalks, type Talk } from "./actions.ts";
import { detect, type Alert } from "./detect.ts";
import { discard, inParallel, sharkd } from "./engine.ts";
import { quote } from "./facts.ts";
import { matchDevices, type Match } from "./match.ts";
import { matchCaptures, type Merge } from "./merge.ts";
import { cut, type PacketRef } from "./slices.ts";
import { findLinks, type Links } from "./links.ts";
import { tellStory, type StoryEvent } from "./story.ts";

/** A statement's source: a filter that anyone can rerun, and what it returned at the time. */
export interface Proof { filter: string; count: number; digest: string; first: { item: string; num: number } | null }
export interface FileFact {
  id: string; item: string; conv: number; num: number; name: string; size: number; sha256: string; type: string; via: string; host: string; uri: string;
  from: string; to: string; ts: string; inside: string; program: boolean; filter: string; /** Programs named in an archive's table of contents. */ holds?: string[];
}
export interface CallFact { id: string; item: string; from: string; to: string; ts: string; seconds: number; answered: boolean; /** The recording ends, or loses the call, before it shows whether anybody answered. */ unclear?: boolean; audio: string; streams: number; filter: string; caller: string; callId: string; end: string }
export interface AccountFact { item: string; service: string; user: string; host: string; client: string; num: number; ts: string; clear: boolean; secretLength: number; filter: string; /** For accounts named in a cookie: the browser that sent it, and when it did so last. */ agent?: string; until?: string; /** How often it was used from this client, if one entry stands for many requests. */ n?: number }
export interface Analysis {
  version: number; at: string; files: FileFact[]; calls: CallFact[]; accounts: AccountFact[]; alerts: Alert[]; matches: Match[]; links: Links; /** Missing in cases that were analyzed before captures could be compared. */ merge?: Merge; /** Missing in cases that were analyzed before chats could be read. */ talks?: Talk[]; story: StoryEvent[]; notes: string[]; seconds: Record<string, number>;
}

export async function prove(c: Case, filter: string): Promise<Proof> {
  const { sql } = await c.where(filter);
  const r = await c.facts.one<{ n: number; d: string | null; f: number | null }>(`SELECT count(*)::INTEGER n, sha256(string_agg(id::VARCHAR, ',' ORDER BY id)) d, min(id) f FROM packets WHERE ${sql}`);
  return { filter, count: r.n, digest: r.d ?? "", first: r.f === null ? null : c.describeId(r.f) };
}

/** A filter for one conversation that stays right when conversation numbers change. */
export function convFilter(letter: string, v: { a: string; b: string; aport: number | null; bport: number | null; proto: string; first_num: number; last_num: number }) {
  const ip = v.a.includes(":") ? "ipv6" : "ip";
  const ports = v.aport === null ? "" : v.aport === v.bport ? ` && ${v.proto}.port == ${v.aport}` : ` && ${v.proto}.port == ${v.aport} && ${v.proto}.port == ${v.bport}`;
  return `wr.item == "${letter}" && ${ip}.addr == ${v.a} && ${ip}.addr == ${v.b}${ports} && frame.number >= ${v.first_num} && frame.number <= ${v.last_num}`;
}

const PRIVATE = `(starts_with(x,'10.') OR starts_with(x,'192.168.') OR regexp_matches(x,'^172\\.(1[6-9]|2[0-9]|3[01])\\.') OR starts_with(x,'127.') OR starts_with(x,'169.254.') OR regexp_matches(x,'^::1$') OR starts_with(x,'fe80:') OR starts_with(x,'fd') OR starts_with(x,'fc'))`;
export const isPrivate = (column: string) => PRIVATE.replaceAll("(x,", `(${column},`);

async function tables(c: Case) {
  const run = (s: string) => c.facts.run(s);
  await run(`CREATE OR REPLACE TABLE convs AS WITH g AS (
    SELECT conv, min(item) item, min(ts) t0, max(ts) t1, count(*)::INTEGER packets, sum(len)::BIGINT bytes, min(num) first_num, max(num) last_num, max(flag)::INTEGER flag,
      CASE WHEN max(tcp_stream) IS NOT NULL THEN 'tcp' WHEN max(udp_stream) IS NOT NULL THEN 'udp' ELSE lower(min(col_protocol)) END proto,
      arg_min(src, id) s0, arg_min(dst, id) d0, arg_min(sport, id) sp0, arg_min(dport, id) dp0, arg_min(tcp_flags, id) f0,
      max(tls_handshake_extensions_server_name) sni, max(tls_handshake_ja4) ja4, max(http_host) host, mode(col_protocol) FILTER (col_protocol NOT IN ('TCP','UDP')) app,
      bool_or((tcp_flags & 18) = 18) answered, bool_or((tcp_flags & 4) = 4) reset
    FROM packets GROUP BY conv),
    o AS (SELECT *, (proto='tcp' AND (COALESCE(f0,0) & 18) = 18) OR (proto<>'tcp' AND sp0 IS NOT NULL AND sp0 < 1024 AND dp0 >= 1024) AS flip FROM g)
    SELECT conv, item, proto, CASE WHEN flip THEN d0 ELSE s0 END a, CASE WHEN flip THEN s0 ELSE d0 END b, CASE WHEN flip THEN dp0 ELSE sp0 END aport, CASE WHEN flip THEN sp0 ELSE dp0 END bport,
      t0, t1, packets, bytes, first_num, last_num, flag, sni, ja4, host, COALESCE(app, upper(proto)) app, answered, reset, 0::BIGINT out_bytes, 0::BIGINT in_bytes FROM o`);
  await run(`CREATE OR REPLACE TABLE flow AS SELECT p.conv, sum(CASE WHEN p.src=v.a THEN COALESCE(p.tcp_len, p.udp_length-8, 0) ELSE 0 END)::BIGINT o,
      sum(CASE WHEN p.src<>v.a THEN COALESCE(p.tcp_len, p.udp_length-8, 0) ELSE 0 END)::BIGINT i FROM packets p JOIN convs v USING (conv) GROUP BY 1`);
  await run(`UPDATE convs SET out_bytes=flow.o, in_bytes=flow.i FROM flow WHERE flow.conv=convs.conv`);
  await run(`DROP TABLE flow`);
  // In one pass the decoder labels the first packets of a TLS 1.3 session "TLSv1.2". Use the version the session agreed on.
  await run(`UPDATE packets SET col_protocol = v.app FROM convs v WHERE v.conv=packets.conv AND starts_with(packets.col_protocol,'TLSv') AND starts_with(v.app,'TLSv') AND packets.col_protocol <> v.app`);
  // Which names each address goes by, and where that was seen.
  await run(`CREATE OR REPLACE TABLE ipnames AS
    SELECT item, dns_a ip, dns_qry_name AS name, 'DNS answer' how, min(num) num, count(*)::INTEGER n FROM packets WHERE dns_a IS NOT NULL AND dns_flags_response=1 GROUP BY 1,2,3
    UNION ALL SELECT item, dst, CASE WHEN NOT starts_with(http_host, '[') THEN split_part(http_host, ':', 1) END, 'web request', min(num), count(*)::INTEGER FROM packets WHERE http_host IS NOT NULL GROUP BY 1,2,3
    UNION ALL SELECT item, dst, name, 'TLS handshake', min(num), count(*)::INTEGER FROM (SELECT item, dst, num, unnest(string_split(tls_handshake_extensions_server_name, chr(31))) AS name FROM packets WHERE tls_handshake_extensions_server_name IS NOT NULL) GROUP BY 1,2,3`);
  await run(`DELETE FROM ipnames WHERE name IS NULL OR name = ''`);
  // A hardware address that speaks for many network addresses is a router, not a device. In a small capture two are enough, if one of them is public.
  await run(`CREATE OR REPLACE TABLE macs AS SELECT item, eth_src mac, count(DISTINCT src)::INTEGER addresses, (count(DISTINCT src) > 4 OR (count(DISTINCT src) > 1 AND bool_or((src LIKE '%.%' OR src LIKE '%:%:%') AND NOT regexp_matches(src, '^([0-9a-f]{2}:){5}[0-9a-f]{2}$') AND src NOT IN ('0.0.0.0') AND NOT ${isPrivate("src")}))) AS router, min(ts) t0, max(ts) t1, count(*)::INTEGER packets FROM packets WHERE eth_src IS NOT NULL GROUP BY 1,2`);
  // The same if it speaks for devices of two different inside networks at the same time.
  await run(`UPDATE macs SET router=true WHERE NOT router AND (item, mac) IN (WITH s AS (SELECT item, eth_src mac, src, regexp_extract(src, '^(\\d+\\.\\d+\\.\\d+)\\.', 1) net, min(ts) t0, max(ts) t1 FROM packets WHERE eth_src IS NOT NULL AND ip_src IS NOT NULL AND ${isPrivate("src")} GROUP BY 1,2,3)
    SELECT x.item, x.mac FROM s x JOIN s y ON y.item=x.item AND y.mac=x.mac AND y.net > x.net AND y.t0 < x.t1 AND x.t0 < y.t1)`);
  await run(`CREATE OR REPLACE TABLE leases AS SELECT item, COALESCE(split_part(dhcp_hw_mac_addr, '\x1f', 1), eth_src) mac, dhcp_option_hostname AS name, min(num) num, count(*)::INTEGER n FROM packets WHERE dhcp_option_hostname IS NOT NULL GROUP BY 1,2,3`);
  await run(`CREATE OR REPLACE TABLE hosts AS WITH s AS (
      SELECT item, src ip, mode(eth_src) mac, count(*)::INTEGER po, sum(len)::BIGINT bo, min(ts) t0, max(ts) t1, max(flag)::INTEGER flag FROM packets WHERE src LIKE '%.%' OR src LIKE '%:%:%' GROUP BY 1,2),
    d AS (SELECT item, dst ip, count(*)::INTEGER pi, sum(len)::BIGINT bi FROM packets WHERE dst IS DISTINCT FROM src GROUP BY 1,2),
    n AS (SELECT item, ip, arg_max(name, n) AS name FROM ipnames GROUP BY 1,2),
    l AS (SELECT item, mac, arg_max(name, n) AS name FROM leases GROUP BY 1,2)
    SELECT s.item, s.ip, s.mac, NOT COALESCE(m.router, true) AS local, CASE WHEN COALESCE(m.router, true) THEN COALESCE(n.name,'') ELSE COALESCE(l.name, n.name, '') END AS name,
      l.name IS NOT NULL AND NOT COALESCE(m.router, true) AS named_by_lease, s.t0, s.t1, s.po packets_out, s.bo bytes_out, COALESCE(d.pi,0) packets_in, COALESCE(d.bi,0) bytes_in, s.flag
    FROM s LEFT JOIN d USING (item, ip) LEFT JOIN macs m ON m.item=s.item AND m.mac=s.mac LEFT JOIN n ON n.item=s.item AND n.ip=s.ip LEFT JOIN l ON l.item=s.item AND l.mac=s.mac
    WHERE s.ip NOT IN ('0.0.0.0','255.255.255.255') AND NOT regexp_matches(s.ip, '^([0-9a-f]{2}:){5}[0-9a-f]{2}$')`);
}

/** How a host is called in sentences: its own name if it told one, otherwise its address. */
export async function hostNames(c: Case): Promise<(item: number, ip: string) => string> {
  // A capture of a single connection is about one device. Without a name of its own, call it by the item's title,
  // unless the title is only the name of a file that somebody opened.
  const single = await c.facts.rows<{ item: number; ip: string }>(`SELECT item, any_value(ip) ip FROM hosts WHERE local GROUP BY 1 HAVING count(*)=1 AND max(name)=''`);
  const rows = await c.facts.rows<{ item: number; ip: string; name: string }>(`SELECT item, ip, name FROM hosts WHERE name<>''`);
  const map = new Map(rows.map((r) => [`${r.item}/${r.ip}`, r.name]));
  for (const s of single) if (c.items[s.item - 1].authority.type !== "sample") map.set(`${s.item}/${s.ip}`, c.items[s.item - 1].title);
  return (item, ip) => map.get(`${item}/${ip}`) || ip;
}

const PROGRAM = /\.(exe|msi|dll|scr|ps1|bat|cmd|com|jar|js|vbs|hta|apk)$/i;
/** Whether a recovered file is a program. Every web page brings scripts, and old web servers answer from addresses that end in .dll, .com or .exe. Neither is a download. */
export function isProgram(name: string, data: Buffer, web: boolean, named: boolean): boolean {
  if (data.subarray(0, 2).toString("latin1") === "MZ" || /^(\x7fELF|\xcf\xfa\xed\xfe|\xca\xfe\xba\xbe)/.test(data.subarray(0, 4).toString("latin1"))) return true;   // Windows, Linux, Mac
  if (!PROGRAM.test(name)) return false;
  if (!web) return true;
  if (/\.js$/i.test(name)) return named;       // only if the server sent it as a file to save
  const head = data.subarray(0, 400).toString("latin1").trimStart();
  return !/^(<|GIF8|\x89PNG|\xff\xd8\xff|\{|\[|(var|function|document|window)\b)/i.test(head) && !/\.com$/i.test(name);
}
const MAX_OBJECT = 200e6;

/** Recovers files from web, FTP, Windows share and TFTP traffic and hashes them. Nothing recovered is ever opened. */
async function recoverFiles(c: Case, notes: string[]): Promise<FileFact[]> {
  const dir = path.join(c.dir, "derived", "objects");
  fs.mkdirSync(dir, { recursive: true });
  const picks = await c.facts.rows<{ conv: number; kind: string; bytes: number }>(`
    SELECT conv, 'http' kind, sum(len)::BIGINT bytes FROM packets WHERE flag=0 AND (conv IN (SELECT conv FROM packets WHERE flag=0 AND http_content_type IS NOT NULL
      AND (NOT regexp_matches(http_content_type, '^(text/|application/(x-www-form-urlencoded|json|javascript|ocsp))', 'i') OR TRY_CAST(http_content_length_header AS BIGINT) > 1000000)) OR conv IN (SELECT conv FROM packets WHERE flag=0 AND regexp_matches(split_part(http_request_uri, '?', 1), '\\.(exe|msi|dll|scr|ps1|bat|cmd|vbs|hta|apk|jar)$', 'i'))) GROUP BY 1
    UNION ALL SELECT conv, 'ftp-data', sum(len)::BIGINT FROM packets WHERE flag=0 AND contains(frame_protocols, ':ftp-data') GROUP BY 1
    UNION ALL SELECT conv, 'smb', sum(len)::BIGINT FROM packets WHERE flag=0 AND smb2_filename IS NOT NULL GROUP BY 1
    UNION ALL SELECT conv, 'tftp', sum(len)::BIGINT FROM packets WHERE flag=0 AND contains(frame_protocols, ':tftp') GROUP BY 1 ORDER BY 3 DESC`);
  const jobs = picks.slice(0, 600);
  if (picks.length > jobs.length) notes.push(`Files were recovered from the ${jobs.length} largest of ${picks.length} conversations that carried files.`);
  const out: FileFact[] = [];
  await inParallel(jobs, 4, async (job) => {
    const v = await c.facts.one<any>(`SELECT * REPLACE (t0::VARCHAR AS t0, t1::VARCHAR AS t1) FROM convs WHERE conv=${job.conv}`);
    const item = c.items[v.item - 1];
    if (job.bytes > MAX_OBJECT * 2) { notes.push(`One conversation in item ${item.letter} is too large to recover files from (${Math.round(job.bytes / 1e6)} MB).`); return; }
    const helper = job.kind === "ftp-data" ? ` OR (item=${v.item} AND (sport=21 OR dport=21) AND ((src=${quote(v.a)} AND dst=${quote(v.b)}) OR (src=${quote(v.b)} AND dst=${quote(v.a)})))` : "";
    const refs = await c.facts.rows<PacketRef>(`SELECT item, num, part::INTEGER part, off, ts::VARCHAR ts, caplen FROM packets WHERE conv=${job.conv}${helper} ORDER BY num`);
    const slice = cut(c, item, refs, refs.length);
    try {
      await sharkd.use(slice.file, async (s) => {
        // The engine's own FTP export copies everything again for each packet. Its stream view gives the same bytes at once.
        const stream = job.kind === "ftp-data" ? await ftpObject(c, s, job.conv, slice.nums, v) : null;
        const objects = stream ? [stream] : job.kind === "ftp-data" ? [] : (await s.call("tap", { tap0: `eo:${job.kind}` }, 60_000)).taps?.[0]?.objects ?? [];
        for (const o of objects) {
          const num = slice.nums[o.pkt - 1];
          if (!o.len || (job.kind === "http" && /^(text\/html|application\/x-www-form-urlencoded)/i.test(o.type ?? "") && o.len < 1e6)) continue;
          const data: Buffer = o.data ?? Buffer.from((await s.call("download", { token: o._download }, 120_000)).data ?? "", "base64");
          const p = await c.facts.one(`SELECT src, dst, ts::VARCHAR ts, conv FROM packets WHERE id=${v.item}::BIGINT*4294967296+${num}`);
          if (p.conv !== job.conv) continue;
          const uri = await c.facts.one<{ u: string | null; h: string | null }>(`SELECT arg_max(http_request_uri, num) u, arg_max(http_host, num) h FROM packets WHERE conv=${job.conv} AND http_request_uri IS NOT NULL AND num<=${num}`);
          const base = { item: item.letter, conv: job.conv, num, via: job.kind, host: o.hostname || uri.h || v.host || "", uri: uri.u ?? "", from: p.src, to: p.dst, ts: p.ts, filter: convFilter(item.letter, v) };
          let name = String(o.filename ?? "").replace(/^\\+$/, "").split(/[\\/]/).pop()!.split("?")[0];
          for (const f of job.kind === "http" ? unpackForm(data) : [{ name: "", data, inside: "" }]) {
            if (f.data.length < 100) continue;          // one-word answers of web servers are not files
            const sha256 = crypto.createHash("sha256").update(f.data).digest("hex");
            const stored = path.join(dir, sha256);
            if (!fs.existsSync(stored)) fs.writeFileSync(stored, f.data);
            const given = !f.name && job.kind === "http" ? await headerName(s, o.pkt) : "";
            if (given) name = given;
            // Which files an archive holds stands in its table of contents. Reading that opens none of them.
            const inside = zipNames(f.data).filter((x) => PROGRAM.test(x) && !/\.js$/i.test(x)), label = f.name || name || "(no name)";
            out.push({ ...base, id: `${item.letter}-${num}-${sha256.slice(0, 8)}`, name: label, size: f.data.length, sha256, type: f.inside ? "form upload" : o.type || kindOf(f.data), inside: f.inside, program: isProgram(label, f.data, job.kind === "http" && !f.inside, !!given) || (!f.inside && inside.length > 0), ...(inside.length ? { holds: inside.slice(0, 5) } : {}) });
          }
        }
      });
    } catch (e) { notes.push(`Files in one conversation of item ${item.letter} could not be recovered: ${(e as Error).message}`); }
    if (job.bytes > 5e6) { await sharkd.forget(slice.file); discard(slice.file); }
  });
  return out.sort((a, b) => (BigInt(a.ts) < BigInt(b.ts) ? -1 : 1));
}

const kindOf = (d: Buffer) => (d.subarray(0, 4).toString("latin1") === "PK\x03\x04" ? "zip archive" : d.subarray(0, 4).toString("latin1") === "%PDF" ? "PDF" : "data");

/** One FTP transfer. The name comes from the command that started it; directory listings are not files. */
async function ftpObject(c: Case, s: { call(m: string, p: object, t?: number): Promise<any> }, conv: number, nums: number[], v: any) {
  const info = await c.facts.one<{ cmd: string | null; last: number | null; first: number | null }>(`SELECT max(ftp_data_command) cmd, max(num) FILTER (tcp_len>0) AS last, min(num) FILTER (tcp_len>0) AS first FROM packets WHERE conv=${conv}`);
  const m = /^(RETR|STOR|STOU|APPE)\s+(.+)$/i.exec(info.cmd ?? "");
  if (!m || !info.last || !info.first) return null;
  const d = await s.call("frame", { frame: nums.indexOf(info.first) + 1 });
  const f = (d.fol ?? []).find((x: string[]) => x[0] === "TCP");
  if (!f) return null;
  const r = await s.call("follow", { follow: "TCP", filter: f[1] }, 120_000);
  const data = Buffer.concat((r.payloads ?? []).map((x: any) => Buffer.from(x.d, "base64")));
  return { pkt: nums.indexOf(info.last) + 1, hostname: v.b, type: "", filename: m[2], len: data.length, data };
}

/** A name the sender put into a header line of the web message, as the engine decoded it. */
async function headerName(s: { call(m: string, p: object, t?: number): Promise<any> }, frame: number): Promise<string> {
  // Asking for the header lines as a column is quick. The full tree of a 48 MB message takes many seconds.
  const r = await s.call("frames", { filter: `frame.number == ${frame}`, column0: "http.request.line:0", column1: "http.response.line:0" }, 60_000);
  return /content-disposition:[^,]*?filename="?([^"\\;]+)/i.exec((r?.[0]?.c ?? []).join("\n"))?.[1]?.trim() ?? "";
}

/** The names in a zip archive's table of contents. */
export function zipNames(d: Buffer): string[] {
  if (d.length < 22 || d.readUInt32LE(0) !== 0x04034b50) return [];
  const end = d.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6])), out: string[] = [];
  if (end < 0 || end + 22 > d.length) return [];
  for (let at = d.readUInt32LE(end + 16), n = 0; n < 5000 && at + 46 <= d.length && d.readUInt32LE(at) === 0x02014b50; n++) { const len = d.readUInt16LE(at + 28); out.push(d.toString("utf8", at + 46, Math.min(d.length, at + 46 + len))); at += 46 + len + d.readUInt16LE(at + 30) + d.readUInt16LE(at + 32); }
  return out;
}

/** Takes the files out of a multipart web form. */
export function unpackForm(data: Buffer): { name: string; data: Buffer; inside: string }[] {
  if (data.subarray(0, 2).toString("latin1") !== "--") return [{ name: "", data, inside: "" }];
  const lineEnd = data.indexOf("\r\n");
  if (lineEnd < 3 || lineEnd > 200) return [{ name: "", data, inside: "" }];
  const border = data.subarray(0, lineEnd);
  const out: { name: string; data: Buffer; inside: string }[] = [];
  let at = lineEnd + 2;
  while (at > 0 && at < data.length) {
    const body = data.indexOf("\r\n\r\n", at);
    if (body < 0 || body - at > 4000) break;
    const head = data.toString("latin1", at, body);
    const next = data.indexOf(Buffer.concat([Buffer.from("\r\n"), border]), body + 4);
    if (next < 0) break;
    const name = /filename="([^"]*)"/i.exec(head)?.[1];
    if (name) out.push({ name, data: data.subarray(body + 4, next), inside: "web form" });
    at = next + 2 + border.length + 2;
    if (data.subarray(next + 2 + border.length, next + 4 + border.length).toString("latin1") === "--") break;
  }
  return out.length ? out : [{ name: "", data, inside: "" }];
}

async function findCalls(c: Case, notes: string[]): Promise<CallFact[]> {
  fs.mkdirSync(path.join(c.dir, "derived", "objects"), { recursive: true });
  const rows = await c.facts.rows(`SELECT item, sip_call_id id, min(num) num, min(ts)::VARCHAR ts, arg_min(sip_from_user, num) f, arg_min(sip_to_user, num) t, arg_min(src, num) caller,
      min(ts) FILTER (sip_status_code=200 AND contains(frame_protocols, ':sdp'))::VARCHAR up, max(ts) FILTER (sip_method='BYE')::VARCHAR bye, bool_or(sip_status_code >= 300 OR sip_method IN ('CANCEL','BYE')) AS ended, max(ts)::VARCHAR last, mode(part)::INTEGER part
    FROM packets WHERE sip_call_id IS NOT NULL GROUP BY 1,2 HAVING count(*) FILTER (sip_method='INVITE') > 0 ORDER BY min(ts)`);
  const out: CallFact[] = [];
  for (const r of rows) {
    const item = c.items[r.item - 1];
    const call: CallFact = {
      id: crypto.createHash("sha1").update(`${item.letter}${r.id}`).digest("hex").slice(0, 12), item: item.letter, from: r.f ?? "?", to: r.t ?? "?", ts: r.ts, answered: !!r.up, unclear: !r.up && !r.ended,
      seconds: r.up ? Number(BigInt(r.bye ?? r.last) - BigInt(r.up)) / 1e9 : 0, audio: "", streams: 0, caller: r.caller, callId: r.id, end: r.bye ?? r.last, filter: `wr.item == "${item.letter}" && sip.Call-ID == "${r.id}"`,
    };
    if (r.up) {
      try {
        const refs = await c.facts.rows<PacketRef>(`SELECT item, num, part::INTEGER part, off, ts::VARCHAR ts, caplen FROM packets WHERE item=${r.item} AND part=${r.part} AND (sip_call_id=${quote(r.id)} OR (contains(frame_protocols, ':rtp') AND ts BETWEEN ${r.ts} AND ${r.last})) ORDER BY num LIMIT 200000`);
        const slice = cut(c, item, refs, refs.length);
        await sharkd.use(slice.file, async (s) => {
          const tap = await s.call("tap", { tap0: "rtp-streams" }, 60_000);
          const tracks: Buffer[] = [];
          for (const x of (tap.taps?.[0]?.streams ?? []).slice(0, 4)) {
            const d = await s.call("download", { token: `rtp:${x.saddr}_${x.sport}_${x.daddr}_${x.dport}_${x.ssrc}` }, 60_000)
              .catch((e) => { notes.push(`One direction of a call in item ${item.letter} could not be turned into sound: ${(e as Error).message}`); return null; });
            if (d?.data) tracks.push(Buffer.from(d.data, "base64"));
          }
          call.streams = tracks.length;
          const mixed = mixWav(tracks);
          if (mixed) { const f = path.join(c.dir, "derived", "objects", `call-${call.id}.wav`); fs.writeFileSync(f, mixed); call.audio = path.basename(f); }
        });
        const ports = await c.facts.rows(`SELECT DISTINCT least(sport,dport) p, greatest(sport,dport) q FROM packets WHERE item=${r.item} AND part=${r.part} AND contains(frame_protocols, ':rtp') AND ts BETWEEN ${r.ts} AND ${r.last} LIMIT 4`);
        if (ports.length) call.filter = `wr.item == "${item.letter}" && (sip.Call-ID == "${r.id}" || (rtp && (${ports.map((p) => `(udp.port == ${p.p} && udp.port == ${p.q})`).join(" || ")})))`;
      } catch (e) { notes.push(`The audio of a call in item ${item.letter} could not be rebuilt: ${(e as Error).message}`); }
    }
    out.push(call);
  }
  return out;
}

/** Puts up to two directions of a call into the left and right channel of one file. */
function mixWav(tracks: Buffer[]): Buffer | null {
  const pcm = tracks.map((t) => { const at = t.indexOf("data"); return at < 0 ? null : { rate: t.readUInt32LE(24), channels: t.readUInt16LE(22), data: t.subarray(at + 8) }; }).filter((x) => x !== null).slice(0, 2);
  if (!pcm.length) return null;
  const mono = pcm.map((p) => { const n = Math.floor(p.data.length / 2 / p.channels); const o = new Int16Array(n); for (let i = 0; i < n; i++) o[i] = p.data.readInt16LE(i * 2 * p.channels); return o; });
  const n = Math.max(...mono.map((m) => m.length)), rate = pcm[0].rate;
  const body = Buffer.alloc(n * 4);
  for (let i = 0; i < n; i++) { body.writeInt16LE(mono[0][i] ?? 0, i * 4); body.writeInt16LE((mono[1] ?? mono[0])[i] ?? 0, i * 4 + 2); }
  const h = Buffer.alloc(44);
  h.write("RIFF", 0); h.writeUInt32LE(36 + body.length, 4); h.write("WAVEfmt ", 8); h.writeUInt32LE(16, 16); h.writeUInt16LE(1, 20); h.writeUInt16LE(2, 22);
  h.writeUInt32LE(rate, 24); h.writeUInt32LE(rate * 4, 28); h.writeUInt16LE(4, 32); h.writeUInt16LE(16, 34); h.write("data", 36); h.writeUInt32LE(body.length, 40);
  return Buffer.concat([h, body]);
}

/** Names that web pages give to the field for the password, in some languages. */
const SECRET = "(pass_?w(or)?d|passwort|passphrase|pwd|kennwort|contrase|motdepasse|mot_de_passe|senha|wachtwoord)|(^|\x1f)(pass|mdp|clave)(\x1f|$)";
const COOKIE_MAIL = "[A-Za-z0-9._+-]{2,64}(?:@|%40)[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,10}";

async function findAccounts(c: Case): Promise<AccountFact[]> {
  const out: AccountFact[] = [];
  const add = (r: any, service: string, user: string, clear: boolean, secret: number, test: string) =>
    out.push({ ...(r.uses ? { n: r.uses, until: r.last } : {}), item: c.letterOf(r.item), service, user, host: r.host ?? r.dst, client: r.src, num: r.num, ts: r.ts, clear, secretLength: secret, filter: `wr.item == "${c.letterOf(r.item)}" && ${test}` });
  const ftp = await c.facts.rows(`SELECT item, conv, min(num) num, min(ts)::VARCHAR ts, any_value(src) src, any_value(dst) dst, max(ftp_request_arg) FILTER (upper(ftp_request_command)='USER') u, max(length(ftp_request_arg)) FILTER (upper(ftp_request_command)='PASS') p,
    max(num) FILTER (upper(ftp_request_command)='PASS') pn FROM packets WHERE ftp_request_command IN ('USER','PASS') GROUP BY 1,2`);
  for (const r of ftp) if (r.u) add(r, "FTP", r.u, !!r.p, r.p ?? 0, `ftp && frame.number in {${[r.num, r.pn].filter(Boolean).join(", ")}}`);
  const forms = await c.facts.rows(`SELECT item, num, ts::VARCHAR ts, src, dst, http_host host, urlencoded_form_key k, urlencoded_form_value v FROM packets WHERE regexp_matches(urlencoded_form_key, ${quote(SECRET)}, 'i')`);
  for (const r of forms) {
    const keys = String(r.k).split("\x1f"), values = String(r.v ?? "").split("\x1f");
    const at = (re: RegExp) => { const i = keys.findIndex((k) => re.test(k)); return i < 0 ? "" : values[i] ?? ""; }, secret = at(new RegExp(SECRET, "i"));
    if (!secret) continue;
    add(r, "Web form", at(/(^|[_\-\[.])(user_?(name|id|login)?|log(in)?(_?name)?|e?-?mail(_?address)?|account(_?name)?|uid|benutzer(name)?|usuario|utilisateur|identifiant)\]?$|^id$/i) || "(no user name)", true, secret.length, `http && frame.number == ${r.num}`);
  }
  // A password in the address of a page is also written into histories and server logs.
  const shown = await c.facts.rows(`SELECT item, num, ts::VARCHAR ts, src, dst, http_host host, http_request_uri u FROM packets WHERE flag=0 AND http_request_method IS NOT NULL AND regexp_matches(http_request_uri, '[?&](pass|passw(or)?d|pwd)=[^&]', 'i') ORDER BY id LIMIT 500`);
  for (const r of shown) { const p = new URLSearchParams(String(r.u).split("?").slice(1).join("?")), get = (re: RegExp) => [...p].find(([k]) => re.test(k))?.[1] ?? "", secret = get(/^(pass|passw(or)?d|pwd)$/i); if (secret) add(r, "Web address", get(/^(user(name)?|login|usr|account|id|e?mail)$/i) || "(no user name)", true, secret.length, `http && frame.number == ${r.num}`); }
  const basic = await c.facts.rows(`SELECT item, min(num) num, min(ts)::VARCHAR ts, src, dst, any_value(http_host) host, http_authbasic a, count(*)::INTEGER uses, max(ts)::VARCHAR AS last FROM packets WHERE http_authbasic IS NOT NULL GROUP BY item, src, dst, http_authbasic`);
  for (const r of basic) add(r, "Web login", String(r.a).split(":")[0], true, String(r.a).split(":").slice(1).join(":").length, `wr.src == "${r.src}" && wr.dst == "${r.dst}" && http.authbasic contains "${String(r.a).split(":")[0].replace(/["\\]/g, "\\$&")}:"`);
  const pop = await c.facts.rows(`SELECT item, conv, min(num) num, min(ts)::VARCHAR ts, any_value(src) src, any_value(dst) dst, max(pop_request_parameter) FILTER (upper(pop_request_command)='USER') u, max(length(pop_request_parameter)) FILTER (upper(pop_request_command)='PASS') p FROM packets WHERE upper(pop_request_command) IN ('USER','PASS') GROUP BY 1,2`);
  for (const r of pop) if (r.u) add(r, "POP3", r.u, !!r.p, r.p ?? 0, `pop && frame.number >= ${r.num}`);
  // IMAP and SMTP show the login in the text of the packet list. SMTP only wraps it in base64.
  const lines = await c.facts.rows(`SELECT item, conv, num, ts::VARCHAR ts, src, dst, col_protocol p, col_info i FROM packets WHERE flag=0 AND ((col_protocol='IMAP' AND regexp_matches(col_info, '^Request: \\S+ LOGIN ', 'i')) OR (col_protocol='SMTP' AND regexp_matches(col_info, '^C: (AUTH PLAIN \\S|User: |Pass: )'))) ORDER BY id LIMIT 5000`), names = new Map<number, string>();
  const plain = (b: string) => Buffer.from(b, "base64").toString("utf8");
  for (const r of lines) {
    const imap = /^Request: \S+ LOGIN ("(?:[^"\\]|\\.)*"|\S+) ("(?:[^"\\]|\\.)*"|\S+)/i.exec(r.i), auth = /^C: AUTH PLAIN (\S+)/.exec(r.i), part = /^C: (User|Pass): (\S+)/.exec(r.i), bare = (s: string) => s.replace(/^"|"$/g, "");
    if (imap) add(r, "IMAP", bare(imap[1]), true, bare(imap[2]).length, `imap && frame.number == ${r.num}`);
    else if (auth) { const [, user, pass] = plain(auth[1]).split("\0"); if (user && pass) add(r, "SMTP", user, true, pass.length, `smtp && frame.number == ${r.num}`); }
    else if (part?.[1] === "User") names.set(r.conv, plain(part[2]));
    else if (part && names.has(r.conv)) add(r, "SMTP", names.get(r.conv)!, true, plain(part[2]).length, `smtp && frame.number == ${r.num}`);
  }
  // Telnet has no login of its own: the server asks in words, and the person types, often letter by letter.
  const typed = await c.facts.rows(`SELECT p.item, p.conv, p.num, p.ts::VARCHAR ts, p.src, p.dst, p.telnet_data d, v.a FROM packets p JOIN convs v USING (conv) WHERE p.flag=0 AND p.telnet_data IS NOT NULL ORDER BY p.conv, p.num LIMIT 60000`);
  let conv = -1, asked = "", heard = "", buffer = "", user = "", told = false;
  for (const r of typed) {
    if (r.conv !== conv) { conv = r.conv; asked = heard = buffer = user = ""; told = false; }
    const text = String(r.d).replace(/\x1f/g, "").replace(/\\r/g, "\r").replace(/\\n/g, "\n");
    if (r.src !== r.a) { heard = (heard + text).slice(-200); if (/(pass ?word|passwort|kennwort)[^:\n]{0,20}:\s*$/i.test(heard)) { asked = "pass"; buffer = ""; } else if (/(login|user ?name|user|benutzer)[^:\n]{0,20}:\s*$/i.test(heard) && asked !== "user") { asked = "user"; buffer = ""; } continue; }
    if (!asked) continue;
    buffer += text; if (!/[\r\n]/.test(buffer)) continue;
    const word = buffer.split(/[\r\n]/)[0].trim(); buffer = ""; heard = "";
    if (asked === "user") user = word; else if (word && !told) { told = true; add(r, "Telnet", user || "(no user name)", true, word.length, `telnet && wr.conv == ${r.conv}`); }
    asked = "";
  }
  const sip = await c.facts.rows(`SELECT item, sip_from_user u, min(num) num, min(ts)::VARCHAR ts, arg_min(src, num) src, arg_min(dst, num) dst FROM packets WHERE sip_method='INVITE' GROUP BY 1,2`);
  for (const r of sip) if (r.u) add(r, "Phone", r.u, false, 0, `sip && frame.number == ${r.num}`);
  const mail = await c.facts.rows(`SELECT item, imf_from u, min(num) num, min(ts)::VARCHAR ts, arg_min(src, num) src, arg_min(dst, num) dst FROM packets WHERE imf_from IS NOT NULL GROUP BY 1,2`);
  for (const r of mail) add(r, "Email", String(r.u).replace(/^.*<([^>]+)>.*$/, "$1"), false, 0, `imf && frame.number == ${r.num}`);
  const krb = await c.facts.rows(`SELECT item, kerberos_cnamestring u, min(num) num, min(ts)::VARCHAR ts, arg_min(src, num) src, arg_min(dst, num) dst FROM packets WHERE kerberos_cnamestring IS NOT NULL GROUP BY 1,2`);
  for (const r of krb) add(r, "Kerberos", r.u, false, 0, `kerberos && frame.number == ${r.num}`);
  // Many websites keep the mail address of the signed-in account in a cookie, and the browser repeats it with every request.
  const web = await c.facts.rows(`WITH m AS (SELECT item, num, ts, src, dst, http_host, COALESCE(http_user_agent,'') agent, unnest(regexp_extract_all(replace(http_cookie, '%22', ' '), ${quote(COOKIE_MAIL)})) raw
      FROM packets WHERE flag=0 AND http_cookie IS NOT NULL AND (contains(http_cookie, '@') OR contains(http_cookie, '%40')))
    SELECT item, src, agent, raw, arg_min(dst, num) dst, mode(http_host) host, min(num) num, min(ts)::VARCHAR ts, max(ts)::VARCHAR until FROM m GROUP BY 1,2,3,4 ORDER BY min(num) LIMIT 2000`);
  for (const r of web) {
    if (/\.(png|jpe?g|gif|css|js|html?)$/i.test(r.raw)) continue;
    add(r, "Web account", r.raw.replace(/%40/i, "@").toLowerCase(), false, 0, `${r.src.includes(":") ? "ipv6" : "ip"}.src == ${r.src} && http.cookie contains ${JSON.stringify(r.raw)}${r.agent ? ` && http.user_agent == ${JSON.stringify(r.agent)}` : ""}`);
    Object.assign(out[out.length - 1], { agent: r.agent, until: r.until });
  }
  return out;
}

export async function analyze(c: Case): Promise<Analysis> {
  const seconds: Record<string, number> = {}, notes: string[] = [];
  const step = async <T>(name: string, work: () => Promise<T>) => { const t = performance.now(); const r = await work(); seconds[name] = +((performance.now() - t) / 1000).toFixed(2); if (process.env.WIRETRAIL_LOG) console.error(name, seconds[name]); return r; };
  await step("tables", () => tables(c));
  const accounts = await step("accounts", () => findAccounts(c));
  const calls = await step("calls", () => findCalls(c, notes));
  const files = await step("files", () => recoverFiles(c, notes));
  const links = await step("links", () => findLinks(c));
  const merge = await step("same packets", () => matchCaptures(c).catch((e) => { notes.push(`The captures could not be compared packet by packet: ${(e as Error).message.split("\n")[0]}`); return undefined; }));
  const matches = await step("match", () => matchDevices(c, accounts, links));
  const talks = await step("chats", async () => findTalks(c, await hostNames(c), notes));
  const found = { files, calls, accounts, matches, links, talks };
  const alerts = await step("detect", () => detect(c, found));
  const story = await step("story", () => tellStory(c, { ...found, alerts }));
  return { version: 1, at: new Date().toISOString(), files, calls, accounts, alerts, matches, links, merge, talks, story, notes, seconds };
}
