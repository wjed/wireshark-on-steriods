// Wireshark's Statistics menu, answered from the database for every packet of the case at once.
// Every row comes with the display filter that finds its packets.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { CaseError, type Case } from "./case.ts";
import { hostNames } from "./analysis.ts";
import { ENGINE, PROFILE } from "./config.ts";
import { quote } from "./facts.ts";
import { SEP } from "./fields.ts";
import { addr, conj } from "./views.ts";

export interface Column { key: string; label: string; kind?: "num" | "bytes" | "rate" | "sec" | "pct" | "time" | "item" | "text"; hint?: string }
export interface Table { title: string; columns: Column[]; rows: Record<string, any>[]; note?: string; total?: number; tree?: boolean }

const t = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const S = quote(SEP);

// Coloring rules --------------------------------------------------------------------------------

export interface ColorRule { name: string; filter: string; bg: string; fg: string }
/** The rules the engine itself uses, read from its own file. Wiretrail only looks up the colors. */
export function coloringRules(): ColorRule[] {
  const file = [path.join(PROFILE, "colorfilters"), path.join(ENGINE, "colorfilters"), path.join(ENGINE, "..", "share", "wireshark", "colorfilters"), path.join(ENGINE, "..", "Resources", "share", "wireshark", "colorfilters")].find((f) => fs.existsSync(f));
  if (!file) return [];
  const hex = (s: string) => "#" + s.split(",").map((x) => Math.round(+x / 257).toString(16).padStart(2, "0")).join("");
  return fs.readFileSync(file, "utf8").split(/\r?\n/).flatMap((l) => { const m = /^@([^@]*)@(.*)@\[(\d+,\d+,\d+)\]\[(\d+,\d+,\d+)\]$/.exec(l); return m ? [{ name: m[1], filter: m[2], bg: hex(m[3]), fg: hex(m[4]) }] : []; });
}

// Tables ----------------------------------------------------------------------------------------

export async function statistics(c: Case, what: string, filter: string, opts: Record<string, string>): Promise<any> {
  const start = performance.now(), { sql } = await c.where(filter);
  const make = TABLES[what];
  if (!make) throw new CaseError("There is no such statistic.", 404);
  const r = await make({ c, sql, filter, opts });
  return { ...r, filter, ms: +(performance.now() - start).toFixed(1) };
}
type In = { c: Case; sql: string; filter: string; opts: Record<string, string> };
const inItem = (c: Case, item: number, f: string) => conj(c.items.length > 1 ? `wr.item == "${c.letterOf(item)}"` : "", f);
const LIMIT = 5000;

const TABLES: Record<string, (x: In) => Promise<any>> = {
  async hierarchy({ c, sql, filter }) {
    // The decoder's own protocol list leaves out a protocol when a packet only carries the middle of one of its messages.
    const extra = ["tls", "http", "smtp", "sip", "ftp"].map((p) => `CASE WHEN has_${p} AND NOT contains(':' || frame_protocols || ':', ':${p}:') THEN ':${p}' ELSE '' END`).join(" || ");
    const rows = await c.facts.rows(`SELECT COALESCE(frame_protocols || ${extra}, 'not decoded') p, count(*)::INTEGER n, sum(len)::BIGINT bytes FROM packets WHERE ${sql} GROUP BY 1`);
    const span = await c.facts.one(`SELECT ((max(ts)-min(ts))/1e9)::DOUBLE s, count(*)::INTEGER n, sum(len)::BIGINT bytes FROM packets WHERE ${sql}`);
    interface P { name: string; n: number; bytes: number; end: number; endBytes: number; kids: Map<string, P> }
    const node = (name: string): P => ({ name, n: 0, bytes: 0, end: 0, endBytes: 0, kids: new Map() });
    const root = node("frame");
    for (const r of rows) {
      let at = root;
      at.n += r.n; at.bytes += r.bytes;
      for (const name of r.p.split(":").filter((x: string, i: number, l: string[]) => x !== "ethertype" && x !== l[i - 1] && !/^(x509|pkix|pkcs)/.test(x))) {
        let k = at.kids.get(name);
        if (!k) at.kids.set(name, (k = node(name)));
        k.n += r.n; k.bytes += r.bytes;
        at = k;
      }
      at.end += r.n; at.endBytes += r.bytes;
    }
    const out: any[] = [];
    const walk = (p: P, depth: number, up: string) => {
      const id = `${up}/${p.name}`, plain = /^[a-z][\w.-]*$/i.test(p.name) && p.name !== "frame";
      out.push({ id, depth, name: p.name, pct: (p.n / (span.n || 1)) * 100, n: p.n, bytesPct: (p.bytes / (span.bytes || 1)) * 100, bytes: p.bytes, rate: span.s ? (p.bytes * 8) / span.s : 0, end: p.end, endBytes: p.endBytes, filter: conj(filter, !plain ? "" : COMMON.has(p.name) ? p.name : `wr.layer == ${t(p.name)}`) });
      for (const k of [...p.kids.values()].sort((a, b) => b.n - a.n)) walk(k, depth + 1, id);
    };
    if (span.n) walk(root, 0, "");
    return { title: "Protocol Hierarchy", tree: true, note: "A protocol that repeats inside itself, such as two TLS records in one packet, is counted once.", rows: out, columns: [{ key: "name", label: "Protocol" }, { key: "pct", label: "Percent Packets", kind: "pct" }, { key: "n", label: "Packets", kind: "num" }, { key: "bytesPct", label: "Percent Bytes", kind: "pct" }, { key: "bytes", label: "Bytes", kind: "bytes", hint: "Whole packets, headers included" }, { key: "rate", label: "Bits/s", kind: "rate" }, { key: "end", label: "End Packets", kind: "num" }, { key: "endBytes", label: "End Bytes", kind: "bytes" }] };
  },

  async conversations({ c, sql, filter, opts }) {
    const kind = pick(opts.kind), k = KINDS[kind], names = await hostNames(c);
    const rows = await c.facts.rows(`WITH x AS (SELECT item, ts, len, ${k.a} sa, ${k.b} sb, ${k.pa} pa, ${k.pb} pb, ${k.stream} st FROM packets WHERE ${sql} AND ${k.has} AND ${k.a} IS NOT NULL AND ${k.b} IS NOT NULL),
      y AS (SELECT *, CASE WHEN (sa, COALESCE(pa,0)) <= (sb, COALESCE(pb,0)) THEN true ELSE false END fwd FROM x),
      z AS (SELECT item, st, CASE WHEN fwd THEN sa ELSE sb END a, CASE WHEN fwd THEN pa ELSE pb END ap, CASE WHEN fwd THEN sb ELSE sa END b, CASE WHEN fwd THEN pb ELSE pa END bp, count(*)::INTEGER n, sum(len)::BIGINT bytes,
        count(*) FILTER (fwd)::INTEGER n1, COALESCE(sum(len) FILTER (fwd),0)::BIGINT b1, arg_min(fwd, ts) first, min(ts) t0, max(ts) t1 FROM y GROUP BY 1,2,3,4,5,6)
      SELECT item, st, CASE WHEN first THEN a ELSE b END a, CASE WHEN first THEN ap ELSE bp END ap, CASE WHEN first THEN b ELSE a END b, CASE WHEN first THEN bp ELSE ap END bp, n, bytes, CASE WHEN first THEN n1 ELSE n-n1 END n1, CASE WHEN first THEN b1 ELSE bytes-b1 END b1,
        (t0/1e6)::DOUBLE t0, ((t1-t0)/1e9)::DOUBLE dur, count(*) OVER ()::INTEGER total FROM z ORDER BY bytes DESC LIMIT ${LIMIT}`);
    const ports = kind === "tcp" || kind === "udp";
    return {
      title: "Conversations", kind, total: rows[0]?.total ?? 0, counts: await counts(c, sql, "conversations"),
      rows: rows.map((r, i) => ({ id: i, item: c.letterOf(r.item), a: r.a, an: names(r.item, r.a), ap: r.ap, b: r.b, bn: names(r.item, r.b), bp: r.bp, n: r.n, bytes: r.bytes, st: r.st, n1: r.n1, b1: r.b1, n2: r.n - r.n1, b2: r.bytes - r.b1, t0: r.t0, dur: r.dur, r1: r.dur ? (r.b1 * 8) / r.dur : 0, r2: r.dur ? ((r.bytes - r.b1) * 8) / r.dur : 0,
        filter: conj(filter, inItem(c, r.item, ports ? `${kind}.stream == ${r.st}` : k.pair(r.a, r.b))) })),
      columns: [{ key: "item", label: "Item", kind: "item" }, { key: "a", label: "Address A", kind: "text" }, ...(ports ? [{ key: "ap", label: "Port A", kind: "num" }] : []), { key: "b", label: "Address B", kind: "text" }, ...(ports ? [{ key: "bp", label: "Port B", kind: "num" }] : []), { key: "n", label: "Packets", kind: "num" }, { key: "bytes", label: "Bytes", kind: "bytes" }, ...(ports ? [{ key: "st", label: "Stream ID", kind: "num" }] : []), { key: "n1", label: "Packets A \u2192 B", kind: "num" }, { key: "b1", label: "Bytes A \u2192 B", kind: "bytes" }, { key: "n2", label: "Packets B \u2192 A", kind: "num" }, { key: "b2", label: "Bytes B \u2192 A", kind: "bytes" }, { key: "t0", label: "Start (UTC)", kind: "time" }, { key: "dur", label: "Duration", kind: "sec" }, { key: "r1", label: "Bits/s A \u2192 B", kind: "rate" }, { key: "r2", label: "Bits/s B \u2192 A", kind: "rate" }],
    };
  },

  async endpoints({ c, sql, filter, opts }) {
    const kind = pick(opts.kind), k = KINDS[kind], names = await hostNames(c), ports = kind === "tcp" || kind === "udp";
    const rows = await c.facts.rows(`WITH x AS (SELECT item, len, ${k.a} ip, ${k.pa} port, true o FROM packets WHERE ${sql} AND ${k.has} UNION ALL SELECT item, len, ${k.b}, ${k.pb}, false FROM packets WHERE ${sql} AND ${k.has})
      SELECT item, ip, port, count(*)::INTEGER n, sum(len)::BIGINT bytes, count(*) FILTER (o)::INTEGER tx, COALESCE(sum(len) FILTER (o),0)::BIGINT txb, count(*) OVER ()::INTEGER total FROM x WHERE ip IS NOT NULL GROUP BY 1,2,3 ORDER BY bytes DESC LIMIT ${LIMIT}`);
    return {
      title: "Endpoints", kind, total: rows[0]?.total ?? 0, counts: await counts(c, sql, "endpoints"),
      rows: rows.map((r, i) => ({ id: i, item: c.letterOf(r.item), a: r.ip, an: names(r.item, r.ip), ap: r.port, n: r.n, bytes: r.bytes, tx: r.tx, txb: r.txb, rx: r.n - r.tx, rxb: r.bytes - r.txb, filter: conj(filter, inItem(c, r.item, ports ? `((wr.src == ${t(r.ip)} && ${kind}.srcport == ${r.port}) || (wr.dst == ${t(r.ip)} && ${kind}.dstport == ${r.port}))` : k.one(r.ip))) })),
      columns: [{ key: "item", label: "Item", kind: "item" }, { key: "a", label: "Address", kind: "text" }, ...(ports ? [{ key: "ap", label: "Port", kind: "num" }] : []), { key: "n", label: "Packets", kind: "num" }, { key: "bytes", label: "Bytes", kind: "bytes" }, { key: "tx", label: "Tx Packets", kind: "num" }, { key: "txb", label: "Tx Bytes", kind: "bytes" }, { key: "rx", label: "Rx Packets", kind: "num" }, { key: "rxb", label: "Rx Bytes", kind: "bytes" }],
    };
  },

  async lengths({ c, sql, filter }) {
    // The ranges Wireshark itself uses.
    const B = [0, 20, 40, 80, 160, 320, 640, 1280, 2560, 5120];
    const rows = await c.facts.rows(`SELECT CASE ${B.slice(1).map((b, i) => `WHEN len < ${b} THEN ${i}`).join(" ")} ELSE ${B.length - 1} END::INTEGER b, count(*)::INTEGER n, avg(len)::DOUBLE avg, min(len) lo, max(len) hi FROM packets WHERE ${sql} GROUP BY 1`);
    const total = rows.reduce((a, r) => a + r.n, 0), at = new Map(rows.map((r) => [r.b, r]));
    const span = await c.facts.one(`SELECT ((max(ts)-min(ts))/1e6)::DOUBLE ms, avg(len)::DOUBLE avg, min(len) lo, max(len) hi FROM packets WHERE ${sql}`);
    const line = (id: any, name: string, r: any, f: string, depth = 1) => ({ id, depth, name, n: r?.n ?? 0, avg: r?.avg ?? 0, lo: r?.lo ?? null, hi: r?.hi ?? null, pct: total ? ((r?.n ?? 0) / total) * 100 : 0, rate: span.ms ? (r?.n ?? 0) / span.ms : 0, filter: conj(filter, f) });
    return { title: "Packet Lengths", tree: true, rows: [line("all", "Packet Lengths", { ...span, n: total }, "", 0), ...B.map((b, i) => line(b, i === B.length - 1 ? `${b} and greater` : `${b}-${B[i + 1] - 1}`, at.get(i), i === B.length - 1 ? `frame.len >= ${b}` : `frame.len >= ${b} && frame.len < ${B[i + 1]}`))],
      columns: [{ key: "name", label: "Topic / Item" }, { key: "n", label: "Count", kind: "num" }, { key: "avg", label: "Average", kind: "rate" }, { key: "lo", label: "Min Val", kind: "num" }, { key: "hi", label: "Max Val", kind: "num" }, { key: "rate", label: "Rate (per ms)", kind: "rate" }, { key: "pct", label: "Percent", kind: "pct" }] };
  },

  async expert({ c, sql, filter }) {
    const rows = await c.facts.rows(`WITH x AS (SELECT id, item, num, ts, col_protocol p, unnest(string_split(expert, ${S})) m, unnest(string_split(expert_level, ${S})) l, unnest(string_split(expert_group, ${S})) g FROM packets WHERE ${sql} AND expert IS NOT NULL)
      SELECT m, l, g, mode(p) p, count(*)::INTEGER n, count(DISTINCT id)::INTEGER packets, arg_min(item, ts) item, arg_min(num, ts) num FROM x GROUP BY 1,2,3 ORDER BY TRY_CAST(l AS INTEGER) DESC, 5 DESC LIMIT ${LIMIT}`);
    return { title: "Expert Information", rows: rows.map((r, i) => ({ id: i, level: LEVELS[r.l] ?? r.l, m: r.m, group: GROUPS[r.g] ?? r.g, p: r.p, n: r.n, first: `${c.letterOf(r.item)}-${r.num}`, filter: conj(filter, `wr.expert == ${t(r.m)}`) })),
      columns: [{ key: "level", label: "Severity" }, { key: "m", label: "Summary", kind: "text" }, { key: "group", label: "Group" }, { key: "p", label: "Protocol", hint: "Shown in the Protocol column of most of these packets" }, { key: "n", label: "Count", kind: "num" }, { key: "first", label: "First packet" }], note: "These are the notes of Wireshark's own expert, for every packet of the case." };
  },

  async properties({ c, sql, filter }) {
    const rows = await c.facts.rows(`SELECT item, count(*)::INTEGER n, sum(len)::BIGINT bytes, (min(ts)/1e6)::DOUBLE t0, (max(ts)/1e6)::DOUBLE t1, ((max(ts)-min(ts))/1e9)::DOUBLE s, avg(len)::DOUBLE avg FROM packets WHERE ${sql} GROUP BY 1 ORDER BY 1`);
    return { title: "Capture File Properties", items: rows.map((r) => { const i = c.items[r.item - 1], sp = i.split!; return { letter: i.letter, title: i.title, file: i.fileName, size: i.size, sha256: i.sha256, format: i.format, received: i.receivedAt, where: i.where, how: i.how, collectedBy: i.collectedBy, interfaces: [...new Set(sp.parts.flatMap((p) => p.interfaces.map((x) => `${x.name || "unnamed"} (link type ${x.link})`)))], clock: Number(BigInt(i.clockOffsetNs)) / 1e9, captured: sp.packets, kept: sp.kept, sealed: sp.sealed, n: r.n, bytes: r.bytes, t0: r.t0, t1: r.t1, seconds: r.s, avg: r.avg, filter: conj(filter, `wr.item == "${i.letter}"`) }; }) };
  },

  async resolved({ c }) {
    const rows = await c.facts.rows(`SELECT item, ip, name, how, min(num)::INTEGER num, sum(n)::INTEGER n FROM ipnames GROUP BY 1,2,3,4 ORDER BY ip, name LIMIT ${LIMIT}`);
    return { title: "Resolved Addresses", rows: rows.map((r, i) => ({ id: i, item: c.letterOf(r.item), ip: r.ip, name: r.name, how: r.how, n: r.n, filter: inItem(c, r.item, `frame.number == ${r.num}`) })), columns: [{ key: "item", label: "Item", kind: "item" }, { key: "ip", label: "Address", kind: "text" }, { key: "name", label: "Name", kind: "text" }, { key: "how", label: "Learned from" }, { key: "n", label: "Times seen", kind: "num" }], note: `Only names found inside the captures. ${APP} asks no name server.` };
  },

  async dns({ c, sql, filter }) {
    const f = c.facts, q = `${sql} AND has_dns AND col_protocol='DNS'`;
    const [types, codes, dir, top] = await Promise.all([f.rows(`SELECT dns_qry_type v, count(*)::INTEGER n FROM packets WHERE ${q} GROUP BY 1 ORDER BY 2 DESC LIMIT 20`), f.rows(`SELECT dns_flags_rcode v, count(*)::INTEGER n FROM packets WHERE ${q} AND dns_flags_response=1 GROUP BY 1 ORDER BY 2 DESC`), f.rows(`SELECT dns_flags_response v, count(*)::INTEGER n FROM packets WHERE ${q} GROUP BY 1 ORDER BY 1`), f.rows(`SELECT dns_qry_name v, count(*)::INTEGER n FROM packets WHERE ${q} AND dns_flags_response=0 GROUP BY 1 ORDER BY 2 DESC LIMIT 50`)]);
    return tree("DNS", filter, dir.reduce((a, r) => a + r.n, 0), `dns && wr.proto == "DNS"`, [["Query/Response", dir.map((r) => [r.v ? "Response" : "Query", r.n, `wr.proto == "DNS" && dns.flags.response == ${r.v}`])], ["Query Type", types.map((r) => [QT[r.v] ?? `type ${r.v}`, r.n, `wr.proto == "DNS" && dns.qry.type == ${r.v}`])], ["rcode", codes.map((r) => [RC[r.v] ?? `rcode ${r.v}`, r.n, `wr.proto == "DNS" && dns.flags.response == 1 && dns.flags.rcode == ${r.v}`])], ["Names asked for (50 most frequent)", top.map((r) => [r.v ?? "none", r.n, `wr.proto == "DNS" && dns.flags.response == 0 && dns.qry.name == ${t(r.v ?? "")}`])]]);
  },

  async http({ c, sql, filter }) {
    const f = c.facts;
    const [m, s, hosts] = await Promise.all([f.rows(`SELECT http_request_method v, count(*)::INTEGER n FROM packets WHERE ${sql} AND http_request_method IS NOT NULL GROUP BY 1 ORDER BY 2 DESC`), f.rows(`SELECT http_response_code v, count(*)::INTEGER n FROM packets WHERE ${sql} AND http_response_code IS NOT NULL GROUP BY 1 ORDER BY 1`), f.rows(`SELECT http_host v, count(*)::INTEGER n FROM packets WHERE ${sql} AND http_request_method IS NOT NULL AND http_host IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 200`)]);
    const sum = (x: any[]) => x.reduce((a, r) => a + r.n, 0);
    return tree("HTTP", filter, sum(m) + sum(s), "http.request || http.response", [["HTTP Request Packets", m.map((r) => [r.v, r.n, `http.request.method == ${t(r.v)}`])], ...[1, 2, 3, 4, 5].map((k): Group => [["", "1xx: Informational", "2xx: Success", "3xx: Redirection", "4xx: Client Error", "5xx: Server Error"][k], s.filter((r) => Math.floor(r.v / 100) === k).map((r) => [String(r.v), r.n, `http.response.code == ${r.v}`])]), ["HTTP Requests by Server", hosts.map((r) => [r.v, r.n, `http.request && http.host == ${t(r.v)}`])]]);
  },

  /** One TCP stream as Wireshark's stream graphs draw it. */
  async stream({ c, opts }) {
    const item = c.item(opts.item), n = Number(opts.stream) | 0;
    const rows = await c.facts.rows(`SELECT num, (ts/1e6)::DOUBLE t, src, sport, dst, dport, tcp_seq seq, tcp_ack ack, tcp_len len, tcp_window_size win, tcp_analysis_ack_rtt rtt, tcp_flags fl, tcp_analysis_retransmission IS NOT NULL re FROM packets WHERE item=${item.id} AND tcp_stream=${n} ORDER BY num LIMIT 60000`);
    if (!rows.length) throw new CaseError("There is no such TCP stream.", 404);
    const names = await hostNames(c), a = rows[0];
    return { title: `TCP stream ${n}, item ${item.letter}`, item: item.letter, stream: n, a: `${names(item.id, a.src)}:${a.sport}`, b: `${names(item.id, a.dst)}:${a.dport}`, cut: rows.length >= 60000, points: rows.map((r) => [r.num, r.t, r.src === a.src && r.sport === a.sport ? 0 : 1, r.seq, r.ack, r.len, r.win, r.rtt, r.fl, r.re ? 1 : 0]), filterOf: inItem(c, item.id, `tcp.stream == ${n}`) };
  },

  /** Arrows between hosts, packet by packet. */
  async flow({ c, sql, filter }) {
    const n = 1000, rows = await c.facts.rows(`SELECT item, num, (ts/1e6)::DOUBLE t, src, dst, sport, dport, col_protocol p, col_info info, color_rule rule, flag::INTEGER flag FROM packets WHERE ${sql} ORDER BY ts, id LIMIT ${n}`), names = await hostNames(c);
    const total = (await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE ${sql}`)).n;
    return { title: "Flow", total, rows: rows.map((r) => ({ ...r, item: c.letterOf(r.item), sn: names(r.item, r.src), dn: names(r.item, r.dst), info: r.flag ? "content removed" : r.info })), filter };
  },

  /** I/O graph: any number of lines, each with its own display filter. */
  async io({ c, sql, opts }) {
    const span = await c.facts.one(`SELECT min(ts)::VARCHAR a, max(ts)::VARCHAR b FROM packets WHERE ${sql}`);
    if (!span?.a) return { title: "I/O Graphs", step: 0, lines: [] };
    const a = BigInt(span.a), b = BigInt(span.b), want = Number(opts.step) || 0, steps = [1, 10, 100, 1000, 2000, 5000, 10000, 30000, 60000, 300000, 600000, 1800000, 3600000, 21600000];
    let step = steps.includes(want) ? want : steps.find((s) => (b - a) / (BigInt(s) * 1_000_000n) <= 400n) ?? 21600000;
    while ((b - a) / (BigInt(step) * 1_000_000n) > 5000n && step < 21600000) step = steps[steps.indexOf(step) + 1];
    const ns = BigInt(step) * 1_000_000n, base = (a / ns) * ns, lines = [];
    for (const f of JSON.parse(opts.lines || "[]").slice(0, 8)) {
      const w = await c.where(String(f).slice(0, 4000));
      const rows = await c.facts.rows(`SELECT ((ts-${base})//${ns})::INTEGER b, count(*)::INTEGER n, sum(len)::BIGINT bytes FROM packets WHERE ${sql} AND ${w.sql} GROUP BY 1 ORDER BY 1`);
      lines.push({ filter: f, rows: rows.map((r) => [r.b, r.n, r.bytes]) });
    }
    return { title: "I/O Graphs", t0: Number(base / 1_000_000n), step, buckets: Number((b - base) / ns) + 1, lines };
  },
};

type Group = [string, [string, number, string][]];
function tree(title: string, filter: string, total: number, all: string, groups: Group[]) {
  const row = (id: string, depth: number, name: string, n: number, f: string) => ({ id, depth, name, n, pct: total ? (n / total) * 100 : 0, filter: conj(filter, f) });
  return { title, tree: true, columns: [{ key: "name", label: "Topic / Item" }, { key: "n", label: "Count", kind: "num" }, { key: "pct", label: "Percent", kind: "pct" }], rows: total ? [row("all", 0, `Total ${title} packets`, total, all), ...groups.filter((g) => g[1].length).flatMap(([g, list]) => [row(g, 1, g, list.reduce((x, r) => x + r[1], 0), list.length <= 60 ? list.map((r) => `(${r[2]})`).join(" || ") : all), ...list.map((r) => row(`${g}/${r[0]}`, 2, r[0], r[1], r[2]))])] : [] };
}

/** Protocols whose name alone finds the packets that are counted. Others are only names in the decoder's list of layers. */
const COMMON = new Set(["eth", "ip", "ipv6", "tcp", "udp", "icmp", "icmpv6", "arp", "dns", "http", "tls", "smtp", "sip", "ftp", "ntp", "dhcp", "rtp", "rtcp", "mdns", "llmnr", "nbns", "ssh"]);
const pick = (k: string) => (k && k in KINDS ? k : "ip");
const KINDS: Record<string, { label: string; a: string; b: string; pa: string; pb: string; stream: string; has: string; pair: (a: string, b: string) => string; one: (a: string) => string }> = {
  eth: { label: "Ethernet", a: "eth_src", b: "eth_dst", pa: "NULL::INTEGER", pb: "NULL::INTEGER", stream: "NULL::INTEGER", has: "eth_src IS NOT NULL", pair: (a, b) => `eth.addr == ${a} && eth.addr == ${b}`, one: (a) => `eth.addr == ${a}` },
  ip: { label: "IPv4", a: "ip_src", b: "ip_dst", pa: "NULL::INTEGER", pb: "NULL::INTEGER", stream: "NULL::INTEGER", has: "ip_src IS NOT NULL", pair: (a, b) => `ip.addr == ${a} && ip.addr == ${b}`, one: (a) => addr(a) },
  ipv6: { label: "IPv6", a: "ipv6_src", b: "ipv6_dst", pa: "NULL::INTEGER", pb: "NULL::INTEGER", stream: "NULL::INTEGER", has: "ipv6_src IS NOT NULL", pair: (a, b) => `ipv6.addr == ${a} && ipv6.addr == ${b}`, one: (a) => `ipv6.addr == ${a}` },
  tcp: { label: "TCP", a: "src", b: "dst", pa: "tcp_srcport", pb: "tcp_dstport", stream: "tcp_stream", has: "tcp_stream IS NOT NULL", pair: () => "", one: () => "" },
  udp: { label: "UDP", a: "src", b: "dst", pa: "udp_srcport", pb: "udp_dstport", stream: "udp_stream", has: "udp_stream IS NOT NULL", pair: () => "", one: () => "" },
};
async function counts(c: Case, sql: string, what: string) {
  const one = (k: string) => { const x = KINDS[k]; return what === "conversations"
    ? (k === "tcp" || k === "udp" ? `(SELECT count(DISTINCT (item, ${x.stream})) FROM w WHERE ${x.has})::INTEGER ${k}` : `(SELECT count(DISTINCT (item, least(${x.a},${x.b}), greatest(${x.a},${x.b}))) FROM w WHERE ${x.has} AND ${x.a} IS NOT NULL AND ${x.b} IS NOT NULL)::INTEGER ${k}`)
    : `(SELECT count(DISTINCT (item, x, y)) FROM (SELECT item, ${x.a} x, COALESCE(${x.pa},0) y FROM w WHERE ${x.has} UNION ALL SELECT item, ${x.b}, COALESCE(${x.pb},0) FROM w WHERE ${x.has}) WHERE x IS NOT NULL)::INTEGER ${k}`; };
  const row = await c.facts.one<Record<string, number>>(`WITH w AS (SELECT item, eth_src, eth_dst, ip_src, ip_dst, ipv6_src, ipv6_dst, src, dst, tcp_srcport, tcp_dstport, udp_srcport, udp_dstport, tcp_stream, udp_stream FROM packets WHERE ${sql}) SELECT ${Object.keys(KINDS).map(one).join(", ")}`);
  return Object.keys(KINDS).map((k) => ({ kind: k, label: KINDS[k].label, n: k === "tcp" || k === "udp" ? row[k] : row[k] }));
}
const LEVELS: Record<string, string> = { 1048576: "Comment", 2097152: "Chat", 4194304: "Note", 6291456: "Warning", 8388608: "Error" };
const GROUPS: Record<string, string> = Object.fromEntries(["Checksum", "Sequence", "Response", "Request", "Undecoded", "Reassemble", "Malformed", "Debug", "Protocol", "Security", "Comment", "Decryption", "Assumption", "Deprecated", "Receive", "Interface", "Dissector bug"].map((g, i) => [String((i + 1) * 0x01000000), g]));
const QT: Record<string, string> = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY" };
const RC: Record<string, string> = { 0: "No error", 1: "Format error", 2: "Server failure", 3: "No such name", 4: "Not implemented", 5: "Refused" };
