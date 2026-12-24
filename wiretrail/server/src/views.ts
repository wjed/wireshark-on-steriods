// What the screens ask for: packet lists, charts, entity pages and the link graph.
// Every number that leaves here comes with the filter that finds its packets.
// SPDX-License-Identifier: GPL-2.0-or-later
import { isPrivate, hostNames } from "./analysis.ts";
import type { Case } from "./case.ts";
import { quote } from "./facts.ts";
import { SEP } from "./fields.ts";
import { notCaptured } from "./slices.ts";

const LIST = `id, item, num, (ts/1000000.0)::DOUBLE t, src, dst, col_protocol proto, len, col_info info, conv, flag::INTEGER flag, decoded, tcp_flags tf, http_response_code code, color_rule rule, COALESCE(tcp_stream, udp_stream) st, expert_level lv`;

/** How a list is sorted. Every order ends with time and packet number, so it is always complete. */
export interface Sort { by: string; down: boolean }
const V4 = (c: string) => `CASE WHEN regexp_matches(${c}, '^\\d+\\.\\d+\\.\\d+\\.\\d+$') THEN lpad(split_part(${c},'.',1),3,'0') || lpad(split_part(${c},'.',2),3,'0') || lpad(split_part(${c},'.',3),3,'0') || lpad(split_part(${c},'.',4),3,'0') ELSE COALESCE(${c}, '') END`;
async function sortKey(c: Case, by: string): Promise<string> {
  const own: Record<string, string> = { time: "ts", no: "id", item: "item", src: V4("src"), dst: V4("dst"), proto: "COALESCE(col_protocol, '')", len: "len", info: "COALESCE(col_info, '')" };
  if (own[by]) return own[by];
  const x = await c.column(by);
  return x.num ? `COALESCE(TRY_CAST(${x.sql} AS DOUBLE), -1)` : `COALESCE(${x.sql}, '')`;
}
const orderBy = (key: string, down: boolean) => (key === "ts" ? `ts ${down ? "DESC, id DESC" : ", id"}` : `${key}${down ? " DESC" : ""}, ts, id`);

export async function packetList(c: Case, filter: string, offset: number, limit: number, only?: "engine", sort: Sort = { by: "time", down: false }, cols: string[] = []) {
  const start = performance.now();
  const w = await c.where(filter, only), key = await sortKey(c, sort.by);
  const extra = await Promise.all(cols.slice(0, 12).map((x) => c.column(x)));
  const [total, ids] = await Promise.all([
    c.facts.one<{ n: number; t0: number | null; t1: number | null; bytes: number | null }>(`SELECT count(*)::INTEGER n, (min(ts)/1000000.0)::DOUBLE t0, (max(ts)/1000000.0)::DOUBLE t1, sum(len)::BIGINT bytes FROM packets WHERE ${w.sql}`),
    // The wanted rows are found on narrow columns first. The wide ones are read for those rows only.
    c.facts.numbers(`SELECT id FROM packets WHERE ${w.sql} ORDER BY ${orderBy(key, sort.down)} LIMIT ${limit + (offset ? 1 : 0)} OFFSET ${Math.max(0, offset - 1)}`),
  ]);
  const found = ids.length ? await c.facts.rows(`SELECT ${LIST}${extra.map((x, i) => `, ${x.sql} x${i}`).join("")} FROM packets WHERE id IN (${ids.join(",")})`) : [];
  const at = new Map(found.map((r) => [r.id, r])), rows = ids.map((i) => at.get(i)!);
  const before = offset ? rows.shift()?.t ?? null : null;          // the row above this page, for "since the previous displayed packet"
  const prev = new Map(rows.length ? (await c.facts.rows<{ id: number; t: number }>(`SELECT id, (ts/1000000.0)::DOUBLE t FROM packets WHERE id IN (${rows.map((r) => r.id - 1).join(",")})`)).map((r) => [r.id, r.t]) : []);
  const names = await hostNames(c);
  for (const r of rows) {
    r.sn = names(r.item, r.src); r.dn = names(r.item, r.dst); r.pt = prev.get(r.id - 1) ?? null;
    if (r.flag && r.info) r.info = notCaptured(r.info);
    r.item = c.letterOf(r.item);
    if (extra.length) { r.x = extra.map((_, i) => (r[`x${i}`] === null ? "" : String(r[`x${i}`]).replaceAll(SEP, ", "))); for (let i = 0; i < extra.length; i++) delete r[`x${i}`]; }
    delete r.id;
  }
  return { filter, total: total.n, bytes: total.bytes ?? 0, t0: total.t0, t1: total.t1, offset, before, rows, by: w.by, ms: +(performance.now() - start).toFixed(1) };
}

/** The coloring rule of evenly spaced rows, for the colors in the scroll bar. */
export async function minimap(c: Case, filter: string, sort: Sort) {
  const { sql } = await c.where(filter), key = await sortKey(c, sort.by), { n } = await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE ${sql}`), step = Math.max(1, Math.floor(n / 600));
  return { n, step, rules: (await c.facts.rows<{ r: string | null }>(`SELECT r FROM (SELECT color_rule r, row_number() OVER (ORDER BY ${orderBy(key, sort.down)}) - 1 k FROM packets WHERE ${sql}) WHERE k % ${step} = 0 ORDER BY k`)).map((x) => x.r) };
}

/** Rows that stand before (or after) one packet in the sorted list. */
const beside = (key: string, down: boolean, after: boolean) => {
  const [lt, gt] = after ? [">", "<"] : ["<", ">"];
  if (key === "ts") return `(ts ${down ? gt : lt} p.pts OR (ts = p.pts AND id ${down ? gt : lt} p.pid))`;
  return `(${key} ${down ? gt : lt} p.pk OR (${key} = p.pk AND (ts ${lt} p.pts OR (ts = p.pts AND id ${lt} p.pid))))`;
};

/** Where in a filtered list one packet stands. */
export async function positionOf(c: Case, filter: string, letter: string, num: number, sort: Sort = { by: "time", down: false }) {
  const { sql } = await c.where(filter), item = c.item(letter), key = await sortKey(c, sort.by);
  const p = await c.facts.one<{ id: string }>(`SELECT id::VARCHAR id FROM packets WHERE id=${item.id}::BIGINT*4294967296+${num}`);
  if (!p) {
    const gone = item.split && num > 0 && num <= item.split.packets;
    return { index: -1, reason: gone ? `Packet ${num} of item ${letter} is sealed: it lies outside the authorized dates. It was counted and never decoded.` : `Item ${letter} has no packet ${num}.` };
  }
  const r = await c.facts.one<{ n: number; there: boolean }>(`WITH p AS (SELECT ${key} pk, ts pts, id pid FROM packets WHERE id=${p.id}) SELECT count(*) FILTER (${beside(key, sort.down, false)})::INTEGER n, bool_or(id=p.pid) there FROM packets, p WHERE ${sql}`);
  return { index: r.there ? r.n : -1, reason: r.there ? "" : `Packet ${num} of item ${letter} does not match this filter.` };
}

/** Find Packet: the next or previous row of the list that matches, going around at the end. */
export async function findPacket(c: Case, filter: string, how: string, value: string, from: string, back: boolean, sort: Sort) {
  const base = await c.where(filter), key = await sortKey(c, sort.by), v = value.trim();
  if (!v) return { index: -1, reason: "Nothing to look for." };
  let match: string;
  if (how === "text") match = `contains(lower(COALESCE(col_info,'') || ' ' || COALESCE(col_protocol,'') || ' ' || COALESCE(src,'') || ' ' || COALESCE(dst,'')), ${quote(v.toLowerCase())})`;
  else if (how === "hex") {
    const h = v.replace(/[\s:]/g, "");
    if (!/^([0-9a-f]{2})+$/i.test(h)) return { index: -1, reason: "Write whole bytes, for example 47 45 54." };
    match = (await c.where(`frame contains ${h.match(/../g)!.join(":")}${h.length === 2 ? ":" : ""}`)).sql;
  } else match = (await c.where(how === "bytes" ? `frame matches ${text(v.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"))}` : v)).sql;
  const m = /^([A-Z]\d*)-(\d+)$/.exec(from), here = m ? c.item(m[1]).id * 4294967296 + Number(m[2]) : -1;
  const pick = async (cond: string) => (await c.facts.numbers(`${here >= 0 ? `WITH p AS (SELECT ${key} pk, ts pts, id pid FROM packets WHERE id=${here}) ` : ""}SELECT id FROM packets${here >= 0 ? ", p" : ""} WHERE ${base.sql} AND ${match} ${cond} ORDER BY ${key === "ts" || !back ? orderBy(key, sort.down !== back) : `${key}${sort.down ? "" : " DESC"}, ts DESC, id DESC`} LIMIT 1`))[0];
  let hit = here >= 0 ? await pick(`AND ${beside(key, sort.down, !back)}`) : undefined, around = false;
  if (hit === undefined) { hit = await pick(""); around = here >= 0 && hit !== undefined; }
  if (hit === undefined) return { index: -1, reason: "No packet in this list matches." };
  const { item, num } = c.describeId(hit), pos = await positionOf(c, filter, item, num, sort);
  return { ...pos, item, num, around };
}

export const conj = (...parts: string[]) => parts.filter((p) => p.trim()).map((p) => (/\|\|/.test(p) ? `(${p})` : p)).join(" && ");
const ipField = (ip: string) => (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(ip) ? "eth" : ip.includes(":") ? "ipv6" : "ip");
export const addr = (ip: string) => `${ipField(ip)}.addr == ${ip}`;
/** Everything that speaks of a name: lookups, web requests, with or without a port behind the name, and TLS. */
export const nameFilter = (n: string) => `dns.qry.name == ${text(n)} || http.host == ${text(n)} || http.host contains ${text(`${n}:`)} || tls.handshake.extensions_server_name == ${text(n)}`;
const epoch = (ns: bigint) => `${ns / 1_000_000_000n}.${String(ns % 1_000_000_000n).padStart(9, "0")}`;
const text = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;

const STEPS = [1, 2, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400].map((s) => BigInt(s) * 1_000_000_000n);

export async function overview(c: Case, filter: string) {
  const start = performance.now(), f = c.facts;
  const { sql, by } = await c.where(filter);
  const names = await hostNames(c);
  const range = await f.one(`SELECT min(ts)::VARCHAR a, max(ts)::VARCHAR b, count(*)::INTEGER n, sum(len)::BIGINT bytes, count(DISTINCT conv)::INTEGER convs, count(DISTINCT item)::INTEGER items, count(*) FILTER (flag>0)::INTEGER cut FROM packets WHERE ${sql}`);
  if (!range.n) return { filter, empty: true, total: 0, ms: performance.now() - start };
  const a = BigInt(range.a), b = BigInt(range.b), span = b - a || 1n;
  const step = STEPS.find((s) => span / s <= 150n) ?? STEPS[STEPS.length - 1];
  const base = (a / step) * step;
  const both = (col: string) => conj(filter, col);
  const [time, protocols, talkers, servers, asked, items, cookies, codes] = await Promise.all([
    f.rows(`SELECT item, ((ts - ${base})//${step})::INTEGER b, count(*)::INTEGER n, sum(len)::BIGINT bytes FROM packets WHERE ${sql} GROUP BY 1,2 ORDER BY 2`),
    // Counted by conversation: the packets that carry a TLS session count as TLS, not as bare TCP.
    f.rows(`SELECT COALESCE(v.app, x.col_protocol, 'not decoded') p, sum(x.n)::INTEGER n, sum(x.bytes)::BIGINT bytes FROM (SELECT conv, any_value(col_protocol) col_protocol, count(*) n, sum(len) bytes FROM packets WHERE ${sql} GROUP BY 1) x LEFT JOIN convs v USING (conv) GROUP BY 1 ORDER BY 3 DESC LIMIT 14`),
    f.rows(`WITH x AS (SELECT item, src ip, len, true o FROM packets WHERE ${sql} UNION ALL SELECT item, dst, len, false FROM packets WHERE ${sql}) SELECT x.item, x.ip, sum(len)::BIGINT bytes, sum(CASE WHEN o THEN len ELSE 0 END)::BIGINT sent, count(*)::INTEGER n FROM x JOIN hosts h USING (item, ip) WHERE h.local GROUP BY 1,2 ORDER BY 3 DESC LIMIT 12`),
    f.rows(`WITH x AS (SELECT item, src ip, len FROM packets WHERE ${sql} UNION ALL SELECT item, dst, len FROM packets WHERE ${sql}) SELECT arg_max(item, length(h.name)) item, ip, sum(len)::BIGINT bytes, count(*)::INTEGER n, list(DISTINCT item) places FROM x JOIN hosts h USING (item, ip) WHERE NOT h.local AND NOT ${isPrivate("ip")} GROUP BY 2 ORDER BY 3 DESC LIMIT 12`),
    f.rows(`SELECT dns_qry_name q, count(*)::INTEGER n, count(DISTINCT src)::INTEGER who FROM packets WHERE ${sql} AND dns_flags_response=0 AND dns_qry_name IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 12`),
    f.rows(`SELECT item, count(*)::INTEGER n, sum(len)::BIGINT bytes, min(ts)::VARCHAR a, max(ts)::VARCHAR b FROM packets WHERE ${sql} GROUP BY 1 ORDER BY 1`),
    f.one(`SELECT count(DISTINCT src)::INTEGER n FROM packets WHERE ${sql} AND http_cookie IS NOT NULL`),
    f.rows(`SELECT tls_handshake_ja4 j, count(*)::INTEGER n, count(DISTINCT src)::INTEGER who FROM packets WHERE ${sql} AND tls_handshake_ja4 IS NOT NULL GROUP BY 1 ORDER BY 2 DESC LIMIT 8`),
  ]);
  // A server can be the collected device in one item and an outsider in another. The link has to open what the bar counts.
  const own = new Set((await f.rows<{ ip: string }>(`SELECT DISTINCT ip FROM hosts WHERE local`)).map((h) => h.ip));
  const outside = (t: any) => (own.has(t.ip) ? conj(t.places.map((i: number) => `wr.item == "${c.letterOf(i)}"`).join(" || "), addr(t.ip)) : addr(t.ip));
  return {
    filter, total: range.n, bytes: range.bytes, convs: range.convs, cut: range.cut, items: items.map((i) => ({ item: c.letterOf(i.item), n: i.n, bytes: i.bytes, t0: Number(BigInt(i.a) / 1000000n), t1: Number(BigInt(i.b) / 1000000n), filter: both(`wr.item == "${c.letterOf(i.item)}"`) })),
    time: { t0: Number(base / 1_000_000n), step: Number(step / 1_000_000n), end: Number(b / 1_000_000n), rows: time.map((t) => ({ item: c.letterOf(t.item), b: t.b, n: t.n, bytes: t.bytes })) },
    protocols: protocols.map((p) => ({ label: p.p, n: p.n, bytes: p.bytes, filter: both(protocolFilter(p.p)) })),
    talkers: talkers.map((t) => ({ label: names(t.item, t.ip), item: c.letterOf(t.item), ip: t.ip, bytes: t.bytes, sent: t.sent, n: t.n, filter: both(`wr.item == "${c.letterOf(t.item)}" && wr.addr == ${text(t.ip)}`) })),
    servers: servers.map((t) => ({ label: names(t.item, t.ip), ip: t.ip, bytes: t.bytes, n: t.n, filter: both(outside(t)) })),
    names: asked.map((q) => ({ label: q.q, n: q.n, who: q.who, filter: both(`dns.qry.name == ${text(q.q)}`) })),
    prints: codes.map((j) => ({ label: j.j, n: j.n, who: j.who, filter: both(`tls.handshake.ja4 == ${text(j.j)}`) })),
    browsers: cookies.n, by, ms: +(performance.now() - start).toFixed(1),
  };
}
const protocolFilter = (label: string) => `wr.app == ${text(label)}`;
export const timeFilter = (t0: number, t1: number) => `frame.time_epoch >= ${epoch(BigInt(Math.round(t0)) * 1_000_000n)} && frame.time_epoch < ${epoch(BigInt(Math.round(t1)) * 1_000_000n)}`;

// Entity lists and pages ------------------------------------------------------------------------

export async function entities(c: Case, kind: string, search: string) {
  const like = search ? `contains(lower(%), ${quote(search.toLowerCase())})` : "true";
  const m = (...cols: string[]) => (search ? `(${cols.map((x) => like.replace("%", x)).join(" OR ")})` : "true");
  const L = (r: any) => ({ ...r, item: typeof r.item === "number" ? c.letterOf(r.item) : r.item });
  const a = c.analysis;
  if (kind === "device") return (await c.facts.rows(`SELECT item, ip AS id, name, mac, (t0/1000000)::DOUBLE t0, (t1/1000000)::DOUBLE t1, bytes_out AS sent, bytes_in AS received, (packets_out+packets_in)::INTEGER packets, flag::INTEGER flag FROM hosts WHERE local AND ${m("ip", "name", "mac")} ORDER BY sent+received DESC LIMIT 500`)).map(L);
  if (kind === "address") return (await c.facts.rows(`SELECT any_value(item) item, ip AS id, max(name) AS name, count(DISTINCT item)::INTEGER captures, (min(t0)/1000000)::DOUBLE t0, (max(t1)/1000000)::DOUBLE t1, sum(bytes_in)::BIGINT received, sum(bytes_out)::BIGINT sent, sum(packets_out+packets_in)::INTEGER packets FROM hosts WHERE NOT local AND ${m("ip", "name")} GROUP BY ip ORDER BY sum(bytes_in+bytes_out) DESC LIMIT 500`)).map(L);
  if (kind === "name") return (await c.facts.rows(`SELECT n.name AS id, string_agg(DISTINCT n.ip, ', ') ips, count(DISTINCT n.item)::INTEGER captures, sum(n.n)::INTEGER seen, (SELECT count(DISTINCT src)::INTEGER FROM packets p WHERE p.dns_qry_name=n.name AND p.dns_flags_response=0) AS askers FROM ipnames n WHERE ${m("n.name")} GROUP BY 1 ORDER BY 4 DESC LIMIT 300`));
  if (kind === "account") return dedupe((a?.accounts ?? []).filter((x) => !search || `${x.user} ${x.host}`.toLowerCase().includes(search.toLowerCase())).map((x) => ({ ...x, id: x.user, t0: Number(BigInt(x.ts) / 1000000n) })), (x) => `${x.item}|${x.service}|${x.user}|${x.host}`);
  if (kind === "file") return (a?.files ?? []).filter((x) => !search || `${x.name} ${x.sha256} ${x.host}`.toLowerCase().includes(search.toLowerCase())).map((x) => ({ ...x, id: x.sha256, t0: Number(BigInt(x.ts) / 1000000n) }));
  return [];
}
const dedupe = <T>(list: T[], key: (x: T) => string) => [...new Map(list.map((x) => [key(x), x])).values()];

export async function entityPage(c: Case, kind: string, id: string, letter: string) {
  const f = c.facts, a = c.analysis, names = await hostNames(c);
  const facts: { label: string; value: string; filter?: string }[] = [];
  let filter = "", title = id, sub = "";
  const ips: { item: number; ip: string }[] = [];
  if (kind === "device" || kind === "address") {
    const rows = await f.rows(`SELECT * REPLACE (t0::VARCHAR AS t0, t1::VARCHAR AS t1) FROM hosts WHERE ip=${quote(id)}${letter && kind === "device" ? ` AND item=${c.item(letter).id}` : ""} ORDER BY item`);
    if (!rows.length) return null;
    title = names(rows[0].item, id);
    sub = title === id ? "" : id;
    ips.push(...rows.map((r) => ({ item: r.item, ip: id })));
    filter = conj(kind === "device" && letter ? `wr.item == "${letter}"` : "", `wr.addr == ${text(id)}`);
    if (kind === "device") {
      facts.push({ label: "Hardware address", value: rows[0].mac, filter: `wr.item == "${letter}" && eth.src == ${rows[0].mac}` });
      if (parseInt(rows[0].mac.slice(0, 2), 16) & 2) facts.push({ label: "Note", value: "This hardware address was made up by the device itself. It can change from network to network." });
      const l = await f.rows(`SELECT name, num FROM leases WHERE item=${rows[0].item} AND mac=${quote(rows[0].mac)}`);
      for (const x of l) facts.push({ label: "Name it gave", value: x.name, filter: `wr.item == "${letter}" && dhcp.option.hostname == ${text(x.name)}` });
    }
    const other = await f.rows(`SELECT DISTINCT name, how, item, num FROM ipnames WHERE ip=${quote(id)} LIMIT 12`);
    for (const x of other) facts.push({ label: x.how, value: x.name, filter: `wr.item == "${c.letterOf(x.item)}" && frame.number == ${x.num}` });
    const ua = await f.rows(`SELECT item, http_user_agent u, count(*)::INTEGER n FROM packets WHERE src=${quote(id)} AND item IN (${rows.map((r) => r.item).join()}) AND http_user_agent IS NOT NULL GROUP BY 1,2 ORDER BY 3 DESC LIMIT 5`);
    for (const x of ua) facts.push({ label: "Browser or program", value: x.u, filter: `wr.item == "${c.letterOf(x.item)}" && wr.src == ${text(id)} && http.user_agent == ${text(x.u)}` });
    const ja = await f.rows(`SELECT item, tls_handshake_ja4 j, count(*)::INTEGER n FROM packets WHERE src=${quote(id)} AND item IN (${rows.map((r) => r.item).join()}) AND tls_handshake_ja4 IS NOT NULL GROUP BY 1,2 ORDER BY 3 DESC LIMIT 5`);
    for (const x of ja) facts.push({ label: "TLS fingerprint", value: x.j, filter: `wr.item == "${c.letterOf(x.item)}" && wr.src == ${text(id)} && tls.handshake.ja4 == ${text(x.j)}` });
  } else if (kind === "name") {
    filter = nameFilter(id);
    const rows = await f.rows(`SELECT item, ip, how, num, n FROM ipnames WHERE name=${quote(id)} LIMIT 20`);
    for (const x of rows) facts.push({ label: `${x.how}, item ${c.letterOf(x.item)}`, value: x.ip ?? "no address", filter: `wr.item == "${c.letterOf(x.item)}" && frame.number == ${x.num}` });
    ips.push(...dedupe(rows.filter((r) => r.ip).map((r) => ({ item: r.item, ip: r.ip })), (r) => `${r.item}${r.ip}`));   // over Bluetooth a name can come without any address
  } else if (kind === "account") {
    const list = (a?.accounts ?? []).filter((x) => x.user === id);
    if (!list.length) return null;
    filter = list.slice(0, 40).map((x) => `(${x.filter})`).join(" || ");
    for (const x of list.slice(0, 30)) facts.push({ label: `${x.service}, item ${x.item}`, value: `${names(c.names.item(x.item)!, x.client)} to ${x.host}${x.clear ? ", password readable" : ""}`, filter: x.filter });
  } else if (kind === "file") {
    const list = (a?.files ?? []).filter((x) => x.sha256 === id);
    if (!list.length) return null;
    title = list[0].name;
    sub = `SHA-256 ${id}`;
    filter = list.map((x) => `(${x.filter})`).join(" || ");
    facts.push({ label: "Size", value: `${list[0].size.toLocaleString("en-US")} bytes`, filter: list[0].filter }, { label: "Kind", value: list[0].program ? "program" : list[0].type });
    for (const x of list) facts.push({ label: `Transfer, item ${x.item}`, value: `${names(c.names.item(x.item)!, x.from)} to ${names(c.names.item(x.item)!, x.to)} (${x.via.toUpperCase()}${x.inside ? ", " + x.inside : ""})`, filter: x.filter });
  } else return null;

  const peers = ips.length ? await f.rows(`SELECT item, CASE WHEN (a) IN (${ips.map((i) => quote(i.ip)).join()}) THEN b ELSE a END peer, count(*)::INTEGER n, sum(CASE WHEN a IN (${ips.map((i) => quote(i.ip)).join()}) THEN out_bytes ELSE in_bytes END)::BIGINT sent, sum(CASE WHEN a IN (${ips.map((i) => quote(i.ip)).join()}) THEN in_bytes ELSE out_bytes END)::BIGINT received, (min(t0)/1000000)::DOUBLE t0, (max(t1)/1000000)::DOUBLE t1, mode(app) app
    FROM convs WHERE ${ips.map((i) => `(item=${i.item} AND (a=${quote(i.ip)} OR b=${quote(i.ip)}))`).join(" OR ")} GROUP BY 1,2 ORDER BY sent+received DESC LIMIT 25`) : [];
  const who = new Set(ips.map((i) => `${c.letterOf(i.item)}/${i.ip}`));
  const alerts = (a?.alerts ?? []).filter((x) => (kind === "file" ? x.data.sha256 === id : kind === "account" ? x.data.user === id : who.has(`${x.item}/${x.who}`) || who.has(`${x.item}/${x.other}`))).map((x) => x.id);
  const matches = (a?.matches ?? []).filter((x) => [x.a, x.b].some((s) => who.has(`${s.item}/${s.ip}`)));
  const { sql } = await c.where(filter);
  const totals = await f.one(`SELECT count(*)::INTEGER n, sum(len)::BIGINT bytes, (min(ts)/1000000)::DOUBLE t0, (max(ts)/1000000)::DOUBLE t1 FROM packets WHERE ${sql}`);
  return {
    kind, id, letter, title, sub, filter, facts, totals, alerts, matches,
    peers: peers.filter((p) => p.peer).map((p) => ({ item: c.letterOf(p.item), ip: p.peer, name: names(p.item, p.peer), n: p.n, sent: p.sent, received: p.received, t0: p.t0, t1: p.t1, app: p.app, filter: `wr.item == "${c.letterOf(p.item)}" && (${ips.filter((i) => i.item === p.item).map((i) => `wr.addr == ${text(i.ip)}`).join(" || ")}) && wr.addr == ${text(p.peer)}` })),
    files: (a?.files ?? []).filter((x) => who.has(`${x.item}/${x.from}`) || who.has(`${x.item}/${x.to}`)).slice(0, 50),
    accounts: dedupe((a?.accounts ?? []).filter((x) => who.has(`${x.item}/${x.client}`)), (x) => x.service + x.user).slice(0, 20),
  };
}

// Link graph ------------------------------------------------------------------------------------

export interface GraphNode { id: string; kind: "device" | "server" | "account" | "file"; label: string; sub: string; items: string[]; t0: number; weight: number; key: boolean; link: { kind: string; id: string; item: string } }
export interface GraphEdge { id: string; a: string; b: string; kind: "traffic" | "login" | "file" | "same"; t0: number; bytes: number; times: [number, number][]; filter: string; label: string; key: boolean }

export async function graph(c: Case, everything: boolean) {
  const a = c.analysis, names = await hostNames(c), f = c.facts;
  const nodes = new Map<string, GraphNode>(), edges = new Map<string, GraphEdge>();
  const local = new Set((await f.rows(`SELECT item, ip FROM hosts WHERE local`)).map((h) => `${h.item}/${h.ip}`));
  const priv = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd])/.test(ip);
  // The same public address is one node in every capture. Inside addresses belong to their own network.
  const nodeId = (item: number, ip: string) => (priv(ip) ? `${c.letterOf(item)}/${ip}` : ip);
  const node = (item: number, ip: string, t: number) => {
    const id = nodeId(item, ip);
    let n = nodes.get(id);
    // An inside address without a name here may have one in another capture. Say where the name comes from: the two could be different networks.
    let label = names(item, ip);
    if (!n && label === ip && priv(ip)) for (const i of c.items) { const other = names(c.names.item(i.letter)!, ip); if (other !== ip) { label = `${ip}, in ${i.letter} ${other}`; break; } }
    if (!n) nodes.set(id, (n = { id, kind: local.has(`${item}/${ip}`) || priv(ip) ? "device" : "server", label, sub: label.startsWith(ip) ? "" : ip, items: [], t0: t, weight: 0, key: false, link: { kind: local.has(`${item}/${ip}`) ? "device" : "address", id: ip, item: c.letterOf(item) } }));
    if (n.label === ip && label !== ip) { n.label = label; n.sub = ip; }
    if (!n.items.includes(c.letterOf(item))) n.items.push(c.letterOf(item));
    n.t0 = Math.min(n.t0, t);
    return n;
  };
  const strong = (a?.alerts ?? []).filter((x) => x.severity !== "low");
  const key = new Set<string>();
  for (const x of strong) { const i = c.names.item(x.item)!; key.add(nodeId(i, x.who)); if (x.other) key.add(nodeId(i, x.other)); if (x.data.host && /^[\d.]+$/.test(x.data.host)) key.add(nodeId(i, x.data.host)); }
  for (const m of (a?.matches ?? []).filter((x) => x.confidence !== "low")) for (const s of [m.a, m.b]) key.add(nodeId(c.names.item(s.item)!, s.ip));
  const files = (a?.files ?? []).filter((x) => strong.some((s) => s.data.sha256 === x.sha256));
  for (const x of files) { const i = c.names.item(x.item)!; key.add(nodeId(i, x.from)); key.add(nodeId(i, x.to)); }

  const flows = await f.rows(`SELECT item, a, b, (t0//3600000000000)::INTEGER h, sum(out_bytes+in_bytes)::BIGINT bytes, count(*)::INTEGER n, (min(t0)/1000000)::DOUBLE t0 FROM convs WHERE a NOT IN ('0.0.0.0','255.255.255.255') AND b NOT IN ('0.0.0.0','255.255.255.255') AND (a LIKE '%.%' OR a LIKE '%:%:%') AND NOT regexp_matches(a,'^([0-9a-f]{2}:){5}[0-9a-f]{2}$') GROUP BY 1,2,3,4 ORDER BY 7`);
  const chosen = new Set<string>();
  if (!everything) {
    const sums = new Map<string, number>();
    for (const r of flows) { const x = nodeId(r.item, r.a), y = nodeId(r.item, r.b); if (key.has(x) && key.has(y)) chosen.add(`${x}|${y}`); else if (key.has(x) || key.has(y)) sums.set(`${x}|${y}`, (sums.get(`${x}|${y}`) ?? 0) + r.bytes); }
    for (const [k] of [...sums].sort((p, q) => q[1] - p[1]).slice(0, 36)) chosen.add(k);
  }
  for (const r of flows) {
    const x = nodeId(r.item, r.a), y = nodeId(r.item, r.b), k = `${x}|${y}`;
    if (!everything && !chosen.has(k)) continue;
    let e = edges.get(k);
    if (!e) {
      if (everything && edges.size >= 2500) continue;
      const scope = nodes.has(x) && !priv(r.a) && !priv(r.b) ? "" : `wr.item == "${c.letterOf(r.item)}"`;
      edges.set(k, (e = { id: k, a: x, b: y, kind: "traffic", t0: r.t0, bytes: 0, times: [], filter: conj(scope, `wr.addr == ${text(r.a)} && wr.addr == ${text(r.b)}`), label: "", key: key.has(x) && key.has(y) }));
    }
    node(r.item, r.a, r.t0).weight += r.bytes;
    node(r.item, r.b, r.t0).weight += r.bytes;
    e.bytes += r.bytes;
    const at = r.h * 3600_000, last = e.times[e.times.length - 1];
    if (last && last[0] === at) last[1] += r.bytes; else e.times.push([Math.max(at, r.t0), r.bytes]);
  }
  const ms = (ns: string) => Number(BigInt(ns) / 1_000_000n);
  for (const x of files) {
    const id = `file/${x.sha256}`, i = c.names.item(x.item)!, t = ms(x.ts);
    let n = nodes.get(id);
    if (!n) nodes.set(id, (n = { id, kind: "file", label: x.name, sub: x.sha256.slice(0, 12), items: [], t0: t, weight: x.size, key: true, link: { kind: "file", id: x.sha256, item: x.item } }));
    if (!n.items.includes(x.item)) n.items.push(x.item);
    for (const [ip, way] of [[x.from, "sent"], [x.to, "received"]] as const) {
      const other = node(i, ip, t), k = `${other.id}|${id}`;
      const e = edges.get(k);
      if (e) e.times.push([t, x.size]); else edges.set(k, { id: k, a: way === "sent" ? other.id : id, b: way === "sent" ? id : other.id, kind: "file", t0: t, bytes: x.size, times: [[t, x.size]], filter: x.filter, label: way, key: true });
    }
  }
  for (const x of dedupe((a?.accounts ?? []).filter((y) => y.clear || y.service === "Phone"), (y) => `${y.item}${y.user}${y.client}`)) {
    const id = `account/${x.user}`, i = c.names.item(x.item)!, t = ms(x.ts);
    if (!everything && !key.has(nodeId(i, x.client))) continue;
    if (!nodes.has(id)) nodes.set(id, { id, kind: "account", label: x.user, sub: x.service, items: [x.item], t0: t, weight: 1, key: true, link: { kind: "account", id: x.user, item: x.item } });
    const other = node(i, x.client, t), k = `${other.id}|${id}`;
    if (!edges.has(k)) edges.set(k, { id: k, a: other.id, b: id, kind: "login", t0: t, bytes: 0, times: [[t, 1]], filter: x.filter, label: x.service, key: true });
  }
  for (const m of (a?.matches ?? []).filter((x) => x.confidence !== "low")) {
    const x = nodeId(c.names.item(m.a.item)!, m.a.ip), y = nodeId(c.names.item(m.b.item)!, m.b.ip);
    if (x === y || !nodes.has(x) || !nodes.has(y)) continue;
    const t = Math.max(nodes.get(x)!.t0, nodes.get(y)!.t0);
    edges.set(`same/${m.id}`, { id: `same/${m.id}`, a: x, b: y, kind: "same", t0: t, bytes: 0, times: [[t, 1]], filter: m.for[0]?.proofs.map((p) => `(${p.filter})`).join(" || ") ?? "", label: `same device? ${m.confidence} confidence`, key: true });
  }
  for (const n of nodes.values()) n.key ||= key.has(n.id);
  const all = [...edges.values()];
  return { nodes: [...nodes.values()], edges: all, t0: Math.min(...all.map((e) => e.t0)), t1: Math.max(...all.map((e) => e.times[e.times.length - 1][0])) , everything };
}

// Exports ---------------------------------------------------------------------------------------

/** A cell that begins like a formula is quoted, so that no spreadsheet runs it. */
export function csvCell(v: unknown): string {
  let s = v === null || v === undefined ? "" : String(v);
  if (/^[=+\-@\t\r]/.test(s) && !/^-?\d+(\.\d+)?$/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) || s.startsWith("'") ? `"${s.replace(/"/g, '""')}"` : s;
}

export async function exportRows(c: Case, filter: string, format: "csv" | "splunk" | "json" | "txt", limit = 500_000): Promise<string> {
  const { sql } = await c.where(filter);
  const rows = await c.facts.rows(`SELECT item, num, ts::VARCHAR ts, src, dst, sport, dport, col_protocol protocol, len, dns_qry_name, http_host, http_request_method, http_request_uri, tls_handshake_extensions_server_name AS sni, tls_handshake_ja4 AS ja4, col_info info FROM packets WHERE ${sql} ORDER BY packets.ts, id LIMIT ${limit}`);
  const time = (ns: string) => new Date(Number(BigInt(ns) / 1_000_000n)).toISOString();
  if (format === "splunk") return rows.map((r) => { const { ts, item, ...rest } = r; const event = Object.fromEntries(Object.entries({ item: c.letterOf(item), ...rest }).filter(([, v]) => v !== null)); return JSON.stringify({ time: Number(BigInt(ts) / 1000n) / 1e6, source: `wiretrail:${c.info.id}`, sourcetype: "wiretrail:packet", event }); }).join("\n") + "\n";
  if (format === "json") return rows.map((r) => { const { item, num, ts, ...rest } = r; return JSON.stringify({ item: c.letterOf(item), packet: num, time: time(ts), ...Object.fromEntries(Object.entries(rest).filter(([, v]) => v !== null)) }); }).join("\n") + "\n";
  if (format === "txt") { const w = (v: unknown, n: number) => String(v ?? "").padEnd(n); return [w("Item", 5) + w("No.", 10) + w("Time (UTC)", 26) + w("Source", 24) + w("Destination", 24) + w("Protocol", 10) + w("Length", 8) + "Info", ...rows.map((r) => w(c.letterOf(r.item), 5) + w(r.num, 10) + w(time(r.ts).replace("T", " "), 26) + w(r.src, 24) + w(r.dst, 24) + w(r.protocol, 10) + w(r.len, 8) + (r.info ?? ""))].join("\r\n") + "\r\n"; }
  const head = ["item", "packet", "time_utc", ...Object.keys(rows[0] ?? {}).filter((k) => !["item", "num", "ts"].includes(k))];
  return "\ufeff" + [head.join(","), ...rows.map((r) => { const { item, num, ts, ...rest } = r; return [c.letterOf(item), num, time(ts), ...Object.values(rest)].map(csvCell).join(","); })].join("\r\n") + "\r\n";
}
