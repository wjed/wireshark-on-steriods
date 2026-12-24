// What someone needs to know first about a capture, the identifiers worth following, and a check of
// a person's own list against all of it. Everything is counted from the packets and opens them.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { hostNames, isPrivate } from "./analysis.ts";
import type { Case } from "./case.ts";
import { count, mb, plural } from "./detect.ts";
import { quote } from "./facts.ts";
import { addr, conj, csvCell, nameFilter, timeFilter } from "./views.ts";

const t = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
const utc = (ms: number, n = 16) => new Date(ms).toISOString().replace("T", " ").slice(0, n);
const span = (s: number) => (s >= 172800 ? `${(s / 86400).toFixed(1)} days` : s >= 5400 ? `${(s / 3600).toFixed(1)} hours` : s >= 90 ? `${Math.round(s / 60)} minutes` : `${s.toFixed(s < 10 ? 1 : 0)} seconds`);
const inItem = (c: Case, i: number, f: string) => conj(c.items.length > 1 ? `wr.item == "${c.letterOf(i)}"` : "", f);
/** Protocols whose content cannot be read without keys. */
const SEALED = `(regexp_matches(app, '^(TLS|SSL|DTLS|QUIC|SSH|ESP|ISAKMP|IKE|WireGuard|OpenVPN|STUN|SRTP)'))`;

export interface Line { label: string; value: string; filter?: string; note?: string; alert?: string }
export interface Answer { id: string; question: string; answer: string; tone: "ok" | "look" | "warn"; lines: Line[] }

export async function firstLook(c: Case): Promise<{ answers: Answer[]; asks: { what: string; why: string; when: string; filter: string }[]; ms: number }> {
  const start = performance.now(), f = c.facts, a = c.analysis, names = await hostNames(c), out: Answer[] = [];
  const label = (i: number, ip: string) => { const n = names(i, ip); return n === ip ? ip : `${n} (${ip})`; };
  const [items, gaps, lost, cut, one, kinds, who, servers, single, odd, bare, long, dnsFail, headless, asking] = await Promise.all([
    f.rows(`SELECT item, count(*)::INTEGER n, sum(len)::BIGINT b, (min(ts)/1e6)::DOUBLE t0, (max(ts)/1e6)::DOUBLE t1 FROM packets GROUP BY 1 ORDER BY 1`),
    f.rows(`SELECT item, (arg_max(p, g)/1e6)::DOUBLE a, (arg_max(ts, g)/1e6)::DOUBLE b, (max(g)/1e9)::DOUBLE s, (median(g)/1e9)::DOUBLE usual FROM (SELECT item, ts, lag(ts) OVER (PARTITION BY item ORDER BY ts) p, ts - lag(ts) OVER (PARTITION BY item ORDER BY ts) g FROM packets) WHERE g IS NOT NULL GROUP BY 1 ORDER BY 1`),
    f.rows(`SELECT item, count(*)::INTEGER n FROM packets WHERE contains(expert, 'Previous segment') GROUP BY 1`),
    f.rows(`SELECT item, count(*)::INTEGER n, max(caplen) cap FROM packets WHERE caplen < len AND flag = 0 GROUP BY 1`),
    f.rows(`SELECT item, count(*)::INTEGER n, count(*) FILTER (packets > 2 AND NOT answered AND (in_bytes = 0 OR out_bytes = 0))::INTEGER o FROM convs WHERE proto='tcp' GROUP BY 1`),
    f.one(`SELECT sum(bytes)::BIGINT total, COALESCE(sum(bytes) FILTER (flag > 0),0)::BIGINT held, COALESCE(sum(bytes) FILTER (flag = 0 AND ${SEALED}),0)::BIGINT sealed, COALESCE(sum(bytes) FILTER (flag = 0 AND (app IS NULL OR app IN ('TCP','UDP'))),0)::BIGINT plain FROM convs`),
    f.rows(`SELECT item, ip, name, (bytes_out+bytes_in)::BIGINT b, count(*) OVER ()::INTEGER total, count(*) FILTER (name <> '') OVER ()::INTEGER named FROM hosts WHERE local ORDER BY b DESC LIMIT 5`),
    f.rows(`SELECT COALESCE((SELECT arg_max(h.item, length(h.name)) FROM hosts h WHERE h.ip=v.b), any_value(v.item)) item, b ip, sum(out_bytes)::BIGINT o, sum(in_bytes)::BIGINT i, count(DISTINCT a)::INTEGER who, count(*) OVER ()::INTEGER total FROM convs v WHERE conv IN (SELECT conv FROM packets WHERE ip_src IS NOT NULL OR ipv6_src IS NOT NULL) AND NOT ${isPrivate("b")} AND EXISTS (SELECT 1 FROM hosts h WHERE h.item=v.item AND h.ip=v.a AND h.local) GROUP BY 2 ORDER BY o DESC LIMIT 6`),
    f.rows(`SELECT v.item, v.a, v.b, count(*)::INTEGER n, sum(out_bytes)::BIGINT o, sum(in_bytes)::BIGINT i, (min(t0)/1e6)::DOUBLE t0 FROM convs v JOIN (SELECT item, b FROM convs WHERE NOT ${isPrivate("b")} AND proto='tcp' AND answered GROUP BY 1,2 HAVING count(DISTINCT a)=1) s ON s.item=v.item AND s.b=v.b JOIN (SELECT item FROM hosts WHERE local GROUP BY 1 HAVING count(*) >= 5) big ON big.item=v.item GROUP BY 1,2,3 ORDER BY o+i DESC LIMIT 8`),
    f.rows(`SELECT item, app, bport, a, b, count(*)::INTEGER n, sum(bytes)::BIGINT bytes FROM convs WHERE answered AND proto='tcp' AND flag=0 AND ((app LIKE 'TLS%' AND bport NOT IN (443,465,563,587,636,853,989,990,993,995,3389,5061,5223,8443,9443)) OR (app='HTTP' AND bport NOT IN (80,3128,5000,8000,8008,8080,8081,8088,8888)) OR (app LIKE 'SSH%' AND bport<>22) OR (app='DNS' AND bport NOT IN (53,853,5353))) GROUP BY 1,2,3,4,5 ORDER BY bytes DESC LIMIT 8`),
    f.rows(`SELECT v.item, v.a, v.b, v.bport, count(*)::INTEGER n, sum(bytes)::BIGINT bytes FROM convs v WHERE v.answered AND v.proto='tcp' AND v.flag=0 AND NOT ${isPrivate("v.b")} AND v.sni IS NULL AND v.host IS NULL AND NOT EXISTS (SELECT 1 FROM ipnames n WHERE n.item=v.item AND n.ip=v.b) AND EXISTS (SELECT 1 FROM hosts h WHERE h.item=v.item AND h.ip=v.a AND h.local) GROUP BY 1,2,3,4 ORDER BY bytes DESC LIMIT 8`),
    f.rows(`SELECT item, a, b, bport, app, conv, ((t1-t0)/1e9)::DOUBLE s, bytes FROM convs WHERE proto='tcp' AND t1-t0 > 3600000000000 ORDER BY t1-t0 DESC LIMIT 5`),
    f.rows(`SELECT item, dst ip, count(*)::INTEGER n, count(DISTINCT dns_qry_name)::INTEGER names FROM packets WHERE dns_flags_response=1 AND dns_flags_rcode=3 GROUP BY 1,2 HAVING count(*) >= 20 ORDER BY 3 DESC LIMIT 5`),
    f.rows(`WITH s AS (SELECT conv, any_value(item) item, bool_or((tcp_flags & 2) = 2) began FROM packets WHERE tcp_flags IS NOT NULL AND flag=0 GROUP BY 1) SELECT item, count(*)::INTEGER n, count(*) FILTER (NOT began)::INTEGER o FROM s GROUP BY 1 HAVING o > 0 AND o > n * 0.2 ORDER BY 1`),
    f.rows(`SELECT item, eth_src mac, count(*)::INTEGER n FROM packets WHERE src='0.0.0.0' AND eth_src IS NOT NULL AND NOT EXISTS (SELECT 1 FROM hosts h WHERE h.item=packets.item AND h.mac=packets.eth_src) GROUP BY 1,2 ORDER BY 3 DESC LIMIT 5`),
  ]);
  const add = (id: string, question: string, answer: string, tone: Answer["tone"], lines: Line[]) => out.push({ id, question, answer, tone, lines });
  const total = items.reduce((x, r) => x + r.n, 0), t0 = Math.min(...items.map((r) => r.t0)), t1 = Math.max(...items.map((r) => r.t1));

  add("what", "What is this?", `${plural(items.length, "capture")}, ${plural(total, "packet")}, ${mb(items.reduce((x, r) => x + r.b, 0))}, from ${utc(t0)} to ${utc(t1)} UTC.`, "ok", items.map((r) => { const i = c.items[r.item - 1]; return { label: `${i.letter}: ${i.title}`, value: `${plural(r.n, "packet")}, ${utc(r.t0)} to ${utc(r.t1)} UTC (${span((r.t1 - r.t0) / 1000)})`, filter: `wr.item == "${i.letter}"` }; }));

  // How far the capture can be trusted comes before what it says.
  const q: Line[] = [];
  const length = (i: number) => { const r = items.find((x) => x.item === i); return r ? (r.t1 - r.t0) / 1000 : 0; };
  for (const r of gaps) if ((r.s > 3600 && r.s > 200 * Math.max(r.usual, 0.01)) || (r.s > 60 && r.s > length(r.item) / 2)) q.push({ label: `Item ${c.letterOf(r.item)}, longest silence`, value: `${span(r.s)}, from ${utc(r.a)} to ${utc(r.b)} UTC`, note: "Nobody was active, or nothing was recorded. The capture cannot tell which.", filter: conj(`wr.item == "${c.letterOf(r.item)}"`, timeFilter(Math.floor(r.a), Math.ceil(r.b) + 1)) });
  for (const r of lost) q.push({ label: `Item ${c.letterOf(r.item)}, missing pieces`, value: `${plural(r.n, "place")} where the decoder saw a gap in a connection`, note: "Files and pages that cross such a gap may be incomplete.", filter: inItem(c, r.item, "tcp.analysis.lost_segment") });
  for (const r of cut) q.push({ label: `Item ${c.letterOf(r.item)}, packets cut short`, value: `${plural(r.n, "packet")} recorded only up to ${count(r.cap)} bytes`, note: "The recorder was set to keep the beginning of each packet.", filter: `wr.item == "${c.letterOf(r.item)}" && frame.cap_len == ${r.cap}` });
  for (const r of items) if (r.n < 50) q.push({ label: `Item ${c.letterOf(r.item)}, very short`, value: `Only ${plural(r.n, "packet")}`, note: "A piece this small shows a moment, not what came before or after." });
  for (const r of headless) q.push({ label: `Item ${c.letterOf(r.item)}, no beginning`, value: `${count(r.o)} of ${plural(r.n, "TCP connection")} had begun before the recording, or their beginning is missing`, note: "What was said before cannot be known from this file.", filter: "" });
  for (const r of one) if (r.o > 20 && r.o / r.n > 0.2) q.push({ label: `Item ${c.letterOf(r.item)}, one side only`, value: `${count(r.o)} of ${plural(r.n, "TCP connection")} show only one direction`, note: "The recorder may have seen only half of the traffic." });
  for (const i of c.items) { const s = i.split; if (!s) continue; if (s.truncated) q.push({ label: `Item ${i.letter}, file cut off`, value: `The file ends in the middle of a packet, ${count(s.bytesLeft)} bytes could not be read` }); if (i.clockOffsetNs !== "0") q.push({ label: `Item ${i.letter}, clock`, value: `Corrected by ${Number(BigInt(i.clockOffsetNs)) / 1e9} seconds` }); if (s.sealed) q.push({ label: `Item ${i.letter}, sealed`, value: `${plural(s.sealed, "packet")} outside the authorized dates are not part of anything here` }); }
  for (const k of a?.links.clocks ?? []) q.push({ label: `Clocks of ${k.a} and ${k.b}`, value: `${Math.abs(Math.round(k.medianMs))} ms apart, judged by ${plural(k.connections, "connection")} seen in both` });
  add("trust", "Is it complete, and are the times right?", q.length ? `${plural(q.length, "remark")} to keep in mind before drawing conclusions from something that is missing.` : "No sign that something is missing: no gaps in connections, no packets cut short, no long silence. That does not prove that it is complete.", q.some((x) => /missing|cut|one side/.test(x.label)) ? "warn" : q.length ? "look" : "ok", q);

  const share = (n: number) => `${((n / Math.max(1, kinds.total)) * 100).toFixed(n && n / kinds.total < 0.01 ? 2 : 0)}%`, open = kinds.total - kinds.held - kinds.sealed - kinds.plain;
  add("read", "How much of it can be read?", `${share(open)} of the data is readable, ${share(kinds.sealed)} is encrypted${kinds.held ? `, ${share(kinds.held)} was withheld under the authority` : ""}.`, open / Math.max(1, kinds.total) < 0.2 ? "look" : "ok", [
    { label: "Readable", value: `${mb(open)}`, note: "Names, pages, files and mail can be opened" }, { label: "Encrypted", value: mb(kinds.sealed), note: "Who, when, how much and often the server's name are visible. The content is not, unless keys came with the evidence" },
    ...(kinds.plain ? [{ label: "Not recognized", value: mb(kinds.plain), note: "Connections without data, and protocols the decoder does not know" }] : []), ...(kinds.held ? [{ label: "Withheld", value: mb(kinds.held), note: "Addressing only, as the authority says" }] : [])]);

  if (who.length) add("who", "Whose devices are in it?", `${plural(who[0].total, "device")} on the inside, ${count(who[0].named)} with a name. ${asking.length ? ` ${plural(asking.length, "more device")} only asked for an address.` : ""} An address stands for a device, not for a person.`, "ok", [...who.map((r) => ({ label: label(r.item, r.ip), value: `${mb(r.b)}, item ${c.letterOf(r.item)}`, filter: inItem(c, r.item, `wr.addr == ${t(r.ip)}`) })), ...asking.map((r) => ({ label: r.mac, value: `asked for an address, and sent nothing under one, item ${c.letterOf(r.item)}`, filter: inItem(c, r.item, `eth.src == ${r.mac}`) }))]);
  if (servers.length) add("where", "Where did the data go?", `To ${plural(servers[0].total, "outside address")}. These received the most.`, "ok", servers.map((r) => ({ label: label(r.item, r.ip), value: `${mb(r.o)} sent there by ${plural(r.who, "device")}, ${mb(r.i)} back`, filter: addr(r.ip) })));
  if (single.length) add("only", "What does only one device do?", "Outside servers that a single device talks to, while others on the same network do not. Ordinary software is shared, so these are worth a look.", "look", single.map((r) => ({ label: `${names(r.item, r.a)} to ${label(r.item, r.b)}`, value: `${plural(r.n, "connection")}, ${mb(r.o)} sent, ${mb(r.i)} received, first ${utc(r.t0)}`, filter: inItem(c, r.item, `wr.addr == ${t(r.a)} && wr.addr == ${t(r.b)}`) })));

  const strange: Line[] = [
    ...odd.map((r) => ({ label: `${r.app} on port ${r.bport}`, value: `${label(r.item, r.a)} to ${label(r.item, r.b)}, ${plural(r.n, "connection")}, ${mb(r.bytes)}`, note: "This protocol usually uses another port.", filter: inItem(c, r.item, `wr.addr == ${t(r.a)} && wr.addr == ${t(r.b)} && tcp.port == ${r.bport}`) })),
    ...bare.map((r) => ({ label: `No name for ${r.b}`, value: `${label(r.item, r.a)} connected to it ${r.n === 1 ? "once" : `${count(r.n)} times`} on port ${r.bport}, ${mb(r.bytes)}`, note: "Nobody asked for its name in this capture. The lookup may have happened before, or there was none.", filter: inItem(c, r.item, `wr.addr == ${t(r.a)} && wr.addr == ${t(r.b)}`) })),
    ...long.map((r) => ({ label: `Open for ${span(r.s)}`, value: `${label(r.item, r.a)} to ${label(r.item, r.b)}, port ${r.bport}, ${mb(r.bytes)}`, filter: `wr.conv == ${r.conv}` })),
    ...dnsFail.map((r) => ({ label: "Names that do not exist", value: `${label(r.item, r.ip)} got ${plural(r.n, "answer")} "no such name" for ${plural(r.names, "different name")}`, filter: inItem(c, r.item, `dns.flags.rcode == 3 && wr.dst == ${t(r.ip)}`) })),
  ];
  add("odd", "Is anything technically unusual?", strange.length ? `${plural(strange.length, "thing")} that ordinary software rarely does. None of them proves anything.` : "No protocol on an odd port, no nameless servers, no connection longer than an hour.", strange.length ? "look" : "ok", strange);

  if (a) {
    const strong = a.alerts.filter((x) => x.severity !== "low").slice(0, 8);
    add("alerts", "What did the detectors notice?", strong.length ? `${plural(a.alerts.filter((x) => x.severity === "serious").length, "serious alert")} and ${count(a.alerts.filter((x) => x.severity === "notable").length)} notable.` : "Nothing serious. That is not proof that nothing happened.", strong.some((x) => x.severity === "serious") ? "warn" : strong.length ? "look" : "ok", strong.map((x) => ({ label: x.title, value: x.why[0] ?? "", filter: x.proof.filter, alert: x.id })));
    const files = [...new Map(a.files.map((x) => [x.sha256, x])).values()], clear = a.accounts.filter((x) => x.clear);
    add("things", "What can be taken out of it?", `${plural(files.length, "file")}, ${plural(clear.length, "readable login")}${clear.length > 12 ? " (12 are listed, all are under Indicators)" : ""}, ${plural(a.calls.length, "call")}.`, clear.length || files.some((x) => x.program) ? "look" : "ok", [
      ...files.filter((x) => x.program).slice(0, 4).map((x) => ({ label: `Program: ${x.name}`, value: `${mb(x.size)} from ${x.host || x.from}, SHA-256 ${x.sha256.slice(0, 16)}...`, filter: x.filter })), ...files.filter((x) => !x.program).sort((x, y) => y.size - x.size).slice(0, 4).map((x) => ({ label: `File: ${x.name}`, value: `${mb(x.size)}, ${x.via.toUpperCase()}`, filter: x.filter })),
      ...clear.slice(0, 12).map((x) => ({ label: `${x.service.replace(/ login$/, "")} login: ${x.user}`, value: `${label(c.names.item(x.item)!, x.client)} at ${x.host}`, filter: x.filter })), ...a.calls.slice(0, 3).map((x) => ({ label: `Call ${x.from} to ${x.to}`, value: `${Math.round(x.seconds)} seconds${x.audio ? ", can be played" : ""}`, filter: x.filter }))]);
  }
  add("limits", "What can it not tell?", "Who sat at the keyboard, and what happened outside the recorded network or time.", "ok", [
    { label: "People", value: "Names come from devices and servers. They can be wrong, shared or faked." }, ...(kinds.sealed ? [{ label: "Encrypted content", value: `${mb(kinds.sealed)} show that data moved, not what it was.` }] : []), { label: "Other networks", value: "A phone on mobile data, or a second network, leaves no trace here." }]);

  // Records that others hold. An address alone is not enough: providers need the exact time, and often the port.
  const asks: { what: string; why: string; when: string; filter: string }[] = [], seen = new Set<string>();
  for (const x of (a?.alerts ?? []).filter((y) => y.severity !== "low")) {
    const i = c.names.item(x.item)!, when = `${utc(Number(BigInt(x.start) / 1000000n), 19)} to ${utc(Number(BigInt(x.end) / 1000000n), 19)} UTC`;
    if (x.other && /^[\d.]+$/.test(x.other) && !seen.has(x.other) && !(await f.one(`SELECT ${isPrivate(quote(x.other))} p`)).p) { seen.add(x.other); const p = await f.one(`SELECT string_agg(DISTINCT bport::VARCHAR, ', ') p FROM convs WHERE item=${i} AND b=${quote(x.other)}`); asks.push({ what: `Who ran ${names(i, x.other)} (${x.other}${p.p ? `, port ${p.p.split(", ").slice(0, 4).join(", ")}` : ""})`, why: x.title, when, filter: inItem(c, i, `wr.addr == ${t(x.other)}`) }); }
    if (x.detector === "chat") for (const p of x.data.people) if (!seen.has(p.ip)) { seen.add(p.ip); asks.push({ what: `Subscriber of ${p.ip}, who wrote as ${p.name}`, why: x.title, when, filter: inItem(c, i, `wr.addr == ${t(p.ip)}`) }); }
    if (x.detector === "call") for (const n of (a?.calls ?? []).filter((y) => y.id === x.data.call).flatMap((y) => [y.from, y.to]).filter((y) => y !== "?")) if (!seen.has(n)) { seen.add(n); asks.push({ what: `Subscriber of phone number ${n}`, why: x.title, when, filter: x.proof.filter }); }
    if (x.data.user && !seen.has(x.data.user)) { seen.add(x.data.user); asks.push({ what: `Account ${x.data.user}${x.otherName ? ` at ${x.otherName}` : ""}: owner and login history`, why: x.title, when, filter: x.proof.filter }); }
    if (!seen.has(`${x.item}/${x.who}`) && x.who && x.severity === "serious" && /^(10\.|192\.168|172\.)/.test(x.who)) { seen.add(`${x.item}/${x.who}`); const m = await f.one(`SELECT mac FROM hosts WHERE item=${i} AND ip=${quote(x.who)} AND local AND mac NOT IN (SELECT mac FROM hosts WHERE item=${i} AND mac IS NOT NULL AND ip LIKE '%.%' GROUP BY 1 HAVING count(*) > 1) LIMIT 1`); if (!m) continue; /* seen through a router: that is not its own hardware address */ asks.push({ what: `The computer behind ${label(i, x.who)}${m?.mac ? `, hardware address ${m.mac}` : ""}: who used it, and its own logs`, why: x.title, when, filter: inItem(c, i, `wr.addr == ${t(x.who)}`) }); }
  }
  return { answers: out, asks: asks.slice(0, 24), ms: Math.round(performance.now() - start) };
}

// Indicators -----------------------------------------------------------------------------------------

export interface Indicator { kind: string; value: string; n: number; items: string[]; t0: number; t1: number; note: string; severity: string; filter: string; sha1?: string; md5?: string }
const KINDS: Record<string, string> = { ip: "Outside address", domain: "Name", url: "Web address", email: "Mail address", account: "Account", phone: "Phone number", file: "File", mac: "Hardware address", ja4: "TLS fingerprint", agent: "Browser or program" };
export const indicatorKinds = KINDS;

/** Every identifier in the case that means something outside of it. */
export async function indicators(c: Case): Promise<Indicator[]> {
  const f = c.facts, a = c.analysis, out: Indicator[] = [], alerts = (a?.alerts ?? []).filter((x) => x.severity !== "low"), worst = (hit: (x: (typeof alerts)[number]) => boolean) => { const l = alerts.filter(hit); return l.some((x) => x.severity === "serious") ? "serious" : l.length ? "notable" : ""; };
  const its = (l: number[]) => [...new Set(l)].sort((x, y) => x - y).map((i) => c.letterOf(i)), LIM = 3000, time = `(min(ts)/1e6)::DOUBLE t0, (max(ts)/1e6)::DOUBLE t1, count(*)::INTEGER n, list(DISTINCT item) items`;
  const [ips, names, urls, macs, ja, ua] = await Promise.all([
    f.rows(`SELECT b ip, (min(t0)/1e6)::DOUBLE t0, (max(t1)/1e6)::DOUBLE t1, sum(packets)::INTEGER n, list(DISTINCT item) items, count(DISTINCT a)::INTEGER who, sum(out_bytes)::BIGINT o, (SELECT string_agg(DISTINCT name, ', ') FROM ipnames x WHERE x.ip=b) nm FROM (SELECT item, a, b, t0, t1, packets, out_bytes FROM convs WHERE conv IN (SELECT conv FROM packets WHERE ip_src IS NOT NULL OR ipv6_src IS NOT NULL) UNION ALL SELECT item, b, a, t0, t1, packets, in_bytes FROM convs WHERE a <> b AND conv IN (SELECT conv FROM packets WHERE ip_src IS NOT NULL OR ipv6_src IS NOT NULL)) WHERE NOT ${isPrivate("b")} AND (b LIKE '%.%' OR b LIKE '%:%:%') AND NOT regexp_matches(b,'^([0-9a-f]{2}:){5}[0-9a-f]{2}$') AND b NOT IN ('255.255.255.255','0.0.0.0') AND NOT regexp_matches(b, '^(22[4-9]|23[0-9])[.]|^ff') GROUP BY 1 ORDER BY o DESC LIMIT ${LIM}`),
    f.rows(`SELECT name, min(first)::DOUBLE t0, max(last)::DOUBLE t1, sum(n)::INTEGER n, list(DISTINCT item) items, string_agg(DISTINCT how, ', ') how FROM (SELECT item, lower(dns_qry_name) AS name, 'looked up' how, count(*) n, min(ts)/1e6 AS first, max(ts)/1e6 AS last FROM packets WHERE dns_qry_name IS NOT NULL GROUP BY 1,2 UNION ALL SELECT item, lower(CASE WHEN NOT starts_with(http_host, '[') THEN split_part(http_host,':',1) END), 'web', count(*), min(ts)/1e6, max(ts)/1e6 FROM packets WHERE http_host IS NOT NULL GROUP BY 1,2 UNION ALL SELECT item, lower(sni), 'TLS', count(*), min(ts)/1e6, max(ts)/1e6 FROM (SELECT item, ts, unnest(string_split(tls_handshake_extensions_server_name, chr(31))) sni FROM packets WHERE tls_handshake_extensions_server_name IS NOT NULL) GROUP BY 1,2) WHERE name <> '' GROUP BY 1 ORDER BY 4 DESC LIMIT ${LIM}`),
    f.rows(`SELECT http_host || http_request_uri u, any_value(http_host) h, any_value(http_request_uri) p, any_value(http_request_method) m, ${time} FROM packets WHERE http_request_uri IS NOT NULL AND http_host IS NOT NULL GROUP BY 1 ORDER BY 7 LIMIT ${LIM}`),
    f.rows(`SELECT mac, any_value(name) nm, list(DISTINCT item) items, (min(t0)/1e6)::DOUBLE t0, (max(t1)/1e6)::DOUBLE t1, sum(packets_out+packets_in)::INTEGER n FROM hosts WHERE local AND mac IS NOT NULL GROUP BY 1 LIMIT ${LIM}`),
    f.rows(`SELECT j, count(DISTINCT src)::INTEGER who, ${time} FROM (SELECT item, ts, src, unnest(string_split(tls_handshake_ja4, chr(31))) j FROM packets WHERE tls_handshake_ja4 IS NOT NULL) GROUP BY 1 LIMIT ${LIM}`),
    f.rows(`SELECT http_user_agent u, count(DISTINCT src)::INTEGER who, ${time} FROM packets WHERE http_user_agent IS NOT NULL GROUP BY 1 LIMIT ${LIM}`),
  ]);
  const zones = alerts.filter((x) => x.detector === "dns").map((x) => String(x.data.zone ?? "")).filter(Boolean);
  for (const r of ips) out.push({ kind: "ip", value: r.ip, n: r.n, items: its(r.items), t0: r.t0, t1: r.t1, note: [r.nm, `${plural(r.who, "device")} talked to it`, `${mb(r.o)} sent there`].filter(Boolean).join(", "), severity: worst((x) => x.other === r.ip || x.who === r.ip), filter: addr(r.ip) });
  // A hidden channel makes hundreds of throwaway names. The part they share is what matters.
  for (const z of new Set(zones.map((x) => x.replace(/^\./, "")))) { const l = names.filter((r) => r.name.endsWith(`.${z}`)); if (l.length) out.push({ kind: "domain", value: z, n: l.reduce((x, r) => x + r.n, 0), items: its(l.flatMap((r) => r.items)), t0: Math.min(...l.map((r) => r.t0)), t1: Math.max(...l.map((r) => r.t1)), note: `${plural(l.length, "different name")} below it, looks like hidden data`, severity: "serious", filter: `dns.qry.name contains ${t(`.${z}`)}` }); }
  for (const r of names) out.push({ kind: "domain", value: r.name, n: r.n, items: its(r.items), t0: r.t0, t1: r.t1, note: r.how, severity: worst((x) => x.otherName === r.name || x.data.host === r.name), filter: nameFilter(r.name) });
  for (const r of urls) out.push({ kind: "url", value: `http://${r.u}`, n: r.n, items: its(r.items), t0: r.t0, t1: r.t1, note: r.m, severity: worst((x) => !!x.data.uri && x.data.uri === r.p), filter: `http.host == ${t(r.h)} && http.request.uri == ${t(r.p)}` });
  for (const r of macs) out.push({ kind: "mac", value: r.mac, n: r.n, items: its(r.items), t0: r.t0, t1: r.t1, note: r.nm ?? "", severity: worst((x) => !!r.nm && x.whoName === r.nm), filter: `eth.addr == ${r.mac}` });
  for (const r of ja) out.push({ kind: "ja4", value: r.j, n: r.n, items: its(r.items), t0: r.t0, t1: r.t1, note: `used by ${plural(r.who, "device")}`, severity: "", filter: `tls.handshake.ja4 == ${t(r.j)}` });
  for (const r of ua) out.push({ kind: "agent", value: r.u, n: r.n, items: its(r.items), t0: r.t0, t1: r.t1, note: `used by ${plural(r.who, "device")}`, severity: "", filter: `http.user_agent == ${t(r.u)}` });
  const ms = (ns: string) => Number(BigInt(ns) / 1000000n), group = <T,>(l: T[], key: (x: T) => string) => { const m = new Map<string, T[]>(); for (const x of l) m.set(key(x), [...(m.get(key(x)) ?? []), x]); return [...m]; };
  const join = (l: string[]) => [...new Set(l)].slice(0, 30).map((x) => `(${x})`).join(" || ");
  for (const [sha, l] of group(a?.files ?? [], (x) => x.sha256)) { const h = hashes(c, sha); out.push({ kind: "file", value: sha, n: l.length, items: [...new Set(l.map((x) => x.item))].sort(), t0: Math.min(...l.map((x) => ms(x.ts))), t1: Math.max(...l.map((x) => ms(x.ts))), note: `${l[0].name}, ${mb(l[0].size)}, moved ${l.length === 1 ? "once" : `${l.length} times`}`, severity: worst((x) => x.data.sha256 === sha), filter: join(l.map((x) => x.filter)), ...h }); }
  for (const [user, l] of group(a?.accounts ?? [], (x) => x.user)) { const mail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(user), phone = l.every((x) => x.service === "Phone"); out.push({ kind: mail ? "email" : phone ? "phone" : "account", value: user, n: l.reduce((y, x) => y + (x.n ?? 1), 0), items: [...new Set(l.map((x) => x.item))].sort(), t0: Math.min(...l.map((x) => ms(x.ts))), t1: Math.max(...l.map((x) => ms(x.until ?? x.ts))), note: [...new Set(l.map((x) => `${x.service}${x.host ? ` at ${x.host}` : ""}${x.clear ? ", password readable" : ""}`))].slice(0, 3).join("; "), severity: worst((x) => x.data.user === user || x.data.from === user || x.data.to === user), filter: join(l.map((x) => x.filter)) }); }
  const rank: Record<string, number> = { serious: 0, notable: 1, "": 2 };
  return out.sort((x, y) => rank[x.severity] - rank[y.severity]);
}
const known = new Map<string, { sha1: string; md5: string }>();
/** Other people's lists often hold older hashes. Worked out from the recovered file. */
function hashes(c: Case, sha: string) {
  let h = known.get(sha);
  if (!h) { const p = path.join(c.dir, "derived", "objects", sha); if (!fs.existsSync(p)) return {}; const b = fs.readFileSync(p); known.set(sha, (h = { sha1: crypto.createHash("sha1").update(b).digest("hex"), md5: crypto.createHash("md5").update(b).digest("hex") })); }
  return h;
}

export interface Hit { asked: string; kind: string; found: boolean; n: number; items: string[]; t0: number | null; t1: number | null; what: string; filter: string }
/** Compares a pasted list with the whole case. Understands [.] and hxxp, which people write so that nobody clicks. */
export async function sweep(c: Case, text: string): Promise<{ hits: Hit[]; ignored: string[]; ms: number }> {
  const start = performance.now(), words = [...new Set(text.slice(0, 2_000_000).split(/[\s,;|"'<>()]+/).map((w) => w.replace(/\[\.\]|\(\.\)|\[dot\]/gi, ".").replace(/\[:\]/g, ":").replace(/\[@\]|\[at\]/gi, "@").replace(/^hxxp/i, "http").replace(/[.:]+$/, "").trim()).filter((w) => w.length > 3))].slice(0, 20_000);
  const list = await indicators(c), f = c.facts, hits: Hit[] = [], ignored: string[] = [], rx = { ip: /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/, mac: /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i, hash: /^([0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})$/i, ja4: /^[a-z]\d{2}[a-z]\d{4}[a-z0-9]{2}_[0-9a-f]{12}_[0-9a-f]{12}$/i, email: /^[^\s@/]+@[^\s@/]+\.[a-z]{2,}$/i, url: /^https?:\/\//i, domain: /^(\*\.)?([a-z0-9_-]+\.)+[a-z][a-z0-9-]{1,}$/i };
  const put = (asked: string, kind: string, l: Indicator[], what = "") => hits.push({ asked, kind, found: l.length > 0, n: l.reduce((x, y) => x + y.n, 0), items: [...new Set(l.flatMap((x) => x.items))].sort(), t0: l.length ? Math.min(...l.map((x) => x.t0)) : null, t1: l.length ? Math.max(...l.map((x) => x.t1)) : null, what: what || l.slice(0, 3).map((x) => (x.value === asked ? x.note : `${x.value}: ${x.note}`)).join("; "), filter: [...new Set(l.slice(0, 25).map((x) => (/\|\||&&/.test(x.filter) ? `(${x.filter})` : x.filter)))].join(" || ") });
  const of = (k: string) => list.filter((x) => x.kind === k), dom = of("domain"), files = of("file"), byIp = words.filter((w) => rx.ip.test(w));
  const ipHits = new Map<string, any>();
  const plain = byIp.filter((w) => !w.includes("/"));
  if (plain.length) for (const r of await f.rows(`WITH w AS (SELECT unnest([${plain.map(quote).join(",")}]) ip) SELECT w.ip, sum(v.packets)::INTEGER n, list(DISTINCT v.item) items, (min(v.t0)/1e6)::DOUBLE t0, (max(v.t1)/1e6)::DOUBLE t1 FROM w JOIN convs v ON v.a=w.ip OR v.b=w.ip GROUP BY 1`)) ipHits.set(r.ip, r);
  const names = await hostNames(c);
  for (const w of words) {
    if (rx.ip.test(w)) {
      if (w.includes("/")) { const { sql } = await c.where(`ip.addr == ${w}`).catch(() => ({ sql: "" })); if (!sql) { ignored.push(w); continue; } const r = await f.one(`SELECT count(*)::INTEGER n, list(DISTINCT item) items, (min(ts)/1e6)::DOUBLE t0, (max(ts)/1e6)::DOUBLE t1 FROM packets WHERE ${sql}`); hits.push({ asked: w, kind: "network", found: !!r.n, n: r.n, items: (r.items ?? []).map((i: number) => c.letterOf(i)).sort(), t0: r.t0, t1: r.t1, what: r.n ? "addresses in this network" : "", filter: r.n ? `ip.addr == ${w}` : "" }); }
      else { const r = ipHits.get(w); hits.push({ asked: w, kind: "address", found: !!r, n: r?.n ?? 0, items: (r?.items ?? []).map((i: number) => c.letterOf(i)).sort(), t0: r?.t0 ?? null, t1: r?.t1 ?? null, what: r ? [...new Set((r.items as number[]).map((i) => names(i, w)))].filter((x) => x !== w).join(", ") : "", filter: r ? addr(w) : "" }); }
    } else if (rx.hash.test(w)) { const h = w.toLowerCase(); put(w, "file hash", files.filter((x) => x.value === h || x.sha1 === h || x.md5 === h)); }
    else if (rx.mac.test(w)) { const m = w.toLowerCase().replace(/-/g, ":"); put(w, "hardware address", of("mac").filter((x) => x.value === m)); }
    else if (rx.ja4.test(w)) put(w, "TLS fingerprint", of("ja4").filter((x) => x.value === w.toLowerCase()));
    else if (rx.url.test(w)) { const u = w.replace(/^https?:\/\//i, ""), host = u.split(/[/:?#]/)[0].toLowerCase(), l = of("url").filter((x) => x.value.slice(7).toLowerCase() === u.toLowerCase()); if (l.length) put(w, "web address", l); else { const d = dom.filter((x) => x.value === host); put(w, "web address", d, d.length ? `only its server ${host} was seen. Over HTTPS the address of the page is not visible` : ""); } }
    else if (rx.email.test(w)) put(w, "mail address", list.filter((x) => (x.kind === "email" || x.kind === "account") && x.value.toLowerCase() === w.toLowerCase()));
    else if (rx.domain.test(w) && !/\.(txt|csv|pdf|docx?|xlsx?|json|log|zip|pcap(ng)?)$/i.test(w)) { const d = w.toLowerCase().replace(/^\*\./, ""); put(w, "name", dom.filter((x) => x.value === d || x.value.endsWith(`.${d}`))); }
    else { const l = list.filter((x) => (x.kind === "account" || x.kind === "phone") && x.value.toLowerCase() === w.toLowerCase()); if (l.length) put(w, KINDS[l[0].kind].toLowerCase(), l); else ignored.push(w); }
  }
  return { hits: hits.sort((x, y) => Number(y.found) - Number(x.found) || y.n - x.n), ignored: ignored.slice(0, 200), ms: Math.round(performance.now() - start) };
}

/** STIX 2.1 observables, or a table. Ids follow the rule of the standard, so two exports of one value agree. */
export async function exportIndicators(c: Case, format: string, kinds: string[]): Promise<string> {
  const list = (await indicators(c)).filter((x) => !kinds.length || kinds.includes(x.kind));
  if (format !== "stix") return "\ufeff" + ["kind,value,packets_or_events,items,first_seen_utc,last_seen_utc,part_of_alert,note,sha1,md5,display_filter", ...list.map((x) => [x.kind, x.value, x.n, x.items.join(" "), new Date(x.t0).toISOString(), new Date(x.t1).toISOString(), x.severity, x.note, x.sha1 ?? "", x.md5 ?? "", x.filter].map(csvCell).join(","))].join("\r\n") + "\r\n";
  const v5 = (name: string) => { const h = crypto.createHash("sha1").update(Buffer.from("00abedb4aa42466c9c01fed23315a9b7", "hex")).update(name).digest(); h[6] = (h[6] & 15) | 80; h[8] = (h[8] & 63) | 128; const s = h.toString("hex"); return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`; };
  const make = (type: string, key: object, more: object = {}) => ({ type, spec_version: "2.1", id: `${type}--${v5(JSON.stringify(key))}`, ...key, ...more });
  const objects = list.flatMap((x): object[] => x.kind === "ip" ? [make(x.value.includes(":") ? "ipv6-addr" : "ipv4-addr", { value: x.value })] : x.kind === "domain" ? [make("domain-name", { value: x.value })] : x.kind === "url" ? [make("url", { value: x.value })] : x.kind === "email" ? [make("email-addr", { value: x.value })] : x.kind === "mac" ? [make("mac-addr", { value: x.value })]
    : x.kind === "file" ? [make("file", { hashes: { "SHA-256": x.value } }, { name: x.note.split(", ")[0], ...(x.sha1 ? { hashes: { MD5: x.md5, "SHA-1": x.sha1, "SHA-256": x.value } } : {}) })] : x.kind === "account" ? [make("user-account", { user_id: x.value })] : []);
  return JSON.stringify({ type: "bundle", id: `bundle--${crypto.randomUUID()}`, objects }, null, 1) + "\n";
}

// Find anywhere --------------------------------------------------------------------------------------

export async function findAnywhere(c: Case, text: string) {
  const s = text.trim().toLowerCase(), start = performance.now(), groups: { title: string; total: number; rows: { label: string; note: string; to: { screen: string; params: Record<string, string> } }[] }[] = [];
  if (s.length < 2) return { groups, ms: 0 };
  const names = await hostNames(c), a = c.analysis, add = (title: string, total: number, rows: any[]) => { if (rows.length) groups.push({ title, total, rows }); };
  const hosts = await c.facts.rows(`SELECT item, ip, name, mac, local, (bytes_in+bytes_out)::BIGINT b, count(*) OVER ()::INTEGER total FROM hosts WHERE contains(ip, ${quote(s)}) OR contains(lower(name), ${quote(s)}) OR contains(lower(mac), ${quote(s)}) ORDER BY local DESC, b DESC LIMIT 8`);
  add("Devices and addresses", hosts[0]?.total ?? 0, hosts.map((r) => ({ label: names(r.item, r.ip) === r.ip ? r.ip : `${names(r.item, r.ip)} (${r.ip})`, note: `item ${c.letterOf(r.item)}, ${mb(r.b)}`, to: { screen: "entities", params: { kind: r.local ? "device" : "address", id: r.ip, item: r.local ? c.letterOf(r.item) : "" } } })));
  const alerts = (a?.alerts ?? []).filter((x) => `${x.title} ${x.sentence}`.toLowerCase().includes(s));
  add("Alerts", alerts.length, alerts.slice(0, 6).map((x) => ({ label: x.title, note: x.severity, to: { screen: "alerts", params: { alert: x.id } } })));
  const ind = (await indicators(c)).filter((x) => !["ip", "mac"].includes(x.kind) && (x.value.toLowerCase().includes(s) || (x.kind === "file" && x.note.toLowerCase().includes(s))));
  for (const [k, title] of [["domain", "Names"], ["file", "Files"], ["email", "Mail addresses"], ["account", "Accounts"], ["phone", "Phone numbers"], ["url", "Web addresses"], ["agent", "Browsers and programs"]]) { const l = ind.filter((x) => x.kind === k); add(title, l.length, l.slice(0, 6).map((x) => ({ label: k === "file" ? x.note : x.value, note: k === "file" ? x.value.slice(0, 16) : x.note, to: k === "file" || k === "domain" || k === "account" || k === "email" ? { screen: "entities", params: { kind: k === "domain" ? "name" : k === "email" ? "account" : k, id: x.value } } : { screen: "explore", params: { filter: x.filter } } }))); }
  const z = await c.facts.rows(`SELECT id, log, item, json, count(*) OVER ()::INTEGER total FROM zeek WHERE contains(lower(json), ${quote(s)}) ORDER BY log='conn', ts LIMIT 5`);
  add("Zeek lines", z[0]?.total ?? 0, z.map((r) => ({ label: `${r.log}.log`, note: r.json.slice(0, 140), to: { screen: "explore", params: { filter: `wr.line == ${r.id}` } } })));
  const rx = text.trim().replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return { groups, packets: `frame matches ${t(rx)}`, ms: Math.round(performance.now() - start) };
}

// The case in three dimensions -----------------------------------------------------------------------

/** Devices and servers on the ground, time going up. Each beam is what two of them exchanged in one slice of time. */
export async function space(c: Case, slices: number, letter: string) {
  const f = c.facts, start = performance.now(), names = await hostNames(c), only = letter ? `item=${c.item(letter).id}` : "true";
  const range = await f.one(`SELECT min(t0)::VARCHAR a, max(t1)::VARCHAR b FROM convs WHERE ${only}`);
  if (!range?.a) return { nodes: [], beams: [], t0: 0, step: 1, slices: 0, shown: 0, total: 0, ms: 0 };
  const a = BigInt(range.a), step = (BigInt(range.b) - a) / BigInt(slices) + 1n, priv = (ip: string) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd]|fe80)/.test(ip);
  // Conversations behind strong alerts stand out.
  const strong = (c.analysis?.alerts ?? []).filter((x) => x.severity !== "low" && (!letter || x.item === letter)), marks = new Map<number, number>();
  for (const [i, x] of strong.entries()) for (const r of await f.numbers(`SELECT DISTINCT conv FROM packets WHERE ${(await c.where(x.proof.filter)).sql}`)) if (!marks.has(r)) marks.set(r, i);
  await f.run(`CREATE OR REPLACE TABLE space_mark (conv INTEGER, i INTEGER)`);
  if (marks.size) for (let k = 0, l = [...marks]; k < l.length; k += 5000) await f.run(`INSERT INTO space_mark VALUES ${l.slice(k, k + 5000).map(([v, i]) => `(${v},${i})`).join(",")}`);
  const rows = await f.rows(`SELECT item, a, b, ((t0-${a})//${step})::INTEGER s, count(*)::INTEGER n, sum(bytes)::BIGINT bytes, sum(out_bytes)::BIGINT o, min(m.i) m, mode(app) app, count(*) OVER ()::INTEGER total FROM convs LEFT JOIN space_mark m USING (conv) WHERE ${only} AND (a LIKE '%.%' OR a LIKE '%:%:%') AND NOT regexp_matches(a,'^([0-9a-f]{2}:){5}[0-9a-f]{2}$') AND b NOT IN ('255.255.255.255','0.0.0.0') AND a <> '0.0.0.0' GROUP BY 1,2,3,4 ORDER BY (min(m.i) IS NOT NULL) DESC, bytes DESC LIMIT 24000`);
  const id = (item: number, ip: string) => (priv(ip) ? `${c.letterOf(item)}/${ip}` : ip), nodes = new Map<string, any>(), local = new Set((await f.rows(`SELECT item, ip FROM hosts WHERE local`)).map((h) => `${h.item}/${h.ip}`));
  const named = new Set(strong.flatMap((x) => { const i = c.names.item(x.item)!; return [id(i, x.who), ...(x.other ? [id(i, x.other)] : [])]; }));   // the addresses an alert is about, not everyone it touched
  const node = (item: number, ip: string, b: number) => { const k = id(item, ip); let n = nodes.get(k); if (!n) nodes.set(k, (n = { id: k, i: nodes.size, ip, item: c.letterOf(item), label: names(item, ip), kind: local.has(`${item}/${ip}`) || priv(ip) ? "device" : "server", bytes: 0, mark: named.has(k), filter: priv(ip) ? inItem(c, item, `wr.addr == ${t(ip)}`) : addr(ip) })); if (n.label === ip) n.label = names(item, ip); n.bytes += b; return n.i; };
  const beams = rows.map((r) => [node(r.item, r.a, r.bytes), node(r.item, r.b, r.bytes), r.s, r.n, r.bytes, r.o, r.m ?? -1, r.item, r.app ?? ""]);
  return { nodes: [...nodes.values()], beams, alerts: strong.map((x) => ({ id: x.id, title: x.title, severity: x.severity, item: x.item, t: Number(BigInt(x.start) / 1000n) / 1000 })), t0: Number(a / 1000000n), step: Number(step) / 1e6, slices, only: letter, letters: c.items.map((i) => i.letter), shown: rows.length, total: rows[0]?.total ?? 0, ms: Math.round(performance.now() - start) };
}

/** Every connection as a point: when, to which port, to which address. Someone who tries many doors draws a line or a wall. */
export async function ports(c: Case, letter: string) {
  const f = c.facts, start = performance.now(), names = await hostNames(c), only = letter ? `item=${c.item(letter).id}` : "true", LIM = 40_000;
  const strong = (c.analysis?.alerts ?? []).filter((x) => x.severity !== "low" && (!letter || x.item === letter)), marks = new Map<number, number>();
  for (const [i, x] of strong.entries()) for (const r of await f.numbers(`SELECT DISTINCT conv FROM packets WHERE ${(await c.where(x.proof.filter)).sql}`)) if (!marks.has(r)) marks.set(r, i);
  const rows = await f.rows(`SELECT conv, item, a, b, bport p, (t0/1000000)::DOUBLE t, bytes, COALESCE(app,'') app, (proto='udp' OR COALESCE(answered,false)) ok, count(*) OVER ()::INTEGER total FROM convs WHERE ${only} AND bport IS NOT NULL AND proto IN ('tcp','udp') ORDER BY ${marks.size ? `conv IN (${[...marks.keys()].slice(0, 30_000).join(",")}) DESC,` : ""} hash(conv) LIMIT ${LIM}`);
  // Addresses in their own order, so that neighbors stand side by side.
  const key = (ip: string) => (ip.includes(":") ? `z${ip}` : ip.split(".").map((x) => x.padStart(3, "0")).join(".")), servers = [...new Set(rows.map((r) => r.b as string))].sort((x, y) => (key(x) < key(y) ? -1 : 1)), at = new Map(servers.map((x, i) => [x, i]));
  const t0 = rows.reduce((m, r) => Math.min(m, r.t), Infinity), t1 = rows.reduce((m, r) => Math.max(m, r.t), 0), label = new Map<string, string>();
  for (const r of rows) if (!label.has(r.b)) label.set(r.b, names(r.item, r.b));
  return { servers: servers.map((ip) => ({ ip, label: label.get(ip)! })), points: rows.map((r) => [r.conv, r.item, r.a, at.get(r.b), r.p, r.t, r.bytes, r.app, r.ok, marks.get(r.conv) ?? -1, names(r.item, r.a)]), alerts: strong.map((x) => ({ id: x.id, title: x.title, severity: x.severity, item: x.item, t: Number(BigInt(x.start) / 1000n) / 1000 })), t0, t1, total: rows[0]?.total ?? 0, letters: c.items.map((i) => i.letter), ms: Math.round(performance.now() - start) };
}

const parts = new WeakMap<object, Promise<Map<number, number[]>>>();
/** The alerts that a conversation is part of. Worked out once for each analysis, then remembered. */
export async function alertsOf(c: Case, conv: number) {
  const a = c.analysis; if (!a) return [];
  let known = parts.get(a);
  if (!known) parts.set(a, (known = (async () => { const m = new Map<number, number[]>(); for (const [i, x] of a.alerts.entries()) if (x.severity !== "low") for (const v of await c.facts.numbers(`SELECT DISTINCT conv FROM packets WHERE ${(await c.where(x.proof.filter)).sql}`)) m.set(v, [...(m.get(v) ?? []), i]); return m; })()));
  return ((await known).get(conv) ?? []).slice(0, 2).map((i) => ({ id: a.alerts[i].id, title: a.alerts[i].title }));
}

/** The packets of one beam: every conversation between the two that began in that slice. */
export async function beam(c: Case, item: string, a: string, b: string, s: number, slices: number, letter: string) {
  const f = c.facts, i = c.item(item).id, range = await f.one(`SELECT min(t0)::VARCHAR a, max(t1)::VARCHAR b FROM convs WHERE ${letter ? `item=${c.item(letter).id}` : "true"}`), t0 = BigInt(range.a), step = (BigInt(range.b) - t0) / BigInt(slices) + 1n;
  const convs = await f.numbers(`SELECT conv FROM convs WHERE item=${i} AND ${b ? `a=${quote(a)} AND b=${quote(b)}` : `(a=${quote(a)} OR b=${quote(a)})`} AND (t0-${t0})//${step} = ${s} ORDER BY t0`);
  return { filter: convs.length === 1 ? `wr.conv == ${convs[0]}` : `wr.conv in {${convs.join(", ")}}`, n: convs.length };
}
