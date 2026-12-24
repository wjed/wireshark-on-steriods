// The detectors. Each says what it saw, what its limit was, and which innocent explanation could fit.
// They know nothing about any particular case: every limit is below, and applies to every capture.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import { convFilter, hostNames, isPrivate, prove, type AccountFact, type CallFact, type FileFact, type Proof } from "./analysis.ts";
import { spell, type Case } from "./case.ts";
import { quote } from "./facts.ts";
import { clockCheck, type Links } from "./links.ts";
import type { Match } from "./match.ts";
import { detectActions, type Talk } from "./actions.ts";

export const LIMITS = {
  checkinConnections: 12, checkinRegular: 0.7, checkinSpread: 0.15, checkinMin: 20, checkinMax: 21600, manyDevices: 5,
  uploadBytes: 5_000_000, uploadTimes: 10, baselineDays: 3, repeatDays: 3, repeatSpread: 0.25,
  dnsNames: 50, dnsLength: 30, dnsRandom: 3.3,
  looseTimes: 30, looseShare: 0.9, looseSize: 0.3, looseSpan: 21600, openSpan: 3600, openBeats: 40, dnsManyNames: 200, dnsManyLength: 20, scanInside: 40,
  scanTargets: 100, scanFailed: 0.7, scanPause: 1800,
  sameFileBytes: 100_000, nearSeconds: 60, afterDownload: 3600, messageLength: 10, updateDevices: 3, accountNear: 1800,
};

export type Severity = "serious" | "notable" | "low";
export interface Fact { label: string; value: string; filter?: string }
export interface Alert {
  id: string; detector: string; severity: Severity; rank: number; title: string; sentence: string; limit: string; innocent: string; why: string[];
  item: string; who: string; whoName: string; other: string; otherName: string; start: string; end: string; facts: Fact[]; proof: Proof; data: Record<string, any>;
  /** Other captures that recorded the very same packets. */ also?: string[];
  /** Packets behind the other parts of the sentence. They become exhibits of their own. */ support?: { label: string; filter: string }[];
}
export interface Found { files: FileFact[]; calls: CallFact[]; accounts: AccountFact[]; matches: Match[]; links: Links; talks: Talk[] }

export const DETECTORS: Record<string, string> = {
  checkin: "Regular check-ins", upload: "Unusual upload", dns: "Data hidden in DNS", scan: "Port scan", password: "Password in the clear", program: "Program download",
  samefile: "Same file again", call: "Phone call", newserver: "Server never seen before", near: "Contact at the same moment", sameconn: "One connection, two captures", formfile: "File sent by web form", message: "Message sent by web form", silence: "Steady stream stops", control: "Doors and machines switched", account: "One account, two computers", chat: "Readable chat",
};
/** How the MITRE ATT&CK catalog names such behavior, if it was an attack. A number to look up, not a verdict. */
export const TECHNIQUES: Record<string, [string, string][]> = {
  checkin: [["T1071", "Application Layer Protocol"]], upload: [["TA0010", "Exfiltration"]], dns: [["T1071.004", "Application Layer Protocol: DNS"], ["T1048", "Exfiltration Over Alternative Protocol"]], scan: [["T1046", "Network Service Discovery"]], program: [["T1105", "Ingress Tool Transfer"]], formfile: [["T1567", "Exfiltration Over Web Service"]], silence: [["T0815", "Denial of View (industrial control)"]], control: [["T0855", "Unauthorized Command Message (industrial control)"]], account: [["T1078", "Valid Accounts"]],
};
const BASE: Record<Severity, number> = { serious: 100, notable: 50, low: 10 };
export const mb = (n: number) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(0)} KB` : `${n} bytes`);
export const count = (n: number) => n.toLocaleString("en-US");
export const plural = (n: number, w: string) => `${count(n)} ${w}${n === 1 ? "" : /(s|sh|ch|x)$/.test(w) ? "es" : "s"}`;
export const clock = (ns: string) => new Date(Number(BigInt(ns) / 1_000_000n)).toISOString().slice(0, 16).replace("T", " ");

export async function detect(c: Case, found: Found): Promise<Alert[]> {
  const name = await hostNames(c), f = c.facts, out: Alert[] = [];
  const add = async (a: Omit<Alert, "id" | "proof" | "rank" | "whoName" | "otherName"> & { filter: string; extra?: number }) => {
    const { filter, extra, ...rest } = a, item = c.names.item(a.item)!;
    const proof = await prove(c, filter);
    if (!proof.count) return;                 // nothing to point at, nothing to say
    out.push({ ...rest, id: crypto.createHash("sha1").update(`${a.detector}|${filter}`).digest("hex").slice(0, 12), whoName: name(item, a.who), otherName: a.other ? name(item, a.other) : "", proof, rank: BASE[a.severity] + Math.min(40, extra ?? 0) });
  };
  const L = LIMITS;
  // Connections that an earlier item has recorded too. What several recorders saw happened once.
  const copyOf = new Map<number, Set<number>>();
  for (const x of await f.rows<{ v: number; w: number }>(`WITH m AS (SELECT p.conv v, q.conv w, count(DISTINCT p.id) k FROM sight s JOIN packets p ON p.id=s.id JOIN packets q ON q.id=s.oid WHERE s.other < s.item GROUP BY 1,2) SELECT m.v, m.w FROM m JOIN convs c ON c.conv=m.v WHERE m.k > .5*c.packets`)) copyOf.set(x.v, (copyOf.get(x.v) ?? new Set()).add(x.w));
  const copies = { size: copyOf.size, has: (v: number) => copyOf.has(v) };
  const label = (item: number, ip: string) => { const n = name(item, ip); return n === ip ? ip : `${n} (${ip})`; };

  // Regular check-ins --------------------------------------------------------------------------
  const beats = await f.rows(`WITH s AS (SELECT item, a, b, bport, t0, t0 - lag(t0) OVER (PARTITION BY item,a,b,bport ORDER BY t0) gap FROM convs WHERE flag<2 AND proto IN ('tcp','udp') AND NOT ${isPrivate("b")}),
      m AS (SELECT item,a,b,bport, count(*)::INTEGER n, median(gap)::DOUBLE med, min(t0)::VARCHAR t0, max(t0)::VARCHAR t1 FROM s GROUP BY 1,2,3,4 HAVING count(*) >= ${L.checkinConnections})
    SELECT item, a, b, bport, any_value(m.n) n, any_value(m.med) med, any_value(m.t0) t0, any_value(m.t1) t1, (count(*) FILTER (abs(s.gap - med) <= med*${L.checkinSpread}) / (any_value(m.n)-1.0))::DOUBLE regular, (quantile_cont(s.gap, 0.05) FILTER (abs(s.gap - med) <= med*${L.checkinSpread}))::DOUBLE lo, (quantile_cont(s.gap, 0.95) FILTER (abs(s.gap - med) <= med*${L.checkinSpread}))::DOUBLE hi
    FROM m JOIN s USING (item,a,b,bport) GROUP BY 1,2,3,4 HAVING regular >= ${L.checkinRegular} AND any_value(m.med) BETWEEN ${L.checkinMin}e9 AND ${L.checkinMax}e9`);
  const groups = new Map<string, any[]>();
  for (const r of beats) { const k = `${r.item}/${r.b}/${r.bport}`; groups.set(k, [...(groups.get(k) ?? []), r]); }
  const sameRequest = new Set<string>();
  for (const g of groups.values()) {
    const r = g[0], letter = c.letterOf(r.item);
    const others = (await f.one<{ n: number }>(`SELECT count(DISTINCT a)::INTEGER n FROM convs WHERE item=${r.item} AND b=${quote(r.b)}`)).n;
    // In a small office five devices never come together. There, three that make up a third of the network say the same.
    const crowd = (await f.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM hosts WHERE item=${r.item} AND local AND ${isPrivate("ip")}`)).n, enough = Math.min(L.manyDevices, Math.max(3, Math.ceil(crowd / 3)));
    // One service often has many addresses. Devices that send the same request to different ones run the same software.
    const path = (await f.one<{ u: string | null }>(`SELECT mode(split_part(http_request_uri, '?', 1)) u FROM packets WHERE item=${r.item} AND dst=${quote(r.b)} AND http_request_uri IS NOT NULL AND http_request_method IS NOT NULL`)).u ?? "";
    const kin = path.length > 3 ? await f.one<{ n: number; servers: number }>(`SELECT count(DISTINCT src)::INTEGER n, count(DISTINCT dst)::INTEGER servers FROM packets WHERE item=${r.item} AND http_request_method IS NOT NULL AND split_part(http_request_uri, '?', 1)=${quote(path)}`) : { n: 0, servers: 0 };
    if (others < enough && kin.n >= enough) {
      if (sameRequest.has(`${r.item}${path}`)) continue;
      sameRequest.add(`${r.item}${path}`);
      await add({ detector: "checkin", severity: "low", item: letter, who: "", other: "", start: r.t0, end: r.t1, title: `${kin.n} machines send ${path} to ${plural(kin.servers, "server")} on a timer`,
        sentence: `${kin.n} machines on this network send the same request, ${path}, to ${plural(kin.servers, "server")}. At least one of them does so every ${spell(Math.round(r.med / 1e9))}.`, limit: `At least ${L.checkinConnections} connections, with ${L.checkinRegular * 100}% of the gaps within ${L.checkinSpread * 100}% of the usual gap, and the same request from ${enough} machines or more.`,
        innocent: "Software that is installed on every computer asks its maker for news on a timer.", why: ["Several machines do the same, which fits ordinary software rather than one infected machine. Malware on several machines would look the same."], facts: [{ label: "Machines", value: count(kin.n) }, { label: "Servers", value: count(kin.servers) }],
        filter: `wr.item == "${letter}" && http.request.uri contains ${JSON.stringify(path)}`, data: { path } });
      continue;
    }
    const mailbox = MAIL_PORTS.has(r.bport), common = others >= enough || mailbox;
    const give = Math.max(1, Math.round((r.hi - r.lo) / 2e9)), gap = Math.round(r.med / 1e9), minutes = Math.round(gap / 60) * 60;
    // Say "5 minutes" for 299 seconds if the gaps vary by more than that anyway. The exact value is in the facts.
    const every = spell(minutes && Math.abs(gap - minutes) <= give / 2 ? minutes : gap);
    for (const x of common ? [r] : g) {
      // Say where it stopped. A pause is part of the finding: the machine was off, or somewhere else.
      const pauses = common ? [] : await f.rows<{ a: string; b: string }>(`SELECT p::VARCHAR a, t0::VARCHAR b FROM (SELECT t0, lag(t0) OVER (ORDER BY t0) p FROM convs WHERE item=${x.item} AND a=${quote(x.a)} AND b=${quote(x.b)} AND bport=${x.bport}) WHERE t0 - p > ${Math.round(r.med * 3)} ORDER BY t0 - p DESC`);
      const longest = pauses[0], length = longest ? spell(Math.round(Number(BigInt(longest.b) - BigInt(longest.a)) / 60e9) * 60) : "", pause = longest ? ` It paused ${pauses.length === 1 ? "once" : `${pauses.length} times`}, ${pauses.length === 1 ? "for" : "at most for"} ${length}, from ${clock(longest.a)} to ${clock(longest.b)}.` : "";
      const who = common ? "" : x.a;
      const conns = common ? g.reduce((s, y) => s + y.n, 0) : x.n;
      await add({
        detector: "checkin", severity: common ? "low" : "serious", extra: common ? 0 : Math.min(30, x.n / 50), item: letter, who, other: r.b, start: x.t0, end: x.t1,
        title: common ? `${g.length === 1 ? "One machine checks" : `${g.length} machines check`} in with ${name(r.item, r.b)}` : `${name(r.item, x.a)} checks in with ${name(r.item, r.b)} every ${every}`,
        sentence: common ? `${g.length === 1 ? label(r.item, r.a) : `${g.length} machines`} ${g.length === 1 ? "contacts" : "each contact"} ${label(r.item, r.b)} about every ${every}, ${count(conns)} times in all.`
          : `${label(r.item, x.a)} contacted ${label(r.item, r.b)} ${count(x.n)} times, every ${every}, give or take ${plural(give, "second")}.${pause}`,
        limit: `At least ${L.checkinConnections} connections, with ${L.checkinRegular * 100}% of the gaps within ${L.checkinSpread * 100}% of the usual gap.`,
        innocent: "Software updaters, mail programs and monitoring tools also call home on a timer.",
        why: mailbox ? [`Port ${r.bport} is for mail. Mail programs look for new messages on a timer.`] : common ? [`${others} machines contact this server in the same way, which fits ordinary software rather than one infected machine.`] : [others === 1 ? "No other machine in this capture contacts this server." : `Only ${others} machines in this capture contact this server.`],
        facts: [{ label: "Connections", value: count(conns) }, { label: "Usual gap", value: `${gap} seconds` }, { label: "Gaps close to the usual one", value: `${(Math.floor(x.regular * 1000) / 10).toFixed(1)}%` }, ...(longest ? [{ label: "Longest pause", value: `${length}, ${clock(longest.a)} to ${clock(longest.b)}` }] : []), { label: "Machines contacting this server", value: count(others), filter: `wr.item == "${letter}" && ip.dst == ${r.b}` }],
        filter: `wr.item == "${letter}"${who ? ` && ip.addr == ${who}` : ""} && ip.addr == ${r.b} && tcp.port == ${r.bport}`.replace("tcp.port", (await f.one<{ p: string }>(`SELECT any_value(proto) p FROM convs WHERE item=${r.item} AND b=${quote(r.b)} AND bport=${r.bport}`)).p + ".port"),
        data: { print: common ? null : (await f.one<{ j: string | null }>(`SELECT any_value(ja4) j FROM convs WHERE item=${x.item} AND a=${quote(x.a)} AND b=${quote(x.b)} AND ja4 IS NOT NULL`)).j, pause: longest ? { from: longest.a, to: longest.b, length } : null, gap: r.med / 1e9, give, n: conns, machines: g.length, server: r.b, port: r.bport },
      });
    }
  }

  // Less regular, but still a machine: about the same amount each time, for hours, and never a long rest or a rush --------
  const told = (item: number, a: string, b: string) => out.some((x) => x.detector === "checkin" && c.names.item(x.item) === item && x.other === b && (!x.who || x.who === a));
  const loose = await f.rows(`WITH s AS (SELECT item, a, b, bport, proto, t0, out_bytes, t0 - lag(t0) OVER (PARTITION BY item,a,b,bport ORDER BY t0) gap FROM convs WHERE flag<2 AND proto IN ('tcp','udp') AND NOT ${isPrivate("b")}),
      m AS (SELECT item,a,b,bport, any_value(proto) proto, count(*)::INTEGER n, median(gap)::DOUBLE med, min(t0)::VARCHAR t0, max(t0)::VARCHAR t1, (stddev_pop(out_bytes)/nullif(avg(out_bytes),0))::DOUBLE size FROM s GROUP BY 1,2,3,4 HAVING count(*) >= ${L.looseTimes} AND max(t0)-min(t0) >= ${L.looseSpan}e9)
    SELECT item, a, b, bport, any_value(m.proto) proto, any_value(m.n) n, any_value(m.med) med, any_value(m.t0) t0, any_value(m.t1) t1, any_value(m.size) size, (count(*) FILTER (gap BETWEEN med*.35 AND med*1.9)/(any_value(m.n)-1.0))::DOUBLE share, quantile_cont(gap,.05)::DOUBLE lo, quantile_cont(gap,.95)::DOUBLE hi,
      (SELECT count(DISTINCT x.a)::INTEGER FROM convs x WHERE x.item=m.item AND x.b=m.b) others FROM m JOIN s USING (item,a,b,bport) GROUP BY m.item, 1,2,3,4, m.b HAVING share >= ${L.looseShare} AND any_value(m.size) <= ${L.looseSize} AND any_value(m.med) BETWEEN ${L.checkinMin}e9 AND ${L.checkinMax}e9`);
  for (const r of loose.filter((x) => x.others === 1 && !MAIL_PORTS.has(x.bport) && !told(x.item, x.a, x.b))) {
    const letter = c.letterOf(r.item), about = spell(Math.round(r.med / 60e9) * 60 || Math.round(r.med / 1e9));
    await add({ detector: "checkin", severity: "notable", extra: 25, item: letter, who: r.a, other: r.b, start: r.t0, end: r.t1, title: `${name(r.item, r.a)} keeps contacting ${name(r.item, r.b)}, about every ${about}`,
      sentence: `${label(r.item, r.a)} contacted ${label(r.item, r.b)} ${count(r.n)} times. The gaps vary from ${spell(Math.round(r.lo / 1e9))} to ${spell(Math.round(r.hi / 1e9))}, but it sent nearly the same amount each time, and there was no long rest.`,
      limit: `At least ${L.looseTimes} connections over ${L.looseSpan / 3600} hours, ${L.looseShare * 100}% of the gaps between a third and twice the usual one, and amounts within ${L.looseSize * 100}%.`, innocent: "Programs that look for news with some random delay do this too, such as updaters and weather or stock displays.",
      why: ["No other machine in this capture contacts this server.", "People do not contact a server this evenly for hours. The timing alone does not say whether it is wanted."], facts: [{ label: "Connections", value: count(r.n) }, { label: "Usual gap", value: about }, { label: "Sizes vary by", value: `${Math.round(r.size * 100)}%` }],
      filter: `wr.item == "${letter}" && ip.addr == ${r.a} && ip.addr == ${r.b} && ${r.proto}.port == ${r.bport}`, data: { print: null, pause: null, gap: r.med / 1e9, give: Math.round((r.hi - r.lo) / 2e9), n: r.n, machines: 1, server: r.b, port: r.bport, loose: true } });
  }
  // The same, but inside one connection that stays open ---------------------------------------------
  const open = await f.rows(`WITH v AS (SELECT * FROM convs v WHERE flag<2 AND proto='tcp' AND NOT ${isPrivate("b")} AND t1-t0 >= ${L.openSpan}e9), p AS (SELECT p.conv, p.ts, p.tcp_len len, p.ts - lag(p.ts) OVER (PARTITION BY p.conv ORDER BY p.ts) gap FROM packets p JOIN v ON v.conv=p.conv AND p.src=v.a WHERE p.tcp_len > 1),
      q AS (SELECT conv, ts, len, gap FROM p WHERE gap IS NULL OR gap > 2e9), m AS (SELECT conv, count(*)::INTEGER n, median(gap)::DOUBLE med, (stddev_pop(len)/avg(len))::DOUBLE size FROM q GROUP BY 1 HAVING count(*) >= ${L.openBeats})
    SELECT v.item, v.a, v.b, v.bport, v.aport, v.conv, v.proto, v.first_num, v.last_num, v.t0::VARCHAR t0, v.t1::VARCHAR t1, any_value(m.n) n, any_value(m.med) med, (count(*) FILTER (abs(q.gap-med) <= med*${L.checkinSpread})/(any_value(m.n)-1.0))::DOUBLE regular, (SELECT count(DISTINCT x.a)::INTEGER FROM convs x WHERE x.item=v.item AND x.b=v.b) others
    FROM m JOIN v USING (conv) JOIN q USING (conv) GROUP BY ALL HAVING regular >= ${L.checkinRegular} AND any_value(m.med) BETWEEN ${L.checkinMin}e9 AND ${L.checkinMax}e9`.replace("GROUP BY ALL", "GROUP BY v.item, v.a, v.b, v.bport, v.aport, v.conv, v.proto, v.first_num, v.last_num, v.t0, v.t1"));
  for (const r of open.filter((x) => x.others === 1 && !MAIL_PORTS.has(x.bport) && !told(x.item, x.a, x.b))) {
    const letter = c.letterOf(r.item), every = spell(Math.round(r.med / 1e9));
    await add({ detector: "checkin", severity: "notable", extra: 15, item: letter, who: r.a, other: r.b, start: r.t0, end: r.t1, title: `${name(r.item, r.a)} reports to ${name(r.item, r.b)} every ${every}, inside one open connection`,
      sentence: `${label(r.item, r.a)} kept one connection to ${label(r.item, r.b)} open for ${spell(Math.round(Number(BigInt(r.t1) - BigInt(r.t0)) / 60e9) * 60)} and sent something every ${every}, ${count(r.n)} times.`,
      limit: `One connection of at least ${L.openSpan / 3600} hour with ${L.openBeats} messages or more, ${L.checkinRegular * 100}% of them within ${L.checkinSpread * 100}% of the usual gap.`, innocent: "Chat programs, phones and remote desktops send a sign of life like this to keep a connection open.", why: ["No other machine in this capture contacts this server."],
      facts: [{ label: "Messages", value: count(r.n) }, { label: "Usual gap", value: every }], filter: convFilter(letter, r as any), data: { print: null, pause: null, gap: r.med / 1e9, give: 0, n: r.n, machines: 1, server: r.b, port: r.bport, open: true } });
  }

  // Unusual uploads ----------------------------------------------------------------------------
  const days = await f.rows(`SELECT v.item, v.a, v.b, any_value(v.bport) bport, v.t0//86400000000000 AS day, sum(v.out_bytes)::BIGINT o, sum(v.in_bytes)::BIGINT i, min(v.t0)::VARCHAR t0, max(v.t1)::VARCHAR t1, count(*)::INTEGER n, min(first_num) first_num, max(last_num) last_num, any_value(v.proto) proto
    FROM convs v JOIN hosts h ON h.item=v.item AND h.ip=v.a WHERE h.local AND v.flag<2 AND NOT ${isPrivate("v.b")} GROUP BY 1,2,3,5`);
  const byClient = new Map<string, any[]>();
  for (const d of days) { const k = `${d.item}/${d.a}`; byClient.set(k, [...(byClient.get(k) ?? []), d]); }
  const repeats = new Set<string>();
  for (const [, list] of byClient) for (const d of list.filter((x) => x.o >= L.uploadBytes && x.o > x.i * 5)) {
    const same = list.filter((x) => x.b === d.b && x.o >= L.uploadBytes);
    const mean = same.reduce((s, x) => s + x.o, 0) / same.length;
    const spread = Math.sqrt(same.reduce((s, x) => s + (x.o - mean) ** 2, 0) / same.length) / mean;
    const routine = same.length >= L.repeatDays && spread <= L.repeatSpread;
    const elsewhere = new Map<number, number>();
    for (const x of list) if (x !== d) elsewhere.set(x.day, (elsewhere.get(x.day) ?? 0) + x.o);
    const other = [...elsewhere.entries()].filter(([day]) => day !== d.day).map(([, v]) => v).sort((a, b) => a - b);
    const based = other.length >= L.baselineDays, rest = [...elsewhere.values()].reduce((s, v) => s + v, 0);
    // With too few other days there is no habit to compare with. Then only the size speaks, and the alert says so.
    const typical = based ? other[other.length >> 1] : 0;
    const times = d.o / Math.max(based ? typical : rest, 100_000);
    if (!routine && times < L.uploadTimes) continue;
    const key = `${d.item}/${d.a}/${d.b}`, letter = c.letterOf(d.item);
    if (routine) { if (repeats.has(key)) continue; repeats.add(key); }
    same.sort((x, y) => x.day - y.day);
    const span = routine ? { t0: same[0].t0, t1: same[same.length - 1].t1 } : d;
    const prints = routine ? null : await f.one<{ j: string | null; users: number }>(`WITH j AS (SELECT any_value(ja4) j FROM convs WHERE item=${d.item} AND a=${quote(d.a)} AND b=${quote(d.b)} AND ja4 IS NOT NULL) SELECT j.j, (SELECT count(DISTINCT a)::INTEGER FROM convs WHERE item=${d.item} AND ja4=j.j) users FROM j`);
    const caller = prints?.j ? out.find((x) => x.detector === "checkin" && x.item === letter && x.who === d.a && x.data.print === prints.j) : undefined;
    await add({
      detector: "upload", severity: routine ? "low" : based ? "serious" : "notable", extra: Math.min(40, d.o / 2e6), item: letter, who: d.a, other: d.b, start: routine ? same.map((x) => x.t0).sort()[0] : d.t0, end: span.t1,
      title: routine ? `${name(d.item, d.a)} sends about ${mb(mean)} to ${name(d.item, d.b)} every day` : `${name(d.item, d.a)} sent ${mb(d.o)} to ${name(d.item, d.b)}`,
      sentence: routine ? `${label(d.item, d.a)} sent about ${mb(mean)} to ${label(d.item, d.b)} on ${same.length} days, nearly the same amount each time.`
        : `${label(d.item, d.a)} sent ${mb(d.o)} to ${label(d.item, d.b)}. ${!based ? `This capture covers too few days to know what is usual for it. Everything else it sent outside in this capture was ${mb(rest)}.` : typical >= 10_000 ? `That is ${times >= 100 ? "more than 100" : `more than ${Math.floor(times)}`} times what it usually sends outside in a day (${mb(typical)}).` : "On other days it sent almost nothing outside."}`,
      limit: routine ? `At least ${mb(L.uploadBytes)} to one outside address on ${L.repeatDays} days or more, within ${L.repeatSpread * 100}% of the same size.` : `At least ${mb(L.uploadBytes)} to one outside address in a day, and ${L.uploadTimes} times ${based ? "the sender's usual day" : "everything else it sent"}. A usual day needs ${L.baselineDays} other days of traffic.`,
      innocent: "Backups, cloud storage and sending large files for work look like this too.",
      why: routine ? [`It repeats on ${same.length} days with nearly the same size (within ${Math.max(1, Math.round(spread * 100))}%), which fits a scheduled backup.`] : [same.length === 1 ? "It happened once." : `It happened on ${same.length} days.`, based ? "The amount is far outside this sender's own habits." : "There is no usual day to compare with, so this ranks lower.", ...(caller ? [`The program that sent it has the same TLS fingerprint (${prints!.j}) as the one that checks in with ${caller.otherName}${prints!.users === 1 ? ", and no other machine in this capture has it" : ""}.`] : [])],
      facts: [{ label: "Sent", value: `${count(d.o)} bytes` }, { label: "Received", value: `${count(d.i)} bytes` }, ...(routine ? [] : [{ label: "Usual day", value: based ? (typical < 1000 ? "under 1 KB" : mb(typical)) : "not known" }]), { label: "Connections", value: count(d.n) }],
      filter: routine ? `wr.item == "${letter}" && ip.addr == ${d.a} && ip.addr == ${d.b}` : `wr.item == "${letter}" && ip.addr == ${d.a} && ip.addr == ${d.b} && frame.number >= ${d.first_num} && frame.number <= ${d.last_num}`,
      data: { bytes: d.o, typical, times, routine },
    });
  }

  // The same, spread: over several addresses of one service, or over several days ---------------------
  const parts = await f.rows(`SELECT v.item, v.a, COALESCE(v.sni, v.host, v.b) AS name, list(DISTINCT v.b) bs, count(DISTINCT v.t0//86400000000000)::INTEGER AS nights, sum(v.out_bytes)::BIGINT AS o, sum(v.in_bytes)::BIGINT i, min(v.t0)::VARCHAR t0, max(v.t1)::VARCHAR t1, count(*)::INTEGER n
    FROM convs v JOIN hosts h ON h.item=v.item AND h.ip=v.a WHERE h.local AND v.flag<2 AND NOT ${isPrivate("v.b")} GROUP BY 1,2,3 HAVING o >= ${L.uploadBytes} AND o > i*5 AND (nights > 1 OR len(bs) > 1)`);
  for (const r of parts.filter((x) => (x.nights > 1 ? x.o >= 2 * L.uploadBytes : true) && x.bs.length <= 40 && !out.some((y) => y.detector === "upload" && c.names.item(y.item) === x.item && y.who === x.a && x.bs.includes(y.other)))) {
    const users = await f.one<{ n: number }>(`SELECT count(DISTINCT a)::INTEGER n FROM convs WHERE item=${r.item} AND b IN (${r.bs.map(quote).join(",")})`), rest = (await f.one<{ o: number | null }>(`SELECT sum(out_bytes)::BIGINT o FROM convs WHERE item=${r.item} AND a=${quote(r.a)} AND flag<2 AND NOT ${isPrivate("b")} AND b NOT IN (${r.bs.map(quote).join(",")})`)).o ?? 0;
    if (users.n > 1 || r.o < 5 * rest) continue;
    const letter = c.letterOf(r.item), one = r.bs.length === 1;
    // One address, the same hour and nearly the same size every day is what a scheduled backup looks like.
    const daily = await f.rows<{ o: number; m: number }>(`SELECT sum(out_bytes)::BIGINT o, (min(t0)//60000000000 % 1440)::INTEGER m FROM convs WHERE item=${r.item} AND a=${quote(r.a)} AND b IN (${r.bs.map(quote).join(",")}) AND out_bytes > 100000 GROUP BY t0//86400000000000`), usual = [...daily].sort((x, y) => x.o - y.o)[daily.length >> 1];
    const habit = one && daily.length >= L.repeatDays && daily.every((x) => Math.abs(x.o - usual.o) <= usual.o * L.repeatSpread && Math.min(Math.abs(x.m - usual.m), 1440 - Math.abs(x.m - usual.m)) <= 60);
    await add({ detector: "upload", severity: habit ? "low" : "notable", extra: habit ? 0 : 30, item: letter, who: r.a, other: r.bs[0], start: r.t0, end: r.t1, title: `${name(r.item, r.a)} sent ${mb(r.o)} to ${r.name} in ${plural(r.n, "piece")}`,
      sentence: `${label(r.item, r.a)} sent ${mb(r.o)} to ${r.name}, in ${plural(r.n, "connection")}${one ? "" : ` to ${r.bs.length} different addresses`}${r.nights > 1 ? ` on ${r.nights} days` : ""}. Everything else it sent outside in this capture was ${mb(rest)}. No other device here uses this service.`,
      limit: `At least ${mb(L.uploadBytes)} to one service at several addresses in a day, or ${mb(2 * L.uploadBytes)} over several days, by one device only, and five times everything else it sent.`, innocent: "Photo backups, cloud drives and cameras send in pieces like this.", why: habit ? [`It repeats on ${daily.length} days at the same hour with nearly the same size, which fits a scheduled backup. Data moved out slowly on purpose can look the same.`] : ["In pieces, each transfer looks small. Only the sum stands out."],
      facts: [{ label: "Sent", value: `${count(r.o)} bytes` }, { label: "Addresses", value: r.bs.slice(0, 8).join(", ") }, { label: "Days", value: count(r.nights) }], filter: `wr.item == "${letter}" && ip.addr == ${r.a} && (${r.bs.map((x: string) => `ip.addr == ${x}`).join(" || ")})`, data: { bytes: r.o, typical: 0, times: 0, routine: habit, spread: true } });
  }

  // Data hidden in DNS -------------------------------------------------------------------------
  const zones = await f.rows(`WITH q AS (SELECT item, src, dst, num, ts, dns_qry_name n, regexp_extract(dns_qry_name, '([^.]+\\.[^.]+)$', 1) zone FROM packets WHERE dns_flags_response=0 AND dns_qry_name IS NOT NULL AND flag=0)
    SELECT item, src, zone, count(*)::INTEGER q, count(DISTINCT n)::INTEGER names, avg(length(n)-length(zone)-1)::DOUBLE len, min(ts)::VARCHAR t0, max(ts)::VARCHAR t1, list(DISTINCT n)[1:400] sample, any_value(dst) dst
    FROM q WHERE length(n) > length(zone)+1 GROUP BY 1,2,3 HAVING (names >= ${L.dnsNames} AND len >= ${L.dnsLength}) OR (names >= ${L.dnsManyNames} AND len >= ${L.dnsManyLength})`);
  for (const z of zones) {
    // The longest part of each name is what could carry data. The other parts may count the pieces.
    const labels = (z.sample as string[]).map((n) => n.slice(0, -z.zone.length - 1).split(".")), data = labels.map((p) => p.reduce((x, y) => (y.length > x.length ? y : x), ""));
    const random = entropy(data), long = Math.round(data.reduce((s, x) => s + x.length, 0) / data.length);
    if (random < L.dnsRandom) continue;
    const inOrder = await f.rows<{ n: string }>(`SELECT dns_qry_name n FROM packets WHERE item=${z.item} AND src=${quote(z.src)} AND dns_flags_response=0 AND ends_with(dns_qry_name, ${quote("." + z.zone)}) ORDER BY num LIMIT 400`);
    const counters = inOrder.map((x) => x.n.slice(0, -z.zone.length - 1).split(".").filter((p) => p.length <= 8 && /^[0-9a-f]+$/i.test(p)).pop()).filter((x) => x !== undefined).map((x) => parseInt(x, 16));
    const counting = counters.length > 20 && counters.filter((v, i) => i && v === counters[i - 1] + 1).length > counters.length * 0.9;
    // A resolver repeats its clients' questions. The client is the one to look at.
    const relayed = await f.one<{ n: number }>(`SELECT count(DISTINCT dns_qry_name)::INTEGER n FROM packets WHERE item=${z.item} AND dst=${quote(z.src)} AND dns_flags_response=0 AND ends_with(dns_qry_name, ${quote("." + z.zone)})`);
    if (relayed.n >= z.names * 0.8) continue;
    const letter = c.letterOf(z.item), hidden = Math.round(z.names * long * Math.min(random, 5) / 8);
    await add({
      detector: "dns", severity: "serious", extra: Math.min(30, z.names / 20), item: letter, who: z.src, other: "", start: z.t0, end: z.t1, title: `${name(z.item, z.src)} makes lookups under ${z.zone} that look like hidden data`,
      sentence: `${label(z.item, z.src)} looked up ${count(z.names)} different names under ${z.zone}, each with about ${long} random-looking characters. ${counting ? "Another part of the names counts up by one each time, the way numbered pieces of a file would. " : ""}Together they have room for about ${mb(hidden)} of data.`,
      limit: `At least ${L.dnsNames} different names under one domain, averaging ${L.dnsLength} characters or more (or ${L.dnsManyNames} names of ${L.dnsManyLength}), with letters as mixed as random text.`,
      innocent: "Some antivirus, tracking and content delivery services also use long generated names.",
      why: ["Names that are never repeated and look random are not made for people.", "The names are long enough to carry data out.", ...(counting ? ["The counter is the strongest sign: ordinary services have no reason to number their lookups in a row."] : []), "What the names contain was not decoded, so this shows room for data, not the data."],
      facts: [{ label: "Lookups", value: count(z.q) }, { label: "Different names", value: count(z.names) }, { label: "Random part", value: `about ${long} characters` }, { label: "Mix of characters", value: `${random.toFixed(1)} bits each (words have about 3)` }, { label: "Numbered in a row", value: counting ? "yes" : "no" }],
      filter: `wr.item == "${letter}" && ip.addr == ${z.src} && dns.qry.name contains ".${z.zone}"`, data: { zone: z.zone, names: z.names, hidden },
    });
  }

  // Port scans ---------------------------------------------------------------------------------
  const scans = await f.rows(`WITH t AS (SELECT item, a, b, bport, t0, t1, first_num, last_num, COALESCE(answered,false) ok, t0 - lag(t0) OVER (PARTITION BY item,a ORDER BY t0) gap FROM convs WHERE proto='tcp' AND flag<2 AND out_bytes=0 AND packets<=6),
      s AS (SELECT *, sum(CASE WHEN gap > ${L.scanPause}e9 THEN 1 ELSE 0 END) OVER (PARTITION BY item,a ORDER BY t0) run FROM t)
    SELECT item, a, run, count(DISTINCT b || ':' || bport)::INTEGER targets, count(DISTINCT b)::INTEGER machines, count(DISTINCT bport)::INTEGER ports, (count(*) FILTER (NOT ok) / count(*))::DOUBLE failed, count(DISTINCT b) FILTER (ok)::INTEGER open, min(t0)::VARCHAR t0, max(t1)::VARCHAR t1,
      min(first_num) first_num, max(last_num) last_num, (min(t0)//60000000000 % 1440)::INTEGER AS minute FROM s GROUP BY 1,2,3 HAVING (targets >= ${L.scanTargets} OR (targets >= ${L.scanInside} AND bool_and(${isPrivate("b")}))) AND failed >= ${L.scanFailed} ORDER BY min(t0)`);
  const scanners = new Map<string, any[]>();
  for (const s of scans) { const k = `${s.item}/${s.a}`; scanners.set(k, [...(scanners.get(k) ?? []), s]); }
  for (const runs of scanners.values()) {
    const near = (x: any, y: any) => { const d = Math.abs(x.minute - y.minute); return Math.min(d, 1440 - d) <= 15; };
    const routine = runs.length >= L.repeatDays && runs.every((r) => near(r, runs[0]));
    for (const s of routine ? [runs[0]] : runs) {
      const letter = c.letterOf(s.item);
      await add({
        detector: "scan", severity: routine ? "low" : "serious", extra: Math.min(25, s.targets / 100), item: letter, who: s.a, other: "", start: s.t0, end: routine ? runs[runs.length - 1].t1 : s.t1,
        title: routine ? `${name(s.item, s.a)} scans ports at the same time every day` : `${name(s.item, s.a)} scanned ${plural(s.machines, "address")}`,
        sentence: routine ? `${label(s.item, s.a)} tried ${count(s.targets)} combinations of address and port on ${count(s.machines)} machines, on ${runs.length} days, always around ${String(Math.floor(s.minute / 60)).padStart(2, "0")}:${String(s.minute % 60).padStart(2, "0")} UTC.`
          : `${label(s.item, s.a)} tried ${count(s.targets)} combinations of address and port in a TCP SYN scan: ${plural(s.ports, "port")} on ${count(s.machines)} addresses in ${spell(Number(BigInt(s.t1) - BigInt(s.t0)) / 1e9)}. ${s.open ? `Open ports answered on ${plural(s.open, "machine")}.` : "No open port answered."}`,
        limit: `At least ${L.scanTargets} different address and port combinations (${L.scanInside} if all are inside the network) without a pause of ${L.scanPause / 60} minutes, with ${L.scanFailed * 100}% unanswered or refused.`,
        innocent: "IT teams scan their own networks to find weak spots, usually on a schedule and from one known machine.",
        why: routine ? [`It ran on ${runs.length} days at the same time, which fits a scheduled scan by an IT team.`] : ["It is not part of a daily routine."],
        facts: [{ label: "Combinations tried", value: count(s.targets) }, { label: "Addresses", value: count(s.machines) }, { label: "Ports", value: count(s.ports) }, { label: "Closed or silent", value: `${(Math.floor(s.failed * 1000) / 10).toFixed(1)}%` }, { label: "Machines with an open port", value: count(s.open) }],
        filter: `wr.item == "${letter}" && ip.addr == ${s.a} && tcp.len == 0${routine ? "" : ` && frame.number >= ${s.first_num} && frame.number <= ${s.last_num}`}`, data: { targets: s.targets, machines: s.machines, ports: s.ports, routine },
      });
    }
  }

  // Passwords in the clear ---------------------------------------------------------------------
  // The same person signing in again to the same service is one finding.
  const logins = new Map<string, AccountFact[]>();
  for (const a of found.accounts.filter((x) => x.clear)) { const k = [a.item, a.client, a.service, a.host, a.user].join("|"); logins.set(k, [...(logins.get(k) ?? []), a]); }
  for (const list of logins.values()) {
    const a = list[0], item = c.names.item(a.item)!, times = list.length, unnamed = a.user === "(no user name)", lengths = [...new Set(list.map((x) => x.secretLength))].sort((x, y) => x - y), one = (f: string) => f.replace(/^wr\.item == "[^"]+" && /, "");
    await add({
      detector: "password", severity: "notable", extra: 10, item: a.item, who: a.client, other: "", start: a.ts, end: list[times - 1].ts, title: unnamed ? `${name(item, a.client)} sent a readable password to ${a.host}` : `${name(item, a.client)} logged in as ${a.user}, password readable`,
      sentence: `${label(item, a.client)} logged in to ${a.service === "FTP" ? `the file server ${a.host} over FTP` : a.host}${unnamed ? "" : ` as ${a.user}`}${times > 1 ? `, ${plural(times, "time")}` : ""}. The password (${lengths.join(" or ")} characters) crossed the network unencrypted.${unnamed ? " The page did not call any field a user name." : ""}`,
      limit: "Any login whose password can be read.", innocent: "Old services still work this way. It shows a weak setup, not by itself a wrongdoing.", why: ["Anyone on the path could have read and reused this password."],
      facts: [{ label: "Service", value: a.service }, { label: "Account", value: a.user }, { label: "Password length", value: lengths.join(", ") }, ...(times > 1 ? list.slice(0, 10).map((x) => ({ label: clock(x.ts), value: "login", filter: x.filter })) : [])], filter: times === 1 ? a.filter : `wr.item == "${a.item}" && (${list.slice(0, 100).map((x) => `(${one(x.filter)})`).join(" || ")})`, data: { user: a.user, service: a.service, host: a.host },
    });
  }

  // Program downloads --------------------------------------------------------------------------
  // One alert for each device and server. A server that hands programs to several devices is told once, for all of them.
  // If the regular contact was there from the start of the recording, nobody can say that it began after the download.
  const begins = (a: Alert) => BigInt(a.start) - BigInt(c.item(a.item).split!.first) > BigInt(Math.round(a.data.gap * 1.5e9));
  const loads = found.files.filter((v) => v.program).map((x) => ({ x, zone: zone(x.host) || x.from, later: out.find((a) => a.detector === "checkin" && a.severity !== "low" && begins(a) && a.item === x.item && a.who === x.to && BigInt(a.start) > BigInt(x.ts) && BigInt(a.start) - BigInt(x.ts) < BigInt(L.afterDownload) * 1_000_000_000n) }));
  const takers = new Map<string, Set<string>>();
  for (const l of loads) takers.set(l.zone, (takers.get(l.zone) ?? new Set()).add(`${l.x.item}/${l.x.to}`));
  for (const l of loads) if (takers.get(l.zone)!.size >= L.updateDevices) l.later = undefined;
  const batches = new Map<string, typeof loads>();
  for (const l of loads) { const k = l.later ? `${l.x.id}` : takers.get(l.zone)!.size >= L.updateDevices ? l.zone : `${l.zone}/${l.x.item}/${l.x.to}`; batches.set(k, [...(batches.get(k) ?? []), l]); }
  for (const list of batches.values()) {
    const { x, later, zone: from } = list[0], item = c.names.item(x.item)!, shared = !later && takers.get(from)!.size >= L.updateDevices, names = [...new Set(list.map((l) => l.x.name))], several = names.length > 1;
    const seen = await f.one<{ n: number }>(`SELECT count(DISTINCT dst)::INTEGER n FROM packets WHERE src=${quote(x.from)} AND id NOT IN (SELECT id FROM sight WHERE other < item)`);
    if (seen.n >= L.manyDevices && !shared) continue;
    await add({
      detector: "program", severity: later ? "serious" : shared ? "low" : "notable", extra: later ? 20 : 0, item: x.item, who: shared ? "" : x.to, other: shared ? "" : x.from, start: x.ts, end: list[list.length - 1].x.ts,
      title: shared ? `${takers.get(from)!.size} devices downloaded programs from ${from}` : several ? `${name(item, x.to)} downloaded ${names.length} programs from ${from}` : `${name(item, x.to)} downloaded ${x.name}`,
      sentence: shared ? `${takers.get(from)!.size} devices downloaded ${plural(names.length, "program")} from ${from}, without encryption: ${names.slice(0, 4).join(", ")}${names.length > 4 ? ` and ${names.length - 4} more` : ""}.`
        : several ? `${label(item, x.to)} downloaded ${names.length} programs from ${from}, without encryption: ${names.slice(0, 4).join(", ")}${names.length > 4 ? ` and ${names.length - 4} more` : ""}.`
        : `${label(item, x.to)} downloaded ${x.holds ? `the archive ${x.name} (${mb(x.size)}), which holds the program ${x.holds.join(", ")},` : `the program ${x.name} (${mb(x.size)})`} from ${x.host || x.from}, without encryption.${later ? ` ${spell(Number(BigInt(later.start) - BigInt(x.ts)) / 1e9)} later it began to check in with ${later.otherName}.` : ""}`,
      limit: `A file that is a program, from a server that fewer than ${L.manyDevices} machines used. If ${L.updateDevices} devices or more got programs from the same place, it is told once and ranks low.`, innocent: "People install software for work, and programs update themselves. Compare the file's hash with the publisher's.",
      why: shared ? ["Several devices fetching programs from one place fits ordinary updates. An attacker who reached several devices would look the same, so compare the hashes."] : [seen.n === 1 ? "No other machine in the case used this server." : `Only ${seen.n} machines used this server.`, ...(later ? ["The same machine started regular check-ins with an outside server shortly after."] : [])],
      facts: [...new Map(list.map((l) => [l.x.sha256, l.x])).values()].slice(0, 12).flatMap((y) => [{ label: "File", value: y.name, filter: y.filter }, { label: "Size", value: `${count(y.size)} bytes` }, { label: "SHA-256", value: y.sha256 }]),
      filter: list.length === 1 ? x.filter : [...new Set(list.map((l) => l.x.filter))].slice(0, 60).map((y) => `(${y})`).join(" || "), data: { sha256: x.sha256, file: x.id, host: x.host, then: later?.id },
    });
  }

  // The same file in more than one place ---------------------------------------------------------
  const bySha = new Map<string, FileFact[]>();
  // A copy counts only if the earlier recorder could read the same file. If it saw nothing but encrypted data, this is the record of that transfer.
  const twice = (x: FileFact) => found.files.some((y) => y.sha256 === x.sha256 && copyOf.get(x.conv)?.has(y.conv));
  for (const x of found.files) if (x.size >= L.sameFileBytes && !twice(x)) bySha.set(x.sha256, [...(bySha.get(x.sha256) ?? []), x]);
  for (const [sha, list] of bySha) {
    if (new Set(list.map((x) => `${x.item}/${x.conv}`)).size < 2) continue;
    const items = [...new Set(list.map((x) => x.item))], x = list[0];
    // A page fetched twice brings its pictures and scripts twice. That is what browsers do, not a file being passed on.
    if (list.every((y) => y.via === "http" && !y.inside) && (new Set(list.map((y) => `${zone(y.host)}/${y.name}`)).size === 1 || list.every((y) => /^(image|font|text)\/|javascript|css/i.test(y.type)))) continue;
    await add({
      detector: "samefile", severity: items.length > 1 ? "serious" : "notable", extra: 5 * list.length, item: x.item, who: x.to, other: x.from, start: x.ts, end: list[list.length - 1].ts,
      title: `${x.name} was moved ${list.length} times`, sentence: `The same file, byte for byte, crossed the network ${list.length} times${items.length > 1 ? `, in evidence items ${items.join(", ")}` : ""}. Every copy has the SHA-256 hash ${sha.slice(0, 16)}...`,
      limit: `The same hash in two or more transfers of at least ${mb(L.sameFileBytes)}.`, innocent: "Popular downloads also turn up many times. Look at who sent it and where.", why: ["Equal hashes mean equal content."],
      facts: list.map((y) => ({ label: `Item ${y.item}, ${clock(y.ts)}`, value: `${name(c.names.item(y.item)!, y.from)} to ${name(c.names.item(y.item)!, y.to)}`, filter: y.filter })), filter: list.map((y) => `(${y.filter})`).join(" || "), data: { sha256: sha, transfers: list.map((y) => y.id) },
    });
  }

  // Files sent through a web page ----------------------------------------------------------------
  for (const x of found.files.filter((v) => v.inside === "web form")) {
    const item = c.names.item(x.item)!;
    await add({ detector: "formfile", severity: "notable", extra: 8, item: x.item, who: x.from, other: x.to, start: x.ts, end: x.ts, title: `${name(item, x.from)} sent ${x.name} through ${x.host}`, sentence: `${label(item, x.from)} sent the file ${x.name} (${mb(x.size)}) through the web page ${x.host}${x.uri}.`,
      limit: "Any file attached to a web form that can be read.", innocent: "Attaching files to web mail is everyday work.", why: [], facts: [{ label: "SHA-256", value: x.sha256 }], filter: x.filter, data: { sha256: x.sha256, file: x.id } });
  }

  // Messages sent through a web page ---------------------------------------------------------------
  const forms = await f.rows(`SELECT item, num, ts::VARCHAR ts, src, dst, http_host host, http_request_uri uri, COALESCE(http_user_agent,'') agent, urlencoded_form_key k, urlencoded_form_value v FROM packets
    WHERE flag=0 AND urlencoded_form_key IS NOT NULL AND contains(urlencoded_form_value, '@') AND http_request_method='POST' ORDER BY id LIMIT 5000`);
  for (const r of forms) {
    const m = readMessage(String(r.k).split("\x1f"), String(r.v ?? "").split("\x1f"));
    if (!m) continue;
    const letter = c.letterOf(r.item), t = BigInt(r.ts), close = BigInt(L.accountNear) * 1_000_000_000n, hides = HIDES.test(r.host ?? "");
    const known = found.accounts.filter((x) => x.item === letter && x.client === r.src && x.agent !== undefined && BigInt(x.ts) <= t + close && BigInt(x.until!) >= t - close);
    const same = known.filter((x) => r.agent && x.agent === r.agent), rest = known.filter((x) => !same.includes(x) && !same.some((y) => y.user === x.user)), users = [...new Set(same.map((x) => x.user))];
    const systems = (await f.rows<{ s: string }>(`SELECT DISTINCT regexp_extract(http_user_agent, '(Windows NT|Mac OS X|Android|iPhone|iPad|CrOS|Linux)', 1) s FROM packets WHERE item=${r.item} AND src=${quote(r.src)} AND http_user_agent IS NOT NULL`)).map((x) => x.s).filter(Boolean);
    await add({
      detector: "message", severity: m.to ? (hides ? "serious" : "notable") : "low", extra: m.to ? 20 : 0, item: letter, who: r.src, other: r.dst, start: r.ts, end: r.ts,
      title: m.to ? `${name(r.item, r.src)} sent a message to ${m.to} through ${r.host}` : `${name(r.item, r.src)} filled in a contact form at ${r.host}`,
      sentence: `${label(r.item, r.src)} wrote through the web page ${r.host}${m.to ? ` to ${m.to}` : ""}${m.from ? `, giving ${m.from} as the sender` : ""}${m.subject ? `, with the subject "${m.subject}"` : ""}. The text begins: "${m.text.length > 160 ? `${m.text.slice(0, 160)}...` : m.text}"${users.length ? ` The same browser on this device was signed in as ${users.join(" and ")} around that time.` : ""}`,
      limit: `A web form with a mail address and a text of at least ${L.messageLength} characters that can be read. Accounts count if the browser named them within ${L.accountNear / 60} minutes.`,
      innocent: "Contact forms, greeting cards and shared articles are sent this way every day.",
      why: [...(hides && m.to ? ["The name of the website says that it hides the sender or removes the message."] : []), ...(users.length ? ["An account that is open in a browser shows which account was used on the device, not who sat at it."] : ["No account was seen in this browser around that time."]),
        ...(systems.length > 1 ? [`Browsers on ${systems.join(", ").replace(/, ([^,]*)$/, " and $1").replace("Windows NT", "Windows").replace("Mac OS X", "macOS")} used this address. It may be one computer with a second system inside, or a router with several computers behind it.`] : [])],
      facts: [...(m.to ? [{ label: "To", value: m.to }] : []), ...(m.from ? [{ label: "Sender as given", value: m.from }] : []), ...(m.subject ? [{ label: "Subject", value: m.subject }] : []), { label: "Text", value: m.text.slice(0, 1000) }, ...(r.agent ? [{ label: "Browser", value: r.agent, filter: `wr.item == "${letter}" && wr.src == ${JSON.stringify(r.src)} && http.user_agent == ${JSON.stringify(r.agent)}` }] : []),
        ...same.slice(0, 5).map((x) => ({ label: "Account in this browser", value: `${x.user}, at ${x.host}, ${clock(x.ts)} to ${clock(x.until!)}`, filter: x.filter })), ...rest.slice(0, 5).map((x) => ({ label: "Account in another browser", value: `${x.user}, at ${x.host}, ${clock(x.ts)} to ${clock(x.until!)}`, filter: x.filter }))],
      filter: `wr.item == "${letter}" && frame.number == ${r.num}`, data: { to: m.to, host: r.host, uri: r.uri, user: users.length === 1 ? users[0] : undefined, accounts: users },
    });
  }

  await detectActions(c, add, name, found.talks);

  // Phone calls ----------------------------------------------------------------------------------
  for (const x of found.calls) {
    const item = c.names.item(x.item)!;
    await add({ detector: "call", severity: "notable", extra: 5, item: x.item, who: x.caller, other: "", start: x.ts, end: x.end, title: `Phone call from ${x.from} to ${x.to}`,
      sentence: `${label(item, x.caller)} called ${x.to} from the number ${x.from}. ${x.answered ? `The call lasted ${spell(Math.round(x.seconds))}${x.audio ? " and can be played" : ""}.` : x.unclear ? "The recording does not show whether anybody answered." : "Nobody answered."}`,
      limit: "Any internet phone call whose setup can be read.", innocent: "Internet calls are ordinary.", why: [], facts: [{ label: "Length", value: spell(Math.round(x.seconds)) }, { label: "Audio directions", value: `${x.streams}` }], filter: x.filter, data: { call: x.id } });
  }

  // Someone else at the same server at the same moment ---------------------------------------------
  for (const u of out.filter((a) => a.detector === "upload" && a.severity === "serious")) {
    const item = c.names.item(u.item)!;
    const rows = await f.rows<any>(`SELECT v.* REPLACE (v.t0::VARCHAR AS t0, v.t1::VARCHAR AS t1) FROM convs v WHERE v.b=${quote(u.other)} AND v.item<>${item} AND v.flag<2 AND abs(v.t0 - ${u.start}) <= ${L.nearSeconds}000000000 ORDER BY v.t0`);
    for (const r of rows) {
      const letter = c.letterOf(r.item);
      const mirrored = r.out_bytes > u.data.bytes * 0.95 && r.out_bytes < u.data.bytes * 1.05;
      const local = await f.one(`SELECT local FROM hosts WHERE item=${r.item} AND ip=${quote(r.a)}`);
      if (mirrored || !local?.local) continue;
      const gap = Number(BigInt(r.t0) - BigInt(u.start)) / 1e9, contacts = await f.one<{ n: number; before: number }>(`SELECT count(*)::INTEGER n, count(*) FILTER (t0 < ${u.start})::INTEGER AS before FROM convs WHERE item=${r.item} AND a=${quote(r.a)} AND b=${quote(r.b)}`), check = clockCheck(found.links, u.item, letter);
      const most = await f.one<{ i: number; t0: string } | undefined>(`SELECT in_bytes::BIGINT i, t0::VARCHAR t0 FROM convs WHERE item=${r.item} AND a=${quote(r.a)} AND b=${quote(r.b)} AND t0 >= ${u.start} AND in_bytes >= ${L.uploadBytes} ORDER BY in_bytes DESC LIMIT 1`);
      await add({ detector: "near", severity: "notable", extra: 30, item: letter, who: r.a, other: r.b, start: r.t0, end: r.t1, title: `${name(r.item, r.a)} contacted the same server ${Math.abs(gap).toFixed(1)} seconds ${gap >= 0 ? "after" : "before"} the upload began`,
        sentence: `${label(r.item, r.a)} in item ${letter} connected to ${r.b} ${Math.abs(gap).toFixed(1)} seconds ${gap >= 0 ? "after" : "before"} ${u.whoName} began to upload to it in item ${u.item}. It contacted this server ${plural(contacts.n, "time")} in all, ${contacts.before} of them before the upload.${most ? ` The largest transfer brought it ${mb(most.i)}, beginning at ${clock(most.t0)} UTC.` : ""}`, limit: `A connection to the same server from another capture, within ${L.nearSeconds} seconds of an unusual upload.`,
        innocent: "Many people use popular servers at the same time. Check how often this address contacts it otherwise.", why: ["Two captures from different places meet at one server within a minute.", check],
        facts: [{ label: "Time apart", value: `${Math.abs(gap).toFixed(1)} s` }, { label: "All contacts from this address", value: `${count(contacts.n)}, ${contacts.before} before the upload`, filter: `wr.item == "${letter}" && ip.addr == ${r.a} && ip.addr == ${r.b}` }],
        filter: convFilter(letter, r), data: { upload: u.id, gap } });
    }
  }

  // One connection, recorded in two places -----------------------------------------------------------
  for (const s of found.links.shared.filter((x) => Math.max(x.sent, x.received) >= L.uploadBytes)) {
    const x = c.names.item(s.a.item)!, y = c.names.item(s.b.item)!;
    await add({
      detector: "sameconn", severity: "notable", extra: 35, item: s.a.item, who: s.a.from, other: s.server, start: s.a.t0, end: s.b.t0, title: `Items ${s.a.item} and ${s.b.item} recorded the same connection`,
      sentence: `The connection from ${label(x, s.a.from)} to ${label(x, s.server)} in item ${s.a.item} and the one from ${s.b.from} in item ${s.b.item} are the same one, seen at both ends. Both carried exactly ${count(s.sent)} bytes out and ${count(s.received)} back, and they began ${Math.abs(s.apartMs).toFixed(0)} ms apart.${s.sameAddress ? "" : ` So ${s.b.from} is the address under which item ${s.a.item}'s network appears outside.`}`,
      limit: `Same server and port, exactly the same number of bytes in both directions, and a start within 2 seconds.`, innocent: "Two different connections with exactly the same sizes at the same moment. For large transfers that is very unlikely.",
      why: [...(s.samePort ? [`Both use the client port ${s.a.port}.`] : ["The client port differs, which address translation can do."]), ...(s.sni ? [s.sniIn?.length === 2 ? `Both ask for the server name ${s.sni}.` : `Item ${s.sniIn?.[0] ?? s.a.item} shows the server name ${s.sni}. The other item does not show a name, so it neither confirms nor contradicts this.`] : []), ...(s.ja4 ? [s.ja4In?.length === 2 ? `Both have the TLS fingerprint ${s.ja4}.` : `Item ${s.ja4In?.[0] ?? s.a.item} shows the TLS fingerprint ${s.ja4}. The other item does not show one.`] : []), clockCheck(found.links, s.a.item, s.b.item)],
      facts: [{ label: `Item ${s.a.item}`, value: `${s.a.from}, port ${s.a.port}`, filter: s.a.filter }, { label: `Item ${s.b.item}`, value: `${s.b.from}, port ${s.b.port} (${name(y, s.server)})`, filter: s.b.filter }, { label: "Bytes out", value: count(s.sent) }, { label: "Bytes back", value: count(s.received) }, { label: "Time apart", value: `${s.apartMs.toFixed(1)} ms` }],
      filter: `(${s.a.filter}) || (${s.b.filter})`, data: { shared: s },
    });
  }

  // Servers never seen before ----------------------------------------------------------------------
  const fresh = await f.rows(`WITH s AS (SELECT item, min(t0) s0 FROM convs GROUP BY 1) SELECT v.item, v.b, any_value(v.a) a, count(*)::INTEGER n, sum(v.out_bytes+v.in_bytes)::BIGINT bytes, min(v.t0)::VARCHAR t0, max(v.t1)::VARCHAR t1
    FROM convs v JOIN s USING (item) JOIN hosts h ON h.item=v.item AND h.ip=v.a WHERE h.local AND v.flag<2 AND NOT ${isPrivate("v.b")} AND v.proto='tcp' AND v.answered GROUP BY v.item, v.b, s.s0 HAVING count(DISTINCT v.a)=1 AND min(v.t0) > s.s0 + 86400000000000 AND (n >= 10 OR bytes >= 1000000)`);
  for (const r of fresh) {
    const letter = c.letterOf(r.item);
    await add({ detector: "newserver", severity: "low", extra: 5, item: letter, who: r.a, other: r.b, start: r.t0, end: r.t1, title: `${name(r.item, r.b)} appears for the first time`, sentence: `${label(r.item, r.b)} was first contacted at ${clock(r.t0)} UTC, more than a day into this capture, and only by ${label(r.item, r.a)}.`,
      limit: "First contact at least a day after the capture begins, by one machine, with 10 connections or 1 MB.", innocent: "People visit new sites every day.", why: ["New and used by one machine only. Useful next to other findings, weak alone."], facts: [{ label: "Connections", value: count(r.n) }, { label: "Data", value: mb(r.bytes) }],
      filter: `wr.item == "${letter}" && ip.addr == ${r.a} && ip.addr == ${r.b}`, data: {} });
  }
  if (copies.size) for (const a of out.filter((x) => c.names.item(x.item)! > 1 && !["samefile", "sameconn", "near"].includes(x.detector)).sort((x, y) => c.names.item(x.item)! - c.names.item(y.item)!)) {
    const older = out.filter((x) => x.detector === a.detector && c.names.item(x.item)! < c.names.item(a.item)!), first = older.find((x) => x.other === a.other && x.title.split(" ").slice(1).join() === a.title.split(" ").slice(1).join()) ?? older.find((x) => x.other === a.other) ?? (a.other ? undefined : older[0]);
    if (!first) continue;
    const { sql } = await c.where(a.proof.filter), convs = await f.numbers(`SELECT DISTINCT conv FROM packets WHERE ${sql}`);
    if (convs.filter((v) => copies.has(v)).length < convs.length * .8) continue;
    (first.also ??= []).push(a.item); first.facts.push({ label: `Also recorded in item ${a.item}`, value: a.who ? (a.whoName === a.who ? a.who : `${a.whoName} (${a.who})`) : a.title, filter: a.proof.filter });
    out.splice(out.indexOf(a), 1);
  }
  return out.sort((a, b) => b.rank - a.rank || (BigInt(a.start) < BigInt(b.start) ? -1 : 1));
}

const MAIL_PORTS = new Set([25, 110, 143, 465, 587, 993, 995]);
/** The part of a server name that one owner has. Good enough to group, not to accuse. */
const zone = (h: string) => (/^[\d.]+$|:/.test(h) || !h ? h : h.split(".").slice(/\.(co|com|net|org|ac|gov|edu)\.[a-z]{2}$/i.test(h) ? -3 : -2).join("."));

/** Services that say in their own name what they are for. */
const HIDES = /anonym|self-?destruct|destruct|privnote|fake-?mail|temp-?mail|guerrilla|deadfake|emkei/i;
const MAIL = /^[^\s@,;<>]+@[^\s@,;<>]+\.[a-z]{2,}$/i;

/** Finds a written message among the fields of a web form. Null if the form is something else, such as a search or a login. */
export function readMessage(keys: string[], values: string[]): { to: string; from: string; subject: string; text: string } | null {
  if (keys.some((k) => /^(password|passwd|pass|pwd)$/i.test(k))) return null;
  const at = (re: RegExp, ok: (v: string) => boolean = (v) => v !== "") => { const i = keys.findIndex((k, n) => re.test(k) && ok(clean(values[n] ?? ""))); return i < 0 ? "" : clean(values[i]); };
  const clean = (v: string) => v.replace(/\\r|\\n|\\t|\s/g, " ").replace(/\\(["\\])/g, "$1").replace(/ +/g, " ").trim(), mail = (v: string) => MAIL.test(v);
  const text = at(/^(message|msg|body|text|comments?|content|mail_?(body|text)|email_?body|note)$/i, (v) => v.length >= LIMITS.messageLength);
  if (!text) return null;
  const from = at(/^(from|sender|from_?(email|address|name)|your_?(email|name|address)|reply_?to)$/i), hasSender = keys.some((k) => /^(from|sender|from_?(email|address)|your_?email)$/i.test(k));
  // "email" alone is usually the writer's own address. It is the recipient's only if the form asks for a sender as well.
  const to = at(/^(to|recipients?|rcpt|mail_?to|send_?to|to_?(email|address)|friends?_?(e?mail)?)$/i, mail) || (hasSender ? at(/^e?-?mail$/i, mail) : "");
  const own = from || at(/^e?-?mail(_?address)?$/i, mail);
  if (!to && !mail(own)) return null;
  return { to, from: own === to ? "" : own, subject: at(/^(subject|title|topic|betreff)$/i), text };
}

/** Average information per character over all names, in bits. Random base32 text has 5, words about 3. */
export function entropy(names: string[]) {
  const all = names.join(""), n = new Map<string, number>();
  for (const ch of all) n.set(ch, (n.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const v of n.values()) bits -= (v / all.length) * Math.log2(v / all.length);
  return bits;
}
