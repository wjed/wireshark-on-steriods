// The same device in different captures. Lists the evidence for and against and never merges on its own.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import type { AccountFact } from "./analysis.ts";
import type { Case } from "./case.ts";
import { quote } from "./facts.ts";
import type { Links } from "./links.ts";
import { spell } from "./case.ts";

export interface Signal { kind: string; text: string; points: number; proofs: { item: string; filter: string }[] }
export interface Match {
  id: string; a: { item: string; ip: string; mac: string; name: string }; b: { item: string; ip: string; mac: string; name: string };
  for: Signal[]; against: Signal[]; score: number; confidence: "high" | "medium" | "low";
}

interface Device { item: number; ip: string; mac: string; name: string; local: boolean; t0: string; t1: string }
interface Trait { item: number; ip: string; value: string; num: number }

/** The locally administered bit: phones and laptops set it when they make an address up. */
export const madeUp = (mac: string) => !!(parseInt(mac.slice(0, 2), 16) & 2);

export async function matchDevices(c: Case, accounts: AccountFact[], links: Links): Promise<Match[]> {
  const f = c.facts;
  const devices = await f.rows<Device>(`SELECT item, ip, mac, name, local, t0::VARCHAR t0, t1::VARCHAR t1 FROM hosts WHERE local OR NOT (starts_with(ip,'10.') OR starts_with(ip,'192.168.') OR starts_with(ip,'172.'))`);
  const key = (item: number, ip: string) => `${item}/${ip}`;
  const byKey = new Map(devices.map((d) => [key(d.item, d.ip), d]));
  const leases = await f.rows<Trait & { mac: string }>(`SELECT item, mac, name AS value, num FROM leases`);
  const cookies = await f.rows<Trait>(`SELECT item, src ip, http_cookie AS value, min(num) num FROM packets WHERE http_cookie IS NOT NULL AND length(http_cookie) BETWEEN 10 AND 4000 GROUP BY 1,2,3`);
  const prints = await f.rows<Trait & { total: number }>(`SELECT item, src ip, tls_handshake_ja4 AS value, min(num) num, count(*)::INTEGER total FROM packets WHERE tls_handshake_ja4 IS NOT NULL AND NOT contains(tls_handshake_ja4, '\x1f') GROUP BY 1,2,3`);
  const browsers = await f.rows<Trait>(`SELECT item, src ip, http_user_agent AS value, min(num) num FROM packets WHERE http_user_agent IS NOT NULL GROUP BY 1,2,3`);
  const servers = await f.rows<Trait>(`SELECT v.item, v.a ip, v.b AS value, min(v.first_num) num FROM convs v WHERE v.proto='tcp' AND v.answered GROUP BY 1,2,3`);

  const found = new Map<string, Match>();
  const signal = (x: Device, y: Device, side: "for" | "against", s: Signal) => {
    if (x.item > y.item) [x, y] = [y, x];
    const id = crypto.createHash("sha1").update(`${x.item}/${x.ip}|${y.item}/${y.ip}`).digest("hex").slice(0, 10);
    let m = found.get(id);
    if (!m) found.set(id, (m = { id, a: side1(x), b: side1(y), for: [], against: [], score: 0, confidence: "low" }));
    if (!m[side].some((o) => o.kind === s.kind && o.text === s.text)) m[side].push(s);
  };
  const side1 = (d: Device) => ({ item: c.letterOf(d.item), ip: d.ip, mac: d.local ? d.mac : "", name: d.name });
  /** Compares one trait over all captures. Rare values say more than common ones. */
  const compare = (traits: Trait[], kind: string, points: (holders: number) => number, say: (v: string, holders: number) => string, filter: (v: string, t: Trait) => string) => {
    const by = new Map<string, Trait[]>();
    for (const t of traits) if (byKey.has(key(t.item, t.ip))) by.set(t.value, [...(by.get(t.value) ?? []), t]);
    for (const [value, list] of by) {
      if (new Set(list.map((t) => t.item)).size < 2) continue;
      const holders = new Set(list.map((t) => key(t.item, t.ip))).size;
      const p = points(holders);
      if (p <= 0) continue;
      for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) {
        if (list[i].item === list[j].item) continue;
        signal(byKey.get(key(list[i].item, list[i].ip))!, byKey.get(key(list[j].item, list[j].ip))!, "for",
          { kind, text: say(value, holders), points: p, proofs: [list[i], list[j]].map((t) => ({ item: c.letterOf(t.item), filter: `wr.item == "${c.letterOf(t.item)}" && ${filter(value, t)}` })) });
      }
    }
  };
  const short = (v: string) => (v.length > 60 ? v.slice(0, 57) + "..." : v);
  const text = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
  const local = leases.flatMap((l) => devices.filter((d) => d.local && d.item === l.item && d.mac === l.mac).map((d) => ({ item: l.item, ip: d.ip, value: l.value, num: l.num })));
  compare(local, "Device name", (n) => (n <= 3 ? 35 : 5), (v) => `Both gave the name ${v} when they joined the network`, (v) => `dhcp.option.hostname == ${text(v)}`);
  compare(devices.filter((d) => d.local).map((d) => ({ item: d.item, ip: d.ip, value: d.mac, num: 0 })), "Hardware address", () => 40, (v) => `Same hardware address, ${v}`, (v) => `eth.src == ${v}`);
  compare(cookies, "Browser cookie", (n) => (n <= 3 ? 35 : 0), (v) => `Both sent the cookie ${short(v)}, which a website gives to one browser`, (v, t) => `ip.src == ${t.ip} && http.cookie == ${text(v)}`);
  compare(prints, "TLS fingerprint", (n) => (n <= 3 ? 20 : n <= 6 ? 8 : 0), (v, n) => `Same TLS fingerprint (JA4 ${v}), seen on ${n} addresses in this case`, (v, t) => `ip.src == ${t.ip} && tls.handshake.ja4 == ${text(v)}`);
  compare(browsers, "Browser version", (n) => (n <= 3 ? 8 : 0), (v, n) => `Same browser string, seen on ${n} addresses: ${short(v)}`, (v, t) => `ip.src == ${t.ip} && http.user_agent == ${text(v)}`);
  compare(servers, "Rare server", (n) => (n <= 2 ? 10 : 0), (v) => `Both contacted ${v}, and nobody else in the case did`, (v, t) => `ip.src == ${t.ip} && ip.dst == ${v}`);
  compare(devices.map((d) => ({ item: d.item, ip: d.ip, value: d.ip, num: 0 })).filter((t) => !/^(10\.|192\.168\.|172\.|fe80|f[cd])/.test(t.value)), "Public address", () => 30,
    (v) => `Same public network address, ${v}`, (v) => `ip.src == ${v}`);
  const users = accounts.filter((a) => a.service !== "Phone").map((a) => ({ item: c.names.item(a.item)!, ip: a.client, value: `${a.service}: ${a.user}`, num: a.num }));
  compare(users, "Account", (n) => (n <= 3 ? 15 : 0), (v) => `Both used the account ${v}`, (_, t) => `frame.number == ${t.num}`);

  // The very same connections in both captures. That is as good as it gets for an address.
  const same = new Map<string, typeof links.shared>();
  for (const s of links.shared) if (s.sameAddress && s.samePort) { const k = `${s.a.item}/${s.b.item}/${s.a.from}`; same.set(k, [...(same.get(k) ?? []), s]); }
  for (const list of same.values()) {
    const s = list[0], x = byKey.get(key(c.names.item(s.a.item)!, s.a.from)), y = byKey.get(key(c.names.item(s.b.item)!, s.b.from));
    if (x && y) signal(x, y, "for", { kind: "Same connections", points: 60, text: `${list.length} ${list.length === 1 ? "connection is" : "connections are"} in both captures: same addresses, same ports, same number of bytes, at most ${Math.ceil(Math.max(...list.map((v) => Math.abs(v.apartMs))))} ms apart`, proofs: [{ item: s.a.item, filter: s.a.filter }, { item: s.b.item, filter: s.b.filter }] });
  }

  const out: Match[] = [];
  for (const m of found.values()) {
    const x = byKey.get(key(c.names.item(m.a.item)!, m.a.ip))!, y = byKey.get(key(c.names.item(m.b.item)!, m.b.ip))!;
    // One side has to be the captured network's own device. Two far-away servers are not a finding.
    if (!x.local && !y.local) continue;
    if (x.local && y.local && x.mac !== y.mac) {
      const invented = [x, y].filter((d) => madeUp(d.mac));
      m.against.push({ kind: "Hardware address", points: invented.length ? -3 : -15, proofs: [x, y].map((d) => ({ item: c.letterOf(d.item), filter: `wr.item == "${c.letterOf(d.item)}" && eth.src == ${d.mac}` })),
        text: `Different hardware addresses: ${x.mac} and ${y.mac}.${invented.length ? ` ${invented.map((d) => d.mac).join(" and ")} ${invented.length === 1 ? "is" : "are"} marked as made up by the device itself, which phones and laptops do on Wi-Fi.` : ""}` });
    }
    if (x.local && y.local) {
      const both = await f.one<{ n: number; first: string | null }>(`SELECT count(*)::INTEGER n, min(m)::VARCHAR first FROM (SELECT ts//60000000000 m FROM packets WHERE item=${x.item} AND src=${quote(x.ip)} INTERSECT SELECT ts//60000000000 FROM packets WHERE item=${y.item} AND src=${quote(y.ip)})`);
      if (both.n > 2) m.against.push({ kind: "Two places at once", points: -60, text: `Both were active in the same minute, ${both.n} times. One device cannot do that unless a clock is wrong.`, proofs: [] });
      else {
        const gap = await f.one<{ before: string | null; after: string | null }>(`SELECT max(ts) FILTER (ts < ${y.t0})::VARCHAR AS before, min(ts) FILTER (ts > ${y.t1})::VARCHAR AS after FROM packets WHERE item=${x.item} AND src=${quote(x.ip)}`);
        if (gap.before && gap.after) m.for.push({ kind: "Never in two places", points: 8, text: `${x.name || x.ip} went quiet in item ${m.a.item} ${spell(Number(BigInt(y.t0) - BigInt(gap.before)) / 1e9)} before it appeared in item ${m.b.item}, and came back after it had left`, proofs: [] });
      }
    }
    // The same check-ins must not count twice, once for the program and once for the server.
    const print = m.for.find((s) => s.kind === "TLS fingerprint"), rare = m.for.find((s) => s.kind === "Rare server");
    if (print && rare) { rare.points = 3; rare.text += ". Mostly the same connections as the TLS fingerprint, so it adds little"; }
    m.score = Math.max(0, Math.min(100, [...m.for, ...m.against].reduce((s, v) => s + v.points, 0)));
    m.confidence = m.score >= 70 ? "high" : m.score >= 40 ? "medium" : "low";
    m.for.sort((a, b) => b.points - a.points);
    if (m.score >= 20) out.push(m);
  }
  return out.sort((a, b) => b.score - a.score).slice(0, 200);
}
