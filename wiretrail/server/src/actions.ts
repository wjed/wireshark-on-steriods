// Detectors for what people and machines do: steady streams that stop, controllers that are switched, one
// account on two computers, and chats that can be read. Like all others they know nothing about any case.
// SPDX-License-Identifier: GPL-2.0-or-later
import type { Case } from "./case.ts";
import { spell } from "./case.ts";
import { isPrivate } from "./analysis.ts";
import { count, plural, type Alert, type Fact } from "./detect.ts";
import { sharkd } from "./engine.ts";
import { quote } from "./facts.ts";
import { cut, type PacketRef } from "./slices.ts";

export const ACTION_LIMITS = {
  streamPackets: 400, streamSeconds: 1800, streamGap: 10, pauseSeconds: 60, pauseTimes: 20, pauseMost: 12, together: 30, repeatDays: 3,
  switchUsual: 3, switchApart: 1800, sameAccount: 1800, orderSeconds: 1, steerSeconds: 3, steerShare: 0.8, steerTimes: 4, steerChance: 0.1, talkPause: 1800, talkLines: 2,
};
const L = ACTION_LIMITS;
type Add = (a: Omit<Alert, "id" | "proof" | "rank" | "whoName" | "otherName"> & { filter: string; extra?: number }) => Promise<void>;
export interface Line { num: number; ts: string; who: string; text: string }
export interface Talk { item: string; server: string; port: number; room: string; people: { name: string; ip: string; also: { item: string; ip: string; name: string }[] }[]; lines: Line[]; /** The packets of all of them together. */ filter: string; /** Items that hold the same words. */ copies?: string[] }

const second = (ns: string | bigint) => new Date(Number(BigInt(ns) / 1_000_000n)).toISOString().slice(11, 19);
const stamp = (ns: string | bigint) => { const t = BigInt(ns), s = new Date(Number(t / 1_000_000n)).toISOString(); return s.slice(0, 19).replace("T", " "); };
const list = (x: string[]) => (x.length < 2 ? x.join("") : `${x.slice(0, -1).join(", ")} and ${x[x.length - 1]}`);
const S = 1_000_000_000n;

/** Whether somebody outside pulls the strings: does data from one server arrive shortly before each of these moments, and hardly ever otherwise? */
async function steered(c: Case, ip: string, times: string[]): Promise<{ ip: string; item: string; n: number; lo: number; hi: number } | null> {
  if (times.length < L.steerTimes) return null;
  const t = `(SELECT unnest([${times.join(",")}]::BIGINT[]) t)`, from = BigInt(times[0]) - 3600n * S, to = BigInt(times[times.length - 1]) + 3600n * S;
  const near = (await c.facts.rows<{ src: string; item: number; n: number; lo: number; hi: number }>(`WITH k AS (SELECT p.item, p.src, x.t, min(x.t - p.ts) d FROM packets p JOIN ${t} x ON p.ts < x.t AND p.ts >= x.t - ${BigInt(L.steerSeconds) * S} WHERE p.dst=${quote(ip)} AND p.tcp_len > 0 AND p.flag=0 AND p.ts BETWEEN ${from} AND ${to} AND NOT ${isPrivate("p.src")} GROUP BY 1,2,3)
    SELECT item, src, count(*)::INTEGER n, min(d)::DOUBLE lo, max(d)::DOUBLE hi FROM k GROUP BY 1,2 ORDER BY n DESC, item LIMIT 1`))[0];
  if (!near || near.n < times.length * L.steerShare) return null;
  // How often would that happen by chance? Count the short stretches of the hours around in which it sent something.
  const w = BigInt(L.steerSeconds) * S, busy = (await c.facts.one<{ n: number }>(`SELECT count(DISTINCT ts // ${w})::INTEGER n FROM packets WHERE item=${near.item} AND src=${quote(near.src)} AND dst=${quote(ip)} AND tcp_len>0 AND ts BETWEEN ${from} AND ${to}`)).n;
  return busy / Number((to - from) / w) < L.steerChance ? { ip: near.src, item: c.letterOf(near.item), n: near.n, lo: near.lo / 1e9, hi: near.hi / 1e9 } : null;
}

export async function detectActions(c: Case, add: Add, name: (item: number, ip: string) => string, talks: Talk[]) {
  const f = c.facts, label = (item: number, ip: string) => { const n = name(item, ip); return n === ip ? ip : `${n} (${ip})`; };
  // An address may have a name in one capture and none in another.
  const best = (item: number, ip: string) => { const own = name(item, ip); if (own !== ip && !own.includes(".")) return own; for (const i of c.items) { const n = name(c.names.item(i.letter)!, ip); if (n !== ip && !n.includes(".")) return n; } return own; };
  const strings = async (ip: string, times: string[], what: string, whom: string): Promise<{ why: string[]; facts: Fact[]; text: string; server: string }> => {
    const s = await steered(c, ip, times);
    if (!s) return { why: [], facts: [], text: "", server: "" };
    const who = name(c.names.item(s.item)!, s.ip);
    return { server: s.ip, text: ` Before each of these ${what}, data from ${who} had reached ${whom} ${s.lo.toFixed(1)} to ${s.hi.toFixed(1)} seconds earlier.`, why: [`${s.n} of ${times.length} ${what} came within ${L.steerSeconds} seconds after data from ${who}, which was otherwise quiet. That fits somebody outside who gives the orders.`],
      facts: [{ label: "Data from outside just before", value: `${who}, item ${s.item}`, filter: `wr.item == "${s.item}" && ip.src == ${s.ip} && ip.dst == ${ip} && tcp.len > 0 && frame.time >= "${stamp(BigInt(times[0]) - 5n * S)}" && frame.time <= "${stamp(BigInt(times[times.length - 1]) + S)}"` }] };
  };

  // Steady streams that stop -----------------------------------------------------------------------
  const key = `CASE WHEN udp_dstport IS NOT NULL THEN hash(item, src, dst, udp_dstport) ELSE hash(conv, src) END`;
  await f.run(`CREATE OR REPLACE TABLE steady AS WITH p AS (SELECT ${key} k, any_value(item) item, any_value(src) src, any_value(dst) dst, count(*)::INTEGER n, min(ts) t0, max(ts) t1 FROM packets WHERE flag<2 AND (udp_dstport IS NOT NULL OR tcp_len>0) GROUP BY 1 HAVING n >= ${L.streamPackets} AND max(ts)-min(ts) >= ${L.streamSeconds}e9 AND (max(ts)-min(ts))/n <= ${L.streamGap}e9) SELECT * FROM p`);
  await f.run(`CREATE OR REPLACE TABLE beats AS SELECT ${key} k, ts, ts - lag(ts) OVER (PARTITION BY ${key} ORDER BY ts) gap FROM packets WHERE flag<2 AND (udp_dstport IS NOT NULL OR tcp_len>0) AND ${key} IN (SELECT k FROM steady)`);
  const pauses = await f.rows<{ k: string; item: number; src: string; dst: string; n: number; med: number; a: string; b: string; m: number }>(`WITH m AS (SELECT k, median(gap)::DOUBLE med, quantile_cont(gap, .99)::DOUBLE q FROM beats GROUP BY 1), ok AS (SELECT * FROM m WHERE q <= med*5 + 1e9 AND med <= ${L.streamGap}e9)
    SELECT s.k::VARCHAR k, s.item, s.src, s.dst, s.n, ok.med, (b.ts-b.gap)::VARCHAR a, b.ts::VARCHAR b, count(*) OVER (PARTITION BY s.k)::INTEGER m FROM beats b JOIN ok USING (k) JOIN steady s USING (k) WHERE b.gap >= greatest(${L.pauseSeconds}e9, ok.med*${L.pauseTimes}) ORDER BY b.ts-b.gap`);
  const groups: { item: number; list: typeof pauses }[] = [];
  for (const p of pauses.filter((x) => x.m <= L.pauseMost)) {
    const g = groups.findLast((x) => x.item === p.item && BigInt(p.a) - BigInt(x.list[0].a) <= BigInt(L.together) * S);
    if (g && !g.list.some((x) => x.k === p.k)) g.list.push(p); else groups.push({ item: p.item, list: [p] });
  }
  const minute = (t: string) => Number((BigInt(t) / (60n * S)) % 1440n), alike = (x: { item: number; list: typeof pauses }, y: { item: number; list: typeof pauses }) => { const d = Math.abs(minute(x.list[0].a) - minute(y.list[0].a)); return x.item === y.item && Math.min(d, 1440 - d) <= 15 && x.list.some((p) => y.list.some((q) => q.k === p.k)); };
  const told = new Set<object>();
  for (const g of groups) {
    if (told.has(g)) continue;
    const same = groups.filter((x) => alike(g, x)), days = new Set(same.map((x) => BigInt(x.list[0].a) / (86400n * S))).size, routine = days >= L.repeatDays, letter = c.letterOf(g.item);
    if (routine) for (const x of same) told.add(x);
    const from = g.list.map((x) => BigInt(x.a)).reduce((x, y) => (x < y ? x : y)), to = g.list.map((x) => BigInt(x.b)).reduce((x, y) => (x > y ? x : y)), late = g.list.map((x) => BigInt(x.a)).reduce((x, y) => (x > y ? x : y)), back = g.list.map((x) => BigInt(x.b)).reduce((x, y) => (x < y ? x : y)), long = Number(back > late ? back - late : BigInt(g.list[0].b) - BigInt(g.list[0].a)) / 1e9; // all of them silent at once
    const goes = (await f.one<{ n: number }>(`SELECT count(DISTINCT s.k)::INTEGER n FROM steady s JOIN beats b USING (k) WHERE s.item=${g.item} AND s.dst=${quote(g.list[0].dst)} AND s.k NOT IN (${g.list.map((x) => `${x.k}::UBIGINT`).join(",")}) AND b.ts BETWEEN ${from} AND ${to}`)).n;
    const who = g.list.map((x) => name(g.item, x.src)).sort(), many = who.length > 1;
    const hosts = `(${g.list.map((x) => `ip.src == ${x.src}`).join(" || ")})`, around = (a: bigint, b: bigint) => `frame.time >= "${stamp(a - 20n * S)}" && frame.time <= "${stamp(b + 20n * S)}"`;
    await add({ detector: "silence", severity: routine ? "low" : many && goes ? "serious" : "notable", extra: routine ? 0 : 5 * who.length, item: letter, who: g.list[0].src, other: g.list[0].dst, start: String(from), end: routine ? same[same.length - 1].list[0].b : String(to),
      title: routine ? `${plural(who.length, "steady stream")} ${many ? "pause" : "pauses"} at the same time every day` : `${many ? list(who.length > 4 ? [...who.slice(0, 3), `${who.length - 3} others`] : who) : who[0]} went silent for ${spell(Math.round(long))}`,
      sentence: routine ? `${many ? `${who.length} devices` : who[0]} that send to ${label(g.item, g.list[0].dst)} without a break ${many ? "stop" : "stops"} for about ${spell(Math.round(long))} on ${days} days, always around ${second(from).slice(0, 5)} UTC.`
        : `${list(who)} ${many ? "send" : "sends"} to ${label(g.item, g.list[0].dst)} without a break, one packet every ${g.list[0].med >= 1e9 ? spell(Math.round(g.list[0].med / 1e9)) : `${Math.round(g.list[0].med / 1e6)} ms`}. ${many ? `The last packets came between ${second(from)} and ${second(g.list[g.list.length - 1].a)} UTC, then all ${who.length === 2 ? "two" : who.length === 3 ? "three" : who.length} were` : `The last packet came at ${second(from)} UTC, then it was`} silent${many ? " together" : ""} for ${spell(Math.round(long))}.${goes ? ` ${plural(goes, "other stream")} to the same receiver went on all the while.` : ""}`,
      limit: `A stream of at least ${L.streamPackets} packets over ${L.streamSeconds / 60} minutes, sent at an even pace, that pauses for ${L.pauseSeconds} seconds or more. ${L.repeatDays} days at the same time count as routine.`,
      innocent: "Devices restart, cables are pulled, and maintenance windows look like this.", why: routine ? [`It happened on ${days} days at the same time, which fits a scheduled restart.`] : [...(goes ? ["The receiver and the network were working: other streams to the same place went on."] : ["Every steady stream to this receiver stopped, so the receiver or the network itself may have been the cause."]), ...(many ? [`${who.length} separate devices rarely fail at the same moment by themselves. A switch or a power supply that they share can do it.`] : []), "It is not part of a daily routine."],
      facts: g.list.map((x) => ({ label: name(g.item, x.src), value: `silent from ${second(x.a)} to ${second(x.b)} (${spell(Math.round(Number(BigInt(x.b) - BigInt(x.a)) / 1e9))})`, filter: `wr.item == "${letter}" && ip.src == ${x.src} && ${around(BigInt(x.a), BigInt(x.b))}` })),
      filter: `wr.item == "${letter}" && ${hosts} && ip.dst == ${g.list[0].dst} && ${around(from, to)}`, support: !routine && goes ? [{ label: "Other streams to the same receiver in that time", filter: `wr.item == "${letter}" && !${hosts} && ip.dst == ${g.list[0].dst} && frame.time >= "${stamp(from)}" && frame.time <= "${stamp(to)}"` }] : [], data: { from: String(from), to: String(to), devices: g.list.map((x) => x.src), names: who, others: goes, routine } });
  }
  await f.run(`DROP TABLE beats`); await f.run(`DROP TABLE steady`);

  // Controllers that are switched --------------------------------------------------------------------
  // Modbus runs doors, pumps, lights and valves. An output that nobody ever touches is worth a look when somebody does.
  const WRITE = "Query:.*Func: *(5|6|15|16|22|23):";
  for (const i of c.items.filter((x) => x.split)) {
    const item = c.names.item(i.letter)!, refs = await f.rows<PacketRef & { src: string; dst: string }>(`SELECT item, num, part::INTEGER part, off, ts::VARCHAR ts, caplen, src, dst FROM packets WHERE item=${item} AND flag=0 AND contains(col_protocol, 'Modbus') AND regexp_matches(col_info, ${quote(WRITE)}) ORDER BY num LIMIT 20000`);
    if (!refs.length) continue;
    const slice = cut(c, i, refs, refs.length), by = new Map(refs.map((r) => [r.num, r])), writes: { num: number; ts: string; src: string; dst: string; out: string; value: string }[] = [];
    await sharkd.use(slice.file, async (s) => { const r = await s.call("frames", { column0: "mbtcp.unit_id:0", column1: "modbus.reference_num:0", column2: "modbus.data:0" }, 60_000); for (const x of r) { const p = by.get(slice.nums[x.num - 1])!; writes.push({ num: p.num, ts: p.ts, src: p.src, dst: p.dst, out: String(x.c[1]), value: String(x.c[2] ?? "") }); } });
    const outputs = new Map<string, typeof writes>();
    for (const w of writes) { const k = `${w.dst}/${w.out}`; outputs.set(k, [...(outputs.get(k) ?? []), w]); }
    const times = (l: typeof writes) => l.reduce((n, w, k) => n + (!k || BigInt(w.ts) - BigInt(l[k - 1].ts) > BigInt(L.switchApart) * S ? 1 : 0), 0);
    const usual = [...outputs.values()].filter((l) => times(l) >= 2), rare = [...outputs.values()].filter((l) => times(l) === 1);
    const habit = usual.length >= L.switchUsual, picked = (habit ? rare : [...outputs.values()].filter((l) => times(l) <= 2)).flat().sort((a, b) => a.num - b.num), batches: (typeof writes)[] = [];
    for (const w of picked) { const b = batches[batches.length - 1]; if (b && b[0].dst === w.dst && BigInt(w.ts) - BigInt(b[b.length - 1].ts) <= BigInt(L.switchApart) * S) b.push(w); else batches.push([w]); }
    if (batches.length > 20) continue;                  // then switching is what this network does all day
    for (const b of batches) {
      const outs = [...new Set(b.map((w) => w.out))].sort((x, y) => +x - +y), routine = usual.flat().length, t = b.map((w) => w.ts), on = (v: string) => (/^ff:?00$/i.test(v) ? "on" : /^00:?00$/.test(v) ? "off" : `set to ${v.replace(/:/g, "")}`);
      // Who asked for it: a computer whose request reached the sender of the command just before, every time.
      const asked = (await f.rows<{ src: string; n: number }>(`WITH x AS (SELECT unnest([${t.join(",")}]::BIGINT[]) t) SELECT p.src, count(DISTINCT x.t)::INTEGER n FROM packets p JOIN x ON p.ts <= x.t AND p.ts >= x.t - ${BigInt(L.orderSeconds) * S} WHERE p.item=${item} AND p.dst=${quote(b[0].src)} AND p.tcp_len>0 AND p.src <> ${quote(b[0].dst)} GROUP BY 1 ORDER BY 2 DESC LIMIT 1`))[0];
      const boss = asked && asked.n === new Set(t).size ? asked.src : "", pull = await strings(boss || b[0].src, t, "commands", boss ? best(item, boss) : name(item, b[0].src)), bossName = boss ? best(item, boss) : "", span = Number(BigInt(t[t.length - 1]) - BigInt(t[0])) / 1e9;
      await add({ detector: "control", severity: habit ? "serious" : "notable", extra: 5 * outs.length + (pull.text ? 15 : 0), item: i.letter, who: boss || b[0].src, other: b[0].dst, start: t[0], end: t[t.length - 1],
        title: habit ? `${outs.length === 1 ? `Output ${outs[0]}` : `Outputs ${list(outs)}`} of ${name(item, b[0].dst)} ${outs.length === 1 ? "was" : "were"} switched outside of all routine` : `${name(item, b[0].src)} switched ${plural(outs.length, "output")} of ${name(item, b[0].dst)}`,
        sentence: `${label(item, b[0].src)} switched ${outs.length === 1 ? `output ${outs[0]}` : `outputs ${list(outs)}`} of the controller ${label(item, b[0].dst)}, beginning at ${second(t[0])} UTC${span >= 60 ? `, and again ${spell(Math.round(span))} later` : ""}.${habit ? ` In the time that item ${i.letter} covers, nobody switched ${outs.length === 1 ? "it" : "them"} on any other occasion, while ${usual.length} other outputs were switched ${count(routine)} times.` : ""}${boss ? ` Each command followed a request from ${bossName === boss ? boss : `${bossName} (${boss})`} within ${L.orderSeconds} second.` : ""}${pull.text}`,
        limit: `Modbus write commands${habit ? ` to outputs that were used on one occasion only, while at least ${L.switchUsual} others are used again and again` : ""}. A request counts as the cause if it reached the sender within ${L.orderSeconds} second before every command.`,
        innocent: "Maintenance work, tests and rare deliveries use outputs that are otherwise left alone.", why: [...(habit ? ["The outputs have no part in the daily routine."] : ["This capture shows no routine to compare with, so this ranks lower."]), ...pull.why],
        facts: [...b.slice(0, 30).map((w) => ({ label: second(w.ts), value: `output ${w.out} ${on(w.value)}`, filter: `wr.item == "${i.letter}" && frame.number == ${w.num}` })), ...(boss ? [{ label: "Asked by", value: `${bossName}${bossName === boss ? "" : ` (${boss})`}`, filter: `wr.item == "${i.letter}" && ip.src == ${boss} && ip.dst == ${b[0].src} && frame.time >= "${stamp(BigInt(t[0]) - 2n * S)}" && frame.time <= "${stamp(BigInt(t[t.length - 1]) + S)}"` }] : []), ...pull.facts],
        filter: `wr.item == "${i.letter}" && frame.number in {${b.map((w) => w.num).join(", ")}}`, support: [...(boss ? [{ label: `Requests from ${bossName} before the commands`, filter: `wr.item == "${i.letter}" && ip.src == ${boss} && ip.dst == ${b[0].src} && frame.time >= "${stamp(BigInt(t[0]) - 2n * S)}" && frame.time <= "${stamp(BigInt(t[t.length - 1]) + S)}"` }] : []), ...pull.facts.map((y) => ({ label: `${y.label}: ${y.value}`, filter: y.filter! }))], data: { outputs: outs, boss, bossName, server: pull.server, by: b[0].src } });
    }
  }

  // One account on two computers -----------------------------------------------------------------------
  const uses = await f.rows<{ item: number; u: string; src: string; dst: string; n: number; t0: string; t1: string }>(`WITH l AS (SELECT item, split_part(http_authbasic, ':', 1) u, src, dst, ts FROM packets WHERE http_authbasic IS NOT NULL AND flag=0 AND ${isPrivate("src")}), g AS (SELECT item, u, dst FROM l GROUP BY 1,2,3 HAVING count(DISTINCT src) BETWEEN 2 AND 4)
    SELECT item, u, src, dst, count(*)::INTEGER n, min(ts)::VARCHAR t0, max(ts)::VARCHAR t1 FROM l JOIN g USING (item, u, dst) GROUP BY 1,2,3,4 ORDER BY n`);
  const seen = new Set<string>();
  for (const x of uses) {
    const k = `${x.item}/${x.u}/${x.dst}`, main = uses.filter((y) => y.item === x.item && y.u === x.u && y.dst === x.dst && y.src !== x.src).sort((a, b) => b.n - a.n)[0];
    if (seen.has(k) || !main) continue;
    seen.add(k);
    const letter = c.letterOf(x.item), test = (src: string) => `item=${x.item} AND src=${quote(src)} AND dst=${quote(x.dst)} AND starts_with(http_authbasic, ${quote(`${x.u}:`)})`;
    const acts = await f.rows<{ num: number; ts: string; m: string; uri: string }>(`SELECT num, ts::VARCHAR ts, http_request_method m, http_request_uri uri FROM packets WHERE ${test(x.src)} ORDER BY num LIMIT 200`);
    const near = await f.rows<{ num: number; ts: string; m: string; uri: string }>(`SELECT num, ts::VARCHAR ts, http_request_method m, http_request_uri uri FROM packets WHERE ${test(main.src)} AND ts BETWEEN ${BigInt(x.t0) - BigInt(L.sameAccount) * S} AND ${BigInt(x.t1) + BigInt(L.sameAccount) * S} ORDER BY num LIMIT 200`);
    const within = near.filter((y) => BigInt(y.ts) >= BigInt(x.t0) && BigInt(y.ts) <= BigInt(x.t1)), both = near.some((y) => BigInt(y.ts) < BigInt(x.t1)) && near.some((y) => BigInt(y.ts) > BigInt(x.t0));
    const one = best(x.item, x.src), two = best(x.item, main.src), pull = await strings(x.src, acts.map((y) => y.ts), "requests", one), changes = acts.filter((y) => y.m !== "GET").length;
    // What the system wrote down about it, if its log crossed the network: does it tell the two apart?
    const logs = await f.rows<{ item: number; num: number; info: string }>(`SELECT item, num, col_info info FROM packets WHERE col_protocol='Syslog' AND contains(col_info, ${quote(x.u)}) AND ts BETWEEN ${BigInt(x.t0) - S} AND ${BigInt(x.t1) + 2n * S} ORDER BY id LIMIT 60`), blind = logs.length > 0 && !logs.some((y) => y.info.includes(x.src) || y.info.toLowerCase().includes(one.toLowerCase()));
    // The program that sent the requests, as it names itself. Two different ones speak for two different users of the account.
    const agents = async (src: string) => (await f.rows<{ u: string }>(`SELECT http_user_agent u FROM packets WHERE ${test(src)} AND http_user_agent IS NOT NULL GROUP BY 1 ORDER BY count(*) DESC LIMIT 5`)).map((r) => r.u), hers = await agents(x.src), usual = await agents(main.src);
    const tools = hers.length && usual.length && !hers.some((u) => usual.includes(u)) ? ` The requests from ${one} name another program (${hers[0].slice(0, 60)}) than those from ${two} (${usual[0].slice(0, 60)}).` : "";
    await add({ detector: "account", severity: both && within.length ? "serious" : "notable", extra: 10 + (pull.text ? 20 : 0) + (blind ? 5 : 0), item: letter, who: x.src, other: x.dst, start: x.t0, end: x.t1, title: `The account ${x.u} was used on two computers${both && within.length ? " at once" : ""}`,
      sentence: `${two === main.src ? main.src : `${two} (${main.src})`} used the account ${x.u} at ${label(x.item, x.dst)} ${count(main.n)} times. ${one === x.src ? x.src : `${one} (${x.src})`} used it ${count(x.n)} times, only from ${second(x.t0)} to ${second(x.t1)} UTC on ${stamp(x.t0).slice(0, 10)}${changes ? `, to give ${plural(changes, "command")}` : ""}.${pull.text}${within.length ? ` Separately, in those same minutes, ${two} went on using the account ${plural(within.length, "time")}.` : ""}${tools}${blind ? ` The system's own log names only the account, so it cannot tell the two apart.` : ""}`,
      limit: `One account with a readable web login, at one server, from two to four computers of the network. Use within ${L.sameAccount / 60} minutes of each other counts as at once.`, innocent: "Shared accounts are common, and one person can sit at two computers.",
      why: [...(tools ? ["The two computers used different programs for it. A program can give a false name for itself."] : []), ...(within.length ? ["One person cannot easily do both at the same time from two desks."] : []), ...pull.why, ...(blind ? [`${plural(logs.length, "log message")} from that time ${logs.length === 1 ? "names" : "name"} ${x.u} and no computer. Whoever reads only the log sees one person.`] : [])],
      facts: [...acts.slice(0, 14).map((y) => ({ label: `${second(y.ts)}, ${one}`, value: `${y.m} ${y.uri}`, filter: `wr.item == "${letter}" && frame.number == ${y.num}` })), ...within.slice(0, 8).map((y) => ({ label: `${second(y.ts)}, ${two}`, value: `${y.m} ${y.uri}`, filter: `wr.item == "${letter}" && frame.number == ${y.num}` })), ...logs.slice(0, 3).map((y) => ({ label: "The log says", value: y.info.slice(0, 160), filter: `wr.item == "${c.letterOf(y.item)}" && frame.number == ${y.num}` })), ...pull.facts],
      filter: `wr.item == "${letter}" && ip.src == ${x.src} && ip.dst == ${x.dst} && http.authbasic contains "${x.u.replace(/["\\]/g, "\\$&")}:"`, support: [{ label: `Every use of ${x.u} from ${two}`, filter: `wr.item == "${letter}" && ip.src == ${main.src} && ip.dst == ${x.dst} && http.authbasic contains "${x.u.replace(/["\\]/g, "\\$&")}:"` }, ...(within.length ? [{ label: `${two} using ${x.u} in the same minutes`, filter: `wr.item == "${letter}" && frame.number in {${within.map((y) => y.num).join(", ")}}` }] : []), ...pull.facts.map((y) => ({ label: `${y.label}: ${y.value}`, filter: y.filter! })), ...(blind ? [{ label: "What the system's own log says", filter: logs.map((y) => `(wr.item == "${c.letterOf(y.item)}" && frame.number == ${y.num})`).join(" || ") }] : [])], data: { user: x.u, usual: main.src, usualName: two, name: one, within: within.length, server: pull.server, log: blind } });
  }

  // Chats that can be read ---------------------------------------------------------------------------------
  for (const t of talks) {
    const item = c.names.item(t.item)!, active = t.people.filter((p) => t.lines.some((l) => l.who === p.name)), known = active.filter((p) => p.also.length), talkers = [...new Set(active.map((p) => p.name))];
    await add({ detector: "chat", severity: "notable", extra: Math.min(25, t.lines.length) + 5 * known.length, item: t.item, who: active.length === 1 ? active[0].ip : "", other: t.server, start: t.lines[0].ts, end: t.lines[t.lines.length - 1].ts, title: `${talkers.length === 1 ? `${talkers[0]} writes` : `${list(talkers)} talk`} in ${t.room}`,
      sentence: `${plural(t.lines.length, "message")} in the chat room ${t.room} on ${label(item, t.server)}, from ${second(t.lines[0].ts)} to ${second(t.lines[t.lines.length - 1].ts)} UTC. ${active.map((p) => `${p.name} wrote from ${p.ip}${(() => { const named = p.also.filter((x) => x.name !== p.ip); return named.length ? `, which is ${named.map((x) => `${x.name}${x.name === x.ip || x.ip === p.ip ? "" : ` (${x.ip})`} in item ${x.item}`).join(" and ")}` : p.also.length ? `, the same connection as in item ${p.also[0].item}` : ""; })()}`).join(". ")}.`,
      limit: `Any IRC chat whose words can be read. A pause of ${spell(L.talkPause)} begins a new talk. An address counts as another item's device only if both captures hold the very same packets.`, innocent: "People chat about films, books and games in the same words.",
      why: ["A chat name says who somebody wants to be. The address says where the message came from, not who typed it.", ...(known.length ? [`The same packets were recorded at the other end: ${known.map((p) => `${p.name} in item ${p.also[0].item}`).join(", ")}.`] : []), ...(t.copies ? [`Item ${list(t.copies)} holds the same words.`] : [])],
      facts: t.lines.slice(0, 80).map((l) => ({ label: `${second(l.ts)}, ${l.who}`, value: l.text, filter: `wr.item == "${t.item}" && frame.number == ${l.num}` })), filter: t.filter, data: { room: t.room, lines: t.lines.slice(0, 80), people: active } });
  }
}

/** Reads IRC: who wrote what, taken from what each person sent, or from the server if the sender's own connection was not recorded. */
export async function findTalks(c: Case, name: (item: number, ip: string) => string, notes: string[]): Promise<Talk[]> {
  const convs = await c.facts.rows<{ conv: number; item: number; a: string; b: string; bport: number; proto: string; aport: number; first_num: number; last_num: number }>(`SELECT v.conv, v.item, v.a, v.b, v.aport, v.bport, v.proto, v.first_num, v.last_num FROM convs v WHERE v.flag=0 AND v.app='IRC' AND v.packets < 200000 ORDER BY v.conv LIMIT 400`);
  type Room = { item: number; server: string; port: number; room: string; lines: (Line & { own: boolean })[]; people: Map<string, { ip: string; conv: number }> };
  const rooms = new Map<string, Room>();
  for (const v of convs) {
    const item = c.items[v.item - 1], refs = await c.facts.rows<PacketRef & { src: string }>(`SELECT item, num, part::INTEGER part, off, ts::VARCHAR ts, caplen, src FROM packets WHERE conv=${v.conv} ORDER BY num`), slice = cut(c, item, refs, refs.length), at = new Map(refs.map((r) => [r.num, r.ts]));
    try {
      const got = await sharkd.use(slice.file, (s) => s.call("follow", { follow: "TCP", filter: "tcp.stream == 0" }, 60_000)), rest = ["", ""];
      let nick = "";
      for (const p of got.payloads ?? []) {
        const way = p.s ? 1 : 0, num = slice.nums[p.n - 1], text = rest[way] + Buffer.from(p.d, "base64").toString("utf8"), parts = text.split(/\r?\n/);
        rest[way] = parts.pop()!;
        for (const l of parts) {
          const own = /^NICK :?(\S+)/i.exec(l); if (own) { nick = own[1]; continue; }
          const m = /^(?::([^!\s]+)\S* )?PRIVMSG (\S+) :?(.*)$/i.exec(l); if (!m || !m[3]) continue;
          const who = m[1] ?? nick; if (!who) continue;
          const k = `${v.item}/${v.b}/${v.bport}/${m[2].toLowerCase()}`, r: Room = rooms.get(k) ?? { item: v.item, server: v.b, port: v.bport, room: m[2], lines: [], people: new Map() };
          rooms.set(k, r); r.lines.push({ num, ts: at.get(num)!, who, text: m[3], own: !m[1] });
          if (!m[1]) r.people.set(`${who}/${v.conv}`, { ip: v.a, conv: v.conv });
        }
      }
    } catch (e) { notes.push(`A chat in item ${item.letter} could not be read: ${(e as Error).message}`); }
  }
  const out: Talk[] = [];
  for (const r of rooms.values()) {
    r.lines.sort((x, y) => (BigInt(x.ts) < BigInt(y.ts) ? -1 : 1));
    // The server repeats every message to the others. Keep what the writer sent, and the first repeat only if that is missing.
    const kept: typeof r.lines = [], twin = (x: (typeof r.lines)[0], y: (typeof r.lines)[0]) => x !== y && x.who === y.who && x.text === y.text && (BigInt(x.ts) > BigInt(y.ts) ? BigInt(x.ts) - BigInt(y.ts) : BigInt(y.ts) - BigInt(x.ts)) < 5n * S;
    for (const l of r.lines) if (l.own || (!r.lines.some((x) => x.own && twin(l, x)) && !kept.some((x) => twin(l, x)))) kept.push(l);
    let talk: (Line & { own: boolean })[] = []; const talks: (Line & { own: boolean })[][] = [];
    for (const l of kept) { if (talk.length && BigInt(l.ts) - BigInt(talk[talk.length - 1].ts) > BigInt(L.talkPause) * S) { talks.push(talk); talk = []; } talk.push(l); }
    if (talk.length) talks.push(talk);
    for (const lines of talks.filter((x) => x.length >= L.talkLines)) {
      const t0 = BigInt(lines[0].ts), t1 = BigInt(lines[lines.length - 1].ts), people: Talk["people"] = [], letter = c.letterOf(r.item);
      for (const [k, p] of r.people) {
        const v = convs.find((x) => x.conv === p.conv)!, who = k.slice(0, k.lastIndexOf("/")), life = await c.facts.one<{ a: string; b: string }>(`SELECT t0::VARCHAR a, t1::VARCHAR b FROM convs WHERE conv=${p.conv}`);
        if (BigInt(life.b) < t0 || BigInt(life.a) > t1 || people.some((x) => x.name === who && x.ip === p.ip)) continue;
        const also = await c.facts.rows<{ item: number; ip: string }>(`SELECT q.item, q.src ip FROM packets p JOIN sight s ON s.id=p.id JOIN packets q ON q.id=s.oid WHERE p.conv=${p.conv} AND p.src=${quote(v.a)} GROUP BY 1,2 HAVING count(DISTINCT p.id) >= 3 ORDER BY 1`);
        people.push({ name: who, ip: p.ip, also: also.map((a) => ({ item: c.letterOf(a.item), ip: a.ip, name: name(a.item, a.ip) })) });
      }
      const same = [...new Set(lines.map((l) => l.num))];
      out.push({ item: letter, server: r.server, port: r.port, room: r.room, people, lines: lines.map(({ own: _own, ...l }) => l), filter: `wr.item == "${letter}" && frame.number in {${same.slice(0, 400).join(", ")}}` });
    }
  }
  // The same talk, recorded somewhere else as well: keep the fuller one. The clocks may still disagree by some minutes.
  const holds = (big: Talk, small: Talk) => big !== small && big.item !== small.item && big.room === small.room && small.lines.every((l) => big.lines.some((k) => k.who === l.who && k.text === l.text && Math.abs(Number(BigInt(k.ts) - BigInt(l.ts))) < 900e9));
  // Of two equal ones, the one that knows more of the people counts: the recording at the server.
  out.sort((x, y) => new Set(y.people.map((p) => p.name)).size - new Set(x.people.map((p) => p.name)).size || (x.item < y.item ? -1 : 1));
  const once = out.filter((t) => { const full = out.find((x) => holds(x, t) && (!holds(t, x) || out.indexOf(x) < out.indexOf(t))); if (full) (full.copies ??= []).push(t.item); return !full; });
  return once.sort((x, y) => (BigInt(x.lines[0].ts) < BigInt(y.lines[0].ts) ? -1 : 1));
}
