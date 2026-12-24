// Several captures of one event. Finds the same packet in two of them, reads from that how far their clocks are apart,
// and tells who recorded what. Clocks are only corrected when somebody asks for it, and never in the evidence.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { Worker } from "node:worker_threads";
import { convFilter } from "./analysis.ts";
import { CaseError, ROLES, spell, type Case, type Item, type Role } from "./case.ts";
import { CORES } from "./config.ts";
import { discard } from "./engine.ts";
import { hostNames } from "./analysis.ts";
import { quote } from "./facts.ts";

/** What two captures say about each other. offsetNs: the clock of b minus the clock of a, at the time midNs of a. rate: how much b gains for each unit of time. */
export interface Pair {
  a: string; b: string; packets: number; offsetNs: string; midNs: string; rate: number; travelNs: string | null; spreadNs: string; driftNsPerHour: number; hops: number;
  /** both: seen in both directions, so clock and travel time can be told apart. same: on one wire. one: only one direction, travel time is in the offset. */
  basis: "both" | "same" | "one";
}
export interface Merge { pairs: Pair[] }
const NONE: Merge = { pairs: [] }, NEAR = 1_000_000_000;

function printParts(c: Case, items: Item[]): Promise<string[]> {
  const jobs = items.flatMap((i) => i.split!.parts.map((p) => ({ file: path.join(c.partDir(i), p.file), part: parseInt(p.file.slice(5), 10), item: i.id, size: p.bytes, out: path.join(c.partDir(i), `${p.file}.prints.csv`) }))).sort((a, b) => b.size - a.size);
  const lanes: (typeof jobs)[] = Array.from({ length: Math.min(CORES, 6, jobs.length) }, () => []), load = lanes.map(() => 0);
  for (const j of jobs) { const k = load.indexOf(Math.min(...load)); lanes[k].push(j); load[k] += j.size; }
  return Promise.all(lanes.map((l) => new Promise<void>((ok, bad) => { const w = new Worker(new URL("./print-worker.mjs", import.meta.url), { workerData: l }); w.on("error", bad); w.on("exit", (code) => (code ? bad(new Error("Comparing the captures failed.")) : ok())); }))).then(() => jobs.map((j) => j.out));
}

/** Runs with the analysis whenever a case has two captures or more. */
export async function matchCaptures(c: Case): Promise<Merge> {
  const f = c.facts, items = c.items.filter((i) => i.split && i.split.kept > 0);
  await f.run("DELETE FROM sight");
  if (items.length < 2) return NONE;
  // Fingerprints are made once for each processing of an item.
  const have = new Map((await f.rows<{ item: number; stamp: string }>("SELECT item, any_value(stamp) stamp FROM prints GROUP BY 1")).map((r) => [r.item, r.stamp])), need = items.filter((i) => have.get(i.id) !== i.stages.processed);
  if (need.length) {
    await printParts(c, need);
    for (const i of need) {
      const files = i.split!.parts.map((p) => path.join(c.partDir(i), `${p.file}.prints.csv`)).filter((x) => fs.existsSync(x) && fs.statSync(x).size > 0);
      await f.run(`DELETE FROM prints WHERE item=${i.id}`);
      if (files.length) await f.run(`INSERT INTO prints SELECT p.id, p.item, (r.hi << 32) | r.lo, r.kind, p.ts, ${quote(i.stages.processed!)} FROM read_csv([${files.map((x) => quote(x.replace(/\\/g, "/"))).join(",")}], header=false, auto_detect=false, delim=',', columns={'part':'SMALLINT','seq':'INTEGER','hi':'UBIGINT','lo':'UBIGINT','kind':'TINYINT'}) r JOIN packets p ON p.item=${i.id} AND p.part=r.part AND p.seq=r.seq`);
      for (const p of i.split!.parts) discard(path.join(c.partDir(i), `${p.file}.prints.csv`));
    }
  }
  const pairs: Pair[] = [];
  await f.run("CREATE OR REPLACE TEMP TABLE pu AS SELECT item, fp, min(id) id, min(ts) ts, count(*) n, any_value(kind) kind FROM prints GROUP BY 1,2");
  for (const [k, x] of items.entries()) for (const y of items.slice(k + 1)) {
    // Packets that exist once in each capture cannot be confused with others, however wrong a clock is.
    await f.run(`CREATE OR REPLACE TEMP TABLE pd AS SELECT v.ts-u.ts AS d, u.ts AS t, p.ip_ttl AS tx, q.ip_ttl AS ty FROM pu u JOIN pu v USING (fp) JOIN packets p ON p.id=u.id JOIN packets q ON q.id=v.id WHERE u.item=${x.id} AND v.item=${y.id} AND u.n=1 AND v.n=1 AND u.kind IN (6,17)`);
    const mode = await f.one<{ s: number; n: number; total: number } | undefined>("SELECT s, n, total FROM (SELECT round(d/1e9)::DOUBLE s, count(*)::INTEGER n, sum(count(*)) OVER ()::INTEGER total FROM pd GROUP BY 1) ORDER BY n DESC LIMIT 1");
    if (!mode || mode.n < 3) continue;
    const near = `abs(d/1e9 - (${mode.s})) <= 1.6`;
    // A clock that runs too fast moves away steadily. That slope is measured first, separately for each direction, and taken out.
    const g = await f.one<any>(`SELECT ((min(t)+max(t))//2)::VARCHAR AS mid, ((max(t)-min(t))/3.6e12)::DOUBLE AS hours, count(*)::INTEGER n FROM pd WHERE ${near}`), T = BigInt(g.mid);
    const slopes = g.hours > .15 && g.n >= 30 ? await f.rows<{ k: number; n: number; s: number; r2: number }>(`SELECT sign(tx-ty)::INTEGER k, count(*)::INTEGER n, regr_slope(d::DOUBLE, (t-${T})::DOUBLE) s, regr_r2(d::DOUBLE, (t-${T})::DOUBLE) r2 FROM pd WHERE ${near} GROUP BY 1 HAVING count(*) >= 10`) : [];
    const sure = slopes.filter((x) => x.r2 > .8 && Math.abs(x.s) < 1e-2), rate = sure.length === slopes.length && sure.length ? sure.reduce((v, x) => v + x.s * x.n, 0) / sure.reduce((v, x) => v + x.n, 0) : 0;
    const r = await f.one<any>(`WITH e AS (SELECT d - (${rate})*(t-${T})::DOUBLE AS d, tx, ty FROM pd WHERE ${near}) SELECT count(*)::INTEGER n, median(d)::BIGINT::VARCHAR AS mid, (median(d) FILTER (tx > ty))::BIGINT::VARCHAR AS fwd, (median(d) FILTER (tx < ty))::BIGINT::VARCHAR AS rev, count(*) FILTER (tx > ty)::INTEGER nf, count(*) FILTER (tx < ty)::INTEGER nr, count(*) FILTER (tx = ty)::INTEGER ns,
      (median(abs(tx-ty)))::DOUBLE hops, (quantile_cont(d, .9)-quantile_cont(d, .1))::BIGINT::VARCHAR AS spread FROM e`);
    if (r.n < 3 || r.n < mode.total * .4) continue;               // scattered matches are chance, not one event
    let basis: Pair["basis"] = r.ns >= r.n * .5 ? "same" : "one", offset = BigInt(r.mid), travel: bigint | null = null;
    if (basis !== "same" && r.nf >= 2 && r.nr >= 2) { const a = BigInt(r.fwd), b = BigInt(r.rev), t = (a - b) / 2n; if (t >= -50_000n) { basis = "both"; offset = (a + b) / 2n; travel = t < 0n ? 0n : t; } }
    if (basis === "same") travel = 0n;
    pairs.push({ a: x.letter, b: y.letter, packets: r.n, offsetNs: String(offset), midNs: g.mid, rate, travelNs: travel === null ? null : String(travel), spreadNs: r.spread, driftNsPerHour: Math.round(rate * 3.6e12), hops: Math.round(r.hops ?? 0), basis });
    // Each packet goes with the nearest of its kind, and only if the choice is mutual.
    const late = `(v.ts-u.ts-(${offset})-((${rate})*(u.ts-${T})::DOUBLE)::BIGINT)`;
    await f.run(`CREATE OR REPLACE TEMP TABLE pc AS SELECT u.id x, v.id y, ${late}::BIGINT dt FROM (SELECT p.* FROM prints p JOIN pu USING (item, fp) WHERE p.item=${x.id} AND pu.n <= 1000) u JOIN (SELECT p.* FROM prints p JOIN pu USING (item, fp) WHERE p.item=${y.id} AND pu.n <= 1000) v USING (fp) WHERE abs(${late}) <= ${NEAR}`);
    await f.run(`INSERT INTO sight WITH m AS (SELECT x, y, dt FROM (SELECT *, row_number() OVER (PARTITION BY x ORDER BY abs(dt), y) i, row_number() OVER (PARTITION BY y ORDER BY abs(dt), x) j FROM pc) WHERE i=1 AND j=1) SELECT x, ${x.id}, y, ${y.id}, dt FROM m UNION ALL SELECT y, ${y.id}, x, ${x.id}, -dt FROM m`);
  }
  for (const t of ["pu", "pd", "pc"]) await f.run(`DROP TABLE IF EXISTS ${t}`);
  return { pairs };
}

export interface Proposal { letter: string; addNs: string; rate: number; atNs: string; via: string; packets: number; basis: Pair["basis"] }
/** How much to add to each clock so that all agree with one. Goes through a third capture where two have nothing in common. */
export function proposals(c: Case, reference: string): Proposal[] {
  const pairs = c.analysis?.merge?.pairs ?? [], T = BigInt(pairs[0]?.midNs ?? 0), done = new Map<string, Omit<Proposal, "letter" | "addNs" | "atNs"> & { add: bigint }>([[reference, { add: 0n, rate: 0, via: "", packets: 0, basis: "both" }]]), queue = [reference];
  while (queue.length) {
    const at = queue.shift()!, base = done.get(at)!;
    // The best measured neighbors first: both directions, then many packets.
    for (const p of pairs.filter((q) => q.a === at || q.b === at).sort((p, q) => Number(p.basis === "one") - Number(q.basis === "one") || q.packets - p.packets)) {
      const other = p.a === at ? p.b : p.a; if (done.has(other)) continue;
      const sign = p.a === at ? 1 : -1, off = BigInt(p.offsetNs) + BigInt(Math.round(p.rate * Number(T - BigInt(p.midNs))));
      done.set(other, { add: base.add - BigInt(sign) * off, rate: base.rate - sign * p.rate, via: at, packets: p.packets, basis: p.basis }); queue.push(other);
    }
  }
  done.delete(reference);
  return [...done].map(([letter, v]) => ({ letter, addNs: String(v.add), rate: v.rate, atNs: String(T), via: v.via, packets: v.packets, basis: v.basis }));
}
const wrong = (p: Proposal) => { const a = Number(p.addNs); return Math.abs(a) > 500_000 || Math.abs(p.rate) * 3.6e12 > 1e6; };
export const apart = (ns: bigint) => { const a = ns < 0n ? -ns : ns; return a >= 90_000_000_000n ? spell(Math.round(Number(a) / 1e9)) : a >= 1_000_000_000n ? `${(Number(a) / 1e9).toFixed(3)} seconds` : a >= 1_000_000n ? `${(Number(a) / 1e6).toFixed(a >= 10_000_000n ? 0 : 1)} ms` : `${Math.round(Number(a) / 1e3)} \u00B5s`; };

export function alignClocks(c: Case, reference: string, role: Role) {
  if (!["intake", "review"].includes(role)) throw new CaseError("Intake or Review can correct a clock.", 403);
  c.item(reference);
  const list = proposals(c, reference).filter(wrong);
  if (!list.length) throw new CaseError("These clocks already agree, or the captures have no packets in common.");
  for (const p of list) {
    const add = BigInt(p.addNs), item = c.item(p.letter);
    c.shiftClock(item, add, p.rate, BigInt(p.atNs), `The clock was ${apart(add)} ${add > 0n ? "behind" : "ahead of"} item ${reference}`, `${ROLES[role]} ${add > 0n ? "added" : "took"} ${apart(add)} ${add > 0n ? "to" : "off"} every time stamp in the results, so that it agrees with item ${reference}.${Math.abs(p.rate) * 3.6e12 > 1e6 ? ` The clock also ran too ${p.rate < 0 ? "fast" : "slow"}, by ${apart(BigInt(Math.round(Math.abs(p.rate) * 3.6e12)))} an hour, and that was taken out too.` : ""} Measured on ${p.packets.toLocaleString("en-US")} packets that item ${p.via} recorded too. The evidence file was not changed.`, role, { reference, via: p.via, packets: p.packets, nanoseconds: p.addNs, partsPerMillion: +(p.rate * 1e6).toFixed(3) });
  }
  return list;
}

/** Who recorded what, for the window "Compare Captures". */
export async function compareAll(c: Case) {
  if (c.analysis && !c.analysis.merge && c.phase === "idle") { const m = await matchCaptures(c); if (c.analysis) { c.analysis.merge = m; c.keepAnalysis(); } }
  const f = c.facts, start = performance.now(), items = c.items.filter((i) => i.split && i.split.kept > 0), BINS = 160;
  const range = await f.one<{ a: string; b: string }>("SELECT min(ts)::VARCHAR a, max(ts)::VARCHAR b FROM packets"), a = BigInt(range.a), step = (BigInt(range.b) - a) / BigInt(BINS) + 1n;
  const [bins, seen, times] = await Promise.all([
    f.rows<{ item: number; k: number; n: number }>(`SELECT item, ((ts-${a})//${step})::INTEGER k, count(*)::INTEGER n FROM packets GROUP BY 1,2`),
    f.rows<{ item: number; n: number }>("SELECT item, count(DISTINCT id)::INTEGER n FROM sight GROUP BY 1"),
    f.rows<{ item: number; t0: number; t1: number; n: number; big: number }>("SELECT item, (min(ts)/1e6)::DOUBLE t0, (max(ts)/1e6)::DOUBLE t1, count(*)::INTEGER n, count(*) FILTER (len > 1600)::INTEGER big FROM packets GROUP BY 1"),
  ]);
  const again = (await f.one<{ n: number }>("SELECT count(DISTINCT id)::INTEGER n FROM sight WHERE other < item")).n;
  return {
    t0: Number(a / 1000n) / 1000, step: Number(step) / 1e6, bins: BINS, again, pairs: c.analysis?.merge?.pairs ?? [], ms: Math.round(performance.now() - start),
    items: items.map((i) => { const t = times.find((x) => x.item === i.id)!, row = new Array(BINS).fill(0); for (const b of bins) if (b.item === i.id) row[b.k] = b.n; return { letter: i.letter, title: i.title, file: i.fileName, t0: t.t0, t1: t.t1, packets: t.n, seen: seen.find((x) => x.item === i.id)?.n ?? 0, big: t.big, addedNs: i.clockOffsetNs, rate: i.clockRate ?? 0, clock: i.problems.find((p) => p.id === "clock")?.title ?? "", row }; }),
    proposals: Object.fromEntries(items.map((i) => [i.letter, proposals(c, i.letter)])),
  };
}

/** Two captures side by side: their common connections, and which devices and servers only one of them knows. */
export async function comparePair(c: Case, la: string, lb: string) {
  const f = c.facts, x = c.item(la), y = c.item(lb), names = await hostNames(c), start = performance.now(), r0 = await f.rows<{ item: number; a: string; b: string }>(`SELECT item, min(ts)::VARCHAR a, max(ts)::VARCHAR b FROM packets WHERE item IN (${x.id},${y.id}) GROUP BY 1`);
  const span = (i: number) => r0.find((r) => r.item === i)!, over = BigInt(span(x.id).a) < BigInt(span(y.id).b) && BigInt(span(y.id).a) < BigInt(span(x.id).b);
  const SLACK = 1_000_000_000n, inside = (i: number) => { const s = span(i); return `ts BETWEEN ${BigInt(s.a) - SLACK} AND ${BigInt(s.b) + SLACK}`; };
  const rows = await f.rows<any>(`WITH m AS (SELECT p.conv xc, q.conv yc, count(*)::INTEGER n, median(s.dt)::DOUBLE dt FROM sight s JOIN packets p ON p.id=s.id JOIN packets q ON q.id=s.oid WHERE s.item=${x.id} AND s.other=${y.id} GROUP BY 1,2),
      ox AS (SELECT p.conv, count(*)::INTEGER n FROM packets p JOIN prints r ON r.id=p.id WHERE p.item=${x.id} AND p.conv IN (SELECT xc FROM m) AND p.${inside(y.id)} AND NOT EXISTS (SELECT 1 FROM sight s WHERE s.id=p.id AND s.other=${y.id}) GROUP BY 1),
      oy AS (SELECT p.conv, count(*)::INTEGER n FROM packets p JOIN prints r ON r.id=p.id WHERE p.item=${y.id} AND p.conv IN (SELECT yc FROM m) AND p.${inside(x.id)} AND NOT EXISTS (SELECT 1 FROM sight s WHERE s.id=p.id AND s.other=${x.id}) GROUP BY 1),
      big AS (SELECT conv FROM packets WHERE item IN (${x.id},${y.id}) AND len > 1600 GROUP BY 1)
    SELECT m.*, u.a ua, u.b ub, u.aport uap, u.bport ubp, u.proto, u.app, u.first_num uf, u.last_num ul, (u.t0/1e6)::DOUBLE t, v.a va, v.b vb, v.aport vap, v.bport vbp, v.first_num vf, v.last_num vl, COALESCE(ox.n,0) xo, COALESCE(oy.n,0) yo, (m.xc IN (SELECT conv FROM big) OR m.yc IN (SELECT conv FROM big)) big, count(*) OVER ()::INTEGER total, sum(m.n) OVER ()::INTEGER same
    FROM m JOIN convs u ON u.conv=m.xc JOIN convs v ON v.conv=m.yc LEFT JOIN ox ON ox.conv=m.xc LEFT JOIN oy ON oy.conv=m.yc ORDER BY (u.a<>v.a OR u.b<>v.b OR COALESCE(ox.n,0)+COALESCE(oy.n,0)>0) DESC, m.n DESC LIMIT 400`);
  const host = async (i: number, local: boolean) => f.rows<{ ip: string; mac: string; name: string; bytes: number }>(`SELECT ip, COALESCE(mac,'') mac, COALESCE(name,'') AS name, (bytes_out+bytes_in)::BIGINT bytes FROM hosts WHERE item=${i} AND ${local ? "local" : "NOT local"} ORDER BY 4 DESC LIMIT 3000`);
  const split = async (local: boolean) => {
    const [p, q, p2, q2] = await Promise.all([host(x.id, local), host(y.id, local), host(x.id, !local), host(y.id, !local)]), elseP = new Set(p2.map((h) => h.ip)), elseQ = new Set(q2.map((h) => h.ip)), keys = (h: any) => [h.ip, ...(local && h.mac ? [h.mac] : []), ...(h.name ? [h.name.toLowerCase()] : [])], inP = new Set(p.flatMap(keys)), inQ = new Set(q.flatMap(keys));
    const line = (l: string, h: any) => ({ ip: h.ip, name: h.name, bytes: h.bytes, filter: `wr.item == "${l}" && wr.addr == "${h.ip}"` });
    return { both: p.filter((h) => keys(h).some((k) => inQ.has(k))).length, a: p.filter((h) => !elseQ.has(h.ip) && !keys(h).some((k) => inQ.has(k))).slice(0, 60).map((h) => line(la, h)), b: q.filter((h) => !elseP.has(h.ip) && !keys(h).some((k) => inP.has(k))).slice(0, 60).map((h) => line(lb, h)), na: p.filter((h) => !elseQ.has(h.ip) && !keys(h).some((k) => inQ.has(k))).length, nb: q.filter((h) => !elseP.has(h.ip) && !keys(h).some((k) => inP.has(k))).length };
  };
  const cf = (l: string, a: string, b: string, ap: any, bp: any, proto: string, first: number, last: number) => convFilter(l, { a, b, aport: ap, bport: bp, proto, first_num: first, last_num: last });
  return {
    a: la, b: lb, overlap: over, total: rows[0]?.total ?? 0, same: rows[0]?.same ?? 0, devices: await split(true), servers: await split(false), ms: Math.round(performance.now() - start),
    rows: rows.map((r, i) => ({ id: i, t: r.t, app: r.app ?? "", proto: r.proto, x: `${names(x.id, r.ua)}${r.uap ? `:${r.uap}` : ""} \u2192 ${names(x.id, r.ub)}${r.ubp ? `:${r.ubp}` : ""}`, xip: `${r.ua}, ${r.ub}`, y: `${names(y.id, r.va)}${r.vap ? `:${r.vap}` : ""} \u2192 ${names(y.id, r.vb)}${r.vbp ? `:${r.vbp}` : ""}`, yip: `${r.va}, ${r.vb}`, changed: r.ua !== r.va || r.ub !== r.vb || r.uap !== r.vap, n: r.n, dt: r.dt, xo: r.xo, yo: r.yo, big: r.big, filter: `(wr.conv == ${r.xc}) || (wr.conv == ${r.yc})`, fx: cf(la, r.ua, r.ub, r.uap, r.ubp, r.proto, r.uf, r.ul), xconv: r.xc, yconv: r.yc })),
  };
}

/** The same packet in the other captures. */
export async function sightings(c: Case, letter: string, num: number) {
  return (await c.facts.rows<{ other: number; num: number; dt: number }>(`SELECT s.other, p.num, s.dt::DOUBLE dt FROM sight s JOIN packets p ON p.id=s.oid WHERE s.id=${c.item(letter).id}::BIGINT*4294967296+${num} ORDER BY s.dt`)).map((r) => ({ item: c.letterOf(r.other), num: r.num, ns: r.dt }));
}
