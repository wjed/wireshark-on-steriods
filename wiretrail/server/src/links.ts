// One connection, recorded in two places. Two captures of the same connection carry the same data at nearly the
// same time, even if a router changed the address on the way. This also shows whether two clocks agree.
// SPDX-License-Identifier: GPL-2.0-or-later
import { convFilter } from "./analysis.ts";
import type { Case } from "./case.ts";

export interface Shared {
  a: { item: string; conv: number; from: string; port: number; filter: string; t0: string }; b: { item: string; conv: number; from: string; port: number; filter: string; t0: string };
  server: string; serverPort: number; sent: number; received: number; apartMs: number; samePort: boolean; sameAddress: boolean; sni: string; ja4: string; /** The items in which the name and the fingerprint were really read. One collected as addressing only has neither. */ sniIn: string[]; ja4In: string[];
}
export interface ClockPair { a: string; b: string; connections: number; medianMs: number; spreadMs: number }
export interface Links { shared: Shared[]; clocks: ClockPair[] }

const WITHIN_MS = 2000;

export async function findLinks(c: Case): Promise<Links> {
  // The same server and port, the same number of bytes both ways, and a start within two seconds.
  const rows = await c.facts.rows<any>(`WITH two AS MATERIALIZED (SELECT b, bport, out_bytes, in_bytes FROM convs WHERE proto='tcp' AND answered AND packets >= 6 GROUP BY ALL HAVING count(DISTINCT item) > 1), k AS MATERIALIZED (SELECT v.* FROM convs v JOIN two USING (b, bport, out_bytes, in_bytes) WHERE v.proto='tcp' AND v.answered AND v.packets >= 6)
    SELECT x.conv xc, y.conv yc, x.item xi, y.item yi, x.a xa, y.a ya, x.aport xp, y.aport yp, x.b server, x.bport sport, x.out_bytes sent, x.in_bytes received, ((y.t0-x.t0)/1000000.0)::DOUBLE apart, x.sni, y.sni ys, x.ja4, y.ja4 yj,
      x.proto xproto, x.first_num xf, x.last_num xl, y.first_num yf, y.last_num yl, x.t0::VARCHAR xt, y.t0::VARCHAR yt
    FROM k x JOIN k y ON x.b=y.b AND x.bport=y.bport AND x.out_bytes=y.out_bytes AND x.in_bytes=y.in_bytes AND x.item<y.item AND abs(x.t0-y.t0) <= ${WITHIN_MS}000000 ORDER BY x.t0`);
  // Two different connections can carry equally little. Then the port or the TLS fingerprint has to agree as well.
  const good = rows.filter((r) => (r.xp === r.yp || r.sent > 100_000) && (!r.ja4 || !r.yj || r.ja4 === r.yj) && (!r.sni || !r.ys || r.sni === r.ys));
  const seen = new Set<string>(), shared: Shared[] = [];
  for (const r of good.sort((p, q) => Number(q.xp === q.yp) - Number(p.xp === p.yp) || Math.abs(p.apart) - Math.abs(q.apart))) {
    const kx = `${r.xc}/${r.yi}`, ky = `${r.yc}/${r.xi}`;
    if (seen.has(kx) || seen.has(ky)) continue;
    seen.add(kx); seen.add(ky);
    const x = c.letterOf(r.xi), y = c.letterOf(r.yi);
    shared.push({
      a: { item: x, conv: r.xc, from: r.xa, port: r.xp, t0: r.xt, filter: convFilter(x, { a: r.xa, b: r.server, aport: r.xp, bport: r.sport, proto: "tcp", first_num: r.xf, last_num: r.xl }) },
      b: { item: y, conv: r.yc, from: r.ya, port: r.yp, t0: r.yt, filter: convFilter(y, { a: r.ya, b: r.server, aport: r.yp, bport: r.sport, proto: "tcp", first_num: r.yf, last_num: r.yl }) },
      server: r.server, serverPort: r.sport, sent: r.sent, received: r.received, apartMs: r.apart, samePort: r.xp === r.yp, sameAddress: r.xa === r.ya, sni: r.sni ?? r.ys ?? "", ja4: r.ja4 ?? r.yj ?? "", sniIn: [...(r.sni ? [x] : []), ...(r.ys ? [y] : [])], ja4In: [...(r.ja4 ? [x] : []), ...(r.yj ? [y] : [])],
    });
  }
  const pairs = new Map<string, number[]>();
  for (const s of shared) pairs.set(`${s.a.item}${s.b.item}`, [...(pairs.get(`${s.a.item}${s.b.item}`) ?? []), s.apartMs]);
  const clocks = [...pairs].map(([k, v]) => { const o = [...v].sort((p, q) => p - q); return { a: k[0], b: k[1], connections: o.length, medianMs: o[o.length >> 1], spreadMs: o[o.length - 1] - o[0] }; });
  return { shared: shared.sort((p, q) => (BigInt(p.a.t0) < BigInt(q.a.t0) ? -1 : 1)), clocks };
}

/** Says how far the clocks of two items were checked against each other, directly or through a third item. */
export function clockCheck(l: Links, x: string, y: string): string {
  const between = (p: string, q: string) => l.clocks.find((v) => (v.a === p && v.b === q) || (v.a === q && v.b === p)), say = (v: ClockPair) => `items ${v.a} and ${v.b} agree within ${Math.max(1, Math.ceil(Math.abs(v.medianMs)))} ms, measured on ${v.connections} connection${v.connections === 1 ? "" : "s"} that both recorded`;
  const direct = between(x, y);
  if (direct) return `Clocks: ${say(direct)}.`;
  for (const t of new Set(l.clocks.flatMap((v) => [v.a, v.b]))) { const p = between(x, t), q = between(t, y); if (p && q) return `Clocks: ${say(p)}, and ${say(q)}.`; }
  return `The clocks of items ${x} and ${y} could not be compared, so this difference depends on both having been right.`;
}
