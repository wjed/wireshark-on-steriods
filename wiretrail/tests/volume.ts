// How the app copes with one very large capture. Prints times and memory, and fails if something stops working.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA } from "../server/src/config.ts";
import { sharkd } from "../server/src/engine.ts";
import { firstLook, indicators, space } from "../server/src/leads.ts";
import { packetDetail } from "../server/src/slices.ts";
import { statistics } from "../server/src/stats.ts";
import { entities, graph, minimap, overview, packetList, positionOf } from "../server/src/views.ts";
import { startZeek, zeekLines, zeekVersion } from "../server/src/zeek.ts";
import { check } from "./check.ts";

export async function volumeTest(file: string) {
  const id = "volume", home = path.join(DATA, "cases", id);
  fs.rmSync(home, { recursive: true, force: true });
  const c = await Case.open(id, { id, name: "Volume", summary: "", question: "", created: new Date().toISOString(), quick: true });
  let peak = 0;
  const watch = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 500), time = async (what: string, limit: number, run: () => Promise<unknown>) => check(what, async () => { const t = performance.now(); await run(); const s = (performance.now() - t) / 1000; console.log(`        ${s.toFixed(s < 10 ? 2 : 0)} s`); if (s > limit) throw new Error(`${s.toFixed(1)} s, more than ${limit}`); });
  const i = c.expect({ title: "Volume", file: path.basename(file), collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } });
  await check("the capture is read and analyzed", async () => { await c.receiveFile(i, file, "intake"); await c.settled(); console.log("       ", JSON.stringify(Object.fromEntries(Object.entries(i.timings).map(([k, v]) => [k, Math.round(v)]))), "s;", i.split?.kept.toLocaleString("en-US"), "packets"); if (i.status !== "ready") throw new Error(`${i.status}: ${i.error}`); });
  await time("the list opens", 2, () => packetList(c, "", 0, 200)); await time("the end of the list", 4, () => packetList(c, "", (i.split?.kept ?? 300) - 200, 200)); await time("a common filter", 2, () => packetList(c, "tcp.port == 443 && ip.addr == 10.20.10.31", 0, 200)); await time("a filter that few packets match", 2, () => packetList(c, 'dns.qry.name contains "bright"', 0, 200));
  await time("sorted by length", 8, () => packetList(c, "", 0, 200, undefined, { by: "len", down: true })); await time("sorted by source", 15, () => packetList(c, "", 0, 200, undefined, { by: "src", down: false })); await time("one packet in detail", 3, () => packetDetail(c, "A", Math.floor((i.split?.kept ?? 2) / 2))); await time("where a packet stands", 3, () => positionOf(c, "tcp", "A", 1000)); await time("colors in the scroll bar", 8, () => minimap(c, "", { by: "time", down: false }));
  await time("a filter for the engine", 60, () => packetList(c, "tcp.analysis.flags", 0, 200));
  for (const w of ["hierarchy", "conversations", "endpoints", "lengths", "expert"]) await time(`statistics: ${w}`, 15, () => statistics(c, w, "", { kind: "tcp" }));
  await time("overview", 6, () => overview(c, "")); await time("first look", 15, () => firstLook(c)); await time("indicators", 20, () => indicators(c)); await time("3D", 15, () => space(c, 160, "")); await time("link graph", 10, () => graph(c, false)); await time("devices", 3, () => entities(c, "device", ""));
  if (zeekVersion()) await time("Zeek", 900, async () => { const z = await startZeek(c, "analysis"); console.log(`        ${z.lines.toLocaleString("en-US")} lines, ${z.tied} of ${z.tieable} tied`); }), await time("a page of conn.log", 3, () => zeekLines(c, "conn", "", "", 1000, 200));
  clearInterval(watch);
  console.log(`        memory of the service: ${(peak / 1e9).toFixed(1)} GB at most. Data on disk: ${(fs.statSync(path.join(home, "derived", "facts.duckdb")).size / 1e9).toFixed(1)} GB of facts`);
  await sharkd.forget("");
  c.close();
  fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 });
}
