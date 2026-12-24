// Opens many different captures the way a person would, and asks every screen for its data. Nothing may crash,
// and every filter that a screen offers has to be a filter that works.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA, ROOT } from "../server/src/config.ts";
import { sharkd } from "../server/src/engine.ts";
import { sources } from "../server/src/flows.ts";
import { exportIndicators, findAnywhere, firstLook, indicators, space, sweep } from "../server/src/leads.ts";
import { followStream, packetDetail } from "../server/src/slices.ts";
import { statistics } from "../server/src/stats.ts";
import { entities, entityPage, exportRows, graph, minimap, overview, packetList } from "../server/src/views.ts";
import { startZeek, zeekLine, zeekLines, zeekVersion } from "../server/src/zeek.ts";
import { tally } from "./check.ts";

export async function anyFileTests(every: number, from = 0, only = "") {
  const dir = path.join(ROOT, "..", "test", "captures"), all = fs.readdirSync(dir).filter((f) => fs.statSync(path.join(dir, f)).isFile() && fs.statSync(path.join(dir, f)).size < 3e6).sort(), files = only ? all.filter((f) => f.includes(only)) : all.filter((_, i) => i % every === from);
  let read = 0, refused = 0;
  for (const name of files) {
    const id = `any-${process.pid}`, home = path.join(DATA, "cases", id);
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    const c = await Case.open(id, { id, name, summary: "", question: "", created: new Date().toISOString(), quick: true }), problems: string[] = [];
    const ask = async <T>(what: string, run: () => Promise<T>): Promise<T | null> => { try { return await run(); } catch (e) { problems.push(`${what}: ${(e as Error).message.split("\n")[0].slice(0, 220)}`); return null; } };
    const works = async (where: string, filter: string | undefined, least = 1) => { if (!filter) return; const r = await ask(`${where}, filter ${filter.slice(0, 160)}`, () => packetList(c, filter, 0, 1)); if (r && r.total < least) problems.push(`${where}: nothing matches ${filter.slice(0, 200)}`); };
    try {
      const i = c.expect({ title: name, file: name, collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } });
      await c.receiveFile(i, path.join(dir, name), "intake");
      await c.settled();
      if (i.status !== "ready" || !i.split?.kept) { refused++; if (!i.error && i.split?.packets) problems.push(`status ${i.status} without a reason`); }
      else {
        read++;
        const list = await ask("list", () => packetList(c, "", 0, 200, undefined, { by: "info", down: true })), p = list?.rows[0];
        if (p) { const d = await packetDetail(c, p.item, p.num).catch((e) => { if (/decoder stopped/.test(e.message)) console.log(`        ${name}: the engine itself gives up on packet ${p.num}`); else problems.push(`detail: ${e.message}`); return null; }); for (const k of (d?.follow ?? []).slice(0, 2)) await followStream(c, p.item, p.num, k).catch((e) => { if (/decoder stopped/.test(e.message)) console.log(`        ${name}: sharkd itself crashes on "follow ${k}"`); else problems.push(`follow ${k}: ${e.message}`); }); }
        await ask("map", () => minimap(c, "", { by: "time", down: false }));
        const look = await ask("first look", () => firstLook(c));
        for (const a of look?.answers ?? []) for (const l of a.lines.slice(0, 4)) await works(`first look, ${a.id}`, l.filter);
        const ind = await ask("indicators", () => indicators(c)), kinds = new Set<string>();
        for (const x of ind ?? []) { if (kinds.has(x.kind)) continue; kinds.add(x.kind); await works(`indicator ${x.kind}`, x.filter); }
        await ask("sweep", () => sweep(c, `${(ind ?? []).slice(0, 5).map((x) => x.value).join("\n")} 1.2.3.4 a.example`));
        for (const f of ["csv", "stix"]) await ask(`export ${f}`, () => exportIndicators(c, f, []));
        await ask("anywhere", () => findAnywhere(c, "a'\"%_"));
        const s = await ask("3D", () => space(c, 80, ""));
        if (s && s.beams.some((b: any) => !s.nodes[b[0]] || !s.nodes[b[1]] || b[2] < 0 || b[2] > 80)) problems.push("3D: a beam without ends");
        const o: any = await ask("overview", () => overview(c, ""));
        for (const l of [o?.protocols, o?.talkers, o?.servers, o?.names]) for (const r of (l ?? []).slice(0, 2)) await works("overview", r.filter);
        for (const k of ["device", "address", "name", "account", "file"]) { const e = await ask(`entities ${k}`, () => entities(c, k, "")); if (e?.[0]) { const x = e[0] as any, pg = await ask(`entity ${k}`, () => entityPage(c, k, x.id, k === "device" ? x.item : "")); await works(`entity ${k}`, pg?.filter); } }
        await ask("graph", () => graph(c, true));
        for (const w of ["hierarchy", "lengths", "expert", "properties", "resolved", "dns", "http", "flow"]) { const r = await ask(`statistics ${w}`, () => statistics(c, w, "", {})); for (const x of (r?.rows ?? []).filter((x: any) => x.n !== 0).slice(0, w === "flow" ? 0 : 3)) await works(`statistics ${w}`, x.filter); }
        for (const w of ["conversations", "endpoints"]) for (const k of ["eth", "ip", "ipv6", "tcp", "udp"]) { const r = await ask(`${w} ${k}`, () => statistics(c, w, "", { kind: k })); await works(`${w} ${k}`, r?.rows[0]?.filter); }
        await ask("I/O graph", () => statistics(c, "io", "", { lines: '["","tcp"]' }));
        for (const f of ["csv", "json", "splunk", "txt"] as const) await ask(`rows as ${f}`, () => exportRows(c, "", f, 300));
        if (zeekVersion()) { const z = await ask("Zeek", () => startZeek(c, "analysis")); if (z) { if (z.notes.length) console.log(`        ${name}: ${z.notes[0].slice(0, 160)}`); for (const l of z.logs) { const r = await ask(`Zeek ${l.log}`, () => zeekLines(c, l.log, "", "", 0, 3)); for (const x of r?.rows.slice(0, 1) ?? []) { const d = await ask("Zeek line", () => zeekLine(c, x.id)); await works(`Zeek ${l.log}`, d?.filter); } } } }
        await ask("sources", () => sources(c));
      }
    } catch (e) { problems.push((e as Error).message.slice(0, 300)); }
    if (problems.length) { tally.bad++; console.log("  FAIL ", name, "\n        ", problems.slice(0, 8).join("\n         ")); } else tally.ok++;
    await sharkd.forget("");
    c.close();
    fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 });
  }
  console.log(`${files.length} files: ${read} read, ${refused} without a usable packet`);
}
