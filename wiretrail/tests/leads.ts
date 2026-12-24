// First look, indicators, the list check, find anywhere and the 3D view, on a case whose truth is known.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Case } from "../server/src/case.ts";
import { beam, exportIndicators, findAnywhere, firstLook, indicators, ports, space, sweep } from "../server/src/leads.ts";
import { packetList } from "../server/src/views.ts";
import { check } from "./check.ts";

export async function leadTests(c: Case, truth: any) {
  const total = async (f: string) => (await packetList(c, f, 0, 1)).total, stolen: string = truth.stolen_file_sha256;
  await check("first look: every line opens packets, and it names what the truth file names", async () => {
    const r = await firstLook(c), text = JSON.stringify(r);
    for (const a of r.answers) for (const l of a.lines) if (l.filter) assert.ok((await total(l.filter)) > 0, `${a.id}: ${l.label}: ${l.filter}`);
    for (const a of r.asks) assert.ok((await total(a.filter)) > 0, a.what);
    assert.ok(text.includes(truth.laptop), "the laptop is not in it");
    const kept = c.items.reduce((x, i) => x + (i.split?.kept ?? 0), 0);
    assert.ok(r.answers[0].answer.includes(kept.toLocaleString("en-US")));
    assert.ok(r.answers.find((a) => a.id === "trust")!.lines.some((l) => /clock/.test(l.label)) && r.answers.find((a) => a.id === "trust")!.lines.some((l) => /cut off/.test(l.label)));
  });
  const list = await indicators(c);
  await check("indicators: the count is the number of packets behind the filter", async () => { for (const k of ["ip", "url", "ja4", "agent", "domain"]) for (const x of list.filter((y) => y.kind === k).slice(0, 6)) { const n = await total(x.filter); if (k === "domain") assert.ok(n >= x.n * 0.99, `${x.value}: ${n} against ${x.n}`); else assert.equal(n, x.n, `${x.kind} ${x.value}`); } });
  await check("indicators: nothing from content that was withheld", () => { const no = c.items.filter((i) => !i.authority.content).map((i) => i.letter); for (const x of list) if (["domain", "url", "agent", "ja4", "account", "email", "file"].includes(x.kind)) assert.ok(!x.items.some((i) => no.includes(i)), `${x.kind} ${x.value} from item ${x.items}`); });
  await check("the list check finds what is there, however it is written, and nothing else", async () => {
    const b = fs.readFileSync(path.join(c.dir, "derived", "objects", stolen)), h = (a: string) => crypto.createHash(a).update(b).digest("hex"), ip = list.find((x) => x.kind === "ip" && x.severity)!.value, zone = list.find((x) => x.kind === "domain" && /hidden data/.test(x.note))!.value;
    const r = await sweep(c, `ip,note\n${ip.replace(/\.(\d+)$/, "[.]$1")},bad\n${h("md5").toUpperCase()}\n${h("sha1")}\n${stolen}\nhxxps://${zone.replace(".", "[.]")}/x\n*.${zone}\n10.250.250.250\nnot-in-here.example\n${"0".repeat(64)}\n10.250.0.0/16\nplain words`), hit = (s: string) => r.hits.find((x) => x.asked === s);
    for (const s of [ip, h("md5").toUpperCase(), h("sha1"), stolen, `*.${zone}`]) assert.ok(hit(s)?.found, `${s} was not found`);
    for (const s of ["10.250.250.250", "not-in-here.example", "0".repeat(64), "10.250.0.0/16"]) assert.equal(hit(s)?.found, false, s);
    for (const x of r.hits) if (x.found) assert.ok((await total(x.filter)) > 0, x.filter);
    assert.equal(hit(ip)!.n, await total(hit(ip)!.filter));
    assert.ok(r.ignored.includes("plain") && r.ignored.includes("note"));
  });
  await check("exports are valid, and the same value always gets the same STIX id", async () => {
    const a = JSON.parse(await exportIndicators(c, "stix", [])), b = JSON.parse(await exportIndicators(c, "stix", ["ip"]));
    assert.ok(a.objects.length > 20 && a.objects.every((o: any) => o.spec_version === "2.1" && new RegExp(`^${o.type}--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).test(o.id)));
    assert.equal(b.objects[0].id, a.objects.find((o: any) => o.value === b.objects[0].value).id);
    const csv = await exportIndicators(c, "csv", []); assert.equal(csv.trim().split("\r\n").length, list.length + 1); assert.ok(!/(^|,)[=+@]/m.test(csv));
  });
  await check("find anywhere knows devices, names, files and alerts, and leads to them", async () => {
    const r = await findAnywhere(c, truth.laptop.toLowerCase()), titles = r.groups.map((g) => g.title);
    assert.ok(titles.includes("Devices and addresses") && titles.includes("Alerts"), titles.join());
    for (const g of r.groups) for (const x of g.rows) if (x.to.screen === "explore") assert.ok((await total(x.to.params.filter)) > 0);
    assert.equal((await findAnywhere(c, "'; DROP TABLE packets; --")).groups.length, 0);
  });
  await check("3D ports: every connection of an alert is a point, and a point is the connection it says", async () => {
    const g = await ports(c, ""), all = await c.facts.one<{ n: number }>("SELECT count(*)::INTEGER n FROM convs WHERE bport IS NOT NULL AND proto IN ('tcp','udp')");
    assert.equal(g.total, all.n); assert.equal(g.points.length, Math.min(all.n, 40_000));
    const scan = c.analysis!.alerts.find((x) => x.detector === "scan" && x.severity === "serious");
    if (scan) { const i = g.alerts.findIndex((x) => x.id === scan.id), hit = g.points.filter((x: any) => x[9] === i); assert.ok(new Set(hit.map((x: any) => `${x[3]}:${x[4]}`)).size >= scan.data.targets * .95, `${hit.length} points for ${scan.data.targets} targets`); }
    for (const x of [0, 7, g.points.length - 1].map((i) => g.points[i] as any[])) { const v = await c.facts.one<any>(`SELECT a, b, bport, (t0/1000000)::DOUBLE t, bytes FROM convs WHERE conv=${x[0]}`); assert.deepEqual([v.a, v.b, v.bport, v.t, v.bytes], [x[2], g.servers[x[3]].ip, x[4], x[5], x[6]]); }
  });
  await check("3D: the beams hold every conversation, and each opens exactly its own", async () => {
    const s = await space(c, 100, ""), all = await c.facts.one<{ n: number; b: number }>(`SELECT count(*)::INTEGER n, sum(bytes)::BIGINT b FROM convs WHERE (a LIKE '%.%' OR a LIKE '%:%:%') AND NOT regexp_matches(a,'^([0-9a-f]{2}:){5}[0-9a-f]{2}$') AND b NOT IN ('255.255.255.255','0.0.0.0') AND a <> '0.0.0.0'`);
    assert.equal(s.shown, s.total);
    assert.equal(s.beams.reduce((x, b: any) => x + b[3], 0), all.n);
    assert.equal(s.beams.reduce((x, b: any) => x + b[4], 0), all.b);
    for (const i of [0, 1, 2, 50, 500, s.beams.length - 1]) { const b: any = s.beams[i]; if (!b) continue; const g = await beam(c, s.letters![b[7] - 1], s.nodes[b[0]].ip, s.nodes[b[1]].ip, b[2], 100, ""), p = await packetList(c, g.filter, 0, 1); assert.equal(g.n, b[3]); assert.equal(p.bytes, b[4]); }
    assert.ok(s.alerts!.length > 0 && s.beams.some((b: any) => b[6] >= 0));
  });
}
