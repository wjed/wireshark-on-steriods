// Zeek and the pipeline on a whole case: do the engines agree, does the lock hold, does every record lead back?
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Case } from "../server/src/case.ts";
import { preview, runFile, runFlow, runRecords, sources } from "../server/src/flows.ts";
import { packetList } from "../server/src/views.ts";
import { startZeek, trace, zeekLine, zeekLines, zeekRun, zeekVersion } from "../server/src/zeek.ts";
import { TEMPLATES } from "../web/src/screens/flowstore.ts";
import { check } from "./check.ts";

export async function transformTests(c: Case) {
  const one = async (sql: string) => (await c.facts.one<any>(sql)), n = async (sql: string) => (await one(`SELECT (${sql})::INTEGER n`)).n as number, zeek = !!zeekVersion();
  if (!zeek) console.log("  skip  Zeek is not on this PC");
  else {
    if (!zeekRun(c)) await startZeek(c, "analysis");
    await check("Zeek ran on every part, and every line leads to its conversation", () => { const r = zeekRun(c)!; assert.deepEqual(r.notes, []); assert.equal(r.packets, c.items.reduce((a, i) => a + (i.split?.kept ?? 0), 0)); assert.ok(r.lines > 1000); assert.ok(r.tied / r.tieable > .999, `${r.tied} of ${r.tieable}`); });
    await check("Zeek and Wireshark count the same packets in every connection", async () => {
      const r = await one(`WITH z AS (SELECT conv, sum(json_extract(json,'$.orig_pkts')::INTEGER + json_extract(json,'$.resp_pkts')::INTEGER)::INTEGER k FROM zeek WHERE log='conn' GROUP BY 1) SELECT count(*)::INTEGER n, count(*) FILTER (k = v.packets)::INTEGER same FROM z JOIN convs v USING (conv)`);
      assert.ok(r.n > 500 && r.same / r.n > .995, `${r.same} of ${r.n} the same`);
    });
    await check("the packets behind a line are exactly the ones Zeek counted, also when one conversation holds several connections", async () => {
      const many = (await c.facts.rows<{ id: number }>(`SELECT id FROM zeek WHERE log='conn' AND conv IN (SELECT conv FROM zeek WHERE log='conn' GROUP BY 1 HAVING count(*) > 1) ORDER BY hash(id) LIMIT 12`)).map((x) => x.id);
      for (const id of [...many, ...(await zeekLines(c, "conn", "", "", 5, 5)).rows.map((x) => x.id)]) { const d = await zeekLine(c, id), f = Object.fromEntries(d.fields.map((x) => [x.key, x])); assert.equal((await packetList(c, d.filter, 0, 1)).total, Number(f.orig_pkts.value) + Number(f.resp_pkts.value), d.filter); assert.equal(d.packets.n, Number(f.orig_pkts.value) + Number(f.resp_pkts.value)); }
    });
    await check("no conversation over TCP or UDP is missing in conn.log", async () => { const missing = await n(`SELECT count(*) FROM convs v WHERE proto IN ('tcp','udp') AND NOT EXISTS (SELECT 1 FROM zeek z WHERE z.log='conn' AND z.conv=v.conv)`), all = await n(`SELECT count(*) FROM convs WHERE proto IN ('tcp','udp')`); assert.ok(missing / all < .002, `${missing} of ${all}`); });
    await check("web requests and DNS names are the same for both engines", async () => {
      const web = await one(`SELECT (SELECT count(*) FROM zeek WHERE log='http' AND json_extract_string(json,'$.method') IS NOT NULL)::INTEGER z, (SELECT count(*) FROM packets WHERE http_request_method IS NOT NULL)::INTEGER w`);
      assert.ok(Math.abs(web.z - web.w) / web.w < .01, JSON.stringify(web));
      assert.equal(await n(`SELECT count(*) FROM (SELECT DISTINCT lower(json_extract_string(json,'$.query')) FROM zeek WHERE log='dns' AND json_extract_string(json,'$.query') IS NOT NULL EXCEPT SELECT DISTINCT lower(dns_qry_name) FROM packets)`), 0);
    });
    await check("both engines get the same file out of the traffic", () => { const a = c.analysis!, dir = path.join(c.dir, "derived", "objects"), sha1 = (f: string) => crypto.createHash("sha1").update(fs.readFileSync(path.join(dir, f))).digest("hex"); return c.facts.rows<{ h: string }>(`SELECT DISTINCT json_extract_string(json,'$.sha1') h FROM zeek WHERE log='files'`).then((l) => { const theirs = new Set(l.map((x) => x.h)), ours = a.files.filter((f) => ["ftp", "http"].includes(f.via) && !f.inside); assert.ok(ours.length); assert.ok(ours.some((f) => theirs.has(sha1(f.sha256))), "none in common"); }); });
    await check("the lock holds for Zeek: nothing but connections where only addressing is allowed", async () => {
      for (const i of c.items) if (i.split) {
        if (!i.authority.content) assert.deepEqual((await c.facts.rows(`SELECT DISTINCT log FROM zeek WHERE item=${i.id} AND log NOT IN ('conn','weird')`)).map((r) => r.log), [], `item ${i.letter}`);
        const end = BigInt(Date.parse(i.authority.end)) * 1_000_000n;
        if (!i.unsealed) assert.equal(await n(`SELECT count(*) FROM zeek WHERE item=${i.id} AND ts >= ${end}`), 0, `item ${i.letter} has lines after the order's end`);
      }
      // A broadcast can hold packets of covered and of other devices. Zeek may only speak about the first kind.
      assert.equal(await n(`SELECT count(*) FROM zeek z JOIN packets p ON p.item=z.item AND p.num=z.num WHERE p.flag > 0 AND z.log NOT IN ('conn','weird')`), 0, "a line made from a packet whose content is hidden");
      assert.equal(await n(`SELECT count(*) FROM zeek z JOIN (SELECT conv FROM packets GROUP BY 1 HAVING min(flag) > 0) h USING (conv) WHERE z.log NOT IN ('conn','weird')`), 0, "content of a conversation that is hidden altogether");
    });
    await check("a line says which packet made it, and every log opens", async () => {
      const r = zeekRun(c)!;
      assert.ok(await n(`SELECT count(*) FROM zeek WHERE num IS NOT NULL`) / r.lines > .97);
      for (const l of r.logs) { const x = await zeekLines(c, l.log, "", "", 0, 40); assert.equal(x.total, l.n); for (const row of x.rows.filter((_, i) => i % 13 === 0)) { const d = await zeekLine(c, row.id); assert.ok(d.fields.length > 2); if (d.conv && d.num) assert.ok((await packetList(c, `wr.conv == ${d.conv} && frame.number == ${d.num}`, 0, 1)).total === 1); } }
      const http = (await zeekLines(c, "http", "", "", 0, 1)).rows[0], t = await trace(c, http.conv);
      assert.ok(t.packets > 3 && t.lines!.rows.some((x: any) => x.log === "conn") && t.lines!.rows.some((x: any) => x.log === "http"));
    });
  }

  const kinds = new Set((await sources(c)).map((s) => s.kind));
  for (const usesZeek of zeek ? [true, false] : [false]) for (const T of TEMPLATES) {
    const flow = { id: "t", name: T.name, ...T.make((l) => usesZeek && kinds.has(`zeek:${l}`)) };
    await check(`flow "${T.name}" on ${usesZeek ? "Zeek's logs" : "WIREROOM's own records"}`, async () => {
      for (const r of flow.routes) {
        const p = await preview(c, flow, r.id, 100, "spread"), mine = p.routes.find((x: any) => x.id === r.id);
        for (const x of p.routes) { assert.equal(x.error, ""); for (const s of x.steps) assert.deepEqual([s.error, s.problems, s.problem], ["", 0, ""], s.id); }
        assert.equal(p.trace.length, mine.steps.length);
        mine.steps.forEach((s: any, i: number) => { if (i) assert.equal(s.in, mine.steps[i - 1].out); if (s.out <= 300) assert.equal(p.trace[i].length, s.out); });
        for (const e of p.input.slice(0, 2)) assert.ok((await packetList(c, e.filter, 0, 1)).total > 0, e.filter);
      }
      const run = await runFlow(c, flow, "analysis"), total = (await sources(c)).find((s) => s.kind === flow.source.kind)!.n;
      if (!flow.source.filter) assert.equal(run.in, total);
      assert.equal(run.in, run.routes.reduce((a: number, r: any) => a + r.in, 0) + run.unrouted);
      for (const o of run.files) {
        const f = runFile(c, run.id, o.output), text = fs.readFileSync(f.path, "utf8"), rows = await runRecords(c, run.id, o.output, 0, 5), lines = text.split("\n").filter(Boolean).length, n = run.outputs.find((x: any) => x.id === o.output);
        assert.equal(Buffer.byteLength(text), n.bytes);
        assert.equal(crypto.createHash("sha256").update(text).digest("hex"), o.sha256);
        assert.equal(rows.total, n.n);
        if (f.name.endsWith(".ndjson")) assert.equal(lines, n.n);
        for (const x of rows.rows) { const got = await packetList(c, x.filter, 0, 1); assert.ok(got.total >= 1, `${x.filter} leads nowhere`); }
      }
      assert.ok(c.custody.verify().ok);
    });
  }
  if (zeek) await check("the made-up DNS names of the story come out of the pipeline on top", async () => {
    const T = TEMPLATES.find((t) => t.name.startsWith("Name lookups"))!, run = await runFlow(c, { id: "d", name: "dns", ...T.make(() => true) }, "analysis"), rows = (await runRecords(c, run.id, "", 0, 50)).rows, alert = c.analysis!.alerts.find((a) => a.detector === "dns" && a.severity !== "low")!;
    assert.ok(rows.length > 0 && rows.length < 6, `${rows.length} rows`);
    assert.ok(rows.some((r) => alert.proof.filter.includes(r.f.domain) || JSON.stringify(alert).includes(r.f.domain)), JSON.stringify(rows.map((r) => r.f)));
  });
  await check("a pattern that never ends is stopped, and a bad flow is refused in plain words", async () => {
    const flow = { id: "x", name: "x", source: { kind: "packets", filter: "" }, routes: [{ id: "r", name: "r", filter: "true", pipeline: "p", output: "o", final: true }], outputs: [{ id: "o", name: "o", type: "ndjson" }], pipelines: [{ id: "p", name: "p", functions: [{ key: "a", id: "eval", filter: "true", conf: { add: [{ name: "x", value: "'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!'" }] } }, { key: "k", id: "regex_filter", filter: "true", conf: { field: "x", regex: "/^(a+)+$/" } }] }] };
    await assert.rejects(preview(c, flow, "r", 10, "first"), /stopped/);
    await assert.rejects(preview(c, { ...flow, source: { kind: "zeek:nothing'; DROP TABLE packets", filter: "" } }, "r", 10, "first").then((p) => { assert.equal(p.total, 0); throw new Error("empty"); }));
    await assert.rejects(runFlow(c, { ...flow, routes: [] }, "analysis"), /no route/);
  });
}
