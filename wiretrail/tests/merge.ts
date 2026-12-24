// One event recorded in three places, with known clock errors, lost packets and translated addresses, and the day after.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA } from "../server/src/config.ts";
import { sharkd } from "../server/src/engine.ts";
import { alignClocks, compareAll, comparePair, proposals, sightings } from "../server/src/merge.ts";
import { readCapture } from "../server/src/pcap.ts";
import { EVENT, FOLDER } from "../server/src/samples.ts";
import { exportFilter } from "./merge-export.ts";
import { packetList } from "../server/src/views.ts";
import { check } from "./check.ts";

export async function mergeTests() {
  const id = `merge-${process.pid}`, home = path.join(DATA, "cases", id), E = EVENT, c = await Case.open(id, { id, name: id, summary: "", question: "", created: new Date().toISOString(), quick: true });
  const add = async (f: string) => { const i = c.expect({ title: f, file: f, collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } }); await c.receiveFile(i, path.join(FOLDER, f), "intake"); await c.settled(); assert.equal(i.status, "ready", i.error); };
  const off = (a: string, b: string) => { const p = c.analysis!.merge!.pairs.find((x) => x.a === a && x.b === b); assert.ok(p, `nothing in common between ${a} and ${b}`); return p; }, near = (got: string | bigint, want: bigint, ns: number, what: string) => assert.ok(Math.abs(Number(BigInt(got) - want)) <= ns, `${what}: ${got} instead of ${want}`);
  const hashes = E.files.map((f) => fs.statSync(path.join(FOLDER, f)).size);
  try {
    for (const f of E.files) await add(f);
    assert.deepEqual(c.analysis!.notes, []);
    await check("clocks that are minutes and hours wrong are measured to a tenth of a millisecond, apart from travel time", () => {
      const r = off("A", "B"), s = off("A", "C"), span = Number(c.items[0].split!.last) - Number(c.items[0].split!.first);
      near(r.offsetNs, E.router.clock, 100_000, "router clock"); near(r.travelNs!, E.router.travel, 100_000, "way to the router"); assert.equal(r.basis, "both"); assert.equal(r.hops, 1);
      near(s.offsetNs, E.remote.clock, span * E.remote.drift, "server clock"); near(s.travelNs!, E.remote.travel, 200_000, "way to the server"); assert.equal(s.hops, E.remote.hops);
      assert.ok(Math.abs(s.driftNsPerHour - E.remote.drift * 3.6e12) < 8e6, `drift ${s.driftNsPerHour}`);
      assert.ok(!c.analysis!.merge!.pairs.some((p) => p.a === "D" || p.b === "D"), "the next day has nothing in common");
    });
    await check("exactly the packets that were left out are missing", async () => {
      const one = await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets p JOIN prints r USING (id) WHERE p.item=1 AND NOT (starts_with(src,'10.') AND (starts_with(dst,'10.') OR dst LIKE '255%')) AND src NOT LIKE '0.%' AND r.kind=6 AND p.id NOT IN (SELECT id FROM sight WHERE other=2)`);
      const all = (await c.facts.one<{ n: number }>("SELECT count(*)::INTEGER n FROM packets WHERE item=1 AND tcp_len IS NOT NULL AND NOT (starts_with(src,'10.') AND starts_with(dst,'10.'))")).n;
      assert.ok(Math.abs(one.n - all / E.router.lose) <= 25, `${one.n} missing, about ${Math.round(all / E.router.lose)} were left out`);
      const wrong = await c.facts.one<{ n: number }>("SELECT count(*)::INTEGER n FROM sight s JOIN packets p ON p.id=s.id JOIN packets q ON q.id=s.oid WHERE p.len<>q.len OR p.tcp_len IS DISTINCT FROM q.tcp_len OR p.col_protocol IS DISTINCT FROM q.col_protocol AND p.tcp_len=0");
      assert.equal(wrong.n, 0, "two different packets were taken for one");
    });
    await check("the translated address is named, and both ends of a connection open together", async () => {
      const p = await comparePair(c, "A", "B"), r = p.rows.find((x) => x.changed)!; assert.ok(p.overlap && r.yip.startsWith(E.outside) && r.xip.startsWith(E.laptop));
      const l = await packetList(c, r.filter, 0, 5); assert.equal(l.total, (await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE conv IN (${r.xconv},${r.yconv})`)).n);
    });
    await check("what three recorders saw is told once", () => {
      const a = c.analysis!.alerts, both = a.filter((x) => x.detector === "checkin" && x.severity === "serious"), first = both.find((x) => x.item === "A" && x.other === E.server)!;
      assert.ok(first, "no check-in found"); assert.ok(!both.some((x) => x.item === "B" || x.item === "C"), both.map((x) => `${x.item}: ${x.title}`).join()); assert.deepEqual(first.also, ["B", "C"]);
      assert.ok(first.facts.some((x) => x.label === "Also recorded in item B" && x.value.includes(E.outside)));
      assert.ok(!a.some((x) => x.detector === "samefile"), "one transfer, recorded twice, is not two transfers"); assert.equal(a.filter((x) => x.detector === "program" && x.severity !== "low").length, 1);
    });
    await check("captures from two days: what is new, without a claim about clocks", async () => { const p = await comparePair(c, "A", "D"); assert.equal(p.overlap, false); assert.equal(p.total, 0); assert.ok(p.devices.both > 0 && p.servers.both > 0 && p.servers.na + p.servers.nb > 0, JSON.stringify({ d: p.devices, s: p.servers }).slice(0, 600)); });
    await check("filters: copies, and who else has it", async () => {
      const n = async (f: string) => (await packetList(c, f, 0, 1)).total, all = await n(""), again = await n("wr.again");
      assert.ok(again > 1000); assert.equal(await n("!wr.again"), all - again); assert.equal(await n('wr.item == "A" && wr.seen == "B"'), await n('wr.item == "B" && wr.seen == "A"'));
      assert.equal(await n('wr.item == "A" && wr.seen'), (await compareAll(c)).items[0].seen); assert.equal(await n('wr.item == "D" && wr.seen'), 0);
      assert.equal(await n('wr.item == "A" && wr.seen && tcp.flags.syn == 1'), (await c.facts.one<{ n: number }>("SELECT count(*)::INTEGER n FROM packets WHERE item=1 AND id IN (SELECT id FROM sight) AND (tcp_flags & 2) <> 0")).n);
    });
    await check("lining up needs the right role, corrects every clock, and leaves the files alone", async () => {
      assert.throws(() => alignClocks(c, "A", "analysis"), /Intake or Review/);
      const before = c.items.map((i) => i.sha256), list = alignClocks(c, "A", "intake"); assert.deepEqual(list.map((x) => x.letter).sort(), ["B", "C"]); await new Promise((r) => setTimeout(r, 200)); await c.settled();
      near(off("A", "B").offsetNs, 0n, 100_000, "router after"); near(off("A", "C").offsetNs, 0n, 200_000, "server after");
      assert.deepEqual(c.items.map((i) => i.sha256), before); assert.ok(c.items[1].problems.some((p) => p.id === "clock" && p.state === "resolved" && /12 seconds/.test(p.title)), JSON.stringify(c.items[1].problems)); assert.ok(proposals(c, "A").every((p) => Math.abs(Number(p.addNs)) < 5e5));
      // Now one packet and its copies stand next to each other: laptop, router, server on the way out.
      const p = await c.facts.one<{ num: number }>(`SELECT p.num FROM packets p WHERE item=1 AND src='${E.laptop}' AND dst='${E.server}' AND id IN (SELECT id FROM sight WHERE other=2) AND id IN (SELECT id FROM sight WHERE other=3) ORDER BY num LIMIT 1`), s = await sightings(c, "A", p.num);
      assert.deepEqual(s.map((x) => x.item), ["B", "C"]); assert.ok(s[0].ns > 2e5 && s[0].ns < 7e5 && s[1].ns > 3.5e6 && s[1].ns < 4.8e6, JSON.stringify(s));
    });
    await check("one merged file: every packet once, in order, each with its capture and number", async () => { await exportFilter(c, "!wr.again", path.join(home, "m.pcapng")); let last = 0n, n = 0; readCapture(path.join(home, "m.pcapng"), (p) => { n++; assert.ok(p.ts >= last); last = p.ts; if (n % 500 === 1) assert.match(p.options?.toString("latin1") ?? "", /item [A-D], packet \d+/); }); assert.equal(n, (await packetList(c, "!wr.again", 0, 1)).total); });
    await check("a correction can be taken back", async () => { c.resetClock("B", "intake"); await new Promise((r) => setTimeout(r, 200)); await c.settled(); near(off("A", "B").offsetNs, E.router.clock, 100_000, "router again"); assert.equal(c.items[1].clockOffsetNs, "0"); assert.ok(!c.items[1].problems.some((p) => p.id === "clock")); assert.ok(c.custody.verify().ok); });
    assert.deepEqual(E.files.map((f) => fs.statSync(path.join(FOLDER, f)).size), hashes);
  } finally { await sharkd.forget(""); c.close(); fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }
}
