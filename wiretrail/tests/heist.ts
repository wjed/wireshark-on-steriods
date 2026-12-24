// The museum case against what really happened. The detectors see only the packets; this file knows the truth.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { prove } from "../server/src/analysis.ts";
import { Case } from "../server/src/case.ts";
import { tool } from "../server/src/config.ts";
import { firstLook } from "../server/src/leads.ts";
import { coloringRules } from "../server/src/stats.ts";
import { check } from "./check.ts";

export async function heistTests(id: string, folder: string, small: boolean) {
  const truth = JSON.parse(fs.readFileSync(path.join(folder, "truth.json"), "utf8")), c = await Case.open(id);
  await c.settled();
  const a = c.analysis!, event = (k: string) => truth.events.find((e: any) => e.key === k), of = (d: string, item?: string) => a.alerts.filter((x) => x.detector === d && x.severity !== "low" && (!item || x.item === item));
  const near = (ns: string, iso: string, s: number) => assert.ok(Math.abs(Number(BigInt(ns) / 1_000_000n) - Date.parse(iso)) <= s * 1000, `${new Date(Number(BigInt(ns) / 1_000_000n)).toISOString()} is not near ${iso}`);
  /** The packets that a proof names are the ones that the generator marked. */
  const exact = async (filter: string, key: string) => { const e = event(key), { sql } = await c.where(filter), nums = await c.facts.numbers(`SELECT num FROM packets WHERE ${sql} ORDER BY num`); assert.equal(nums.length, e.count, key); if (e.count <= 400) assert.deepEqual(nums, e.packets, key); };
  await check("the rows have Wireshark's colors", async () => { const rules = coloringRules(), used = await c.facts.rows<{ r: string }>(`SELECT DISTINCT color_rule r FROM packets WHERE color_rule IS NOT NULL`); assert.ok(rules.length > 10); assert.ok(used.length > 3 && used.every((x) => rules.some((y) => y.name === x.r)), used.map((x) => x.r).join()); });
  await check("every packet is there", () => { for (const i of c.items) assert.equal(i.split!.packets, truth.items[i.letter].packets, i.letter); });
  await check("program, check-ins, scan, copied plan and upload lead to the facilities computer", () => {
    for (const d of ["program", "checkin", "scan", "upload"]) { const l = of(d, "A"); assert.equal(l.length, 1, `${d}: ${l.length}`); assert.equal(l[0].whoName, truth.computer, d); assert.equal(l[0].severity, "serious", d); }
    assert.ok(a.files.some((f) => f.item === "A" && f.via === "ftp-data" && f.sha256 === truth.plan_sha256), "copied from the file server"); assert.ok(a.files.some((f) => f.item === "C" && f.sha256 === truth.plan_sha256), "received by the crew's server");
  });
  await check("cameras 5, 6 and 7 stop, and no others", async () => {
    const l = of("silence"); assert.equal(l.length, 1); const x = l[0]; assert.equal(x.severity, "serious"); assert.deepEqual(x.data.names.map((n: string) => n.slice(0, 5)), ["CAM-5", "CAM-6", "CAM-7"]); assert.equal(x.data.others, 5); near(x.start, "2026-05-16T02:10:58Z", 8); near(x.end, "2026-05-16T02:19:14Z", 10);
    if (!small) { const r = a.alerts.filter((y) => y.detector === "silence" && y.severity === "low"); assert.equal(r.length, 1, "the evening restart is routine"); assert.equal(r[0].data.devices.length, 8); }
  });
  await check("the two doors, and who asked for them", async () => { const l = of("control"); assert.equal(l.length, 1); assert.deepEqual(l[0].data.outputs, ["12", "14"]); assert.equal(l[0].data.bossName, truth.computer); assert.equal(l[0].facts.filter((f) => /^output/.test(f.value)).length, 4); assert.match(l[0].sentence, /climate-sync/); near(l[0].start, "2026-05-16T02:11:17Z", 2); const nums = (await c.facts.numbers(`SELECT num FROM packets WHERE ${(await c.where(l[0].proof.filter)).sql}`)); for (const n of nums) assert.ok(event("doors").packets.includes(n), `packet ${n}`); });
  await check("the guard's account on two computers, and the log that cannot tell", () => { const l = of("account"); assert.equal(l.length, 1); const x = l[0]; assert.equal(x.severity, "serious"); assert.equal(x.whoName, truth.computer); assert.equal(x.data.usualName, truth.guard); assert.equal(x.data.user, "r.okafor"); assert.ok(x.data.within >= 3); assert.equal(x.data.log, true); assert.equal(x.proof.count, 10); });
  await check("nothing serious is held against the guard's computer", () => { for (const x of a.alerts) if (x.whoName === truth.guard) assert.ok(x.severity !== "serious" && x.detector === "password", x.title); });
  await check("the chat, word for word, from the right people", () => {
    const lines = a.talks!.flatMap((t) => t.lines.map((l) => [l.who, l.text])); assert.deepEqual(lines, truth.chat);
    const last = a.talks!.at(-1)!, who = (n: string) => last.people.find((p) => p.name === n)!; assert.deepEqual(who("magpie").also.map((x) => x.item), ["E"]); assert.deepEqual(who("ferry").also.map((x) => [x.item, x.name]), [["D", "LT-FINCH"]]); assert.equal(a.talks!.length, 5);
    for (const t of a.talks!) for (const p of t.people) if (p.name === "tumbler") assert.equal(p.also.length, 0, "nobody recorded the third one");
  });
  await check("each line of the chat leads to the packet that carried it", async () => { for (const t of a.talks!) for (const l of t.lines) { const r = await c.facts.one<{ src: string; p: string }>(`SELECT src, col_protocol p FROM packets WHERE item=${c.names.item(t.item)} AND num=${l.num}`); assert.equal(r.p, "IRC"); assert.ok(t.people.some((p) => p.ip === r.src && p.name === l.who), `${l.who}: ${l.text}`); } });
  await check("the visitor and the motel guest are one device", () => { const m = a.matches.find((x) => x.a.name === "LT-FINCH" && x.b.name === "LT-FINCH")!; assert.equal(m.confidence, "high"); assert.deepEqual([m.a.item, m.b.item], ["A", "D"]); });
  await check("the picture, the message and the call", () => { const f = a.files.find((x) => x.inside === "web form")!; assert.equal(f.item, "D"); assert.equal(f.name, "heron_room_12.jpg"); assert.equal(f.sha256, truth.picture_sha256); const m = of("message", "D")[0]; assert.equal(m.data.to, "curator@velvetmarch.example"); assert.match(m.sentence, /Pier 14, Sunday 23:00/); assert.equal(a.calls.length, 1); assert.ok(a.calls[0].audio && Math.abs(a.calls[0].seconds - 44) < 2); });
  await check("the night is one event, in the right order", () => { const s = a.story, at = (re: RegExp) => s.findIndex((e) => re.test(e.title)), night = s[at(/go silent/)]; assert.ok(night.title.includes(truth.computer) && night.alerts.length === 3); const order = [/downloaded/, /checks in/, /searches the network/, /sent .* MB to drop/, /talk in/, /go silent/, /turns up in a second/, /sends heron/, /Phone call/].map(at); assert.ok(order.every((x) => x >= 0), order.join()); assert.deepEqual(order, [...order].sort((x, y) => x - y)); assert.equal(s.filter((e) => e.chat).length, 5); assert.ok(!s.some((e) => /r\.okafor, password/.test(e.title)), "not told twice"); });
  await check("lookalikes stay low", () => { for (const x of a.alerts) if (x.severity === "serious") assert.ok([truth.computer].includes(x.whoName) || x.detector === "silence" || x.data.bossName === truth.computer, x.title); });
  await check("every statement can be counted again", async () => { for (const x of a.alerts) { const p = await prove(c, x.proof.filter); assert.equal(p.count, x.proof.count, x.title); assert.equal(p.digest, x.proof.digest, x.title); for (const f of x.facts) if (f.filter) assert.ok((await prove(c, f.filter)).count > 0, `${x.title}: ${f.label}`); } });
  await check("the crew's packets are exactly those", async () => { await exact(`wr.item == "A" && ip.addr == 10.60.10.52 && ip.addr == 10.60.20.5 && frame.time >= "2026-05-16 00:00:00"`, "commands"); await exact(`wr.item == "B" && syslog && frame.time >= "2026-05-16 02:10:58" && frame.time <= "2026-05-16 02:19:20" && !(frame contains "round.checkpoint")`, "false-log"); });
  await check("other people at the motel stay hidden, and the home connection shows no words", async () => { const o = await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE item=4 AND flag=0 AND src NOT IN ('10.88.0.31','0.0.0.0') AND dst NOT IN ('10.88.0.31','255.255.255.255')`); assert.equal(o.n, 0); assert.equal((await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE item=5 AND (dns_qry_name IS NOT NULL OR tls_handshake_extensions_server_name IS NOT NULL OR col_protocol='IRC')`)).n, 0); assert.equal(c.item("E").split!.sealed, truth.sealed.E); });
  await check("Wireshark counts the same chat and door packets", () => { const run = (file: string, f: string) => spawnSync(tool("tshark"), ["-n", "-r", path.join(folder, file), "-Y", f, "-T", "fields", "-e", "frame.number"], { encoding: "utf8", maxBuffer: 1e8 }).stdout.split(/\s+/).filter(Boolean).map(Number); const irc = new Set(run(truth.items.C.file, 'irc.request.command == "PRIVMSG" && tcp.dstport == 6667')); for (const t of a.talks!) for (const l of t.lines) assert.ok(irc.has(l.num)); assert.equal(irc.size, truth.chat.length); assert.equal(run(truth.items.B.file, "modbus.reference_num in {12, 14} && tcp.dstport == 502").length, 4); });
  await check("the next questions name the right records", async () => { const l = await firstLook(c), all = l.asks.map((x) => x.what).join("\n"); for (const re of [/198\.51\.100\.231, who wrote as magpie/, /192\.0\.2\.118, who wrote as tumbler/, /5550173/]) assert.match(all, re); assert.ok(!/00:00:5e:00:53:02/.test(all), "a router is nobody's computer"); });
  c.close();
}
