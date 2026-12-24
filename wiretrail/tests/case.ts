// Tests on a whole case: filters by both routes, the truth file, the authority lock, tampering, the service.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA, engineEnv, ROOT, tool } from "../server/src/config.ts";
import { readCapture } from "../server/src/pcap.ts";
import { filterPart } from "../server/src/engine.ts";
import { checkAgain, plainFilters } from "../server/src/report.ts";
import { followStream, packetDetail, refsFor, writeMixed } from "../server/src/slices.ts";
import { entities, entityPage, exportRows, graph, overview, packetList } from "../server/src/views.ts";
import { check } from "./check.ts";
import { leadTests } from "./leads.ts";
import { nativeTests } from "./native.ts";
import { transformTests } from "./transform.ts";

/** Each is answered by the database and by the engine. The packets have to be the same ones. */
const FILTERS = (t: any) => [
  "tcp", "udp", "dns", "http", "tls", "arp", "dhcp", "ftp", "ftp-data", "smtp", "imf", "sip", "sdp", "rtp", "ntp", "icmp", "ip", "ipv6", "eth", "urlencoded-form",
  "ip.addr == 10.140.8.77", "ip.src == 10.140.8.77", "ip.dst == 192.0.2.33", "ip.addr == 10.140.2.0/24", "ip.addr != 10.140.8.77", "!(ip.addr == 10.140.8.77)", "eth.addr == 00:00:5e:00:53:c4", "eth.src == 8a:04:d7:1b:6e:90",
  "tcp.port == 443", "tcp.dstport == 80", "udp.port == 53", "tcp.port in {21, 25, 8080}", "tcp.port in {20..30}", "tcp.srcport > 60000", "tcp.len > 0", "tcp.len == 0", "tcp.port != 443", "udp.length >= 200",
  "tcp.flags.syn == 1 && tcp.flags.ack == 0", "tcp.flags.reset == 1", "tcp.flags.fin", "tcp.flags.syn", "tcp.flags == 0x0002", "tcp.analysis.retransmission",
  "dns.flags.response == 0", "dns.qry.name contains \"pixel\"", "dns.qry.name == \"status.elmcourt-app.example\"", "dns.qry.name matches \"^[a-z2-7]+.0\"", "dns.qry.type == 1", "dns.a == 198.51.100.41", "dns.flags.rcode == 3",
  "http.request", "http.response", "http.request.method == \"POST\"", "http.response.code == 304", "http.response.code >= 200 && http.response.code < 300", "http.host contains \"dispatch\"", "http.cookie contains \"vd_visitor\"", "http.user_agent contains \"BrightDesk\"", "http.request.uri matches \"check\\\\?build\"", "http.content_type",
  "tls.handshake.type == 1", "tls.handshake.type == 2", "tls.handshake.extensions_server_name contains \"quarry\"", "tls.handshake.extensions_server_name", "tls.record.content_type == 23",
  "ftp.request.command == \"PASS\"", "ftp.request.command", "ftp.response.code == 230", "smtp.req.command == \"MAIL\"", "imf.subject contains \"notes\"", "sip.Method == \"INVITE\"", "sip.Status-Code == 200", "dhcp.option.hostname contains \"NB\"", "arp.opcode == 1",
  "frame.len > 1000", "frame.cap_len < 60", "frame.len == 54 || frame.len == 60", `frame.time >= "${t.upload}" && tcp`, "frame.time_epoch < 1776200000", "not tcp and not udp", "dns or http and tcp.len > 500", "http && !(http.response) || arp", "urlencoded-form.key == \"password\"", "rtp && ip.src == 10.9.4.121",
];

export async function caseTests(id: string, truthFile: string, full: boolean) {
  const truth = JSON.parse(fs.readFileSync(truthFile, "utf8")), c = await Case.open(id);
  await c.settled();
  const a = c.analysis!, event = (k: string) => truth.events.find((e: any) => e.key === k);
  const ids = async (sql: string) => (await c.facts.numbers(`SELECT id FROM packets WHERE ${sql} ORDER BY id`));

  console.log(`\n${truth.case}, ${id}`);
  // The truth file ------------------------------------------------------------------------------
  const EXPECT: [string, string, (x: any) => boolean][] = [
    ["download", "program", (x) => x.item === "A" && x.data.sha256 === event("download").sha256], ["checkin", "checkin", (x) => x.item === "A" && x.whoName === truth.laptop], ["scan", "scan", (x) => x.whoName === truth.laptop],
    ["password", "password", (x) => x.item === "A" && x.whoName === truth.laptop], ["ftp-file", "samefile", (x) => x.data.sha256 === truth.stolen_file_sha256 && x.data.transfers.length === 4], ["upload", "upload", (x) => x.item === "A" && x.whoName === truth.laptop], ["relay-in", "samefile", (x) => x.data.sha256 === event("relay-in").sha256],
    ["dns-hidden", "dns", (x) => x.whoName === truth.laptop], ["relay-out", "upload", (x) => x.item === "C"], ["office-checkin", "checkin", (x) => x.item === "B" && x.whoName === truth.laptop], ["webmail", "formfile", (x) => x.item === "B" && x.data.sha256 === truth.stolen_file_sha256], ["call", "call", (x) => x.item === "B"], ["home-contact", "near", (x) => x.item === "D"],
  ];
  for (const [key, detector, test] of EXPECT) await check(`finds planted event "${key}" with the right packets`, async () => {
    const x = a.alerts.find((v) => v.detector === detector && test(v));
    assert.ok(x, "no alert");
    assert.notEqual(x.severity, "low");
    const item = c.names.item(event(key).item)!, { sql } = await c.where(x.proof.filter), got = new Set(await ids(`item=${item} AND (${sql})`)), planted = event(key).packets.map((n: number) => item * 4294967296 + n);
    const hit = planted.filter((n: number) => got.has(n)).length / planted.length;
    // The generator tags the name lookup before a connection too. The alert points at the connection itself.
    assert.ok(hit > (["password", "office-checkin"].includes(key) ? 0.04 : 0.9), `only ${(hit * 100).toFixed(0)}% of the planted packets are in the proof`);
  });
  await check("links the laptop to its second appearance with high confidence", () => { const m = a.matches[0]; assert.equal(m.confidence, "high"); assert.deepEqual([m.a.mac, m.b.mac].sort(), [...event("same-laptop").macs].sort()); });
  await check("call length is right to the second", () => assert.equal(Math.round(a.calls[0].seconds), event("call").seconds));
  await check("no harmless lookalike ranks above low", () => { for (const x of a.alerts) if (x.severity !== "low") assert.ok(x.whoName === truth.laptop || x.item !== "A" || x.detector === "samefile", `${x.title} is ${x.severity}`); });
  await check(full ? "all three lookalikes are listed and explained" : "the lookalikes this small case can show are listed", () => { const low = new Set(a.alerts.filter((x) => x.severity === "low").map((x) => x.detector)); for (const d of full ? ["checkin", "upload", "scan"] : ["checkin"]) assert.ok(low.has(d), d); });
  await check("counts packets like the truth file", () => { for (const i of c.items) if (i.split) assert.equal(i.split.packets, truth.items[i.letter].packets - (truth.cut_off[i.letter] ? 1 : 0), i.letter); });
  await check("duplicate, clock and cut-off file are recognized", () => { assert.equal(c.item("E").duplicateOf, "A"); assert.equal(Number(BigInt(c.item("B").clockOffsetNs)) / 1e9, truth.clock_correction_seconds.B); assert.ok(c.item("C").problems.some((p) => p.kind === "truncated")); });
  await check("corrected times match the truth to the millisecond", async () => { const e = event("webmail"), r = await c.facts.one<{ t: number }>(`SELECT (ts/1000000)::BIGINT t FROM packets WHERE item=${c.names.item("B")} AND num=${e.packets[0]}`); assert.ok(Math.abs(r.t - Date.parse(e.time)) <= 1); });

  await check("the call can be played, in both directions, and is not silence", () => {
    assert.equal(a.calls[0].streams, 2);
    const wav = fs.readFileSync(path.join(c.dir, "derived", "objects", a.calls[0].audio)), loud = [0, 0];
    for (let i = 44; i + 4 <= wav.length; i += 4) { loud[0] = Math.max(loud[0], Math.abs(wav.readInt16LE(i))); loud[1] = Math.max(loud[1], Math.abs(wav.readInt16LE(i + 2))); }
    assert.ok(loud[0] > 1000 && loud[1] > 1000, String(loud));
    assert.ok(Math.abs((wav.length - 44) / 4 / 8000 - event("call").seconds) < 1.5);
  });
  await check("a followed stream names the right sender and the right amount", async () => {
    const size = a.files.find((f) => f.sha256 === truth.stolen_file_sha256)!.size;
    for (const [key, side] of [["ftp-file", "serverBytes"], ["upload", "clientBytes"], ["webmail", "clientBytes"], ["relay-out", "clientBytes"]] as const) {
      const e = event(key), item = c.names.item(e.item)!, num = (await c.facts.one<{ n: number }>(`SELECT num n FROM packets WHERE item=${item} AND num IN (${e.packets.join()}) AND tcp_len > 1000 ORDER BY num DESC LIMIT 1`)).n;
      const s: any = await followStream(c, e.item, num, "TCP"), other = side === "clientBytes" ? "serverBytes" : "clientBytes";
      assert.ok(s[side] >= size && s[side] < size * 1.01, `${key}: ${side} ${s[side]}`);
      assert.ok(s[other] < 10_000, `${key}: ${other} ${s[other]}`);
      const conv = await c.facts.one<{ a: string; aport: number }>(`SELECT a, aport FROM convs WHERE conv=(SELECT conv FROM packets WHERE item=${item} AND num=${num})`);
      assert.equal(s.client, `${conv.a}:${conv.aport}`);
    }
  });
  await check("the upload is recognized as one connection in items A and C", () => { const x = a.links.shared.filter((s) => s.a.item === "A" && s.b.item === "C" && s.sent > 1e6); assert.equal(x.length, 1); assert.ok(Math.abs(x[0].apartMs) < 100); });
  await check("the clocks of C and D are compared on shared connections", () => { const x = a.links.clocks.find((k) => k.a === "C" && k.b === "D"); assert.ok(x && x.connections >= 1 && Math.abs(x.medianMs) < 100, JSON.stringify(x)); });

  // Against plain Wireshark, on the evidence files themselves -----------------------------------------
  const plainItems = full ? ["C"] : ["B", "C"];
  for (const l of plainItems) await check(`tcp.stream and udp.stream in item ${l} are the numbers Wireshark gives`, async () => {
    const r = spawnSync(tool("tshark"), ["-n", "-r", c.evidencePath(c.item(l)), "-T", "fields", "-E", "occurrence=f", "-e", "frame.number", "-e", "tcp.stream", "-e", "udp.stream"], { env: engineEnv(), encoding: "utf8", maxBuffer: 1 << 28, windowsHide: true });
    const ours = new Map((await c.facts.rows<{ num: number; t: number | null; u: number | null }>(`SELECT num, tcp_stream t, udp_stream u FROM packets WHERE item=${c.item(l).id}`)).map((x) => [x.num, `${x.t ?? ""}\t${x.u ?? ""}`]));
    let wrong = 0, n = 0;
    for (const line of r.stdout.split(/\r?\n/)) { if (!line) continue; const [num, t, u] = line.split("\t"); n++; if (ours.get(+num) !== `${t}\t${u}`) wrong++; }
    assert.ok(n > 10_000);
    assert.equal(wrong, 0, `${wrong} of ${n} differ`);
  });
  if (!full) await check("every alert's filter returns the same packets in plain Wireshark", async () => {
    for (const x of a.alerts) {
      const { sql } = await c.where(x.proof.filter), by = new Map<string, Set<number>>();
      for (const p of plainFilters(x.proof.filter)) { const r = await filterPart(c.evidencePath(c.item(p.item)), p.filter === "(every packet)" ? "frame" : p.filter); by.set(p.item, new Set([...(by.get(p.item) ?? []), ...r.rows])); }
      for (const [letter, theirs] of by) { const ours = await c.facts.numbers(`SELECT num FROM packets WHERE item=${c.item(letter).id} AND (${sql})`); assert.ok(ours.length === theirs.size && ours.every((n) => theirs.has(n)), `${x.title}, item ${letter}: ${ours.length} here, ${theirs.size} in Wireshark`); }
    }
    assert.ok(a.alerts.every((x) => plainFilters(x.proof.filter).length), a.alerts.filter((x) => !plainFilters(x.proof.filter).length).map((x) => x.proof.filter).join("\n"));
  });

  await check("every screen gets its data, and charts and totals agree with the packets behind them", async () => {
    for (const f of ["", "dns", `wr.item == "D"`, "tcp.port == 443 && ip.addr == 10.0.0.0/8"]) {
      const o: any = await overview(c, f), total = (await packetList(c, f, 0, 1)).total;
      assert.equal(o.total, total);
      assert.equal(o.time.rows.reduce((s: number, r: any) => s + r.n, 0), total);
      if (o.protocols.length < 14) assert.equal(o.protocols.reduce((s: number, r: any) => s + r.n, 0), total);
      for (const list of [o.protocols, o.talkers, o.servers, o.items]) for (const r of list.slice(0, 3)) assert.equal((await packetList(c, r.filter, 0, 1)).total, r.n, r.filter);
    }
    for (const kind of ["device", "address", "name", "account", "file"]) { const list = await entities(c, kind, ""); assert.ok(list.length, kind); for (const x of list.slice(0, 3) as any[]) { const p: any = await entityPage(c, kind, x.id, kind === "device" ? x.item : ""); assert.ok(p && p.totals.n > 0, `${kind} ${x.id}`); } }
    for (const all of [false, true]) { const g = await graph(c, all); assert.ok(g.nodes.length > 10 && g.edges.length > 10); for (const e of g.edges.filter((v) => v.key).slice(0, 12)) assert.ok((await packetList(c, e.filter, 0, 1)).total > 0, e.filter); }
  });

  await nativeTests(c, full ? ["C"] : ["C", "D"]);
  await transformTests(c);
  await leadTests(c, truth);

  // The authority lock ---------------------------------------------------------------------------
  const B = c.item("B"), D = c.item("D"), partBytes = (i: typeof B) => i.split!.parts.map((p) => fs.readFileSync(path.join(c.partDir(i), p.file)));
  await check("sealed packets are counted exactly", () => assert.equal(D.split!.sealed, truth.sealed.D));
  await check("no file made from item D holds a packet after the order's end, or any content", () => {
    const end = BigInt(Date.parse(D.authority.end)) * 1_000_000n;
    for (const p of D.split!.parts) readCapture(path.join(c.partDir(D), p.file), (k) => { assert.ok(k.ts < end); assert.ok(k.data.length <= 14 + 20 + 60, `packet with ${k.data.length} bytes kept`); });
    for (const b of partBytes(D)) for (const s of ["example", "GET ", "Host:"]) assert.equal(b.indexOf(s), -1, s);
  });
  await check("nothing readable of uncovered people is left in item B", async () => {
    const mine = B.authority.devices![0], cookie = (await c.facts.one<{ v: string }>(`SELECT any_value(http_cookie) v FROM packets WHERE item=${B.id} AND regexp_matches(http_cookie, '(visitor|uid)=') AND http_host NOT LIKE '%mail%'`)).v;
    let hidden = 0;
    for (const p of B.split!.parts) readCapture(path.join(c.partDir(B), p.file), (k) => {
      const macs = [k.data.toString("hex", 0, 6), k.data.toString("hex", 6, 12)];
      if (macs.includes(mine.replace(/:/g, ""))) return;
      hidden++;
      assert.ok(k.data.length <= 94);
    });
    assert.equal(hidden, B.split!.hidden);
    assert.ok(hidden > 100 && cookie);
    const name = cookie.split("=")[0] + "=";
    for (const b of partBytes(B)) for (let at = b.indexOf(name); at >= 0; at = b.indexOf(name, at + 1)) assert.equal(b.toString("latin1", at, at + cookie.length), cookie);
    const r = await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE flag=2 AND (http_host IS NOT NULL OR dns_qry_name IS NOT NULL OR tls_handshake_extensions_server_name IS NOT NULL OR dhcp_option_hostname IS NOT NULL)`);
    assert.equal(r.n, 0);
  });
  await check("a sealed packet cannot be opened, exported or found", async () => {
    const last = truth.items.D.packets;
    await assert.rejects(packetDetail(c, "D", last), /sealed/);
    assert.equal((await packetList(c, `wr.item == "D" && frame.number == ${last}`, 0, 10)).total, 0);
    assert.equal((await packetList(c, `wr.item == "D" && frame.time >= "${D.authority.end.slice(0, 10)} 00:00:00"`, 0, 10)).total, 0);
    const out = path.join(c.dir, "derived", "test-export.pcapng");
    writeMixed(c, await refsFor(c, `item=${D.id}`, 1e6), out, true);
    let n = 0;
    const end = BigInt(Date.parse(D.authority.end)) * 1_000_000n;
    readCapture(out, (k) => { n++; assert.ok(k.ts < end && k.data.length <= 94); });
    assert.equal(n, D.split!.kept);
    fs.rmSync(out);
  });

  // Filters: two routes, one answer -----------------------------------------------------------------
  if (!full) {
    const t = { upload: event("upload").time.slice(0, 19).replace("T", " ") };
    for (const f of FILTERS(t)) await check(`same packets both ways: ${f}`, async () => {
      const db = await c.where(f), en = await c.where(f, "engine");
      assert.equal(db.by, "database", "the database did not answer this one");
      const [x, y] = [await ids(db.sql), await ids(en.sql)];
      assert.equal(x.length, y.length);
      assert.ok(x.every((v, i) => v === y[i]), "the same number, but different packets");
    });
    await check("mixed filters share the work", async () => { const w = await c.where(`wr.item == "A" && ip.hdr_len == 20 && dns`); assert.equal(w.by, "both"); assert.ok((await ids(w.sql)).length > 10); });
    await check("a wrong filter is refused with the engine's reason", () => assert.rejects(c.where("ip.addr = = 1"), /unexpected|invalid|not/i));
    await check("the packet view shows original numbers", async () => { const n = event("webmail").packets[0]; const d = await packetDetail(c, "B", n); assert.match(d.tree[0].l, new RegExp(`packet ${n}:`)); assert.ok(d.bytes.length > 20); });
    await check("exports neutralize formulas and stay valid", async () => { const csv = await exportRows(c, "ftp", "csv"); assert.ok(!/(^|,)[=+@]/m.test(csv)); for (const l of (await exportRows(c, "ftp", "splunk")).trim().split("\n")) JSON.parse(l); });

    // Tampering --------------------------------------------------------------------------------------
    await check("checking again finds nothing changed", async () => { const r = await checkAgain(c, "review"); assert.ok(r.ok, JSON.stringify(r.findings.filter((x) => !x.same).slice(0, 2))); });
    const file = c.evidencePath(D), size = fs.statSync(file).size, flip = (f: string, at: number) => { fs.chmodSync(f, 0o644); const fd = fs.openSync(f, "r+"), b = Buffer.alloc(1); fs.readSync(fd, b, 0, 1, at); b[0] ^= 1; fs.writeSync(fd, b, 0, 1, at); fs.closeSync(fd); fs.chmodSync(f, 0o444); };
    await check("one changed bit in the evidence store is noticed", async () => { flip(file, size >> 1); const r = await c.verifyEvidence("review"); assert.equal(r.ok, false); assert.deepEqual(r.results.filter((x) => !x.ok).map((x) => x.letter), ["D"]); flip(file, size >> 1); assert.ok((await c.verifyEvidence("review")).ok); });
    const log = c.custody.file, original = fs.readFileSync(log);
    await check("a changed, removed or cut custody entry is noticed", () => {
      const lines = original.toString().trimEnd().split("\n");
      for (const changed of [lines.map((l, i) => (i === 3 ? l.replace(/"role":"\w+"/, '"role":"nobody"') : l)), lines.filter((_, i) => i !== 4), lines.slice(0, -1), [...lines.slice(0, 2), lines[3], lines[2], ...lines.slice(4)]]) { fs.writeFileSync(log, changed.join("\n") + "\n"); assert.equal(c.custody.verify().ok, false); }
      fs.writeFileSync(log, original);
      assert.ok(c.custody.verify().ok);
    });
    await check("rules about roles and reasons hold", () => { assert.throws(() => c.decideSealed("D", true, "I would like to see it", "analysis"), /Only Review/); assert.throws(() => c.decideSealed("D", true, "why", "review"), /reason/); assert.throws(() => c.openHidden("B", B.split!.hiddenPairs[0][0], "a good long reason", "analysis"), /Only Review/); assert.throws(() => c.openHidden("B", "1.1.1.1|2.2.2.2", "a good long reason", "review"), /no hidden traffic/); });
    await check("an analyst can ask, only Review decides, and the log says for whom", () => {
      const pair = B.split!.hiddenPairs[1][0];
      c.askToOpen("B", pair, "Same moment as the upload", "analysis");
      const r = c.item("B").requests.at(-1)!;
      assert.throws(() => c.answerRequest("B", r.id, true, "fine by me, go on", "analysis"), /Only Review/);
      c.answerRequest("B", r.id, false, "Not needed for the question", "review");
      const log = c.custody.read().slice(-2);
      assert.deepEqual(log.map((e) => e.detail.between), [pair.split("|"), pair.split("|")]);
      assert.equal(c.item("B").split!.hidden, B.split!.hidden);
    });
    await check("opening one hidden conversation opens only that one", async () => {
      const [pair, n] = B.split!.hiddenPairs[0], before = B.split!.hidden;
      c.openHidden("B", pair, "Test: this conversation is needed", "review");
      await c.settled();
      assert.equal(before - c.item("B").split!.hidden, n);
      c.item("B").opened.pop();
      (c as any).reprocess(c.item("B"));
      await c.settled();
      assert.equal(c.item("B").split!.hidden, before);
      assert.ok((await checkAgain(c, "review")).findings.every((x) => x.same), "results did not come back the same");
    });
  } else {
    await check("common filters answer in under 0.2 seconds", async () => {
      const slow: string[] = [];
      for (const f of ["", "dns", "ip.addr == 10.0.0.0/8", "tcp.port == 443", "http.request", "frame.len > 1000", "tls.handshake.type == 1", "tcp.flags.reset == 1", "!(tcp)", "dns.qry.name contains \"a\""]) { await packetList(c, f, 0, 200); const r = await packetList(c, f, 0, 200); if (r.ms > 200) slow.push(`${f}: ${r.ms} ms`); }
      assert.deepEqual(slow, []);
    });
    await check("a clicked packet opens in under 0.3 seconds", async () => {
      const slow: string[] = [];
      for (const e of truth.events) for (const n of [e.packets[0], e.packets[e.packets.length >> 1], e.packets[e.packets.length - 1]]) { const t0 = performance.now(); await packetDetail(c, e.item, n); const ms = performance.now() - t0; if (ms > 300) slow.push(`${e.item}-${n}: ${ms.toFixed(0)} ms`); }
      assert.deepEqual(slow, []);
    });
  }
  c.close();
}

/** Starts the service on the test data and talks to it like a stranger, then like the page. */
export async function serviceTests(id: string, truthFile: string) {
  const truth = JSON.parse(fs.readFileSync(truthFile, "utf8")), port = 4799;
  const child = spawn(process.execPath, ["--no-warnings", path.join(ROOT, "dist", "server.mjs")], { env: { ...process.env, WIRETRAIL_PORT: String(port), WIRETRAIL_DATA: DATA }, stdio: ["ignore", "pipe", "inherit"], windowsHide: true });
  await new Promise<void>((ok, no) => { child.stdout!.on("data", (t) => /running/.test(String(t)) && ok()); child.on("exit", () => no(new Error("the service did not start"))); });
  const ask = (p: string, headers: Record<string, string> = {}, method = "GET", body = "") => new Promise<{ status: number; text: string; headers: http.IncomingHttpHeaders }>((ok, no) => { const r = http.request({ host: "127.0.0.1", port, path: p, method, headers }, (x) => { const b: Buffer[] = []; x.on("data", (d) => b.push(d)); x.on("end", () => ok({ status: x.statusCode!, text: Buffer.concat(b).toString("utf8"), headers: x.headers })); }); r.on("error", no); r.end(body); });
  console.log("\nthe service");
  try {
    const page = await ask("/"), key = /name="wiretrail-key" content="(\w+)"/.exec(page.text)![1], as = (role: string) => ({ "X-Wiretrail": key, "X-Role": role });
    await check("refuses another Host header, a missing key and a wrong key", async () => { assert.equal((await ask("/", { Host: "evil.example" })).status, 403); assert.equal((await ask("/api/boot")).status, 403); assert.equal((await ask("/api/boot", { "X-Wiretrail": "0".repeat(48) })).status, 403); assert.equal((await ask("/api/boot", as("field"))).status, 200); });
    await check("sends no permission for other origins and a strict content policy", () => { assert.equal(page.headers["access-control-allow-origin"], undefined); assert.match(String(page.headers["content-security-policy"]), /default-src 'self'/); });
    await check("the page loads nothing from anywhere else", () => { const web = path.join(ROOT, "dist", "web"); for (const f of [path.join(web, "index.html"), ...fs.readdirSync(path.join(web, "assets")).filter((x) => /\.css$/.test(x)).map((x) => path.join(web, "assets", x))]) assert.ok(!/(src|href|url)\s*[=(]\s*["']?(https?:)?\/\//i.test(fs.readFileSync(f, "utf8")), f); });
    await check("does not serve files outside its folder", async () => { for (const p of ["/../package.json", "/..%2f..%2fpackage.json", "/assets/..%5c..%5c..%5cpackage.json"]) assert.equal((await ask(p)).status, 404); });
    await check("sealed packets stay sealed through the service", async () => { const r = await ask(`/api/cases/${id}/packet/D/${truth.items.D.packets}`, as("review")); assert.equal(r.status, 403); assert.match(r.text, /sealed/); });
    await check("roles are enforced by the service, not only on screen", async () => { assert.equal((await ask(`/api/cases/${id}/export`, as("field"), "POST", '{"filter":"dns","format":"csv"}')).status, 403); assert.equal((await ask(`/api/cases/${id}/items/D/sealed`, as("analysis"), "POST", '{"open":true,"reason":"long enough reason"}')).status, 403); });
    await check("odd input gets an answer, not a crash", async () => { for (const p of [`/api/cases/${encodeURIComponent("../x")}`, `/api/cases/${id}/packets?filter=${encodeURIComponent("';DROP TABLE packets;--")}`, `/api/cases/${id}/packets?filter=${encodeURIComponent('dns.qry.name == "x\' OR 1=1 --"')}`, `/api/cases/${id}/entity/device?id=${encodeURIComponent("' OR '1'='1")}&item=A`]) assert.ok([200, 400, 404].includes((await ask(p, as("analysis"))).status), p); assert.ok(JSON.parse((await ask(`/api/cases/${id}/packets?filter=`, as("analysis"))).text).total > 1000); });
    const json = async (role: string, method: string, p: string, body?: unknown) => { const r = await ask(`/api${p}`, as(role), method, body ? JSON.stringify(body) : ""); return { status: r.status, body: r.text ? JSON.parse(r.text) : null }; };
    await check("a flow runs through the service, only for those who may, and a pin outlives the run", async () => {
      const flow = { id: "s", name: "Service", source: { kind: "packets", filter: "dns" }, routes: [{ id: "r", name: "r", filter: "true", pipeline: "p", output: "o", final: true }], outputs: [{ id: "o", name: "o", type: "csv" }], pipelines: [{ id: "p", name: "p", functions: [{ key: "a", id: "aggregation", filter: "true", conf: { timeWindow: "1d", groupbys: ["src"], aggregations: ["count().as(n)"] } }] }] };
      assert.equal((await json("field", "POST", `/cases/${id}/flow/run`, { flow })).status, 403);
      assert.equal((await json("intake", "POST", `/cases/${id}/zeek`)).status, 403);
      const run = await json("analysis", "POST", `/cases/${id}/flow/run`, { flow });
      assert.equal(run.status, 200, JSON.stringify(run.body));
      const rows = (await json("analysis", "GET", `/cases/${id}/flow/run/${run.body.id}?limit=1000`)).body.rows, row = rows.filter((r: any) => r.from < 1500).sort((a: any, b: any) => b.from - a.from)[0];
      assert.equal(row.f.n, row.from);
      assert.equal((await json("analysis", "GET", `/cases/${id}/packets?limit=1&filter=${encodeURIComponent(row.filter)}`)).body.total, row.from);
      const pin = await json("analysis", "POST", `/cases/${id}/pins`, { kind: "filter", filter: row.filter, title: "A record" });
      assert.equal(pin.status, 200, JSON.stringify(pin.body));
      assert.ok(!/wr\.out/.test(pin.body.proofs[0].proof.filter) && pin.body.proofs[0].proof.count === row.from);
      assert.equal((await ask(`/api/cases/${id}/flow/run/${run.body.id}/file/..%2f..%2fstate`, as("analysis"))).status, 404);
    });
    await check("a capture can be opened directly, but never without a word about why", async () => {
      const c = (await json("intake", "POST", "/cases", { name: "sample.pcap", quick: true })).body;
      assert.equal((await json("intake", "POST", `/cases/${c.id}/expect`, { title: "x", file: "x", authority: {} })).status, 400);
      assert.equal((await json("review", "DELETE", `/cases/${c.id}`)).status, 403);
      assert.equal((await json("intake", "DELETE", `/cases/${c.id}`)).status, 200);
      assert.equal((await json("intake", "DELETE", `/cases/${id}`)).status, 400);
    });
  } finally { child.kill(); }
}
