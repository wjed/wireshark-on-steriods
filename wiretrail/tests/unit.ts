// Small tests that need no engine and no case.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import { plain } from "../web/src/plain.ts";
import { isProgram } from "../server/src/analysis.ts";
import { readMessage } from "../server/src/detect.ts";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { unpackForm } from "../server/src/analysis.ts";
import { rules, ROOT } from "../server/src/config.ts";
import { entropy } from "../server/src/detect.ts";
import { parse, plan, show } from "../server/src/filter.ts";
import { PcapngWriter, readCapture } from "../server/src/pcap.ts";
import { split } from "../server/src/splitter.ts";
import { csvCell } from "../server/src/views.ts";
import { check } from "./check.ts";

const names = { item: (l: string) => (l === "A" ? 1 : null) };
export async function unitTests() {
  await check("a message in a web form is told from a login, a search and a contact form", () => {
    assert.deepEqual(readMessage(["email", "sender", "subject", "message"], ["a@b.example", "x@y.example", "Hello", "Two lines\\r\\nof text"]), { to: "a@b.example", from: "x@y.example", subject: "Hello", text: "Two lines of text" });
    assert.deepEqual(readMessage(["to", "from", "message"], ["a@b.example", "", "A long enough text"]), { to: "a@b.example", from: "", subject: "", text: "A long enough text" });
    assert.deepEqual(readMessage(["email", "message"], ["me@b.example", "Please call me back"]), { to: "", from: "me@b.example", subject: "", text: "Please call me back" });
    assert.equal(readMessage(["email", "password", "comment"], ["a@b.example", "secret", "A long enough text"]), null);
    assert.equal(readMessage(["q", "email"], ["words to look for", "a@b.example"]), null);
    assert.equal(readMessage(["to", "message"], ["a@b.example", "short"]), null);
  });
  await check("a packet in plain words says only what the decoder said", () => {
    const say = (proto: string, info: string, tf: number | null = null, code: number | null = null, decoded = true) => plain({ sn: "A", dn: "B", proto, info, tf, code, decoded });
    assert.equal(say("DNS", "Standard query 0x287b A updates.brightdesk.example"), "A asks B: what is the address of updates.brightdesk.example?");
    assert.equal(say("DNS", "Standard query response 0x287b A updates.brightdesk.example A 192.0.2.20"), "A answers B: updates.brightdesk.example has the address 192.0.2.20.");
    assert.equal(say("DNS", "Standard query response 0x1 No such name A x.example SOA a.example"), "A tells B: there is no such name as x.example.");
    assert.equal(say("TCP", "57461 \u2192 443 [SYN] Seq=0 Win=64240 Len=0", 2), "A knocks at port 443 (encrypted web) of B.");
    assert.equal(say("TCP", "443 \u2192 57461 [SYN, ACK] Seq=0 Ack=1 Len=0", 18), "A answers on port 443 (encrypted web): yes, come in.");
    assert.equal(say("TCP", "80 \u2192 5 [RST, ACK] Seq=1 Len=0", 20), "A refuses or breaks off the connection with B.");
    assert.equal(say("TCP", "80 \u2192 5 [ACK] Seq=1 Ack=134 Win=1 Len=1460", 16), "A sends B 1,460 bytes, a piece of something longer.");
    assert.equal(say("HTTP", "HTTP/1.1 404 Not Found", 24, 404), "The web server A answers B: there is no such page (404).");
    assert.equal(say("ARP", "Who has 10.20.10.1? Tell 10.20.10.139"), "10.20.10.139 asks everyone on this network: which device has the address 10.20.10.1?");
    assert.match(say("TLSv1.3", "Client Hello (SNI=a.example)"), /to a\.example \(B\)/);
    assert.equal(say("GRYPHON", "whatever"), ""); assert.equal(say("DNS", "", null, null, false), "");
  });
  await check("scripts and answers of a web page are not programs, real ones are", () => {
    const b = (s: string) => Buffer.from(s, "latin1");
    assert.ok(isProgram("setup.exe", b("MZ\x90"), true, false) && isProgram("picture.jpg", b("MZ\x90"), true, false) && isProgram("invoice.js", b("var a"), true, true) && isProgram("run.ps1", b("Get-Item"), false, false) && isProgram("setup.exe", b("\x01\x02"), true, false));
    assert.ok(!isProgram("ga.js", b("var a"), true, false) && !isProgram("ISAPI.dll", b("<html>"), true, false) && !isProgram("doubleclick.com", b("GIF89a"), true, false) && !isProgram("page.html", b("<html>"), true, false));
  });
  console.log("\nsmall parts");
  await check("filters survive being written back", () => { for (const f of ["a.b == 1 && !(c || d.e contains \"x y\")", "tcp.port in {1, 2..5}", "http.host == \"q\\\"uote\""]) assert.deepEqual(parse(show(parse(f))), parse(f)); });
  await check("&& binds tighter than ||", () => assert.equal(show(parse("a || b && c")), "(a || (b && c))"));
  await check("what the database cannot answer exactly goes to the engine", () => { assert.equal(plan("ip.id == 3", names).engine, "ip.id == 3"); assert.equal(plan("dns && ip.id == 3", names).engine, "ip.id == 3"); assert.notEqual(plan("dns || ip.id == 3", names).engine, ""); assert.equal(plan("dns", names).engine, ""); });
  await check("quotes in a filter cannot leave their string", () => assert.match(plan("dns.qry.name == \"a'b\"", names).sql, /'a''b'/));
  await check("spreadsheet formulas are defused", () => { assert.equal(csvCell("=1+1"), "\"'=1+1\""); assert.equal(csvCell("@SUM(A1)"), "\"'@SUM(A1)\""); assert.equal(csvCell("-5"), "-5"); assert.equal(csvCell("a,b"), '"a,b"'); });
  await check("random names measure as random, words do not", () => { assert.ok(entropy(["k3j9x2m7q5w8z4v6", "p1t0r9y7u3n6b2c8"]) > 3.9); assert.ok(entropy(["aaaaaaaa", "aaaabbbb"]) < 1); });
  await check("a file comes out of a web form unchanged", () => { const body = Buffer.from([0, 13, 10, 45, 45, 1, 2, 255]); const form = Buffer.concat([Buffer.from("--XyZ\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n"), body, Buffer.from("\r\n--XyZ--\r\n")]); const [f] = unpackForm(form); assert.equal(f.name, "a.bin"); assert.deepEqual(f.data, body); });
  await check("the demonstration rules say what they are, and stay short", () => { assert.match(rules.note, /not legal advice/i); assert.ok(fs.readFileSync(path.join(ROOT, "policy", "authority-rules.json"), "utf8").split("\n").length < 30); });
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "wr-unit-"));
  const ip = (s: number, d: number, sport: number, dport: number, text: string) => { const b = Buffer.alloc(42 + text.length); b.writeUInt16BE(0x0800, 12); b[11] = s; b[5] = d; b[14] = 0x45; b.writeUInt16BE(28 + text.length, 16); b[23] = 17; b.writeUInt32BE(0x0a000000 + s, 26); b.writeUInt32BE(0x0a000000 + d, 30); b.writeUInt16BE(sport, 34); b.writeUInt16BE(dport, 36); b.write(text, 42); return b; };
  const file = path.join(dir, "a.pcapng"), S = 1_000_000_000n;
  const w = new PcapngWriter(file); w.addInterface(1, "t"); w.addSecrets(0x544c534b, Buffer.from("KEYS"));
  for (const [t, p] of [[10, ip(1, 2, 5, 6, "secret one")], [20, ip(3, 4, 5, 6, "secret two")], [30, ip(1, 4, 5, 6, "secret three")]] as const) w.addPacket(0, BigInt(t) * S, p, p.length, p.length);
  w.close();
  const run = (policy: object, out: string, offset = "0") => split({ source: file, outDir: path.join(dir, out), parts: 3, clockOffsetNs: offset, policy: { start: "0", end: String(100n * S), content: true, devices: [], opened: [], unsealed: false, ...policy } });
  const all = (out: string) => fs.readdirSync(path.join(dir, out)).filter((f) => f.endsWith(".pcapng")).map((f) => fs.readFileSync(path.join(dir, out, f), "latin1")).join("");
  await check("packets outside the dates are never written", () => { const r = run({ end: String(20n * S) }, "dates"); assert.equal(r.sealed, 2); assert.equal(r.kept, 1); assert.ok(!all("dates").includes("two")); });
  await check("the clock correction decides what is inside the dates", () => assert.equal(run({ start: String(21n * S) }, "clock", String(5n * S)).sealed, 1));
  await check("addressing only drops content and keys", () => { const r = run({ content: false }, "pen"); assert.equal(r.stripped, 3); assert.ok(!/secret|KEYS/.test(all("pen"))); });
  await check("only covered devices keep their content", () => { const r = run({ devices: ["10.0.0.1"] }, "tap"); assert.equal(r.hidden, 1); assert.ok(all("tap").includes("secret one") && all("tap").includes("secret three") && !all("tap").includes("secret two")); });
  await check("opening one pair opens only that pair", () => { const r = run({ devices: ["10.0.0.9"], opened: ["10.0.0.3|10.0.0.4"] }, "open"); assert.equal(r.hidden, 2); assert.ok(all("open").includes("secret two") && !all("open").includes("secret one")); });
  await check("a file cut at any byte is read up to the cut", () => { const whole = fs.readFileSync(file), cut = path.join(dir, "cut"); for (let n = 28; n < whole.length; n += 7) { fs.writeFileSync(cut, whole.subarray(0, n)); const r = readCapture(cut, () => {}); assert.ok(r.packets <= 3); if (n < whole.length - 100) assert.ok(r.packets < 3); } });
  await check("random damage never crashes the reader", () => { const whole = fs.readFileSync(file), bad = path.join(dir, "bad"); let x = 12345; for (let k = 0; k < 400; k++) { const b = Buffer.from(whole); for (let i = 0; i < 4; i++) { x = (x * 1103515245 + 12345) % 2147483648; b[28 + (x % (b.length - 28))] = x >> 8; } fs.writeFileSync(bad, b); try { split({ source: bad, outDir: path.join(dir, "fz"), parts: 2, clockOffsetNs: "0", policy: { start: "0", end: "9000000000000000000", content: k % 2 === 0, devices: [], opened: [], unsealed: false } }); } catch (e) { assert.ok(e instanceof Error && !/Cannot read prop|out of range/.test(e.message), (e as Error).message); } } });
  fs.rmSync(dir, { recursive: true, force: true });
}
