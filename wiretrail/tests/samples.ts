// Each sample has to show what its description promises, opened alone and without any setting.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA, ROOT } from "../server/src/config.ts";
import { earlyDetail, earlyList } from "../server/src/early.ts";
import { byteSearch, filterPart, searchParts, sharkd, STALL } from "../server/src/engine.ts";
import { packetDetail, refsFor, writeMixed } from "../server/src/slices.ts";
import { readCapture } from "../server/src/pcap.ts";
import { FOLDER, makeHuge, samples } from "../server/src/samples.ts";
import { packetList } from "../server/src/views.ts";
import { check as checkOne } from "./check.ts";

const has = (c: Case, detector: string) => c.analysis!.alerts.some((a) => a.detector === detector && a.severity !== "low");
const PROMISES: Record<string, (c: Case) => void> = {
  "01": (c) => { assert.ok(c.items[0].split!.kept > 40_000); assert.deepEqual(c.analysis!.alerts.filter((a) => a.severity !== "low").map((a) => a.title), [], "an ordinary morning must not alarm anybody"); },
  "02": (c) => assert.ok(has(c, "checkin")),
  // Opened directly, without titles, authority or corrected clocks, it still has to tell the whole story.
  "14": (c) => { for (const d of ["program", "checkin", "scan", "upload", "silence", "control", "account"]) assert.ok(c.analysis!.alerts.some((x) => x.detector === d && x.severity === "serious"), d); assert.ok(c.analysis!.talks!.flatMap((t) => t.lines).some((l) => l.text.startsWith("bird is in the bag"))); assert.ok(c.analysis!.story.some((e) => /go silent.*MHM-FAC-02/.test(e.title))); assert.ok(c.analysis!.files.some((f) => f.name === "heron_room_12.jpg")); assert.equal(c.analysis!.calls.length, 1); },
  "03": (c) => { assert.ok(has(c, "program")); assert.ok(c.analysis!.files.some((f) => f.program && f.sha256.length === 64)); },
  "04": (c) => assert.ok(has(c, "scan")),
  "05": (c) => assert.ok(has(c, "password") && c.analysis!.accounts.some((a) => a.clear)),
  "06": (c) => assert.ok(has(c, "dns")),
  "07": (c) => { const k = c.analysis!.calls[0]; assert.equal(Math.round(k.seconds), 41); assert.equal(k.streams, 2); assert.ok(k.audio && fs.statSync(path.join(c.dir, "derived", "objects", k.audio)).size > 1e6, c.analysis!.notes.join()); },
  "08": (c) => assert.ok(c.items[0].split!.kept === 3000),
  "10": (c) => { assert.equal(c.items.length, 4); assert.equal(c.analysis!.merge!.pairs.length, 3); },
  "09": (c) => assert.ok(c.items[0].split!.kept > 300),
};
async function open(files: string[], look: (c: Case) => void) {
  const id = `sample-${process.pid}`, home = path.join(DATA, "cases", id);
  fs.rmSync(home, { recursive: true, force: true });
  const c = await Case.open(id, { id, name: id, summary: "", question: "", created: new Date().toISOString(), quick: true });
  try {
    for (const f of files) await c.receiveFile(c.expect({ title: path.basename(f), file: path.basename(f), collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } }), f, "intake");
    await c.settled();
    for (const i of c.items) assert.equal(i.status, "ready", i.error);
    assert.deepEqual(c.analysis!.notes, []);
    look(c);
  } finally { await sharkd.forget(""); c.close(); fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }
}
/** With a word, only the tests that have it in their name. */
export async function sampleTests(only = "") {
  const check = (name: string, run: () => unknown) => (name.includes(only) ? checkOne(name, run as () => Promise<void>) : Promise.resolve());
  const list = samples();
  await check("eleven samples are there, each with a description", () => assert.ok(list.length === 11 && list.every((s) => s.title && s.look && s.size > 1000)));
  for (const s of list) await check(`sample ${s.file}`, () => open((s.files ?? [s.file]).map((f) => path.join(FOLDER, f)), PROMISES[s.file.slice(0, 2)]));
  await check("samples 02 and 09 together: the same computer in two networks", () => open(["02-check-ins.pcapng", "09-shared-wifi.pcapng"].map((f) => path.join(FOLDER, f)), (c) => { const m = c.analysis!.matches.find((x) => x.a.item !== x.b.item && x.confidence !== "low"); assert.ok(m, "no match"); }));
  await check("while a capture is still being decoded, its packets can be read, and they equal the final ones", async () => {
    const id = `early-${process.pid}`, home = path.join(DATA, "cases", id), file = path.join(FOLDER, "01-office-morning.pcapng");
    const c = await Case.open(id, { id, name: id, summary: "", question: "", created: new Date().toISOString(), quick: true });
    try {
      const i = c.expect({ title: "x", file: "x", collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } });
      await c.receiveFile(i, file, "intake");
      while (!c.early && i.status !== "ready" && i.status !== "failed") await new Promise((r) => setTimeout(r, 5));
      const [start, middle, one] = await Promise.all([earlyList(c, 0, 100), earlyList(c, 20_000, 100), earlyDetail(c, 20_050)]);
      assert.equal(i.split, null, "decoding was over before the list was read");
      await c.settled();
      assert.equal(c.early, null);
      assert.equal(start.total, i.split!.kept);
      let pieces = 0;
      for (const e of [start, middle]) {
        const f = await packetList(c, "", e.offset, 100);
        assert.deepEqual(e.rows.map((x: any) => [x.num, x.len, Math.round(x.t * 1000)]), f.rows.map((x: any) => [x.num, x.len, Math.round(x.t * 1000)]));
        // Without the packets before it, a piece of a longer message is only TCP. Everything else has to be the same.
        const other = e.rows.map((x: any, n: number) => [x.num, x.src, f.rows[n].src, x.proto, f.rows[n].proto]).filter((x: any[]) => /^[\d.]+$/.test(x[1]) && (x[1] !== x[2] || (x[3] !== x[4] && x[3] !== "TCP" && !(x[3] === "TLS" && /^(TLS|TCP)/.test(x[4])))));
        assert.equal(other.length, 0, `differs: ${other.slice(0, 5).join(" | ")}`);
        pieces += e.rows.filter((x: any, n: number) => x.proto === "TCP" && f.rows[n].proto !== "TCP").length;
      }
      assert.ok(pieces <= 10, `${pieces} of 200 rows know less than the final list`);
      assert.equal(one.num, middle.rows[50].num); assert.ok(one.tree.length > 1 && one.bytes.length > 10);
    } finally { await sharkd.forget(""); c.close(); fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }
  });
  await check("bytes are found without decoding, and exactly those that Wireshark finds", async () => {
    let hits = 0;
    for (const file of ["03-program-download.pcapng", "07-phone-call.pcapng", "05-file-server-login.pcapng"].map((f) => path.join(FOLDER, f))) for (const f of ['frame contains "Kestrel"', "frame contains 4d:5a:90", "frame contains 4d:", 'frame matches "sip/2\\\\.0"', 'frame matches "KESTREL"', 'frame contains "a\\"b"', 'frame contains "227 Entering"']) {
      const what = byteSearch(f); assert.ok(what, f);
      const own = (await searchParts([{ key: "x", file, size: 1 }], what, 1)).get("x")!, engine = await filterPart(file, f); assert.equal(engine.error, "", f); assert.deepEqual(own, engine.rows, `${path.basename(file)}: ${f}`); hits += own.length;
    }
    assert.ok(hits > 100); for (const f of ['frame matches "a.c"', 'frame contains "a\\n"', "tcp contains 41:", 'frame matches "a|b"']) assert.equal(byteSearch(f), null, f);
  });
  await check("a packet that sends the decoder into a loop is skipped alone, and keeps its bytes", async () => {
    const id = `stuck-${process.pid}`, home = path.join(DATA, "cases", id), file = path.join(ROOT, "..", "test", "captures", "ncp_robust.pcap.gz"), was = { ...STALL };
    Object.assign(STALL, { first: 4000, again: 4000 });
    const c = await Case.open(id, { id, name: id, summary: "", question: "", created: new Date().toISOString(), quick: true });
    try {
      const i = c.expect({ title: "x", file: "x.gz", collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } });
      await c.receiveFile(i, file, "intake"); await c.settled();
      const bad = await c.facts.rows<{ num: number; caplen: number }>("SELECT num, caplen FROM packets WHERE NOT decoded ORDER BY num"), n = i.split!.kept;
      assert.equal(i.status, "ready", i.error);
      assert.ok(bad.length >= 1 && bad.length < n / 4, `${bad.length} of ${n} packets are not decoded`);
      assert.ok(i.problems.some((p) => p.id === "stops" && p.text.includes(String(bad[0].num))));
      assert.equal(i.split!.undecoded, bad.length);
      const d = await packetDetail(c, "A", bad[0].num);
      const raw = Buffer.from(d.bytes, "base64"); assert.equal(raw.length, bad[0].caplen); assert.ok(raw.some((x) => x));
      const out = path.join(home, "all.pcapng"); let seen = 0;
      writeMixed(c, await refsFor(c, "true", 1000), out, true);
      readCapture(out, (p) => { seen++; if (seen === bad[0].num) assert.deepEqual(Buffer.from(p.data), raw); });
      assert.equal(seen, n);
      console.log(`        ${n} packets, not decoded: ${bad.map((x) => x.num).join(", ")}`);
    } finally { Object.assign(STALL, was); await sharkd.forget(""); c.close(); fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }
  });
  await check("a made capture has the packets asked for, in order, with addresses that differ", async () => {
    const f = await makeHuge(120_000), nets = new Set<number>();
    let last = 0n, n = 0;
    readCapture(f, (p) => { n++; assert.ok(p.ts >= last); last = p.ts; if (p.data.readUInt16BE(12) === 0x0800 && p.data[26] === 10) nets.add(p.data[27]); });
    assert.equal(n, 120_000); assert.deepEqual([...nets].sort(), [20, 21, 22]);
    fs.rmSync(f);
  });
}
