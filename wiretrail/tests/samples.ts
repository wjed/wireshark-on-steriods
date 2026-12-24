// Each sample has to show what its description promises, opened alone and without any setting.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA } from "../server/src/config.ts";
import { sharkd } from "../server/src/engine.ts";
import { readCapture } from "../server/src/pcap.ts";
import { FOLDER, makeHuge, samples } from "../server/src/samples.ts";
import { check } from "./check.ts";

const has = (c: Case, detector: string) => c.analysis!.alerts.some((a) => a.detector === detector && a.severity !== "low");
const PROMISES: Record<string, (c: Case) => void> = {
  "01": (c) => { assert.ok(c.items[0].split!.kept > 40_000); assert.deepEqual(c.analysis!.alerts.filter((a) => a.severity !== "low").map((a) => a.title), [], "an ordinary morning must not alarm anybody"); },
  "02": (c) => assert.ok(has(c, "checkin")),
  "03": (c) => { assert.ok(has(c, "program")); assert.ok(c.analysis!.files.some((f) => f.program && f.sha256.length === 64)); },
  "04": (c) => assert.ok(has(c, "scan")),
  "05": (c) => assert.ok(has(c, "password") && c.analysis!.accounts.some((a) => a.clear)),
  "06": (c) => assert.ok(has(c, "dns")),
  "07": (c) => { const k = c.analysis!.calls[0]; assert.equal(Math.round(k.seconds), 41); assert.equal(k.streams, 2); assert.ok(k.audio && fs.statSync(path.join(c.dir, "derived", "objects", k.audio)).size > 1e6, c.analysis!.notes.join()); },
  "08": (c) => assert.ok(c.items[0].split!.kept === 3000),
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
export async function sampleTests() {
  const list = samples();
  await check("nine samples are there, each with a description", () => assert.ok(list.length === 9 && list.every((s) => s.title && s.look && s.size > 1000)));
  for (const s of list) await check(`sample ${s.file}`, () => open([path.join(FOLDER, s.file)], PROMISES[s.file.slice(0, 2)]));
  await check("samples 02 and 09 together: the same computer in two networks", () => open(["02-check-ins.pcapng", "09-shared-wifi.pcapng"].map((f) => path.join(FOLDER, f)), (c) => { const m = c.analysis!.matches.find((x) => x.a.item !== x.b.item && x.confidence !== "low"); assert.ok(m, "no match"); }));
  await check("a made capture has the packets asked for, in order, with addresses that differ", async () => {
    const f = await makeHuge(120_000), nets = new Set<number>();
    let last = 0n, n = 0;
    readCapture(f, (p) => { n++; assert.ok(p.ts >= last); last = p.ts; if (p.data.readUInt16BE(12) === 0x0800 && p.data[26] === 10) nets.add(p.data[27]); });
    assert.equal(n, 120_000); assert.deepEqual([...nets].sort(), [20, 21, 22]);
    fs.rmSync(f);
  });
}
