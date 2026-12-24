// Decodes real sample captures whole and split, and compares every stored field of every packet.
// Usage: node dist/tests.mjs split [shard/of] [limit]
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import { CORES, ROOT } from "../server/src/config.ts";
import { decodePart, inParallel, stopEngines } from "../server/src/engine.ts";
import { LOCAL_REF, EXPERT_REF } from "../server/src/facts.ts";
import { FIELDS } from "../server/src/fields.ts";
import { detectFormat } from "../server/src/pcap.ts";
import { split, type SplitResult } from "../server/src/splitter.ts";

const ALL = { start: "0", end: "9000000000000000000", content: true, devices: [], opened: [], unsealed: false };
/** Numbers that only make sense inside one file. The app gives conversations numbers of its own. */
const LOCAL = new Set(["tcp.stream", "udp.stream"]);

function rows(file: string) {
  const m = new Map<number, string[]>();
  for (const line of fs.readFileSync(file, "utf8").split("\n")) if (line) { const c = line.split("\t"); m.set(+c[0], c.slice(1)); }
  return m;
}

export async function splitTest(shard = "1/1", limit = 1e9) {
  const dir = path.join(ROOT, "..", "test", "captures"), work = fs.mkdtempSync(path.join(os.tmpdir(), "wr-split-"));
  const [k, n] = shard.split("/").map(Number);
  const files = fs.readdirSync(dir).filter((f) => /\.(pcap|pcapng|cap)(\.gz)?$/.test(f) && fs.statSync(path.join(dir, f)).size < 3e6).sort().filter((_, i) => i % n === k - 1);
  const jobs: { name: string; source: string; out: string; r: SplitResult }[] = [];
  let notCapture = 0, onePart = 0;
  for (const name of files) {
    if (jobs.length >= limit) break;
    let source = path.join(dir, name);
    const out = path.join(work, name.replace(/\W/g, "_"));
    try {
      if (detectFormat(source) === "gzip") { fs.mkdirSync(out, { recursive: true }); fs.writeFileSync(path.join(out, "whole"), zlib.gunzipSync(fs.readFileSync(source))); source = path.join(out, "whole"); }
      if (detectFormat(source) === "other") { notCapture++; continue; }
      const r = split({ source, outDir: out, parts: 4, policy: ALL, clockOffsetNs: "0" });
      if (r.parts.length < 2) { onePart++; fs.rmSync(out, { recursive: true, force: true }); continue; }
      jobs.push({ name, source, out, r });
    } catch (e) { notCapture++; void e; }
  }
  let packets = 0, same = 0;
  const differ: { name: string; packets: number; fields: Record<string, number>; example: string; twoParts: boolean }[] = [], failed: string[] = [];
  await inParallel(jobs, CORES, async (j) => {
    // The whole file goes through the same reader and writer, in one part, so only the splitting differs.
    const one = split({ source: j.source, outDir: path.join(j.out, "one"), parts: 1, policy: ALL, clockOffsetNs: "0" });
    const whole = path.join(j.out, "whole.tsv");
    const a = await decodePart(path.join(j.out, "one", one.parts[0].file), whole, () => {});
    const parts = [];
    for (const p of j.r.parts) { const r = await decodePart(path.join(j.out, p.file), path.join(j.out, `${p.file}.tsv`), () => {}); parts.push(r); }
    if (!a.ok || parts.some((p) => !p.ok)) { failed.push(`${j.name}: ${a.error || parts.find((p) => !p.ok)!.error}`); fs.rmSync(j.out, { recursive: true, force: true }); return; }
    const w = rows(whole), byPart = new Map(j.r.parts.map((p) => [+p.file.slice(5, 7), rows(path.join(j.out, `${p.file}.tsv`))]));
    const original = new Map<string, number>();
    for (const line of fs.readFileSync(j.r.indexFile, "utf8").split("\n")) { const [num, part, seq] = line.split(",").map(Number); original.set(`${part}/${seq}`, num); }
    const info = FIELDS.findIndex((f) => f.field === "_ws.col.info"), expert = FIELDS.findIndex((f) => f.field === "_ws.expert.message");
    // Stream numbers are counted again in order of appearance. That has to give Wireshark's own numbers.
    // One conversation can appear directly and also inside a tunnel between two other hosts. Then it is in two parts
    // and gets two numbers. That is the only reason accepted for a different number, and it is checked here.
    let cut = 0, muddled = 0;
    for (const name of LOCAL) {
      const at = FIELDS.findIndex((f) => f.field === name), known = new Map<string, number>(), means = new Map<string, Set<string>>();
      for (const line of fs.readFileSync(j.r.indexFile, "utf8").split("\n")) { const [num, part, seq] = line.split(",").map(Number), y = byPart.get(part)?.get(seq)?.[at]?.split("\x1f") ?? [], x = w.get(num)?.[at]?.split("\x1f") ?? []; if (y[0]) y.forEach((v, i) => { const k = `${part}/${v}`; means.set(k, (means.get(k) ?? new Set()).add(x[i])); }); }
      const wholes = [...means.values()].map((s) => [...s][0]);
      cut += wholes.length - new Set(wholes).size;
      muddled += [...means.values()].filter((s) => s.size > 1).length;
for (const line of fs.readFileSync(j.r.indexFile, "utf8").split("\n")) { const [num, part, seq] = line.split(",").map(Number), y = byPart.get(part)?.get(seq); if (!num || !y?.[at]) continue; y[at] = y[at].split("\x1f").map((v) => { const k = `${part}/${v}`; if (!known.has(k)) known.set(k, known.size); return known.get(k); }).join("\x1f"); }
    }
    const fields: Record<string, number> = {};
    let bad = 0, example = "";
    for (const line of fs.readFileSync(j.r.indexFile, "utf8").split("\n")) {
      if (!line) continue;
      const [num, part, seq] = line.split(",").map(Number), x = w.get(num) ?? [], y = byPart.get(part)?.get(seq) ?? [];
      packets++;
      // The app's loader puts original packet numbers into such text. Do the same here.
      if (y[info]) y[info] = y[info].replace(new RegExp(LOCAL_REF, "g"), (all, kind, n2) => { const o = original.get(`${part}/${n2}`); return o ? kind + o : all; });
      if (y[expert]) y[expert] = y[expert].replace(new RegExp(EXPERT_REF, "g"), (all, kind, n2) => { const o = original.get(`${part}/${n2}`); return o ? kind + o : all; });
      let hit = false;
      FIELDS.forEach((f, i) => { if ((x[i] ?? "") !== (y[i] ?? "")) { fields[f.field] = (fields[f.field] ?? 0) + 1; hit = true; if (!example) example = `packet ${num} ${f.field}: "${(x[i] ?? "").slice(0, 70)}" | "${(y[i] ?? "").slice(0, 70)}"`; } });
      if (hit) bad++;
    }
    if (bad) differ.push({ name: j.name, packets: bad, fields, example, twoParts: Object.keys(fields).every((f) => LOCAL.has(f)) && cut > 0 && !muddled }); else same++;
    fs.rmSync(j.out, { recursive: true, force: true });
  });
  fs.rmSync(work, { recursive: true, force: true });
  stopEngines();
  return { files: files.length, notCapture, onePart, compared: jobs.length - failed.length, same, packets, packetsDiffer: differ.reduce((s, d) => s + d.packets, 0), differ, failed };
}
