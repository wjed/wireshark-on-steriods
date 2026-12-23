// Command line: builds the finished demo case, or takes in a folder with a case.json.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Case } from "./case.ts";
import { DATA } from "./config.ts";
import { stopEngines } from "./engine.ts";

/** Runs a delivery folder through the same pipeline the app uses. */
export async function takeIn(folder: string, id: string, opts: { decide?: boolean; log?: (s: string) => void } = {}): Promise<Case> {
  const log = opts.log ?? console.log;
  const sheet = JSON.parse(fs.readFileSync(path.join(folder, "case.json"), "utf8"));
  fs.rmSync(path.join(DATA, "cases", id), { recursive: true, force: true });
  const c = await Case.open(id, { id, name: sheet.name, summary: sheet.summary, question: sheet.question, created: new Date().toISOString(), deliveryFolder: folder, demo: true });
  for (const i of sheet.items) c.expect(i);
  await Promise.all(c.items.map(async (i, n) => { await new Promise((r) => setTimeout(r, n * 30)); await c.receiveFile(i, path.join(folder, i.fileName), "intake"); }));
  await c.settled();
  for (const i of c.items) log(`${i.letter} ${i.status} ${i.error} ${JSON.stringify(i.timings)}`);
  if (opts.decide) {
    for (const i of c.items) if (i.problems.some((p) => p.kind === "clock" && p.state === "open")) c.applyClock(i.letter, "intake");
    await c.settled();
    for (const i of c.items) if (i.problems.some((p) => p.kind === "sealed" && p.state === "open")) c.decideSealed(i.letter, false, "The order does not cover these hours. No extension was requested.", "review");
  }
  return c;
}

if (process.env.WIREROOM_CORES) os.setPriority(os.constants.priority.PRIORITY_BELOW_NORMAL);
const [cmd, folder, id] = process.argv.slice(2);
if (cmd === "analyze") {              // only the analysis again, for work on the detectors
  const c = await Case.open(folder);
  await c.settled();
  await c.analyzeAll();
  show(c);
} else if (cmd === "take-in" || cmd === "demo") {
  const from = folder ?? path.join(DATA, "demo", "silent-harbor");
  const c = await takeIn(from, id ?? path.basename(from), { decide: true });
  show(c);
}
function show(c: Case): never {
  const a = c.analysis!;
  console.log("analysis seconds", JSON.stringify(a.seconds), a.notes);
  for (const x of a.alerts) console.log(x.severity.padEnd(8), x.rank.toFixed(0).padStart(4), x.item, x.detector.padEnd(9), x.sentence, `[${x.proof.count}]`);
  console.log("\nWHAT HAPPENED");
  for (const e of a.story) console.log(new Date(Number(BigInt(e.time) / 1000000n)).toISOString(), e.items.join(), e.title, "\n    ", e.text);
  console.log("\nMATCHES");
  for (const m of a.matches.slice(0, 8)) console.log(m.confidence, m.score, m.a.item, m.a.name, m.a.ip, "=", m.b.item, m.b.name, m.b.ip, m.for.map((s) => s.kind).join(", "), "|", m.against.map((s) => s.kind).join(", "));
  c.close();
  stopEngines();
  process.exit(0);
}
