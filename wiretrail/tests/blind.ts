// What do the detectors miss? Opens every capture of generator/blind.py and compares. This is a measurement, not a pass or fail.
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA, ROOT } from "../server/src/config.ts";
import { inParallel, sharkd } from "../server/src/engine.ts";

export async function blindTest(set = "") {
  const dir = path.join(DATA, `blind${set}`);
  const g = spawnSync(process.platform === "win32" ? "python" : "python3", [path.join(ROOT, "generator", "blind.py"), dir, ...(set ? [set] : [])], { encoding: "utf8" });
  if (g.status) throw new Error(g.stderr);
  const list = JSON.parse(fs.readFileSync(path.join(dir, "blind.json"), "utf8")) as { file: string; kind: string; name: string; detector: string; expect: string; who: string }[], rows: string[][] = [], homes: string[] = [];
  await inParallel(list, 4, async (x) => {
    const id = `blind-${x.file.replace(/\W+/g, "-")}`, home = path.join(DATA, "cases", id);
    fs.rmSync(home, { recursive: true, force: true });
    const c = await Case.open(id, { id, name: id, summary: "", question: "", created: new Date().toISOString(), quick: true });
    try {
      const i = c.expect({ title: x.file, file: x.file, collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } });
      await c.receiveFile(i, path.join(dir, x.file), "intake"); await c.settled();
      const strong = c.analysis!.alerts.filter((a) => a.severity !== "low"), hit = strong.filter((a) => a.detector === x.detector && (a.who === x.who || !a.who)), other = strong.filter((a) => a.who !== x.who || !x.detector);
      rows.push([x.kind, x.name, x.expect, x.detector ? (hit.length ? hit[0].severity : c.analysis!.alerts.some((a) => a.detector === x.detector && a.who === x.who) ? "low" : "missed") : strong.length ? "FALSE ALARM" : "quiet", other.map((a) => a.title).join("; ")]);
    } finally { c.close(); homes.push(home); }
  });
  await sharkd.forget("");
  for (const h of homes) try { fs.rmSync(h, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 }); } catch { /* an engine still holds a file; the next run removes it */ }
  const order = list.map((x) => `${x.kind}/${x.name}`);
  rows.sort((a, b) => order.indexOf(`${a[0]}/${a[1]}`) - order.indexOf(`${b[0]}/${b[1]}`));
  for (const r of rows) console.log(`${r[3].padEnd(11)} ${r[2].padEnd(5)} ${r[0]}: ${r[1]}${r[4] ? `   ALSO: ${r[4]}` : ""}`);
  const say = (e: string) => { const l = rows.filter((r) => r[2] === e); return `${l.filter((r) => r[3] !== "missed" && r[3] !== "low").length} of ${l.length}`; };
  console.log(`\nfound: ${say("yes")} that a person would expect, ${say("hard")} hard ones. False alarms in ${rows.filter((r) => r[3] === "FALSE ALARM").length} of ${rows.filter((r) => !r[2]).length} ordinary offices.`);
}
