// Opens captures the way the program does and prints what Wiretrail says about them: for judging alerts on real traffic.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { Case } from "../server/src/case.ts";
import { DATA } from "../server/src/config.ts";
import { sharkd } from "../server/src/engine.ts";

export async function look(files: string[]) {
  const id = `look-${process.pid}`, home = path.join(DATA, "cases", id);
  const c = await Case.open(id, { id, name: id, summary: "", question: "", created: new Date().toISOString(), quick: true });
  try {
    for (const f of files) await c.receiveFile(c.expect({ title: path.basename(f), file: path.basename(f), collectedBy: "", where: "", how: "", authority: { type: "sample", reference: "", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } }), f, "intake");
    await c.settled();
    for (const i of c.items) console.log(i.letter, i.status, i.error, JSON.stringify(i.timings));
    const a = c.analysis!;
    console.log(`${a.alerts.length} alerts`);
    for (const x of a.alerts) console.log(`  ${x.severity.padEnd(8)} ${x.detector.padEnd(9)} ${x.title}\n           ${x.sentence}\n           ${x.proof.count} packets, ${x.why.join(" ")}`);
    console.log("accounts", a.accounts.map((x: any) => `${x.service} ${x.user} ${x.client} ${x.host} ${x.agent ?? ""}`));
    console.log("files", a.files.length, a.files.filter((x) => x.program).map((x) => x.name));
    console.log("calls", a.calls.map((x) => `${x.from}>${x.to}`), "notes", a.notes);
  } finally { await sharkd.forget(""); c.close(); fs.rmSync(home, { recursive: true, force: true, maxRetries: 20, retryDelay: 100 }); }
}
