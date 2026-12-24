// Gives every packet of one part a fingerprint that stays the same on its way through a network.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import { parentPort, workerData } from "node:worker_threads";
import { fingerprint } from "./prints.ts";
import { readCapture } from "./pcap.ts";

for (const { file, part, out } of workerData as { file: string; part: number; out: string }[]) {
  const fd = fs.openSync(out, "w"); let lines: string[] = [], seq = 0;
  readCapture(file, (p) => { seq++; const f = fingerprint(p.iface.link, p.data, p.length); if (f) lines.push(`${part},${seq},${f.hi},${f.lo},${f.kind}\n`); if (lines.length >= 20_000) { fs.writeSync(fd, lines.join("")); lines = []; } });
  if (lines.length) fs.writeSync(fd, lines.join(""));
  fs.closeSync(fd);
}
parentPort!.postMessage("done");
