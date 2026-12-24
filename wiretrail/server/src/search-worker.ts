// Looks for bytes in whole packets, for "frame contains" and "frame matches" with plain text. The engine would decode
// every packet for that. Nothing has to be decoded to find bytes.
// SPDX-License-Identifier: GPL-2.0-or-later
import { parentPort, workerData } from "node:worker_threads";
import { readCapture } from "./pcap.ts";

const { files, needle, nocase } = workerData as { files: { key: string; file: string }[]; needle: Uint8Array; nocase: boolean };
const want = Buffer.from(needle), low = want.toString("latin1").toLowerCase();
for (const f of files) {
  const rows: number[] = []; let seq = 0;
  readCapture(f.file, (p) => { seq++; if (nocase ? p.data.toString("latin1").toLowerCase().includes(low) : p.data.includes(want)) rows.push(seq); });
  parentPort!.postMessage({ key: f.key, rows });
}
