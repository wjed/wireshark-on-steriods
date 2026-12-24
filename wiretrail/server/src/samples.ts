// Sample captures: small ones that come with the app, and one of any size made from them.
// Everything in them is generated. Addresses and names come from the ranges reserved for examples.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import type { Case } from "./case.ts";
import { DATA, ROOT } from "./config.ts";
import { PcapngWriter, readCapture } from "./pcap.ts";
import { refsFor, writeMixed } from "./slices.ts";

export const FOLDER = path.join(ROOT, "samples");
export interface Sample { file: string; title: string; look: string; size: number }
export function samples(): Sample[] {
  try { return (JSON.parse(fs.readFileSync(path.join(FOLDER, "samples.json"), "utf8")).samples as Omit<Sample, "size">[]).filter((s) => fs.existsSync(path.join(FOLDER, s.file))).map((s) => ({ ...s, size: fs.statSync(path.join(FOLDER, s.file)).size })); } catch { return []; }
}

const at = (s: string) => `${BigInt(Date.parse(s + "Z")) * 1_000_000n}`;
/** How each sample is cut out of the finished demonstration case. */
const CUTS: { file: string; where: string; limit?: number; title: string; look: string }[] = [
  { file: "01-office-morning.pcapng", where: `item=1 AND ts >= ${at("2026-03-02T07:00:00")} AND ts < ${at("2026-03-02T11:00:00")}`, title: "Four hours in an office", look: "An ordinary network: 42 computers, web, mail, name lookups and an updater. Nothing bad is in it. Good for getting to know the app, and the base for the huge test capture." },
  { file: "02-check-ins.pcapng", where: `item=1 AND (src='10.20.10.31' OR dst='10.20.10.31') AND ts >= ${at("2026-03-02T13:50:00")} AND ts < ${at("2026-03-02T17:30:00")}`, title: "A computer that reports every five minutes", look: "Open the 3D tab: the ladder is the check-in. Then compare it with the updater, which does the same thing for an honest reason." },
  { file: "03-program-download.pcapng", where: `item=1 AND (src='10.20.10.31' OR dst='10.20.10.31') AND ts >= ${at("2026-03-02T13:41:00")} AND ts < ${at("2026-03-02T13:43:00")}`, title: "A program is downloaded", look: "File, Export Objects: the program and its hash. It is not a real program." },
  { file: "04-port-scan.pcapng", where: `item=1 AND (src='10.20.10.31' OR dst='10.20.10.31') AND ts >= ${at("2026-03-03T01:09:00")} AND ts < ${at("2026-03-03T01:15:00")}`, title: "One computer tries all doors", look: "Statistics, Conversations, then sort by packets. Or the Landscape in the 3D tab." },
  { file: "05-file-server-login.pcapng", where: `item=1 AND (src='10.20.10.31' OR dst='10.20.10.31') AND ts >= ${at("2026-03-03T01:15:00")} AND ts < ${at("2026-03-03T01:17:00")}`, limit: 2600, title: "Login to a file server, password readable", look: "Follow the FTP stream. The copy of the file that comes after it stops after the first packets, to keep this sample small." },
  { file: "06-hidden-in-dns.pcapng", where: `item=1 AND ((src='10.20.10.31' OR dst='10.20.10.31') OR (src IN ('10.20.10.130','10.20.10.134') OR dst IN ('10.20.10.130','10.20.10.134'))) AND ts >= ${at("2026-03-04T02:00:00")} AND ts < ${at("2026-03-04T02:40:00")} AND has_dns`, title: "Data hidden in name lookups", look: "Pipeline, \"Name lookups that look made up\". What is left at the end is the hidden channel." },
  { file: "07-phone-call.pcapng", where: `item=2 AND (sip_call_id IS NOT NULL OR has_sdp OR contains(frame_protocols,'rtp'))`, title: "An internet phone call", look: "Telephony, VoIP Calls, Play. The voices are computer-made." },
  { file: "08-encrypted-upload.pcapng", where: `item=1 AND (src='203.0.113.80' OR dst='203.0.113.80')`, limit: 3000, title: "The start of a large encrypted upload", look: "Statistics, TCP Stream Graphs. What was sent cannot be read, but how much and when can. It stops after the first packets." },
  { file: "09-shared-wifi.pcapng", where: `item=2 AND ts >= ${at("2026-03-05T10:00:00")} AND ts < ${at("2026-03-05T10:35:00")} AND flag=0`, title: "A shared office Wi-Fi", look: "Open it together with 02: File, Open, choose both. A computer with another hardware address turns up. Who and what, Same device? shows why it is the same one." },
];

/** Cuts the samples again. Needs the finished case "silent-harbor". */
export async function makeSamples(c: Case) {
  fs.mkdirSync(FOLDER, { recursive: true });
  const list: object[] = [];
  for (const s of CUTS) {
    const refs = await refsFor(c, s.where, s.limit ?? 1e9);
    if (!refs.length) throw new Error(`Nothing to cut for ${s.file}`);
    writeMixed(c, refs, path.join(FOLDER, s.file), false, "Generated sample traffic for testing. Addresses and names are reserved for examples.");
    console.log(s.file, refs.length, "packets", (fs.statSync(path.join(FOLDER, s.file)).size / 1e6).toFixed(1), "MB");
    list.push({ file: s.file, title: s.title, look: s.look });
  }
  fs.writeFileSync(path.join(FOLDER, "samples.json"), JSON.stringify({ about: "Generated traffic. No real network, person or company is in these files.", samples: list }, null, 1) + "\n");
}

/** A capture with as many packets as asked for: the office morning again and again, each time as another office, four hours later. */
export async function makeHuge(packets: number, onProgress: (done: number) => void = () => {}): Promise<string> {
  const base = path.join(FOLDER, "01-office-morning.pcapng"), dir = path.join(DATA, "test-captures"), out = path.join(dir, `huge-${(packets / 1e6).toFixed(packets % 1e6 ? 1 : 0)}-million-packets.pcapng`);
  if (!fs.existsSync(base)) throw Object.assign(new Error("The sample it is made from is not there."), { status: 404 });
  fs.mkdirSync(dir, { recursive: true });
  const list: { ts: bigint; data: Buffer; len: number; ip: number; l4: number }[] = [];
  readCapture(base, (p) => { const d = Buffer.from(p.data), v4 = d.length >= 34 && d.readUInt16BE(12) === 0x0800, head = v4 ? (d[14] & 15) * 4 : 0, l4 = v4 && 14 + head + 8 <= d.length ? (d[23] === 6 && 14 + head + 18 <= d.length ? 14 + head + 16 : d[23] === 17 ? 14 + head + 6 : 0) : 0; list.push({ ts: p.ts, data: d, len: p.length, ip: v4 ? 14 : d.length >= 42 && d.readUInt16BE(12) === 0x0806 ? -1 : 0, l4 }); });
  const bytes = list.reduce((a, p) => a + p.data.length + 32, 0), need = (bytes / list.length) * packets * 1.02, free = fs.statfsSync(dir), room = Number(free.bavail) * Number(free.bsize);
  if (need * 2.6 > room) throw Object.assign(new Error(`This would need about ${Math.ceil((need * 2.6) / 1e9)} GB with everything made from it, and only ${Math.floor(room / 1e9)} GB are free.`), { status: 400 });
  const w = new PcapngWriter(`${out}.part`, "Generated test traffic: one office morning repeated under other addresses."), iface = w.addInterface(1, "generated"), DAY4 = 4n * 3600n * 1_000_000_000n;
  // Ones' complement arithmetic: the checksum follows a changed word without reading the packet again.
  const patch = (sum: number, from: number, to: number) => { let s = (~sum & 0xffff) + (~from & 0xffff) + to; s = (s & 0xffff) + (s >>> 16); s = (s & 0xffff) + (s >>> 16); return ~s & 0xffff; };
  let done = 0;
  try {
    for (let k = 0; done < packets; k++) {
      const net = 20 + (k % 200), site = Math.floor(k / 200);
      for (const p of list) {
        if (done >= packets) break;
        const d = p.data;
        if (k) {
          for (const o of [0, 6]) if (d.readUIntBE(o, 5) === 0x00005e0053 || d[o] === 2) { d[o] = 2; d[o + 1] = net; d[o + 2] = site; }
          if (p.ip > 0) for (const o of [26, 30]) if (d[o] === 10) { const from = d.readUInt16BE(o); d[o + 1] = net; const to = d.readUInt16BE(o); if (from !== to) { d.writeUInt16BE(patch(d.readUInt16BE(24), from, to), 24); if (p.l4 && (d[23] === 6 || d.readUInt16BE(p.l4))) d.writeUInt16BE(patch(d.readUInt16BE(p.l4), from, to), p.l4); } }
          if (p.ip < 0) { for (const o of [28, 38]) if (d[o] === 10) d[o + 1] = net; for (const o of [22, 32]) if (d.readUIntBE(o, 5) === 0x00005e0053 || d[o] === 2) { d[o] = 2; d[o + 1] = net; d[o + 2] = site; } }
        }
        w.addPacket(iface, p.ts + BigInt(k) * DAY4, d, d.length, p.len);
        done++;
      }
      onProgress(done);
      await new Promise((r) => setImmediate(r));
    }
  } catch (e) { w.close(); fs.rmSync(`${out}.part`, { force: true }); throw e; }
  w.close();
  fs.renameSync(`${out}.part`, out);
  return out;
}
