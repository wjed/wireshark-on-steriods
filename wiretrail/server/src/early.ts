// Packets of a capture that is still being decoded. Once it is split, every packet has a known place, so any
// screenful can be cut out and decoded on its own long before the whole capture is ready.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { CaseError, type Case } from "./case.ts";
import { sharkd } from "./engine.ts";
import { notCaptured, writeMixed, type PacketRef } from "./slices.ts";
import { EARLY_ROW } from "./splitter.ts";

interface EarlyRef extends PacketRef { flag: number; len: number }
function read(c: Case, offset: number, limit: number): { total: number; refs: EarlyRef[] } {
  const e = c.early;
  if (!e) throw new CaseError("The capture is not being decoded right now.", 409);
  const fd = fs.openSync(e.file, "r");
  try {
    const total = Math.floor(fs.fstatSync(fd).size / EARLY_ROW), n = Math.max(0, Math.min(limit, total - offset)), b = Buffer.alloc(n * EARLY_ROW), refs: EarlyRef[] = [];
    fs.readSync(fd, b, 0, b.length, offset * EARLY_ROW);
    for (let o = 0; o < b.length; o += EARLY_ROW) { const pf = b.readUInt32LE(o + 4); refs.push({ item: e.item.id, num: b.readUInt32LE(o), part: pf >> 4, flag: pf & 15, off: b.readDoubleLE(o + 8), caplen: b.readUInt32LE(o + 16), len: b.readUInt32LE(o + 20), ts: String(b.readBigInt64LE(o + 24)) }); }
    return { total, refs };
  } finally { fs.closeSync(fd); }
}

function sliceOf(c: Case, refs: PacketRef[]): string {
  const dir = path.join(c.dir, "derived", "slices"), file = path.join(dir, `early-${c.early!.item.id}-${refs[0].num}-${refs.length}.pcapng`);
  fs.mkdirSync(dir, { recursive: true });
  if (!fs.existsSync(file)) { writeMixed(c, refs, file + ".tmp"); fs.renameSync(file + ".tmp", file); }
  return file;
}

/** A page of the list. What a packet means only because of a packet outside this page is not known yet. */
export async function earlyList(c: Case, offset: number, limit: number) {
  const { total, refs } = read(c, offset, limit), letter = c.early?.item.letter ?? "";
  if (!refs.length) return { total, offset, rows: [] };
  // Without a list of its own, the engine gives the columns of Wireshark's first start: number, time, source, destination, protocol, length, info.
  const file = sliceOf(c, refs), r: any[] = await sharkd.use(file, (s) => s.call("frames", {}, 60_000));
  return { total, offset, rows: refs.map((x, i) => ({ item: letter, num: x.num, t: Number(x.ts) / 1e6, len: x.len, src: r[i]?.c?.[2] ?? "", dst: r[i]?.c?.[3] ?? "", proto: (r[i]?.c?.[4] ?? "").replace(/^TLSv[\d.]+$/, "TLS")   /* the version is agreed on in the handshake, which may lie before this page */, info: x.flag ? notCaptured(r[i]?.c?.[6] ?? "") : r[i]?.c?.[6] ?? "", bg: r[i]?.bg ?? "", fg: r[i]?.fg ?? "" })) };
}

/** One packet, decoded with the packets around it. */
export async function earlyDetail(c: Case, index: number) {
  const from = Math.max(0, index - 200), { refs } = read(c, from, index - from + 1), p = refs[index - from];
  if (!p) throw new CaseError("There is no such packet.", 404);
  const d = await sharkd.use(sliceOf(c, refs), (s) => s.call("frame", { frame: index - from + 1, proto: true, bytes: true }, 60_000));
  return { num: p.num, item: c.early?.item.letter ?? "", tree: d.tree, bytes: d.bytes ?? "", sources: d.ds ?? [] };
}
