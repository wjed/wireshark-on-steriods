// Cuts the few packets a click needs out of the parts and hands them to a warm decoder.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Case, Item } from "./case.ts";
import { sharkd, SharkdError, udpPayloads } from "./engine.ts";
import { PcapngWriter } from "./pcap.ts";
import { blanked } from "./splitter.ts";

export interface PacketRef { item: number; num: number; part: number; off: number; ts: string; caplen: number }
export interface Slice { file: string; nums: number[]; whole: boolean; total: number }

/** The parts of an item, also while it is still being decoded. */
const partsOf = (c: Case, item: Item) => (c.early?.item === item ? c.early.parts : item.split!.parts);
const partName = (n: number) => `part-${String(n).padStart(2, "0")}.pcapng`;
const REF = "item, num, part::INTEGER part, off, ts::VARCHAR ts, caplen";

/** Copies packet blocks from one part, in time order, behind the part's own header and keys. */
export function cut(c: Case, item: Item, refs: PacketRef[], total: number): Slice {
  const dir = path.join(c.dir, "derived", "slices");
  fs.mkdirSync(dir, { recursive: true });
  const nums = refs.map((r) => r.num);
  const key = crypto.createHash("sha1").update(`${item.id}/${item.split!.packets}/${nums.length}/${nums.join()}`).digest("hex").slice(0, 20);
  const file = path.join(dir, `${key}.pcapng`);
  const slice = { file, nums, whole: refs.length === total, total };
  if (fs.existsSync(file)) return slice;
  const parts = new Set(refs.map((r) => r.part));
  if (parts.size > 1) {                       // a call can touch several parts
    writeMixed(c, refs, file);
    return slice;
  }
  const info = item.split!.parts.find((p) => p.file === partName(refs[0].part))!;
  const from = fs.openSync(path.join(c.partDir(item), info.file), "r");
  const to = fs.openSync(file + ".tmp", "w");
  try {
    const head = Buffer.alloc(info.head);
    fs.readSync(from, head, 0, info.head, 0);
    fs.writeSync(to, head);
    for (const i of info.interfaces) fs.writeSync(to, interfaceBlock(i.link, i.name));
    copyBlocks(from, refs, (b) => fs.writeSync(to, b));
  } finally { fs.closeSync(from); fs.closeSync(to); }
  fs.renameSync(file + ".tmp", file);
  return slice;
}

/** Reads packet blocks, joining neighbours into one read. */
function copyBlocks(fd: number, refs: PacketRef[], put: (b: Buffer, first: number) => void) {
  for (let i = 0; i < refs.length;) {
    const start = refs[i].off;
    let end = start, j = i;
    while (j < refs.length && refs[j].off >= start && refs[j].off - end < 4096 && end - start < 4 << 20) {
      end = refs[j].off + 32 + refs[j].caplen + 4096;
      j++;
    }
    const buf = Buffer.allocUnsafe(end - start);
    const got = fs.readSync(fd, buf, 0, buf.length, start);
    for (; i < j; i++) {
      const o = refs[i].off - start;
      let size = buf.readUInt32LE(o + 4);
      if (o + size > got) {                   // long comments: read this one alone
        const alone = Buffer.allocUnsafe(size);
        fs.readSync(fd, alone, 0, size, refs[i].off);
        put(alone, i);
        size = 0;
        continue;
      }
      put(buf.subarray(o, o + size), i);
    }
  }
}

function interfaceBlock(link: number, name: string) {
  const options = Buffer.concat([name ? PcapngWriter.option(2, Buffer.from(name)) : Buffer.alloc(0), PcapngWriter.option(9, Buffer.from([9])), Buffer.alloc(4)]);
  const b = Buffer.alloc(20 + options.length);
  b.writeUInt32LE(1, 0); b.writeUInt32LE(b.length, 4); b.writeUInt16LE(link, 8);
  options.copy(b, 16);
  b.writeUInt32LE(b.length, b.length - 4);
  return b;
}

function readSecrets(file: string, head: number): [number, Buffer][] {
  const b = Buffer.alloc(head), fd = fs.openSync(file, "r");
  fs.readSync(fd, b, 0, head, 0);
  fs.closeSync(fd);
  const out: [number, Buffer][] = [];
  for (let o = 0; o + 12 <= head;) {
    const type = b.readUInt32LE(o), size = b.readUInt32LE(o + 4);
    if (type === 0x0a) out.push([b.readUInt32LE(o + 8), b.subarray(o + 16, o + 16 + b.readUInt32LE(o + 12))]);
    o += size;
  }
  return out;
}

/** Writes packets from any items and parts into one file, in time order. With labels, each packet says where it came from. */
export function writeMixed(c: Case, refs: PacketRef[], file: string, labels = false, comment = "") {
  const w = new PcapngWriter(file, comment);
  const files = new Map<string, number>(), ifaces = new Map<string, number>();
  const secretsDone = new Set<number>(), originals = new Map<string, Record<string, string>>();
  try {
    for (const r of refs) {
      if (secretsDone.has(r.item)) continue;
      secretsDone.add(r.item);
      const item = c.items[r.item - 1], p = partsOf(c, item)[0];
      for (const [t, d] of readSecrets(path.join(c.partDir(item), p.file), p.head)) w.addSecrets(t, d);
    }
    let head = Buffer.alloc(65536 + 64);
    for (const r of refs) {
      const item = c.items[r.item - 1], key = `${r.item}/${r.part}`;
      let fd = files.get(key);
      if (fd === undefined) files.set(key, (fd = fs.openSync(path.join(c.partDir(item), partName(r.part)), "r")));
      const want = 32 + r.caplen + 4;
      if (head.length < want) head = Buffer.alloc(want * 2);
      fs.readSync(fd, head, 0, want, r.off);
      const from = head.readUInt32LE(8), ik = `${key}/${from}`;
      let iface = ifaces.get(ik);
      if (iface === undefined) {
        const i = partsOf(c, item).find((p) => p.file === partName(r.part))!.interfaces[from];
        ifaces.set(ik, (iface = w.addInterface(i.link, `item ${item.letter}: ${i.name}`)));
      }
      const note = labels ? Buffer.concat([PcapngWriter.option(1, Buffer.from(`${APP}: item ${item.letter}, packet ${r.num}`)), Buffer.alloc(4)]) : null;
      // An export holds what the evidence holds, also where the decoder had to be spared.
      if (labels && !originals.has(key)) originals.set(key, blanked(path.join(c.partDir(item), partName(r.part))));
      const original = originals.get(key)?.[r.off];
      w.addPacket(iface, BigInt(r.ts), original ? Buffer.from(original, "base64") : head.subarray(28, 28 + r.caplen), r.caplen, head.readUInt32LE(24), note);
    }
  } finally { w.close(); for (const fd of files.values()) fs.closeSync(fd); }
}

const WINDOW = { packets: 2500, bytes: 6e6, before: 300, after: 30, start: 40 };

interface PacketRow { item: number; num: number; conv: number; part: number; frame_protocols: string | null; decoded: boolean; ts: string; sport: number; dport: number; src: string; dst: string; flag: number; caplen: number; len: number; tcp_stream: number | null; udp_stream: number | null }

/** Other packets the decoder needs in order to understand this conversation. */
async function helpers(c: Case, p: PacketRow): Promise<string> {
  const protocols = `:${p.frame_protocols ?? ""}:`;
  if (protocols.includes(":rtp:") || protocols.includes(":rtcp:")) return `(item=${p.item} AND sip_call_id IS NOT NULL)`;
  if (protocols.includes(":ftp-data:")) return `(item=${p.item} AND part=${p.part} AND (sport=21 OR dport=21) AND ((src='${p.src}' AND dst='${p.dst}') OR (src='${p.dst}' AND dst='${p.src}')))`;
  return "false";
}

async function rowOf(c: Case, letter: string, num: number): Promise<PacketRow> {
  const item = c.item(letter);
  const row = await c.facts.one<PacketRow>(`SELECT item, num, conv, part::INTEGER part, frame_protocols, decoded, ts::VARCHAR ts, sport, dport, src, dst, flag::INTEGER flag, caplen, len, tcp_stream, udp_stream FROM packets WHERE id=${item.id}::BIGINT*4294967296+${num}`);
  if (!row) {
    if (item.split && num > 0 && num <= item.split.packets) throw Object.assign(new Error(`Packet ${num} of item ${letter} is sealed or was not kept. Only Review can decide about sealed packets.`), { status: 403 });
    throw Object.assign(new Error(`Item ${letter} has no packet ${num}.`), { status: 404 });
  }
  return row;
}

/** The packets around one packet: the whole conversation if it is small, its start and surroundings if not. */
async function sliceAround(c: Case, p: PacketRow, all = false): Promise<Slice> {
  const extra = await helpers(c, p);
  const size = await c.facts.one<{ n: number; b: number; pos: number }>(`SELECT count(*)::INTEGER n, sum(caplen)::BIGINT b, count(*) FILTER (num <= ${p.num})::INTEGER pos FROM packets WHERE item=${p.item} AND conv=${p.conv}`);
  let refs: PacketRef[];
  const one = `item=${p.item} AND conv=${p.conv}`;
  if (all ? size.n <= 120_000 : size.n <= WINDOW.packets && size.b <= WINDOW.bytes) {
    refs = await c.facts.rows(`SELECT ${REF} FROM packets WHERE (${one}) OR ${extra} ORDER BY num`);
  } else {
    const lo = Math.max(1, size.pos - WINDOW.before), hi = size.pos + WINDOW.after;
    refs = await c.facts.rows(`WITH s AS (SELECT ${REF}, row_number() OVER (ORDER BY num) r FROM packets WHERE ${one})
      SELECT * EXCLUDE (r) FROM s WHERE r <= ${WINDOW.start} OR r BETWEEN ${lo} AND ${hi}
      UNION SELECT ${REF} FROM packets WHERE ${extra} ORDER BY num`);
  }
  const slice = cut(c, c.items[p.item - 1], refs, refs.length);
  return { ...slice, whole: refs.length >= size.n, total: size.n };
}

export async function packetDetail(c: Case, letter: string, num: number, whole = false) {
  const start = performance.now();
  const p = await rowOf(c, letter, num);
  if (!p.decoded) return undecoded(c, p, letter, start);
  const slice = await sliceAround(c, p, whole);
  const frame = slice.nums.indexOf(num) + 1;
  const cutDone = performance.now();
  const ask = () => sharkd.use(slice.file, (s) => s.call("frame", { frame, proto: true, bytes: true, columns: true, color: true }));
  // An engine that crashed over an earlier request is replaced. The packet itself deserves a second try, unless it was the reason.
  const d = await ask().catch((e) => { if (e instanceof SharkdError && /stopped on this data/.test(e.message)) return ask(); throw e; });
  relabel(d.tree, frame, num, letter);
  renumber(d.tree, slice.nums);
  restate(d.tree, p, slice);
  const span = await c.facts.one(`SELECT (min(ts)/1000000.0)::DOUBLE t0, (max(ts)/1000000.0)::DOUBLE t1, arg_min(eth_src, ts) es, arg_min(eth_dst, ts) ed FROM packets WHERE conv=${p.conv}`);
  return {
    span, item: letter, num, conv: p.conv, stream: p.tcp_stream !== null ? { kind: "tcp", n: p.tcp_stream } : p.udp_stream !== null ? { kind: "udp", n: p.udp_stream } : null, flag: p.flag, authority: p.flag ? withheld(c, p) : "", decoded: p.decoded, ts: p.ts, len: p.len, caplen: p.caplen,
    tree: d.tree, bytes: d.bytes ?? "", sources: d.ds ?? [], follow: (d.fol ?? []).filter((f: string[]) => typeof f[1] === "string" && f[1]).map((f: string[]) => f[0]), color: d.bg ? { bg: d.bg, fg: d.fg } : null,
    slice: { packets: slice.nums.length, conversation: slice.total, whole: slice.whole }, ms: { cut: cutDone - start, decode: performance.now() - cutDone },
  };
}

/** A packet the decoder cannot take. Its bytes are shown as they are, and nobody asks the decoder again. */
async function undecoded(c: Case, p: PacketRow, letter: string, start: number) {
  const { off } = await c.facts.one<{ off: number }>(`SELECT off FROM packets WHERE item=${p.item} AND num=${p.num}`), file = path.join(c.partDir(c.items[p.item - 1]), partName(p.part)), t = Number(p.ts) / 1e6;
  let bytes = blanked(file)[off];
  if (!bytes) { const fd = fs.openSync(file, "r"), b = Buffer.alloc(p.caplen); try { fs.readSync(fd, b, 0, b.length, off + 28); } finally { fs.closeSync(fd); } bytes = b.toString("base64"); }
  return {
    span: { t0: t, t1: t, es: null, ed: null }, item: letter, num: p.num, conv: p.conv, stream: null, flag: p.flag, authority: p.flag ? withheld(c, p) : "", decoded: false, ts: p.ts, len: p.len, caplen: p.caplen,
    tree: [{ l: `Item ${letter}, packet ${p.num}: ${p.len} bytes on wire, ${p.caplen} bytes captured. Not decoded: Wireshark's decoder stops on this packet or stopped before it. These are its bytes.` }], bytes, sources: [], follow: [], color: null,
    slice: { packets: 1, conversation: 1, whole: true }, ms: { cut: performance.now() - start, decode: 0 },
  };
}

/** The slice counts packets from 1. Show the original number wherever the decoder shows its own. */
function relabel(tree: any[], frame: number, num: number, letter: string) {
  const top = tree?.[0];
  if (!top || top.fn !== "frame") return;
  top.l = `Item ${letter}, packet ${num}: ${String(top.l).replace(/^Frame \d+: (Packet, )?/, "")}`;
  for (const n of top.n ?? []) if (n.fn === "frame.number" && n.l === `Frame Number: ${frame}`) { n.l = `Frame Number: ${num} (packet ${frame} of the slice cut for this view)`; n.f = `frame.number == ${num}`; }
  top.n = (top.n ?? []).filter((n: any) => n.fn !== "frame.time" && n.fn !== "frame.time_relative" && n.fn !== "frame.time_delta" && n.fn !== "frame.time_delta_displayed");
}

/** Fields that point at another packet carry the slice's number. Show the original one instead. */
function renumber(nodes: any[], nums: number[]) {
  for (const n of nodes ?? []) {
    if (n.t === "framenum" && n.fnum && nums[n.fnum - 1]) {
      const own = String(n.fnum), at = String(n.l).lastIndexOf(own);
      if (at >= 0) n.l = `${n.l.slice(0, at)}${nums[n.fnum - 1]}${n.l.slice(at + own.length)}`;
      n.jump = nums[n.fnum - 1];
      delete n.f;
    }
    if (n.n) renumber(n.n, nums);
  }
}

/** Says who removed the content, and why. The evidence itself is complete. */
function withheld(c: Case, p: PacketRow) {
  const a = c.items[p.item - 1].authority;
  return `Content withheld by ${APP} under ${a.reference}: ${p.flag === 2 ? "the order does not cover these people" : "addressing only"}. The packet in the evidence has ${p.len.toLocaleString("en-US")} bytes; ${p.caplen} were kept.`;
}
/** The engine cannot know that Wiretrail removed bytes, so its remark has to be corrected. */
export const notCaptured = (text: string) => text.replace(/\[Packet size limited during capture: ([^\]]*?) truncated\]/g, `[$1: content withheld by ${APP}]`).replace(/\[Packet size limited during capture\]/g, `[Content withheld by ${APP}]`);

/** Corrects what the decoder can only judge from the slice in front of it. */
function restate(nodes: any[], p: PacketRow, slice: Slice) {
  for (const n of nodes ?? []) {
    if (n.fn === "tcp.stream" || n.fn === "udp.stream") { const s = n.fn === "tcp.stream" ? p.tcp_stream : p.udp_stream; if (s !== null) { n.l = String(n.l).replace(/\d+/, String(s)); n.f = `${n.fn} == ${s}`; } }
    else if (n.fn === "tcp.completeness" && !slice.whole) { n.l = `[Conversation completeness: not judged, ${slice.nums.length} of ${slice.total.toLocaleString("en-US")} packets were decoded for this view]`; delete n.f; delete n.n; }
    if (p.flag) n.l = notCaptured(String(n.l));
    if (n.n) restate(n.n, p, slice);
  }
}

export async function followStream(c: Case, letter: string, num: number, kind: string) {
  const p = await rowOf(c, letter, num);
  if (p.flag) throw Object.assign(new Error(withheld(c, p)), { status: 403 });
  const slice = await sliceAround(c, p, true);
  const frame = slice.nums.indexOf(num) + 1;
  const read = () => sharkd.use(slice.file, async (s) => {
    const d = await s.call("frame", { frame });
    const f = (d.fol ?? []).find((x: string[]) => x[0] === kind);
    if (!f) throw Object.assign(new Error(`This packet is not part of a ${kind} stream.`), { status: 400 });
    return s.call("follow", { follow: kind, filter: f[1] }, 60_000);
  });
  // sharkd 4.6.0 crashes on some phone calls. For streams over UDP a message is one packet, so its bytes can be read directly.
  const r = await read().catch(async (e) => { if (!(e instanceof SharkdError) || !["UDP", "SIP"].includes(kind) || p.udp_stream === null) throw e; const own = new Set(await c.facts.numbers(`SELECT num FROM packets WHERE item=${p.item} AND conv=${p.conv}`)); return { payloads: (await udpPayloads(slice.file, "udp")).filter(([n]) => own.has(slice.nums[n - 1])).map(([n, hex]) => ({ n, d: Buffer.from(hex, "hex").toString("base64") })) }; });
  {
    // The client is whoever opened the conversation, and a chunk belongs to whoever sent its packet. sharkd's own
    // labels cannot be used for this: it counts the bytes under the other side's name.
    const v = await c.facts.one<{ a: string; b: string; aport: number; bport: number }>(`SELECT a, b, aport, bport FROM convs WHERE conv=${p.conv}`);
    const sender = new Map((await c.facts.rows<{ num: number; src: string; sport: number }>(`SELECT num, src, sport FROM packets WHERE item=${p.item} AND conv=${p.conv}`)).map((x) => [x.num, `${x.src}:${x.sport}`]));
    const client = `${v.a}:${v.aport}`, limit = 2_000_000, bytes = [0, 0];
    let used = 0;
    const chunks: { num: number; server: boolean; data: string }[] = [];
    for (const x of r.payloads ?? []) {
      const n = slice.nums[x.n - 1], server = sender.get(n) !== client, size = Math.floor((x.d.length * 3) / 4) - (x.d.endsWith("==") ? 2 : x.d.endsWith("=") ? 1 : 0);
      bytes[server ? 1 : 0] += size;
      if (used > limit) continue;
      used += size;
      chunks.push({ num: n, server, data: x.d });
    }
    return { kind, client, server: `${v.b}:${v.bport}`, clientBytes: bytes[0], serverBytes: bytes[1], chunks, cut: used > limit, shown: used, whole: slice.whole, item: letter };
  }
}

export async function refsFor(c: Case, where: string, limit: number): Promise<PacketRef[]> {
  return c.facts.rows(`SELECT ${REF} FROM packets WHERE ${where} ORDER BY packets.ts, id LIMIT ${limit}`);
}
export { rowOf, REF };
