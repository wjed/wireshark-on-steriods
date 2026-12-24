// Splits a capture by pair of hosts and applies the authority lock on the way.
// This is the only code, besides hashing, that ever reads an evidence file. Everything after it
// works on the parts it writes, so what it seals or strips cannot be reached from anywhere else.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";
import { PcapngWriter, readCapture, type RawPacket } from "./pcap.ts";

export interface SplitPolicy {
  /** Nanoseconds since 1970, in corrected time. Packets outside are sealed. */
  start: string; end: string;
  /** False: keep addressing only. */
  content: boolean;
  /** Hardware or network addresses the order covers. Empty: no restriction. */
  devices: string[];
  /** Hidden traffic opened with a written reason: pairs of network addresses, "a|b". */
  opened: string[];
  /** Review decided to open the packets outside the dates. */
  unsealed: boolean;
}

export interface SplitJob {
  source: string; outDir: string; parts: number;
  policy: SplitPolicy;
  /** Added to every time stamp: how far the collecting clock was behind. */
  clockOffsetNs: string; clockRate?: number; clockBaseNs?: string;
  /** A separate TLS key log that came with the item. */
  keylog?: string;
}

export interface PartInfo {
  file: string; packets: number; bytes: number;
  /** Bytes at the start of the part that every slice needs: section header and keys. */
  head: number; interfaces: { link: number; name: string }[];
}
export interface SplitResult {
  packets: number; kept: number; stripped: number; hidden: number;
  sealed: number; sealedBytes: number; sealedFirst: string; sealedLast: string; sealedBefore: number;
  first: string; last: string; bytes: number;
  parts: PartInfo[]; indexFile: string; /** The same index in fixed rows, for the list that shows while decoding still runs. */ earlyFile: string;
  truncated: boolean; problem: string; bytesLeft: number;
  /** Clock comparison against time servers seen in the capture. */
  clock: { samples: number; medianNs: string; packets: number[]; spreadNs: string } | null;
  linkTypes: number[]; secrets: number; hiddenPairs: [string, number][]; unsplit: boolean;
}

const NS = 1_000_000_000n;
const NTP_EPOCH = 2208988800n;
const SIP_START = /^(SIP\/2\.0 |[A-Z]{3,12} sips?:|[A-Z]{3,12} tel:)/;

/** Offsets and addresses found in one packet. */
interface Layers {
  net: number; transport: number; proto: number; headerEnd: number;
  /** 0 when the packet has no clear pair of hosts. */
  v: 0 | 4 | 6; sport: number; dport: number; fragment: boolean; inner: number;
}

export const L: Layers = { net: 0, transport: 0, proto: 0, headerEnd: 0, v: 0, sport: 0, dport: 0, fragment: false, inner: 0 };

/** Finds the headers. Returns false for a link type this splitter does not know. */
export function findLayers(link: number, d: Buffer): boolean {
  L.v = 0; L.transport = 0; L.proto = -1; L.sport = L.dport = 0; L.fragment = false; L.inner = 0;
  let o: number, type: number;
  const n = d.length;
  if (link === 1) {
    if (n < 14) { L.headerEnd = n; return true; }
    type = (d[12] << 8) | d[13]; o = 14;
    while ((type === 0x8100 || type === 0x88a8 || type === 0x9100) && n >= o + 4) { type = (d[o + 2] << 8) | d[o + 3]; o += 4; }
  } else if (link === 101 || link === 12 || link === 14 || link === 228 || link === 229) {
    o = 0; type = n && d[0] >> 4 === 6 ? 0x86dd : 0x0800;
  } else if (link === 113) {
    if (n < 16) { L.headerEnd = n; return true; }
    type = (d[14] << 8) | d[15]; o = 16;
  } else if (link === 276) {
    if (n < 20) { L.headerEnd = n; return true; }
    type = (d[0] << 8) | d[1]; o = 20;
  } else if (link === 0 || link === 108) {
    o = 4; type = n > 4 && d[4] >> 4 === 6 ? 0x86dd : 0x0800;
  } else {
    L.headerEnd = 0;
    return false;
  }
  L.net = o;
  L.headerEnd = Math.min(o, n);
  if (type === 0x0806) { L.headerEnd = Math.min(o + 28, n); return true; }
  if (type === 0x0800 && n >= o + 20 && d[o] >> 4 === 4) {
    const size = (d[o] & 15) * 4;
    if (size < 20 || n < o + size) return true;
    L.v = 4; L.proto = d[o + 9];
    L.transport = o + size;
    L.fragment = (((d[o + 6] & 0x3f) << 8) | d[o + 7]) !== 0;
    if (((d[o + 6] & 0x1f) << 8 | d[o + 7]) !== 0) { L.headerEnd = L.transport; L.proto = 256 + L.proto; return true; }
  } else if (type === 0x86dd && n >= o + 40 && d[o] >> 4 === 6) {
    L.v = 6;
    let next = d[o + 6], at = o + 40;
    for (let guard = 0; guard < 8; guard++) {
      if ((next === 0 || next === 43 || next === 60) && n >= at + 8) { const step = (d[at + 1] + 1) * 8; next = d[at]; at += step; }
      else if (next === 44 && n >= at + 8) {
        L.fragment = true;
        const later = ((d[at + 2] << 8 | d[at + 3]) & 0xfff8) !== 0;
        next = d[at]; at += 8;
        if (later) { L.proto = 256 + next; L.transport = L.headerEnd = Math.min(at, n); return true; }
      } else break;
    }
    if (at > n) { L.headerEnd = n; return true; }
    L.proto = next; L.transport = at;
  } else return true;
  const t = L.transport;
  L.headerEnd = t;
  if (L.proto === 6 && n >= t + 20) {
    L.sport = d[t] << 8 | d[t + 1]; L.dport = d[t + 2] << 8 | d[t + 3];
    L.headerEnd = Math.min(n, t + Math.max(20, (d[t + 12] >> 4) * 4));
  } else if ((L.proto === 17 || L.proto === 132) && n >= t + 8) {
    L.sport = d[t] << 8 | d[t + 1]; L.dport = d[t + 2] << 8 | d[t + 3];
    L.headerEnd = t + 8;
  } else if ((L.proto === 1 || L.proto === 58) && n >= t + 8) {
    L.headerEnd = t + 8;
    const kind = d[t];
    if (L.proto === 1 ? [3, 4, 5, 11, 12].includes(kind) : kind < 128) L.inner = t + 8;
  }
  return true;
}

function ip4Text(v: number) { return `${v >>> 24}.${(v >>> 16) & 255}.${(v >>> 8) & 255}.${v & 255}`; }
function ip6Text(d: Buffer, o: number) {
  const words: string[] = [];
  for (let i = 0; i < 8; i++) words.push((d[o + i * 2] << 8 | d[o + i * 2 + 1]).toString(16));
  let best = -1, size = 0;
  for (let i = 0; i < 8; i++) { let j = i; while (j < 8 && words[j] === "0") j++; if (j - i > size && j - i > 1) { best = i; size = j - i; } }
  return best < 0 ? words.join(":") : `${words.slice(0, best).join(":")}::${words.slice(best + size).join(":")}`;
}

/** Spreads pairs over parts: a new pair goes to the part with the least data so far. */
class Assigner {
  private v4 = new Map<number, Map<number, number>>();
  private v6 = new Map<string, number>();
  private busy = new Map<number, Map<number, number>>();   // packets seen for pairs that turn out large
  private apart = new Map<string, number>();
  constructor(private load: number[]) {}
  /** Part 0 is kept for traffic without a clear pair. */
  private lightest() {
    let best = 1;
    for (let i = 2; i < this.load.length; i++) if (this.load[i] < this.load[best]) best = i;
    return this.load.length > 1 ? best : 0;
  }
  pair4(a: number, b: number) {
    const lo = a < b ? a : b, hi = a < b ? b : a;
    let m = this.v4.get(lo);
    if (!m) this.v4.set(lo, (m = new Map()));
    let part = m.get(hi);
    if (part === undefined) m.set(hi, (part = this.lightest()));
    return part;
  }
  /**
   * One pair can carry most of a capture, a nightly backup for example, and would keep one core busy
   * while seven wait. Past HEAVY packets, each new connection to a port whose connections do not
   * depend on each other gets a part of its own choosing. Connections already open stay put.
   */
  heavy4(a: number, b: number, part: number, sport: number, dport: number, opening: boolean) {
    const lo = a < b ? a : b, hi = a < b ? b : a;
    let m = this.busy.get(lo);
    if (!m) this.busy.set(lo, (m = new Map()));
    const n = (m.get(hi) ?? 0) + 1;
    m.set(hi, n);
    if (n < HEAVY) return part;
    const server = Math.min(sport, dport);
    if (server !== 443 && server !== 80) return part;
    const key = a < b ? `${a}:${sport}-${b}:${dport}` : `${b}:${dport}-${a}:${sport}`;
    if (opening) { const p = this.lightest(); this.apart.set(key, p); return p; }
    return this.apart.get(key) ?? part;
  }
  pair6(a: string, b: string) {
    const key = a < b ? a + b : b + a;
    let part = this.v6.get(key);
    if (part === undefined) this.v6.set(key, (part = this.lightest()));
    return part;
  }
}

const HEAVY = 40_000;
const multicast4 = (ip: number) => ip >>> 28 === 14 || ip === 0xffffffff || ip === 0;

export function split(job: SplitJob, progress?: (packets: number, fraction: number) => void): SplitResult {
  const { policy } = job;
  const start = BigInt(policy.start), end = BigInt(policy.end), shift = BigInt(job.clockOffsetNs), rate = job.clockRate ?? 0, base = BigInt(job.clockBaseNs ?? 0);
  fs.mkdirSync(job.outDir, { recursive: true });
  const load: number[] = new Array(job.parts).fill(0);
  const assign = new Assigner(load);
  const writers: (PcapngWriter | null)[] = new Array(job.parts).fill(null);
  const counts: number[] = new Array(job.parts).fill(0);
  const heads: number[] = new Array(job.parts).fill(0);
  const ifaceList: { link: number; name: string }[][] = Array.from({ length: job.parts }, () => []);
  const ifaceMaps: number[][] = Array.from({ length: job.parts }, () => []);
  const secrets: [number, Buffer][] = [];
  if (job.keylog && policy.content) secrets.push([0x544c534b, fs.readFileSync(job.keylog)]);
  const macs = new Set<number>(), nets = new Set<string>();
  for (const raw of policy.devices) {
    const text = raw.trim().toLowerCase();
    if (/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/.test(text)) macs.add(parseInt(text.replace(/[:-]/g, ""), 16));
    else if (text) nets.add(text);
  }
  const limited = policy.devices.length > 0;
  const opened = new Set(policy.opened);
  const hiddenPairs = new Map<string, number>();
  const links = new Set<number>();
  const result: SplitResult = {
    packets: 0, kept: 0, stripped: 0, hidden: 0, sealed: 0, sealedBytes: 0, sealedFirst: "", sealedLast: "", sealedBefore: 0,
    first: "", last: "", bytes: 0, parts: [], indexFile: path.join(job.outDir, "index.csv"), earlyFile: path.join(job.outDir, "early.bin"), truncated: false, problem: "", bytesLeft: 0,
    clock: null, linkTypes: [], secrets: 0, hiddenPairs: [], unsplit: false,
  };
  const media = new Set<number>();          // addresses and ports that a call set up for its audio
  const clockDiffs: bigint[] = [], clockPackets: number[] = [];
  let first = 0n, last = 0n, sealedFirst = 0n, sealedLast = 0n;
  let known = true;
  const size = fs.statSync(job.source).size;
  let seen = 0;

  const index = fs.openSync(result.indexFile, "w");
  let lines: string[] = [];
  const early = fs.openSync(result.earlyFile, "w"), rows = Buffer.alloc(20_000 * EARLY_ROW);
  const flushIndex = () => { if (lines.length) { fs.writeSync(index, lines.join("")); fs.writeSync(early, rows, 0, lines.length * EARLY_ROW); } lines = []; };

  const writer = (part: number, p: RawPacket) => {
    let w = writers[part];
    if (!w) {
      w = writers[part] = new PcapngWriter(path.join(job.outDir, `part-${String(part).padStart(2, "0")}.pcapng`));
      for (const [type, data] of secrets) w.addSecrets(type, data);
      heads[part] = w.offset;
    }
    let i = ifaceMaps[part][p.ifaceIndex];
    if (i === undefined) ifaceList[part].push({ link: p.iface.link, name: p.iface.name });
    if (i === undefined) i = ifaceMaps[part][p.ifaceIndex] = w.addInterface(p.iface.link, p.iface.name);
    return [w, i] as const;
  };

  const each = (p: RawPacket) => {
    const d = p.data;
    const moved = p.ts + shift, ts = rate ? moved + BigInt(Math.round(rate * Number(moved - base))) : moved;
    result.packets++;
    seen += d.length + 32;
    if (progress && result.packets % 50_000 === 0) progress(result.packets, Math.min(1, seen / size));
    if (first === 0n || ts < first) first = ts;
    if (ts > last) last = ts;
    // 1. Outside the authorized dates: count it and go no further.
    if (!policy.unsealed && (ts < start || ts >= end)) {
      result.sealed++;
      result.sealedBytes += p.length;
      if (ts < start) result.sealedBefore++;
      if (sealedFirst === 0n || ts < sealedFirst) sealedFirst = ts;
      if (ts > sealedLast) sealedLast = ts;
      return;
    }
    links.add(p.iface.link);
    const readable = findLayers(p.iface.link, d);
    if (!readable) known = false;
    const net = L.net, v = L.v;
    const src = v === 4 ? d.readUInt32BE(net + 12) : 0, dst = v === 4 ? d.readUInt32BE(net + 16) : 0;

    // 2. Whose packet is it, and may its content be read?
    let strip = !policy.content;
    let flag = strip ? 1 : 0;
    if (limited) {
      let covered = false;
      if (macs.size && p.iface.link === 1 && d.length >= 12)
        covered = macs.has(d.readUIntBE(0, 6)) || macs.has(d.readUIntBE(6, 6));
      let a = "", b = "";
      if (!covered && v) {
        a = v === 4 ? ip4Text(src) : ip6Text(d, net + 8);
        b = v === 4 ? ip4Text(dst) : ip6Text(d, net + 24);
        covered = nets.has(a) || nets.has(b);
      }
      if (!covered) {
        const pair = a < b ? `${a}|${b}` : `${b}|${a}`;
        if (!v || !opened.has(pair)) {
          strip = true; flag = 2; result.hidden++;
          if (v) hiddenPairs.set(pair, (hiddenPairs.get(pair) ?? 0) + 1);
        }
      }
    }
    const caplen = strip ? Math.min(L.headerEnd, d.length) : d.length;
    if (strip) result.stripped++;

    // 3. Which part? Traffic without a clear pair stays together in part 0, in its order.
    let part = 0;
    const t = L.transport;
    if (!readable) {                         // a link type this splitter does not know: only these packets stay in part 0
      part = 0;
    } else if (v === 4) {
      const dhcp = L.proto === 17 && (L.sport === 67 || L.sport === 68 || L.dport === 67 || L.dport === 68);
      if (!multicast4(dst) && src !== 0 && !dhcp) {
        if (!strip && L.proto === 17 && d.length > t + 20) {
          const c = d[t + 8];
          if (c >= 65 && c <= 90 && SIP_START.test(d.toString("latin1", t + 8, t + 28))) { learnMedia(d.toString("latin1", t + 8), media); part = -1; }
        } else if (!strip && L.proto === 6 && (L.sport === 5060 || L.dport === 5060)) { learnMedia(d.toString("latin1", L.headerEnd), media); part = -1; }
        if (part === 0 && media.size && L.proto === 17 && (media.has(src * 65536 + L.sport) || media.has(dst * 65536 + L.dport))) part = -1;
        if (part === -1) part = 0;
        else if (L.inner && d.length >= L.inner + 20 && d[L.inner] >> 4 === 4)
          part = assign.pair4(d.readUInt32BE(L.inner + 12), d.readUInt32BE(L.inner + 16));   // an error report belongs to the traffic it is about
        else {
          part = assign.pair4(src, dst);
          if (L.proto === 6 && d.length > t + 13) part = assign.heavy4(src, dst, part, L.sport, L.dport, (d[t + 13] & 0x12) === 2);
        }
      }
    } else if (v === 6 && d[net + 24] !== 0xff) {
      const at = L.inner && d.length >= L.inner + 40 && d[L.inner] >> 4 === 6 ? L.inner : net;
      const sip = !strip && L.proto === 17 && d.length > t + 20 && SIP_START.test(d.toString("latin1", t + 8, t + 28));
      if (!sip) part = assign.pair6(d.toString("latin1", at + 8, at + 24), d.toString("latin1", at + 24, at + 40));
    }

    // 4. Does a time server in the capture disagree with the capture's own clock?
    if (!strip && L.proto === 17 && L.sport === 123 && d.length >= t + 56 && (d[t + 8] & 7) === 4 && d[t + 9] > 0 && d[t + 9] < 16 && clockDiffs.length < 500) {
      const sec = BigInt(d.readUInt32BE(t + 48)), frac = BigInt(d.readUInt32BE(t + 52));
      if (sec) { clockDiffs.push((sec - NTP_EPOCH) * NS + (frac * NS >> 32n) - ts); clockPackets.push(p.number); }
    }

    const [w, iface] = writer(part, p);
    const at = w.addPacket(iface, ts, d, caplen, p.length, strip ? null : p.options);
    load[part] += caplen + 200;             // a packet costs time even when it is small
    result.kept++;
    result.bytes += p.length;
    earlyRow(rows, lines.length * EARLY_ROW, p.number, part, flag, at, caplen, p.length, ts);
    lines.push(`${p.number},${part},${++counts[part]},${at},${caplen},${p.length},${ts},${flag}\n`);
    if (lines.length >= 20_000) flushIndex();
  };

  // Keys can come after the packets they open, so collect them first when content may be read.
  if (policy.content) for (const s of collectSecrets(job.source)) secrets.push(s);
  try {
    const read = readCapture(job.source, each);
    result.truncated = read.truncated;
    result.problem = read.problem;
    result.bytesLeft = read.bytesLeft;
  } finally {
    flushIndex();
    fs.closeSync(index);
    fs.closeSync(early);
    for (const w of writers) w?.close();
  }
  result.first = String(first);
  result.last = String(last);
  result.sealedFirst = sealedFirst ? String(sealedFirst) : "";
  result.sealedLast = sealedLast ? String(sealedLast) : "";
  result.secrets = secrets.length;
  result.linkTypes = [...links];
  result.unsplit = !known;
  result.hiddenPairs = [...hiddenPairs].sort((a, b) => b[1] - a[1]).slice(0, 500);
  result.parts = writers.map((w, i) => ({ file: `part-${String(i).padStart(2, "0")}.pcapng`, packets: counts[i], bytes: w?.offset ?? 0, head: heads[i], interfaces: ifaceList[i] }))
    .filter((p) => p.packets > 0);
  if (clockDiffs.length) {
    const sorted = [...clockDiffs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    result.clock = {
      samples: sorted.length, medianNs: String(sorted[sorted.length >> 1]),
      spreadNs: String(sorted[sorted.length - 1] - sorted[0]), packets: clockPackets.slice(0, 20),
    };
  }
  return result;
}

/** Each packet takes 32 bytes: number, part and flag, place in the part, stored length, full length, time. */
export const EARLY_ROW = 32;
function earlyRow(b: Buffer, at: number, num: number, part: number, flag: number, off: number, caplen: number, len: number, ts: bigint) {
  b.writeUInt32LE(num, at); b.writeUInt32LE(part * 16 + flag, at + 4); b.writeDoubleLE(off, at + 8);
  b.writeUInt32LE(caplen, at + 16); b.writeUInt32LE(len, at + 20); b.writeBigInt64LE(ts, at + 24);
}

/** Where a packet of one part lies, by its place in that part. */
export function placeOf(earlyFile: string, part: number, seq: number): { num: number; off: number; caplen: number } | null {
  const fd = fs.openSync(earlyFile, "r"), b = Buffer.alloc(EARLY_ROW * 32768);
  try {
    for (let at = 0, n = 0, got; (got = fs.readSync(fd, b, 0, b.length, at)) > 0; at += got)
      for (let o = 0; o + EARLY_ROW <= got; o += EARLY_ROW) if (b.readUInt32LE(o + 4) >> 4 === part && ++n === seq) return { num: b.readUInt32LE(o), off: b.readDoubleLE(o + 8), caplen: b.readUInt32LE(o + 16) };
    return null;
  } finally { fs.closeSync(fd); }
}

/** Packets that stop the decoder are zeros in the part. Their bytes are kept beside it, for the byte view and for exports. */
const besides = (part: string) => `${part}.blanked.json`;
export function blankPacket(part: string, place: { num: number; off: number; caplen: number }) {
  const fd = fs.openSync(part, "r+"), b = Buffer.alloc(place.caplen);
  try { fs.readSync(fd, b, 0, b.length, place.off + 28); const kept = blanked(part); kept[place.off] = b.toString("base64"); fs.writeFileSync(besides(part), JSON.stringify(kept)); fs.writeSync(fd, Buffer.alloc(b.length), 0, b.length, place.off + 28); } finally { fs.closeSync(fd); }
}
export function blanked(part: string): Record<string, string> { try { return JSON.parse(fs.readFileSync(besides(part), "utf8")); } catch { return {}; } }

/** Reads the call setup text and remembers where the audio will go. */
function learnMedia(text: string, media: Set<number>) {
  let session = 0;
  let current = 0;
  const ports: [number, number][] = [];
  for (const line of text.split("\n")) {
    const c = /^c=IN IP4 (\d+)\.(\d+)\.(\d+)\.(\d+)/.exec(line);
    if (c) {
      const ip = ((+c[1] << 24) | (+c[2] << 16) | (+c[3] << 8) | +c[4]) >>> 0;
      if (current) ports[ports.length - 1][0] = ip; else session = ip;
      continue;
    }
    const m = /^m=[A-Za-z0-9-]+ (\d+)/.exec(line);
    if (m) { current = +m[1]; ports.push([0, current]); }
  }
  for (const [ip, port] of ports) {
    const where = ip || session;
    if (where && port && port < 65535) { media.add(where * 65536 + port); media.add(where * 65536 + port + 1); }
  }
}

/** Decryption keys stored inside a pcapng file, found without looking at any packet. */
function collectSecrets(file: string): [number, Buffer][] {
  const out: [number, Buffer][] = [];
  const fd = fs.openSync(file, "r");
  try {
    const size = fs.fstatSync(fd).size;
    const window = Buffer.alloc(1 << 20);
    let at = 0, from = -1, have = 0, big = false;
    const view = (pos: number, n: number) => {
      if (from < 0 || pos < from || pos + n > from + have) { have = fs.readSync(fd, window, 0, window.length, pos); from = pos; }
      return have - (pos - from) >= n ? window.subarray(pos - from, pos - from + n) : null;
    };
    while (at + 12 <= size) {
      const h = view(at, 12);
      if (!h) break;
      const isHeader = h.readUInt32LE(0) === 0x0a0d0d0a;
      if (at === 0 && !isHeader) break;                 // not pcapng
      if (isHeader) big = h.readUInt32BE(8) === 0x1a2b3c4d;
      const type = big ? h.readUInt32BE(0) : h.readUInt32LE(0), len = big ? h.readUInt32BE(4) : h.readUInt32LE(4);
      if (len < 12 || len % 4) break;
      if (type === 0x0a && at + len <= size && len < 64 << 20) {
        const block = Buffer.alloc(len);
        fs.readSync(fd, block, 0, len, at);
        const n = big ? block.readUInt32BE(12) : block.readUInt32LE(12);
        if (16 + n <= len) out.push([big ? block.readUInt32BE(8) : block.readUInt32LE(8), Buffer.from(block.subarray(16, 16 + n))]);
      }
      at += len;
    }
  } finally { fs.closeSync(fd); }
  return out;
}
