// Reading and writing capture files (pcap and pcapng), one block at a time.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";

export interface Interface { link: number; name: string; ticks: bigint; offset: bigint }

/** One packet. `data` points into a shared buffer: copy it if you keep it. */
export interface RawPacket {
  number: number;
  iface: Interface;
  ifaceIndex: number;
  ts: bigint;            // nanoseconds since 1970
  data: Buffer;
  length: number;        // original length on the wire
  options: Buffer | null;
}

export interface ReadResult { packets: number; truncated: boolean; problem: string; bytesLeft: number }

const NS = 1_000_000_000n;

/** Buffered forward reader. `need(n)` returns n bytes or null at the end of the file. */
class Reader {
  private buf = Buffer.allocUnsafe(8 << 20);
  private start = 0;
  private end = 0;
  private fd: number;
  position = 0;
  readonly size: number;
  constructor(path: string) {
    this.fd = fs.openSync(path, "r");
    this.size = fs.fstatSync(this.fd).size;
  }
  peek(n: number): Buffer | null {
    if (this.end - this.start < n) {
      if (n > this.buf.length) {
        const bigger = Buffer.allocUnsafe(n * 2);
        this.buf.copy(bigger, 0, this.start, this.end);
        this.buf = bigger;
      } else {
        this.buf.copyWithin(0, this.start, this.end);
      }
      this.end -= this.start;
      this.start = 0;
      while (this.end < this.buf.length) {
        const got = fs.readSync(this.fd, this.buf, this.end, this.buf.length - this.end, null);
        if (!got) break;
        this.end += got;
      }
      if (this.end < n) return null;
    }
    return this.buf.subarray(this.start, this.start + n);
  }
  skip(n: number) { this.start += n; this.position += n; }
  get left() { return this.size - this.position; }
  close() { fs.closeSync(this.fd); }
}

export type Format = "pcap" | "pcapng" | "gzip" | "other";

export function detectFormat(path: string): Format {
  const fd = fs.openSync(path, "r");
  const b = Buffer.alloc(4);
  const got = fs.readSync(fd, b, 0, 4, 0);
  fs.closeSync(fd);
  if (got < 4) return "other";
  const magic = b.readUInt32LE(0);
  if (magic === 0x0a0d0d0a) return "pcapng";
  if ([0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1].includes(magic)) return "pcap";
  if (b[0] === 0x1f && b[1] === 0x8b) return "gzip";
  return "other";
}

const MAX_BLOCK = 64 << 20;

/** Calls `each` for every packet and `secrets` for every block of decryption keys. */
export function readCapture(path: string, each: (p: RawPacket) => void, secrets?: (type: number, data: Buffer) => void): ReadResult {
  const reader = new Reader(path);
  const result: ReadResult = { packets: 0, truncated: false, problem: "", bytesLeft: 0 };
  try {
    if (detectFormat(path) === "pcapng") readPcapng(reader, result, each, secrets);
    else readPcap(reader, result, each);
    if (result.truncated) result.bytesLeft = reader.left;
  } finally {
    reader.close();
  }
  return result;
}

function readPcap(r: Reader, result: ReadResult, each: (p: RawPacket) => void) {
  const head = r.peek(24);
  if (!head) throw new Error("The file is too short to be a capture.");
  const magic = head.readUInt32LE(0);
  const big = magic === 0xd4c3b2a1 || magic === 0x4d3cb2a1;
  const nano = magic === 0xa1b23c4d || magic === 0x4d3cb2a1;
  const u32 = (b: Buffer, o: number) => (big ? b.readUInt32BE(o) : b.readUInt32LE(o));
  const iface: Interface = { link: u32(head, 20) & 0xffff, name: "", ticks: nano ? NS : 1_000_000n, offset: 0n };
  r.skip(24);
  const packet: RawPacket = { number: 0, iface, ifaceIndex: 0, ts: 0n, data: head, length: 0, options: null };
  while (r.left > 0) {
    const h = r.peek(16);
    if (!h) { result.truncated = true; result.problem = "The file ends in the middle of a packet header."; return; }
    const size = u32(h, 8);
    if (size > MAX_BLOCK) { result.truncated = true; result.problem = `Packet ${result.packets + 1} claims an impossible size.`; return; }
    const sec = u32(h, 0), frac = u32(h, 4), length = u32(h, 12);
    const all = r.peek(16 + size);
    if (!all) { result.truncated = true; result.problem = "The last packet is cut off."; return; }
    packet.number = ++result.packets;
    packet.ts = BigInt(sec) * NS + BigInt(nano ? frac : frac * 1000);
    packet.data = all.subarray(16);
    packet.length = length;
    each(packet);
    r.skip(16 + size);
  }
}

function readPcapng(r: Reader, result: ReadResult, each: (p: RawPacket) => void, secrets?: (type: number, data: Buffer) => void) {
  let big = false;
  let section: { iface: Interface; index: number }[] = [];
  let ifaceCount = 0;
  const packet: RawPacket = { number: 0, iface: null as never, ifaceIndex: 0, ts: 0n, data: Buffer.alloc(0), length: 0, options: null };
  const u16 = (b: Buffer, o: number) => (big ? b.readUInt16BE(o) : b.readUInt16LE(o));
  const u32 = (b: Buffer, o: number) => (big ? b.readUInt32BE(o) : b.readUInt32LE(o));
  const cut = (why: string) => { result.truncated = true; result.problem = why; };
  while (r.left > 0) {
    const h = r.peek(12);
    if (!h) return cut("The file ends in the middle of a block.");
    let type = h.readUInt32LE(0);
    if (type === 0x0a0d0d0a) big = h.readUInt32BE(8) === 0x1a2b3c4d;
    type = u32(h, 0);
    const size = u32(h, 4);
    if (size < 12 || size % 4 || size > MAX_BLOCK) return cut(`The file is damaged after packet ${result.packets}: a block has an impossible size.`);
    const b = r.peek(size);
    if (!b) return cut("The last packet is cut off.");
    if (type === 0x0a0d0d0a) {
      section = [];
    } else if (type === 1) {
      const iface: Interface = { link: u16(b, 8), name: "", ticks: 1_000_000n, offset: 0n };
      for (let o = 16; o + 4 <= size - 4;) {
        const code = u16(b, o), len = u16(b, o + 2);
        if (!code || o + 4 + len > size - 4) break;
        if (code === 2) iface.name = b.toString("utf8", o + 4, o + 4 + len);
        if (code === 9 && len) { const v = b[o + 4]; iface.ticks = v & 0x80 ? 1n << BigInt(v & 0x7f) : 10n ** BigInt(v); }
        if (code === 14 && len === 8) iface.offset = (big ? b.readBigInt64BE(o + 4) : b.readBigInt64LE(o + 4)) * NS;
        o += 4 + len + ((4 - (len % 4)) % 4);
      }
      section.push({ iface, index: ifaceCount++ });
    } else if (type === 6 || type === 2) {
      const which = section[type === 6 ? u32(b, 8) : u16(b, 8)];
      const caplen = u32(b, 20);
      if (!which || 28 + caplen > size - 4) return cut(`The file is damaged at packet ${result.packets + 1}.`);
      const ticks = BigInt(u32(b, 12)) * 4294967296n + BigInt(u32(b, 16));
      packet.number = ++result.packets;
      packet.iface = which.iface;
      packet.ifaceIndex = which.index;
      packet.ts = (which.iface.ticks === NS ? ticks : (ticks * NS) / which.iface.ticks) + which.iface.offset;
      packet.data = b.subarray(28, 28 + caplen);
      packet.length = u32(b, 24);
      const after = 28 + caplen + ((4 - (caplen % 4)) % 4);
      packet.options = !big && after < size - 4 ? b.subarray(after, size - 4) : null;
      each(packet);
    } else if (type === 3) {
      const which = section[0];
      if (!which) return cut(`The file is damaged at packet ${result.packets + 1}.`);
      packet.number = ++result.packets;
      packet.iface = which.iface;
      packet.ifaceIndex = which.index;
      packet.ts = 0n;
      packet.length = u32(b, 8);
      packet.data = b.subarray(12, 12 + Math.min(packet.length, size - 16));
      packet.options = null;
      each(packet);
    } else if (type === 0x0a && secrets) {
      const len = u32(b, 12);
      if (16 + len <= size - 4) secrets(u32(b, 8), Buffer.from(b.subarray(16, 16 + len)));
    }
    r.skip(size);
  }
}

/** Writes little-endian pcapng with nanosecond timestamps. */
export class PcapngWriter {
  private fd: number;
  private buf = Buffer.allocUnsafe(1 << 20);
  private used = 0;
  offset = 0;
  private interfaces = 0;

  constructor(path: string, comment = "") {
    this.fd = fs.openSync(path, "w");
    const options = comment ? PcapngWriter.option(1, Buffer.from(comment)) : Buffer.alloc(0);
    const body = Buffer.alloc(16);
    body.writeUInt32LE(0x1a2b3c4d, 0);
    body.writeUInt16LE(1, 4);
    body.writeBigInt64LE(-1n, 8);
    this.block(0x0a0d0d0a, [body, options, comment ? Buffer.alloc(4) : Buffer.alloc(0)]);
  }

  static option(code: number, data: Buffer) {
    const out = Buffer.alloc(4 + data.length + ((4 - (data.length % 4)) % 4));
    out.writeUInt16LE(code, 0);
    out.writeUInt16LE(data.length, 2);
    data.copy(out, 4);
    return out;
  }

  private reserve(n: number) {
    if (this.used + n > this.buf.length) {
      this.flush();
      if (n > this.buf.length) this.buf = Buffer.allocUnsafe(n * 2);
    }
  }

  private block(type: number, parts: Buffer[]) {
    const size = 12 + parts.reduce((a, p) => a + p.length, 0);
    this.reserve(size);
    this.buf.writeUInt32LE(type, this.used);
    this.buf.writeUInt32LE(size, this.used + 4);
    let o = this.used + 8;
    for (const p of parts) { p.copy(this.buf, o); o += p.length; }
    this.buf.writeUInt32LE(size, o);
    this.used += size;
    this.offset += size;
  }

  addInterface(link: number, name: string) {
    const head = Buffer.alloc(8);
    head.writeUInt16LE(link, 0);
    this.block(1, [head, name ? PcapngWriter.option(2, Buffer.from(name)) : Buffer.alloc(0),
      PcapngWriter.option(9, Buffer.from([9])), Buffer.alloc(4)]);
    return this.interfaces++;
  }

  addSecrets(type: number, data: Buffer) {
    const head = Buffer.alloc(8);
    head.writeUInt32LE(type, 0);
    head.writeUInt32LE(data.length, 4);
    this.block(0x0a, [head, data, Buffer.alloc((4 - (data.length % 4)) % 4)]);
  }

  /** Returns the position of the packet's block in the file. */
  addPacket(iface: number, ts: bigint, data: Buffer, caplen: number, length: number, options: Buffer | null = null) {
    const pad = (4 - (caplen % 4)) % 4;
    const extra = options ? options.length : 0;
    const size = 32 + caplen + pad + extra;
    this.reserve(size);
    const b = this.buf, o = this.used;
    b.writeUInt32LE(6, o);
    b.writeUInt32LE(size, o + 4);
    b.writeUInt32LE(iface, o + 8);
    b.writeUInt32LE(Number(ts >> 32n), o + 12);
    b.writeUInt32LE(Number(ts & 0xffffffffn), o + 16);
    b.writeUInt32LE(caplen, o + 20);
    b.writeUInt32LE(length, o + 24);
    data.copy(b, o + 28, 0, caplen);
    for (let i = 0; i < pad; i++) b[o + 28 + caplen + i] = 0;
    if (options) options.copy(b, o + 28 + caplen + pad);
    b.writeUInt32LE(size, o + size - 4);
    const at = this.offset;
    this.used += size;
    this.offset += size;
    return at;
  }

  flush() {
    let o = 0;
    while (o < this.used) o += fs.writeSync(this.fd, this.buf, o, this.used - o);
    this.used = 0;
  }

  close() { this.flush(); fs.closeSync(this.fd); }
}
