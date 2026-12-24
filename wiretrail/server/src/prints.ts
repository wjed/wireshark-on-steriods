// What makes two recorded packets the same one. Routers change the hardware addresses, the hop counter and the
// checksums, and address translation changes addresses and ports. None of that is used here.
// SPDX-License-Identifier: GPL-2.0-or-later
import { findLayers, L } from "./splitter.ts";

export interface Print { hi: number; lo: number; kind: number }
/** What the fingerprint was made from: TCP numbers, UDP content, ICMP, ARP, other. */
export const KIND = { tcp: 6, udp: 17, icmp: 1, arp: 2, other: 0 };

let h1 = 0, h2 = 0;
const mix = (v: number) => { h1 = Math.imul(h1 ^ v, 0x85ebca6b); h1 = (h1 << 13) | (h1 >>> 19); h2 = Math.imul(h2 ^ v, 0xc2b2ae35); h2 = (h2 << 17) | (h2 >>> 15); h1 = (h1 + h2) | 0; };
const bytes = (d: Buffer, from: number, to: number) => { let i = from; for (; i + 4 <= to; i += 4) mix(d.readInt32LE(i)); let rest = to - from; for (; i < to; i++) mix(d[i]); mix(rest); };

/** Null if nothing in the packet tells it from others like it. */
export function fingerprint(link: number, d: Buffer, length: number): Print | null {
  if (!findLayers(link, d)) return null;
  h1 = 0x9747b28c | 0; h2 = 0x1b873593;
  let kind = KIND.other;
  const n = L.net, t = L.transport, whole = d.length >= length;
  if (!L.v) {
    if (link !== 1 || d.length < n + 28 || d[n] !== 0 || d[n + 1] !== 1 || d[n + 2] !== 8) return null;
    kind = KIND.arp; mix(kind); bytes(d, n, n + 28);
  } else {
    // The length comes from the header, not from the frame: short frames are padded, and content may have been withheld.
    const end = L.v === 4 ? n + ((d[n + 2] << 8) | d[n + 3]) : n + 40 + ((d[n + 4] << 8) | d[n + 5]), stop = Math.min(d.length, end > t ? end : d.length);
    mix(L.v);
    if (L.proto === 6 && d.length >= t + 20) {
      kind = KIND.tcp; const head = (d[t + 12] >> 4) * 4;
      mix(kind); mix(d.readInt32BE(t + 4)); mix(d.readInt32BE(t + 8)); mix(d[t + 13] & 0x3f); mix((d[t + 14] << 8) | d[t + 15]); mix(Math.max(0, end - t - head));
    } else if (L.proto === 17 && d.length > t + 8 + 3 && whole) { kind = KIND.udp; mix(kind); bytes(d, t + 8, Math.min(stop, t + 8 + 512)); mix(stop - t); }
    else if ((L.proto === 1 || L.proto === 58) && d.length >= t + 8 && whole) { kind = KIND.icmp; mix(L.proto); mix((d[t] << 8) | d[t + 1]); mix((d[t + 6] << 8) | d[t + 7]); bytes(d, t + 8, Math.min(stop, t + 8 + 256)); }
    else if (L.proto > 0 && d.length >= t + 8 && whole) { mix(L.proto); bytes(d, t, Math.min(stop, t + 256)); }
    else return null;
  }
  mix(h2 >>> 7); mix(h1 >>> 5);
  return { hi: h1 >>> 0, lo: h2 >>> 0, kind };
}
