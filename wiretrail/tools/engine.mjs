// Copies Wireshark's command line decoder, and only what it needs, out of an installed Wireshark.
// Not the programs that record traffic: Wiretrail opens files and never captures.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import path from "node:path";

const PROGRAMS = ["tshark.exe", "sharkd.exe", "editcap.exe"];
const DATA = ["COPYING.txt", "README.txt", "colorfilters", "dfilters", "cfilters", "wka", "ipmap.html", "pdml2html.xsl", "diameter", "dtds", "radius", "protobuf", "tpncp", "wimaxasncp", "snmp", "smi_modules", "tls", "generic", "profiles", "plugins"];
const RUNTIME = /^(vcruntime140(_1)?|msvcp140(_\w+)?)\.dll$/i;

/** The libraries a Windows program or library asks for, read from its import tables. */
export function imports(file) {
  const b = fs.readFileSync(file), pe = b.readUInt32LE(0x3c), opt = pe + 24, plus = b.readUInt16LE(opt) === 0x20b, dirs = opt + (plus ? 112 : 96), n = b.readUInt16LE(pe + 6), first = opt + b.readUInt16LE(pe + 20);
  const at = (rva) => { for (let i = 0; i < n; i++) { const s = first + i * 40, va = b.readUInt32LE(s + 12), size = Math.max(b.readUInt32LE(s + 8), b.readUInt32LE(s + 16)); if (rva >= va && rva < va + size) return rva - va + b.readUInt32LE(s + 20); } return -1; };
  const text = (o) => b.toString("latin1", o, b.indexOf(0, o)), out = [];
  for (const [dir, step, name] of [[1, 20, 12], [13, 32, 4]]) {
    const rva = b.readUInt32LE(dirs + dir * 8);
    if (!rva) continue;
    for (let o = at(rva); o > 0 && b.readUInt32LE(o + name); o += step) out.push(text(at(b.readUInt32LE(o + name))));
  }
  return out;
}

export function copyEngine(from, to, runtime) {
  fs.mkdirSync(to, { recursive: true });
  for (const d of DATA) if (fs.existsSync(path.join(from, d))) fs.cpSync(path.join(from, d), path.join(to, d), { recursive: true });
  const have = new Map(fs.readdirSync(from).map((f) => [f.toLowerCase(), f])), done = new Set(), missing = new Set();
  const dlls = (dir) => (fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true }).map(String).filter((f) => /\.dll$/i.test(f)).map((f) => path.join(dir, f)) : []);
  const queue = [...PROGRAMS.map((p) => path.join(from, p)), ...dlls(path.join(from, "plugins"))];
  while (queue.length) for (const lib of imports(queue.pop())) {
    const key = lib.toLowerCase();
    if (done.has(key)) continue;
    done.add(key);
    if (have.has(key)) { fs.copyFileSync(path.join(from, have.get(key)), path.join(to, have.get(key))); queue.push(path.join(from, have.get(key))); }
    else if (RUNTIME.test(key)) { const f = path.join(runtime ?? "", lib); if (runtime && fs.existsSync(f)) { fs.copyFileSync(f, path.join(to, lib)); queue.push(f); } else missing.add(lib); }
  }
  for (const p of PROGRAMS) fs.copyFileSync(path.join(from, p), path.join(to, p));
  return { missing: [...missing] };
}

if (process.argv[1]?.endsWith("engine.mjs")) { const [from, to, runtime] = process.argv.slice(2); fs.rmSync(to, { recursive: true, force: true }); console.log(copyEngine(from, to, runtime)); }
