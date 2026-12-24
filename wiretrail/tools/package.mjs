// Puts everything Wiretrail.exe needs into one folder and one zip file. Wireshark's command line decoder is
// taken from the Wireshark installed on this PC (or from WIRETRAIL_ENGINE), without the programs that record traffic. Zeek is included if WIRETRAIL_ZEEK or ../../zeek holds a build of it.
//   node tools/package.mjs <folder to put it in>
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { copyEngine } from "./engine.mjs";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), ".."), name = JSON.parse(fs.readFileSync(path.join(root, "brand", "brand.json"), "utf8")).name, version = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8")).version;
const base = path.resolve(process.argv[2] ?? path.join(root, "..", "..", "wiretrail-release")), out = path.join(base, name), zip = path.join(base, `${name}-${version}-windows-x64.zip`);
const need = (f, how) => { if (!fs.existsSync(path.join(root, f))) { console.error(`${f} is missing. ${how}`); process.exit(1); } };
need(`${name}.exe`, "Run: node tools/desktop.mjs"); need("dist/server.mjs", "Run: node tools/build.mjs"); need("dist/web/index.html", "Run: node tools/build.mjs");
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });
const copy = (from, to = from, filter = () => true) => fs.cpSync(path.isAbsolute(from) ? from : path.join(root, from), path.join(out, to), { recursive: true, filter });
for (const f of [`${name}.exe`, "README.md", "package.json", "brand", "policy", "docs", "samples", "zeek"]) copy(f);
fs.copyFileSync(path.join(root, "desktop", "wiretrail.ico"), path.join(out, "brand", "wiretrail.ico"));   // for shortcuts
for (const f of ["server.mjs", "split-worker.mjs", "flow-worker.mjs", "print-worker.mjs", "search-worker.mjs", "cli.mjs", "web"]) copy(`dist/${f}`);
for (const m of ["@duckdb/node-api", "@duckdb/node-bindings", "@duckdb/node-bindings-win32-x64", "detect-libc"]) copy(`node_modules/${m}`);
fs.mkdirSync(path.join(out, "runtime"));
fs.copyFileSync(process.execPath, path.join(out, "runtime", "node.exe"));

// The licenses of everything that is inside.
const lic = path.join(out, "licenses"), web = ["react", "react-dom", "scheduler", "driver.js", "echarts", "zrender", "graphology", "graphology-layout-forceatlas2", "graphology-utils", "three", "@fontsource/rajdhani", "@fontsource/ibm-plex-mono", "@fontsource-variable/inter"];
fs.mkdirSync(lic);
fs.copyFileSync(path.join(root, "..", "COPYING"), path.join(out, "COPYING"));
for (const m of [...web, "@duckdb/node-api", "@duckdb/node-bindings", "@duckdb/node-bindings-win32-x64", "detect-libc"]) {
  const dir = path.join(root, "node_modules", m);
  if (!fs.existsSync(dir)) continue;
  const p = JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8")), files = fs.readdirSync(dir).filter((f) => /^(licen[sc]es?|copying|notice)/i.test(f)).flatMap((f) => (fs.statSync(path.join(dir, f)).isDirectory() ? fs.readdirSync(path.join(dir, f)).map((g) => path.join(f, g)) : [f]));
  fs.writeFileSync(path.join(lic, `${m.replace(/[@/]/g, "_").replace(/^_/, "")}.txt`), `${p.name} ${p.version}\nLicense: ${p.license}\n${typeof p.repository === "string" ? p.repository : p.repository?.url ?? p.homepage ?? ""}\n\n${files.map((f) => fs.readFileSync(path.join(dir, f), "utf8")).join("\n\n")}`);
}
fs.writeFileSync(path.join(lic, "node.txt"), `Node.js ${process.version}\n\n${fs.readFileSync(path.join(root, "desktop", "node-LICENSE.txt"), "utf8")}`);
const kit = [process.env.WEBVIEW2_DIR, path.join(root, "desktop", "webview2")].find((d) => d && fs.existsSync(path.join(d, "LICENSE.txt")));
if (kit) fs.copyFileSync(path.join(kit, "LICENSE.txt"), path.join(lic, "webview2.txt"));
const zeek = [process.env.WIRETRAIL_ZEEK, path.join(root, "..", "..", "zeek")].find((d) => d && fs.existsSync(path.join(d, "bin", "zeek.exe"))), source = process.env.ZEEK_SOURCE;
if (zeek && source && fs.existsSync(path.join(source, "COPYING"))) {
  fs.mkdirSync(path.join(out, "zeek-engine", "bin"), { recursive: true });
  fs.copyFileSync(path.join(zeek, "bin", "zeek.exe"), path.join(out, "zeek-engine", "bin", "zeek.exe"));
  fs.cpSync(path.join(zeek, "share", "zeek"), path.join(out, "zeek-engine", "share", "zeek"), { recursive: true });
  for (const f of ["COPYING", "COPYING-3rdparty"]) if (fs.existsSync(path.join(source, f))) fs.copyFileSync(path.join(source, f), path.join(lic, `zeek-${f}.txt`));
} else console.log("Without Zeek. To include it, set WIRETRAIL_ZEEK to a build of it and ZEEK_SOURCE to its source, for the license.");

// The decoder. Its libraries need Microsoft's C++ runtime, which a PC without Wireshark may not have.
const engine = process.env.WIRETRAIL_ENGINE ?? "C:\\Program Files\\Wireshark", vs = "C:\\Program Files\\Microsoft Visual Studio\\2022";
const redist = process.env.VCREDIST_DIR ?? (fs.existsSync(vs) ? fs.readdirSync(vs).flatMap((e) => { const d = path.join(vs, e, "VC", "Redist", "MSVC"); return fs.existsSync(d) ? fs.readdirSync(d).map((v) => path.join(d, v, "x64", "Microsoft.VC143.CRT")) : []; }).find((d) => fs.existsSync(d)) : "");
const { missing } = copyEngine(engine, path.join(out, "engine"), redist);
if (missing.length) { console.error(`The C++ runtime is missing (${missing.join(", ")}). Set VCREDIST_DIR to its folder.`); process.exit(1); }
const engineVersion = /(\d+\.\d+\.\d+)/.exec(spawnSync(path.join(out, "engine", "tshark.exe"), ["-v"], { encoding: "utf8" }).stdout)[1];
fs.writeFileSync(path.join(lic, "wireshark.txt"), `The folder "engine" holds tshark, sharkd and editcap from Wireshark ${engineVersion}, unchanged, with the libraries they need.
Wireshark is free software under the GNU General Public License, version 2 or later. The text is in engine/COPYING.txt.
Copyright 1998-2025 Gerald Combs <gerald@wireshark.org> and contributors.

Source code: wireshark-${engineVersion}.tar.xz, offered at the same place as this program, and at
https://www.wireshark.org/download/src/all-versions/wireshark-${engineVersion}.tar.xz
The libraries, among them GLib, GnuTLS, Libgcrypt, Nettle and GMP, are the builds that the Wireshark project uses.
It offers them, with their sources, at https://dev-libs.wireshark.org/windows/packages/
The files vcruntime140.dll, vcruntime140_1.dll and msvcp140.dll are Microsoft's C++ runtime, redistributed unchanged.
`);
fs.writeFileSync(path.join(out, "Read me first.txt"), `${name} ${version}\r\n\r\n1. Unpack the whole folder.\r\n2. Double-click ${name}.exe. Windows may warn that it does not know the program, because it is not signed.\r\n3. Choose a sample, or drop a capture on the window.\r\n\r\nWhat you open is kept in %LOCALAPPDATA%\\Wiretrail. To keep it elsewhere, write a line WIRETRAIL_DATA=D:\\somewhere into a file settings.ini next to the program.\r\n\r\nDemonstration software. Not affiliated with or endorsed by any government agency, the Wireshark Foundation or the Zeek project.\r\nThe source is at https://github.com/wjed/wireshark-on-steriods, folder wiretrail, under the GNU General Public License, version 2 or later.\r\n`);

fs.rmSync(zip, { force: true });
const r = spawnSync(path.join(process.env.SystemRoot, "System32", "tar.exe"), ["-a", "-c", "-f", zip, "-C", base, name], { stdio: "inherit" });
if (r.status) process.exit(1);
console.log(`${zip}\n${(fs.statSync(zip).size / 1e6).toFixed(0)} MB, SHA-256 ${crypto.createHash("sha256").update(fs.readFileSync(zip)).digest("hex")}`);
