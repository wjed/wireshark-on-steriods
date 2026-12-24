// Puts everything the Mac version needs into Wiretrail.app and a zip file. Runs on a Mac, after tools/build.mjs.
//   node tools/package-mac.mjs <output folder> <Wireshark.app>
// Wireshark's command line decoder is taken unchanged out of its own Mac program, with the libraries it uses.
// SPDX-License-Identifier: GPL-2.0-or-later
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), ".."), read = (f) => JSON.parse(fs.readFileSync(path.join(root, f), "utf8"));
const name = read("brand/brand.json").name, version = read("package.json").version, arch = process.env.MAC_ARCH ?? process.arch, foreign = arch !== process.arch, [base = path.join(root, "..", "..", "out"), shark = "/Applications/Wireshark.app"] = process.argv.slice(2);
const bundle = path.join(base, `${name}.app`), contents = path.join(bundle, "Contents"), app = path.join(contents, "Resources", "app"), run = (c, ...a) => execFileSync(c, a, { stdio: ["ignore", "pipe", "inherit"], encoding: "utf8" });
if (process.platform !== "darwin") throw new Error("This runs on a Mac.");
fs.rmSync(bundle, { recursive: true, force: true });
fs.mkdirSync(path.join(contents, "MacOS"), { recursive: true }); fs.mkdirSync(app, { recursive: true });
const copy = (from, to) => { fs.mkdirSync(path.dirname(to), { recursive: true }); run("cp", "-R", from, to); };

for (const f of ["README.md", "package.json", "brand", "policy", "docs", "samples", "zeek"]) copy(path.join(root, f), path.join(app, f));
for (const f of ["server.mjs", "split-worker.mjs", "flow-worker.mjs", "print-worker.mjs", "search-worker.mjs", "cli.mjs", "web"]) copy(path.join(root, "dist", f), path.join(app, "dist", f));
const parts = ["@duckdb/node-api", "@duckdb/node-bindings", `@duckdb/node-bindings-darwin-${arch}`];
if (!fs.existsSync(path.join(root, "node_modules", parts[2]))) throw new Error(`${parts[2]} is missing. Install it first.`);
for (const m of [...parts, "detect-libc"]) if (fs.existsSync(path.join(root, "node_modules", m))) copy(path.join(root, "node_modules", m), path.join(app, "node_modules", m));
if (foreign) {                                    // the same Node.js for the other kind of Mac, checked against the list of its makers
  const v = process.version, file = `node-${v}-darwin-${arch}.tar.gz`, at = `https://nodejs.org/dist/${v}/`, tmp = fs.mkdtempSync(path.join(base, "node-")), tar = path.join(tmp, file);
  run("curl", "-fsSLo", tar, at + file);
  const want = run("curl", "-fsSL", `${at}SHASUMS256.txt`).split("\n").find((l) => l.endsWith(`  ${file}`)).split(" ")[0], got = run("shasum", "-a", "256", tar).split(" ")[0];
  if (want !== got) throw new Error("Node.js did not arrive as published.");
  run("tar", "-xzf", tar, "-C", tmp); copy(path.join(tmp, file.replace(".tar.gz", ""), "bin", "node"), path.join(app, "runtime", "node")); fs.rmSync(tmp, { recursive: true });
} else copy(fs.realpathSync(process.execPath), path.join(app, "runtime", "node"));

// The engine keeps the folder layout of Wireshark.app, because its programs look for their libraries from there.
const from = path.join(shark, "Contents"), engine = path.join(app, "engine"), programs = ["tshark", "sharkd", "editcap"];
for (const p of programs) copy(path.join(from, "MacOS", p), path.join(engine, "MacOS", p));
const linked = (f) => run("otool", "-L", f).split("\n").slice(1).map((l) => l.trim().split(" ")[0]).filter((l) => l.startsWith("@"));
const done = new Set(), queue = programs.map((p) => path.join(from, "MacOS", p)), plugins = path.join(from, "PlugIns");
const library = (l) => l.replace(/^@(rpath|executable_path\/\.\.\/Frameworks|loader_path(\/\.\.\/Frameworks)?)\//, "");
if (fs.existsSync(plugins)) {
  copy(plugins, path.join(engine, "PlugIns"));
  for (const f of fs.readdirSync(plugins, { recursive: true }).map(String).filter((x) => /\.(so|dylib)$/.test(x))) {
    // A plug-in for Wireshark's window needs the window's libraries. The decoder has no use for it.
    if (linked(path.join(plugins, f)).some((l) => /Qt/.test(l) || !fs.existsSync(path.join(from, "Frameworks", library(l))) && !fs.existsSync(path.join(path.dirname(path.join(plugins, f)), library(l))))) { fs.rmSync(path.join(engine, "PlugIns", f)); console.log("left out:", f); } else queue.push(path.join(plugins, f));
  }
}
while (queue.length) for (const l of linked(queue.pop())) {
  const file = library(l), source = path.join(from, "Frameworks", file);
  if (done.has(file)) continue;
  done.add(file);
  if (!fs.existsSync(source)) { console.warn("not in Frameworks:", l); continue; }
  copy(source, path.join(engine, "Frameworks", file)); queue.push(source);
}
const share = path.join(from, "Resources", "share"); if (fs.existsSync(share)) copy(share, path.join(engine, "Resources", "share"));

// Licenses of everything inside.
const lic = path.join(app, "licenses"); fs.mkdirSync(lic, { recursive: true });
fs.copyFileSync(path.join(root, "..", "COPYING"), path.join(lic, "GPL-2.0.txt"));
for (const m of [...parts, "react", "react-dom", "scheduler", "driver.js", "echarts", "zrender", "graphology", "graphology-layout-forceatlas2", "graphology-utils", "three", "@fontsource/rajdhani", "@fontsource/ibm-plex-mono", "@fontsource-variable/inter"]) {
  const dir = path.join(root, "node_modules", m); if (!fs.existsSync(dir)) continue;
  for (const f of fs.readdirSync(dir).filter((x) => /^(licen[sc]e|notice|copying)/i.test(x))) fs.cpSync(path.join(dir, f), path.join(lic, `${m.replace(/[@/]/g, "_")}-${f}`), { recursive: true });
}
fs.copyFileSync(path.join(root, "desktop", "node-LICENSE.txt"), path.join(lic, "node.txt"));
fs.writeFileSync(path.join(engine, "ABOUT.txt"), "Unchanged programs and libraries from the Mac version of Wireshark (https://www.wireshark.org), GPL-2.0-or-later.\nThe source of this version is attached to the release this program came from, and is at https://www.wireshark.org/download/src/all-versions/\n");

// The picture, from the same icon as on Windows.
const ico = fs.readFileSync(path.join(root, "desktop", "wiretrail.ico")), set = path.join(base, "icon.iconset"); fs.rmSync(set, { recursive: true, force: true }); fs.mkdirSync(set, { recursive: true });
let best = null; for (let i = 0; i < ico.readUInt16LE(4); i++) { const o = 6 + i * 16, w = ico[o] || 256; if (!best || w > best.w) best = { w, data: ico.subarray(ico.readUInt32LE(o + 12), ico.readUInt32LE(o + 12) + ico.readUInt32LE(o + 8)) }; }
fs.writeFileSync(path.join(base, "icon.png"), best.data);
for (const [n, f] of [[16, "16x16"], [32, "16x16@2x"], [32, "32x32"], [64, "32x32@2x"], [128, "128x128"], [256, "128x128@2x"], [256, "256x256"], [512, "256x256@2x"], [512, "512x512"]]) run("sips", "-z", String(n), String(n), path.join(base, "icon.png"), "--out", path.join(set, `icon_${f}.png`));
run("iconutil", "-c", "icns", set, "-o", path.join(contents, "Resources", "icon.icns"));
fs.rmSync(set, { recursive: true }); fs.rmSync(path.join(base, "icon.png"));

// The engine decides how old a Mac may be.
const oldest = run("plutil", "-extract", "LSMinimumSystemVersion", "raw", path.join(from, "Info.plist")).trim();
const types = ["pcap", "pcapng", "cap"].map((x) => `<string>${x}</string>`).join("");
fs.writeFileSync(path.join(contents, "Info.plist"), `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>${name}</string><key>CFBundleDisplayName</key><string>${name}</string><key>CFBundleExecutable</key><string>${name}</string>
<key>CFBundleIdentifier</key><string>io.github.wjed.wiretrail</string><key>CFBundlePackageType</key><string>APPL</string><key>CFBundleIconFile</key><string>icon</string>
<key>CFBundleShortVersionString</key><string>${version}</string><key>CFBundleVersion</key><string>${version}</string><key>LSMinimumSystemVersion</key><string>${oldest}</string>
<key>NSHighResolutionCapable</key><true/><key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
<key>NSAppTransportSecurity</key><dict><key>NSAllowsLocalNetworking</key><true/></dict>
<key>CFBundleDocumentTypes</key><array><dict><key>CFBundleTypeName</key><string>Packet capture</string><key>CFBundleTypeRole</key><string>Viewer</string><key>LSHandlerRank</key><string>Alternate</string><key>CFBundleTypeExtensions</key><array>${types}</array></dict></array>
</dict></plist>
`);
run("swiftc", "-O", "-swift-version", "5", "-target", `${arch === "arm64" ? "arm64" : "x86_64"}-apple-macos${Math.max(12, parseInt(oldest))}.0`, "-o", path.join(contents, "MacOS", name), path.join(root, "desktop", "mac", "main.swift"));
// Without a paid Apple account the program can only be signed for itself. New Macs do not start unsigned programs at all.
run("codesign", "--force", "--deep", "--sign", "-", bundle);
run("codesign", "--verify", "--deep", bundle);
const zip = path.join(base, `${name}-${version}-mac-${arch === "arm64" ? "apple-silicon" : "intel"}.zip`); fs.rmSync(zip, { force: true });
run("ditto", "-c", "-k", "--keepParent", bundle, zip);
console.log("needs macOS", oldest); console.log(zip, `${Math.round(fs.statSync(zip).size / 1e6)} MB`, run("shasum", "-a", "256", zip).split(" ")[0]);
