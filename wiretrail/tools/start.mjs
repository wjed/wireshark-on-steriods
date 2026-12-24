// Starts everything: builds what is missing, prepares the demonstration case once, opens the page.
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), ".."), data = path.resolve(process.env.WIRETRAIL_DATA ?? path.join(root, "..", "..", "wiretrail-data")), port = process.env.WIRETRAIL_PORT ?? 4780;
const node = (args, what) => { console.log(what); const r = spawnSync(process.execPath, ["--no-warnings", ...args], { cwd: root, stdio: "inherit" }); if (r.status) process.exit(r.status); };
if (await fetch(`http://127.0.0.1:${port}/`).then((r) => r.text()).then((t) => t.includes("wiretrail-key"), () => false)) {
  console.log("Wiretrail is already running. Opening it.");
  const edge = [process.env["ProgramFiles(x86)"], process.env.ProgramFiles].map((d) => path.join(d ?? "", "Microsoft", "Edge", "Application", "msedge.exe")).find((f) => fs.existsSync(f));
  if (edge) spawn(edge, [`--app=http://127.0.0.1:${port}/`], { detached: true, stdio: "ignore" }).unref(); else if (process.platform !== "win32") spawnSync(process.platform === "darwin" ? "open" : "xdg-open", [`http://127.0.0.1:${port}/`]); else spawnSync("cmd", ["/c", "start", "", `http://127.0.0.1:${port}/`]);
  process.exit(0);
}
if (!fs.existsSync(path.join(root, "node_modules"))) { console.log("First start: fetching the parts Wiretrail is built from. This is the only step that needs a network."); if (spawnSync("npm", ["ci"], { cwd: root, stdio: "inherit", shell: true }).status) process.exit(1); }
if (!fs.existsSync(path.join(root, "dist", "server.mjs")) || !fs.existsSync(path.join(root, "dist", "web", "index.html"))) node(["tools/build.mjs"], "Building the app.");
const demo = path.join(data, "demo", "amber-heron");
if (!fs.existsSync(path.join(demo, "truth.json"))) { console.log("First start: generating the demonstration evidence, about a minute."); if (spawnSync(process.platform === "win32" ? "python" : "python3", [path.join(root, "generator", "generate.py"), "--case", "amber-heron", "--out", demo], { stdio: "inherit" }).status) { console.error("The generator needs Python 3 with numpy and pillow, and openssl from Git for Windows."); process.exit(1); } }
if (!fs.existsSync(path.join(data, "cases", "amber-heron", "finished"))) node(["dist/cli.mjs", "demo"], "First start: working through the demonstration case, about two minutes.");
const server = spawn(process.execPath, ["--no-warnings", "dist/server.mjs", "--open"], { cwd: root, stdio: "inherit" });
server.on("exit", (code) => process.exit(code ?? 0));
for (const s of ["SIGINT", "SIGTERM", "SIGHUP"]) process.on(s, () => server.kill(s));
