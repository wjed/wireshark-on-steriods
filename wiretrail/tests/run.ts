// All tests. SPDX-License-Identifier: GPL-2.0-or-later
//   node dist/tests.mjs unit              seconds
//   node dist/tests.mjs case              a small generated case, end to end (about 2 minutes)
//   node dist/tests.mjs blind [second]    a measurement: which attacks of which strength are missed (about 2 minutes)
//   node dist/tests.mjs heist             the museum case in its small edition, against what really happened (about 1 minute)
//   node dist/tests.mjs full [case]       the finished demo cases against their truth files
//   node dist/tests.mjs any 40/0           every 40th sample capture through every screen
//   node dist/tests.mjs volume <file>      one huge capture: how long everything takes
//   node dist/tests.mjs samples             each sample shows what its description promises
//   node dist/tests.mjs native <case> C,D  the rebuilt parts of Wireshark's window against tshark
//   node dist/tests.mjs transform <case>   Zeek and the pipeline on a finished case
//   node dist/tests.mjs split [1/4]       split against unsplit on Wireshark's own sample captures
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DATA, ROOT } from "../server/src/config.ts";
import { sharkd, stopEngines } from "../server/src/engine.ts";
import { anyFileTests } from "./anyfile.ts";
import { volumeTest } from "./volume.ts";
import { caseTests, serviceTests } from "./case.ts";
import { Case } from "../server/src/case.ts";
import { blindTest } from "./blind.ts";
import { flowTests } from "./flow.ts";
import { heistTests } from "./heist.ts";
import { leadTests } from "./leads.ts";
import { nativeTests } from "./native.ts";
import { tally } from "./check.ts";
import { mergeTests } from "./merge.ts";
import { look } from "./look.ts";
import { sampleTests } from "./samples.ts";
import { splitTest } from "./split.ts";
import { transformTests } from "./transform.ts";
import { unitTests } from "./unit.ts";

os.setPriority(os.constants.priority.PRIORITY_BELOW_NORMAL);
const [what = "unit", arg = "1/1"] = process.argv.slice(2);
if (what === "unit") { await unitTests(); await flowTests(); }
else if (what === "case") {
  const folder = path.join(DATA, "demo", "test");
  if (!fs.existsSync(path.join(folder, "case.json"))) spawnSync(process.platform === "win32" ? "python" : "python3", [path.join(ROOT, "generator", "generate.py"), "--case", "copper-lantern", "--scale", "0.02", "--out", folder], { stdio: "inherit" });
  spawnSync(process.execPath, ["--no-warnings", path.join(ROOT, "dist", "cli.mjs"), "demo", folder, "test-case"], { stdio: ["ignore", "ignore", "inherit"] });
  await caseTests("test-case", path.join(folder, "truth.json"), false);
  await sharkd.forget("");
  await serviceTests("test-case", path.join(folder, "truth.json"));
  await sharkd.forget("");
  fs.rmSync(path.join(DATA, "cases", "test-case"), { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
} else if (what === "any") { const [e = "40", f = "0"] = /^\d/.test(arg) ? arg.split("/") : []; await anyFileTests(+e, +f, /^\d/.test(arg) ? "" : arg); }
else if (what === "volume") await volumeTest(arg);
else if (what === "native") { const c = await Case.open(arg); await nativeTests(c, (process.argv[4] ?? "C").split(",")); await sharkd.forget(""); c.close(); }
else if (what === "samples") await sampleTests(arg === "1/1" ? "" : arg);
else if (what === "merge") await mergeTests();
else if (what === "blind") await blindTest(arg === "second" ? "second" : "");
else if (what === "look") await look(process.argv.slice(3));
else if (what === "leads") { const c = await Case.open(arg); await leadTests(c, JSON.parse(fs.readFileSync(path.join(DATA, "demo", arg, "truth.json"), "utf8"))); await sharkd.forget(""); c.close(); }
else if (what === "transform") { const c = await Case.open(arg); await transformTests(c); await sharkd.forget(""); c.close(); }
else if (what === "heist") {
  const folder = path.join(DATA, "demo", "heist-small");
  spawnSync(process.platform === "win32" ? "python" : "python3", [path.join(ROOT, "generator", "generate.py"), "--case", "amber-heron", "--scale", "0", "--out", folder], { stdio: ["ignore", "ignore", "inherit"] });
  spawnSync(process.execPath, ["--no-warnings", path.join(ROOT, "dist", "cli.mjs"), "demo", folder, "test-heist"], { stdio: ["ignore", "ignore", "inherit"] });
  await heistTests("test-heist", folder, true);
  await sharkd.forget("");
  fs.rmSync(path.join(DATA, "cases", "test-heist"), { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
} else if (what === "full" && (arg === "1/1" || arg === "amber-heron")) { await heistTests("amber-heron", path.join(DATA, "demo", "amber-heron"), false); if (arg === "1/1") for (const id of ["silent-harbor", "copper-lantern"]) await caseTests(id, path.join(DATA, "demo", id, "truth.json"), true); }
else if (what === "full") for (const id of ["silent-harbor", "copper-lantern"].filter((x) => arg === "1/1" || x === arg)) await caseTests(id, path.join(DATA, "demo", id, "truth.json"), true);
else if (what === "split") {
  const r = await splitTest(arg), known = JSON.parse(fs.readFileSync(path.join(ROOT, "tests", "split-known.json"), "utf8")).files;
  console.log(`${r.files} sample files. ${r.onePart} hold a single pair of hosts, ${r.notCapture} are not readable captures. ${r.compared} compared: ${r.same} the same, ${r.differ.length} different. ${r.packets - r.packetsDiffer} of ${r.packets} packets the same.`);
  for (const f of r.failed) console.log("  decoder crash, whole or split:", f.slice(0, 160));
  for (const d of r.differ) { const why = known[d.name] ?? (d.twoParts ? "only stream numbers: one conversation appears directly and inside a tunnel, so it is in two parts" : ""); if (why) { tally.ok++; console.log("  known  ", d.name, `(${d.packets} packets):`, why); } else { tally.bad++; console.log("  FAIL  ", d.name, d.packets, Object.entries(d.fields).map(([k, v]) => `${k}:${v}`).join(" "), "\n         ", d.example); } }
}
stopEngines();
console.log(`\n${tally.ok} passed, ${tally.bad} failed`);
process.exit(tally.bad ? 1 : 0);
