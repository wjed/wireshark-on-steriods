// Builds the service, its workers and the page into dist/.
// SPDX-License-Identifier: GPL-2.0-or-later
import { build } from "esbuild";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const entries = { server: "server/src/main.ts", "split-worker": "server/src/split-worker.ts", "flow-worker": "server/src/flow-worker.ts", "print-worker": "server/src/print-worker.ts", "search-worker": "server/src/search-worker.ts", cli: "server/src/cli.ts", tests: "tests/run.ts" };
const points = Object.fromEntries(Object.entries(entries).filter(([, f]) => existsSync(path.join(root, f))));
await build({ absWorkingDir: root, entryPoints: points, outdir: "dist", outExtension: { ".js": ".mjs" }, bundle: true, platform: "node", format: "esm", target: "node22", packages: "external", define: { APP: JSON.stringify(JSON.parse(readFileSync(path.join(root, "brand", "brand.json"), "utf8")).name) }, sourcemap: true, logLevel: "warning" });
if (!process.argv.includes("--server")) {
  const vite = await import("vite");
  await vite.build({ root: path.join(root, "web"), logLevel: "warn" });
}
console.log("built");
