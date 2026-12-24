// Where things are, and what this PC has.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The wiretrail folder, both from source and from dist. */
export const ROOT = (() => {
  let dir = path.dirname(fileURLToPath(import.meta.url));
  while (!fs.existsSync(path.join(dir, "brand", "brand.json"))) {
    const up = path.dirname(dir);
    if (up === dir) throw new Error("The brand folder is missing.");
    dir = up;
  }
  return dir;
})();

/** Evidence and results live outside the source tree so they cannot be committed by mistake. */
export const DATA = path.resolve(process.env.WIRETRAIL_DATA ?? path.join(ROOT, "..", "..", "wiretrail-data"));
export const PORT = Number(process.env.WIRETRAIL_PORT ?? 4780);
/** Physical cores to use. WIRETRAIL_CORES lowers it when the PC is needed for other things. */
export const CORES = Number(process.env.WIRETRAIL_CORES) || Math.max(1, Math.min(16, Math.floor(os.cpus().length / (os.cpus().length > 8 ? 2 : 1))));

function findEngine() {
  const guesses = [process.env.WIRETRAIL_ENGINE, path.join(ROOT, "engine"), path.join(ROOT, "engine", "MacOS"), "C:\\Program Files\\Wireshark", "/Applications/Wireshark.app/Contents/MacOS", "/usr/bin", "/usr/local/bin", "/opt/homebrew/bin"];
  const exe = process.platform === "win32" ? "tshark.exe" : "tshark";
  for (const g of guesses) if (g && fs.existsSync(path.join(g, exe))) return g;
  return "";
}
export const ENGINE = findEngine();
const ext = process.platform === "win32" ? ".exe" : "";
export const tool = (name: string) => path.join(ENGINE, name + ext);

/** Wireshark's own window, if it is installed. The engine that comes with the program does not include it. */
export const WIRESHARK = [path.join(ENGINE, `Wireshark${ext}`), "C:\\Program Files\\Wireshark\\Wireshark.exe", "/Applications/Wireshark.app/Contents/MacOS/Wireshark", "/usr/bin/wireshark"].find((f) => fs.existsSync(f)) ?? "";

/** A Wireshark profile of our own, so that a person's own settings never change a result. */
export const PROFILE = path.join(DATA, "engine-profile");
export function engineEnv(): NodeJS.ProcessEnv {
  fs.mkdirSync(PROFILE, { recursive: true });
  // Inside our Mac program the engine is not where it looks for its own files: coloring rules, names, sound for calls.
  const home = path.join(ENGINE, ".."), data = path.join(home, "Resources", "share", "wireshark"), plugins = path.join(home, "PlugIns", "wireshark");
  const own = process.platform === "darwin" && !ENGINE.includes(".app/Contents/MacOS") || ENGINE.endsWith("/app/engine/MacOS") ? { ...(fs.existsSync(data) ? { WIRESHARK_DATA_DIR: data } : {}), ...(fs.existsSync(plugins) ? { WIRESHARK_PLUGIN_DIR: plugins } : {}) } : {};
  return { ...process.env, ...own, WIRESHARK_CONFIG_DIR: PROFILE, TZ: "UTC" };
}

export interface Brand {
  name: string; tagline: string; marking: { text: string; background: string; color: string };
  disclaimer: string; engineNotice: string; colors: Record<string, string>; charts: string[]; emblem: string;
}
export const brand: Brand = JSON.parse(fs.readFileSync(path.join(ROOT, "brand", "brand.json"), "utf8"));
export interface Rule { label: string; mayReadContent: boolean; maxDays: number | null; onlyCoveredDevices: boolean; basis: string }
export const rules: { note: string; rules: Record<string, Rule>; outsideTheDates: string; otherPeople: string; addressingKeeps: string[]; addressingDrops: string[]; whoMayDecideOnSealed: string; whoMayOpenHidden: string; whoMayAskToOpenHidden: string[] } =
  JSON.parse(fs.readFileSync(path.join(ROOT, "policy", "authority-rules.json"), "utf8"));
