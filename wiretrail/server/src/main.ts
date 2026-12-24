// The local service. Listens on this PC only and answers only its own page.
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawn, spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http, { type IncomingMessage, type ServerResponse } from "node:http";
import path from "node:path";
import { prove } from "./analysis.ts";
import { detectFormat } from "./pcap.ts";
import { Case, CaseError, ROLES, STAGES, type CaseInfo, type Role } from "./case.ts";
import { brand, CORES, DATA, ENGINE, PORT, ROOT, rules, WIRESHARK } from "./config.ts";
import { DETECTORS, TECHNIQUES } from "./detect.ts";
import { checkFilter, completeField, engineVersion, sharkd, SharkdError, stopEngines } from "./engine.ts";
import { FilterError } from "./filter.ts";
import { clockNote, buildReport, checkAgain, type Pin, type Report } from "./report.ts";
import { earlyDetail, earlyList } from "./early.ts";
import { followStream, packetDetail, refsFor, writeMixed } from "./slices.ts";
import { coloringRules, statistics } from "./stats.ts";
import { entities, entityPage, exportRows, findPacket, graph, minimap, overview, packetList, positionOf } from "./views.ts";
import * as ai from "./ai.ts";
import { FOLDER as SAMPLES, makeHuge, samples } from "./samples.ts";
import { alignClocks, compareAll, comparePair, sightings } from "./merge.ts";
import { alertsOf, exportIndicators, findAnywhere, firstLook, indicatorKinds, indicators, beam, ports, space, sweep } from "./leads.ts";
import { catalog, preview, runFile, runFlow, runRecords, sources } from "./flows.ts";
import { startZeek, trace, zeekLine, zeekLines, zeekStatus, zeekVersion } from "./zeek.ts";

const TOKEN = crypto.randomBytes(24).toString("hex");
const WEB = path.join(ROOT, "dist", "web");
const MIME: Record<string, string> = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".json": "application/json", ".png": "image/png" };
const cases = new Map<string, Promise<Case>>();
const casesDir = path.join(DATA, "cases");

function openCase(id: string): Promise<Case> {
  if (!/^[a-z0-9][a-z0-9-]{0,60}$/.test(id)) throw new CaseError("There is no such case.", 404);
  let c = cases.get(id);
  if (!c) {
    if (!fs.existsSync(path.join(casesDir, id, "state.sqlite"))) throw new CaseError("There is no such case.", 404);
    cases.set(id, (c = Case.open(id)));
    c.catch(() => cases.delete(id));
  }
  return c;
}
async function newCase(info: Omit<CaseInfo, "id" | "created">, base: string): Promise<Case> {
  const slug = base.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "case";
  let id = slug;
  for (let n = 2; fs.existsSync(path.join(casesDir, id)); n++) id = `${slug}-${n}`;
  const c = await Case.open(id, { ...info, id, created: new Date().toISOString() });
  c.custody.add("intake", "Case opened", "", { name: info.name });
  cases.set(id, Promise.resolve(c));
  return c;
}

/** Opens a file that is already on this PC as a case of its own. */
async function openQuick(title: string, files: string[], reference: string) {
  const c = await newCase({ name: title, summary: "Opened directly", question: "", quick: true }, title);
  for (const f of files) { const i = c.expect({ title: path.basename(f), file: path.basename(f), collectedBy: "not stated", where: "not stated", how: "Opened directly from disk", authority: { type: "sample", reference, start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } }); void c.receiveFile(i, f, "intake"); }
  return c.info;
}
let making: { done: number; total: number } | null = null;

/** Folders with a case.json that a demonstration can start from. */
function deliveries() {
  const dir = path.join(DATA, "demo");
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir).filter((d) => d !== "small" && fs.existsSync(path.join(dir, d, "case.json"))).map((d) => { const s = JSON.parse(fs.readFileSync(path.join(dir, d, "case.json"), "utf8")); return { id: d, name: s.name, summary: s.summary, folder: path.join(dir, d) }; });
}

type Ctx = { req: IncomingMessage; res: ServerResponse; url: URL; role: Role; body: () => Promise<any>; p: string[] };
const routes: [string, RegExp, (x: Ctx) => Promise<unknown>][] = [];
const on = (method: string, pattern: string, run: (x: Ctx) => Promise<unknown>) => routes.push([method, new RegExp(`^/api${pattern.replace(/:[a-z]+/g, "([^/]+)")}$`), run]);
const need = (role: Role, allowed: Role[], what: string) => { if (!allowed.includes(role)) throw new CaseError(`${allowed.map((r) => ROLES[r]).join(" or ")} can ${what}. You are looking at this as ${ROLES[role]}.`, 403); };
const str = (v: unknown, max = 4000) => { if (v !== undefined && typeof v !== "string") throw new CaseError("The request is not complete."); return (v ?? "").toString().slice(0, max); };
const file = (x: Ctx, data: Buffer | string, type: string, name = "") => {
  x.res.writeHead(200, { ...HEADERS, "Content-Type": type, ...(name ? { "Content-Disposition": `attachment; filename="${name.replace(/[^\w.-]/g, "_")}"` } : {}) });
  x.res.end(data);
};

on("GET", "/boot", async () => ({
  samples: samples(), brand, rules, zeek: zeekVersion(), colors: coloringRules(), roles: ROLES, stages: STAGES, detectors: DETECTORS, techniques: TECHNIQUES, cores: CORES, engine: { version: engineVersion(), wireshark: !!WIRESHARK }, deliveries: deliveries().map(({ folder: _, ...d }) => d),
  version: JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version, measured: readJson(path.join(ROOT, "docs", "measured.json")), emblem: fs.readFileSync(path.join(ROOT, "brand", brand.emblem), "utf8"),
}));
/** Starts a program that stays when this one ends. The desktop program ends everything it started itself. */
function startOutside(program: string, file: string) {
  if (process.platform !== "win32" || !process.env.WIRETRAIL_DESKTOP) { spawn(program, ["-r", file], { detached: true, stdio: "ignore" }).unref(); return; }
  spawn("powershell", ["-NoProfile", "-NonInteractive", "-Command", "Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=$env:WT_LINE}"], { env: { ...process.env, WT_LINE: `"${program}" -r "${file}"` }, stdio: "ignore", windowsHide: true });
}
const readJson = (f: string) => { try { return JSON.parse(fs.readFileSync(f, "utf8")); } catch { return null; } };
on("GET", "/cases", async () => {
  const out = [];
  for (const id of fs.existsSync(casesDir) ? fs.readdirSync(casesDir) : []) {
    try { const c = await openCase(id); out.push({ ...c.info, items: c.items.length, ready: c.items.filter((i) => i.status === "ready").length }); } catch { /* not a finished case folder */ }
  }
  return out.sort((a, b) => Number(!!b.first) - Number(!!a.first) || Number(!!b.demo) - Number(!!a.demo) || (a.created < b.created ? 1 : -1));
});
on("POST", "/cases", async (x) => {
  need(x.role, ["intake", "field"], "open a case");
  const b = await x.body();
  if (b.delivery) {
    const d = deliveries().find((v) => v.id === b.delivery);
    if (!d) throw new CaseError("That delivery folder is not there.", 404);
    const sheet = readJson(path.join(d.folder, "case.json"));
    const c = await newCase({ name: sheet.name, summary: sheet.summary, question: sheet.question, timeNote: sheet.timeNote, deliveryFolder: d.folder }, `${d.id}-live`);
    for (const i of sheet.items) c.expect(i);
    return c.info;
  }
  if (str(b.name).trim().length < 3) throw new CaseError("Give the case a name.");
  return (await newCase({ name: str(b.name, 100), summary: str(b.summary, 500), question: str(b.question, 300), ...(b.quick === true ? { quick: true } : {}) }, str(b.name))).info;
});
on("DELETE", "/cases/:id", async (x) => {
  need(x.role, ["intake"], "delete a practice run or a directly opened capture");
  const c = await openCase(x.p[0]);
  if (!c.info.quick && (!c.info.deliveryFolder || c.info.demo)) throw new CaseError("Only practice runs and directly opened captures can be deleted here.");
  if (c.phase !== "idle") throw new CaseError("This case is being processed.", 409);
  await sharkd.forget(c.dir);
  c.close();
  cases.delete(c.info.id);
  fs.rmSync(c.dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  return { ok: true };
});
on("GET", "/cases/:id", async (x) => {
  const c = await openCase(x.p[0]);
  return { info: c.info, items: c.items, phase: c.phase, work: c.work, analysis: c.analysis, pins: c.all<Pin>("pin"), questions: c.all("question"), views: c.all("view"), reports: c.all<Report>("report"), links: c.all("link"), confirms: c.all("confirm"), custody: c.custody.read().length };
});
on("GET", "/cases/:id/events", async (x) => {
  const c = await openCase(x.p[0]);
  x.res.writeHead(200, { ...HEADERS, "Content-Type": "application/x-ndjson" });
  const send = (e: unknown) => x.res.write(JSON.stringify(e) + "\n");
  send({ type: "hello", phase: c.phase, work: c.work });
  c.on("event", send);
  const beat = setInterval(() => send({ type: "beat" }), 20_000);
  await new Promise<void>((r) => x.res.on("close", () => r()));
  clearInterval(beat);
  c.off("event", send);
  return undefined;
});
on("POST", "/cases/:id/expect", async (x) => { need(x.role, ["intake"], "register a delivery"); const b = await x.body(); const a = b.authority ?? {};
  return (await openCase(x.p[0])).expect({ title: str(b.title, 120) || "Untitled", file: str(b.file, 260), collectedBy: str(b.collectedBy, 120), where: str(b.where, 200), how: str(b.how, 300), sha256: /^[0-9a-f]{64}$/i.test(str(b.sha256)) ? str(b.sha256) : undefined, authority: { type: str(a.type), reference: str(a.reference, 120), start: str(a.start), end: str(a.end), content: a.content === true, devices: Array.isArray(a.devices) ? a.devices.map((d: unknown) => str(d, 60)).filter(Boolean).slice(0, 50) : [] } }); });
on("PUT", "/cases/:id/items/:letter/file", async (x) => { need(x.role, ["intake"], "take in evidence"); const c = await openCase(x.p[0]), i = c.item(x.p[1]); return c.receive(i, x.req, Number(x.req.headers["content-length"] ?? 0), x.role); });
on("POST", "/samples", async (x) => {
  const names = ((await x.body()).files ?? []) as string[], known = samples(), list = known.filter((s) => names.includes(s.file));
  if (!list.length) throw new CaseError("There is no such sample.", 404);
  return openQuick(list.length === 1 ? list[0].title : `Samples: ${list.map((s) => s.file.slice(0, 2)).join(", ")}`, list.flatMap((s) => s.files ?? [s.file]).map((f) => path.join(SAMPLES, f)), "Generated sample that comes with the app");
});
on("GET", "/samples/huge", async () => ({ making }));
on("POST", "/samples/huge", async (x) => {
  const n = Math.round(Number((await x.body()).millions) * 1e6);
  if (!(n >= 100_000 && n <= 50_000_000)) throw new CaseError("Between 0.1 and 50 million packets.");
  if (making) throw new CaseError("A test capture is being made already.", 409);
  making = { done: 0, total: n };
  try { const f = await makeHuge(n, (done) => { making = { done, total: n }; }); return await openQuick(`Test capture, ${(n / 1e6).toLocaleString("en-US")} million packets`, [f], "Generated test traffic"); } finally { making = null; }
});
// The desktop window hands over a file by its place on this PC: one dropped on the program, or "Open with".
on("GET", "/local-file", async (x) => { const f = localFile(q(x, "path")); return { name: path.basename(f), size: fs.statSync(f).size }; });
on("POST", "/cases/:id/items/:letter/local-file", async (x) => { need(x.role, ["intake"], "take in evidence"); const c = await openCase(x.p[0]), i = c.item(x.p[1]), f = localFile(str((await x.body()).path)); return c.receiveFile(i, f, x.role); });
function localFile(p: string) {
  if (!process.env.WIRETRAIL_DESKTOP) throw new CaseError("Only the desktop program can open files by their place.", 403);
  if (!path.isAbsolute(p) || !fs.existsSync(p) || !fs.statSync(p).isFile()) throw new CaseError("That file is not there.", 404);
  if (detectFormat(p) === "other" && !/\.(p?cap\w*|snoop|trc\w*|enc|erf|etl|ntar|log|txt|json|bin|dump|5vw|vwr|cap)$/i.test(p)) throw new CaseError("This does not look like a capture.");
  return p;
}
on("POST", "/cases/:id/take-in", async (x) => {
  need(x.role, ["intake"], "take in evidence");
  const c = await openCase(x.p[0]);
  if (!c.info.deliveryFolder) throw new CaseError("This case has no delivery folder.");
  for (const i of c.items) if (i.status === "expected") void c.receiveFile(i, path.join(c.info.deliveryFolder, path.basename(i.fileName)), x.role);
  return { ok: true };
});
on("POST", "/cases/:id/show-folder", async (x) => { const c = await openCase(x.p[0]); if (c.info.deliveryFolder) spawn(process.platform === "win32" ? "explorer.exe" : process.platform === "darwin" ? "open" : "xdg-open", [c.info.deliveryFolder], { detached: true, stdio: "ignore" }).unref(); return { ok: true }; });
on("GET", "/cases/:id/captures", async (x) => compareAll(await openCase(x.p[0])));
on("GET", "/cases/:id/captures/:a/:b", async (x) => comparePair(await openCase(x.p[0]), x.p[1], x.p[2]));
on("POST", "/cases/:id/align", async (x) => ({ changed: alignClocks(await openCase(x.p[0]), str((await x.body()).reference, 4), x.role) }));
on("POST", "/cases/:id/items/:letter/clock/reset", async (x) => { (await openCase(x.p[0])).resetClock(x.p[1], x.role); return { ok: true }; });
on("POST", "/cases/:id/items/:letter/clock", async (x) => { (await openCase(x.p[0])).applyClock(x.p[1], x.role); return { ok: true }; });
on("POST", "/cases/:id/items/:letter/sealed", async (x) => { const b = await x.body(); (await openCase(x.p[0])).decideSealed(x.p[1], b.open === true, str(b.reason, 1000), x.role); return { ok: true }; });
on("POST", "/cases/:id/items/:letter/open", async (x) => { const b = await x.body(); (await openCase(x.p[0])).openHidden(x.p[1], str(b.pair, 200), str(b.reason, 1000), x.role); return { ok: true }; });
on("POST", "/cases/:id/items/:letter/ask", async (x) => { const b = await x.body(); (await openCase(x.p[0])).askToOpen(x.p[1], str(b.pair, 200), str(b.reason, 1000), x.role); return { ok: true }; });
on("POST", "/cases/:id/items/:letter/requests/:rid", async (x) => { const b = await x.body(); (await openCase(x.p[0])).answerRequest(x.p[1], x.p[2], b.approve === true, str(b.answer, 1000), x.role); return { ok: true }; });
on("POST", "/cases/:id/confirm/:alert", async (x) => {
  need(x.role, ["analysis", "review"], "record a confirmation");
  const c = await openCase(x.p[0]), b = await x.body(), a = c.analysis?.alerts.find((v) => v.id === x.p[1]);
  if (!a) throw new CaseError("That alert is gone.", 404);
  if (str(b.by).trim().length < 5) throw new CaseError("Say who confirmed it, and how.");
  const v = { id: a.id, by: str(b.by, 300), role: x.role, person: c.custody.person, at: new Date().toISOString() };
  c.put("confirm", a.id, v);
  c.custody.add(x.role, "Ordinary explanation confirmed", a.item, { alert: a.title, confirmedBy: v.by });
  return v;
});
on("POST", "/cases/:id/items/:letter/holder", async (x) => { const b = await x.body(); if (!(b.holder in ROLES)) throw new CaseError("Choose a role."); (await openCase(x.p[0])).setHolder(x.p[1], b.holder, x.role); return { ok: true }; });
on("GET", "/cases/:id/custody", async (x) => { const c = await openCase(x.p[0]); return { entries: c.custody.read(), chain: c.custody.verify() }; });
on("POST", "/cases/:id/verify", async (x) => (await openCase(x.p[0])).verifyEvidence(x.role, undefined));
on("POST", "/cases/:id/check-again", async (x) => checkAgain(await openCase(x.p[0]), x.role));

const OWN_FIELDS = [["wr.item", `${APP}: evidence item`], ["wr.conv", `${APP}: conversation number`], ["wr.addr", `${APP}: any address of the packet`], ["wr.src", `${APP}: source address`], ["wr.dst", `${APP}: destination address`], ["wr.proto", `${APP}: text of the Protocol column`], ["wr.app", `${APP}: protocol of the whole conversation`], ["wr.layer", `${APP}: a protocol in the list of layers`], ["wr.line", `${APP}: packets behind one line of Zeek`], ["wr.seen", `${APP}: also recorded in another capture, or in the one named`], ["wr.again", `${APP}: a copy of a packet that an earlier item has already`], ["wr.expert", `${APP}: one expert message, word for word`], ["frame.coloring_rule.name", "Coloring rule"]].map(([f, n]) => ({ f, n, t: 0 }));
const sortOf = (x: Ctx) => ({ by: q(x, "sort") || "time", down: q(x, "down") === "1" });
const q = (x: Ctx, name: string) => x.url.searchParams.get(name) ?? "";
const int = (x: Ctx, name: string, fallback: number, max: number) => { const n = parseInt(q(x, name), 10); return Number.isFinite(n) ? Math.max(0, Math.min(max, n)) : fallback; };
on("GET", "/cases/:id/early", async (x) => earlyList(await openCase(x.p[0]), int(x, "offset", 0, 1e9), int(x, "limit", 100, 200)));
on("GET", "/cases/:id/early/:index", async (x) => earlyDetail(await openCase(x.p[0]), Number(x.p[1]) | 0));
on("GET", "/cases/:id/packets", async (x) => packetList(await openCase(x.p[0]), q(x, "filter"), int(x, "offset", 0, 1e9), int(x, "limit", 200, 1000), q(x, "by") === "engine" ? "engine" : undefined, sortOf(x), q(x, "cols").split(",").filter(Boolean)));
on("GET", "/cases/:id/position", async (x) => positionOf(await openCase(x.p[0]), q(x, "filter"), q(x, "item"), int(x, "num", 0, 1e10), sortOf(x)));
on("GET", "/cases/:id/minimap", async (x) => minimap(await openCase(x.p[0]), q(x, "filter"), sortOf(x)));
on("GET", "/cases/:id/find", async (x) => findPacket(await openCase(x.p[0]), q(x, "filter"), q(x, "how"), q(x, "value").slice(0, 2000), q(x, "from"), q(x, "back") === "1", sortOf(x)));
on("GET", "/cases/:id/stats/:what", async (x) => statistics(await openCase(x.p[0]), x.p[1], q(x, "filter"), Object.fromEntries(x.url.searchParams)));
on("GET", "/complete", async (x) => { const s = q(x, "start").toLowerCase(); return [...OWN_FIELDS.filter((f) => f.f.startsWith(s)), ...(await completeField(q(x, "start")))]; });
on("GET", "/cases/:id/packet/:item/:num", async (x) => { const c = await openCase(x.p[0]), d = await packetDetail(c, x.p[1], Number(x.p[2]) | 0, q(x, "whole") === "1"); const [alerts, seen] = await Promise.all([alertsOf(c, d.conv), c.items.length > 1 ? sightings(c, x.p[1], Number(x.p[2]) | 0) : []]); return { ...d, alerts, seen }; });
on("GET", "/cases/:id/follow/:item/:num/:kind", async (x) => { if (!/^[A-Z0-9]{2,12}$/i.test(x.p[3])) throw new CaseError("There is no such stream."); return followStream(await openCase(x.p[0]), x.p[1], Number(x.p[2]) | 0, x.p[3]); });
on("GET", "/cases/:id/check", async (x) => { const c = await openCase(x.p[0]), f = q(x, "filter"); const { plan } = await import("./filter.ts"); const p = plan(f, c.names); const problem = p.engine ? await checkFilter(p.engine) : ""; return { ok: !problem, problem, by: p.engine ? (p.sql === "true" ? "engine" : "both") : "database" }; });
on("GET", "/cases/:id/first-look", async (x) => firstLook(await openCase(x.p[0])));
on("GET", "/cases/:id/indicators", async (x) => ({ kinds: indicatorKinds, rows: await indicators(await openCase(x.p[0])) }));
on("POST", "/cases/:id/sweep", async (x) => sweep(await openCase(x.p[0]), str((await x.body()).text, 2_000_000)));
on("GET", "/cases/:id/anywhere", async (x) => findAnywhere(await openCase(x.p[0]), q(x, "text").slice(0, 200)));
on("GET", "/cases/:id/space/beam", async (x) => beam(await openCase(x.p[0]), q(x, "item"), q(x, "a").slice(0, 60), q(x, "b").slice(0, 60), int(x, "s", 0, 1000), Math.max(20, int(x, "slices", 160, 400)), /^[A-Z]\d*$/.test(q(x, "only")) ? q(x, "only") : ""));
on("GET", "/cases/:id/space", async (x) => space(await openCase(x.p[0]), Math.max(20, int(x, "slices", 160, 400)), /^[A-Z]\d*$/.test(q(x, "item")) ? q(x, "item") : ""));
on("GET", "/cases/:id/space/ports", async (x) => ports(await openCase(x.p[0]), /^[A-Z]\d*$/.test(q(x, "item")) ? q(x, "item") : ""));
on("GET", "/cases/:id/indicators/export", async (x) => { need(x.role, ["analysis", "review"], "export indicators"); const c = await openCase(x.p[0]), stix = q(x, "format") === "stix"; const text = await exportIndicators(c, q(x, "format"), q(x, "kinds").split(",").filter(Boolean)); c.custody.add(x.role, `Indicators exported as ${stix ? "STIX" : "CSV"}`, "", { sha256: crypto.createHash("sha256").update(text).digest("hex") }); file(x, text, stix ? "application/json" : "text/csv", `${c.info.id}-indicators.${stix ? "json" : "csv"}`); });
on("GET", "/cases/:id/zeek", async (x) => zeekStatus(await openCase(x.p[0])));
on("POST", "/cases/:id/zeek", async (x) => { need(x.role, ["analysis", "review"], "run Zeek"); void startZeek(await openCase(x.p[0]), x.role).catch(() => {}); return { ok: true }; });
on("GET", "/cases/:id/zeek/lines", async (x) => zeekLines(await openCase(x.p[0]), q(x, "log"), q(x, "filter"), q(x, "search"), int(x, "offset", 0, 1e9), int(x, "limit", 100, 1000), int(x, "conv", 0, 2e9)));
on("GET", "/cases/:id/zeek/line/:line", async (x) => zeekLine(await openCase(x.p[0]), Number(x.p[1]) | 0));
on("GET", "/cases/:id/trace/:conv", async (x) => trace(await openCase(x.p[0]), Number(x.p[1]) | 0));
on("GET", "/cases/:id/flows", async (x) => { const c = await openCase(x.p[0]); return { flows: c.all("flow"), runs: c.all("flowrun").reverse(), sources: await sources(c), catalog: catalog() }; });
on("PUT", "/cases/:id/flows/:flow", async (x) => { need(x.role, ["analysis", "review"], "save a flow"); const { cleanFlow } = await import("./flows.ts"), c = await openCase(x.p[0]), f = cleanFlow(await x.body()); f.id = x.p[1].replace(/[^\w-]/g, "").slice(0, 40); c.put("flow", f.id, f); return f; });
on("DELETE", "/cases/:id/flows/:flow", async (x) => { need(x.role, ["analysis", "review"], "delete a flow"); (await openCase(x.p[0])).remove("flow", x.p[1]); return { ok: true }; });
on("POST", "/cases/:id/flow/preview", async (x) => { const b = await x.body(); return preview(await openCase(x.p[0]), b.flow, str(b.route, 40), Number(b.want) || 100, str(b.mode, 10)); });
on("POST", "/cases/:id/flow/run", async (x) => { need(x.role, ["analysis", "review"], "run a flow"); return runFlow(await openCase(x.p[0]), (await x.body()).flow, x.role); });
on("GET", "/cases/:id/flow/run/:run", async (x) => runRecords(await openCase(x.p[0]), x.p[1], q(x, "output"), int(x, "offset", 0, 1e9), int(x, "limit", 100, 1000)));
on("GET", "/cases/:id/flow/run/:run/file/:output", async (x) => { need(x.role, ["analysis", "review"], "save an output file"); const c = await openCase(x.p[0]), f = runFile(c, x.p[1], x.p[2]); c.custody.add(x.role, "Pipeline output saved out of the case", "", { run: x.p[1], file: f.name }); file(x, fs.readFileSync(f.path), "application/octet-stream", `${c.info.id}-${x.p[1]}-${f.name}`); });
on("GET", "/cases/:id/overview", async (x) => overview(await openCase(x.p[0]), q(x, "filter")));
on("GET", "/cases/:id/entities/:kind", async (x) => entities(await openCase(x.p[0]), x.p[1], q(x, "search")));
on("GET", "/cases/:id/entity/:kind", async (x) => { const r = await entityPage(await openCase(x.p[0]), x.p[1], q(x, "id"), q(x, "item")); if (!r) throw new CaseError("The case knows nothing by that name.", 404); return r; });
on("GET", "/cases/:id/graph", async (x) => graph(await openCase(x.p[0]), q(x, "all") === "1"));
on("GET", "/cases/:id/audio/:call", async (x) => { const c = await openCase(x.p[0]); const call = c.analysis?.calls.find((v) => v.id === x.p[1]); if (!call?.audio) throw new CaseError("There is no audio for this call.", 404); file(x, fs.readFileSync(path.join(c.dir, "derived", "objects", path.basename(call.audio))), "audio/wav"); });
on("GET", "/cases/:id/object/:sha", async (x) => {
  need(x.role, ["analysis", "review"], "save a recovered file");
  const c = await openCase(x.p[0]), f = c.analysis?.files.find((v) => v.sha256 === x.p[1]);
  if (!f) throw new CaseError("There is no such file.", 404);
  c.custody.add(x.role, q(x, "look") ? "Recovered picture looked at" : "Recovered file saved out of the case", f.item, { name: f.name, sha256: f.sha256 });
  file(x, fs.readFileSync(path.join(c.dir, "derived", "objects", f.sha256)), "application/octet-stream", `${f.sha256.slice(0, 16)}.recovered`);
});
on("POST", "/cases/:id/export", async (x) => {
  need(x.role, ["analysis", "review"], "export packets");
  const c = await openCase(x.p[0]), b = await x.body(), filter = str(b.filter, 20000);
  const FORMATS: Record<string, [string, string, string]> = { csv: ["CSV", "text/csv", "csv"], splunk: ["Splunk events", "application/x-ndjson", "json"], json: ["JSON lines", "application/x-ndjson", "ndjson"], txt: ["plain text", "text/plain; charset=utf-8", "txt"] };
  if (FORMATS[b.format]) {
    const text = await exportRows(c, filter, b.format);
    c.custody.add(x.role, `Rows exported as ${FORMATS[b.format][0]}`, "", { filter });
    return file(x, text, FORMATS[b.format][1], `${c.info.id}.${FORMATS[b.format][2]}`);
  }
  const { sql } = await c.where(filter);
  const n = await c.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE ${sql}`);
  if (!n.n) throw new CaseError("No packets match, so there is nothing to hand over.");
  if (n.n > 600_000) throw new CaseError(`That is ${n.n.toLocaleString("en-US")} packets. Narrow the filter to 600,000 or fewer first: Wireshark keeps everything in memory.`);
  const dir = path.join(c.dir, "exports");
  fs.mkdirSync(dir, { recursive: true });
  const out = path.join(dir, `${c.info.id}-${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}.pcapng`);
  writeMixed(c, await refsFor(c, sql, 600_000), out, true, `Exported by ${brand.name}. Case: ${c.info.name}. Filter: ${filter || "(none)"}. ${c.items.map(clockNote).filter(Boolean).join(" ") || "No clock was corrected."} ${brand.disclaimer}`);
  c.custody.add(x.role, b.open ? "Packets handed to Wireshark" : "Packets exported", "", { filter, packets: n.n, file: path.basename(out) });
  if (b.open) {
    if (!WIRESHARK) throw new CaseError("Wireshark is not installed on this PC.");
    startOutside(WIRESHARK, out);
    return { packets: n.n };
  }
  return file(x, fs.readFileSync(out), "application/octet-stream", path.basename(out));
});

/** Pipeline runs are cleared and conversations are counted anew at times. A pin names the packets themselves instead. */
async function lasting(c: Case, filter: string) {
  if (!/\bwr\.(out|conv|line)\b/.test(filter)) return filter;
  const ids = await c.facts.numbers(`SELECT id FROM packets WHERE ${(await c.where(filter)).sql} ORDER BY id LIMIT 2001`);
  if (ids.length > 2000) { if (/\bwr\.out\b/.test(filter)) throw new CaseError("More than 2,000 packets are behind this record. Pin a smaller part, or use a filter on addresses and time."); return filter; }
  const by = new Map<string, number[]>();
  for (const i of ids) { const { item, num } = c.describeId(i); by.set(item, [...(by.get(item) ?? []), num]); }
  return [...by].map(([i, n]) => `(wr.item == "${i}" && frame.number in {${n.join(", ")}})`).join(" || ") || filter;
}
on("POST", "/cases/:id/pins", async (x) => {
  need(x.role, ["analysis", "review"], "pin findings");
  const c = await openCase(x.p[0]), b = await x.body(), a = c.analysis;
  const pin: Pin = { id: crypto.randomBytes(6).toString("hex"), title: str(b.title, 200), note: str(b.note, 4000), kind: b.kind, ref: str(b.ref, 100), proofs: [], sentence: "", by: x.role, at: new Date().toISOString(), status: "proposed", review: "", reviewedAt: "" };
  if (b.kind === "event") { const e = a?.story.find((v) => v.id === b.ref); if (!e) throw new CaseError("That event is gone. Reload the page."); pin.title ||= e.title; pin.sentence = e.text; pin.proofs = e.proofs.map((p) => ({ label: p.label, proof: p.proof })); }
  else if (b.kind === "alert") { const e = a?.alerts.find((v) => v.id === b.ref); if (!e) throw new CaseError("That alert is gone. Reload the page."); pin.title ||= e.title; pin.sentence = e.sentence; pin.proofs = [{ label: e.title, proof: e.proof }]; }
  else if (b.kind === "draft") { const d = c.get("draft", str(b.ref, 60)); if (!d) throw new CaseError("That draft is gone."); pin.title ||= d.title; pin.sentence = d.claims.filter((v: any) => v.ok).map((v: any) => v.text).join(" "); pin.ai = true; pin.proofs = d.claims.filter((v: any) => v.ok).map((v: any) => ({ label: v.text.slice(0, 90), proof: v.proof })); }
  else if (["packet", "filter", "graph", "chart"].includes(b.kind)) {
    const proof = await prove(c, await lasting(c, str(b.filter, 20000)));
    if (!proof.count) throw new CaseError("Nothing in the evidence matches this, so it cannot be pinned.");
    pin.proofs = [{ label: str(b.label, 200) || "Pinned view", proof }];
    pin.sentence = str(b.sentence, 1000) || `${proof.count.toLocaleString("en-US")} packets match: ${proof.filter || "all packets"}.`;
    pin.title ||= "Pinned view";
    if (b.image) { if (!/^data:image\/png;base64,[A-Za-z0-9+/=]{1,8000000}$/.test(b.image)) throw new CaseError("The picture is not usable."); pin.image = b.image; }
  } else throw new CaseError("That cannot be pinned.");
  // What the sentence says beside its main packets has to be in the exhibits too: the other computer, the data before each command, the streams that went on.
  const told = b.kind === "alert" ? a!.alerts.filter((v) => v.id === b.ref) : b.kind === "event" ? a!.alerts.filter((v) => a!.story.find((e) => e.id === b.ref)?.alerts.includes(v.id)) : [];
  for (const v of told) for (const s of v.support ?? []) { const proof = await prove(c, s.filter); if (proof.count) pin.proofs.push({ label: s.label, proof }); }
  const own = b.kind === "event" ? a?.story.find((v) => v.id === b.ref)?.title : b.kind === "alert" ? a?.alerts.find((v) => v.id === b.ref)?.title : b.kind === "draft" ? c.get("draft", str(b.ref, 60))?.title : "";
  pin.given = own ?? "";
  // The same packets under two labels are one exhibit.
  pin.proofs = pin.proofs.filter((p, i) => pin.proofs.findIndex((q) => q.proof.digest === p.proof.digest) === i);
  pin.person = c.custody.person;
  c.put("pin", pin.id, pin);
  c.custody.add(x.role, "Finding pinned", "", { finding: pin.title, id: pin.id, packets: pin.proofs.map((p) => p.proof.count), digest: pin.proofs[0]?.proof.digest.slice(0, 16) });
  return pin;
});
on("PATCH", "/cases/:id/pins/:pin", async (x) => {
  const c = await openCase(x.p[0]), b = await x.body(), pin = c.get<Pin>("pin", x.p[1]);
  if (!pin) throw new CaseError("That pin is gone.", 404);
  if (b.status) {
    need(x.role, ["review"], "accept or reject findings");
    if (!["accepted", "rejected", "proposed"].includes(b.status)) throw new CaseError("Accept or reject.");
    if (b.status === pin.status) throw new CaseError(`This finding is already ${b.status}.`, 409);
    const event = c.analysis?.story.find((e) => e.id === pin.ref);
    if (b.status === "accepted" && event?.match && !c.get("link", event.match)?.decision) throw new CaseError("This finding says that two devices are the same. First record that decision: What happened, this event, Show evidence for and against.", 409);
    if (b.status === "rejected" && str(b.review).trim().length < 5) throw new CaseError("Say why it is rejected.");
    Object.assign(pin, { status: b.status, review: str(b.review, 1000), reviewedAt: new Date().toISOString(), reviewer: c.custody.person });
    c.custody.add(x.role, b.status === "proposed" ? "Finding taken back for review" : `Finding ${b.status}`, "", { finding: pin.title, id: pin.id, digest: pin.proofs[0]?.proof.digest.slice(0, 16), ...(pin.review ? { reason: pin.review } : {}) });
  }
  if (b.note !== undefined) { need(x.role, ["analysis", "review"], "change a note"); pin.note = str(b.note); if (pin.status === "accepted" && x.role !== "review") pin.status = "proposed"; }
  c.put("pin", pin.id, pin);
  return pin;
});
on("DELETE", "/cases/:id/pins/:pin", async (x) => { need(x.role, ["analysis", "review"], "remove a pin"); const c = await openCase(x.p[0]); if (c.get<Pin>("pin", x.p[1])?.status === "accepted") throw new CaseError("Review accepted this finding. Only Review can take it back first."); { const gone = c.get<Pin>("pin", x.p[1]); c.remove("pin", x.p[1]); c.custody.add(x.role, "Pin removed", "", { finding: gone?.title }); } return { ok: true }; });
on("POST", "/cases/:id/questions", async (x) => { const c = await openCase(x.p[0]), b = await x.body(), id = crypto.randomBytes(6).toString("hex"); if (str(b.text).trim().length < 3) throw new CaseError("Write a question."); const v = { id, text: str(b.text, 1000), by: x.role, at: new Date().toISOString(), answer: "", answeredBy: "", answeredAt: "", filter: "" }; c.put("question", id, v); return v; });
on("PATCH", "/cases/:id/questions/:qid", async (x) => { need(x.role, ["analysis", "review"], "answer questions"); const c = await openCase(x.p[0]), b = await x.body(), v = c.get("question", x.p[1]); if (!v) throw new CaseError("That question is gone.", 404); const filter = str(b.filter, 4000); if (filter && !(await prove(c, filter)).count) throw new CaseError("Nothing matches that filter, so it does not support the answer."); Object.assign(v, { answer: str(b.answer, 4000), filter, answeredBy: x.role, answeredAt: new Date().toISOString() }); c.put("question", v.id, v); return v; });
on("POST", "/cases/:id/views", async (x) => { const c = await openCase(x.p[0]), b = await x.body(), id = crypto.randomBytes(5).toString("hex"); if (!str(b.name).trim()) throw new CaseError("Give the view a name."); await c.where(str(b.filter, 4000)); const v = { id, name: str(b.name, 80), screen: b.screen === "explore" ? "explore" : "overview", filter: str(b.filter, 4000), by: x.role, at: new Date().toISOString() }; c.put("view", id, v); return v; });
on("DELETE", "/cases/:id/views/:view", async (x) => { (await openCase(x.p[0])).remove("view", x.p[1]); return { ok: true }; });
on("POST", "/cases/:id/links/:match", async (x) => {
  need(x.role, ["analysis", "review"], "decide whether two devices are the same");
  const c = await openCase(x.p[0]), b = await x.body(), m = c.analysis?.matches.find((v) => v.id === x.p[1]);
  if (!m) throw new CaseError("That comparison is gone.", 404);
  if (!["same", "different", ""].includes(b.decision)) throw new CaseError("Choose same or different.");
  const v = { id: m.id, decision: b.decision, by: x.role, at: new Date().toISOString() };
  c.put("link", m.id, v);
  c.custody.add(x.role, b.decision === "same" ? "Two devices recorded as the same" : b.decision === "different" ? "Two devices recorded as different" : "Decision about two devices withdrawn", "", { a: m.a, b: m.b, confidence: m.confidence });
  return v;
});
on("POST", "/cases/:id/report", async (x) => { need(x.role, ["analysis", "review"], "build the report"); const b = await x.body(); return buildReport(await openCase(x.p[0]), x.role, str(b.summary, 20000)); });
on("GET", "/cases/:id/report/:rid/:kind", async (x) => { const c = await openCase(x.p[0]), r = c.get<Report>("report", x.p[1]); if (!r) throw new CaseError("There is no such report.", 404); const pdf = x.p[2] === "pdf"; file(x, fs.readFileSync(path.join(c.dir, "reports", path.basename(pdf ? r.pdf : r.html))), pdf ? "application/pdf" : "text/html; charset=utf-8", q(x, "save") ? `${c.info.id}-${r.id}.${pdf ? "pdf" : "html"}` : ""); });

on("GET", "/ai", async () => ai.status());
on("POST", "/ai/:what", async (x) => { need(x.role, ["analysis", "review", "field"], "use the assistant"); return x.p[0] === "start" ? ai.start() : ai.stop(); });
on("POST", "/cases/:id/ask", async (x) => { const b = await x.body(); return ai.ask(await openCase(x.p[0]), str(b.question, 500)); });
on("POST", "/cases/:id/drafts", async (x) => { need(x.role, ["analysis", "review"], "ask for a draft"); const b = await x.body(); return ai.draft(await openCase(x.p[0]), str(b.ref, 100)); });

const HEADERS = {
  "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "SAMEORIGIN", "Referrer-Policy": "no-referrer", "Cross-Origin-Resource-Policy": "same-origin", "Cross-Origin-Opener-Policy": "same-origin",
  "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; media-src blob:; frame-src blob: 'self'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'self'",
};
const hosts = new Set([`127.0.0.1:${PORT}`, `localhost:${PORT}`]);

const server = http.createServer({ maxHeaderSize: 1 << 20 }, async (req, res) => { // people paste long lists into the filter
  const fail = (status: number, message: string) => { if (res.headersSent) { res.end(); return; } res.writeHead(status, { ...HEADERS, "Content-Type": "application/json" }); res.end(JSON.stringify({ error: message })); };
  try {
    // Any website can try to reach a port on this PC. Only our own address and our own page's key get through.
    if (!hosts.has(req.headers.host ?? "")) return fail(403, "This service answers only on its own address.");
    const url = new URL(req.url ?? "/", `http://${req.headers.host}`);
    if (!url.pathname.startsWith("/api/")) return page(req, res, url, fail);
    if (!same(String(req.headers["x-wiretrail"] ?? ""), TOKEN)) return fail(403, `This request did not come from the ${APP} page. Reload it.`);
    const role = String(req.headers["x-role"] ?? "field") as Role;
    if (!(role in ROLES)) return fail(400, "There is no such role.");
    for (const [method, pattern, run] of routes) {
      const m = method === req.method ? pattern.exec(url.pathname) : null;
      if (!m) continue;
      const body = async () => { const chunks: Buffer[] = []; let n = 0; for await (const b of req) { n += b.length; if (n > 12e6) throw new CaseError("The request is too large.", 413); chunks.push(b); } try { return JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}"); } catch { throw new CaseError("The request is not readable."); } };
      // There are no logins here. A name that someone gives goes into the custody log as they gave it.
      const person = decodeURIComponent(String(req.headers["x-person"] ?? "")).replace(/[^\p{L}\p{N} .,'-]/gu, "").trim().slice(0, 60), inCase = /^\/api\/cases\/([^/]+)/.exec(url.pathname)?.[1];
      if (inCase && cases.has(inCase)) (await cases.get(inCase)!).custody.person = person;
      const r = await run({ req, res, url, role, body, p: m.slice(1).map(decodeURIComponent) });
      if (r !== undefined && !res.headersSent) { res.writeHead(200, { ...HEADERS, "Content-Type": "application/json" }); res.end(JSON.stringify(r)); }
      return;
    }
    fail(404, "There is no such address.");
  } catch (e) {
    const err = e as Error & { status?: number };
    const known = e instanceof CaseError || e instanceof FilterError || e instanceof SharkdError || err.status;
    if (!known) console.error(err);
    fail(err.status ?? (known ? 400 : 500), known ? err.message : "Something went wrong in the service. The details are in its window.");
  }
});
const same = (a: string, b: string) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

function page(req: IncomingMessage, res: ServerResponse, url: URL, fail: (s: number, m: string) => void) {
  if (req.method !== "GET") return fail(405, "Not allowed.");
  const wanted = path.normalize(path.join(WEB, decodeURIComponent(url.pathname === "/" ? "/index.html" : url.pathname)));
  if (!wanted.startsWith(WEB + path.sep) || !fs.existsSync(wanted) || !fs.statSync(wanted).isFile()) return fail(404, "There is no such page.");
  let data: Buffer | string = fs.readFileSync(wanted);
  if (wanted.endsWith("index.html")) data = data.toString("utf8").replace("__WIRETRAIL_KEY__", TOKEN);
  res.writeHead(200, { ...HEADERS, "Content-Type": MIME[path.extname(wanted)] ?? "application/octet-stream" });
  res.end(data);
}

if (!ENGINE) { console.error("Wireshark was not found. Install Wireshark 4.6 or later, or set WIRETRAIL_ENGINE to its folder."); process.exit(1); }
server.requestTimeout = 0;
server.on("error", (e: NodeJS.ErrnoException) => { console.error(e.code === "EADDRINUSE" ? `Port ${PORT} is in use. ${brand.name} may already be running: open http://127.0.0.1:${PORT}` : e.message); process.exit(1); });
server.listen(PORT, "127.0.0.1", () => {
  console.log(`${brand.name} is running at http://127.0.0.1:${PORT}\nClose this window to stop it.`);
  sharkd.warm();
  if (process.argv.includes("--open")) {
    // A window of its own, without the browser's bars. Only there do Ctrl+N, Ctrl+T and Ctrl+W reach the page.
    const edge = [process.env["ProgramFiles(x86)"], process.env.ProgramFiles].map((d) => path.join(d ?? "", "Microsoft", "Edge", "Application", "msedge.exe")).find((f) => fs.existsSync(f));
    if (edge) spawn(edge, [`--app=http://127.0.0.1:${PORT}/`, "--window-size=1600,1000"], { detached: true, stdio: "ignore" }).unref();
    else if (process.platform !== "win32") spawn(process.platform === "darwin" ? "open" : "xdg-open", [`http://127.0.0.1:${PORT}/`], { detached: true, stdio: "ignore" }).unref();
    else spawnSync("cmd", ["/c", "start", "", `http://127.0.0.1:${PORT}/`], { windowsHide: true });
  }
});
const quit = () => { ai.stop(); stopEngines(); process.exit(0); };
process.on("SIGINT", quit);
process.on("SIGTERM", quit);
process.on("SIGHUP", quit);
