// One case: its evidence, its decisions, its facts, and the pipeline from delivery to answers.
// SPDX-License-Identifier: GPL-2.0-or-later
import { EventEmitter } from "node:events";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Readable } from "node:stream";
import { Worker } from "node:worker_threads";
import zlib from "node:zlib";
import { spawnSync } from "node:child_process";
import { analyze, type Analysis } from "./analysis.ts";
import { CORES, DATA, engineEnv, rules, tool } from "./config.ts";
import { CustodyLog } from "./custody.ts";
import { byteSearch, checkFilter, columnPart, decodePartFully, decodeSettings, discard, filterPart, inParallel, searchParts, sha256File, sharkd } from "./engine.ts";
import { Facts, fromId, packetId, quote } from "./facts.ts";
import { BY_FIELD } from "./fields.ts";
import { FilterError, plan, type Names } from "./filter.ts";
import { detectFormat } from "./pcap.ts";
import { blankPacket, placeOf } from "./splitter.ts";
import type { PartInfo, SplitJob, SplitPolicy, SplitResult } from "./splitter.ts";

export type Role = "field" | "intake" | "analysis" | "review";
export const ROLES: Record<Role, string> = { field: "Field", intake: "Intake", analysis: "Network Analysis", review: "Review" };
export type Stage = "received" | "verified" | "processed" | "analyzed" | "reported";
export const STAGES: Stage[] = ["received", "verified", "processed", "analyzed", "reported"];

export interface Authority { type: string; reference: string; start: string; end: string; content: boolean; devices?: string[] }
export interface Problem {
  id: string; kind: "duplicate" | "truncated" | "clock" | "sealed" | "hidden" | "stripped" | "duration" | "decoder" | "content" | "sourcehash";
  title: string; text: string; suggestion?: string; state: "open" | "resolved" | "info"; resolution?: string; proof?: { filter: string };
}
export interface Item {
  id: number; letter: string; title: string; fileName: string; collectedBy: string; where: string; how: string;
  authority: Authority;
  status: "expected" | "receiving" | "waiting" | "working" | "ready" | "duplicate" | "failed";
  size: number; sha256: string; copyVerified: string; stored: string; format: string; duplicateOf: string;
  /** The hash the collector wrote on the delivery sheet, if there was one. */
  sourceSha256: string;
  requests: { id: string; pair: string; packets: number; reason: string; role: string; person: string; time: string; status: "open" | "approved" | "refused"; answer: string }[];
  receivedAt: string; stages: Partial<Record<Stage, string>>; holder: Role; holderSince: string;
  clockOffsetNs: string; /** For a clock that ran too fast or too slow: what is added for each unit of time since clockBaseNs. */ clockRate?: number; clockBaseNs?: string; unsealed: boolean; opened: { pair: string; reason: string; role: string; time: string }[];
  split: Omit<SplitResult, "parts" | "indexFile" | "earlyFile"> & { parts: PartInfo[]; /** Packets that were kept but that the decoder did not manage. */ undecoded?: number } | null;
  problems: Problem[]; error: string; timings: Record<string, number>; settings: unknown;
}

export interface Work {
  item: number; letter: string; phase: string; started: number; fraction: number; packets: number; total: number; rate: number;
  lanes: { part: string; done: number; total: number }[]; partsDone: number; partsTotal: number;
}

export class CaseError extends Error { constructor(message: string, readonly status = 400) { super(message); } }
const now = () => new Date().toISOString();
const nsOf = (iso: string) => String(BigInt(Date.parse(iso)) * 1_000_000n);

export interface CaseInfo { id: string; name: string; summary: string; question: string; created: string; deliveryFolder?: string; timeNote?: string; demo?: boolean; first?: boolean; quick?: boolean }

export class Case extends EventEmitter {
  readonly dir: string;
  readonly state: DatabaseSync;
  readonly custody: CustodyLog;
  facts!: Facts;
  info!: CaseInfo;
  items: Item[] = [];
  analysis: Analysis | null = null;
  work: Work | null = null;
  /** A capture that is split but not decoded yet: its packets can be shown a page at a time. */
  early: { item: Item; file: string; parts: PartInfo[] } | null = null;
  phase: "idle" | "working" | "analyzing" = "idle";
  private queue: number[] = [];
  private running: Promise<void> | null = null;
  private arrivals: { size: number; id: number }[] & { active?: boolean } = [];
  private engineResults = new Map<string, Promise<string>>();

  private constructor(id: string) {
    super();
    this.setMaxListeners(50);
    this.dir = path.join(DATA, "cases", id);
    fs.mkdirSync(path.join(this.dir, "evidence"), { recursive: true });
    this.state = new DatabaseSync(path.join(this.dir, "state.sqlite"));
    this.state.exec(`PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS docs (kind TEXT, id TEXT, json TEXT, PRIMARY KEY (kind, id))`);
    this.custody = new CustodyLog(path.join(this.dir, "custody.jsonl"), {
      get: () => this.get("meta", "custodyHead"), set: (v) => this.put("meta", "custodyHead", v),
    });
  }

  static async open(id: string, info?: CaseInfo): Promise<Case> {
    const c = new Case(id);
    if (info) c.put("meta", "info", info);
    c.info = c.get("meta", "info")!;
    if (!c.info) throw new CaseError("There is no such case.", 404);
    c.items = c.all<Item>("item").sort((a, b) => a.id - b.id);
    // Work that was cut short by a closed program starts again.
    for (const i of c.items) if (i.status === "working" || i.status === "receiving") { i.status = i.stored ? "waiting" : "failed"; i.error = i.stored ? "" : "Receiving was interrupted. Deliver the file again."; c.saveItem(i); }
    try { fs.rmSync(path.join(c.dir, "derived", "slices"), { recursive: true, force: true }); } catch { /* still open somewhere; they are only copies */ }
    c.facts = await Facts.open(path.join(c.dir, "derived", "facts.duckdb"));
    c.analysis = c.get("derived", "analysis");
    if (c.facts.zeekOutdated) c.remove("meta", "zeek");
    // Facts can always be worked out again from the evidence, so a new version simply does that.
    if (c.facts.outdated) for (const i of c.items) if (i.status === "ready" && i.stored) { i.status = "waiting"; c.saveItem(i); }
    for (const i of c.items) if (i.status === "waiting") c.enqueue(i.id);
    return c;
  }
  close() { this.facts.close(); this.state.close(); }

  // Small document store for everything people decide --------------------------------------------
  get<T = any>(kind: string, id: string): T | null {
    const r = this.state.prepare("SELECT json FROM docs WHERE kind=? AND id=?").get(kind, id) as { json: string } | undefined;
    return r ? JSON.parse(r.json) : null;
  }
  all<T = any>(kind: string): T[] { return (this.state.prepare("SELECT json FROM docs WHERE kind=? ORDER BY rowid").all(kind) as { json: string }[]).map((r) => JSON.parse(r.json)); }
  put(kind: string, id: string, value: unknown) {
    this.state.prepare("INSERT INTO docs VALUES (?,?,?) ON CONFLICT(kind,id) DO UPDATE SET json=excluded.json").run(kind, id, JSON.stringify(value));
    if (kind !== "meta") this.changed(kind);
  }
  remove(kind: string, id: string) { this.state.prepare("DELETE FROM docs WHERE kind=? AND id=?").run(kind, id); this.changed(kind); }
  changed(what: string) { this.emit("event", { type: "changed", what }); }
  saveItem(i: Item) { this.put("item", String(i.id), i); }
  item(letter: string): Item {
    const i = this.items.find((x) => x.letter === letter);
    if (!i) throw new CaseError(`There is no evidence item ${letter}.`, 404);
    return i;
  }
  names: Names = { item: (letter) => this.items.find((x) => x.letter === letter.toUpperCase())?.id ?? null };
  letterOf(id: number) { return this.items[id - 1]?.letter ?? "?"; }

  // Intake --------------------------------------------------------------------------------------

  expect(d: { letter?: string; title: string; file: string; collectedBy: string; where: string; how: string; authority: Authority; sha256?: string }): Item {
    const rule = rules.rules[d.authority.type];
    if (!rule) throw new CaseError("Choose the type of legal authority.");
    const s = Date.parse(d.authority.start), e = Date.parse(d.authority.end);
    if (!(s < e)) throw new CaseError("The authority's end has to be after its start.");
    if (rule.onlyCoveredDevices && !d.authority.devices?.length) throw new CaseError(`${rule.label}: name at least one covered device.`);
    const id = this.items.length + 1;
    const letter = d.letter ?? String.fromCharCode(64 + ((id - 1) % 26) + 1) + (id > 26 ? Math.ceil(id / 26) : "");
    const authority = { ...d.authority, content: d.authority.content && rule.mayReadContent, devices: d.authority.devices ?? [] };
    const item: Item = {
      id, letter, title: d.title, fileName: d.file, collectedBy: d.collectedBy, where: d.where, how: d.how, authority, status: "expected", size: 0, sha256: "", copyVerified: "",
      stored: "", format: "", duplicateOf: "", sourceSha256: (d.sha256 ?? "").toLowerCase(), requests: [], receivedAt: "", stages: {}, holder: "intake", holderSince: now(), clockOffsetNs: "0", unsealed: false, opened: [], split: null, problems: [], error: "", timings: {}, settings: null,
    };
    if (rule.maxDays && (e - s) / 86_400_000 > rule.maxDays + 0.01) {
      item.problems.push({ id: "duration", kind: "duration", state: "open", title: "Authority runs longer than allowed", text: `${rule.label}s run at most ${rule.maxDays} days in these rules. The dates given cover ${Math.round((e - s) / 86_400_000)} days.`, suggestion: "Check the dates on the order." });
    }
    this.items.push(item);
    this.saveItem(item);
    this.custody.add("intake", "Delivery registered", letter, { title: d.title, file: d.file, collectedBy: d.collectedBy, where: d.where, how: d.how, authority, sha256OnDeliverySheet: item.sourceSha256 || "none given" });
    return item;
  }

  /** Takes in one file: hash while reading, copy into the evidence store, read the copy back and compare. */
  async receive(item: Item, source: Readable, size: number, role: Role): Promise<Item> {
    if (item.status !== "expected" && item.status !== "failed") throw new CaseError(`Item ${item.letter} was already received.`);
    item.status = "receiving";
    item.error = "";
    item.sha256 = item.copyVerified = "";
    item.size = size;
    this.saveItem(item);
    // One disk, one file at a time, the smallest first. Several at once would only slow each other down.
    const turn = { size, id: item.id };
    this.arrivals.push(turn);
    await new Promise((r) => setTimeout(r, 30));
    while (this.arrivals.active || this.arrivals.some((x) => x.size < turn.size || (x.size === turn.size && x.id < turn.id))) await new Promise((r) => setTimeout(r, 30));
    this.arrivals.active = true;
    this.arrivals.splice(this.arrivals.indexOf(turn), 1);
    const start = performance.now();
    item.receivedAt = now();
    const temp = path.join(this.dir, "evidence", `.receiving-${item.id}`);
    const hash = crypto.createHash("sha256");
    let done = 0, shown = 0;
    const report = (phase: string, n: number) => { if (n - shown > 16e6 || n === size) { shown = n; this.emit("event", { type: "receiving", item: item.letter, phase, done: n, size }); } };
    try {
      const out = await fs.promises.open(temp, "w");
      try {
        for await (const chunk of source) { const written = out.write(chunk); hash.update(chunk); await written; done += chunk.length; report("hash and copy", done); }
        await out.sync();
      } finally { await out.close(); }
      if (size && done !== size) throw new CaseError(`Only ${done} of ${size} bytes arrived.`);
      item.size = done;
      item.sha256 = hash.digest("hex");
      item.stages.received = now();
      this.custody.add(role, "Evidence received and hashed", item.letter, { file: item.fileName, bytes: done, sha256: item.sha256 });
      if (item.sourceSha256) {
        const same = item.sourceSha256 === item.sha256;
        item.problems = item.problems.filter((p) => p.kind !== "sourcehash");
        if (!same) item.problems.push({ id: "sourcehash", kind: "sourcehash", state: "open", title: "Not the file on the delivery sheet", text: `The collector wrote down the hash ${item.sourceSha256}. The file that arrived has ${item.sha256}. It is not the same file.`, suggestion: "Ask the collector before using this item." });
        this.custody.add(role, same ? "Hash matches the delivery sheet" : "Hash does not match the delivery sheet", item.letter, { deliverySheet: item.sourceSha256 });
      }
      shown = 0;
      const copy = await sha256File(temp, (n) => report("check copy", n));
      if (copy !== item.sha256) throw new CaseError("The stored copy does not match the delivery. Nothing was kept.");
      item.copyVerified = copy;
      item.stages.verified = now();
      item.timings.receive = (performance.now() - start) / 1000;
      const twin = this.items.find((x) => x !== item && x.sha256 === item.sha256 && x.stored);
      if (twin) {
        fs.rmSync(temp);
        item.status = "duplicate";
        item.duplicateOf = twin.letter;
        item.copyVerified = "";
        item.problems = [{ id: "duplicate", kind: "duplicate", state: "resolved", title: `Exact duplicate of item ${twin.letter}`, text: `The SHA-256 hash is the same as item ${twin.letter}, so the two files are identical, byte for byte. The delivery is recorded and the second copy was not kept.`, resolution: "Recorded, not processed twice" }];
        this.custody.add(role, "Duplicate delivery recorded", item.letter, { sameAs: twin.letter, sha256: item.sha256 });
      } else {
        const stored = path.join(this.dir, "evidence", `${item.sha256}.evidence`);
        fs.renameSync(temp, stored);
        fs.chmodSync(stored, 0o444);
        item.stored = path.basename(stored);
        item.status = "waiting";
        this.custody.add(role, "Copy stored read-only and checked against the first hash", item.letter, { sha256: copy });
      }
    } catch (e) {
      fs.rmSync(temp, { force: true });
      item.status = "failed";
      item.error = (e as Error).message;
      this.custody.add(role, "Intake failed", item.letter, { error: item.error });
    } finally { this.arrivals.active = false; }
    this.saveItem(item);
    if (item.status === "waiting") this.enqueue(item.id);
    return item;
  }

  receiveFile(item: Item, file: string, role: Role) { return this.receive(item, fs.createReadStream(file, { highWaterMark: 4 << 20 }), fs.statSync(file).size, role); }
  evidencePath(i: Item) { return path.join(this.dir, "evidence", i.stored); }
  partDir(i: Item) { return path.join(this.dir, "derived", "parts", String(i.id)); }

  // Pipeline ------------------------------------------------------------------------------------

  enqueue(id: number) {
    if (!this.queue.includes(id)) this.queue.push(id);
    this.running ??= this.drain().finally(() => { this.running = null; });
  }
  async settled() { while (this.running) await this.running; }

  private async drain() {
    await new Promise((r) => setTimeout(r, 50));
    const touched: Item[] = [];
    this.phase = "working";
    // A second file of exactly the same size as one that is here is most likely a duplicate: do not wait for it.
    const arriving = () => this.items.some((i) => i.status === "receiving" && !this.items.some((x) => x !== i && x.stored && x.size === i.size));
    while (this.queue.length || arriving()) {
      if (!this.queue.length) { await new Promise((r) => setTimeout(r, 100)); continue; }
      // Small deliveries first: they are ready while the big one is still on its way.
      this.queue.sort((a, b) => this.items[a - 1].size - this.items[b - 1].size);
      const item = this.items[this.queue.shift()! - 1];
      try { await this.process(item); touched.push(item); } catch (e) {
        this.early = null;
        item.status = "failed";
        item.error = (e as Error).message;
        this.custody.add("intake", "Processing failed", item.letter, { error: item.error });
        this.saveItem(item);
      }
    }
    this.work = null;
    if (touched.length) {
      this.phase = "analyzing";
      const t = performance.now();
      this.emit("event", { type: "phase", phase: "analyzing" });
      try {
        await this.analyzeAll();
        for (const i of touched) {
          i.status = "ready"; i.stages.analyzed = now(); i.holder = "analysis"; i.holderSince = now();
          i.timings.analyze = (performance.now() - t) / 1000;
          this.saveItem(i);
          this.custody.add("analysis", "Analysis finished", i.letter, { packetsDecoded: (i.split?.kept ?? 0) - (i.split?.undecoded ?? 0) });
        }
      } catch (e) {
        for (const i of touched) { i.status = "failed"; i.error = `Analysis failed: ${(e as Error).message}`; this.saveItem(i); }
        console.error(e);
      }
    }
    this.phase = "idle";
    this.emit("event", { type: "phase", phase: "idle" });
  }

  /** For cases that were analyzed before captures could be compared. */
  keepAnalysis() { this.put("derived", "analysis", this.analysis); }

  async analyzeAll() {
    this.analysis = await analyze(this);
    this.put("derived", "analysis", this.analysis);
  }

  private policy(i: Item): SplitPolicy {
    const rule = rules.rules[i.authority.type];
    return { start: nsOf(i.authority.start), end: nsOf(i.authority.end), content: i.authority.content && rule.mayReadContent, devices: rule.onlyCoveredDevices ? i.authority.devices ?? [] : [], opened: i.opened.map((o) => o.pair), unsealed: i.unsealed };
  }

  private async process(item: Item) {
    item.status = "working";
    this.saveItem(item);
    const began = performance.now();
    const work: Work = { item: item.id, letter: item.letter, phase: "split", started: Date.now(), fraction: 0, packets: 0, total: 0, rate: 0, lanes: [], partsDone: 0, partsTotal: 0 };
    this.work = work;
    const push = () => this.emit("event", { type: "work", work });
    push();
    const dir = this.partDir(item);
    await sharkd.forget(path.join(this.dir, "derived", "slices"));
    fs.rmSync(path.join(this.dir, "derived", "slices"), { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    fs.mkdirSync(dir, { recursive: true });

    let source = this.evidencePath(item);
    let format = detectFormat(source);
    item.format = format;
    const copy = path.join(dir, "readable.pcapng");
    if (format === "gzip") {
      await new Promise<void>((ok, fail) => fs.createReadStream(source).pipe(zlib.createGunzip()).on("error", fail).pipe(fs.createWriteStream(copy)).on("error", fail).on("finish", () => ok()));
      source = copy;
      format = detectFormat(source);
    }
    if (format === "other") {                 // any other format the engine can read
      const target = path.join(dir, "converted.pcapng");
      const r = spawnSync(tool("editcap"), ["-F", "pcapng", source, target], { env: engineEnv(), encoding: "utf8", windowsHide: true, timeout: 600_000 });
      if (r.status !== 0) throw new Error("This is not a capture file that the engine can read.");
      source = target;
    }
    const job: SplitJob = { source, outDir: dir, parts: CORES * 3, policy: this.policy(item), clockOffsetNs: item.clockOffsetNs, clockRate: item.clockRate, clockBaseNs: item.clockBaseNs };
    if (item.size < 3e6) job.parts = 4;
    const split = await splitInWorker(job, (packets, fraction) => { work.packets = packets; work.fraction = fraction; push(); });
    for (const f of ["readable.pcapng", "converted.pcapng"]) discard(path.join(dir, f));
    item.timings.split = (performance.now() - began) / 1000;
    this.early = { item, file: split.earlyFile, parts: split.parts };

    work.phase = "decode";
    work.total = split.kept;
    work.packets = 0;
    work.fraction = 0;
    work.partsTotal = split.parts.length;
    const width = CORES;
    work.lanes = Array.from({ length: width }, () => ({ part: "", done: 0, total: 0 }));
    const decodeStart = performance.now();
    const done = new Map<string, number>();
    let last = 0;
    const sorted = [...split.parts].sort((a, b) => b.packets - a.packets);
    const failures: { part: string; error: string; rows: number; packets: number }[] = [];
    const bad: number[] = [];
    await inParallel(sorted, width, async (part, lane) => {
      const l = work.lanes[lane];
      l.part = part.file; l.done = 0; l.total = part.packets;
      const nums: number[] = [];
      const r = await decodePartFully(path.join(dir, part.file), path.join(dir, `${part.file}.tsv`), (row) => {
        l.done = row;
        done.set(part.file, row);
        work.packets = [...done.values()].reduce((a, b) => a + b, 0);
        work.fraction = split.kept ? work.packets / split.kept : 1;
        work.rate = work.packets / ((performance.now() - decodeStart) / 1000);
        if (performance.now() - last > 100) { last = performance.now(); push(); }
      }, (seq) => { const at = placeOf(split.earlyFile, parseInt(part.file.slice(5), 10), seq); if (!at) return false; blankPacket(path.join(dir, part.file), at); nums.push(at.num); return true; });
      work.partsDone++;
      bad.push(...nums);
      if (!r.ok) failures.push({ part: part.file, error: r.error, rows: r.rows, packets: part.packets });
    });
    item.timings.decode = (performance.now() - decodeStart) / 1000;
    work.phase = "store";
    work.fraction = 1;
    push();
    const storeStart = performance.now();
    // Conversations get new numbers now, so whatever was made from the old ones goes.
    for (const t of ["zeek", "flow_out", "flow_ref"]) await this.facts.run(`DELETE FROM ${t}`);
    this.remove("meta", "zeek");
    for (const r of this.all("flowrun")) this.remove("flowrun", r.id);
    discard(path.join(this.dir, "derived", "flows"));
    await this.facts.loadItem(item.id, split.indexFile, sorted.map((p) => path.join(dir, `${p.file}.tsv`)));
    for (const p of split.parts) discard(path.join(dir, `${p.file}.tsv`));
    discard(split.indexFile);
    item.timings.store = (performance.now() - storeStart) / 1000;
    item.timings.searchable = (Date.now() - Date.parse(item.receivedAt)) / 1000;
    this.engineResults.clear();
    this.columns.clear();
    const { indexFile: _, earlyFile, ...rest } = split;
    item.split = { ...rest, undecoded: (await this.facts.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM packets WHERE item=${item.id} AND NOT decoded`)).n };
    this.early = null;
    discard(earlyFile);
    item.settings = decodeSettings();
    item.stages.processed = now();
    this.findProblems(item, failures, bad.sort((a, b) => a - b));
    this.saveItem(item);
    this.custody.add("intake", "Processed", item.letter, {
      packets: split.packets, decoded: split.kept - (item.split.undecoded ?? 0), notDecoded: item.split.undecoded ?? 0, sealed: split.sealed, cutToAddressing: split.stripped, engine: (item.settings as any).engine, clockCorrectionSeconds: Number(BigInt(item.clockOffsetNs)) / 1e9,
    });
  }

  private findProblems(item: Item, failures: { part: string; error: string; rows: number; packets: number }[], bad: number[]) {
    const s = item.split!;
    const keep = item.problems.filter((p) => ["duration", "duplicate", "sourcehash"].includes(p.kind));
    const old = new Map(item.problems.map((p) => [p.id, p]));
    const add = (p: Problem) => keep.push(p);
    const count = (n: number) => n.toLocaleString("en-US");
    if (s.truncated) add({ id: "truncated", kind: "truncated", state: "info", title: "The file is cut off", text: s.packets ? `${s.problem} The ${count(s.packets)} packets before that point are complete and were used. ${count(s.bytesLeft)} bytes at the end could not be read.` : `${s.problem} Not one complete packet is in it.`, suggestion: "Ask the source whether a complete copy exists." });
    if (item.clockOffsetNs !== "0") add({ ...(old.get("clock") ?? { id: "clock", kind: "clock", title: "The collection clock was wrong", text: "" }), state: "resolved" } as Problem);
    else if (s.clock && absBig(BigInt(s.clock.medianNs)) >= 5_000_000_000n) {
      const seconds = Math.round(Number(BigInt(s.clock.medianNs)) / 1e9);
      add({ id: "clock", kind: "clock", state: "open", title: `The collection clock was ${spell(Math.abs(seconds))} ${seconds > 0 ? "slow" : "fast"}`,
        text: `${s.clock.samples} answers from a time server inside this capture disagree with the capture's own time stamps, all by the same amount (they differ by ${(Number(BigInt(s.clock.spreadNs)) / 1e6).toFixed(0)} ms at most).`,
        suggestion: `Add ${seconds} seconds to every time stamp`, proof: { filter: `wr.item == "${item.letter}" && ntp && frame.number in {${s.clock.packets.join(", ")}}` } });
    }
    if (s.sealed) {
      const hours = (Number(BigInt(s.sealedLast) - BigInt(s.sealedFirst)) / 3.6e12);
      add({ id: "sealed", kind: "sealed", state: old.get("sealed")?.state === "resolved" ? "resolved" : "open", resolution: old.get("sealed")?.resolution, title: `${count(s.sealed)} packets are outside the authorized dates`,
        text: `They cover ${hours.toFixed(0)} hours, from ${isoNs(s.sealedFirst)} to ${isoNs(s.sealedLast)}. The authority ends at ${item.authority.end.replace("T", " ").replace(/:00Z$/, " UTC")}. They are sealed: counted, never decoded, not searchable.`, suggestion: "Review records a decision." });
    }
    if (s.hidden) add({ id: "hidden", kind: "hidden", state: "info", title: `${count(s.hidden)} packets belong to people the order does not cover`, text: `Only addressing was kept for them. The order covers ${(item.authority.devices ?? []).join(", ")}. An analyst can ask to open one conversation, with a reason. Review decides, and both go into the custody log.` });
    if (!item.authority.content) add({ id: "content", kind: "content", state: "info", title: "Addressing only", text: `This authority does not allow reading content. ${count(s.stripped)} packets were cut down to addresses, ports, sizes and times before anything was decoded.` });
    if (bad.length) add({ id: "stops", kind: "decoder", state: "info", title: `${bad.length === 1 ? "One packet stops" : `${count(bad.length)} packets stop`} the decoder`, text: `Wireshark's decoder gets stuck or crashes on packet${bad.length === 1 ? "" : "s"} ${bad.slice(0, 25).map(count).join(", ")}. ${bad.length === 1 ? "It is" : "They are"} listed as "not decoded" with ${bad.length === 1 ? "its" : "their"} bytes, and everything else was decoded. Damaged packets do this, and so can packets that somebody made to blind the tools of an analyst.` });
    for (const f of failures) add({ id: `decoder-${f.part}`, kind: "decoder", state: "info", title: "Part of this item could not be decoded", text: `The decoder stopped on ${f.part} after ${count(f.rows)} of ${count(f.packets)} packets (${f.error}). The rest are listed with addresses and times missing, marked "not decoded". Other parts are complete.` });
    item.problems = keep;
  }

  // Decisions -----------------------------------------------------------------------------------

  private idle() { if (this.phase !== "idle") throw new CaseError("Evidence is being processed. Try again when it has finished.", 409); }

  applyClock(letter: string, role: Role) {
    this.idle();
    const item = this.item(letter);
    if (!["intake", "review"].includes(role)) throw new CaseError("Intake or Review can correct a clock.", 403);
    const p = item.problems.find((x) => x.id === "clock");
    if (!p || p.state !== "open" || !item.split?.clock) throw new CaseError("There is no open clock problem on this item.");
    const seconds = Math.round(Number(BigInt(item.split.clock.medianNs)) / 1e9);
    item.clockOffsetNs = String(BigInt(seconds) * 1_000_000_000n);
    p.state = "resolved";
    p.resolution = `${ROLES[role]} added ${seconds} seconds to every time stamp in the results. The evidence file was not changed.`;
    this.custody.add(role, "Clock correction applied to the results, not to the evidence", letter, { seconds, samples: item.split.clock.samples });
    this.reprocess(item);
  }

  /** Moves the clock of one item in the results. The evidence file keeps its times. */
  shiftClock(item: Item, addNs: bigint, rate: number, atNs: bigint, title: string, resolution: string, role: Role, details: Record<string, unknown>) {
    this.idle();
    // Times are corrected as offset + rate * (time - base). A further correction, given at another time, is brought to the same base.
    const base = BigInt(item.clockBaseNs ?? atNs), total = BigInt(item.clockOffsetNs) + addNs + BigInt(Math.round(rate * Number(base - atNs)));
    item.clockOffsetNs = String(total); item.clockRate = (item.clockRate ?? 0) + rate; item.clockBaseNs = String(base);
    if (title === "") { item.clockOffsetNs = "0"; delete item.clockRate; delete item.clockBaseNs; }
    item.problems = item.problems.filter((p) => p.id !== "clock");
    if (title !== "") item.problems.push({ id: "clock", kind: "clock", state: "resolved", title, text: "Two captures recorded the same packets at different times. Their clocks cannot both have been right.", resolution });
    this.custody.add(role, "Clock lined up with another capture, in the results and not in the evidence", item.letter, { ...details, totalNanoseconds: item.clockOffsetNs });
    this.saveItem(item);
    this.queueShift.push(item.id);
    if (this.queueShift.length === 1) setTimeout(() => { for (const id of this.queueShift.splice(0)) { const i = this.items[id - 1]; i.status = "waiting"; this.saveItem(i); this.enqueue(id); } }, 0);
  }
  private queueShift: number[] = [];
  /** Takes every correction of an item's clock back. */
  resetClock(letter: string, role: Role) {
    if (!["intake", "review"].includes(role)) throw new CaseError("Intake or Review can correct a clock.", 403);
    const item = this.item(letter);
    if (item.clockOffsetNs === "0" && !item.clockRate) throw new CaseError("The clock of this item was not corrected.");
    this.shiftClock(item, -BigInt(item.clockOffsetNs), 0, 0n, "", "", role, { takenBack: true });
  }

  decideSealed(letter: string, open: boolean, reason: string, role: Role) {
    this.idle();
    const item = this.item(letter);
    if (role !== rules.whoMayDecideOnSealed) throw new CaseError("Only Review can decide on sealed packets.", 403);
    if (reason.trim().length < 10) throw new CaseError("Write down the reason for this decision (at least 10 characters).");
    const p = item.problems.find((x) => x.id === "sealed");
    if (!p) throw new CaseError("This item has no sealed packets.");
    p.state = "resolved";
    p.resolution = open ? `Opened by Review: ${reason}` : `Review keeps them sealed: ${reason}`;
    this.custody.add(role, open ? "Sealed packets opened" : "Sealed packets stay sealed", letter, { packets: item.split?.sealed, reason });
    if (open) { item.unsealed = true; this.reprocess(item); } else this.saveItem(item);
  }

  openHidden(letter: string, pair: string, reason: string, role: Role) {
    this.idle();
    const item = this.item(letter);
    if (role !== rules.whoMayOpenHidden) throw new CaseError("Only Review can open hidden traffic. Network Analysis can ask for it.", 403);
    if (reason.trim().length < 10) throw new CaseError("Write down why this traffic has to be opened (at least 10 characters).");
    const packets = item.split?.hiddenPairs.find(([p]) => p === pair)?.[1];
    if (!packets) throw new CaseError("There is no hidden traffic between these two addresses.");
    if (!item.authority.content) throw new CaseError("This authority never allows reading content.", 403);
    item.opened.push({ pair, reason, role, time: now() });
    this.custody.add(role, "Hidden traffic opened", letter, { between: pair.split("|"), packets, reason, authority: item.authority.reference });
    this.reprocess(item);
  }

  /** An analyst asks. Nothing is opened until Review says so. */
  askToOpen(letter: string, pair: string, reason: string, role: Role) {
    const item = this.item(letter), packets = item.split?.hiddenPairs.find(([p]) => p === pair)?.[1];
    if (!rules.whoMayAskToOpenHidden.includes(role)) throw new CaseError("Network Analysis can ask for hidden traffic.", 403);
    if (reason.trim().length < 10) throw new CaseError("Write down why this traffic has to be opened (at least 10 characters).");
    if (!packets) throw new CaseError("There is no hidden traffic between these two addresses.");
    if (item.requests.some((r) => r.pair === pair && r.status === "open")) throw new CaseError("This has been asked already. Review has not decided yet.");
    item.requests.push({ id: crypto.randomBytes(5).toString("hex"), pair, packets, reason, role, person: this.custody.person, time: now(), status: "open", answer: "" });
    this.custody.add(role, "Asked Review to open hidden traffic", letter, { between: pair.split("|"), packets, reason });
    this.saveItem(item);
  }

  answerRequest(letter: string, id: string, approve: boolean, answer: string, role: Role) {
    const item = this.item(letter), r = item.requests.find((x) => x.id === id && x.status === "open");
    if (role !== rules.whoMayOpenHidden) throw new CaseError("Only Review decides about hidden traffic.", 403);
    if (!r) throw new CaseError("This request has been decided already.");
    if (answer.trim().length < 10) throw new CaseError("Write down the reason for this decision (at least 10 characters).");
    if (approve) this.idle();
    r.status = approve ? "approved" : "refused";
    r.answer = answer;
    if (approve) this.openHidden(letter, r.pair, `${answer} (asked for because: ${r.reason})`, role);
    else { this.custody.add(role, "Request to open hidden traffic refused", letter, { between: r.pair.split("|"), packets: r.packets, reason: answer }); this.saveItem(item); }
  }

  private reprocess(item: Item) { item.status = "waiting"; this.saveItem(item); this.enqueue(item.id); }

  setHolder(letter: string, holder: Role, role: Role) {
    const i = this.item(letter);
    if (i.holder === holder) return;
    i.holder = holder; i.holderSince = now();
    this.custody.add(role, `Handed to ${ROLES[holder]}`, letter);
    this.saveItem(i);
  }

  /** Hashes every stored original again and walks the custody chain. */
  async verifyEvidence(role: Role, onProgress?: (letter: string, fraction: number) => void) {
    const results: { letter: string; expected: string; actual: string; ok: boolean }[] = [];
    for (const i of this.items) {
      if (!i.stored) continue;
      const file = this.evidencePath(i);
      const actual = fs.existsSync(file) ? await sha256File(file, (n) => onProgress?.(i.letter, n / i.size)) : "missing";
      results.push({ letter: i.letter, expected: i.sha256, actual, ok: actual === i.sha256 });
    }
    const chain = this.custody.verify();
    const ok = chain.ok && results.every((r) => r.ok);
    // A broken log is reported, not extended: adding to it would hide where it broke.
    if (chain.ok) this.custody.add(role, ok ? "Evidence checked: every hash matches" : "Evidence checked: a hash does not match", "", { items: results.map((r) => ({ item: r.letter, ok: r.ok })) });
    return { ok, time: now(), results, chain };
  }

  // Search --------------------------------------------------------------------------------------

  /** Turns a display filter into SQL. Engine answers are stored, so each is worked out once. */
  async where(filter: string, only?: "engine"): Promise<{ sql: string; by: "database" | "engine" | "both"; ms: number }> {
    const start = performance.now();
    const p = plan(filter, this.names, only);
    if (!p.engine) return { sql: p.sql, by: "database", ms: 0 };
    const reason = await checkFilter(p.engine);
    if (reason) throw new FilterError(reason);
    const table = `eng_${p.key}`;
    let job = this.engineResults.get(p.key + (p.sql === "true" ? "" : p.sql));
    if (!job) {
      job = this.runEngineFilter(p.engine, p.sql, `${table}_${crypto.createHash("sha1").update(p.sql).digest("hex").slice(0, 6)}`);
      this.engineResults.set(p.key + (p.sql === "true" ? "" : p.sql), job);
      job.catch(() => this.engineResults.delete(p.key + (p.sql === "true" ? "" : p.sql)));
    }
    const name = await job;
    return { sql: `(${p.sql}) AND id IN (SELECT id FROM ${name})`, by: p.sql === "true" ? "engine" : "both", ms: performance.now() - start };
  }

  private async runEngineFilter(filter: string, narrow: string, table: string): Promise<string> {
    const parts = await this.facts.rows<{ item: number; part: number; n: number }>(`SELECT item, part, count(*)::INTEGER n FROM packets WHERE ${narrow} GROUP BY 1,2 ORDER BY 3 DESC`);
    const tmp = path.join(this.dir, "derived", `${table}.csv`);
    const bytes = byteSearch(filter), fileOf = (p: { item: number; part: number }) => path.join(this.partDir(this.items[p.item - 1]), `part-${String(p.part).padStart(2, "0")}.pcapng`);
    const found = bytes ? await searchParts(parts.map((p) => ({ key: `${p.item}/${p.part}`, file: fileOf(p), size: fs.statSync(fileOf(p)).size })), bytes, CORES) : null;
    const results = found ? parts.map((p) => ({ ...p, rows: found.get(`${p.item}/${p.part}`) ?? [], error: "" })) : await inParallel(parts, CORES, async (p) => {
      const file = path.join(this.partDir(this.items[p.item - 1]), `part-${String(p.part).padStart(2, "0")}.pcapng`);
      return { ...p, ...(await filterPart(file, filter)) };
    });
    const bad = results.find((r) => r.error && !r.rows.length);
    if (bad) throw new FilterError(`The engine could not run this filter: ${bad.error.split("\n")[0]}`);
    fs.writeFileSync(tmp, results.map((r) => r.rows.map((n) => `${r.item},${r.part},${n}\n`).join("")).join(""));
    await this.facts.run(`CREATE OR REPLACE TABLE ${table} AS SELECT p.id FROM read_csv(${quote(tmp.replace(/\\/g, "/"))}, header=false, auto_detect=false, columns={'item':'INTEGER','part':'SMALLINT','seq':'INTEGER'}) e JOIN packets p USING (item, part, seq)`);
    discard(tmp);
    return table;
  }

  private columns = new Map<string, Promise<{ sql: string; num: boolean }>>();
  /** Any field of the engine as a column. What the database does not keep is asked from the engine once, for every packet. */
  column(field: string): Promise<{ sql: string; num: boolean }> {
    const own: Record<string, [string, boolean]> = { "frame.number": ["num", true], "frame.len": ["len", true], "frame.cap_len": ["caplen", true], "tcp.port": ["concat_ws(', ', tcp_srcport, tcp_dstport)", false], "udp.port": ["concat_ws(', ', udp_srcport, udp_dstport)", false] };
    if (own[field]) return Promise.resolve({ sql: own[field][0], num: own[field][1] });
    const spec = BY_FIELD.get(field);
    if (spec && spec.type !== "flag") return Promise.resolve({ sql: spec.column, num: ["num", "big", "real"].includes(spec.type) });
    if (!/^[a-zA-Z][\w.-]{1,120}$/.test(field) || field.startsWith("wr.")) return Promise.reject(new CaseError("That cannot be a column."));
    let job = this.columns.get(field);
    if (!job) {
      job = this.engineColumn(field);
      this.columns.set(field, job);
      job.catch(() => this.columns.delete(field));
    }
    return job;
  }
  private async engineColumn(field: string) {
    const reason = await checkFilter(field);
    if (reason) throw new CaseError(reason);
    const parts = await this.facts.rows<{ item: number; part: number }>(`SELECT item, part, count(*) n FROM packets GROUP BY 1,2 ORDER BY 3 DESC`), table = `col_${crypto.createHash("sha1").update(field).digest("hex").slice(0, 14)}`, files: string[] = [];
    try {
      await inParallel(parts, CORES, async (p) => {
        const out = path.join(this.dir, "derived", `${table}-${p.item}-${p.part}.tsv`);
        files.push(out);
        const r = await columnPart(path.join(this.partDir(this.items[p.item - 1]), `part-${String(p.part).padStart(2, "0")}.pcapng`), field, out);
        if (!r.ok) throw new CaseError(`The engine could not read this field: ${r.error}`);
      });
      const list = files.filter((f) => fs.statSync(f).size > 0).map((f) => quote(f.replace(/\\/g, "/")));
      await this.facts.run(`CREATE OR REPLACE TABLE ${table} AS SELECT p.id, left(e.value, 400) AS value FROM (SELECT *, regexp_extract(filename, '-(\\d+)-(\\d+)\\.tsv$', 1)::INTEGER item, regexp_extract(filename, '-(\\d+)-(\\d+)\\.tsv$', 2)::SMALLINT part FROM read_csv([${list.join(",")}], header=false, auto_detect=false, delim='\t', quote='', escape='', nullstr='', filename=true, ignore_errors=true, strict_mode=false, max_line_size=33554432, columns={'seq':'INTEGER','value':'VARCHAR'})) e JOIN packets p USING (item, part, seq) WHERE e.value IS NOT NULL`);
    } finally { for (const f of files) discard(f); }
    const kind = await this.facts.one<{ num: boolean }>(`SELECT COALESCE(bool_and(TRY_CAST(value AS DOUBLE) IS NOT NULL), false) num FROM (SELECT value FROM ${table} LIMIT 2000)`);
    return { sql: `(SELECT any_value(x.value) FROM ${table} x WHERE x.id = packets.id)`, num: kind.num };
  }

  packetIds(letter: string, nums: number[]) { const i = this.item(letter); return nums.map((n) => packetId(i.id, n)); }
  describeId(id: number) { const { item, num } = fromId(id); return { item: this.letterOf(item), num }; }
}

const absBig = (v: bigint) => (v < 0n ? -v : v);
export const isoNs = (ns: string | bigint) => new Date(Number(BigInt(ns) / 1_000_000n)).toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
export function spell(seconds: number) {
  const h = Math.floor(seconds / 3600), m = Math.floor((seconds % 3600) / 60), s = Math.round(seconds % 60);
  const unit = (n: number, w: string) => (n ? `${n} ${w}${n === 1 ? "" : "s"}` : "");
  return [unit(h, "hour"), unit(m, "minute"), unit(s, "second")].filter(Boolean).join(" ") || "0 seconds";
}

function splitInWorker(job: SplitJob, onProgress: (packets: number, fraction: number) => void): Promise<SplitResult> {
  return new Promise((resolve, reject) => {
    const w = new Worker(new URL("./split-worker.mjs", import.meta.url), { workerData: job });
    w.on("message", (m) => { if (m.result) resolve(m.result); else onProgress(m.packets, m.fraction); });
    w.on("error", reject);
    w.on("exit", (code) => { if (code) reject(new Error(`The splitter ended with code ${code}.`)); });
  });
}
