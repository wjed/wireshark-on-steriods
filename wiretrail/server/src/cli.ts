// Command line: builds the finished demo case, or takes in a folder with a case.json.
// SPDX-License-Identifier: GPL-2.0-or-later
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Case } from "./case.ts";
import { DATA, ROOT } from "./config.ts";
import { setMemoryLimit, sharkd, stopEngines } from "./engine.ts";
import { packetDetail } from "./slices.ts";
import { makeEvent, makeHuge, makeSamples } from "./samples.ts";
import { packetList } from "./views.ts";
import { startZeek, zeekVersion } from "./zeek.ts";

/** Runs a delivery folder through the same pipeline the app uses. */
export async function takeIn(folder: string, id: string, opts: { decide?: boolean; log?: (s: string) => void } = {}): Promise<Case> {
  const log = opts.log ?? console.log;
  const sheet = JSON.parse(fs.readFileSync(path.join(folder, "case.json"), "utf8"));
  fs.rmSync(path.join(DATA, "cases", id), { recursive: true, force: true });
  const c = await Case.open(id, { id, name: sheet.name, summary: sheet.summary, question: sheet.question, timeNote: sheet.timeNote, created: new Date().toISOString(), deliveryFolder: folder, demo: true, first: path.basename(folder) === "amber-heron" });
  for (const i of sheet.items) c.expect(i);
  await Promise.all(c.items.map(async (i, n) => { await new Promise((r) => setTimeout(r, n * 30)); await c.receiveFile(i, path.join(folder, i.fileName), "intake"); }));
  await c.settled();
  for (const i of c.items) log(`${i.letter} ${i.status} ${i.error} ${JSON.stringify(i.timings)}`);
  if (opts.decide) {
    for (const i of c.items) if (i.problems.some((p) => p.kind === "clock" && p.state === "open")) c.applyClock(i.letter, "intake");
    await c.settled();
    for (const i of c.items) if (i.problems.some((p) => p.kind === "sealed" && p.state === "open")) c.decideSealed(i.letter, false, "Set while the demonstration was prepared: the order does not cover these hours.", "review");
  }
  return c;
}

if (process.env.WIRETRAIL_CORES) os.setPriority(os.constants.priority.PRIORITY_BELOW_NORMAL);
const [cmd, folder, id] = process.argv.slice(2);
if (cmd === "analyze") {              // only the analysis again, for work on the detectors
  const c = await Case.open(folder);
  await c.settled();
  await c.analyzeAll();
  show(c);
} else if (cmd === "take-in" || cmd === "demo") {
  const from = folder ?? path.join(DATA, "demo", "amber-heron");
  const c = await takeIn(from, id ?? path.basename(from), { decide: true });
  if (zeekVersion()) { const z = await startZeek(c, "analysis"); console.log(`Zeek ${z.version}: ${z.lines.toLocaleString("en-US")} log lines in ${z.seconds.toFixed(0)} s, ${z.tied} of ${z.tieable} tied to their packets`); }
  fs.writeFileSync(path.join(DATA, "cases", c.info.id, "finished"), "");
  show(c);
} else if (cmd === "zeek" && folder) {     // Zeek again on a finished case
  const c = await Case.open(folder), z = await startZeek(c, "analysis");
  console.log(`${z.lines} lines, ${z.tied} of ${z.tieable} tied, ${z.seconds.toFixed(0)} s`);
  c.close();
} else if (cmd === "samples") { const c = await Case.open("silent-harbor"); await makeSamples(c); c.close(); }
else if (cmd === "event") { const c = await Case.open("silent-harbor"); await makeEvent(c); c.close(); }
else if (cmd === "huge") { const t = performance.now(), n = Math.round(Number(folder ?? 5) * 1e6), f = await makeHuge(n); console.log(`${f}\n${(fs.statSync(f).size / 1e9).toFixed(2)} GB in ${((performance.now() - t) / 1000).toFixed(0)} s`); }
else if (cmd === "ai-test") await aiTest(folder ?? "silent-harbor");
else if (cmd === "measure") await measure(folder ?? path.join(DATA, "demo", "silent-harbor"));

/** Asks the local model questions whose right answer is known, and lets it draft every event. */
async function aiTest(id: string) {
  const ai = await import("./ai.ts"), c = await Case.open(id);
  await c.settled();
  const lap = "ip.src == 10.20.10.31", QUESTIONS: [string, string][] = [
    ["What did this laptop send on Tuesday night?", `${lap} && frame.time >= "2026-03-03 18:00:00" && frame.time < "2026-03-04 06:00:00"`], ["Which name lookups contained metrics-cdn?", 'dns.qry.name contains "metrics-cdn"'],
    ["Show me logins where the password can be read.", 'ftp.request.command == "PASS" || urlencoded-form.key == "password"'], ["Show me the phone call.", "sip || rtp"], ["What did the home connection send to the relay server files.tidewater-relay.example?", "ip.src == 198.51.100.200 && ip.dst == 203.0.113.80"],
    ["Show everything between the laptop and the file server 10.20.1.20.", "ip.addr == 10.20.10.31 && ip.addr == 10.20.1.20"], ["Which DNS questions did the laptop ask at the company on March 4?", `${lap} && dns.flags.response == 0 && frame.time >= "2026-03-04 00:00:00" && frame.time < "2026-03-05 00:00:00"`],
    ["Which web requests carried a cookie that contains hl_uid?", 'http.cookie contains "hl_uid"'], ["Show packets over 1400 bytes that went to 203.0.113.80.", "frame.len > 1400 && ip.dst == 203.0.113.80"], ["Show connection resets.", "tcp.flags.reset == 1"], ["Who contacted sync.northpier-cloud.example?", "ip.dst == 198.51.100.77"],
    ["What did the laptop do on the shared office Wi-Fi between 10 and 11 in the morning?", 'ip.addr == 10.77.0.58 && frame.time >= "2026-03-05 10:00:00" && frame.time < "2026-03-05 11:00:00"'], ["Was the design file copied over FTP? Show the transfer.", "ftp-data"], ["Show all emails with the subject Invoice question.", 'imf.subject contains "Invoice question"'],
  ];
  // Asked only after the instructions were final, so that they could not be written to fit.
  const FRESH: [string, string][] = [
    ["What did the laptop receive on Monday afternoon between 13:00 and 14:00?", 'ip.dst == 10.20.10.31 && frame.time >= "2026-03-02 13:00:00" && frame.time < "2026-03-02 14:00:00"'], ["Show all TLS handshakes that name drop.graypier.example.", 'tls.handshake.extensions_server_name == "drop.graypier.example"'],
    ["Show web requests with the POST method.", 'http.request.method == "POST"'], ["Which machines asked for an address with DHCP?", "dhcp"], ["What went from the relay server 203.0.113.80 to 192.0.2.150?", "ip.src == 203.0.113.80 && ip.dst == 192.0.2.150"], ["Show traffic on port 25.", "tcp.port == 25"],
    ["What did the backup server 10.20.1.30 send on March 7?", 'ip.src == 10.20.1.30 && frame.time >= "2026-03-07 00:00:00" && frame.time < "2026-03-08 00:00:00"'], ["Show everything in the relay server capture.", 'wr.item == "C"'], ["Show the login to the web mail.", 'http.request.uri contains "login"'], ["Which packets mention the file KB-7_sensor_head_design.zip in an FTP command?", 'ftp.request.arg contains "KB-7_sensor_head_design.zip"'],
  ];
  // About another case, in the words of an investigator, and written after everything else.
  const MUSEUM: [string, string][] = [
    ["What did the facilities computer MHM-FAC-02 send to telemetry.climate-sync.example?", "ip.src == 10.60.10.52 && ip.dst == 198.51.100.23"], ["Show me everything between 2:10 and 2:20 in the morning on May 16.", 'frame.time >= "2026-05-16 02:10:00" && frame.time < "2026-05-16 02:20:00"'],
    ["When did the guard's computer MHM-SEC-01 talk to the video system 10.60.20.5?", "ip.addr == 10.60.10.12 && ip.addr == 10.60.20.5"], ["Show the chat messages.", "wr.proto == \"IRC\""], ["Show the commands to the door controller 10.60.20.100.", "ip.dst == 10.60.20.100"],
    ["Which files did MHM-FAC-02 copy from the file server 10.60.1.20?", "ip.addr == 10.60.10.52 && ip.addr == 10.60.1.20"], ["What did LT-FINCH do in the museum on Wednesday afternoon?", "ip.addr == 10.60.50.23"], ["Show the phone call from the motel.", "sip || rtp"],
    ["Who logged in as r.okafor?", 'http.authbasic contains "r.okafor"'], ["What did camera 5 send on May 16?", 'ip.src == 10.60.20.25 && frame.time >= "2026-05-16 00:00:00" && frame.time < "2026-05-17 00:00:00"'], ["Which name lookups contained paperlantern?", 'dns.qry.name contains "paperlantern"'], ["Show the message that was sent to curator@velvetmarch.example.", 'urlencoded-form.value contains "curator@velvetmarch.example"'],
  ];
  // Written after the model had been given the findings, and never used to change anything.
  const LAST: [string, string][] = [
    ["Show the scan of the network.", 'wr.item == "A" && ip.addr == 10.60.10.52 && tcp.len == 0 && frame.time >= "2026-05-12 22:04:00" && frame.time < "2026-05-12 22:06:30"'], ["Where did the floor plan go? Show the upload.", "ip.addr == 10.60.10.52 && ip.addr == 203.0.113.150"], ["What did the guard's computer do on May 15?", 'ip.addr == 10.60.10.12 && frame.time >= "2026-05-15 00:00:00" && frame.time < "2026-05-16 00:00:00"'],
    ["Which cameras stopped sending?", "ip.src in {10.60.20.25, 10.60.20.26, 10.60.20.27}"], ["Show everything LT-FINCH sent.", "ip.src == 10.60.50.23 || ip.src == 10.88.0.31"], ["Show all web requests to post.driftwood.example.", 'http.host == "post.driftwood.example" && http.request'], ["Which computers asked for the time (NTP)?", "udp.port == 123"],
    ["Show the log messages that mention r.okafor.", 'wr.proto == "Syslog" && _ws.col.info contains "r.okafor"'], ["What came from telemetry.climate-sync.example after midnight on May 16?", 'ip.src == 198.51.100.23 && frame.time >= "2026-05-16 00:00:00"'], ["Show the program that was downloaded.", "ip.addr == 10.60.10.52 && ip.addr == 192.0.2.44"], ["What did magpie write from home?", "ip.src == 198.51.100.231 && tcp.port == 6667"], ["Show TLS connections to drop.paperlantern.example.", "ip.addr == 203.0.113.150 && tls"],
  ];
  if (process.argv.includes("--last")) QUESTIONS.splice(0, QUESTIONS.length, ...LAST);
  if (process.argv.includes("--museum")) QUESTIONS.splice(0, QUESTIONS.length, ...MUSEUM);
  if (process.argv.includes("--fresh")) QUESTIONS.splice(0, QUESTIONS.length, ...FRESH);
  const t0 = performance.now();
  await ai.start();
  console.log("model ready after", ((performance.now() - t0) / 1000).toFixed(0), "s:", (await ai.status()).model);
  let near = 0, right = 0, first = 0, valid = 0;
  const times: number[] = [];
  for (const [q, want] of QUESTIONS) {
    const r = await ai.ask(c, q).catch((e) => ({ filter: "", tries: [], seconds: 0, error: e.message }) as any);
    times.push(r.seconds);
    if (r.tries[0] && !r.tries[0].problem) first++;
    let score = 0;
    if (r.filter) { valid++; const x = (await c.where(r.filter)).sql, y = (await c.where(want)).sql, n = await c.facts.one(`SELECT count(*) FILTER ((${x}) AND (${y}))::INTEGER b, count(*) FILTER (${x})::INTEGER x, count(*) FILTER (${y})::INTEGER y FROM packets`); score = n.b ? (2 * n.b) / (n.x + n.y) : 0; }
    if (score > 0.97) right++; else if (score > 0.4) near++;
    console.log(score > 0.97 ? "  right" : `  ${score.toFixed(2)} `, `${r.seconds}s`, q, "\n         ", r.filter || r.error || JSON.stringify(r.tries));
  }
  console.log(`filters: ${valid} of ${QUESTIONS.length} accepted by the engine, ${first} at the first try, ${right} select exactly the right packets, ${near} more a good part of them or somewhat too many. Middle time ${[...times].sort((a, b) => a - b)[times.length >> 1]} s`);
  if (process.argv.includes("--no-drafts")) { ai.stop(); c.close(); stopEngines(); process.exit(0); }
  let kept = 0, all = 0;
  for (const e of c.analysis!.story) if (e.alerts.length) { const d = await ai.draft(c, e.id).catch((x) => { console.log("  draft failed:", x.message); return null; }); if (!d) continue; console.log(`\n${e.title} (${d.seconds}s)`); for (const x of d.claims) { all++; if (x.ok) kept++; console.log(x.ok ? "   ok  " : "   DROP", x.text, x.ok ? "" : `<- ${x.why}`); } }
  console.log(`drafts: ${kept} of ${all} claims match their facts`);
  ai.stop();
  c.close();
  stopEngines();
  process.exit(0);
}

/** Times the old way and the new way on the same capture, on this PC, and stores the result for the closing screen. */
async function measure(from: string) {
  const sheet = JSON.parse(fs.readFileSync(path.join(from, "case.json"), "utf8")), a = sheet.items[0], file = path.join(from, a.file), time = async <T>(run: () => Promise<T>) => { const t = performance.now(); await run(); return (performance.now() - t) / 1000; };
  const middle = (x: number[]) => [...x].sort((p, q) => p - q)[x.length >> 1], filters = ["dns", "http.request", "ip.addr == 10.20.10.31", "tcp.port == 443", "tls.handshake.type == 1", "dns.qry.name contains \"metrics\"", "tcp.flags.reset == 1"];
  console.log("Old way: the whole capture in Wireshark's engine, one filter after another.");
  let memory = 0;
  setMemoryLimit(12e9);
  const old = await sharkd.use("", async (s) => {
    const open = await time(() => s.call("load", { file: file.replace(/\\/g, "/") }, 600_000));
    const each: number[] = [];
    for (const f of filters) each.push(await time(() => s.call("frames", { filter: f, limit: 50 }, 600_000)));
    memory = s.memory();
    return { open, each };
  });
  await sharkd.forget("");
  console.log("  open", old.open.toFixed(1), "s, filters", old.each.map((x) => x.toFixed(1)).join(" "), "s, memory", (memory / 1e9).toFixed(2), "GB");
  console.log("New way: the same file through intake.");
  const id = "measure";
  fs.rmSync(path.join(DATA, "cases", id), { recursive: true, force: true });
  const c = await Case.open(id, { id, name: "Measurement", summary: "", question: "", created: new Date().toISOString() });
  const i = c.expect(a);
  await c.receiveFile(i, file, "intake");
  let peak = 0;
  const watch = setInterval(() => { peak = Math.max(peak, process.memoryUsage().rss); }, 250);
  await c.settled();
  const now: number[] = [], packets: number[] = [];
  for (const f of filters) { await packetList(c, f, 0, 200); now.push((await packetList(c, f, 0, 200)).ms / 1000); }
  for (const x of await c.facts.rows<{ num: number }>("SELECT num FROM packets USING SAMPLE 40")) packets.push(await time(() => packetDetail(c, "A", x.num)));
  clearInterval(watch);
  const truth = JSON.parse(fs.readFileSync(path.join(from, "truth.json"), "utf8"));
  const rare: number[] = [];
  for (const f of ["tcp.analysis.flags", "ip.hdr_len > 20", 'frame contains "password"']) { const t = performance.now(); await packetList(c, f, 0, 200); rare.push((performance.now() - t) / 1000); }
  const result = {
    date: new Date().toISOString().slice(0, 10), computer: `${os.cpus()[0].model.trim()}, ${Math.round(os.totalmem() / 2 ** 30)} GB of memory`, packets: truth.items.A.packets, bytes: truth.items.A.bytes,
    old: { open: +old.open.toFixed(1), filter: +middle(old.each).toFixed(1), filters: old.each.map((x) => +x.toFixed(1)), memoryGb: +(memory / 1e9).toFixed(1), how: "sharkd, Wireshark's own engine without its window, loaded the whole file and ran each filter over it. The window adds a little to each time." },
    now: { searchable: +i.timings.searchable.toFixed(1), steps: i.timings, rare: +middle(rare).toFixed(1), rareFilters: rare.map((x) => +x.toFixed(1)), filter: +middle(now).toFixed(3), filters: now.map((x) => +x.toFixed(3)), packet: +middle(packets).toFixed(3), slowestPacket: +Math.max(...packets).toFixed(3), memoryGb: +(peak / 1e9).toFixed(1) }, filters,
  };
  fs.writeFileSync(path.join(ROOT, "docs", "measured.json"), JSON.stringify(result, null, 1) + "\n");
  console.log(JSON.stringify(result.now));
  c.close();
  await sharkd.forget("");
  fs.rmSync(path.join(DATA, "cases", id), { recursive: true, force: true, maxRetries: 10, retryDelay: 300 });
  stopEngines();
  process.exit(0);
}
function show(c: Case): never {
  const a = c.analysis!;
  console.log("analysis seconds", JSON.stringify(a.seconds), a.notes);
  for (const x of a.alerts) console.log(x.severity.padEnd(8), x.rank.toFixed(0).padStart(4), x.item, x.detector.padEnd(9), x.sentence, `[${x.proof.count}]`);
  console.log("\nWHAT HAPPENED");
  for (const e of a.story) console.log(new Date(Number(BigInt(e.time) / 1000000n)).toISOString(), e.items.join(), e.title, "\n    ", e.text);
  console.log("\nMATCHES");
  for (const m of a.matches.slice(0, 8)) console.log(m.confidence, m.score, m.a.item, m.a.name, m.a.ip, "=", m.b.item, m.b.name, m.b.ip, m.for.map((s) => s.kind).join(", "), "|", m.against.map((s) => s.kind).join(", "));
  c.close();
  stopEngines();
  process.exit(0);
}
