// The report: a web page on white and the same thing as a PDF. Only accepted findings go in.
// SPDX-License-Identifier: GPL-2.0-or-later
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { hostNames, prove, type Proof } from "./analysis.ts";
import { isoNs, ROLES, type Case, type Role } from "./case.ts";
import { brand, PORT, ROOT, rules } from "./config.ts";
import { count, DETECTORS, plural } from "./detect.ts";
import { engineVersion } from "./engine.ts";
import { notCaptured } from "./slices.ts";

export interface Pin {
  id: string; title: string; note: string; kind: "event" | "alert" | "packet" | "filter" | "graph" | "chart" | "draft"; ref: string; proofs: { label: string; proof: Proof }[];
  image?: string; sentence: string; by: Role; at: string; status: "proposed" | "accepted" | "rejected"; review: string; reviewedAt: string; ai?: boolean; /** The program's own title, empty if it has none. */ given?: string; person?: string; reviewer?: string;
}
export interface Report { id: string; at: string; by: Role; pins: string[]; html: string; pdf: string; summary: string; sha256: string }

const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const when = (ms: number) => new Date(ms).toISOString().slice(0, 19).replace("T", " ") + " UTC";
const link = (c: Case, filter: string, label: string) => `<a href="http://127.0.0.1:${PORT}/#/${c.info.id}/explore?filter=${encodeURIComponent(filter)}">${esc(label)}</a>`;
const ranges = (n: number[]) => { const out: string[] = []; for (let i = 0; i < n.length;) { let j = i; while (n[j + 1] === n[j] + 1) j++; out.push(i === j ? `${n[i]}` : `${n[i]}-${n[j]}`); i = j + 1; } return out; };

/** The details of a custody entry as one line. */
export const details = (d: Record<string, unknown>) => Object.entries(d ?? {}).filter(([, v]) => v !== "" && v !== null && typeof v !== "object" || Array.isArray(v) && typeof v[0] !== "object").map(([k, v]) => `${k.replace(/([A-Z])/g, " $1").toLowerCase()}: ${Array.isArray(v) ? v.join(", ") : v}`).join("; ").slice(0, 400);

/** The report carries its fonts, so that it looks the same on any PC. */
function fonts() {
  const face = (family: string, weight: string, file: string) => { const f = path.join(ROOT, "node_modules", file); return fs.existsSync(f) ? `@font-face{font-family:"${family}";font-weight:${weight};src:url(data:font/woff2;base64,${fs.readFileSync(f).toString("base64")}) format("woff2")}` : ""; };
  return face("Inter Variable", "100 900", "@fontsource-variable/inter/files/inter-latin-wght-normal.woff2") + face("Rajdhani", "700", "@fontsource/rajdhani/files/rajdhani-latin-700-normal.woff2") + face("IBM Plex Mono", "400", "@fontsource/ibm-plex-mono/files/ibm-plex-mono-latin-400-normal.woff2");
}

/** The same filter for plain Wireshark, one line per evidence file. */
export function plainFilters(filter: string, c?: Case): { item: string; filter: string }[] {
  const out: { item: string; filter: string }[] = [], one = /^wr\.item == "(\w+)"(?: && (.*))?$/s;
  const strip = (s: string) => { let t = s.trim(); while (t.startsWith("(") && t.endsWith(")")) { let d = 0, whole = true; for (let i = 0; i < t.length - 1; i++) { if (t[i] === "(") d++; if (t[i] === ")") d--; if (!d) { whole = false; break; } } if (!whole) break; t = t.slice(1, -1).trim(); } return t; };
  const parts: string[] = []; let depth = 0, from = 0;
  for (let i = 0; i < filter.length; i++) { if (filter[i] === "(") depth++; else if (filter[i] === ")") depth--; else if (!depth && filter.startsWith(" || ", i)) { parts.push(filter.slice(from, i)); from = i + 4; } }
  parts.push(filter.slice(from));
  for (const p of parts) { const m = one.exec(strip(p)); if (!m || /\bwr\.(?!addr|src|dst)/.test(m[2] ?? "")) return []; out.push({ item: m[1], filter: (m[2] ?? "").replace(/wr\.(addr|src|dst) == "([^"]+)"/g, "ip.$1 == $2") || "(every packet)" }); }
  // Plain Wireshark reads a time without a zone as the time of that PC, and it knows nothing of a corrected clock.
  for (const o of out) { const item = c?.items.find((i) => i.letter === o.item); o.filter = o.filter.replace(/(frame\.time\s*(?:[<>]=?|[!=]=)\s*")(\d{4}-\d\d-\d\d)[ T](\d\d:\d\d(?::\d\d)?(?:\.\d+)?)Z?"/g, (_, a, d, t) => `${a}${ownTime(item, d, t)}Z"`); }
  return out;
}

/** A time in the results, brought back to the clock of the evidence file. */
function ownTime(i: Case["items"][number] | undefined, day: string, time: string): string {
  if (!i || (i.clockOffsetNs === "0" && !i.clockRate)) return `${day} ${time}`;
  const [whole, part = ""] = time.split("."), rate = i.clockRate ?? 0, ns = BigInt(Date.parse(`${day}T${whole.length === 5 ? `${whole}:00` : whole}Z`)) * 1_000_000n + BigInt(part.padEnd(9, "0").slice(0, 9)), base = BigInt(i.clockBaseNs ?? 0), moved = ns - BigInt(i.clockOffsetNs), own = rate ? base + BigInt(Math.round(Number(moved - base) / (1 + rate))) : moved;
  return isoNs(own.toString()).replace("T", " ").replace(/ ?(UTC|Z)$/, "");
}
/** Says in words how the clock of an item was corrected, or nothing. */
export const clockNote = (i: Case["items"][number]) => (i.clockOffsetNs === "0" && !i.clockRate ? "" : `Times of item ${i.letter} were corrected by ${Number(BigInt(i.clockOffsetNs)) >= 0 ? "+" : "-"}${Math.abs(Number(BigInt(i.clockOffsetNs)) / 1e9)} seconds${i.clockRate ? ", and for a clock that ran at the wrong speed" : ""}. The evidence file itself shows the uncorrected times.`);

/** What else the finding could mean, and the comparison behind "the same device". The other side will ask. */
function balance(c: Case, p: Pin): string {
  const a = c.analysis, e = a?.story.find((x) => x.id === p.ref), alerts = (a?.alerts ?? []).filter((x) => x.id === p.ref || e?.alerts.includes(x.id)), m = e?.match ? a?.matches.find((x) => x.id === e.match) : undefined;
  let out = "";
  if (m) {
    const link = c.get("link", m.id), row = (s: { kind: string; text: string }, side: string) => `<tr><td>${side}</td><td>${esc(s.kind)}</td><td>${esc(s.text)}</td></tr>`;
    out += `<h4>Is it the same device? For and against</h4><table><thead><tr><th style="width:5em">Side</th><th style="width:11em">What</th><th>Detail</th></tr></thead><tbody>${m.for.map((s) => row(s, "For")).join("")}${m.against.map((s) => row(s, "Against")).join("") || `<tr><td>Against</td><td colspan="2">Nothing found. That does not mean there is nothing.</td></tr>`}</tbody></table><p>${link?.decision ? `Recorded as ${link.decision === "same" ? "the same device" : "different devices"} by ${esc(ROLES[link.by as Role])} on ${when(Date.parse(link.at))}.` : "No decision has been recorded."} The confidence, ${m.confidence}, is a rule of thumb of this software and not a probability.</p>`;
  }
  if (alerts.length) out += `<h4>What else it could be</h4><ul>${[...new Map(alerts.map((x) => [x.innocent, x])).values()].map((x) => `<li><b>${esc(DETECTORS[x.detector])}:</b> ${esc(x.innocent)}</li>`).join("")}</ul><h4>What the detectors measured</h4><table><tbody>${alerts.map((x) => `<tr><td style="width:15em"><b>${esc(x.title)}</b><br><span class="small">Limit: ${esc(x.limit)}</span></td><td>${x.facts.map((f) => `${esc(f.label)}: <b>${esc(f.value)}</b>`).join("<br>")}</td></tr>`).join("")}</tbody></table>`;
  // Every file that the finding speaks of, with its hash and every place it was seen.
  const shas = new Set([...(e?.files ?? []).map((id) => a!.files.find((f) => f.id === id)?.sha256), ...alerts.map((x) => x.data.sha256)].filter(Boolean));
  for (const sha of shas) { const f = a!.files.filter((x) => x.sha256 === sha); if (f.length) out += `<h4>File: ${esc(f[0].name)}</h4><p>${count(f[0].size)} bytes, SHA-256 <span class="mono">${esc(sha)}</span></p><table><thead><tr><th>Item</th><th>Time (UTC)</th><th>From</th><th>To</th><th>How</th><th class="r">Last packet</th></tr></thead><tbody>${f.map((x) => `<tr><td>${x.item}</td><td>${isoNs(x.ts)}</td><td>${esc(x.from)}</td><td>${esc(x.to)}</td><td>${esc(x.via.toUpperCase())}${x.inside ? `, ${esc(x.inside)}` : ""}</td><td class="r">${link(c, x.filter, String(x.num))}</td></tr>`).join("")}</tbody></table>`; }
  return out;
}

export async function buildReport(c: Case, role: Role, summary: string): Promise<Report> {
  const all = c.all<Pin>("pin"), pins = all.filter((p) => p.status === "accepted"), a = c.analysis;
  if (!pins.length) throw Object.assign(new Error("Nothing has been accepted yet. Pin a finding and have Review accept it."), { status: 400 });
  const id = `report-${new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19)}`;
  const chain = c.custody.verify(), names = await hostNames(c);
  const dir = path.join(c.dir, "reports");
  fs.mkdirSync(dir, { recursive: true });

  const exhibits: string[] = [];
  for (const [i, p] of pins.entries()) {
    const rows: string[] = [];
    for (const [k, x] of p.proofs.entries()) {
      const { sql } = await c.where(x.proof.filter);
      const parts = await c.facts.rows<{ item: number; nums: number[] }>(`SELECT item, list(num ORDER BY num)[1:200] nums FROM packets WHERE ${sql} GROUP BY 1 ORDER BY 1`);
      const list = parts.map((r) => { const g = ranges(r.nums); return `item ${c.letterOf(r.item)}: ${g.slice(0, 8).join(", ")}${g.length > 8 || x.proof.count > 200 ? ", ..." : ""}`; }).join("; ");
      const flows = await c.facts.rows(`SELECT item, src, dst, count(*)::INTEGER n, sum(COALESCE(tcp_len, udp_length-8, 0))::BIGINT b, min(ts)::VARCHAR a, max(ts)::VARCHAR z FROM packets WHERE ${sql} GROUP BY 1,2,3 ORDER BY 5 DESC, 4 DESC LIMIT 6`);
      const plain = plainFilters(x.proof.filter, c), moved = parts.map((r) => clockNote(c.items[r.item - 1])).filter(Boolean);
      const sample = await c.facts.rows(`SELECT * FROM (SELECT row_number() OVER (ORDER BY ts, id) k, count(*) OVER () total, flag::INTEGER flag, item, num, (ts/1000000.0)::DOUBLE t, src, dst, col_protocol p, len, col_info i FROM packets WHERE ${sql}) WHERE k <= 4 OR k > total - 2 ORDER BY k`);
      rows.push(`<div class="exhibit"><h4>Exhibit ${i + 1}${String.fromCharCode(97 + k)}: ${esc(x.label)}</h4>
        <p>${link(c, x.proof.filter, plural(x.proof.count, "packet"))} (${esc(list)})</p><table><thead><tr><th>Item</th><th>From</th><th>To</th><th class="r">Packets</th><th class="r">Bytes of data</th><th>First and last (UTC)</th></tr></thead><tbody>${flows.map((r) => `<tr><td>${c.letterOf(r.item)}</td><td>${esc(r.src)}</td><td>${esc(r.dst)}</td><td class="r">${count(r.n)}</td><td class="r">${count(r.b)}</td><td>${isoNs(r.a).slice(0, 19)} to ${isoNs(r.z).slice(0, 19)}</td></tr>`).join("")}</tbody></table><p class="small">${plain.length ? plain.slice(0, 8).map((v) => `To repeat this in Wireshark, open the file of item ${v.item} and filter: <span class="mono">${esc(v.filter)}</span>`).join("<br>") : `${APP} filter: <span class="mono">${esc(x.proof.filter)}</span>`}</p>${moved.length ? `<p class="small"><b>${esc(moved.join(" "))}</b></p>` : ""}<p class="small">The first and last packets:</p>
        <table class="packets"><thead><tr><th>Item</th><th class="r">Packet</th><th>Time (UTC)</th><th>From</th><th>To</th><th>Protocol</th><th class="r">Bytes</th><th>Info</th></tr></thead><tbody>
        ${sample.map((r) => `<tr><td>${c.letterOf(r.item)}</td><td class="r"><a href="http://127.0.0.1:${PORT}/#/${c.info.id}/explore?filter=${encodeURIComponent(x.proof.filter)}&amp;packet=${c.letterOf(r.item)}-${r.num}">${r.num}</a></td><td>${new Date(r.t).toISOString().slice(0, 23).replace("T", " ")}</td><td>${esc(names(r.item, r.src))}</td><td>${esc(names(r.item, r.dst))}</td><td>${esc(r.p)}</td><td class="r">${r.len}</td><td>${esc((r.flag ? notCaptured(String(r.i ?? "")) : String(r.i ?? "")).slice(0, 90))}</td></tr>`).join("")}</tbody></table></div>`);
    }
    exhibits.push(`<section class="finding"><h3>Finding ${i + 1}. ${esc(p.title)}</h3>${p.given && p.given !== p.title ? `<p class="small"><b>This title was written by a person.</b> The program's own title is: ${esc(p.given)}</p>` : p.given === "" ? `<p class="small"><b>This title was written by a person.</b></p>` : ""}<p>${esc(p.sentence)}</p>${p.note ? `<p><b>Analyst's note:</b> ${esc(p.note)}</p>` : ""}${p.ai ? `<p class="small">The wording of this finding was drafted by a language model on this PC and accepted by a person.</p>` : ""}
      ${p.image ? `<img src="${/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(p.image) ? p.image : ""}" alt="Pinned view">` : ""}<p class="small">Pinned by ${esc(ROLES[p.by])}${p.person ? ` (${esc(p.person)})` : ""}, accepted by Review${p.reviewer ? ` (${esc(p.reviewer)})` : ""} on ${when(Date.parse(p.reviewedAt))}${p.review ? `: ${esc(p.review)}` : ""}.${p.person && p.person === p.reviewer ? " <b>The same person pinned and accepted it, so nobody else has reviewed it.</b>" : !p.person || !p.reviewer ? " <b>No name was given for every step, so this report cannot show that two people looked at it.</b>" : ""}</p>${balance(c, p)}${rows.join("")}</section>`);
  }
  const pinned = new Set(pins.flatMap((p) => [p.ref]));
  const story = (a?.story ?? []).filter((e) => pinned.has(e.id) || e.alerts.some((x) => pinned.has(x)));
  const items = c.items.map((i) => `<tr><td>${i.letter}</td><td>${esc(i.title)}<br><span class="small">${esc(i.fileName)}</span></td><td>${esc(rules.rules[i.authority.type].label)}<br><span class="small">${esc(i.authority.reference)}, ${esc(i.authority.start.slice(0, 10))} to ${esc(i.authority.end.slice(0, 16).replace("T", " "))}, ${i.authority.content ? "content may be read" : "addressing only"}</span></td>
    <td class="r">${i.split ? count(i.split.packets) : ""}</td><td class="r">${i.split ? count(i.split.sealed) : ""}</td><td class="mono small">${esc(i.sha256)}${i.duplicateOf ? `<br>same file as item ${i.duplicateOf}` : i.copyVerified === i.sha256 ? "<br>stored copy matches the file as it arrived" : ""}<br>${i.sourceSha256 ? (i.sourceSha256 === i.sha256 ? "same hash as on the delivery sheet" : "<b>not the hash on the delivery sheet</b>") : "<b>no hash came with the delivery, so what happened to the file before it arrived is not documented</b>"}</td></tr>`).join("");
  const problems = c.items.flatMap((i) => i.problems.map((p) => `<li><b>Item ${i.letter}: ${esc(p.title)}.</b> ${esc(p.text)}${p.resolution ? ` <i>${esc(p.resolution)}</i>` : ""}</li>`)).join("");
  const custody = c.custody.read().map((e) => `<tr><td class="r">${e.seq}</td><td>${esc(e.time.slice(0, 19).replace("T", " "))}</td><td>${esc(ROLES[e.role as Role] ?? e.role)}</td><td>${e.item}</td><td>${esc(e.action)}${details(e.detail) ? `<br><span class="small">${esc(details(e.detail))}</span>` : ""}</td><td class="mono small">${e.hash.slice(0, 16)}</td></tr>`).join("");
  const settings = c.items.find((i) => i.settings)?.settings as any;
  const emblem = fs.readFileSync(path.join(ROOT, "brand", brand.emblem), "utf8").replace(/<\?xml.*?\?>/, "");
  const css = fonts() + fs.readFileSync(path.join(ROOT, "brand", "report.css"), "utf8").replaceAll("{{DISCLAIMER}}", brand.disclaimer);
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${esc(c.info.name)}: report</title><style>${css}</style></head><body>
<main>
<header><div class="emblem">${emblem}</div><div><p class="small">${esc(brand.name)} case report</p><h1>${esc(c.info.name)}</h1><p>${esc(c.info.summary)}</p></div></header>
<p class="disclaimer">${esc(brand.disclaimer)}</p>
<table class="meta"><tr><th>Report</th><td>${esc(id)}</td><th>Built</th><td>${when(Date.now())}</td></tr><tr><th>Question</th><td>${esc(c.info.question)}</td><th>Findings</th><td>${pins.length} accepted</td></tr></table>
<h2>1. The question, and what was found</h2><p><b>${esc(c.info.question)}</b></p>${summary.trim() ? summary.trim().split(/\n+/).map((p) => `<p>${esc(p)}</p>`).join("") : `<p>No answer has been written. These are the accepted findings:</p><ol>${pins.map((p) => `<li>${esc(p.sentence)}</li>`).join("")}</ol>`}
<h2>2. Timeline</h2>${story.length ? `<table><thead><tr><th style="width:9em">Time (UTC)</th><th>What happened</th><th style="width:4.5em">Items</th></tr></thead><tbody>${story.map((e) => `<tr><td>${isoNs(e.time).slice(0, 16)}</td><td><b>${esc(e.title)}</b><br>${esc(e.text).replace(/\n/g, "<br>")}<br>${(e.chat ?? []).map((l) => `<span class="small">${isoNs(l.ts).slice(11, 19)} <b>${esc(l.who)}</b>: ${esc(l.text)}</span><br>`).join("")}<span class="small">${e.proofs.map((x) => link(c, x.proof.filter, `${x.label}: ${plural(x.proof.count, "packet")}`)).join(" &middot; ")}</span></td><td>${e.items.join(", ")}</td></tr>`).join("")}</tbody></table>` : "<p>No pinned finding is part of the timeline.</p>"}
<h2>3. Findings and exhibits</h2>${exhibits.join("")}
<h2>Appendix A. Evidence</h2><table><thead><tr><th>Item</th><th>Source</th><th>Authority</th><th class="r">Packets</th><th class="r">Sealed</th><th>SHA-256</th></tr></thead><tbody>${items}</tbody></table>${problems ? `<h3>Problems found at intake</h3><ul>${problems}</ul>` : ""}
<h2>Appendix B. How the results were made</h2><table class="meta"><tr><th>Decoder</th><td>Wireshark engine ${esc(settings?.engine ?? engineVersion())}</td></tr><tr><th>Options</th><td class="mono small">${esc((settings?.options ?? []).join(" "))}</td></tr><tr><th>${esc(brand.name)}</th><td>${esc(JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8")).version)}</td></tr><tr><th>Results made</th><td>${esc(a?.at ?? "")}</td></tr></table>
<table><thead><tr><th style="width:15em">Detector</th><th>Limit in this case</th></tr></thead><tbody>${[...new Map((a?.alerts ?? []).map((x) => [x.detector + x.limit, x])).values()].map((x) => `<tr><td>${esc(DETECTORS[x.detector])}</td><td>${esc(x.limit)}</td></tr>`).join("")}</tbody></table>
<h2>Appendix C. Custody log</h2><p>${chain.ok ? `${count(chain.entries)} entries. Each contains the hash of the one before it, and the chain is complete.` : `<b>The log does not check out: ${esc(chain.problem)}</b>`} The log is tamper-evident, not tamper-proof: someone who controls this PC could rewrite all of it.</p><table class="packets"><thead><tr><th class="r">No.</th><th>Time (UTC)</th><th>Role</th><th>Item</th><th>Action</th><th>Hash begins</th></tr></thead><tbody>${custody}</tbody></table>
<h2>Appendix D. Known limits</h2><ul><li>A finding says what the packets show. It does not say who was at the keyboard.</li><li>Encrypted content is readable only where keys were supplied with the evidence.</li><li>Sealed and hidden traffic was not examined, so nothing here says what it contains.</li><li>Times come from the collecting devices. Corrections are listed in Appendix A.</li><li>Large captures are split by pair of hosts before decoding. Where one host announces a connection to a third, or one connection uses several addresses, the name of an inner protocol can be missing. Bytes, addresses, sizes and times are not affected.</li><li>Alerts that were judged ordinary are not in this report. ${count((a?.alerts ?? []).filter((x) => x.severity === "low").length)} exist in the case.</li>${(a?.notes ?? []).map((n) => `<li>${esc(n)}</li>`).join("")}</ul>
<h2>Appendix E. Data sheet for a certification</h2><p>This sheet lists facts that a qualified person may need for a certification under Federal Rule of Evidence 902(13) or 902(14). It is not a certification, and nobody has certified anything here.</p>
<table class="meta"><tr><th>Records described</th><td>${c.items.filter((i) => i.stored).length} capture files, listed in Appendix A</td></tr><tr><th>How copies were identified</th><td>SHA-256 of each file as it arrived, before any other use. The stored copy was read back and hashed again. Both hashes are in Appendix A.</td></tr><tr><th>Process or system</th><td>${esc(brand.name)} with the Wireshark engine named in Appendix B</td></tr><tr><th>How the result can be checked</th><td>Every exhibit lists its filter and packet numbers. Each exhibit also has a filter for plain Wireshark, to be used on the evidence file itself. Times in this report include the corrections listed in Appendix A.</td></tr>
<tr><th>Computer</th><td>${esc(os.cpus()[0]?.model.trim())}, ${esc(os.version())}</td></tr><tr><th>Name and qualifications</th><td class="blank">to be filled in by the qualified person</td></tr><tr><th>Date of the examination</th><td class="blank">to be filled in</td></tr><tr><th>Notice to the other side</th><td class="blank">to be filled in (required by the rule)</td></tr></table>
<p class="small">${esc(brand.engineNotice)}</p></main></body></html>`;
  const file = path.join(dir, `${id}.html`), pdf = path.join(dir, `${id}.pdf`);
  fs.writeFileSync(file, html);
  await printPdf(file, pdf);
  const { sha256File } = await import("./engine.ts");
  const report: Report = { id, at: new Date().toISOString(), by: role, pins: pins.map((p) => p.id), html: path.basename(file), pdf: path.basename(pdf), summary, sha256: await sha256File(pdf) };
  c.put("report", id, report);
  c.custody.add(role, "Report built", "", { report: id, findings: pins.length, pdfSha256: report.sha256 });
  for (const i of c.items) if (i.status === "ready" && !i.stages.reported) { i.stages.reported = report.at; c.saveItem(i); }
  return report;
}

/** Microsoft Edge comes with Windows and prints pages without a network. On a Mac the program's own window does it. */
function printPdf(html: string, pdf: string): Promise<void> {
  const exe = [process.env.WIRETRAIL_BROWSER, "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge", "/Applications/Chromium.app/Contents/MacOS/Chromium", "/usr/bin/google-chrome", "/usr/bin/chromium"].find((x) => x && fs.existsSync(x));
  const own = process.env.WIRETRAIL_PRINTER;
  if (own) return new Promise((resolve, reject) => { const p = spawn(own, ["--pdf", html, pdf], { stdio: "ignore" }), timer = setTimeout(() => p.kill(), 90_000); p.on("error", reject); p.on("exit", () => { clearTimeout(timer); if (fs.existsSync(pdf)) resolve(); else reject(new Error("The PDF could not be made.")); }); });
  if (!exe) return Promise.reject(new Error("The PDF needs Microsoft Edge or Chrome on this PC. The web page version was saved."));
  const profile = fs.mkdtempSync(path.join(os.tmpdir(), "wiretrail-print-"));
  return new Promise((resolve, reject) => {
    const p = spawn(exe, ["--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", "--disable-background-networking", "--disable-sync", "--disable-component-update", `--user-data-dir=${profile}`, "--no-pdf-header-footer", "--generate-pdf-document-outline", `--print-to-pdf=${pdf}`, pathToFileURL(html).href], { stdio: "ignore", windowsHide: true });
    const timer = setTimeout(() => p.kill(), 60_000);
    p.on("error", reject);
    p.on("exit", () => {
      clearTimeout(timer);
      setTimeout(() => fs.rm(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }, () => {}), 500);
      if (fs.existsSync(pdf)) resolve(); else reject(new Error("The PDF could not be made."));
    });
  });
}

/** Hashes the evidence again and reruns the query behind every finding. */
export async function checkAgain(c: Case, role: Role) {
  const start = performance.now();
  const evidence = await c.verifyEvidence(role);
  const findings = [];
  const list = [...c.all<Pin>("pin").filter((p) => p.status !== "rejected").map((p) => ({ title: p.title, group: "Case file", proofs: p.proofs })), ...(c.analysis?.alerts ?? []).map((a) => ({ title: a.title, group: "Alerts", proofs: [{ label: a.title, proof: a.proof }] }))];
  for (const p of list) for (const x of p.proofs) {
    const again = await prove(c, x.proof.filter);
    findings.push({ title: p.title, group: p.group, label: x.label, filter: x.proof.filter, before: x.proof.count, after: again.count, same: again.digest === x.proof.digest && again.count === x.proof.count });
  }
  return { ok: evidence.ok && findings.every((x) => x.same), evidence, findings, seconds: +((performance.now() - start) / 1000).toFixed(1), at: new Date().toISOString() };
}
