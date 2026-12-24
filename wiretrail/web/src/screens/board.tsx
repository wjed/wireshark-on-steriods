// The case board: the same page for everyone, instead of handoffs by email.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useState } from "react";
import { href, local, num, nsMs, send, size, useShared, utc } from "../api.ts";
import { Act, Empty, ItemTag, Panel, Source } from "../ui.tsx";

const NAMES: Record<string, string> = { received: "Received", verified: "Verified", processed: "Processed", analyzed: "Analyzed", reported: "Reported" };
export function Board() {
  const { data, boot, caseId, role } = useShared(), { info, items, analysis } = data;
  const packets = items.reduce((s: number, i: any) => s + (i.split?.packets ?? 0), 0), sealed = items.reduce((s: number, i: any) => s + (i.split?.sealed ?? 0), 0);
  const open = items.flatMap((i: any) => i.problems.filter((p: any) => p.state === "open").map((p: any) => ({ ...p, letter: i.letter })));
  for (const i of items) for (const r of i.requests ?? []) if (r.status === "open") open.push({ id: r.id, kind: "request", letter: i.letter, title: `Open hidden traffic between ${r.pair.replace("|", " and ")}?` });
  return <><div className="head"><div className="grow"><h1>{info.name}</h1><p>{info.summary}</p></div>{info.question && <div style={{ textAlign: "right" }}><div className="dim small">The question</div><h3 style={{ fontSize: 20 }}>{info.question}</h3></div>}</div>
    <div className="tiles"><div><span>Evidence items</span><b className="big">{items.length}</b></div><div><span>Packets received</span><b className="big">{num(packets)}</b></div><div><span>of these: usable</span><b className="big">{num(packets - sealed)}</b></div><div><span>and sealed by the authority lock</span><b className="big">{num(sealed)}</b></div><div><span>Serious alerts</span><b className="big">{analysis?.alerts.filter((a: any) => a.severity === "serious").length ?? 0}</b></div><div><span>Findings accepted</span><b className="big">{data.pins.filter((p: any) => p.status === "accepted").length} of {data.pins.length}</b></div></div>
    <div className="grid side"><div className="grid"><Panel title="Where the evidence is" right={<a href={href(caseId, "intake")}>Intake</a>} body={false}>{items.length ? items.map((i: any) => <Item key={i.id} i={i} />) : <Empty>No evidence yet. <a href={href(caseId, "intake")}>Go to intake</a></Empty>}</Panel>
      <Panel title="What was found, in plain words" right={<a href={href(caseId, "story")}>All with proof</a>} body={false}>{analysis?.story.length ? <table><tbody>{analysis.story.map((e: any) => <tr key={e.id}><td className="nowrap dim" style={{ width: 130 }}>{utc(nsMs(e.time), "min").slice(5)} UTC</td><td><Source filter={e.proofs[0]?.proof.filter ?? ""} packet={e.proofs[0]?.proof.first ? `${e.proofs[0].proof.first.item}-${e.proofs[0].proof.first.num}` : undefined}>{e.title}</Source></td><td className="r nowrap">{e.items.map((l: string) => <ItemTag key={l} letter={l} />)}</td></tr>)}</tbody></table> : <Empty>{data.phase === "idle" && items.some((i: any) => i.status === "ready") ? "Nothing in this evidence stood out. The overview shows what is in it." : "The answers appear here when the evidence has been analyzed."}</Empty>}</Panel></div>
      <div className="grid"><Questions /><Panel title="Waiting for a decision" body={false}>{open.length ? <table><tbody>{open.map((p: any) => <tr key={p.letter + p.id}><td style={{ width: 44 }}><ItemTag letter={p.letter} /></td><td><a href={href(caseId, "intake", { item: p.letter })}>{p.title}</a><div className="dim small">{p.kind === "sealed" || p.kind === "request" ? "Review decides" : "Intake or Review decides"}</div></td></tr>)}</tbody></table> : <Empty>Nothing is waiting.</Empty>}</Panel>
        <p className="faint small">You see this page as {boot.roles[role]}. Everyone sees the same page.</p></div></div></>;
}
function Item({ i }: { i: any }) {
  const { boot, caseId, role, live, receiving, reload } = useShared();
  const current = boot.stages.find((s: string) => !i.stages[s]);
  const detail = (s: string) => {
    if (i.stages[s]) return s === "verified" ? (i.duplicateOf ? `same hash as ${i.duplicateOf}` : "copy matches") : s === "processed" ? `${num(i.split?.kept)} packets${i.split?.sealed ? `, ${num(i.split.sealed)} sealed` : ""}` : local(i.stages[s]).slice(11) + " UTC";
    if (i.duplicateOf) return s === "processed" ? `same as item ${i.duplicateOf}` : "";
    if (s !== current) return "";
    if (i.status === "receiving") { const r = receiving[i.letter]; return r ? `${r.phase}: ${Math.round((r.done / Math.max(1, r.size)) * 100)}%` : "receiving"; }
    if (i.status === "working") return live?.letter === i.letter ? `${live.phase}: ${Math.round(live.fraction * 100)}%` : "working";
    return i.status === "expected" ? "not here yet" : i.status === "waiting" ? "in the queue" : s === "reported" ? "" : "next";
  };
  return <div className="boarditem"><div><div className="row" style={{ flexWrap: "nowrap" }}><ItemTag letter={i.letter} /><a href={href(caseId, "intake", { item: i.letter })}><b>{i.title}</b></a></div><div className="dim small" style={{ marginTop: 4 }}>{boot.rules.rules[i.authority.type]?.label}{i.size ? `, ${size(i.size)}` : ""}</div>{i.status === "failed" && <div style={{ color: "var(--alert-text)" }} className="small">{i.error}</div>}</div>
    <div className="stages">{boot.stages.map((s: string) => <div key={s} className={`stage ${i.stages[s] ? "done" : s === current && !i.duplicateOf ? "now" : ""}`}><b>{i.stages[s] ? "\u2713 " : ""}{NAMES[s]}</b><br />{detail(s)}</div>)}</div>
    <div className="small"><span className="dim">With </span>{role === "field" ? <b>{boot.roles[i.holder]}</b> : <select aria-label={`Who has item ${i.letter}`} style={{ padding: "1px 4px" }} value={i.holder} onChange={async (e) => { await send("POST", `/cases/${caseId}/items/${i.letter}/holder`, { holder: e.target.value }); await reload(); }}>{Object.entries(boot.roles).map(([k, v]) => <option key={k} value={k}>{v as string}</option>)}</select>}<div className="dim" style={{ marginTop: 4 }}>since {local(i.holderSince).slice(5)} UTC</div></div></div>;
}
function Questions() {
  const { data, caseId, role, boot, reload, say } = useShared(), [text, set] = useState(""), [answer, setAnswer] = useState<Record<string, { a: string; f: string }>>({});
  const can = role === "analysis" || role === "review";
  return <Panel title="Questions to the analyst" body={false}><div className="body stack">{data.questions.map((q: any) => <div key={q.id} style={{ borderLeft: "3px solid var(--line2)", paddingLeft: 10 }}><b>{q.text}</b><div className="dim small">{boot.roles[q.by]}, {local(q.at).slice(5)} UTC</div>{q.answer ? <div style={{ marginTop: 5 }}>{q.answer} {q.filter && <Source filter={q.filter}>Show the packets</Source>}<div className="dim small">{boot.roles[q.answeredBy]}, {local(q.answeredAt).slice(5)} UTC</div></div>
    : can ? <div className="stack" style={{ marginTop: 6 }}><textarea placeholder="Answer in plain words" value={answer[q.id]?.a ?? ""} onChange={(e) => setAnswer({ ...answer, [q.id]: { a: e.target.value, f: answer[q.id]?.f ?? "" } })} /><input className="mono" placeholder="Filter that shows the proof (optional)" value={answer[q.id]?.f ?? ""} onChange={(e) => setAnswer({ ...answer, [q.id]: { a: answer[q.id]?.a ?? "", f: e.target.value } })} /><div><Act className="small" disabled={!answer[q.id]?.a} run={async () => { await send("PATCH", `/cases/${caseId}/questions/${q.id}`, { answer: answer[q.id].a, filter: answer[q.id].f }); await reload(); }}>Answer</Act></div></div> : <div className="dim small">Waiting for an answer.</div>}</div>)}
    <textarea placeholder="Ask in plain words, for example: Was the file sent to anyone else?" value={text} onChange={(e) => set(e.target.value)} /><div><Act disabled={text.trim().length < 3} run={async () => { await send("POST", `/cases/${caseId}/questions`, { text }); set(""); await reload(); say("Sent. Network Analysis sees it on this page."); }}>Send question</Act></div></div></Panel>;
}
