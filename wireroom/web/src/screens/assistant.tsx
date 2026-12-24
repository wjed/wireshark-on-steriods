// Ask in plain words. The model proposes a filter; the engine checks it; code works out the answer.
// Shown only when a local model is set up. SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useState } from "react";
import { get, href, num, send, size, useShared } from "../api.ts";
import { Act, ItemTag, Modal, Panel, PinDialog, Source, type PinWhat } from "../ui.tsx";

export function useModel() {
  const [s, set] = useState<any>(null);
  useEffect(() => { let on = true; const f = () => get("/ai").then((x) => on && set(x), () => {}); void f(); const t = setInterval(f, 4000); return () => { on = false; clearInterval(t); }; }, []);
  return [s, set] as const;
}
export function Assistant() {
  const { caseId, data, say } = useShared(), [model, setModel] = useModel(), [q, setQ] = useState(""), [busy, setBusy] = useState(false), [r, setR] = useState<any>(null);
  if (!model || model.state === "absent" || !data.analysis) return null;
  const run = async (text: string) => { if (!text.trim() || busy) return; setBusy(true); setR(null); try { setR(await send("POST", `/cases/${caseId}/ask`, { question: text })); } catch (e) { say((e as Error).message, true); } finally { setBusy(false); } };
  return <Panel title="Ask in plain words" right={<span className="tag" title={`${model.model}, ${model.maker}. Runs on this PC.`}>{model.state === "ready" ? "\u25CF READY" : model.state === "starting" ? "STARTING" : "\u25CB OFF"}</span>}><div className="stack">
    <form className="stack" onSubmit={(e) => { e.preventDefault(); void run(q); }}><textarea aria-label="Question" placeholder="What did this laptop send on Tuesday night?" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); void run(q); } }} /><div className="row"><button className="btn main" disabled={busy || !q.trim()}>{busy ? (model.state === "ready" ? "Thinking..." : "Starting the model...") : "Ask"}</button>{model.state === "stopped" ? <Act className="small quiet" run={async () => { setModel({ ...model, state: "starting" }); setModel(await send("POST", "/ai/start")); }}>Start the model</Act> : model.state === "ready" && <Act className="small quiet" run={async () => { await send("POST", "/ai/stop"); setModel(await get("/ai")); }}>Stop it</Act>}</div></form>
    {r && <div className="stack" aria-live="polite">{r.filter ? <><div><div className="dim small">The model's filter, checked by the engine{r.tries.length > 1 ? ` on try ${r.tries.length}` : ""}:</div><p className="mono wrap" style={{ borderLeft: "3px solid var(--ok)", padding: "4px 8px", background: "#000" }}>{r.filter}</p><p className="dim small">Read as: {r.reading}</p></div>
      <div><b>{r.answer.text}</b> {r.answer.packets > 0 && <Source filter={r.filter}>Show them</Source>}</div>{r.answer.events.length > 0 && <div className="stack">{r.answer.events.map((e: any) => <div key={e.id} style={{ borderLeft: "3px solid var(--alert)", paddingLeft: 9 }}><p>{e.sentence}</p><span className="small"><Source filter={e.filter}>{num(e.count)} packets</Source> <a style={{ marginLeft: 8 }} href={href(caseId, "alerts", { alert: e.id })}>Alert</a></span></div>)}</div>}
      {r.answer.rows.length > 0 && <table><tbody>{r.answer.rows.map((x: any, i: number) => <tr key={i}><td style={{ paddingLeft: 0 }}><ItemTag letter={x.item} /></td><td className="wrap small">{x.from} to {x.to}</td><td className="r small nowrap"><Source filter={x.filter}>{x.payload ? size(x.payload) : `${num(x.packets)} packets`}</Source></td></tr>)}</tbody></table>}<p className="faint small">The filter came from {r.model} in {r.seconds} s. The answer was worked out by code from the packets.</p></>
      : <div className="error">The model did not find a filter that the engine accepts. Say it differently, or type a filter in Explore.<div className="small dim" style={{ marginTop: 6 }}>{r.tries.map((t: any, i: number) => <div key={i} className="wrap">{t.filter}: {t.problem}</div>)}</div></div>}</div>}</div></Panel>;
}
/** Drafts a finding, shows which claims survived the check, and lets a person pin what is left. */
export function DraftButton({ refId, onText, label = "Draft in plain words" }: { refId: string; onText?: (t: string) => void; label?: string }) {
  const { caseId, role } = useShared(), [model] = useModel(), [d, set] = useState<any>(null), [pin, setPin] = useState<PinWhat | null>(null);
  if (!model || model.state === "absent" || !["analysis", "review"].includes(role)) return null;
  const good = d?.claims.filter((c: any) => c.ok) ?? [];
  return <><Act className="small" run={async () => set(await send("POST", `/cases/${caseId}/drafts`, { ref: refId }))}>{label}</Act>{d && !pin && <Modal title="Draft by a language model" onClose={() => set(null)}><div className="body stack"><div className="row"><span className="tag notable">! DRAFT, NOT A FINDING</span><span className="dim small">{d.model}, {d.seconds} s</span></div><h3 style={{ fontSize: 19 }}>{d.title}</h3><p className="dim">Each claim was compared with the facts it cites: every number, time and name. Claims that do not match are crossed out and cannot be used.</p>
    {d.claims.map((c: any, i: number) => <div key={i} style={{ borderLeft: `4px solid ${c.ok ? "var(--ok)" : "var(--alert)"}`, paddingLeft: 10 }}><p style={c.ok ? undefined : { textDecoration: "line-through", color: "var(--dim)" }}>{c.text}</p><span className="small">{c.ok ? <>{"\u2713"} matches. <Source filter={c.proof.filter}>{num(c.proof.count)} packets</Source></> : <span style={{ color: "var(--alert-text)" }}>{"\u2715"} dropped: {c.why}</span>}</span></div>)}
    <div className="row">{onText ? <button className="btn main" disabled={!good.length} onClick={() => { onText(good.map((c: any) => c.text).join(" ")); set(null); }}>Use the {good.length} claims that match</button> : <button className="btn main" disabled={!good.length} onClick={() => setPin({ kind: "draft", ref: d.id, title: d.title })}>Pin the {good.length} claims that match</button>}<span className="dim small">You are responsible for text you use.</span></div></div></Modal>}{pin && <PinDialog what={pin} onClose={() => { setPin(null); set(null); }} />}</>;
}
