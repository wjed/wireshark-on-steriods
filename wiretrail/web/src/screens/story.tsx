// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useState } from "react";
import { href, num, nsMs, raw, useShared, utc } from "../api.ts";
import { Empty, ItemTag, PinButton, ProofLinks, Severity } from "../ui.tsx";
import { MatchView } from "./entities.tsx";
import { Assistant, DraftButton } from "./assistant.tsx";

export function Story() {
  const { data, caseId } = useShared(), a = data.analysis;
  return <><div className="head"><div className="grow"><h1>What happened</h1><p>{data.info.question ? <>The question: <b style={{ color: "var(--bright)" }}>{data.info.question}</b> </> : null}Only what stood out, in time order. Every line leads to its packets. {data.info.timeNote}</p></div></div>
    <div className="grid side"><div>{a?.story.length ? a.story.map((e: any, n: number) => <Event key={e.id} e={e} day={n === 0 || utc(nsMs(e.time)).slice(0, 10) !== utc(nsMs(a.story[n - 1].time)).slice(0, 10)} />) : <Empty>{data.phase !== "idle" ? "The evidence is being processed. Events appear here when it is done." : "Nothing in this evidence stood out."}</Empty>}</div>
      <div className="grid"><Assistant />{a?.alerts.some((x: any) => x.severity === "low" && x.detector !== "newserver") && <div className="panel"><header><h2>Probably ordinary</h2></header><div className="body stack"><p className="dim">A detector noticed these, but their pattern fits something ordinary. Unless it says so, nobody has confirmed that.</p>{a.alerts.filter((x: any) => x.severity === "low" && x.detector !== "newserver").map((x: any) => <div key={x.id}><a href={href(caseId, "alerts", { alert: x.id })}>{x.title}</a><div className="dim small">{x.why[0]}</div>{data.confirms.find((v: any) => v.id === x.id) && <div className="small">{"\u2713"} Confirmed: {data.confirms.find((v: any) => v.id === x.id).by}</div>}</div>)}</div></div>}</div></div></>;
}
function Event({ e, day }: { e: any; day: boolean }) {
  const { data, caseId } = useShared(), t = utc(nsMs(e.time)), call = e.call && data.analysis.calls.find((c: any) => c.id === e.call), match = e.match && data.analysis.matches.find((m: any) => m.id === e.match), [open, set] = useState(false);
  return <article className={`event ${e.severity}`}><div className="when">{day && <>{new Date(nsMs(e.time)).toLocaleDateString("en-US", { weekday: "short", month: "short", day: "numeric", timeZone: "UTC" })}</>}<small>{t.slice(11, 19)} UTC</small></div><div className="dot" /><div className="card"><div className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}><h3 className="grow">{e.title}</h3>{e.items.map((l: string) => <ItemTag key={l} letter={l} />)}<Severity level={e.severity} /></div><p style={{ whiteSpace: "pre-line" }}>{e.text}</p>{e.chat && <Chat lines={e.chat} />}{data.analysis.files.filter((f: any) => e.files.includes(f.id) && /\.(jpe?g|png|gif|bmp|webp)$/i.test(f.name)).map((f: any) => <Picture key={f.id} f={f} />)}{match && <p className="dim" style={{ marginTop: 4 }}>{data.links.find((l: any) => l.id === match.id && l.decision) ? `A person has recorded them as ${data.links.find((l: any) => l.id === match.id).decision === "same" ? "the same device" : "different devices"}.` : "Nobody has confirmed yet that they are the same."}</p>}{call?.audio && <Player call={call} />}<ProofLinks proofs={e.proofs} />
    <div className="row" style={{ marginTop: 9 }}><PinButton small what={{ kind: "event", ref: e.id, title: e.title }} />{e.alerts[0] && <a className="btn small" href={href(caseId, "alerts", { alert: e.alerts[0] })}>How this was found</a>}{match && <button className="btn small" onClick={() => set(!open)}>{open ? "Hide" : "Show"} evidence for and against</button>}{e.alerts.length > 0 && <DraftButton refId={e.id} />}<a className="btn small quiet" href={href(caseId, "graph", { t: nsMs(e.time) })}>In the link graph</a></div>{open && match && <div style={{ marginTop: 10 }}><MatchView m={match} /></div>}</div></article>;
}
/** A chat, line by line. Each line leads to the packet that carried it. */
export function Chat({ lines }: { lines: { item: string; num: number; ts: string; who: string; text: string }[] }) {
  const { caseId, data } = useShared(), who = [...new Set<string>([...(data.analysis?.story ?? []).flatMap((e: any) => e.chat ?? []), ...lines].map((l: any) => l.who))];
  return <div className="chat">{lines.map((l) => <a key={`${l.num}/${l.ts}/${l.text}`} href={href(caseId, "explore", { filter: `wr.item == "${l.item}" && frame.number == ${l.num}`, packet: `${l.item}-${l.num}` })} title="Show the packet that carried this"><small>{utc(nsMs(l.ts)).slice(11, 19)}</small><b data-n={who.indexOf(l.who) % 5}>{l.who}</b><span>{l.text}</span></a>)}</div>;
}
/** A recovered picture. It is not drawn before somebody asks for it. */
function Picture({ f }: { f: any }) {
  const { caseId } = useShared(), [url, set] = useState(""), [error, setError] = useState("");
  useEffect(() => () => { if (url) URL.revokeObjectURL(url); }, [url]);
  const show = async () => { try { const b = await (await raw(`/cases/${caseId}/object/${f.sha256}?look=1`)).blob(); set(URL.createObjectURL(new Blob([b], { type: `image/${f.name.split(".").pop().toLowerCase().replace("jpg", "jpeg")}` }))); } catch (e) { setError((e as Error).message); } };
  return <div style={{ marginTop: 8 }}>{url ? <img className="seen" src={url} alt={`The recovered picture ${f.name}`} onError={() => { set(""); setError("This file is not a picture that can be shown."); }} /> : <button className="btn small" onClick={show}>Show the picture {f.name}</button>}{error && <span className="dim small"> {error}</span>}</div>;
}
export function Player({ call }: { call: any }) {
  const { caseId } = useShared(), [url, set] = useState(""), [error, setError] = useState("");
  useEffect(() => { let u = ""; raw(`/cases/${caseId}/audio/${call.id}`).then((r) => r.blob()).then((b) => set((u = URL.createObjectURL(b))), (e) => setError(e.message)); return () => URL.revokeObjectURL(u); }, [call.id]);
  return error ? <p className="dim small">{error}</p> : <div className="row" style={{ marginTop: 8 }}>{url && <audio controls src={url} aria-label={`Call from ${call.from} to ${call.to}`} style={{ height: 34 }} />}<span className="dim small">Left: {call.from}. Right: {call.to}. Rebuilt from {num(call.streams)} audio streams.</span></div>;
}
