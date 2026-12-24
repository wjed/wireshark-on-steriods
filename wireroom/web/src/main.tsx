// SPDX-License-Identifier: GPL-2.0-or-later
import "@fontsource/rajdhani/600.css";
import "@fontsource/rajdhani/700.css";
import "@fontsource-variable/inter";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "./style.css";
import { useCallback, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Ctx, get, getPerson, href, setApiRole, setPerson, send, useCase, useRoute, type Role } from "./api.ts";
import { Empty, Modal } from "./ui.tsx";
import { Board } from "./screens/board.tsx";
import { Intake } from "./screens/intake.tsx";
import { Story } from "./screens/story.tsx";
import { Overview } from "./screens/overview.tsx";
import { Explore } from "./screens/explore.tsx";
import { Alerts } from "./screens/alerts.tsx";
import { Graph } from "./screens/graph.tsx";
import { Entities } from "./screens/entities.tsx";
import { CaseFile } from "./screens/casefile.tsx";
import { About, Compare } from "./screens/about.tsx";

const SCREENS: [string, string, () => React.ReactNode, string][] = [
  ["board", "Case board", Board, "1"], ["intake", "Intake", Intake, "2"], ["story", "What happened", Story, "3"], ["overview", "Overview", Overview, "4"], ["explore", "Explore", Explore, "5"],
  ["alerts", "Alerts", Alerts, "6"], ["graph", "Link graph", Graph, "7"], ["entities", "Who and what", Entities, "8"], ["casefile", "Case file", CaseFile, "9"],
];
const MORE: [string, string, () => React.ReactNode][] = [["compare", "Old way, new way", Compare], ["about", "About", About]];

function App({ boot }: { boot: any }) {
  const route = useRoute(), [role, setRoleState] = useState<Role>((localStorage.getItem("role") as Role) || "analysis"), [cases, setCases] = useState<any[] | null>(null);
  const [toast, setToast] = useState<{ text: string; bad: boolean } | null>(null), [help, setHelp] = useState(false), [open, setOpen] = useState(false), timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const caseId = route.caseId, c = useCase(caseId);
  const loadCases = useCallback(async () => { const l = await get("/cases"); setCases(l); return l; }, []);
  useEffect(() => { void loadCases().then((l) => { if (!caseId && l[0]) location.replace(href(l[0].id, "board")); }); }, [caseId]);
  const setRole = (r: Role) => { setApiRole(r); setRoleState(r); };
  const say = (text: string, bad = false) => { clearTimeout(timer.current); setToast({ text, bad }); timer.current = setTimeout(() => setToast(null), bad ? 9000 : 4500); };
  const go = (screen: string, params = {}) => { location.hash = href(caseId, screen, params); };
  useEffect(() => {
    const f = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (/INPUT|TEXTAREA|SELECT/.test(t.tagName) || e.ctrlKey || e.metaKey || e.altKey || document.querySelector(".modal")) return;
      const s = SCREENS.find((x) => x[3] === e.key);
      if (s) go(s[0]); else if (e.key === "?") setHelp(true);
    };
    addEventListener("keydown", f);
    return () => removeEventListener("keydown", f);
  });
  const { brand } = boot, all = [...SCREENS, ...MORE], Screen = all.find((x) => x[0] === route.screen)?.[2] ?? Board;
  const badge: Record<string, number> = c.data ? { alerts: c.data.analysis?.alerts.filter((a: any) => a.severity === "serious").length ?? 0, casefile: c.data.pins.filter((p: any) => p.status === "proposed").length, intake: c.data.items.flatMap((i: any) => i.problems).filter((p: any) => p.state === "open").length + c.data.items.flatMap((i: any) => i.requests ?? []).filter((r: any) => r.status === "open").length, board: c.data.questions.filter((x: any) => !x.answer).length } : {};
  document.title = c.data ? `${all.find((x) => x[0] === route.screen)?.[1] ?? ""} | ${c.data.info.name}${c.data.info.deliveryFolder && !c.data.info.demo ? " (practice run)" : ""} | ${brand.name}` : brand.name;
  const mark = { background: brand.marking.background, color: brand.marking.color };
  return <Ctx.Provider value={{ boot, data: c.data, caseId, role, setRole, reload: c.reload, live: c.live, receiving: c.receiving, say, go }}><div className="app">
    <div className="mark" style={mark}>{brand.marking.text}</div>
    <div className="top"><a className="brand" href={caseId ? href(caseId, "board") : "#/"} title={brand.tagline}><span dangerouslySetInnerHTML={{ __html: boot.emblem }} style={{ width: 34, height: 34 }} />{brand.name}</a>
      <select className="case" aria-label="Case" value={caseId} onChange={(e) => { location.hash = href(e.target.value, "board"); }}>{cases?.map((x) => <option key={x.id} value={x.id}>{x.name}{x.deliveryFolder && !x.demo ? `, practice run ${/-live-(\d+)$/.exec(x.id)?.[1] ?? 1}` : ""}</option>)}{!cases?.some((x) => x.id === caseId) && <option value={caseId}>{caseId || "No case"}</option>}</select>
      <button className="btn" onClick={() => setOpen(true)}>New case</button><span className="grow" />
      {c.data?.phase !== "idle" && c.data && <span className="tag" style={{ borderColor: "var(--yellow)" }}>{c.data.phase === "working" ? "PROCESSING EVIDENCE" : "ANALYZING"}</span>}
      <input aria-label="Your name" title="Goes into the custody log as you type it. This demonstration has no logins." placeholder="Your name" defaultValue={getPerson()} onChange={(e) => setPerson(e.target.value)} style={{ width: 130, padding: "5px 8px" }} /><div className="roles" role="group" aria-label="Role">{Object.entries(boot.roles).map(([k, v]) => <button key={k} aria-pressed={role === k} onClick={() => setRole(k as Role)}>{v as string}</button>)}</div>
      <button className="btn quiet" onClick={() => setHelp(true)} title="Keyboard shortcuts"><kbd>?</kbd></button></div>
    <nav aria-label="Screens">{SCREENS.map(([id, label, , key]) => <a key={id} href={href(caseId, id)} aria-current={route.screen === id ? "page" : undefined}><span>{label}</span>{badge[id] ? <span className={`tag ${id === "alerts" ? "serious" : ""}`} style={{ fontSize: 12, padding: "0 6px" }}>{badge[id]}</span> : <kbd>{key}</kbd>}</a>)}<div className="sep" />{MORE.map(([id, label]) => <a key={id} href={href(caseId, id)} aria-current={route.screen === id ? "page" : undefined}>{label}</a>)}</nav>
    <main className={["explore", "graph"].includes(route.screen) ? "full" : ""} key={`${caseId}/${route.screen}`}>{c.error ? <div className="error">{c.error}</div> : c.data ? <Screen /> : <Empty>{cases && !cases.length ? <>There is no case yet. <button className="btn main" onClick={() => setOpen(true)}>Open a case</button></> : "Loading..."}</Empty>}</main>
    <div className="mark foot" style={mark}>{brand.marking.text}<small>{brand.disclaimer}</small></div>
    {toast && <div className={`toast ${toast.bad ? "bad" : ""}`} role="status">{toast.text}</div>}{help && <Help onClose={() => setHelp(false)} />}{open && <NewCase cases={cases} removed={async (id) => { await loadCases(); if (id === caseId) location.hash = "#/"; }} onClose={() => { setApiRole(role); setOpen(false); }} done={async (id) => { await loadCases(); setRole("intake"); location.hash = href(id, "intake"); setOpen(false); }} />}
  </div></Ctx.Provider>;
}

function Help({ onClose }: { onClose: () => void }) {
  const keys: [string, string][] = [["1 to 9", "Go to a screen"], ["/", "Explore: type a filter"], ["Up, Down", "Explore: previous, next packet"], ["Page Up, Page Down, Home, End", "Explore: move through the list"], ["F", "Explore: follow the stream"], ["P", "Explore: pin the packet"], ["W", "Explore: open the list in Wireshark"], ["Space", "Link graph: play or pause"], ["Left, Right", "Link graph: move through time"], ["Up, Down, A, X", "Case file, as Review: choose a finding, accept it, reject it"], ["Esc", "Close a window or a stream"], ["?", "This list"]];
  return <Modal title="Keyboard shortcuts" onClose={onClose}><table><tbody>{keys.map(([k, v]) => <tr key={k}><td className="nowrap"><kbd>{k}</kbd></td><td>{v}</td></tr>)}</tbody></table></Modal>;
}

function NewCase({ onClose, done, cases, removed }: { onClose: () => void; done: (id: string) => Promise<void>; cases: any[] | null; removed: (id: string) => Promise<void> }) {
  const [boot, setBoot] = useState<any>(null), [f, set] = useState({ name: "", summary: "", question: "" }), [error, setError] = useState("");
  useEffect(() => { void get("/boot").then(setBoot); }, []);
  const [sure, setSure] = useState("");
  const practice = (cases ?? []).filter((x: any) => x.deliveryFolder && !x.demo);
  const make = async (body: object) => { try { setApiRole("intake"); const c = await send("POST", "/cases", body); await done(c.id); } catch (e) { setError((e as Error).message); } };
  return <Modal title="New case" onClose={onClose}><div className="body stack">{error && <div className="error">{error}</div>}{boot?.deliveries.length > 0 && <><h3>Start from empty with demonstration evidence</h3><p className="dim">The deliveries and their legal authority are registered. No file has been taken in yet.</p>{[...boot.deliveries].sort((a: any) => (a.id === "silent-harbor" ? -1 : 1)).map((d: any) => <button key={d.id} className="btn" style={{ justifyContent: "space-between", whiteSpace: "normal", textAlign: "left" }} onClick={() => make({ delivery: d.id })}><span><b>{d.name}</b><br /><span className="dim small">{d.summary}</span></span><span>Start from empty</span></button>)}{practice.length > 0 && <div className="stack"><span className="dim small">Earlier practice runs take disk space:</span>{practice.map((x: any) => <div key={x.id} className="row"><span className="grow">{x.name} <span className="dim">({x.id})</span></span><button className="btn small" onClick={async () => { if (sure !== x.id) { setSure(x.id); return; } try { setApiRole("intake"); await send("DELETE", `/cases/${x.id}`); await removed(x.id); } catch (e) { setError((e as Error).message); } }}>{sure === x.id ? "Yes, delete it and its evidence copies" : "Delete"}</button></div>)}</div>}<h3 style={{ marginTop: 10 }}>Or a case of your own</h3></>}
    <label className="f">Name<input value={f.name} onChange={(e) => set({ ...f, name: e.target.value })} /></label><label className="f">What is it about?<input value={f.summary} onChange={(e) => set({ ...f, summary: e.target.value })} /></label><label className="f">The question to answer<input value={f.question} onChange={(e) => set({ ...f, question: e.target.value })} /></label><div className="row"><button className="btn main" disabled={f.name.trim().length < 3} onClick={() => make(f)}>Open case</button></div></div></Modal>;
}

const root = createRoot(document.getElementById("root")!);
get("/boot").then((boot) => root.render(<App boot={boot} />), (e) => root.render(<div className="error" style={{ margin: 40 }}>{e.message}</div>));
