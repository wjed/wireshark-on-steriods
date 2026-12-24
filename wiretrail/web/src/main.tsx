// SPDX-License-Identifier: GPL-2.0-or-later
import "@fontsource-variable/inter";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "./style.css";
import { lazy, Suspense, useCallback, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { asRole, Ctx, RouteCtx, type Route, get, getPerson, href, qs, setApiRole, setPerson, send, useCase, useRoute, type Role } from "./api.ts";
import { command, commandFor, INSIGHTS, menus, onProblem, showMenus, run, shortcuts, useCommands, type Entry } from "./commands.ts";
import { ContextMenu, FloatWindow, MenuBar, Palette, type Win } from "./menus.tsx";
import { Assistant } from "./screens/assistant.tsx";
import { OpenDialog, type Local } from "./screens/open.tsx";
import { Empty, Modal } from "./ui.tsx";
import { aside, Sheet } from "./frame.tsx";
import { markTour, startTour, touring, tourSeen } from "./tour.ts";
import { Icon } from "./screens/icons.tsx";
import { setTheme, theme, THEMES, type Theme } from "./theme.ts";
import { Board } from "./screens/board.tsx";
import { Intake } from "./screens/intake.tsx";
import { Story } from "./screens/story.tsx";
import { Overview } from "./screens/overview.tsx";
import { Explore } from "./screens/explore.tsx";
import { Alerts } from "./screens/alerts.tsx";
import { Graph } from "./screens/graph.tsx";
import { Entities } from "./screens/entities.tsx";
import { CaseFile } from "./screens/casefile.tsx";
import { FirstLook } from "./screens/firstlook.tsx";
import { Huge, Welcome } from "./screens/samples.tsx";
import { Anywhere, Indicators } from "./screens/indicators.tsx";
import { Pipeline } from "./screens/pipeline.tsx";
import { Trace } from "./screens/trace.tsx";
import { Zeek } from "./screens/zeek.tsx";
import { Captures } from "./screens/captures.tsx";
import { About, Compare } from "./screens/about.tsx";

// Three-dimensional drawing is a large library, so it is loaded only when somebody looks at it.
const Lazy3 = lazy(() => import("./screens/space.tsx").then((m) => ({ default: m.Space }))), Space3 = () => <Suspense fallback={<Empty>Loading...</Empty>}><Lazy3 /></Suspense>;
const SCREENS: [id: string, label: string, view: (() => React.ReactNode) | null, group: number][] = [
  ["explore", "Packets", null, 0], ["zeek", "Zeek logs", Zeek, 0], ["pipeline", "Pipeline", Pipeline, 0], ["trace", "Trace", Trace, 0], ["firstlook", "First look", FirstLook, 1], ["overview", "Overview", Overview, 1], ["alerts", "Alerts", Alerts, 1], ["story", "What happened", Story, 1], ["graph", "Link graph", Graph, 1], ["space", "3D", Space3, 1], ["entities", "Who and what", Entities, 1], ["indicators", "Indicators", Indicators, 1],
  ["board", "Case board", Board, 2], ["intake", "Intake", Intake, 2], ["casefile", "Case file", CaseFile, 2],
];
const CASE = ["board", "intake", "casefile"];
/** Screens of the Insights menu: from one of them the others are a click away. */
const INSIDE = ["firstlook", "alerts", "story", "overview", "graph", "space", "entities", "indicators"];
const MORE: [string, string, () => React.ReactNode][] = [["captures", "Compare Captures", Captures], ["compare", "Old way, new way", Compare], ["about", "About", About]];

function App({ boot }: { boot: any }) {
  const [look, setLook] = useState<Theme>(theme()), dress = (t: Theme) => { setTheme(t); setLook(t); };
  const route = useRoute(), [chosen, setRoleState] = useState<Role>((localStorage.getItem("role") as Role) || "analysis"), [cases, setCases] = useState<any[] | null>(null);
  const [toast, setToast] = useState<{ text: string; bad: boolean } | null>(null), [open, setOpen] = useState(false), [opening, setOpening] = useState<File[] | null>(null), [local, setLocal] = useState<Local | null>(null), [merging, setMerging] = useState(false), [jump, setJump] = useState<{ x: number; y: number } | null>(null), [palette, setPalette] = useState(false), [anywhere, setAnywhere] = useState(false), timer = useRef<ReturnType<typeof setTimeout>>(undefined);
  const [wins, setWins] = useState<(Win & { z: number; n: number })[]>([]), z = useRef(30);
  const [model, setModel] = useState(false);
  useEffect(() => { get("/ai").then((s) => setModel(s.state !== "absent"), () => {}); }, []);
  const caseId = route.caseId, c = useCase(caseId), quick = !!c.data?.info.quick;
  const loadCases = useCallback(async () => { const l = await get("/cases"); setCases(l); return l; }, []);
  useEffect(() => { void loadCases().then((l) => { if (!caseId && l[0]) location.replace(href(l[0].id, "explore")); }); setWins([]); }, [caseId]);
  // A role counts in the case windows, where it can be seen. Everywhere else the person at the screen is the analyst.
  const role: Role = CASE.includes(route.screen) ? chosen : "analysis";
  setApiRole(role);
  const setRole = (r: Role) => { localStorage.setItem("role", r); setRoleState(r); };
  const say = (text: string, bad = false) => { clearTimeout(timer.current); setToast({ text, bad }); timer.current = setTimeout(() => setToast(null), bad ? 9000 : 4500); };
  const go = (screen: string, params = {}) => { location.hash = href(caseId, screen, params); };
  const front = (id: string) => setWins((l) => l.map((w) => (w.id === id ? { ...w, z: ++z.current } : w)));
  const win = (w: Win) => setWins((l) => [...l.filter((x) => x.id !== w.id), { ...w, z: ++z.current, n: z.current }]), shut = (id: string) => setWins((l) => l.filter((x) => x.id !== id));
  onProblem((e) => say(e.message, true));
  // Inside Wiretrail.exe the window can hand over a file, and be closed from the menu.
  const shell = (window as any).chrome?.webview;
  useEffect(() => { if (!shell) return; const f = (e: any) => { if (e.data?.open) void get(`/local-file?${qs({ path: e.data.open })}`).then((x) => setLocal({ ...x, path: e.data.open }), (x) => say(x.message, true)); }; shell.addEventListener("message", f); shell.postMessage("ready"); return () => shell.removeEventListener("message", f); }, []);
  const screen = (id: string) => ({ run: () => go(id) });
  // The tour shows a real case. Without one, the first sample is opened for it, and it waits until that has been read.
  const [due, setDue] = useState(false), [greet, setGreet] = useState(() => !tourSeen());
  const tour = () => { setGreet(false); markTour(); setWins([]); if (c.data && c.data.phase === "idle") startTour({ go, home: () => { beside.current = null; location.hash = packets.current; again((n) => n + 1); } }); else { setDue(true); if (!caseId) { run(`sample.${boot.samples[0]?.file}`); say("Opening a practice case for the tour. This takes about half a minute."); } } };
  useEffect(() => { if (due && c.data?.phase === "idle" && c.data.analysis) { setDue(false); setTimeout(tour, 600); } }, [due, c.data]);
  // A view that was put aside stays open while its links and the list are used. Closing it is the only way out.
  const beside = useRef<Route | null>(null), seen = useRef<Route | null>(null), leaving = useRef(false), [, again] = useState(0);
  if (seen.current !== route) {
    seen.current = route;
    if (route.screen !== "explore") beside.current = route;
    else if (leaving.current || beside.current && (beside.current.caseId !== caseId || CASE.includes(beside.current.screen) || !aside(beside.current.screen))) beside.current = null;
    leaving.current = false;
  }
  const shown = beside.current;
  const packetsHome = () => { if (route.screen === "explore") { beside.current = null; again((n) => n + 1); } else { leaving.current = true; location.hash = packets.current; } };
  useCommands(Object.fromEntries(THEMES.map(([k]) => [`theme.${k}`, { run: () => dress(k), on: look === k }])));
  useCommands({
    "file.open": { run: () => setOpening([]) }, ...(shell ? { "file.quit": { run: () => shell.postMessage("quit") } } : {}), "file.case": { run: () => setOpen(true) }, "file.merge": { run: () => { if (!quick) { setRole("intake"); go("intake"); say("This is an evidence case. Register the capture here, with its authority, and it is merged with the others."); } else setMerging(true); }, off: !c.data || c.data.phase !== "idle", why: c.data ? "Wait until the captures are read" : "Open a capture first" }, "stats.captures": { run: () => go("captures"), off: (c.data?.items.filter((i: any) => i.split).length ?? 0) < 2, why: "There is only one capture. Add another with File, Merge" }, "file.add": { run: () => { setRole("intake"); go("intake"); } }, "file.objects": { run: () => go("entities", { kind: "file" }), off: !c.data }, palette: { run: () => setPalette(true) },
    "transform.pipeline": screen("pipeline"), ...(boot.zeek ? { "transform.zeek": screen("zeek") } : {}),
    "case.firstlook": screen("firstlook"), "case.indicators": screen("indicators"), "case.sweep": { run: () => go("indicators", { check: 1 }) }, "case.space": screen("space"), "find.anywhere": { run: () => setAnywhere(true), off: !c.data },
    "case.board": screen("board"), "case.intake": screen("intake"), "case.story": screen("story"), "case.overview": screen("overview"), "case.graph": screen("graph"), "case.entities": screen("entities"), "case.casefile": screen("casefile"), "case.alerts": screen("alerts"), "case.assistant": { run: () => win({ id: "ask", title: "Ask in Plain Words", w: 640, h: 420, body: <div className="scrollbox" style={{ padding: 12 }}><Assistant /></div> }), off: !model || !c.data?.analysis, why: "No local model is set up on this PC" },
    "help.tour": { run: tour }, "help.keys": { run: () => win({ id: "keys", title: "Keyboard Shortcuts", w: 620, h: 620, body: <Keys /> }) }, "help.compare": screen("compare"), "help.about": screen("about"),
  });
  useEffect(() => {
    const f = (e: KeyboardEvent) => { if (document.querySelector(".modal") || touring()) return; const id = commandFor(e); if (id && command(id)) { e.preventDefault(); run(id); } else if (e.key === "Escape" && !/INPUT|TEXTAREA|SELECT/.test((e.target as HTMLElement).tagName) && document.querySelector(".sheet") && !document.querySelector(".win,.menu")) setTimeout(() => { if (!e.defaultPrevented) document.querySelector<HTMLElement>(".sheet>header .shut:not(.size)")?.click(); }, 0); };
    const over = (e: DragEvent) => e.preventDefault(), drop = (e: DragEvent) => { if (e.defaultPrevented) return; e.preventDefault(); if (e.dataTransfer?.files.length) setOpening([...e.dataTransfer.files]); };
    addEventListener("keydown", f); addEventListener("dragover", over); addEventListener("drop", drop);
    return () => { removeEventListener("keydown", f); removeEventListener("dragover", over); removeEventListener("drop", drop); };
  }, []);
  const packets = useRef(href(caseId, "explore"));
  if (route.screen === "explore") packets.current = location.hash; else if (!packets.current.startsWith(`#/${caseId}/`)) packets.current = href(caseId, "explore");
  const { brand } = boot, all = [...SCREENS, ...MORE], Screen = all.find((x) => x[0] === shown?.screen)?.[2], heading = all.find((x) => x[0] === shown?.screen)?.[1] ?? "";
  const label = (x: any) => `${x.name}${x.deliveryFolder && !x.demo ? `, practice run ${/-live-(\d+)$/.exec(x.id)?.[1] ?? 1}` : ""}`;
  document.title = c.data ? `${c.data.info.name} | ${all.find((x) => x[0] === route.screen)?.[1] ?? ""} | ${brand.name}` : brand.name;
  const mark = { background: brand.marking.background, color: brand.marking.color };
  const bar = showMenus(menus(() => (cases ?? []).slice(0, 15).map((x): Entry => [`recent.${x.id}`, label(x)]), () => [...boot.samples.map((s: any): Entry => [`sample.${s.file}`, `${s.file.slice(0, 2)}  ${s.title}`]), "-", ["sample.huge", "Make a Huge Test Capture\u2026"]]));
  const quickOpen = async (path: string, body: object) => { const c = await asRole("intake", () => send("POST", path, body)); await loadCases(); location.hash = href(c.id, "explore"); return c; };
  useCommands({ ...Object.fromEntries(boot.samples.map((s: any) => [`sample.${s.file}`, { run: async () => { await quickOpen("/samples", { files: [s.file] }); say(s.look); } }])), "sample.huge": { run: () => win({ id: "huge", title: "Make a Huge Test Capture", w: 560, h: 330, body: <Huge open={async (m) => { await quickOpen("/samples/huge", { millions: m }); shut("huge"); }} /> }) } });
  useCommands(Object.fromEntries((cases ?? []).map((x) => [`recent.${x.id}`, { run: () => { location.hash = href(x.id, "explore"); }, on: x.id === caseId }])));
  const serious = c.data?.analysis?.alerts.filter((a: any) => a.severity === "serious").length ?? 0;
  // Who does something matters only where evidence is received, handed over or judged.
  const who = <><input aria-label="Your name" title="Goes into the custody log as you type it. This demonstration has no logins." placeholder="Your name" defaultValue={getPerson()} onChange={(e) => setPerson(e.target.value)} style={{ width: 120 }} /><select aria-label="Role" title="What you may do depends on your role" value={role} onChange={(e) => setRole(e.target.value as Role)}>{Object.entries(boot.roles).map(([k, v]) => <option key={k} value={k}>{v as string}</option>)}</select></>;
  return <Ctx.Provider value={{ win, shut, boot, data: c.data, caseId, role, setRole, reload: c.reload, live: c.live, receiving: c.receiving, say, go }}><div className="app">
    <div className="mark" style={mark}>{brand.marking.text}</div>
    <div className="top"><MenuBar menus={bar} badges={{ Insights: { n: serious, title: `${serious} serious alert${serious === 1 ? "" : "s"}` } }} /><span className="title ell" title={c.data ? label(c.data.info) : undefined}>{c.data ? label(c.data.info) : ""}</span><span className="grow" />{c.data && c.data.phase !== "idle" && <span className="tag busy">{c.data.phase === "working" ? "Processing" : "Analyzing"}</span>}</div>
    <main className="full">{c.error ? <div className="error">{c.error}</div> : c.data ? <><Explore key={caseId} onOpen={(f) => setOpening(f ?? [])} />{shown && Screen && <RouteCtx.Provider value={shown}><Sheet key={shown.screen} id={shown.screen} name={heading} title={INSIDE.includes(shown.screen) ? <button className="sheettitle" title="Go to another insight" aria-haspopup="menu" onClick={(e) => { const r = e.currentTarget.getBoundingClientRect(); setJump({ x: r.left, y: r.bottom + 3 }); }}><b>{heading}</b> {"\u25BE"}</button> : <b>{heading}</b>} right={CASE.includes(shown.screen) && who} close={<button className="shut" aria-label="Back to the packets" title="Back to the packets (Esc)" onClick={packetsHome}><Icon name="clear" /></button>}><div className={`sheetbody ${["graph", "zeek", "pipeline", "trace", "space"].includes(shown.screen) ? "full" : ""}`}><Screen key={`${caseId}/${shown.screen}/${look}`} /></div></Sheet></RouteCtx.Provider>}</> : <Empty>{cases && !cases.length ? <Welcome tour={tour} samples={boot.samples} open={() => setOpening([])} start={() => setOpen(true)} /> : "Loading..."}</Empty>}</main>
    <div className="mark foot" style={mark}>{brand.marking.text}<small>{quick ? brand.disclaimer.replace(/ ?Synthetic data\.?/, "") : brand.disclaimer}</small></div>
    {wins.map((w) => <FloatWindow key={`${w.id}/${w.n}`} win={w} z={w.z} close={() => shut(w.id)} front={() => { if (w.z !== z.current) front(w.id); }} />)}
    {toast && <div className={`toast ${toast.bad ? "bad" : ""}`} role="status">{toast.text}</div>}{jump && <ContextMenu at={jump} entries={INSIGHTS} close={() => setJump(null)} />}{greet && !shown && !wins.length && c.data && c.data.phase === "idle" && !touring() && <div className="hello panel" role="dialog" aria-label="Tour"><h3>New here?</h3><p>A short tour points at each part of the window. It takes two minutes.</p><div className="row"><button className="btn main" onClick={tour}>Take the tour</button><button className="btn" onClick={() => { setGreet(false); markTour(); say("You will find it in the Help menu."); }}>Not now</button></div></div>}{palette && <Palette close={() => setPalette(false)} />}{anywhere && <Anywhere close={() => setAnywhere(false)} />}{(opening || local) && <OpenDialog key={local?.path} files={opening ?? []} local={local ?? undefined} onClose={() => { setOpening(null); setLocal(null); }} opened={async (id) => { await loadCases(); setOpening(null); setLocal(null); location.hash = href(id, "explore"); }} />}{merging && c.data && <OpenDialog into={{ id: caseId, name: c.data.info.name }} onClose={() => setMerging(false)} opened={async () => { setMerging(false); await c.reload(); go("captures"); }} />}{open && <NewCase cases={cases} removed={async (id) => { await loadCases(); if (id === caseId) location.hash = "#/"; }} onClose={() => setOpen(false)} done={async (id) => { await loadCases(); setRole("intake"); location.hash = href(id, "intake"); setOpen(false); }} />}
  </div></Ctx.Provider>;
}

function Keys() {
  const own: [string, string][] = [["Up, Down, Page Up, Page Down, Home, End", "Move through the packet list"], ["Enter, or double-click", "Packet in a window of its own"], ["Tab in the filter", "Take the field that is offered"], ["Space, Left, Right", "Link graph: play, and move through time"], ["Up, Down, A, X", "Case file, as Review: choose, accept, reject"], ["Esc", "Close a window"]];
  return <div className="scrollbox"><p className="dim small" style={{ padding: "8px 12px" }}>The same keys as Wireshark. In a browser tab, the browser keeps Ctrl+N, Ctrl+T and Ctrl+W for itself. In {APP}'s own window they all work.</p><table className="dense"><tbody>{[...own, ...shortcuts().map(([k, l]): [string, string] => [k.split("+").map((x) => x && x[0].toUpperCase() + x.slice(1)).join("+").replace("++", "+Plus"), l])].map(([k, v]) => <tr key={k}><td className="nowrap"><kbd>{k}</kbd></td><td>{v.replace("\u2026", "")}</td></tr>)}</tbody></table></div>;
}

function NewCase({ onClose, done, cases, removed }: { onClose: () => void; done: (id: string) => Promise<void>; cases: any[] | null; removed: (id: string) => Promise<void> }) {
  const [boot, setBoot] = useState<any>(null), [f, set] = useState({ name: "", summary: "", question: "" }), [error, setError] = useState("");
  useEffect(() => { void get("/boot").then(setBoot); }, []);
  const [sure, setSure] = useState("");
  const practice = (cases ?? []).filter((x: any) => (x.deliveryFolder && !x.demo) || x.quick);
  const make = async (body: object) => { try { const c = await asRole("intake", () => send("POST", "/cases", body)); await done(c.id); } catch (e) { setError((e as Error).message); } };
  return <Modal title="New case" onClose={onClose}><div className="body stack">{error && <div className="error">{error}</div>}{boot?.deliveries.length > 0 && <><h3>Start from empty with demonstration evidence</h3><p className="dim">The deliveries and their legal authority are registered. No file has been taken in yet.</p>{[...boot.deliveries].sort((a: any) => (a.id === "silent-harbor" ? -1 : 1)).map((d: any) => <button key={d.id} className="btn" style={{ justifyContent: "space-between", whiteSpace: "normal", textAlign: "left" }} onClick={() => make({ delivery: d.id })}><span><b>{d.name}</b><br /><span className="dim small">{d.summary}</span></span><span>Start from empty</span></button>)}{practice.length > 0 && <div className="stack"><span className="dim small">Earlier practice runs and opened captures take disk space:</span>{practice.map((x: any) => <div key={x.id} className="row"><span className="grow">{x.name} <span className="dim">({x.id})</span></span><button className="btn small" onClick={async () => { if (sure !== x.id) { setSure(x.id); return; } try { await asRole("intake", () => send("DELETE", `/cases/${x.id}`)); await removed(x.id); } catch (e) { setError((e as Error).message); } }}>{sure === x.id ? "Yes, delete it and its evidence copies" : "Delete"}</button></div>)}</div>}<h3 style={{ marginTop: 10 }}>Or a case of your own</h3></>}
    <label className="f">Name<input value={f.name} onChange={(e) => set({ ...f, name: e.target.value })} /></label><label className="f">What is it about?<input value={f.summary} onChange={(e) => set({ ...f, summary: e.target.value })} /></label><label className="f">The question to answer<input value={f.question} onChange={(e) => set({ ...f, question: e.target.value })} /></label><div className="row"><button className="btn main" disabled={f.name.trim().length < 3} onClick={() => make(f)}>Open case</button></div></div></Modal>;
}

setTheme(theme());
const root = createRoot(document.getElementById("root")!);
get("/boot").then((boot) => root.render(<App boot={boot} />), (e) => root.render(<div className="error" style={{ margin: 40 }}>{e.message}</div>));
