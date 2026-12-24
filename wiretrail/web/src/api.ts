// Talks to the local service and keeps the state every screen shares.
// SPDX-License-Identifier: GPL-2.0-or-later
import { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";

const KEY = document.querySelector<HTMLMetaElement>('meta[name="wiretrail-key"]')!.content;
export type Role = "field" | "intake" | "analysis" | "review";
let role: Role = (localStorage.getItem("role") as Role) || "analysis";
let acting: Role | null = null;
export const getRole = () => acting ?? role;
export const setApiRole = (r: Role) => { role = r; };
/** Does one thing in another role, such as opening a file, which only Intake may do. */
export async function asRole<T>(r: Role, run: () => Promise<T>): Promise<T> { const before = acting; acting = r; try { return await run(); } finally { acting = before; } }

let person = localStorage.getItem("person") ?? "";
export const getPerson = () => person;
export const setPerson = (p: string) => { person = p; localStorage.setItem("person", p); };
export const pk = (n: number) => `${(n ?? 0).toLocaleString("en-US")} packet${n === 1 ? "" : "s"}`;

export async function raw(path: string, init: RequestInit = {}): Promise<Response> {
  let r: Response;
  try { r = await fetch(`/api${path}`, { ...init, headers: { "X-Wiretrail": KEY, "X-Role": getRole(), ...(person ? { "X-Person": encodeURIComponent(person) } : {}), ...(init.headers ?? {}) } }); }
  catch (e) { if ((e as Error).name === "AbortError") throw e; throw new Error(`The ${APP} service is not answering. Is its window still open?`); }
  if (!r.ok) { const b = await r.json().catch(() => ({ error: `The service answered ${r.status}.` })); throw new Error(b.error); }
  return r;
}
export const get = async <T = any>(path: string, signal?: AbortSignal): Promise<T> => (await raw(path, { signal })).json();
export const send = async <T = any>(method: string, path: string, body: unknown = {}): Promise<T> => (await raw(path, { method, body: JSON.stringify(body), headers: { "Content-Type": "application/json" } })).json();
export const qs = (o: Record<string, string | number | undefined>) => new URLSearchParams(Object.entries(o).filter(([, v]) => v !== undefined && v !== "").map(([k, v]) => [k, String(v)])).toString();
export async function download(path: string, init: RequestInit, name: string) {
  const blob = await (await raw(path, init)).blob(), a = document.createElement("a");
  a.href = URL.createObjectURL(blob); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
}

// Addresses look like #/case-id/screen?filter=... -----------------------------------------------
export interface Route { caseId: string; screen: string; params: URLSearchParams }
export function parseRoute(): Route {
  const [p, q = ""] = location.hash.replace(/^#\/?/, "").split("?"), [caseId = "", screen = "board"] = p.split("/");
  return { caseId, screen: screen || "board", params: new URLSearchParams(q) };
}
export const href = (caseId: string, screen: string, params: Record<string, string | number | undefined> = {}) => { const q = qs(params); return `#/${caseId}/${screen}${q ? "?" + q : ""}`; };
/** A view that stays open beside the list keeps its own address, while the list goes on to another. */
export const RouteCtx = createContext<Route | null>(null);
export function useRoute() {
  const own = useContext(RouteCtx), [r, set] = useState(parseRoute);
  useEffect(() => { const f = () => set(parseRoute()); addEventListener("hashchange", f); return () => removeEventListener("hashchange", f); }, []);
  return own ?? r;
}

export interface Shared {
  /** Opens a window over the screen, or brings it to the front. */
  win: (w: { id: string; title: string; body: import("react").ReactNode; w?: number; h?: number }) => void; shut: (id: string) => void;
  boot: any; data: any; caseId: string; role: Role; setRole: (r: Role) => void; reload: () => Promise<void>; live: any; receiving: Record<string, { phase: string; done: number; size: number }>;
  say: (text: string, bad?: boolean) => void; go: (screen: string, params?: Record<string, string | number | undefined>) => void;
}
export const Ctx = createContext<Shared>(null as never);
export const useShared = () => useContext(Ctx);

/** The case, kept current by a stream of events from the service. */
export function useCase(caseId: string) {
  const [data, setData] = useState<any>(null), [error, setError] = useState(""), [live, setLive] = useState<any>(null), [receiving, setReceiving] = useState<Record<string, any>>({});
  const timer = useRef<ReturnType<typeof setTimeout> | null>(null);
  const reload = useCallback(async () => { if (!caseId) return; try { setData(await get(`/cases/${caseId}`)); setError(""); } catch (e) { setError((e as Error).message); } }, [caseId]);
  useEffect(() => {
    setData(null); setLive(null); setReceiving({}); setError("");
    if (!caseId) return;
    void reload();
    const stop = new AbortController();
    const soon = () => { timer.current ??= setTimeout(() => { timer.current = null; void reload(); }, 150); };
    void (async () => {
      while (!stop.signal.aborted) {
        try {
          const r = await raw(`/cases/${caseId}/events`, { signal: stop.signal }), reader = r.body!.pipeThrough(new TextDecoderStream()).getReader();
          let rest = "";
          for (;;) {
            const { value, done } = await reader.read();
            if (done) break;
            const lines = (rest + value).split("\n");
            rest = lines.pop()!;
            for (const l of lines) {
              const e = JSON.parse(l);
              if (e.type === "work") setLive(e.work);
              else if (e.type === "receiving") setReceiving((x) => ({ ...x, [e.item]: e }));
              else if (e.type !== "beat" && e.type !== "hello") { if (e.type === "phase" && e.phase === "idle") { setLive(null); setReceiving({}); } soon(); }
            }
          }
        } catch { /* the service stopped or the screen changed */ }
        if (!stop.signal.aborted) await new Promise((r) => setTimeout(r, 1500));
      }
    })();
    return () => stop.abort();
  }, [caseId, reload]);
  return { data, error, live, receiving, reload };
}

/** Loads something and loads it again when its address changes. Old answers are dropped. */
export function useGet<T = any>(path: string | null): { data: T | null; error: string; loading: boolean; again: () => void } {
  const [state, set] = useState<{ data: T | null; error: string; loading: boolean }>({ data: null, error: "", loading: !!path }), [n, bump] = useState(0);
  useEffect(() => {
    if (!path) return;
    const stop = new AbortController();
    set((s) => ({ ...s, loading: true }));
    get<T>(path, stop.signal).then((data) => set({ data, error: "", loading: false }), (e) => { if (!stop.signal.aborted) set({ data: null, error: e.message, loading: false }); });
    return () => stop.abort();
  }, [path, n]);
  return { ...state, again: () => bump((x) => x + 1) };
}

// Showing values --------------------------------------------------------------------------------
export const num = (n: number | null | undefined) => (n ?? 0).toLocaleString("en-US");
export const size = (n: number) => (n >= 1e9 ? `${(n / 1e9).toFixed(2)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(n >= 1e7 ? 0 : 1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(0)} KB` : `${n} B`);
export const nsMs = (ns: string) => Number(BigInt(ns) / 1_000_000n);
export const utc = (ms: number, parts: "min" | "sec" | "ms" | "us" = "sec") => { const s = new Date(ms).toISOString().replace("T", " "); if (parts === "us") return s.slice(0, 19) + (ms % 1000 / 1000).toFixed(6).slice(1); return s.slice(0, { min: 16, sec: 19, ms: 23 }[parts]); };
export const local = (iso: string) => utc(Date.parse(iso), "min");
export const text = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
export const both = (a: string, b: string) => [a, b].filter((x) => x.trim()).map((x) => (/\|\|/.test(x) ? `(${x})` : x)).join(" && ");
