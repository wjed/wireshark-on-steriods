// The display filter field: checks itself while you type, completes field names, remembers.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useRef, useState } from "react";
import { get, qs, useShared } from "../api.ts";
import { useCommands } from "../commands.ts";
import { Icon } from "./icons.tsx";

const past = (): string[] => { try { return JSON.parse(localStorage.getItem("filters") ?? "[]"); } catch { return []; } };
export const remember = (f: string) => { if (f) localStorage.setItem("filters", JSON.stringify([f, ...past().filter((x) => x !== f)].slice(0, 25))); };

export function FilterBox({ value, onApply, status, draft, buttons, main }: { value: string; onApply: (f: string) => void; status?: React.ReactNode; draft?: { text: string; n: number }; buttons?: React.ReactNode; main?: boolean }) {
  const { caseId } = useShared(), [text, set] = useState(value), [check, setCheck] = useState<any>(null), box = useRef<HTMLInputElement>(null);
  const [offer, setOffer] = useState<{ from: number; to: number; list: { f: string; n: string }[] } | null>(null), [at, setAt] = useState(0), [recent, setRecent] = useState(false), typed = useRef(false), wrap = useRef<HTMLFormElement>(null);
  useEffect(() => { set(value); setOffer(null); }, [value]);
  useEffect(() => { if (draft?.n) { set(draft.text); box.current?.focus(); } }, [draft?.n]);
  useEffect(() => {
    if (!text.trim()) { setCheck(null); return; }
    const stop = new AbortController(), t = setTimeout(() => get(`/cases/${caseId}/check?${qs({ filter: text })}`, stop.signal).then(setCheck, (e) => { if (!stop.signal.aborted) setCheck({ ok: false, problem: e.message }); }), 160);
    return () => { clearTimeout(t); stop.abort(); };
  }, [text]);
  useEffect(() => {                         // the word under the cursor
    if (!typed.current) return;
    const p = box.current?.selectionStart ?? text.length, before = text.slice(0, p), w = /[\w.-]*$/.exec(before)![0], inText = (before.match(/"/g)?.length ?? 0) % 2 === 1;
    if (w.length < 2 || inText || /^\d/.test(w) || /^(and|or|not|in|contains|matches|eq|ne)$/.test(w)) { setOffer(null); return; }
    const stop = new AbortController(), t = setTimeout(() => get(`/complete?${qs({ start: w })}`, stop.signal).then((list: any[]) => { const dots = w.split(".").length; const l = list.filter((x) => x.f !== w).sort((a, b) => Math.abs(a.f.split(".").length - dots) - Math.abs(b.f.split(".").length - dots) || (a.f < b.f ? -1 : 1)).slice(0, 60); setOffer(l.length ? { from: p - w.length, to: p, list: l } : null); setAt(0); }, () => {}), 60);
    return () => { clearTimeout(t); stop.abort(); };
  }, [text]);
  useEffect(() => { const f = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node)) { setOffer(null); setRecent(false); } }; addEventListener("mousedown", f); return () => removeEventListener("mousedown", f); }, []);
  if (main) useCommands({ "filter.focus": { run: () => { box.current?.focus(); box.current?.select(); } } });
  const bad = check && !check.ok, warn = check?.ok && /!=/.test(text) && /(ip|tcp|udp|eth|ipv6)\.(addr|port)\s*!=/.test(text);
  const take = (f: string) => { if (!offer) return; typed.current = false; const s = text.slice(0, offer.from) + f + text.slice(offer.to), p = offer.from + f.length; set(s); setOffer(null); requestAnimationFrame(() => { box.current?.focus(); box.current?.setSelectionRange(p, p); }); };
  const apply = (f: string) => { typed.current = false; setOffer(null); setRecent(false); remember(f); onApply(f); };
  const keys = (e: React.KeyboardEvent) => {
    if (offer) {
      if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); setAt((a) => Math.max(0, Math.min(offer.list.length - 1, a + (e.key === "ArrowDown" ? 1 : -1)))); return; }
      if (e.key === "Tab") { e.preventDefault(); take(offer.list[at].f); return; }
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setOffer(null); return; }
    }
    if (e.key === "Escape") { set(value); (e.target as HTMLElement).blur(); }
  };
  return <form className="filter" ref={wrap} onSubmit={(e) => { e.preventDefault(); if (!bad) apply(text.trim()); }}>
    <div className={`box ${check ? (check.ok ? (warn ? "warn" : "good") : "bad") : ""}`}><button type="button" className="fb" title="Recent filters and saved ones" aria-label="Filter bookmarks" onClick={() => { setOffer(null); setRecent(!recent); }}><Icon name="mark" /></button><input ref={box} aria-label="Display filter" aria-invalid={!!bad} aria-autocomplete="list" spellCheck={false} autoComplete="off" className={check ? (check.ok ? (warn ? "warn" : "good") : "bad") : ""} value={text} onChange={(e) => { typed.current = true; setRecent(false); set(e.target.value); }} onKeyDown={keys} placeholder="Apply a display filter ... <Ctrl-/>" />{(value || text) && <button type="button" className="fb" title="Clear the filter" aria-label="Clear" onClick={() => { set(""); if (value) apply(""); }}><Icon name="clear" /></button>}<button className="fb go" disabled={!!bad} title="Apply this filter (Enter)" aria-label="Apply"><Icon name="apply" /></button>
      <button type="button" className="drop-recent" tabIndex={-1} aria-label="Recent filters" title="Recent filters" onClick={() => { setOffer(null); setRecent(!recent); }}>{"\u25BE"}</button>
      {offer ? <div className="offer" role="listbox">{offer.list.map((x, i) => <div key={x.f} role="option" aria-selected={i === at} className={i === at ? "on" : ""} ref={i === at ? (el) => { el?.scrollIntoView({ block: "nearest" }); } : undefined} onMouseDown={(e) => { e.preventDefault(); take(x.f); }}><b>{x.f}</b><span>{x.n}</span></div>)}<small>Tab takes the marked field</small></div>
        : recent ? <div className="offer">{past().length ? past().map((f) => <div key={f} onMouseDown={(e) => { e.preventDefault(); set(f); apply(f); }}><b>{f}</b></div>) : <small>No filter used yet</small>}</div>
          : bad && text !== value ? <div className="fmsg">{check.problem}</div> : null}</div>
    {buttons}{status}</form>;
}
