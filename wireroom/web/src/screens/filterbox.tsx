// A display filter field that checks itself while you type.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useRef, useState } from "react";
import { get, qs, useShared } from "../api.ts";

export function FilterBox({ value, onApply, status }: { value: string; onApply: (f: string) => void; status?: React.ReactNode }) {
  const { caseId } = useShared(), [text, set] = useState(value), [check, setCheck] = useState<any>(null), box = useRef<HTMLInputElement>(null);
  useEffect(() => set(value), [value]);
  useEffect(() => {
    if (!text.trim()) { setCheck(null); return; }
    const stop = new AbortController(), t = setTimeout(() => get(`/cases/${caseId}/check?${qs({ filter: text })}`, stop.signal).then(setCheck, (e) => { if (!stop.signal.aborted) setCheck({ ok: false, problem: e.message }); }), 160);
    return () => { clearTimeout(t); stop.abort(); };
  }, [text]);
  useEffect(() => { const f = (e: KeyboardEvent) => { if (e.key === "/" && !/INPUT|TEXTAREA|SELECT/.test((e.target as HTMLElement).tagName)) { e.preventDefault(); box.current?.focus(); box.current?.select(); } }; addEventListener("keydown", f); return () => removeEventListener("keydown", f); }, []);
  const bad = check && !check.ok;
  return <form className="filter" onSubmit={(e) => { e.preventDefault(); if (!bad) onApply(text.trim()); }}><div className="box"><input ref={box} aria-label="Display filter" aria-invalid={!!bad} spellCheck={false} className={check ? (check.ok ? "good" : "bad") : ""} value={text} onChange={(e) => set(e.target.value)} onKeyDown={(e) => { if (e.key === "Escape") { set(value); (e.target as HTMLElement).blur(); } }} placeholder={'Wireshark display filter, for example: dns.qry.name contains "cdn"    ( / )'} />{bad && text !== value && <div className="fmsg">{check.problem}</div>}</div><button className="btn main" disabled={!!bad}>Apply</button>{value && <button type="button" className="btn" onClick={() => onApply("")}>Clear</button>}{status}</form>;
}
