// The packet list of a capture that is still being decoded. It can be read from start to end; filters come when decoding is done.
// SPDX-License-Identifier: GPL-2.0-or-later
import { wheelRows } from "../frame.tsx";
import { useCallback, useEffect, useRef, useState } from "react";
import { get, num, useShared } from "../api.ts";
import { Detail } from "./detail.tsx";

interface Row { item: string; num: number; t: number; len: number; src: string; dst: string; proto: string; info: string; bg: string; fg: string }
const PAGE = 100, ROW = 22, COLUMNS = "90px 110px 170px 170px 90px 70px minmax(240px,1fr)", HEAD = ["No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"];
const hex = (c: string) => (c ? (c.startsWith("#") ? c : `#${c}`) : undefined);

export function Early({ live, onSelect, paint }: { paint?: (r: { bg: string; fg: string }) => { bg: string; fg: string }; live: any; onSelect: (key: string) => void }) {
  const turn = useRef(0);
  const { caseId } = useShared(), pages = useRef(new Map<number, Row[]>()), busy = useRef(new Set<number>()), box = useRef<HTMLDivElement>(null), gone = useRef(false);
  const [total, setTotal] = useState(0), [zero, setZero] = useState(0), [top, setTop] = useState(0), [rows, setRows] = useState(20), [sel, setSel] = useState(-1), [detail, setDetail] = useState<any>(null), [problem, setProblem] = useState(""), [, redraw] = useState(0);
  const maxTop = Math.max(0, total - rows + 1), rowAt = (i: number) => pages.current.get(Math.floor(i / PAGE))?.[i % PAGE];
  const load = useCallback(async (p: number) => {
    if (busy.current.has(p) || pages.current.has(p)) return;
    busy.current.add(p);
    try {
      const r = await get(`/cases/${caseId}/early?offset=${p * PAGE}&limit=${PAGE}`);
      if (gone.current) return;
      pages.current.set(p, r.rows); if (pages.current.size > 40) pages.current.delete(pages.current.keys().next().value!);
      setTotal(r.total); if (p === 0 && r.rows[0]) setZero(r.rows[0].t);
      redraw((x) => x + 1);
    } catch { /* decoding has just ended: the full list takes over */ } finally { busy.current.delete(p); }
  }, [caseId]);
  useEffect(() => { gone.current = false; return () => { gone.current = true; }; }, []);
  // While the bar is being dragged, only the place where it rests is decoded.
  useEffect(() => { const t = setTimeout(() => { for (let p = Math.floor(top / PAGE); p <= Math.floor((top + rows) / PAGE); p++) if (!p || p * PAGE < total) void load(p); }, total ? 60 : 0); return () => clearTimeout(t); }, [top, rows, total, load]);
  useEffect(() => { const el = box.current!, o = new ResizeObserver(() => setRows(Math.floor((el.clientHeight - 25) / ROW) + 1)); o.observe(el); return () => o.disconnect(); }, []);
  useEffect(() => {
    if (sel < 0) return;
    const stop = new AbortController(), t = setTimeout(() => get(`/cases/${caseId}/early/${sel}`, stop.signal).then((d) => { setDetail(d); setProblem(""); }, (e) => { if (!stop.signal.aborted) setProblem(e.message); }), 40);
    return () => { clearTimeout(t); stop.abort(); };
  }, [sel, caseId]);
  const pick = (i: number) => { i = Math.max(0, Math.min(total - 1, i)); setSel(i); const r = rowAt(i); if (r) onSelect(`${r.item}-${r.num}`); setTop((t) => (i < t ? i : i > t + rows - 3 ? Math.min(maxTop, i - rows + 3) : t)); };
  const keys = (e: React.KeyboardEvent) => { const d: Record<string, number> = { ArrowDown: 1, ArrowUp: -1, PageDown: rows - 2, PageUp: 2 - rows, Home: -total, End: total }; if (d[e.key]) { e.preventDefault(); pick(Math.max(sel, 0) + d[e.key]); } };
  const thumb = Math.max(4, Math.min(100, (rows / Math.max(1, total)) * 100));
  const drag = (e: React.PointerEvent<HTMLDivElement>) => { const b = e.currentTarget.getBoundingClientRect(), to = (y: number) => setTop(Math.round(Math.max(0, Math.min(1, (y - b.top) / b.height)) * maxTop)), mv = (x: PointerEvent) => to(x.clientY); to(e.clientY); addEventListener("pointermove", mv); addEventListener("pointerup", () => removeEventListener("pointermove", mv), { once: true }); e.preventDefault(); };
  const share = live?.phase === "decode" ? Math.round((live.fraction ?? 0) * 100) : 100;
  return <>
    <div className="earlybar" role="status"><b>{live?.phase === "store" ? "Almost ready" : `Decoding, ${share}%`}</b><div className="bar y"><i style={{ width: `${share}%` }} /></div><span className="dim">You can already read every packet. Filters, statistics and alerts follow when this is done. Protocol and info of a packet can still change, because each page is decoded without the packets before it.</span></div>
    <div className="panes"><div className="plist" ref={box} tabIndex={0} role="grid" aria-label="Packet list, still decoding" aria-rowcount={total} onKeyDown={keys} style={{ height: sel >= 0 ? "55%" : "100%", ["--row" as any]: `${ROW}px` }} onWheel={(e) => { const n = wheelRows(e, turn); if (n) setTop((t) => Math.max(0, Math.min(maxTop, t + n))); }}>
      <div className="phead" role="row" style={{ gridTemplateColumns: COLUMNS }}>{HEAD.map((h) => <span key={h} role="columnheader" className={h === "No." || h === "Length" ? "r" : ""}>{h}</span>)}</div>
      {Array.from({ length: Math.min(rows, Math.max(0, total - top)) }, (_, k) => top + k).map((i) => { const r = rowAt(i), own = { bg: hex(r?.bg ?? ""), fg: hex(r?.fg ?? "") }, look = own.bg && own.fg && paint ? paint({ bg: own.bg, fg: own.fg }) : own; return <div key={i} role="row" aria-selected={i === sel} className={`prow ${i === sel ? "sel" : ""}`} style={{ gridTemplateColumns: COLUMNS, background: look.bg, color: look.fg }} onMouseDown={() => pick(i)}>{r && <><span className="r">{r.num}</span><span>{((r.t - zero) / 1000).toFixed(6)}</span><span>{r.src}</span><span>{r.dst}</span><span>{r.proto}</span><span className="r">{r.len}</span><span title={r.info}>{r.info}</span></>}</div>; })}
      <div className="track" onPointerDown={drag}><i style={{ top: `${maxTop ? (top / maxTop) * (100 - thumb) : 0}%`, height: `${thumb}%` }} /></div></div>
      {sel >= 0 && <div className="lowerbox"><Detail docked d={detail} title="Packet details" error={problem} bytes treeWidth={60} onTreeWidth={() => {}} onJump={() => {}} /></div>}</div>
    <div className="status"><span className="grow dim">{sel >= 0 && rowAt(sel) ? `Packet ${num(rowAt(sel)!.num)}` : ""}</span><span>Packets: {num(total)}</span></div></>;
}
