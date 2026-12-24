// Menu bar, context menu, command finder, and windows that float over the screen like Wireshark's.
// SPDX-License-Identifier: GPL-2.0-or-later
import { Edges, follow, onControl, resize, within, type Rect } from "./frame.tsx";
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { allCommands, command, items, run, useCommandList, type Entry, type Menu } from "./commands.ts";

function List({ entries, close, sub, at }: { entries: Entry[]; close: () => void; sub?: boolean; at?: { x: number; y: number } }) {
  const [open, setOpen] = useState(-1), box = useRef<HTMLDivElement>(null), [shift, setShift] = useState({ x: 0, y: 0 }), [cur, setCur] = useState(-1);
  useLayoutEffect(() => { const r = box.current!.getBoundingClientRect(); setShift({ x: r.right > innerWidth - 4 ? (sub ? -(r.width + (box.current!.parentElement?.offsetWidth ?? 0) - 6) : innerWidth - 4 - r.right) : 0, y: r.bottom > innerHeight - 4 ? innerHeight - 4 - r.bottom : 0 }); if (!sub) box.current!.focus({ preventScroll: true }); }, []);
  const usable = entries.map((e, i) => (e === "-" ? -1 : i)).filter((i) => i >= 0);
  const key = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown" || e.key === "ArrowUp") { e.preventDefault(); e.stopPropagation(); const at = usable.indexOf(cur); setCur(usable[(at + (e.key === "ArrowDown" ? 1 : -1) + usable.length) % usable.length]); }
    else if (cur >= 0 && (e.key === "Enter" || e.key === "ArrowRight")) { const x = entries[cur]; if (x !== "-" && !Array.isArray(x)) { e.stopPropagation(); setOpen(cur); } else if (e.key === "Enter" && Array.isArray(x)) { e.stopPropagation(); close(); run(x[0]); } }
  };
  return <div ref={box} className="menu" role="menu" tabIndex={-1} onKeyDown={key} style={at ? { position: "fixed", left: at.x + shift.x, top: at.y + shift.y } : { transform: `translate(${shift.x}px,${shift.y}px)` }}>
    {entries.map((e, i) => {
      if (e === "-") return <hr key={i} />;
      if (!Array.isArray(e)) { const inner = items(e.items); return <div key={i} role="menuitem" aria-haspopup="menu" aria-expanded={open === i} className={`mi ${open === i || cur === i ? "on" : ""} ${inner.length ? "" : "off"}`} onMouseEnter={() => { setOpen(i); setCur(i); }} onClick={() => setOpen(i)}><span className="ck" /><span className="grow">{e.label}</span><span>{"\u203A"}</span>{open === i && inner.length > 0 && <List entries={inner} close={close} sub />}</div>; }
      const c = command(e[0]), off = !c || c.off;
      return <div key={i} role={c?.on === undefined ? "menuitem" : "menuitemcheckbox"} aria-checked={c?.on} aria-disabled={off || undefined} title={off ? c?.why : undefined} className={`mi ${off ? "off" : ""} ${cur === i ? "on" : ""}`} onMouseEnter={() => { setOpen(-1); setCur(i); }} onClick={(x) => { x.stopPropagation(); if (off) return; close(); run(e[0]); }}><span className="ck">{c?.on ? "\u2713" : ""}</span><span className="grow">{c?.label ?? e[1]}</span>{e[2] && <kbd>{e[2]}</kbd>}{e[3] && <span className="hint">{e[3]}</span>}</div>;
    })}</div>;
}
export function MenuBar({ menus, badges = {} }: { menus: Menu[]; badges?: Record<string, { n: number; title: string }> }) {
  const [open, setOpen] = useState(-1), bar = useRef<HTMLDivElement>(null);
  useCommandList();
  useEffect(() => { if (open < 0) return; const f = (e: MouseEvent) => { if (!bar.current?.contains(e.target as Node)) setOpen(-1); }, k = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); setOpen(-1); } else if (e.key === "ArrowLeft" || e.key === "ArrowRight") setOpen((o) => (o + (e.key === "ArrowLeft" ? -1 : 1) + menus.length) % menus.length); }; addEventListener("mousedown", f); addEventListener("keydown", k); addEventListener("blur", () => setOpen(-1), { once: true }); return () => { removeEventListener("mousedown", f); removeEventListener("keydown", k); }; }, [open < 0]);
  return <div className="menubar" role="menubar" ref={bar}>{menus.map((m, i) => <div key={m.label} className="mtop"><button role="menuitem" aria-haspopup="menu" aria-expanded={open === i} className={open === i ? "on" : ""} onMouseDown={() => setOpen(open === i ? -1 : i)} onKeyDown={(e) => { if (e.key === "Enter" || e.key === "ArrowDown") { e.preventDefault(); setOpen(i); } }} onMouseEnter={() => { if (open >= 0) setOpen(i); }}>{m.label}{badges[m.label]?.n > 0 && <b className="count" title={badges[m.label].title}>{badges[m.label].n}</b>}</button>{open === i && <List key={i} entries={items(m.items)} close={() => setOpen(-1)} />}</div>)}</div>;
}
export function ContextMenu({ at, entries, close }: { at: { x: number; y: number }; entries: Entry[]; close: () => void }) {
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => { const f = (e: MouseEvent) => { if (!box.current?.contains(e.target as Node)) close(); }, k = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); close(); } }; addEventListener("mousedown", f, true); addEventListener("keydown", k, true); addEventListener("wheel", close, { once: true }); return () => { removeEventListener("mousedown", f, true); removeEventListener("keydown", k, true); removeEventListener("wheel", close); }; }, []);
  return <div ref={box} className="ctx" onContextMenu={(e) => e.preventDefault()}><List entries={entries} close={close} at={at} /></div>;
}
/** Ctrl+K: any command by a few letters of its name. */
export function Palette({ close }: { close: () => void }) {
  const [q, set] = useState(""), [at, setAt] = useState(0), words = q.toLowerCase().split(/\s+/).filter(Boolean);
  const list = allCommands().filter((c) => { const x = command(c.id); return x && !x.off && words.every((w) => `${c.path} ${c.label}`.toLowerCase().includes(w)); }).slice(0, 14);
  const go = (id: string) => { close(); run(id); };
  return <div className="modal top" onMouseDown={(e) => { if (e.target === e.currentTarget) close(); }}><div className="panel palette" role="dialog" aria-label="Find a command"><input autoFocus placeholder="Type a command: conversations, follow, mark, pipeline..." value={q} onChange={(e) => { set(e.target.value); setAt(0); }} onKeyDown={(e) => { if (e.key === "Escape") close(); else if (e.key === "ArrowDown") { e.preventDefault(); setAt((a) => Math.min(list.length - 1, a + 1)); } else if (e.key === "ArrowUp") { e.preventDefault(); setAt((a) => Math.max(0, a - 1)); } else if (e.key === "Enter" && list[at]) go(list[at].id); }} />{list.map((c, i) => <button key={c.id} className={i === at ? "on" : ""} onMouseEnter={() => setAt(i)} onClick={() => go(c.id)}><span className="faint">{c.path} {"\u203A"}</span> <span className="grow">{c.label.replace("\u2026", "")}</span>{c.keys && <kbd>{c.keys}</kbd>}</button>)}{!list.length && <p className="dim" style={{ padding: 12 }}>No command by that name.</p>}</div></div>;
}

// Windows ----------------------------------------------------------------------------------------

export interface Win { id: string; title: string; body: ReactNode; w?: number; h?: number }
let place = 0;
export function FloatWindow({ win, close, front, z }: { win: Win; close: () => void; front: () => void; z: number }) {
  const area = () => ({ w: innerWidth, h: innerHeight });
  const [r, put] = useState<Rect>(() => { const w = Math.min(innerWidth - 40, win.w ?? 900), h = Math.min(innerHeight - 130, win.h ?? 540), k = (place++ % 6) * 24; return { x: Math.max(10, (innerWidth - w) / 2 - 40 + k), y: Math.max(56, (innerHeight - h) / 2 - 40 + k), w, h }; }), box = useRef<HTMLDivElement>(null), before = useRef<Rect | null>(null);
  const set = (v: Rect) => put(within(v, area(), 20));
  const drag = (how: string) => (e: React.PointerEvent) => { if (e.button || (how === "move" && onControl(e))) return; if (how !== "move") e.preventDefault(); front(); const s = r; if (how !== "move") before.current = null; follow(e, (dx, dy) => { before.current = null; set(how === "move" ? { ...s, x: s.x + dx, y: s.y + dy } : resize(s, how, dx, dy)); }); };
  const large = () => { if (before.current) { set(before.current); before.current = null; } else { before.current = r; set({ x: 22, y: 60, w: innerWidth - 44, h: innerHeight - 130 }); } };
  useEffect(() => { const f = () => put((v) => within(v, area(), 20)); addEventListener("resize", f); return () => removeEventListener("resize", f); }, []);
  useEffect(() => { box.current?.focus(); }, []);
  return <div ref={box} className="win" role="dialog" aria-label={win.title} tabIndex={-1} style={{ left: r.x, top: r.y, width: r.w, height: r.h, zIndex: z }} onMouseDownCapture={front} onKeyDown={(e) => { if (e.key === "Escape" && !/INPUT|SELECT/.test((e.target as HTMLElement).tagName)) { e.stopPropagation(); close(); } }}><header onPointerDown={drag("move")} onDoubleClick={(e) => { if (!onControl(e)) large(); }}><b>{win.title}</b><button className="btn quiet small" aria-label="Close window" onClick={close}>{"\u2715"}</button></header><div className="wbody">{win.body}</div><Edges begin={drag} /><i className="grip" /></div>;
}
