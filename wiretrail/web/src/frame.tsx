// Windows that move: by their title, and from every edge and corner. The title always stays in reach.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useLayoutEffect, useRef, useState, type PointerEvent as Press, type ReactNode } from "react";

export interface Rect { x: number; y: number; w: number; h: number }
const MIN = { w: 380, h: 200 }, EDGES = ["n", "s", "e", "w", "ne", "nw", "se", "sw"];
/** Keeps a window where its title can be reached. */
export const within = (r: Rect, area: { w: number; h: number }, top = 0): Rect => { const w = Math.max(MIN.w, Math.min(r.w, Math.max(MIN.w, area.w))), h = Math.max(MIN.h, Math.min(r.h, Math.max(MIN.h, area.h - top))); return { w, h, x: Math.round(Math.max(150 - w, Math.min(area.w - 170, r.x))), y: Math.round(Math.max(top, Math.min(area.h - 64, r.y))) }; };
/** Follows the pointer until it is let go. */
export function follow(e: Press, move: (dx: number, dy: number, at: PointerEvent) => void) {
  const x = e.clientX, y = e.clientY, stop = () => {
    // Letting go after a pull is not a click on what lies under the pointer.
    if (document.body.classList.contains("moving")) { const no = (c: Event) => { c.stopPropagation(); c.preventDefault(); }; addEventListener("click", no, { capture: true, once: true }); setTimeout(() => removeEventListener("click", no, true), 60); }
    removeEventListener("pointermove", go); removeEventListener("pointerup", stop); removeEventListener("pointercancel", stop); document.body.classList.remove("moving"); };
  const go = (m: PointerEvent) => { if (Math.abs(m.clientX - x) + Math.abs(m.clientY - y) > 3) document.body.classList.add("moving"); if (document.body.classList.contains("moving")) move(m.clientX - x, m.clientY - y, m); };
  addEventListener("pointermove", go); addEventListener("pointerup", stop); addEventListener("pointercancel", stop);
}
export const onControl = (e: { target: EventTarget }) => !!(e.target as HTMLElement).closest("button:not(.sheettitle),input,select,textarea,a");
export function Edges({ begin }: { begin: (edge: string) => (e: Press) => void }) { return <>{EDGES.map((k) => <i key={k} className={`rim at-${k}`} onPointerDown={begin(k)} />)}</>; }
export function resize(s: Rect, edge: string, dx: number, dy: number): Rect {
  const r = { ...s };
  if (edge.includes("e")) r.w = Math.max(MIN.w, s.w + dx);
  if (edge.includes("s")) r.h = Math.max(MIN.h, s.h + dy);
  if (edge.includes("w")) { r.w = Math.max(MIN.w, s.w - dx); r.x = s.x + s.w - r.w; }
  if (edge.includes("n")) { const y = Math.max(0, Math.min(s.y + s.h - MIN.h, s.y + dy)); r.h = s.h + s.y - y; r.y = y; }
  return r;
}

/** Where each window over the packets was put, kept for the next time. Nothing stored means that it fills the space. */
const read = (id: string): Rect | null => { try { const r = JSON.parse(localStorage.getItem(`place.${id}`) ?? "null"); return r && [r.x, r.y, r.w, r.h].every(Number.isFinite) ? r : null; } catch { return null; } };
/** True if a window was put aside, so that the list beside it can be worked with. */
export function aside(id: string) { const r = read(id), m = document.querySelector("main"); return !!r && !!m && r.w * r.h < m.clientWidth * m.clientHeight * .8; }

/** A view over the packet list. It opens large. Pull it by its title and it becomes a window beside the list. */
export function Sheet({ id, name, title, right, close, children }: { id: string; name: string; title: ReactNode; right?: ReactNode; close: ReactNode; children: ReactNode }) {
  const [r, put] = useState<Rect | null>(() => read(id)), box = useRef<HTMLElement>(null), last = useRef<Rect | null>(r), area = () => { const m = box.current!.parentElement!; return { w: m.clientWidth, h: m.clientHeight }; };
  const set = (v: Rect | null) => { if (v) { v = within(v, area()); last.current = v; localStorage.setItem(`place.${id}`, JSON.stringify(v)); } else localStorage.removeItem(`place.${id}`); put(v); };
  const now = (): Rect => { const b = box.current!.getBoundingClientRect(), m = box.current!.parentElement!.getBoundingClientRect(); return { x: b.left - m.left, y: b.top - m.top, w: b.width, h: b.height }; };
  const smaller = (): Rect => { const a = area(), w = Math.round(a.w * .6), h = Math.round(a.h * .72); return { x: a.w - w - 24, y: 14, w, h }; };
  useLayoutEffect(() => { const f = () => { if (box.current) put((v) => (v ? within(v, area()) : v)); }; f(); addEventListener("resize", f); return () => removeEventListener("resize", f); }, []);
  const toggle = () => set(r ? null : last.current ?? smaller());
  const move = (e: Press) => {
    if (e.button || onControl(e)) return;
    const m = box.current!.parentElement!.getBoundingClientRect(); let s = now(), full = !r;
    follow(e, (dx, dy) => {
      if (full) { const k = last.current ?? smaller(), px = e.clientX - m.left; s = { w: k.w, h: k.h, x: px - k.w * ((px - s.x) / s.w), y: s.y }; full = false; }
      set({ ...s, x: s.x + dx, y: s.y + dy });
    });
  };
  const size = (edge: string) => (e: Press) => { if (e.button) return; e.preventDefault(); const s = now(); follow(e, (dx, dy) => set(resize(s, edge, dx, dy))); };
  return <section ref={box} className={`sheet s-${id} ${r ? "free" : ""}`} role="dialog" aria-label={name} style={r ? { left: r.x, top: r.y, width: r.w, height: r.h, right: "auto", bottom: "auto" } : undefined}>
    <header onPointerDown={move} onDoubleClick={(e) => { if (!onControl(e)) toggle(); }}>{title}<span className="grow" />{right}<button className="shut size" aria-label={r ? "Fill the space" : "Make it a smaller window"} title={r ? "Fill the space (or double-click the title)" : "Make it a smaller window (or pull it by the title)"} onClick={toggle}><svg width="11" height="11" viewBox="0 0 11 11" fill="none" stroke="currentColor">{r ? <path d="M.5.5h10v10H.5z" /> : <path d="M2.5 2.5V.5h8v8h-2M.5 2.5h8v8h-8z" />}</svg></button>{close}</header>{children}<Edges begin={size} />
  </section>;
}

/** Lets a dialog be pulled aside by its title. */
export function usePull() {
  const [at, set] = useState({ x: 0, y: 0 });
  return { style: at.x || at.y ? { transform: `translate(${at.x}px,${at.y}px)` } : undefined, onPointerDown: (e: Press) => { if (e.button || onControl(e)) return; const s = at, b = (e.currentTarget as HTMLElement).getBoundingClientRect(); follow(e, (dx, dy) => set({ x: s.x + Math.max(110 - b.right, Math.min(innerWidth - 90 - b.left, dx)), y: s.y + Math.max(-b.top, Math.min(innerHeight - 40 - b.top, dy)) })); } };
}

/** Rows to move for a turn of the wheel. A touchpad sends many small steps: they are added up until they make a row. */
export function wheelRows(e: { deltaY: number; deltaMode: number }, rest: { current: number }): number {
  const px = e.deltaMode === 1 ? e.deltaY * 33 : e.deltaMode === 2 ? e.deltaY * 600 : e.deltaY;
  if (Math.sign(px) !== Math.sign(rest.current)) rest.current = 0;
  rest.current += px;
  const n = Math.trunc(rest.current / 33);
  rest.current -= n * 33;
  return n;
}
