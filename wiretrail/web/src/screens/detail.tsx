// The decoded tree and the bytes of one packet, as in Wireshark's lower panes.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useMemo, useRef, useState } from "react";
import { get, num, useShared } from "../api.ts";
import { useCommands } from "../commands.ts";
import { apart } from "./captures.tsx";
import { Act, Empty } from "../ui.tsx";

export interface N { l: string; h?: [number, number]; i?: [number, number]; f?: string; fn?: string; n?: N[]; ds?: number; s?: string; t?: string; e?: number; v?: string; jump?: number }
/** What the next "apply as filter" or "copy" is about. */
export interface Subject { from: "list" | "tree"; filter: string; field: string; value: string; text: string; bytes?: Uint8Array }

const kept = new Set<string>();        // what stays open from packet to packet
let field = "";                         // the field that was selected last, also after the list was filtered
export function Detail({ d, title, error, docked, bytes: showBytes, treeWidth, onTreeWidth, onSubject, onMenu, onJump, reload, words, onAlert, onSeen }: { onSeen?: (item: string, num: number) => void } & { words?: string; onAlert?: (id: string) => void; d: any; title: string; error: string; docked?: boolean; bytes: boolean; treeWidth: number; onTreeWidth: (w: number) => void; onSubject?: (s: Subject | null, again?: boolean) => void; onMenu?: (e: React.MouseEvent) => void; onJump: (num: number) => void; reload?: () => Promise<void> }) {
  const [open, setOpen] = useState<Set<string>>(new Set()), [sel, setSel] = useState<{ path: string; node: N } | null>(null), [src, setSrc] = useState(0), hex = useRef<HTMLDivElement>(null), tree = useRef<HTMLDivElement>(null), box = useRef<HTMLDivElement>(null);
  const name = (n: N) => n.fn ?? n.l.split(":")[0];
  const flat = useMemo(() => { const out: { path: string; node: N; depth: number }[] = []; const walk = (ns: N[], depth: number, base: string) => ns.forEach((n, i) => { const path = `${base}/${i}`; out.push({ path, node: n, depth }); if (n.n) walk(n.n, depth + 1, path); }); walk(d?.tree ?? [], 0, ""); return out; }, [d]);
  const sources = useMemo(() => [{ name: "Frame", bytes: d?.bytes ?? "" }, ...(d?.sources ?? [])].map((s: any) => ({ name: s.name, data: Uint8Array.from(atob(s.bytes ?? ""), (c) => c.charCodeAt(0)) })), [d]);
  useEffect(() => {
    setOpen(new Set(flat.filter((x) => x.node.n && kept.has(name(x.node))).map((x) => x.path)));
    if (!flat.length) return;
    const again = field && flat.find((x) => x.node.fn === field);          // the same field in the next packet stays selected
    if (again) pick(again.path, again.node, true); else { setSel(null); setSrc(0); onSubject?.(null, true); }
  }, [flat]);
  const toggle = (path: string, node: N, want?: boolean) => setOpen((o) => { const s = new Set(o), k = name(node); if (want ?? !s.has(path)) { s.add(path); kept.add(k); } else { s.delete(path); kept.delete(k); } return s; });
  const bytes = sources[src]?.data ?? new Uint8Array(), limit = 24000, range = sel?.node.h && (sel.node.ds ?? 0) === src ? [sel.node.h[0], sel.node.h[0] + sel.node.h[1]] : [-1, -1];
  const pick = (path: string, node: N, again = false) => {
    setSel({ path, node });
    if (!again) field = node.fn ?? "";
    if (node.h) setSrc(node.ds ?? 0);
    const b = node.h ? sources[node.ds ?? 0]?.data.slice(node.h[0], node.h[0] + node.h[1]) : undefined, colon = node.l.indexOf(": ");
    onSubject?.({ from: "tree", filter: node.f ?? "", field: node.fn ?? "", value: node.v ?? (colon > 0 ? node.l.slice(colon + 2) : node.l), text: node.l, bytes: b }, again);
  };
  const atByte = (o: number) => { let best: (typeof flat)[0] | null = null; for (const x of flat) if ((x.node.ds ?? 0) === src && x.node.h && x.node.h[1] > 0 && o >= x.node.h[0] && o < x.node.h[0] + x.node.h[1] && (!best || x.node.h[1] <= best.node.h![1])) best = x; if (!best) return; const p = best.path.split("/").slice(1), s = new Set(open); for (let i = 1; i < p.length; i++) s.add("/" + p.slice(0, i).join("/")); setOpen(s); pick(best.path, best.node); setTimeout(() => tree.current?.querySelector(".tnode.sel")?.scrollIntoView({ block: "nearest" }), 0); };
  useEffect(() => { hex.current?.querySelector("i.on")?.scrollIntoView({ block: "nearest" }); }, [sel, src]);
  const shown = useMemo(() => flat.filter((x) => { const p = x.path.split("/").slice(1); for (let i = 1; i < p.length; i++) if (!open.has("/" + p.slice(0, i).join("/"))) return false; return true; }), [flat, open]);
  const all = (want: boolean, under = "") => setOpen((o) => { const s = new Set(o); for (const x of flat) if (x.node.n && x.path.startsWith(under)) { if (want) { s.add(x.path); kept.add(name(x.node)); } else { s.delete(x.path); kept.delete(name(x.node)); } } return s; });
  const keys = (e: React.KeyboardEvent) => {
    if (e.ctrlKey || e.altKey || e.shiftKey) return;
    const i = shown.findIndex((x) => x.path === sel?.path), go = (k: number) => { const x = shown[Math.max(0, Math.min(shown.length - 1, k))]; if (x) { pick(x.path, x.node); setTimeout(() => tree.current?.querySelector(".tnode.sel")?.scrollIntoView({ block: "nearest" }), 0); } };
    const k = e.key;
    if (k === "ArrowDown") go(i + 1); else if (k === "ArrowUp") go(i - 1); else if (k === "Home") go(0); else if (k === "End") go(shown.length - 1);
    else if (k === "ArrowRight" && sel) { if (sel.node.n && !open.has(sel.path)) toggle(sel.path, sel.node, true); else go(i + 1); }
    else if (k === "ArrowLeft" && sel) { if (open.has(sel.path)) toggle(sel.path, sel.node, false); else { const up = sel.path.slice(0, sel.path.lastIndexOf("/")), n = shown.findIndex((x) => x.path === up); if (n >= 0) go(n); } }
    else if (k === "Enter" && sel) { if (sel.node.jump) onJump(sel.node.jump); else if (sel.node.n) toggle(sel.path, sel.node); } else return;
    e.preventDefault(); e.stopPropagation();
  };
  const none = { off: !d, why: "Select a packet first" }, noField = { off: !sel, why: "Select a field in the packet details first" };
  if (docked) useCommands({
    "view.expand": { run: () => all(true), ...none }, "view.collapse": { run: () => all(false), ...none }, "view.expandsub": { run: () => sel && all(true, sel.path), ...noField }, "view.collapsesub": { run: () => sel && all(false, sel.path), ...noField },
    "go.linked": { run: () => sel?.node.jump && onJump(sel.node.jump), off: !sel?.node.jump, why: "Select a field that points to another packet" },
    "file.bytes": { run: () => { const n = sel?.node; if (!n?.h) return; const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([sources[n.ds ?? 0].data.slice(n.h[0], n.h[0] + n.h[1])])); a.download = `${n.fn ?? "bytes"}.bin`; a.click(); }, off: !sel?.node.h?.[1], why: "Select a field in the packet details first" },
  });
  const split = (e: React.PointerEvent) => { const r = box.current!.getBoundingClientRect(), mv = (x: PointerEvent) => onTreeWidth(Math.max(20, Math.min(80, ((x.clientX - r.left) / r.width) * 100))); addEventListener("pointermove", mv); addEventListener("pointerup", () => removeEventListener("pointermove", mv), { once: true }); e.preventDefault(); };
  return <div className="lower" aria-label={title}>{d?.authority && <div className="withheld"><b>{d.authority}</b></div>}{((words && !d?.authority) || d?.alerts?.length > 0 || d?.seen?.length > 0) && <div className="words">{!d?.authority && words}{d?.alerts?.map((a: any) => <button key={a.id} className="part" title="Open this alert" onClick={() => onAlert?.(a.id)}>{"\u25B2"} Part of an alert: {a.title}</button>)}{d?.seen?.map((s: any) => <button key={s.item + s.num} className="part seen" title="Go to this packet in the other capture" onClick={() => onSeen?.(s.item, s.num)}>{"\u21C4"} Item {s.item} recorded it too, {Math.abs(s.ns) < 1000 ? "at the same moment" : `${apart(s.ns)} ${s.ns < 0 ? "earlier" : "later"}`} (packet {num(s.num)})</button>)}</div>}
    {error ? <div className="error" style={{ margin: 12 }}>{error}</div> : <div ref={box} className="detail" style={{ gridTemplateColumns: showBytes ? `${treeWidth}% 5px minmax(0,1fr)` : "minmax(0,1fr)" }}>
      <div className="tree" role="tree" aria-label="Packet details" tabIndex={0} ref={tree} onKeyDown={keys}>{shown.map((x) => <div key={x.path} role="treeitem" aria-expanded={x.node.n ? open.has(x.path) : undefined} aria-selected={sel?.path === x.path} className={`tnode ${x.depth ? "" : "top"} ${sel?.path === x.path ? "sel" : ""} ${x.node.s && /warn|error/i.test(x.node.s) ? "warn" : ""} ${x.node.jump ? "jump" : ""}`} style={{ paddingLeft: 4 + x.depth * 16 }} onMouseDown={(e) => { if (e.button === 2 || e.button === 0) pick(x.path, x.node); }} onContextMenu={(e) => { e.preventDefault(); setTimeout(() => onMenu?.(e), 0); }} onDoubleClick={() => (x.node.jump ? onJump(x.node.jump) : x.node.n && toggle(x.path, x.node))}><button tabIndex={-1} aria-label={open.has(x.path) ? "Close" : "Open"} onClick={(e) => { e.stopPropagation(); if (x.node.n) toggle(x.path, x.node); }}>{x.node.n ? (open.has(x.path) ? "\u25BE" : "\u25B8") : ""}</button><span>{x.node.l}</span></div>)}
        {reload && d && !d.slice.whole && d.slice.conversation <= 120000 && <div style={{ padding: "6px 10px", whiteSpace: "normal" }}><span className="faint">Decoded with {num(d.slice.packets)} of this conversation's {num(d.slice.conversation)} packets. </span><Act className="small" title="Needed when a message spreads over the whole conversation. Takes longer." run={reload}>Use all of them</Act></div>}</div>
      {showBytes && <><i className="vsplit" onPointerDown={split} /><div ref={hex} className="hexpane" onContextMenu={(e) => { if (sel && onMenu) { e.preventDefault(); onMenu(e); } }}><Hex bytes={bytes.subarray(0, limit)} from={range[0]} to={range[1]} onByte={atByte} />{bytes.length > limit && <p className="dim small" style={{ padding: 10 }}>The first {num(limit)} of {num(bytes.length)} bytes.</p>}{!bytes.length && d && <Empty>No bytes were kept for this packet.</Empty>}{sources.length > 1 && <div className="srctabs">{sources.map((s, i) => <button key={i} aria-pressed={src === i} onClick={() => setSrc(i)}>{s.name} ({num(s.data.length)} bytes)</button>)}</div>}</div></>}</div>}</div>;
}
function Hex({ bytes, from, to, onByte }: { bytes: Uint8Array; from: number; to: number; onByte: (o: number) => void }) {
  const [over, setOver] = useState(-1), lines = []; for (let o = 0; o < bytes.length; o += 16) lines.push(o);
  const at = (e: React.MouseEvent) => { const v = (e.target as HTMLElement).dataset.o; return v === undefined ? -1 : +v; };
  const cls = (i: number) => (i >= from && i < to ? "on" : i === over ? "over" : "");
  return <div className="hex" onMouseDown={(e) => { const o = at(e); if (o >= 0 && e.button === 0) onByte(o); }} onMouseMove={(e) => setOver(at(e))} onMouseLeave={() => setOver(-1)}>{lines.map((o) => <div key={o}><b>{o.toString(16).padStart(4, "0")}   </b>{Array.from({ length: 16 }, (_, k) => { const i = o + k; return i < bytes.length ? <i key={k} data-o={i} className={cls(i)}>{bytes[i].toString(16).padStart(2, "0")}{k === 7 ? "  " : " "}</i> : <span key={k}>{k === 7 ? "    " : "   "}</span>; })}<b>  </b>{Array.from(bytes.subarray(o, o + 16), (b, k) => <i key={k} data-o={o + k} className={cls(o + k)}>{b >= 32 && b < 127 ? String.fromCharCode(b) : "\u00B7"}</i>)}</div>)}</div>;
}
/** A packet in a window of its own. */
export function PacketWindow({ item, n }: { item: string; n: number }) {
  const { caseId, go } = useShared(), [d, set] = useState<any>(null), [error, setError] = useState(""), [w, setW] = useState(55);
  useEffect(() => { get(`/cases/${caseId}/packet/${item}/${n}`).then(set, (e) => setError(e.message)); }, []);
  return <Detail d={d} title={`Packet ${n}`} error={error} bytes treeWidth={w} onTreeWidth={setW} onJump={(k) => go("explore", { filter: "", packet: `${item}-${k}` })} />;
}
