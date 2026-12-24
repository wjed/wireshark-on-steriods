// Pieces the screens share.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useRef, useState, type ReactNode } from "react";
import { css } from "./theme.ts";
import { href, pk, send, useShared } from "./api.ts";
import { usePull } from "./frame.tsx";

/** One color per evidence item, always with the letter, and always the same one. */
export function itemColor(boot: any, letter: string) { void boot; return css(`c${((letter.charCodeAt(0) - 65) % 5) + 1}`); }
export function ItemTag({ letter }: { letter: string }) { const { boot, data } = useShared(); const i = data?.items.find((x: any) => x.letter === letter); return <span className="item" style={{ borderColor: itemColor(boot, letter) }} title={i ? `Evidence item ${letter}: ${i.title}` : letter}>{letter}</span>; }
const MARKS = { serious: "\u25B2", notable: "\u25C6", low: "\u25CB" } as Record<string, string>;
export function Severity({ level }: { level: string }) { return <span className={`tag ${level}`}>{MARKS[level]} {level[0].toUpperCase() + level.slice(1)}</span>; }

/** A statement's source. One click opens the packets behind it. */
export function Source({ filter, children, packet }: { filter: string; children: ReactNode; packet?: string }) {
  const { caseId } = useShared();
  return <a className="src" href={href(caseId, "explore", { filter, packet })} title={`Show the packets: ${filter}`} onClick={(e) => e.stopPropagation()}>{children}</a>;
}
export function ProofLinks({ proofs }: { proofs: { label: string; item?: string; proof: any }[] }) {
  return <div className="proofs">{proofs.map((p, i) => <span key={i}><Source filter={p.proof.filter} packet={p.proof.first ? `${p.proof.first.item}-${p.proof.first.num}` : undefined}>{p.label}: {pk(p.proof.count)}</Source></span>)}</div>;
}
export function Panel({ title, right, children, body = true }: { title: ReactNode; right?: ReactNode; children: ReactNode; body?: boolean }) { return <section className="panel"><header><h2>{title}</h2>{right}</header>{body ? <div className="body">{children}</div> : children}</section>; }
export function Modal({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const box = useRef<HTMLDivElement>(null), pull = usePull();
  useEffect(() => { const before = document.activeElement as HTMLElement; box.current?.querySelector<HTMLElement>("input,textarea,select,button.main")?.focus(); const f = (e: KeyboardEvent) => { if (e.key === "Escape") { e.stopPropagation(); onClose(); } }; addEventListener("keydown", f, true); return () => { removeEventListener("keydown", f, true); before?.focus?.(); }; }, []);
  return <div className={`modal ${wide ? "wide" : ""}`} role="dialog" aria-modal="true" aria-label={title} onMouseDown={(e) => { if (e.target === e.currentTarget) onClose(); }}><div className="panel" ref={box} style={pull.style}><header onPointerDown={pull.onPointerDown}><h2>{title}</h2><button className="btn quiet small" onClick={onClose}>Close <kbd>Esc</kbd></button></header>{children}</div></div>;
}
/** A button that runs something, shows that it runs, and says what went wrong. */
export function Act({ run, children, className = "", disabled, title }: { run: () => Promise<unknown>; children: ReactNode; className?: string; disabled?: boolean; title?: string }) {
  const [busy, set] = useState(false), { say } = useShared();
  return <button className={`btn ${className}`} title={title} disabled={disabled || busy} onClick={async (e) => { e.stopPropagation(); set(true); try { await run(); } catch (x) { say((x as Error).message, true); } finally { set(false); } }}>{busy ? "Working..." : children}</button>;
}
export interface PinWhat { kind: string; ref?: string; filter?: string; title: string; label?: string; sentence?: string; image?: string }
export function PinButton({ what, small }: { what: PinWhat | (() => PinWhat); small?: boolean }) {
  const [open, set] = useState<PinWhat | null>(null), { data, role } = useShared();
  const ref = typeof what === "function" ? "" : what.ref, done = ref && data.pins.some((p: any) => p.ref === ref && p.status !== "rejected");
  if (role !== "analysis" && role !== "review") return null;
  return <>{done ? <span className="tag ok">&#10003; In case file</span> : <button className={`btn ${small ? "small" : ""}`} onClick={(e) => { e.stopPropagation(); set(typeof what === "function" ? what() : what); }}>Pin to case file</button>}{open && <PinDialog what={open} onClose={() => set(null)} />}</>;
}
export function PinDialog({ what, onClose }: { what: PinWhat; onClose: () => void }) {
  const { caseId, reload, say } = useShared(), [title, setTitle] = useState(what.title), [note, setNote] = useState("");
  return <Modal title="Pin to case file" onClose={onClose}><div className="body stack">{what.image && <img src={what.image} alt="The view that will be pinned" style={{ maxWidth: "100%", maxHeight: 220, objectFit: "contain", border: "1px solid var(--line)" }} />}<label className="f">Title<input value={title} onChange={(e) => setTitle(e.target.value)} /></label><label className="f">Your note (optional)<textarea value={note} onChange={(e) => setNote(e.target.value)} /></label><p className="dim small">Review decides whether it goes into the report.</p><div className="row"><Act className="main" run={async () => { await send("POST", `/cases/${caseId}/pins`, { ...what, title, note }); await reload(); say("Pinned. Review can accept it in the case file."); onClose(); }}>Pin</Act></div></div></Modal>;
}
export const Empty = ({ children }: { children: ReactNode }) => <div className="empty">{children}</div>;
export function Wait({ get, children }: { get: { data: any; error: string; loading: boolean }; children: (d: any) => ReactNode }) { if (get.error) return <div className="error">{get.error}</div>; if (!get.data) return <Empty>Loading...</Empty>; return <>{children(get.data)}</>; }
