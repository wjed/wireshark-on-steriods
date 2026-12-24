// Explore: every packet of every item in one list, with the decoded tree and its bytes.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { download, get, num, pk, qs, send, size, text, useRoute, useShared, utc, both } from "../api.ts";
import { Act, Empty, itemColor, PinDialog, type PinWhat } from "../ui.tsx";
import { FilterBox } from "./filterbox.tsx";
import { SaveView } from "./overview.tsx";

const ROW = 22, PAGE = 200;
interface Row { item: string; num: number; t: number; src: string; dst: string; sn: string; dn: string; proto: string; len: number; info: string; conv: number; flag: number; decoded: boolean; tf: number | null; code: number | null }

/** Quiet tints by kind of traffic. The protocol column says the same thing in words. */
function tint(r: Row) {
  if (!r.decoded) return ["#3a2a00", "#ffe08a"];
  if (r.tf !== null && r.tf & 4) return ["#33090f", "#ffb3ba"];
  const p = r.proto ?? "";
  if (/^DNS|MDNS|LLMNR/.test(p)) return ["#0a1a2b", "#cfe6fb"];
  if (/^HTTP/.test(p)) return r.code && r.code >= 400 ? ["#33090f", "#ffb3ba"] : ["#0f2114", "#d3f0db"];
  if (/^TLS|SSL|QUIC/.test(p)) return ["#15122b", "#dcd6ff"];
  if (/^FTP|SMTP|IMF|POP|IMAP|TELNET/.test(p)) return ["#2a1d06", "#ffe2ae"];
  if (/^SIP|RTP|RTCP/.test(p)) return ["#241026", "#f6d3fa"];
  if (/^ARP|DHCP|NTP|ICMP/.test(p)) return ["#1c1c1c", "#e4e4e4"];
  if (r.tf !== null && (r.tf & 2 || r.tf & 1)) return ["#1a1f27", "#d5dbe4"];
  return ["#000", "#d5dbe4"];
}

export function Explore() {
  const { caseId, data, go, role, say, boot } = useShared(), params = useRoute().params, filter = params.get("filter") ?? "", want = params.get("packet") ?? "";
  const pages = useRef(new Map<number, Row[]>()), [, redraw] = useState(0), [info, setInfo] = useState<any>(null), [error, setError] = useState(""), [top, setTop] = useState(0), [sel, setSel] = useState<number>(-1), [rows, setRows] = useState(20);
  const list = useRef<HTMLDivElement>(null), loading = useRef(new Set<number>()), version = useRef(0), [detail, setDetail] = useState<any>(null), [derror, setDerror] = useState(""), [stream, setStream] = useState<{ kind: string } | null>(null), [pin, setPin] = useState<PinWhat | null>(null), [saving, setSaving] = useState(false);
  const total = info?.total ?? 0, maxTop = Math.max(0, total - rows + 1);
  const load = useCallback(async (page: number) => {
    if (loading.current.has(page) || pages.current.has(page)) return;
    loading.current.add(page);
    const v = version.current;
    try { const r = await get(`/cases/${caseId}/packets?${qs({ filter, offset: page * PAGE, limit: PAGE })}`); if (v !== version.current) return; pages.current.set(page, r.rows); if (pages.current.size > 60) pages.current.delete(pages.current.keys().next().value!); setInfo((i: any) => i ?? r); setError(""); redraw((x) => x + 1); }
    catch (e) { if (v === version.current) { setError((e as Error).message); setInfo({ total: 0, ms: 0, failed: true }); } } finally { if (v === version.current) loading.current.delete(page); }
  }, [caseId, filter]);
  useEffect(() => {                         // a new filter, or new evidence
    version.current++; pages.current.clear(); loading.current.clear(); setInfo(null); setTop(0); setSel(-1); setError("");
    void load(0);
    if (want) { const [, letter, n] = /^([A-Z]\d*)-(\d+)$/.exec(want) ?? []; if (letter) get(`/cases/${caseId}/position?${qs({ filter, item: letter, num: n })}`).then((p) => { if (p.index >= 0) { setTop(Math.max(0, p.index - 5)); setSel(p.index); } else if (p.reason) say(p.reason, true); }, () => {}); }
  }, [filter, want, caseId, data.analysis?.at]);
  useEffect(() => { for (let p = Math.floor(top / PAGE); p <= Math.floor((top + rows) / PAGE); p++) if (p * PAGE < Math.max(total, 1)) void load(p); }, [top, rows, total, load]);
  useEffect(() => { const el = list.current; if (!el) return; const o = new ResizeObserver(() => setRows(Math.floor((el.clientHeight - 27) / ROW) + 1)); o.observe(el); return () => o.disconnect(); }, [!!stream]);
  const at = (i: number) => pages.current.get(Math.floor(i / PAGE))?.[i % PAGE], row = sel >= 0 ? at(sel) : undefined;
  const move = (i: number) => { if (!total) return; i = Math.max(0, Math.min(total - 1, i)); setSel(i); setTop((t) => (i < t ? i : i > t + rows - 3 ? Math.min(maxTop, i - rows + 3) : t)); };
  useEffect(() => {
    if (!row) { setDetail(null); return; }
    const stop = new AbortController(), t = setTimeout(() => get(`/cases/${caseId}/packet/${row.item}/${row.num}`, stop.signal).then((d) => { setDetail(d); setDerror(""); }, (e) => { if (!stop.signal.aborted) { setDerror(e.message); setDetail(null); } }), 25);
    return () => { clearTimeout(t); stop.abort(); };
  }, [row?.item, row?.num]);
  const analyst = role === "analysis" || role === "review";
  const pinRow = () => row && setPin({ kind: "packet", filter: `wr.item == "${row.item}" && frame.number == ${row.num}`, title: `Packet ${row.num} of item ${row.item}`, label: `Packet ${row.num}`, sentence: `Item ${row.item}, packet ${row.num}, ${utc(row.t, "ms")} UTC: ${row.proto}, ${row.sn} to ${row.dn}. ${row.info}` });
  const wireshark = async () => { const r = await send("POST", `/cases/${caseId}/export`, { filter, open: true }); say(`${pk(r.packets)} handed to Wireshark. Each carries its item and original number as a comment.`); };
  const follow = () => { const k = detail?.follow.find((f: string) => f !== "TCP" && f !== "UDP") ?? detail?.follow[0]; if (k) setStream({ kind: k }); };
  const keys = (e: React.KeyboardEvent) => {
    const k = e.key, m: Record<string, number> = { ArrowDown: sel + 1, ArrowUp: sel - 1, PageDown: Math.max(sel, 0) + rows - 2, PageUp: sel - rows + 2, Home: 0, End: total - 1 };
    if (k in m) { e.preventDefault(); move(m[k]); } else if (k === "f") follow(); else if (k === "p" && analyst) pinRow(); else if (k === "w" && analyst) wireshark().catch((x) => say(x.message, true));
  };
  const visible = Array.from({ length: Math.min(rows, Math.max(0, total - top)) }, (_, i) => top + i), thumb = total ? Math.max(3, (rows / total) * 100) : 100;
  const drag = (e: React.PointerEvent<HTMLDivElement>) => { const el = e.currentTarget, r = el.getBoundingClientRect(); el.setPointerCapture(e.pointerId); const go2 = (y: number) => setTop(Math.round(Math.max(0, Math.min(1, (y - r.top) / r.height)) * maxTop)); go2(e.clientY); const mv = (x: PointerEvent) => go2(x.clientY); el.addEventListener("pointermove", mv); el.addEventListener("pointerup", () => el.removeEventListener("pointermove", mv), { once: true }); };
  const cell = (r: Row, field: "src" | "dst") => { const name = field === "src" ? r.sn : r.dn, ip = r[field]; return <span title={`${name}\n${ip}\nDouble-click to filter`} onDoubleClick={() => go("explore", { filter: both(filter, `wr.addr == ${text(ip)}`) })}>{name ?? ip}</span>; };
  if (stream && row) return <Stream row={row} kind={stream.kind} kinds={detail?.follow ?? []} onKind={(kind) => setStream({ kind })} onClose={() => setStream(null)} />;
  return <><FilterBox value={filter} onApply={(f) => go("explore", { filter: f })} status={<span className="dim small nowrap" style={{ minWidth: 178, textAlign: "right" }} aria-live="polite">{info?.failed ? "Not answered" : info ? <><b style={{ color: "#fff" }}>{num(total)}</b> packet{total === 1 ? "" : "s"} in {info.ms < 10 ? info.ms.toFixed(1) : Math.round(info.ms)} ms<br /><span className="faint">answered by the {info.by === "both" ? "database and engine" : info.by}</span></> : error ? "" : <>Searching...<br /><span className="faint">the engine may be reading every part</span></>}</span>} />
    <div className="row" style={{ padding: "5px 12px", background: "var(--panel)", borderBottom: "1px solid var(--line)" }}><Act className="small" disabled={!analyst || !total || !boot.engine.wireshark} title={analyst ? "Hands over exactly these packets" : "Network Analysis or Review can export"} run={wireshark}>Open in Wireshark</Act><Act className="small" disabled={!analyst || !total} run={() => download(`/cases/${caseId}/export`, { method: "POST", body: JSON.stringify({ filter, format: "csv" }), headers: { "Content-Type": "application/json" } }, `${caseId}.csv`)}>CSV</Act><button className="btn small" onClick={() => go("overview", { filter })}>Chart these packets</button><button className="btn small" onClick={() => setSaving(true)}>Save view</button>{analyst && <button className="btn small" disabled={!total} onClick={() => setPin({ kind: "filter", filter, title: "Packets that match a filter", label: "Matching packets" })}>Pin this list</button>}
      <span className="dim small" style={{ marginLeft: 8 }}>Try</span>{TRY.map(([l, f]) => <button key={l} className="btn small quiet" title={f} onClick={() => go("explore", { filter: f })}>{l}</button>)}</div>
    <div className="plist" ref={list} tabIndex={0} aria-label="Packets" onKeyDown={keys} onWheel={(e) => setTop((t) => Math.max(0, Math.min(maxTop, t + Math.sign(e.deltaY) * Math.max(1, Math.round(Math.abs(e.deltaY) / 33)))))}><div className="phead"><span /><span className="r">Packet</span><span>Time (UTC)</span><span>Source</span><span>Destination</span><span>Protocol</span><span className="r">Bytes</span><span>Info</span></div>
      {error ? <div className="error" style={{ margin: 12 }}>{error}</div> : info && !total ? <Empty>No packets match this filter.</Empty> : visible.map((i) => { const r = at(i); if (!r) return <div key={i} className="prow faint"><span /><span>...</span></div>; const [bg, fg] = tint(r); return <div key={i} className={`prow ${i === sel ? "sel" : ""}`} style={{ background: bg, color: fg }} onMouseDown={() => { setSel(i); }}><span style={{ color: i === sel ? "#000" : itemColor(boot, r.item), fontWeight: 500 }}>{r.item}</span><span className="r">{r.num}</span><span>{utc(r.t, "us")}</span>{cell(r, "src")}{cell(r, "dst")}<span>{r.proto}</span><span className="r">{r.len}</span><span title={r.info}>{r.flag ? <b title={r.flag === 2 ? "Other people's traffic: addressing only" : "Addressing only under this authority"}>[content removed] </b> : ""}{r.decoded ? r.info || <i className="faint">part of a longer message, shown at its last packet</i> : "Not decoded: the decoder stopped on this part"}</span></div>; })}
      <div className="track" onPointerDown={drag}><i style={{ top: `${maxTop ? (top / maxTop) * (100 - thumb) : 0}%`, height: `${thumb}%` }} /></div></div>
    {row && <Detail d={detail} row={row} error={derror} onFollow={(k) => setStream({ kind: k })} onPin={analyst ? pinRow : undefined} reload={async () => setDetail(await get(`/cases/${caseId}/packet/${row.item}/${row.num}?whole=1`))} />}{pin && <PinDialog what={pin} onClose={() => { setPin(null); list.current?.focus(); }} />}{saving && <SaveView filter={filter} screen="explore" onClose={() => setSaving(false)} />}</>;
}
const TRY: [string, string][] = [["DNS", "dns"], ["Web requests", "http.request"], ["Logins", "ftp.request.command == \"PASS\" || urlencoded-form.key contains \"pass\""], ["TLS names", "tls.handshake.extensions_server_name"], ["Resets", "tcp.flags.reset == 1"], ["Calls", "sip || rtp"], ["Large packets", "frame.len > 1400"]];

interface N { l: string; h?: [number, number]; i?: [number, number]; f?: string; fn?: string; n?: N[]; ds?: number; s?: string; t?: string; e?: number; v?: string; jump?: number }
function Detail({ d, row, error, onFollow, onPin, reload }: { d: any; row: Row; error: string; onFollow: (k: string) => void; onPin?: () => void; reload: () => Promise<void> }) {
  const [open, setOpen] = useState<Set<string>>(new Set()), [sel, setSel] = useState<{ path: string; node: N } | null>(null), [src, setSrc] = useState(0), { go } = useShared(), hex = useRef<HTMLDivElement>(null);
  const names = useRef(new Set<string>());        // what stays open from packet to packet
  const flat = useMemo(() => { const out: { path: string; node: N; depth: number }[] = []; const walk = (ns: N[], depth: number, base: string) => ns.forEach((n, i) => { const path = `${base}/${i}`; out.push({ path, node: n, depth }); if (n.n) walk(n.n, depth + 1, path); }); walk(d?.tree ?? [], 0, ""); return out; }, [d]);
  useEffect(() => { const tops = flat.filter((x) => !x.depth && x.node.n), first = tops[tops.length - 1]?.path; setOpen(new Set(flat.filter((x) => x.node.n && (names.current.has(x.node.fn ?? x.node.l.split(":")[0]) || x.path === first)).map((x) => x.path))); setSel(null); setSrc(0); }, [flat]);
  const toggle = (path: string, node: N) => setOpen((o) => { const s = new Set(o), k = node.fn ?? node.l.split(":")[0]; if (s.has(path)) { s.delete(path); names.current.delete(k); } else { s.add(path); names.current.add(k); } return s; });
  const sources = useMemo(() => [{ name: "Packet", bytes: d?.bytes ?? "" }, ...(d?.sources ?? [])].map((s: any) => ({ name: s.name, data: Uint8Array.from(atob(s.bytes ?? ""), (c) => c.charCodeAt(0)) })), [d]);
  const bytes = sources[src]?.data ?? new Uint8Array(), limit = 24000, range = sel?.node.h && (sel.node.ds ?? 0) === src ? [sel.node.h[0], sel.node.h[0] + sel.node.h[1]] : [-1, -1];
  const pick = (path: string, node: N) => { setSel({ path, node }); if (node.h) setSrc(node.ds ?? 0); };
  const atByte = (o: number) => { let best: (typeof flat)[0] | null = null; for (const x of flat) if ((x.node.ds ?? 0) === src && x.node.h && x.node.h[1] > 0 && o >= x.node.h[0] && o < x.node.h[0] + x.node.h[1] && (!best || x.node.h[1] <= best.node.h![1])) best = x; if (!best) return; const p = best.path.split("/").slice(1), s = new Set(open); for (let i = 1; i < p.length; i++) s.add("/" + p.slice(0, i).join("/")); setOpen(s); setSel({ path: best.path, node: best.node }); setTimeout(() => document.querySelector(".tnode.sel")?.scrollIntoView({ block: "nearest" }), 0); };
  useEffect(() => { hex.current?.querySelector("i.on")?.scrollIntoView({ block: "nearest" }); }, [sel, src]);
  const shown = (path: string) => { const p = path.split("/").slice(1); for (let i = 1; i < p.length; i++) if (!open.has("/" + p.slice(0, i).join("/"))) return false; return true; };
  const jump = sel?.node.jump, useful = sel?.node.f && sel.node.fn !== "frame";
  return <><div className="dbar"><b>Item {row.item}, packet {num(row.num)}</b>{d?.stream && <span className="dim">{d.stream.kind}.stream {num(d.stream.n)}</span>}{d && <span className="faint nowrap">decoded with {num(d.slice.packets)} of its {num(d.slice.conversation)} packets in {Math.round(d.ms.cut + d.ms.decode)} ms</span>}{d && !d.slice.whole && d.slice.conversation <= 120000 && <Act className="small quiet" title="Needed when data spreads over the whole conversation. Takes longer." run={reload}>Use the whole conversation</Act>}<span className="grow" />{jump && <button className="btn small" onClick={() => go("explore", { filter: `wr.conv == ${row.conv}`, packet: `${row.item}-${jump}` })}>Go to packet {num(jump)}</button>}{useful && <><span className="mono dim" style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", maxWidth: 380 }}>{sel!.node.f}</span><button className="btn small" onClick={() => go("explore", { filter: sel!.node.f! })}>Filter by this</button></>}<button className="btn small" onClick={() => go("explore", { filter: d?.stream ? `wr.item == "${row.item}" && ${d.stream.kind}.stream == ${d.stream.n}` : `wr.conv == ${row.conv}`, packet: `${row.item}-${row.num}` })}>Conversation</button>{(d?.follow ?? []).map((k: string) => <button key={k} className="btn small" onClick={() => onFollow(k)}>Follow {k}</button>)}{onPin && <button className="btn small" onClick={onPin}>Pin</button>}</div>
    {d?.authority && <div style={{ background: "#2a1d06", borderBottom: "1px solid var(--gold)", padding: "5px 12px" }}><b>{d.authority}</b></div>}
    <div className="detail">{error ? <div><div className="error" style={{ margin: 12 }}>{error}</div></div> : <><div className="tree" role="tree" aria-label="Decoded packet">{flat.filter((x) => shown(x.path)).map((x) => <div key={x.path} role="treeitem" aria-expanded={x.node.n ? open.has(x.path) : undefined} aria-selected={sel?.path === x.path} className={`tnode ${x.depth ? "" : "top"} ${sel?.path === x.path ? "sel" : ""} ${x.node.s && /warn|error/i.test(x.node.s) ? "warn" : ""}`} style={{ paddingLeft: 6 + x.depth * 16 }} onClick={() => pick(x.path, x.node)} onDoubleClick={() => x.node.n && toggle(x.path, x.node)}><button tabIndex={-1} aria-label={open.has(x.path) ? "Close" : "Open"} onClick={(e) => { e.stopPropagation(); if (x.node.n) toggle(x.path, x.node); }}>{x.node.n ? (open.has(x.path) ? "\u25BE" : "\u25B8") : ""}</button><span>{x.node.l}</span></div>)}</div>
      <div ref={hex}>{sources.length > 1 && <div className="roles" style={{ borderWidth: "0 0 1px" }}>{sources.map((s, i) => <button key={i} aria-pressed={src === i} onClick={() => setSrc(i)}>{s.name}</button>)}</div>}<Hex bytes={bytes.subarray(0, limit)} from={range[0]} to={range[1]} onByte={atByte} />{bytes.length > limit && <p className="dim small" style={{ padding: 10 }}>The first {num(limit)} of {num(bytes.length)} bytes.</p>}{!bytes.length && d && <Empty>No bytes were kept for this packet.</Empty>}</div></>}</div></>;
}
function Hex({ bytes, from, to, onByte }: { bytes: Uint8Array; from: number; to: number; onByte: (o: number) => void }) {
  const lines = []; for (let o = 0; o < bytes.length; o += 16) lines.push(o);
  const click = (e: React.MouseEvent) => { const v = (e.target as HTMLElement).dataset.o; if (v) onByte(+v); };
  return <div className="hex" onClick={click}>{lines.map((o) => <div key={o}><b>{o.toString(16).padStart(4, "0")}  </b>{Array.from({ length: 16 }, (_, k) => { const i = o + k, on = i >= from && i < to; return i < bytes.length ? <i key={k} data-o={i} className={on ? "on" : ""}>{bytes[i].toString(16).padStart(2, "0")}{k === 7 ? "  " : " "}</i> : <span key={k}>{k === 7 ? "    " : "   "}</span>; })}<b> </b>{Array.from(bytes.subarray(o, o + 16), (b, k) => <i key={k} data-o={o + k} className={o + k >= from && o + k < to ? "on" : ""}>{b >= 32 && b < 127 ? String.fromCharCode(b) : "."}</i>)}</div>)}</div>;
}
function Stream({ row, kind, kinds, onKind, onClose }: { row: Row; kind: string; kinds: string[]; onKind: (k: string) => void; onClose: () => void }) {
  const { caseId, go } = useShared(), [s, set] = useState<any>(null), [error, setError] = useState(""), [mode, setMode] = useState("text");
  useEffect(() => { set(null); get(`/cases/${caseId}/follow/${row.item}/${row.num}/${kind}`).then(set, (e) => setError(e.message)); }, [kind]);
  useEffect(() => { const f = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); }; addEventListener("keydown", f); return () => removeEventListener("keydown", f); }, []);
  const show = (b64: string) => { const raw = atob(b64); if (mode === "hex") return raw.slice(0, 4096).replace(/[\s\S]/g, (c) => c.charCodeAt(0).toString(16).padStart(2, "0") + " "); return raw.slice(0, 20000).replace(/[^\x20-\x7e\r\n\t]/g, ".").replace(/\r\n/g, "\n") + (raw.length > 20000 ? `\n[${num(raw.length - 20000)} more bytes]` : ""); };
  return <><div className="dbar" style={{ padding: 9 }}><button className="btn small" onClick={onClose}>Back <kbd>Esc</kbd></button><b>{kind} stream, item {row.item}</b>{s && <span className="dim">client {s.client} sent {size(s.clientBytes)}, server {s.server} sent {size(s.serverBytes)}</span>}<span className="grow" /><div className="roles">{kinds.map((k) => <button key={k} aria-pressed={k === kind} onClick={() => onKind(k)}>{k}</button>)}</div><div className="roles">{["text", "hex"].map((m) => <button key={m} aria-pressed={m === mode} onClick={() => setMode(m)}>{m === "text" ? "Text" : "Hex"}</button>)}</div></div>
    <div className="stream">{error ? <div className="error">{error}</div> : !s ? <Empty>Reading the stream...</Empty> : <>{s.chunks.slice(0, 1500).map((c: any, i: number) => <div key={i} className={c.server ? "s" : "c"} title={`Packet ${c.num}: double-click to open`} onDoubleClick={() => { onClose(); go("explore", { filter: `wr.conv == ${row.conv}`, packet: `${s.item}-${c.num}` }); }}><span className="faint">{c.server ? "server" : "client"}, packet {c.num}</span>{"\n"}{show(c.data)}</div>)}{(s.cut || s.chunks.length > 1500) && <p className="dim">Only the beginning is shown. "Open in Wireshark" hands over all of it.</p>}</>}</div></>;
}
