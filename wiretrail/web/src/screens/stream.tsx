// Follow Stream, in a window of its own as in Wireshark.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useMemo, useRef, useState } from "react";
import { get, num, size, useShared } from "../api.ts";
import { Empty } from "../ui.tsx";

type Show = "ASCII" | "UTF-8" | "Hex Dump" | "Raw";
export function StreamWindow({ item, n, kind, stream, apply }: { item: string; n: number; kind: string; stream: string; apply: (filter: string, packet?: string) => void }) {
  const { caseId } = useShared(), [s, set] = useState<any>(null), [error, setError] = useState(""), [show, setShow] = useState<Show>("ASCII"), [side, setSide] = useState("both"), [find, setFind] = useState(""), [hit, setHit] = useState(0), box = useRef<HTMLDivElement>(null);
  useEffect(() => { get(`/cases/${caseId}/follow/${item}/${n}/${kind}`).then(set, (e) => setError(e.message)); }, []);
  const chunks = useMemo(() => (s?.chunks ?? []).filter((c: any) => side === "both" || c.server === (side === "server")).map((c: any) => { const b = Uint8Array.from(atob(c.data), (x) => x.charCodeAt(0)); return { ...c, b, text: render(b, show) }; }), [s, side, show]);
  const hits = find.length > 1 ? chunks.reduce((a: number, c: any) => a + c.text.toLowerCase().split(find.toLowerCase()).length - 1, 0) : 0;
  useEffect(() => { box.current?.querySelectorAll("mark")[hit]?.scrollIntoView({ block: "center" }); }, [hit, find]);
  let seen = 0;
  const marked = (t: string) => { if (find.length < 2) return t; const out: React.ReactNode[] = [], low = t.toLowerCase(), f = find.toLowerCase(); let at = 0; for (let i = low.indexOf(f); i >= 0; i = low.indexOf(f, at)) { out.push(t.slice(at, i), <mark key={i} className={seen === hit ? "now" : ""}>{t.slice(i, i + f.length)}</mark>); seen++; at = i + f.length; } out.push(t.slice(at)); return out; };
  const save = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob(chunks.map((c: any) => c.b))); a.download = `stream-${item}-${stream.replace(/\W+/g, "-")}-${side}.bin`; a.click(); };
  if (error) return <div className="error" style={{ margin: 12 }}>{error}</div>;
  if (!s) return <Empty>Reading the stream...</Empty>;
  return <div className="streamwin"><div className="stream" ref={box} tabIndex={0}>{chunks.slice(0, 1500).map((c: any, i: number) => <div key={i} className={c.server ? "s" : "c"} title={`Packet ${c.num}. Double-click to go there.`} onDoubleClick={() => apply("", `${item}-${c.num}`)}>{marked(c.text)}</div>)}{(s.cut || chunks.length > 1500) && <p className="dim">Only the beginning is shown.</p>}</div>
    <div className="row bar2"><span className="dim">{num(s.chunks.filter((c: any) => !c.server).length)} client pieces, {num(s.chunks.filter((c: any) => c.server).length)} server pieces</span></div>
    <div className="row bar2"><select aria-label="Which side" value={side} onChange={(e) => setSide(e.target.value)}><option value="both">Entire conversation ({size(s.clientBytes + s.serverBytes)})</option><option value="client">{s.client} {"\u2192"} {s.server} ({size(s.clientBytes)})</option><option value="server">{s.server} {"\u2192"} {s.client} ({size(s.serverBytes)})</option></select><label className="dim">Show as <select value={show} onChange={(e) => setShow(e.target.value as Show)}>{["ASCII", "UTF-8", "Hex Dump", "Raw"].map((x) => <option key={x}>{x}</option>)}</select></label><span className="grow" /><label className="dim">Find <input value={find} style={{ width: 180 }} onChange={(e) => { setFind(e.target.value); setHit(0); }} onKeyDown={(e) => { if (e.key === "Enter" && hits) setHit((hit + (e.shiftKey ? hits - 1 : 1)) % hits); }} /></label><button className="btn small" disabled={!hits} onClick={() => setHit((hit + 1) % hits)}>{find.length > 1 ? (hits ? `${Math.min(hit + 1, hits)} of ${hits}` : "Not found") : "Find Next"}</button></div>
    <div className="row bar2"><span className="grow" /><button className="btn small" onClick={() => apply(`!(${stream})`)}>Filter Out This Stream</button><button className="btn small" onClick={save}>Save as{"\u2026"}</button></div></div>;
}
function render(b: Uint8Array, show: Show): string {
  const cut = b.length > 20000 ? `\n[${num(b.length - 20000)} more bytes]` : "", x = b.subarray(0, 20000);
  if (show === "Raw") return [...x].map((v) => v.toString(16).padStart(2, "0")).join("") + cut;
  if (show === "Hex Dump") { const out = []; for (let o = 0; o < x.length; o += 16) { const r = x.subarray(o, o + 16); out.push(`${o.toString(16).padStart(8, "0")}  ${[...r].map((v) => v.toString(16).padStart(2, "0")).join(" ").padEnd(48)} ${[...r].map((v) => (v >= 32 && v < 127 ? String.fromCharCode(v) : ".")).join("")}`); } return out.join("\n") + "\n" + cut; }
  if (show === "UTF-8") return new TextDecoder().decode(x).replace(/\r\n/g, "\n") + cut;
  return [...x].map((v) => (v === 10 || v === 9 || (v >= 32 && v < 127) ? String.fromCharCode(v) : v === 13 ? "" : ".")).join("") + cut;
}
