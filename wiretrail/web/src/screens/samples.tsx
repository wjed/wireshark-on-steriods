// The first screen of a fresh copy, and the maker of huge test captures.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useState } from "react";
import { get, num } from "../api.ts";
import { run } from "../commands.ts";
import { Act } from "../ui.tsx";

export function Welcome({ samples, open, start, tour }: { samples: any[]; open: () => void; start: () => void; tour: () => void }) {
  return <div className="begin" style={{ textAlign: "left", margin: "0 auto" }}><h1>Welcome to {APP}</h1><p className="dim">Open any capture that Wireshark reads, or drop it on this window.</p><div className="row">{samples.length > 0 && <button className="btn main" onClick={tour}>Take the tour</button>}<button className={`btn ${samples.length ? "" : "main"}`} onClick={open}>Open a capture</button><button className="btn" onClick={start}>Start a case with evidence and authority</button></div>
    {samples.length > 0 && <><h3>Or try a sample</h3>{samples.map((s) => <button key={s.file} className="fn" onClick={() => run(`sample.${s.file}`)}><b>{s.title}</b><span className="dim">{s.look}</span></button>)}</>}</div>;
}
export function Huge({ open }: { open: (millions: number) => Promise<void> }) {
  const [m, setM] = useState(5), [p, setP] = useState<any>(null), [busy, setBusy] = useState(false);
  useEffect(() => { if (!busy) return; const t = setInterval(() => get("/samples/huge").then((x) => setP(x.making), () => {}), 400); return () => clearInterval(t); }, [busy]);
  return <div className="stack" style={{ padding: 16 }}><p>Makes one capture of any size out of the office sample: the same four hours again and again, each time as another office. All of it is generated.</p><label className="f">Million packets<input type="number" min={0.1} max={50} step={1} value={m} disabled={busy} onChange={(e) => setM(+e.target.value)} style={{ width: 140 }} /></label>
    <p className="dim small">About {(m * 0.55).toFixed(1)} GB for the file, and {(m * 1.4).toFixed(1)} GB on disk with everything made from it. Reading it takes about {Math.max(1, Math.round(m * 0.6))} {Math.round(m * 0.6) > 1 ? "minutes" : "minute"} on eight cores.</p>
    {busy && <div><div className="bar y" style={{ height: 8 }}><i style={{ width: `${p ? (p.done / p.total) * 100 : 0}%` }} /></div><p className="small dim">{p ? `${num(p.done)} of ${num(p.total)} packets written` : "Starting"}</p></div>}
    <div className="row"><Act className="main" disabled={!(m >= 0.1 && m <= 50)} run={async () => { setBusy(true); try { await open(m); } finally { setBusy(false); } }}>Make and open it</Act></div></div>;
}
