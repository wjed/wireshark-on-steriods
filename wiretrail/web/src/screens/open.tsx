// File, Open: any capture straight from disk. The question of authority is asked, never assumed.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useRef, useState } from "react";
import { asRole, raw, send, size, useShared } from "../api.ts";
import { Modal } from "../ui.tsx";

export interface Local { path: string; name: string; size: number }
export function OpenDialog({ files: given, local, into, onClose, opened }: { files?: File[]; local?: Local; /** An open case that takes the files in, as in File, Merge. */ into?: { id: string; name: string }; onClose: () => void; opened: (caseId: string) => Promise<void> }) {
  const [files, setFiles] = useState<(File | Local)[]>(local ? [local] : given ?? []), [own, setOwn] = useState(false), [busy, setBusy] = useState(""), [error, setError] = useState(""), pick = useRef<HTMLInputElement>(null), { boot, go } = useShared();
  const open = async () => {
    setError("");
    setBusy("Opening");
    try {
      const { id, sending } = await asRole("intake", async () => {
        const c: { id: string } = into ?? await send("POST", "/cases", { name: files.length === 1 ? files[0].name : `${files[0].name} and ${files.length - 1} more`, summary: "Opened directly", question: "", quick: true }), items: any[] = [];
        for (const f of files) items.push(await send("POST", `/cases/${c.id}/expect`, { title: f.name, file: f.name, collectedBy: "not stated", where: "not stated", how: "Opened directly from disk", authority: { type: "sample", reference: "Stated on opening: sample or own traffic", start: "1970-01-01T00:00:00Z", end: "2200-01-01T00:00:00Z", content: true, devices: [] } }));
        const sending = files.map((f, i) => ("path" in f ? send("POST", `/cases/${c.id}/items/${items[i].letter}/local-file`, { path: f.path }) : raw(`/cases/${c.id}/items/${items[i].letter}/file`, { method: "PUT", body: f as File })));
        return { id: c.id, sending };
      });
      await opened(id);
      await Promise.all(sending);
    } catch (e) { setError((e as Error).message); setBusy(""); }
  };
  return <Modal title={into ? "Merge captures" : "Open capture files"} onClose={onClose}><div className="body stack">{error && <div className="error">{error}</div>}{into && <p>Added to <b>{into.name}</b>, in order of time. Every packet keeps its capture and its number. If the captures hold the same event, their clocks can be lined up afterwards.</p>}
    <div className="drop" onDragOver={(e) => e.preventDefault()} onDrop={(e) => { e.preventDefault(); e.stopPropagation(); setFiles([...e.dataTransfer.files]); }}>{files.length ? files.map((f, i) => <div key={i}><b>{f.name}</b> <span className="dim">{size(f.size)}</span></div>) : <p className="dim">Drop files here, or</p>}<button className="btn" style={{ marginTop: 10 }} onClick={() => pick.current?.click()}>{files.length ? "Choose other files" : "Choose files"}</button><input ref={pick} type="file" multiple hidden onChange={(e) => setFiles([...(e.target.files ?? [])])} /><p className="faint small" style={{ marginTop: 8 }}>pcap, pcapng, gzip, and every other format the engine reads. Several files open as one list, each packet marked with its file.</p></div>
    <label className="row" style={{ alignItems: "flex-start", flexWrap: "nowrap" }}><input type="checkbox" checked={own} onChange={(e) => setOwn(e.target.checked)} style={{ marginTop: 3 }} /><span><b>This is a sample, or traffic of my own.</b><br /><span className="dim small">{APP} opens nothing without knowing why it may. Evidence collected under an order or with consent goes through <button className="src" onClick={() => { onClose(); go("intake"); }}>Intake</button>, where its dates and limits are enforced.</span></span></label>
    <div className="row"><span className="grow dim small">Read by Wireshark {boot.engine.version.split(" ")[0]}. The file itself is never changed.</span><button className="btn main" disabled={!files.length || !own || !!busy} onClick={open}>{busy ? (into ? "Merging..." : "Opening...") : into ? "Merge" : "Open"}</button></div></div></Modal>;
}
