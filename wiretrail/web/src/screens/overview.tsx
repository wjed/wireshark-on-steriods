// The overview builds itself. Every chart is also a filter.
// SPDX-License-Identifier: GPL-2.0-or-later
import { css } from "../theme.ts";
import * as echarts from "echarts/core";
import { BarChart } from "echarts/charts";
import { AriaComponent, BrushComponent, GridComponent, LegendComponent, ToolboxComponent, TooltipComponent } from "echarts/components";
import { CanvasRenderer } from "echarts/renderers";
import { useEffect, useRef, useState } from "react";
import { both, download, href, num, qs, send, size, useGet, useRoute, useShared, utc } from "../api.ts";
import { Act, Empty, itemColor, ItemTag, Modal, Panel, PinButton, Source } from "../ui.tsx";
import { FilterBox } from "./filterbox.tsx";
echarts.use([BarChart, GridComponent, TooltipComponent, LegendComponent, BrushComponent, ToolboxComponent, AriaComponent, CanvasRenderer]);

export const timeFilter = (a: number, b: number) => `frame.time_epoch >= ${(Math.floor(a) / 1000).toFixed(3)} && frame.time_epoch < ${(Math.ceil(b) / 1000).toFixed(3)}`;
export function Overview() {
  const { caseId, data, go, role, reload, say } = useShared(), filter = useRoute().params.get("filter") ?? "", r = useGet(`/cases/${caseId}/overview?${qs({ filter, v: data.analysis?.at })}`), d = r.data, [bytes, setBytes] = useState(true), [saving, setSaving] = useState(false), chart = useRef<any>(null);
  const set = (f: string) => go("overview", { filter: f });
  if (!data.items.some((i: any) => i.split)) return <Empty>The overview builds itself when evidence has been processed.</Empty>;
  return <><div className="head"><div className="grow"><h1>Overview</h1><p>Click any bar and everything else follows. Drag across the timeline to choose a time.</p></div><div className="row"><button className="btn" onClick={() => setSaving(true)}>Save view</button>{(role === "analysis" || role === "review") && <Act run={() => download(`/cases/${caseId}/export`, { method: "POST", body: JSON.stringify({ filter, format: "splunk" }), headers: { "Content-Type": "application/json" } }, `${caseId}-splunk.json`)} title="One JSON event per line, at most 500,000">Export for Splunk</Act>}<PinButton what={() => ({ kind: "chart", filter, title: "Traffic over time", label: "Packets in this chart", image: chart.current?.getDataURL({ backgroundColor: css("panel"), pixelRatio: 1.5 }) })} /></div></div>
    <div className="panel" style={{ marginBottom: 14 }}><FilterBox value={filter} onApply={set} />{data.views.length > 0 && <div className="row" style={{ padding: "7px 12px" }}><span className="dim small">Saved views</span>{data.views.map((v: any) => <a key={v.id} className="btn small" href={href(caseId, v.screen, { filter: v.filter })}>{v.name}</a>)}</div>}</div>{r.error && <div className="error">{r.error}</div>}
    {d?.empty ? <Empty>No packets match this filter.</Empty> : d && <div style={{ opacity: r.loading ? .55 : 1 }}><div className="tiles"><div><span>Packets</span><Source filter={filter}><b className="big">{num(d.total)}</b></Source></div><div><span>Data</span><b className="big">{size(d.bytes)}</b></div><div><span>Conversations</span><b className="big">{num(d.convs)}</b></div><div><span>Evidence items</span><b className="big">{d.items.length}</b></div><div><span>Cut to addressing</span><b className="big">{num(d.cut)}</b></div><div style={{ marginLeft: "auto", borderRight: 0 }}><span>Answered in</span><b className="big">{Math.round(d.ms)} ms</b></div></div>
      <Panel title="Traffic over time" right={<div className="roles"><button aria-pressed={bytes} onClick={() => setBytes(true)}>Data</button><button aria-pressed={!bytes} onClick={() => setBytes(false)}>Packets</button></div>}><Timeline d={d} bytes={bytes} hold={chart} pick={(a, b, item) => set(both(filter, both(timeFilter(a, b), item ? `wr.item == "${item}"` : "")))} /></Panel>
      <div className="grid cols3" style={{ marginTop: 14 }}><Bars title="Busiest devices" rows={d.talkers} value={(x) => x.bytes} show={(x) => `${size(x.bytes)}, ${size(x.sent)} sent`} set={set} item /><Bars title="Busiest outside servers" rows={d.servers} value={(x) => x.bytes} show={(x) => size(x.bytes)} set={set} /><Bars title="Protocols" rows={d.protocols} value={(x) => x.bytes} show={(x) => `${size(x.bytes)}, ${num(x.n)}`} set={set} /><Bars title="Names looked up" rows={d.names} value={(x) => x.n} show={(x) => `${num(x.n)} by ${x.who}`} set={set} /><Bars title="TLS fingerprints" rows={d.prints} value={(x) => x.n} show={(x) => `${num(x.n)}, ${x.who} ${x.who === 1 ? "device" : "devices"}`} set={set} mono /><Things filter={filter} /></div></div>}
    {saving && <SaveView filter={filter} screen="overview" onClose={() => setSaving(false)} />}{void reload}{void say}</>;
}
export function SaveView({ filter, screen, onClose }: { filter: string; screen: string; onClose: () => void }) {
  const [name, set] = useState(""), { caseId, reload, say } = useShared();
  return <Modal title="Save this view" onClose={onClose}><div className="body stack"><label className="f">Name<input value={name} onChange={(e) => set(e.target.value)} /></label><p className="mono dim wrap">{filter || "(no filter)"}</p><div><Act className="main" disabled={!name.trim()} run={async () => { await send("POST", `/cases/${caseId}/views`, { name, filter, screen }); await reload(); say("Saved. Everyone on the case sees it."); onClose(); }}>Save</Act></div></div></Modal>;
}
function Bars({ title, rows, value, show, set, item, mono }: { title: string; rows: any[]; value: (x: any) => number; show: (x: any) => string; set: (f: string) => void; item?: boolean; mono?: boolean }) {
  const top = Math.max(1, ...rows.map(value));
  return <Panel title={title} body={false}><div style={{ padding: "6px 0" }}>{rows.length ? rows.map((x, i) => <button key={i} className="hb" onClick={() => set(x.filter)} title={`${x.label}${x.ip && x.ip !== x.label ? ` (${x.ip})` : ""}\nClick to filter`}><span className={`l ${mono ? "mono" : ""}`}>{item && <b style={{ marginRight: 7 }}>{x.item}</b>}{x.label}</span><span className="small dim">{show(x)}</span><span className="bar"><i style={{ width: `${(value(x) / top) * 100}%` }} /></span></button>) : <Empty>None in this selection.</Empty>}</div></Panel>;
}
function Things({ filter }: { filter: string }) {
  const { data, caseId } = useShared(), a = data.analysis;
  if (!a) return null;
  const files = [...new Map(a.files.map((f: any) => [f.sha256, f])).values()] as any[], clear = a.accounts.filter((x: any) => x.clear);
  return <Panel title="Files, calls and logins" right={filter ? <span className="faint small">whole case</span> : undefined} body={false}><table><tbody>{files.slice(0, 5).map((f) => <tr key={f.sha256}><td><a href={href(caseId, "entities", { kind: "file", id: f.sha256 })}>{f.name}</a></td><td className="r dim nowrap">{size(f.size)}, {a.files.filter((g: any) => g.sha256 === f.sha256).length}x</td></tr>)}{a.calls.map((c: any) => <tr key={c.id}><td><Source filter={c.filter}>Call {c.from} to {c.to}</Source></td><td className="r dim nowrap">{Math.round(c.seconds)} s</td></tr>)}{clear.slice(0, 5).map((c: any, i: number) => <tr key={i}><td><Source filter={c.filter}>{c.service} login as {c.user}</Source></td><td className="r dim nowrap">password readable</td></tr>)}</tbody></table>{!files.length && !a.calls.length && !clear.length && <Empty>None found.</Empty>}</Panel>;
}
function Timeline({ d, bytes, pick, hold }: { d: any; bytes: boolean; pick: (a: number, b: number, item?: string) => void; hold: any }) {
  const box = useRef<HTMLDivElement>(null), { boot } = useShared(), last = useRef(pick);
  last.current = pick;
  useEffect(() => {
    const c = echarts.init(box.current!, undefined, { renderer: "canvas" });
    hold.current = c;
    const { t0, step } = d.time, n = Math.floor((d.time.end - t0) / step) + 1, label = Array.from({ length: n }, (_, i) => t0 + i * step), letters = d.items.map((i: any) => i.item);
    const axis = { axisLine: { lineStyle: { color: css("line2") } }, axisLabel: { color: css("dim"), fontFamily: "Segoe UI", fontSize: 12 }, axisTick: { show: false } };
    c.setOption({ animation: false, aria: { enabled: true }, grid: { left: 62, right: 14, top: 34, bottom: 28 }, legend: { top: 0, left: 0, textStyle: { color: css("bright"), fontSize: 12.5 }, itemWidth: 12, itemHeight: 12, itemStyle: { borderWidth: 0 }, formatter: (l: string) => `Item ${l}` },
      tooltip: { trigger: "axis", axisPointer: { type: "shadow", shadowStyle: { color: "rgba(128,128,128,.16)" } }, backgroundColor: css("raised"), borderColor: css("line2"), textStyle: { color: css("bright"), fontSize: 12.5 }, formatter: (p: any[]) => `${utc(label[p[0].dataIndex], "min")} UTC<br>` + p.filter((x) => x.value).map((x) => `${x.marker} Item ${x.seriesName}: <b>${bytes ? size(x.value) : num(x.value)}</b>`).join("<br>") },
      xAxis: { type: "category", data: label, ...axis, axisLabel: { ...axis.axisLabel, formatter: (v: string) => { const s = utc(+v, "min"); return d.time.end - t0 > 2 * 86400e3 ? s.slice(5, 10) : s.slice(11); }, interval: step * n > 2 * 86400e3 ? (i: number) => new Date(label[i]).getUTCHours() === 0 && new Date(label[i]).getUTCMinutes() === 0 : "auto" } },
      yAxis: { type: "value", ...axis, splitLine: { lineStyle: { color: css("line") } }, axisLabel: { ...axis.axisLabel, formatter: (v: number) => (bytes ? size(v) : num(v)) } }, toolbox: { show: false }, brush: { xAxisIndex: 0, brushType: "lineX", brushMode: "single", brushStyle: { color: "rgba(224,160,32,.2)", borderColor: css("goldf") }, throttleType: "debounce", throttleDelay: 100 },
      series: letters.map((l: string) => { const v = new Array(n).fill(0); for (const r of d.time.rows) if (r.item === l) v[r.b] = bytes ? r.bytes : r.n; return { name: l, type: "bar", stack: "a", data: v, itemStyle: { color: itemColor(boot, l), borderColor: css("panel"), borderWidth: n < 90 ? 1 : 0 }, barCategoryGap: "12%" }; }) });
    c.dispatchAction({ type: "takeGlobalCursor", key: "brush", brushOption: { brushType: "lineX", brushMode: "single" } });
    c.on("brushEnd", (e: any) => { const r = e.areas?.[0]?.coordRange; if (r) { const a = Math.max(0, r[0]), b = Math.min(n - 1, r[1]); last.current(label[a], label[b] + step); } });
    c.getZr().on("click", (e: any) => { const p = c.convertFromPixel({ gridIndex: 0 }, [e.offsetX, e.offsetY]); if (c.containPixel({ gridIndex: 0 }, [e.offsetX, e.offsetY]) && p[0] >= 0 && p[0] < n) last.current(label[p[0]], label[p[0]] + step); });
    const o = new ResizeObserver(() => c.resize()); o.observe(box.current!);
    return () => { o.disconnect(); c.dispose(); };
  }, [d, bytes]);
  return <div ref={box} style={{ height: 230 }} />;
}
void ItemTag;
