// Packets: Wireshark's main window over the whole case. List, tree, bytes, and the same habits.
// SPDX-License-Identifier: GPL-2.0-or-later
import { wheelRows } from "../frame.tsx";
import { css } from "../theme.ts";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { both, download, get, num, pk, qs, send, text, useRoute, useShared, utc } from "../api.ts";
import { COLORIZE, COPY, FILTER_MENUS, FOLLOW, run, TIMES, useCommands, type Command, type Entry } from "../commands.ts";
import { ContextMenu } from "../menus.tsx";
import { Empty, itemColor, PinDialog, type PinWhat } from "../ui.tsx";
import { theme, THEMES } from "../theme.ts";
import { apart, clockTrouble } from "./captures.tsx";
import { Early } from "./early.tsx";
import { plain } from "../plain.ts";
import { Detail, PacketWindow, type Subject } from "./detail.tsx";
import { FilterBox } from "./filterbox.tsx";
import { Icon, Tool } from "./icons.tsx";
import { SaveView } from "./overview.tsx";
import { STATS, statsWindow } from "./stats.tsx";
import { StreamWindow } from "./stream.tsx";

const PAGE = 200;
export interface Row { item: string; num: number; t: number; pt: number | null; src: string; dst: string; sn: string; dn: string; proto: string; len: number; info: string; conv: number; st: number | null; flag: number; decoded: boolean; tf: number | null; code: number | null; rule: string | null; lv: string | null; x?: string[] }

// Settings of the window, kept on this PC.
const FRESH = { time: "", names: null as boolean | null, colors: true, plain: true, details: true, bytes: true, minimap: true, zoom: 0, split: 56, tree: 52, widths: {} as Record<string, number>, cols: [] as string[] };
type Prefs = typeof FRESH;
const load = (): Prefs => { try { return { ...FRESH, ...JSON.parse(localStorage.getItem("window.midnight") ?? "{}") }; } catch { return FRESH; } };
const WIDTH: Record<string, number> = { rel: 20, item: 42, no: 78, time: 216, src: 170, dst: 170, proto: 78, len: 62 };
const HEAD: Record<string, string> = { rel: "", item: "Item", no: "No.", time: "Time", src: "Source", dst: "Destination", proto: "Protocol", len: "Length", info: "Info" };

const hue = (h: string) => { const [r, g, b] = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255), hi = Math.max(r, g, b), lo = Math.min(r, g, b), d = hi - lo; return { h: !d ? 225 : ((hi === r ? (g - b) / d + 6 : hi === g ? (b - r) / d + 2 : (r - g) / d + 4) * 60) % 360, l: (hi + lo) / 2, s: d }; };
/** Wireshark's own coloring rules at night: each keeps its hue, so a color still means what a Wireshark user expects. */
export const midnight = (r: { bg: string; fg: string }) => { const b = hue(r.bg), f = hue(r.fg); if (b.l < .25) return { bg: "#050505", fg: f.s > .15 ? `hsl(${f.h} 90% 74%)` : "#e4eaf8" }; if (b.l < .5) return { bg: `hsl(${b.h} 72% 24%)`, fg: "#ffe9b8" }; return { bg: `hsl(${b.h} ${b.s < .03 ? 4 : theme() === "blue" ? 44 : 24}% ${theme() === "blue" ? 15 : 13}%)`, fg: `hsl(${b.h} ${b.s < .03 ? 20 : 78}% 86%)` }; };
const TINTS = ["", "#ffc0c0", "#ffc0ff", "#e0c0e0", "#c0c0ff", "#c0e0e0", "#c0ffff", "#c0ffc0", "#ffffc0", "#e0e0c0"];

export function Explore({ onOpen }: { onOpen: (files?: File[]) => void }) {
  const { caseId, data, go, role, say, boot, live, win, shut } = useShared(), route = useRoute(), mine = useRef(route.params);
  if (route.screen === "explore") mine.current = route.params;     // a window over the list does not disturb it
  const filter = mine.current.get("filter") ?? "", want = mine.current.get("packet") ?? "";
  const [prefs, setPrefs] = useState(load), pref = (p: Partial<Prefs>) => setPrefs((o) => { const n = { ...o, ...p }; localStorage.setItem("window.midnight", JSON.stringify(n)); return n; });
  const ready = data.items.filter((i: any) => i.split), many = ready.length > 1, names = prefs.names ?? many, time = prefs.time || (many ? "date" : "first"), ROW = 20 + prefs.zoom * 2, font = 12.5 + prefs.zoom;
  const [sort, setSort] = useState({ by: "time", down: false }), cols = prefs.cols, colKey = cols.join(","), stamp = `${ready.map((i: any) => i.stages.processed).join()}${data.analysis?.at ?? ""}`;
  const pages = useRef(new Map<number, { rows: Row[]; before: number | null }>()), loading = useRef(new Set<number>()), version = useRef(0), list = useRef<HTMLDivElement>(null), [, redraw] = useState(0);
  const [info, setInfo] = useState<any>(null), [error, setError] = useState(""), [top, setTop] = useState(0), [sel, setSel] = useState(-1), [rows, setRows] = useState(20), [detail, setDetail] = useState<any>(null), [derror, setDerror] = useState("");
  const [subject, setSubject] = useState<Subject | null>(null), [cell, setCell] = useState("info"), [menu, setMenu] = useState<{ x: number; y: number; items: Entry[] } | null>(null), [pin, setPin] = useState<PinWhat | null>(null), [saving, setSaving] = useState(false), [draft, setDraft] = useState({ text: "", n: 0 });
  const [bar, setBar] = useState<"" | "find" | "go">(""), [find, setFind] = useState({ how: "text", value: "" }), [goTo, setGoTo] = useState({ item: "", num: "" }), [marks, setMarks] = useState<Set<string>>(new Set()), [refs, setRefs] = useState<Map<string, number>>(new Map()), [tints, setTints] = useState<Map<number, number>>(new Map()), [map, setMap] = useState<(string | null)[]>([]);
  const inTree = useRef(false);                                    // whether the details or the list were used last
  const past = useRef<string[]>([]), at = useRef(-1), jumping = useRef(false);
  // Nothing on screen goes away before what replaces it is there. While a page of rows or the next packet is on its way, the last complete picture stays.
  const turn = useRef(0), drawn = useRef<React.ReactNode[]>([]), before = useRef({ total: 0, info: null as any }), pane = useRef<Row | undefined>(undefined), finding = useRef(false), [slow, setSlow] = useState(false), [tick, setTick] = useState(0);
  if (info) before.current = { total: info.total ?? 0, info };
  const total = info ? info.total ?? 0 : before.current.total, maxTop = Math.max(0, total - rows + 1), sq = { sort: sort.by === "time" && !sort.down ? undefined : sort.by, down: sort.down ? 1 : undefined };

  // Pages of rows ----------------------------------------------------------------------------------
  const loadPage = useCallback(async (page: number) => {
    if (loading.current.has(page) || pages.current.has(page)) return;
    loading.current.add(page);
    const v = version.current;
    try {
      const r = await get(`/cases/${caseId}/packets?${qs({ filter, offset: page * PAGE, limit: PAGE, cols: colKey, ...sq })}`);
      if (v !== version.current) return;
      pages.current.set(page, r);
      if (pages.current.size > 80) pages.current.delete(pages.current.keys().next().value!);
      setInfo((i: any) => i ?? r); setError(""); setTick((x) => x + 1);
    } catch (e) { if (v === version.current) { setError((e as Error).message); setInfo({ total: 0, ms: 0, failed: true }); } } finally { if (v === version.current) loading.current.delete(page); }
  }, [caseId, filter, colKey, sort]);
  const jump = async (item: string, n: number, quiet = false) => {
    const v = version.current, p = await get(`/cases/${caseId}/position?${qs({ filter, item, num: n, ...sq })}`);
    if (v !== version.current) return false;                       // the list is another one by now
    if (p.index >= 0) { setSel(p.index); setTop((t) => (p.index > t && p.index < t + rows - 3 ? t : Math.max(0, p.index - Math.floor(rows / 3)))); return true; }
    if (!quiet && p.reason) say(p.reason, true);
    return false;
  };
  const last = useRef(""), own = useRef(false);
  useEffect(() => {
    if (!ready.length) return;
    const keep = last.current;                                     // Wireshark keeps the selected packet when the filter changes
    version.current++; pages.current.clear(); loading.current.clear(); setInfo(null); setTop(0); setSel(-1); setError(""); if (!prefs.minimap) setMap([]);
    void loadPage(0);
    const [, letter, n] = /^([A-Z]\d*)-(\d+)$/.exec(want || keep) ?? [];
    // A filter made here may hide the very packet it was made from. That needs no message.
    const v = version.current, had = !!pane.current;
    finding.current = !!letter;
    // If the new filter hides the packet, the first one takes its place, so that the lower half does not close.
    if (letter) void jump(letter, +n, !want || own.current).catch(() => false).then((ok) => { if (v !== version.current) return; finding.current = false; if (!ok && had) setSel(0); setTick((x) => x + 1); });
    own.current = false;
    if (prefs.minimap) get(`/cases/${caseId}/minimap?${qs({ filter, ...sq })}`).then((m) => { if (v === version.current) setMap(m.rules); }, () => {});
  }, [filter, want, caseId, stamp, colKey, sort, prefs.minimap]);
  const from = useRef(0);
  useEffect(() => {
    if (!ready.length) return;
    const first = Math.floor(top / PAGE), end = Math.floor((top + rows) / PAGE), way = top >= from.current ? 1 : -1, there = (p: number) => p >= 0 && p * PAGE < Math.max(total, 1);
    from.current = top;
    for (let p = first; p <= end; p++) { if (!there(p)) continue; const have = pages.current.get(p); if (have) { pages.current.delete(p); pages.current.set(p, have); } else if (loading.current.size < 6) void loadPage(p); }
    // What comes next is fetched before it is needed.
    if (info) for (const p of way > 0 ? [end + 1, end + 2, end + 3, first - 1] : [first - 1, first - 2, first - 3, end + 1]) if (there(p) && loading.current.size < 4) void loadPage(p);
  }, [top, rows, total, loadPage, tick]);
  useEffect(() => { if (info && top > maxTop) setTop(maxTop); }, [info, top, maxTop]);
  useEffect(() => { if (info) { setSlow(false); return; } const t = setTimeout(() => setSlow(true), 400); return () => clearTimeout(t); }, [info]);
  useEffect(() => { const el = list.current; if (!el) return; const o = new ResizeObserver(() => { if (el.clientHeight) setRows(Math.floor((el.clientHeight - 25) / ROW) + 1); }); o.observe(el); return () => o.disconnect(); }, [ROW, !ready.length]);
  const rowAt = (i: number) => pages.current.get(Math.floor(i / PAGE))?.rows[i % PAGE], own1 = sel >= 0 ? rowAt(sel) : undefined, row = own1 ?? ((sel >= 0 && !(info && !total)) || finding.current ? pane.current : undefined), key = row ? `${row.item}-${row.num}` : "";
  const above = (i: number) => (i % PAGE ? rowAt(i - 1)?.t : pages.current.get(i / PAGE)?.before) ?? null;
  pane.current = row;
  // One question at a time, and after it the newest one. The words, the fields and the bytes change together.
  const asking = useRef(false), next = useRef<Row | null>(null);
  const ask = async () => {
    if (asking.current) return;
    asking.current = true;
    try { while (next.current) { const r = next.current; next.current = null; try { const d = await get(`/cases/${caseId}/packet/${r.item}/${r.num}`); if (pane.current) { setDetail({ ...d, row: r }); setDerror(""); } } catch (e) { if (!next.current && pane.current?.num === r.num) { setDerror((e as Error).message); setDetail(null); } } } } finally { asking.current = false; }
  };
  useEffect(() => {
    if (!row) { next.current = null; setDetail(null); return; }
    last.current = key;
    if (!jumping.current && past.current[at.current] !== key) { past.current = [...past.current.slice(0, at.current + 1), key].slice(-200); at.current = past.current.length - 1; }
    jumping.current = false;
    next.current = row; void ask();
  }, [key]);

  // Moving -----------------------------------------------------------------------------------------
  const move = (i: number) => { if (!total) return; i = Math.max(0, Math.min(total - 1, i)); setSel(i); setTop((t) => (i < t ? i : i > t + rows - 3 ? Math.min(maxTop, i - rows + 3) : t)); };
  const apply = (f: string, packet?: string) => { own.current = !!packet; go("explore", { filter: f, packet }); };
  const seek = async (how: string, value: string, back: boolean, quiet = "") => { const r = await get(`/cases/${caseId}/find?${qs({ filter, how, value, from: key, back: back ? 1 : 0, ...sq })}`); if (r.index < 0) return say(quiet || r.reason, true); move(r.index); if (r.around && !quiet) say("Search went past the end of the list and started over."); };
  const findNow = (back: boolean) => (find.value.trim() ? seek(find.how, find.value, back) : setBar("find"));
  const history = async (d: number) => { const k = past.current[at.current + d]; if (!k) return; at.current += d; jumping.current = true; const [item, n] = k.split("-"); if (!(await jump(item, +n, true))) apply("", k); };

  // Colors and columns -----------------------------------------------------------------------------
  const dark = theme() !== "wireshark";
  const palette = useMemo(() => new Map<string, { bg: string; fg: string }>(boot.colors.map((r: any) => [r.name, dark ? midnight(r) : r])), [theme()]);
  const paint = (r: Row): React.CSSProperties => {
    const k = `${r.item}-${r.num}`;
    if (marks.has(k)) return { background: "#002033", color: "#fff" };
    const t = tints.get(r.conv);
    if (t) return { background: TINTS[t], color: "#12272e" };
    if (!r.decoded) return { background: "var(--held)", color: "var(--chgText)" };
    const c = prefs.colors && r.rule ? palette.get(r.rule) : undefined;
    return c ? { background: c.bg, color: c.fg } : { background: "var(--deep)", color: "var(--text)" };
  };
  const columns = ["rel", ...(many ? ["item"] : []), "no", "time", "src", "dst", "proto", "len", ...cols, "info"], widthOf = (c: string) => prefs.widths[c] ?? Math.round((WIDTH[c] ?? 120) * (c === "time" && time !== "date" && time !== "local" ? .62 : 1) * (1 + prefs.zoom * .07));
  const template = columns.map((c) => (c === "info" ? "minmax(240px,1fr)" : `${widthOf(c)}px`)).join(" ");
  const firsts = useMemo(() => new Map<string, number>(ready.map((i: any) => [i.letter, Number(BigInt(i.split.first) / 1000n) / 1000])), [stamp]);
  const refList = useMemo(() => [...refs.values()].sort((a, b) => a - b), [refs]);
  const secs = (ms: number) => (ms / 1000).toFixed(6);
  const when = (r: Row, i: number) => {
    if (refs.has(`${r.item}-${r.num}`)) return "*REF*";
    if (time === "date") return utc(r.t, "us"); if (time === "local" || time === "localday") { const d = new Date(r.t), s = utc(r.t - d.getTimezoneOffset() * 60e3, "us"); return time === "local" ? s : s.slice(11); } if (time === "day") return utc(r.t, "us").slice(11); if (time === "epoch") return (r.t / 1000).toFixed(6);
    if (time === "captured") return r.pt === null ? "0.000000" : secs(r.t - r.pt); if (time === "displayed") { const a = above(i); return a === null ? "0.000000" : secs(r.t - a); }
    let zero = many ? Math.min(...firsts.values()) : firsts.get(r.item) ?? r.t; for (const x of refList) if (x <= r.t) zero = x;
    return secs(r.t - zero);
  };
  const ip = (a: string) => (a?.includes(":") ? (/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(a) ? "eth" : "ipv6") : "ip");
  const cellOf = (r: Row, c: string): Subject => {
    const v = (field: string, value: string, f: string): Subject => ({ from: "list", field, value, filter: f, text: `${field}: ${value}` }), n = cols.indexOf(c);
    if (n >= 0) { const s = r.x?.[n] ?? "", one = s.split(", ")[0]; return v(c, s, one ? `${c} == ${/^(0x[0-9a-f]+|-?[\d.]+|[0-9a-f:.]+)$/i.test(one) ? one : text(one)}` : `!${c}`); }
    if (c === "item") return v("wr.item", r.item, `wr.item == "${r.item}"`);
    if (c === "no") return v("frame.number", String(r.num), both(many ? `wr.item == "${r.item}"` : "", `frame.number == ${r.num}`));
    if (c === "time") return v("frame.time_epoch", (r.t / 1000).toFixed(6), `frame.time_epoch >= ${(r.t / 1000 - 1e-6).toFixed(6)} && frame.time_epoch <= ${(r.t / 1000 + 1e-6).toFixed(6)}`);
    if (c === "src" || c === "dst") { const a = c === "src" ? r.src : r.dst, k = ip(a); return v(`${k}.${c}`, a, k === "ipv6" || (k === "ip" && !/^\d+(\.\d+){3}$/.test(a)) || (k === "eth" && /^802\.11/.test(r.proto)) ? `wr.${c} == ${text(a)}` : `${k}.${c} == ${a}`); }
    if (c === "len") return v("frame.len", String(r.len), `frame.len == ${r.len}`);
    if (c === "info") return v("_ws.col.info", r.info ?? "", r.st !== null ? both(many ? `wr.item == "${r.item}"` : "", `${/^(UDP|DNS|NTP|DHCP|MDNS|LLMNR|NBNS|RTP|RTCP|SIP|QUIC|SNMP|SSDP)/.test(r.proto) ? "udp" : "tcp"}.stream == ${r.st}`) : `wr.conv == ${r.conv}`);
    return v("_ws.col.protocol", r.proto, `wr.proto == ${text(r.proto)}`);
  };
  const now = subject ?? (row ? cellOf(row, cell) : null);

  // Commands ---------------------------------------------------------------------------------------
  const analyst = role === "analysis" || role === "review", noRow = { off: !row, why: "Select a packet first" }, noRights = { off: !analyst || !total, why: analyst ? "No packets are shown" : "Network Analysis or Review can do this" };
  const wrap = (f: string) => (/&&|\|\|/.test(f) ? `(${f})` : f);
  const combine: Record<string, (s: string) => string> = { is: (s) => s, not: (s) => `!(${s})`, and: (s) => (filter ? `${wrap(filter)} && ${wrap(s)}` : s), or: (s) => (filter ? `${wrap(filter)} || ${wrap(s)}` : s), andnot: (s) => (filter ? `${wrap(filter)} && !(${s})` : `!(${s})`), ornot: (s) => (filter ? `${wrap(filter)} || !(${s})` : `!(${s})`) };
  const noSubject = { off: !now?.filter, why: "Select a packet or a field that can be filtered" };
  const copy = async (t: string | undefined) => { if (t === undefined) return; await navigator.clipboard.writeText(t); say(`Copied: ${t.length > 90 ? t.slice(0, 90) + "\u2026" : t}`); };
  const save = (format: string, ext: string) => download(`/cases/${caseId}/export`, { method: "POST", body: JSON.stringify({ filter, format }), headers: { "Content-Type": "application/json" } }, `${caseId}.${ext}`);
  const inItem = (r: Row, f: string) => both(many ? `wr.item == "${r.item}"` : "", f), stream = detail?.stream, streamFilter = row ? (stream ? inItem(row, `${stream.kind}.stream == ${stream.n}`) : `wr.conv == ${row.conv}`) : "";
  const stat = (id: string, opts: Record<string, any> = {}) => { const s = STATS[id]; win({ id: `stat-${id}`, title: s.title, w: s.w, h: s.h, body: statsWindow(id, { filter, apply, opts, prepare: (f) => setDraft((d) => ({ text: f, n: d.n + 1 })) }) }); };
  const isTcp = stream?.kind === "tcp";
  const commands: Record<string, Command> = {
    "file.save": { run: () => save("pcapng", "pcapng"), ...noRights }, "file.csv": { run: () => save("csv", "csv"), ...noRights }, "file.json": { run: () => save("json", "ndjson"), ...noRights }, "file.txt": { run: () => save("txt", "txt"), ...noRights }, "file.splunk": { run: () => save("splunk", "json"), ...noRights },
    "file.wireshark": { run: async () => { const r = await send("POST", `/cases/${caseId}/export`, { filter, open: true }); say(`${pk(r.packets)} handed to Wireshark. Each carries its item and original number as a comment.`); }, off: noRights.off || !boot.engine.wireshark, why: boot.engine.wireshark ? noRights.why : "Wireshark itself is not installed here" },
    "copy.text": { run: () => copy(row && [row.num, when(row, sel), names ? row.sn : row.src, names ? row.dn : row.dst, row.proto, row.len, row.info].join("\t")), ...noRow }, "copy.csv": { run: () => copy(row && [row.num, utc(row.t, "us"), row.src, row.dst, row.proto, row.len, row.info].map((v) => `"${String(v ?? "").replace(/"/g, '""')}"`).join(",")), ...noRow },
    "copy.description": { run: () => copy(now?.text), off: !now }, "copy.field": { run: () => copy(now?.field), off: !now?.field }, "copy.value": { run: () => copy(now?.value), off: !now }, "copy.filter": { run: () => copy(now?.filter), ...noSubject },
    "copy.hex": { run: () => copy([...(subject?.bytes ?? Uint8Array.from(atob(detail?.bytes ?? ""), (c) => c.charCodeAt(0)))].map((b) => b.toString(16).padStart(2, "0")).join(" ")), off: !detail },
    "edit.find": { run: () => setBar("find") }, "edit.findnext": { run: () => findNow(false) }, "edit.findprev": { run: () => findNow(true) },
    "edit.mark": { run: () => setMarks((m) => { const s = new Set(m); if (!s.delete(key)) s.add(key); return s; }), ...noRow }, "edit.unmarkall": { run: () => setMarks(new Set()), off: !marks.size }, "edit.nextmark": { run: () => seek("filter", markFilter(marks), false, "No other marked packet in this list."), off: !marks.size, why: "Nothing is marked" }, "edit.prevmark": { run: () => seek("filter", markFilter(marks), true, "No other marked packet in this list."), off: !marks.size, why: "Nothing is marked" }, "edit.showmarked": { run: () => apply(markFilter(marks)), off: !marks.size, why: "Nothing is marked" },
    "edit.ref": { run: () => row && setRefs((m) => { const s = new Map(m); if (!s.delete(key)) s.set(key, row.t); return s; }), ...noRow }, "edit.unrefall": { run: () => setRefs(new Map()), off: !refs.size },
    "edit.pin": { run: () => row && setPin({ kind: "packet", filter: `wr.item == "${row.item}" && frame.number == ${row.num}`, title: `Packet ${row.num} of item ${row.item}`, label: `Packet ${row.num}`, sentence: `Item ${row.item}, packet ${row.num}, ${utc(row.t, "ms")} UTC: ${row.proto}, ${row.sn} to ${row.dn}. ${row.info}` }), off: !row || !analyst, why: analyst ? "Select a packet first" : noRights.why }, "edit.pinlist": { run: () => setPin({ kind: "filter", filter, title: "Packets that match a filter", label: "Matching packets" }), ...noRights }, "edit.saveview": { run: () => setSaving(true) },
    "view.details": { run: () => pref({ details: !prefs.details }), on: prefs.details }, "view.bytes": { run: () => pref({ bytes: !prefs.bytes }), on: prefs.bytes }, "view.minimap": { run: () => pref({ minimap: !prefs.minimap }), on: prefs.minimap }, "view.names": { run: () => pref({ names: !names }), on: names },
    ...Object.fromEntries(TIMES.map(([k]) => [`time.${k}`, { run: () => pref({ time: k }), on: time === k }])),
    "view.zoomin": { run: () => pref({ zoom: Math.min(6, prefs.zoom + 1) }) }, "view.zoomout": { run: () => pref({ zoom: Math.max(-2, prefs.zoom - 1) }) }, "view.zoom0": { run: () => pref({ zoom: 0 }) },
    "view.colors": { run: () => pref({ colors: !prefs.colors }), on: prefs.colors }, "view.rules": { run: () => win({ id: "rules", title: "Coloring Rules", w: 860, h: 560, body: <Rules rules={boot.colors} apply={apply} /> }) },
    ...Object.fromEntries(Array.from({ length: 9 }, (_, i) => [`tint.${i + 1}`, { run: () => { if (row) setTints((m) => new Map(m).set(row.conv, i + 1)); }, ...noRow }])), "tint.0": { run: () => setTints(new Map()), off: !tints.size },
    ...Object.fromEntries((["src", "dst"] as const).map((k) => [`who.${k}`, { run: () => row && go("entities", { kind: /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(row[k]) ? "device" : "address", id: row[k], item: /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(row[k]) ? row.item : undefined }), ...noRow }])),
    "view.plain": { run: () => pref({ plain: !prefs.plain }), on: prefs.plain },
    "view.fit": { run: () => { const g = document.createElement("canvas").getContext("2d")!; g.font = `${font}px Consolas, monospace`; const w: Record<string, number> = {}; for (const c of columns) { if (c === "rel" || c === "info") continue; let m = g.measureText(HEAD[c] ?? c).width + 8; for (let i = top; i < top + rows; i++) { const r = rowAt(i); if (r) m = Math.max(m, g.measureText(c === "item" ? r.item : String(value(r, c, i) ?? "")).width); } w[c] = Math.min(420, Math.ceil(m) + 16); } pref({ widths: { ...prefs.widths, ...w } }); }, off: !total, why: "No packets are shown" },
    "view.reset": { run: () => { pref({ ...FRESH, time: prefs.time, names: prefs.names }); setSort({ by: "time", down: false }); } }, "view.window": { run: () => row && win({ id: `packet-${key}`, title: `Item ${row.item}, Packet ${num(row.num)}, ${row.proto}`, w: 980, h: 560, body: <PacketWindow item={row.item} n={row.num} /> }), ...noRow }, "view.reload": { run: () => location.reload() },
    "go.to": { run: () => { setGoTo({ item: row?.item ?? ready[0]?.letter ?? "A", num: "" }); setBar("go"); } }, "go.next": { run: () => move(sel + 1) }, "go.prev": { run: () => move(sel - 1) }, "go.first": { run: () => move(0) }, "go.last": { run: () => move(total - 1) },
    "go.convnext": { run: () => row && seek("filter", `wr.conv == ${row.conv}`, false, "This is the only packet of its conversation in this list."), ...noRow }, "go.convprev": { run: () => row && seek("filter", `wr.conv == ${row.conv}`, true, "This is the only packet of its conversation in this list."), ...noRow }, "go.back": { run: () => history(-1) }, "go.forward": { run: () => history(1) },
    "analyze.column": { run: () => { if (now?.field && !cols.includes(now.field)) pref({ cols: [...cols, now.field] }); }, off: !now?.field || now.field.startsWith("_ws.") || now.field.startsWith("wr."), why: "Select a field in the packet details first" }, "analyze.filters": { run: () => win({ id: "filters", title: "Display Filters", w: 700, h: 460, body: <Saved apply={apply} /> }) },
    ...Object.fromEntries(Object.entries(combine).flatMap(([k, f]) => [[`apply.${k}`, { run: () => now && apply(f(now.filter), key), ...noSubject }], [`prepare.${k}`, { run: () => { if (now) setDraft((d) => ({ text: f(now.filter), n: d.n + 1 })); }, ...noSubject }]])),
    "transform.trace": { run: () => row && go("trace", { conv: row.conv }), ...noRow },
    "convfilter.eth": { run: () => detail && apply(`eth.addr == ${detail.span.es} && eth.addr == ${detail.span.ed}`, key), off: !detail?.span.es, why: "Select a packet first" }, "convfilter.ip": { run: () => row && apply(ip(row.src) === "ip" ? `ip.addr == ${row.src} && ip.addr == ${row.dst}` : `wr.addr == ${text(row.src)} && wr.addr == ${text(row.dst)}`, key), ...noRow }, "convfilter.port": { run: () => apply(streamFilter, key), off: !stream, why: "Select a TCP or UDP packet" },
    ...Object.fromEntries((detail?.follow ?? []).map((k: string) => [`follow.${k}`, { run: () => { if (!row) return; const s = streamFilter; apply(s, key); win({ id: `follow-${key}-${k}`, title: `Follow ${k} Stream (${stream ? `${stream.kind}.stream eq ${stream.n}` : k}), item ${row.item}`, w: 900, h: 620, body: <StreamWindow item={row.item} n={row.num} kind={k} stream={s} apply={(f, p) => { apply(f, p); if (f) shut(`follow-${key}-${k}`); }} /> }); } }])),
    ...Object.fromEntries(Object.keys(STATS).filter((k) => !k.startsWith("tcp.")).map((k) => [`stats.${k}`, { run: () => stat(k) }])), "file.properties": { run: () => stat("properties") },
    ...Object.fromEntries(Object.keys(STATS).filter((k) => k.startsWith("tcp.")).map((k) => [k, { run: () => stat(k, { item: row?.item, stream: stream?.n, packet: row?.num }), off: !isTcp, why: "Select a TCP packet first" }])),
  };
  useCommands(commands);

  // Drawing ----------------------------------------------------------------------------------------
  const keys = (e: React.KeyboardEvent) => {
    if (e.ctrlKey || e.altKey || e.metaKey) return;
    const m: Record<string, number> = { ArrowDown: sel + 1, ArrowUp: sel - 1, PageDown: Math.max(sel, 0) + rows - 3, PageUp: sel - rows + 3, Home: 0, End: total - 1 };
    if (e.key in m) { e.preventDefault(); e.stopPropagation(); move(m[e.key]); } else if (e.key === "Enter") run("view.window"); else if (e.key === "p") run("edit.pin");
  };
  const press = (e: React.MouseEvent, i: number, c: string) => { setSel(i); setCell(c); setSubject(null); inTree.current = false; if (e.button === 2) return; };
  const context = (e: React.MouseEvent, tree = false) => { e.preventDefault(); const x = e.clientX, y = e.clientY; setMenu({ x, y, items: tree ? [["view.expandsub", "Expand Subtrees"], ["view.collapsesub", "Collapse Subtrees"], ["view.expand", "Expand All"], ["view.collapse", "Collapse All"], "-", ["analyze.column", "Apply as Column"], ...FILTER_MENUS, COLORIZE, FOLLOW, "-", COPY, ["file.bytes", "Export Packet Bytes\u2026"], "-", ["go.linked", "Go to Linked Packet"], ["view.window", "Show Packet in New Window"]] : [["edit.mark", "Mark/Unmark Packet", "Ctrl+M"], ["edit.ref", "Set/Unset Time Reference", "Ctrl+T"], ["edit.pin", "Pin Packet to Case File", "P"], "-", ...FILTER_MENUS, COLORIZE, FOLLOW, ["transform.trace", "Trace This Conversation", "Ctrl+Shift+Y"], { label: "Insights", items: [["who.src", `Who Is ${rowAt(sel)?.sn ?? "the Source"}?`], ["who.dst", `Who Is ${rowAt(sel)?.dn ?? "the Destination"}?`], "-", ["case.alerts", "All Alerts"], ["case.graph", "Link Graph"], ["case.space", "3D View"]] }, "-", COPY, "-", ["view.window", "Show Packet in New Window"]] }); };
  const headMenu = (e: React.MouseEvent, c: string) => { e.preventDefault(); extra.current = { "col.up": { run: () => setSort({ by: c, down: false }) }, "col.down": { run: () => setSort({ by: c, down: true }) }, "col.none": { run: () => setSort({ by: "time", down: false }) }, "col.remove": { run: () => pref({ cols: cols.filter((x) => x !== c) }), off: !cols.includes(c), why: "Only columns you added can be removed" } }; redraw((x) => x + 1); setMenu({ x: e.clientX, y: e.clientY, items: [["col.up", "Sort Ascending"], ["col.down", "Sort Descending"], ["col.none", "No Sorting"], "-", ["col.remove", "Remove This Column"]] }); };
  const extra = useRef<Record<string, Command>>({});
  useCommands(new Proxy({}, { get: (_, k: string) => extra.current[k] }) as any);
  const widen = (c: string) => (e: React.PointerEvent) => { e.preventDefault(); e.stopPropagation(); const x0 = e.clientX, w0 = widthOf(c), mv = (x: PointerEvent) => pref({ widths: { ...load().widths, [c]: Math.max(24, w0 + x.clientX - x0) } }); addEventListener("pointermove", mv); addEventListener("pointerup", () => removeEventListener("pointermove", mv), { once: true }); };
  const drag = (e: React.PointerEvent<HTMLDivElement>) => { const el = e.currentTarget, r = el.getBoundingClientRect(), to = (y: number) => setTop(Math.round(Math.max(0, Math.min(1, (y - r.top) / r.height)) * maxTop)); el.setPointerCapture(e.pointerId); to(e.clientY); const mv = (x: PointerEvent) => to(x.clientY); el.addEventListener("pointermove", mv); el.addEventListener("pointerup", () => el.removeEventListener("pointermove", mv), { once: true }); };
  const visible = Array.from({ length: Math.min(rows, Math.max(0, total - top)) }, (_, i) => top + i), thumb = total ? Math.max(3, (rows / total) * 100) : 100;
  const jumps = useMemo(() => { const s = new Set<number>(), walk = (ns: any[]) => { for (const n of ns ?? []) { if (n.jump) s.add(n.jump); if (n.n) walk(n.n); } }; walk(detail?.tree); return s; }, [detail]);
  const relation = (r: Row) => {                                  // Wireshark's bracket beside the packets of one conversation
    if (!row || !detail || sort.by !== "time" || detail.conv !== row.conv) return "";
    if (r.item === row.item && r.conv === row.conv) return `in ${r.t <= detail.span.t0 ? "first" : ""} ${r.t >= detail.span.t1 ? "last" : ""} ${jumps.has(r.num) ? "linked" : ""}`;
    return r.t > detail.span.t0 && r.t < detail.span.t1 ? "gap" : "";
  };
  const value = (r: Row, c: string, i: number): React.ReactNode => {
    switch (c) {
      case "rel": return null;
      case "item": return <b style={{ color: i === sel ? "#fff" : undefined }}>{r.item}</b>;
      case "no": return r.num; case "time": return when(r, i); case "src": return names ? r.sn ?? r.src : r.src; case "dst": return names ? r.dn ?? r.dst : r.dst; case "proto": return r.proto; case "len": return r.len;
      case "info": return <>{r.flag ? <b>[content removed] </b> : ""}{r.decoded ? r.info || <i>part of a longer message, shown at its last packet</i> : "Not decoded: the decoder stopped on this part"}</>;
      default: return r.x?.[cols.indexOf(c)] ?? "";
    }
  };
  const full = !!info && visible.every((i) => rowAt(i));
  if (full) drawn.current = visible.map((i) => { const r = rowAt(i)!; return <div key={i} role="row" aria-selected={i === sel} className={`prow ${i === sel ? "sel" : ""}`} style={{ gridTemplateColumns: template, ...paint(r) }} onDoubleClick={() => run("view.window")} onContextMenu={context}>{columns.map((c) => <span key={c} className={c === "rel" ? `rel ${relation(r)}` : `${["no", "len"].includes(c) ? "r" : ""} ${i === sel && c === cell && !subject ? "cell" : ""}`} title={c === "info" ? r.info : c === "src" ? `${r.sn}\n${r.src}` : c === "dst" ? `${r.dn}\n${r.dst}` : undefined} onMouseDown={(e) => press(e, i, c === "rel" ? "no" : c)}>{value(r, c, i)}</span>)}</div>; });
  const resize = (e: React.PointerEvent) => { const box = (e.currentTarget as HTMLElement).parentElement!.getBoundingClientRect(), mv = (x: PointerEvent) => pref({ split: Math.max(15, Math.min(85, ((x.clientY - box.top) / box.height) * 100)) }); addEventListener("pointermove", mv); addEventListener("pointerup", () => removeEventListener("pointermove", mv), { once: true }); e.preventDefault(); };
  const worst = useMemo(() => { let w = 0; for (const p of pages.current.values()) for (const r of p.rows) for (const l of (r.lv ?? "").split("\x1f")) w = Math.max(w, +l); return w; }, [info, top]);
  const trouble = data.phase === "idle" ? clockTrouble(data) : null, quiet = sessionStorage.getItem(`clocks/${caseId}`) === stamp;
  const harm = ready.filter((i: any) => i.problems?.some((p: any) => p.kind === "truncated") && sessionStorage.getItem(`harm/${caseId}/${i.letter}`) !== stamp);
  const told = info ?? (slow ? null : before.current.info);
  const captured = ready.reduce((a: number, i: any) => a + i.split.kept, 0);

  const lower = useMemo(() => <Detail docked words={prefs.plain && detail?.row ? plain(detail.row) : ""} onAlert={(id) => go("alerts", { alert: id })} onSeen={(item, n) => { void jump(item, n, true).then((ok) => { if (!ok) apply("", `${item}-${n}`); }); }} d={detail} title="Packet details" error={derror} bytes={prefs.bytes} treeWidth={prefs.tree} onTreeWidth={(w) => pref({ tree: w })} onSubject={(s, again) => { if (again && !inTree.current) return; inTree.current = !!s; setSubject(s); }} onMenu={(e) => context(e, true)} onJump={(n) => { void jump(row!.item, n, true).then((ok) => { if (!ok) apply(`wr.conv == ${row!.conv}`, `${row!.item}-${n}`); }); }} reload={async () => setDetail({ ...(await get(`/cases/${caseId}/packet/${row!.item}/${row!.num}?whole=1`)), row })} />, [detail, derror, key, prefs, filter, rows, sort, caseId]);

  // Split but not decoded yet: the list is there already, page by page.
  if (!ready.length && live && (live.phase === "decode" || live.phase === "store") && data.phase !== "idle") return <div className="explore"><Early paint={theme() !== "wireshark" ? midnight : undefined} live={live} onSelect={(k) => { last.current = k; }} /></div>;
  if (!ready.length) return <div className="explore"><Start onOpen={onOpen} busy={data.phase !== "idle" || data.items.some((i: any) => i.status === "receiving")} live={live} items={data.items} /></div>;
  return <div className="explore">
    <div className="toolbar" role="toolbar" aria-label="Main toolbar"><Tool id="file.open" icon="document-open" /><Tool id="file.save" icon="x-capture-file-save" /><Tool id="view.reload" icon="x-capture-file-reload" /><i /><Tool id="edit.find" icon="edit-find" /><Tool id="go.back" icon="go-previous" /><Tool id="go.forward" icon="go-next" /><Tool id="go.to" icon="go-jump" /><Tool id="go.first" icon="go-first" /><Tool id="go.last" icon="go-last" /><i /><Tool id="view.colors" icon="x-colorize-packets" /><i /><Tool id="view.zoomin" icon="zoom-in" /><Tool id="view.zoomout" icon="zoom-out" /><Tool id="view.zoom0" icon="zoom-original" /><Tool id="view.fit" icon="x-resize-columns" /><Tool id="view.reset" icon="x-reset-layout_2" /></div>
    <FilterBox main value={filter} draft={draft} onApply={(f) => apply(f)} buttons={<>{data.views.filter((v: any) => v.screen === "explore").slice(0, 6).map((v: any) => <button type="button" key={v.id} className="btn small" title={v.filter} onClick={() => apply(v.filter)}>{v.name}</button>)}<button type="button" className="fb plus" title="Save this filter as a button" aria-label="+" onClick={() => setSaving(true)}><Icon name="plus" /></button></>} />
    {bar === "find" && <form className="findbar" onSubmit={(e) => { e.preventDefault(); void Promise.resolve(findNow(false)).catch((x) => say(x.message, true)); }}><select aria-label="Search for" value={find.how} onChange={(e) => setFind({ ...find, how: e.target.value })}><option value="text">String in packet list</option><option value="bytes">String in packet bytes</option><option value="filter">Display filter</option><option value="hex">Hex value</option></select><input autoFocus aria-label="Find" value={find.value} onChange={(e) => setFind({ ...find, value: e.target.value })} onKeyDown={(e) => { if (e.key === "Escape") { setBar(""); list.current?.focus(); } }} /><button className="btn small main">Find</button><button type="button" className="btn small" onClick={() => findNow(true)}>Previous</button><button type="button" className="btn small quiet" onClick={() => setBar("")}>Cancel</button></form>}
    {bar === "go" && <form className="findbar" onSubmit={(e) => { e.preventDefault(); const n = +goTo.num; if (n) void jump(goTo.item, n).then((ok) => { if (ok) { setBar(""); list.current?.focus(); } }, (x) => say(x.message, true)); }}>{many && <select aria-label="Item" value={goTo.item} onChange={(e) => setGoTo({ ...goTo, item: e.target.value })}>{ready.map((i: any) => <option key={i.letter} value={i.letter}>Item {i.letter}</option>)}</select>}<label>Packet <input autoFocus inputMode="numeric" value={goTo.num} style={{ width: 140 }} onChange={(e) => setGoTo({ ...goTo, num: e.target.value.replace(/\D/g, "") })} onKeyDown={(e) => { if (e.key === "Escape") setBar(""); }} /></label><button className="btn small main">Go to packet</button><button type="button" className="btn small quiet" onClick={() => setBar("")}>Cancel</button></form>}
    {harm.map((i: any) => <div key={i.letter} className="earlybar harm" role="status"><span className="grow"><b>{i.fileName} is not complete.</b> {i.problems.find((p: any) => p.kind === "truncated").text}</span><button className="btn small quiet" onClick={() => { sessionStorage.setItem(`harm/${caseId}/${i.letter}`, stamp); redraw((x) => x + 1); }}>I have seen this</button></div>)}
    {trouble && !quiet && <div className="earlybar" role="status"><span className="grow">The clocks of these captures disagree. Item {trouble[0]} is <b>{apart(trouble[2])} {trouble[2] > 0 ? "ahead of" : "behind"}</b> item {trouble[1]}, so the list is not in the true order.</span><button className="btn small main" onClick={() => go("captures")}>Compare and line up</button><button className="btn small quiet" onClick={() => { sessionStorage.setItem(`clocks/${caseId}`, stamp); redraw((x) => x + 1); }}>Not now</button></div>}
    <div className="panes"><div className="plist" ref={list} tabIndex={0} role="grid" aria-label="Packet list" aria-rowcount={total} onKeyDown={keys} style={{ height: prefs.details && row ? `${prefs.split}%` : "100%", fontSize: font, ["--row" as any]: `${ROW}px` }} onWheel={(e) => { if (e.ctrlKey) return; const n = wheelRows(e, turn); if (n) setTop((t) => Math.max(0, Math.min(maxTop, t + n))); }}>
      <div className="phead" style={{ gridTemplateColumns: template }} role="row">{columns.map((c) => <span key={c} role="columnheader" aria-sort={sort.by === c ? (sort.down ? "descending" : "ascending") : undefined} className={["no", "len"].includes(c) ? "r" : ""} title={cols.includes(c) ? c : undefined} onContextMenu={(e) => headMenu(e, c)} onClick={() => { if (c !== "rel") setSort((s) => (s.by === c ? (s.down ? { by: "time", down: false } : { by: c, down: true }) : { by: c, down: false })); }}>{c === "time" ? ({ date: "Time (UTC)", day: "Time (UTC)", local: `Time (${zone(row?.t ?? Math.min(...firsts.values()))})`, localday: `Time (${zone(row?.t ?? Math.min(...firsts.values()))})` } as Record<string, string>)[time] ?? "Time" : HEAD[c] ?? c}{sort.by === c && !(c === "time" && !sort.down) ? (sort.down ? " \u25BE" : " \u25B4") : ""}{c !== "info" && c !== "rel" && <i className="edge" onClick={(e) => e.stopPropagation()} onPointerDown={widen(c)} />}</span>)}</div>
      {error ? <div className="error" style={{ margin: 12 }}>{error}</div> : info && !total ? <Empty>{filter ? "No packets match this filter." : captured ? "Nothing here may be shown under the authority of this evidence." : "There are no packets in this file."}</Empty> : <div className={`rows ${full ? "" : "old"} ${!full && slow ? "waiting" : ""}`}>{drawn.current}</div>}
      <Track map={prefs.minimap && prefs.colors ? map : []} palette={palette} onPointerDown={drag} top={maxTop ? (top / maxTop) * (100 - thumb) : 0} thumb={thumb} /></div>
      {prefs.details && row && <><i className="hsplit" onPointerDown={resize} /><div className="lowerbox" style={{ fontSize: font }}>{lower}</div></>}</div>
    <div className="status" role="status"><button className={`led l${worst >> 20}`} title="Expert information. Click to open." onClick={() => run("stats.expert")}><Icon name="led" /></button><button className="led" title="Capture file properties" onClick={() => run("stats.properties")}><Icon name="file" /></button><span className="grow ell">{subject ? <><b>{subject.text.length > 110 ? subject.text.slice(0, 110) + "\u2026" : subject.text}</b>{subject.field && <span className="dim mono"> ({subject.field}){subject.bytes ? `, ${subject.bytes.length} byte${subject.bytes.length === 1 ? "" : "s"}` : ""}</span>}</> : row ? <span className="dim">Item {row.item}, packet {num(row.num)}{row.rule ? `. Coloring rule: ${row.rule}` : ""}</span> : <span className="dim">{ready.map((i: any) => i.fileName).slice(0, 3).join(", ")}{ready.length > 3 ? ` and ${ready.length - 3} more` : ""}</span>}</span>
      <span>Packets: {num(captured)} {"\u00B7"} Displayed: {told && !told.failed ? <>{num(total)} ({captured ? ((total / captured) * 100).toFixed(1) : 0}%)</> : "\u2026"}{marks.size ? ` \u00B7 Marked: ${marks.size}` : ""}</span><span className="dim nowrap">{told?.failed ? "" : told ? `${told.ms < 10 ? told.ms.toFixed(1) : Math.round(told.ms)} ms, ${told.by === "both" ? "database and engine" : told.by}` : "Searching. The engine may be reading every part."}</span><button className="profile" title="Choose how the window looks" onClick={(e) => { const b = e.currentTarget.getBoundingClientRect(); setMenu({ x: b.left, y: b.top - 82, items: THEMES.map(([k, l]): Entry => [`theme.${k}`, l]) }); }}>Theme: {THEMES.find(([k]) => k === theme())![1]}</button></div>
    {menu && <ContextMenu at={menu} entries={menu.items} close={() => setMenu(null)} />}{pin && <PinDialog what={pin} onClose={() => { setPin(null); list.current?.focus(); }} />}{saving && <SaveView filter={filter} screen="explore" onClose={() => setSaving(false)} />}</div>;
}
void itemColor;
/** The zone of this PC on the day of the packets, not today: summer time counts. */
const zone = (t?: number) => { const m = -(t ? new Date(t) : new Date()).getTimezoneOffset(); return `this PC, UTC${m < 0 ? "\u2212" : "+"}${Math.floor(Math.abs(m) / 60)}${m % 60 ? `:${Math.abs(m % 60)}` : ""}`; };
const markFilter = (marks: Set<string>) => { const by = new Map<string, string[]>(); for (const m of marks) { const [i, n] = m.split("-"); by.set(i, [...(by.get(i) ?? []), n]); } return [...by].map(([i, n]) => `(wr.item == "${i}" && frame.number in {${n.join(", ")}})`).join(" || "); };

/** The scroll bar with the colors of the whole list in it. */
function Track({ map, palette, onPointerDown, top, thumb }: { map: (string | null)[]; palette: Map<string, { bg: string; fg: string }>; onPointerDown: (e: React.PointerEvent<HTMLDivElement>) => void; top: number; thumb: number }) {
  const c = useRef<HTMLCanvasElement>(null);
  useEffect(() => { const g = c.current!.getContext("2d")!; c.current!.width = 1; c.current!.height = Math.max(1, map.length); map.forEach((r, i) => { g.fillStyle = (r && palette.get(r)?.bg) || css("deep"); g.fillRect(0, i, 1, 1); }); }, [map, palette]);
  return <div className="track" onPointerDown={onPointerDown}><canvas ref={c} aria-hidden /><i style={{ top: `${top}%`, height: `${thumb}%` }} /></div>;
}
function Rules({ rules, apply }: { rules: any[]; apply: (f: string) => void }) {
  return <div className="scrollbox"><table><thead><tr><th>Name</th><th>Filter</th></tr></thead><tbody>{rules.map((r) => <tr key={r.name} className="click" title="Show the packets this rule colored" style={{ background: r.bg, color: r.fg }} onClick={() => apply(`frame.coloring_rule.name == ${text(r.name)}`)}><td className="nowrap"><b>{r.name}</b></td><td className="mono wrap">{r.filter}</td></tr>)}</tbody></table><p className="dim small" style={{ padding: 10 }}>These are Wireshark's own rules. Its engine decides which one applies, first match wins. Click a rule to see its packets.</p></div>;
}
function Saved({ apply }: { apply: (f: string) => void }) {
  const { data, caseId, reload } = useShared(), own: [string, string][] = [["DNS", "dns"], ["Web requests", "http.request"], ["Logins in the clear", 'ftp.request.command == "PASS" || urlencoded-form.key contains "pass"'], ["Names in TLS", "tls.handshake.extensions_server_name"], ["TCP problems", "tcp.analysis.flags"], ["Connection resets", "tcp.flags.reset == 1"], ["New connections", "tcp.flags.syn == 1 && tcp.flags.ack == 0"], ["Calls", "sip || rtp"], ["Everything but ARP and DNS", "!(arp || dns)"]];
  return <div className="scrollbox"><table><thead><tr><th>Name</th><th>Filter</th><th /></tr></thead><tbody>{data.views.map((v: any) => <tr key={v.id} className="click" onClick={() => apply(v.filter)}><td>{v.name}</td><td className="mono wrap">{v.filter}</td><td className="r"><button className="btn small quiet" onClick={async (e) => { e.stopPropagation(); await send("DELETE", `/cases/${caseId}/views/${v.id}`); await reload(); }}>Delete</button></td></tr>)}{own.map(([n, f]) => <tr key={n} className="click" onClick={() => apply(f)}><td>{n}</td><td className="mono wrap">{f}</td><td /></tr>)}</tbody></table></div>;
}
function Start({ onOpen, busy, live, items }: { onOpen: (f?: File[]) => void; busy: boolean; live: any; items: any[] }) {
  if (busy) return <div className="start"><h1>Reading {items.map((i) => i.fileName).join(", ")}</h1><div className="bar y" style={{ height: 8, width: 420 }}><i style={{ width: `${(live?.fraction ?? 0) * 100}%` }} /></div><p className="dim">{live ? ({ split: `${num(live.packets)} packets read`, decode: `${num(live.packets)} of ${num(live.total)} packets decoded on ${live.lanes.length} cores`, store: "Storing" } as any)[live.phase] : "Hashing and copying"}</p></div>;
  const bad = items.filter((i) => i.status === "failed");
  if (bad.length) return <div className="start"><h1>{bad.length === 1 ? `${bad[0].fileName} could not be opened` : `${bad.length} files could not be opened`}</h1>{bad.map((i) => <p key={i.letter} className="dim">{bad.length > 1 ? <b>{i.fileName}: </b> : null}{i.error}</p>)}<button className="btn main" onClick={() => onOpen()}>Open another file</button></div>;
  return <div className="start"><h1>No capture is open</h1><p className="dim">Open any file that Wireshark reads. Drop it anywhere on this window, or choose it.</p><button className="btn main" onClick={() => onOpen()}>Open a capture</button></div>;
}
