// Everything a menu, a button or a key can do, in one place. Names and keys are Wireshark's own.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useRef, useSyncExternalStore } from "react";
import { THEMES } from "./theme.ts";

export interface Command { label?: string; run: () => unknown; on?: boolean; off?: boolean; why?: string }
type Table = Record<string, Command>;
const tables: { current: Table }[] = [], listeners = new Set<() => void>();
let version = 0;
const changed = () => { version++; for (const l of listeners) l(); };

/** A screen offers its commands for as long as it is there. */
export function useCommands(table: Table) {
  const ref = useRef(table);
  ref.current = table;
  useEffect(() => { tables.push(ref); changed(); return () => { tables.splice(tables.indexOf(ref), 1); changed(); }; }, []);
}
export const command = (id: string): Command | undefined => { for (let i = tables.length - 1; i >= 0; i--) if (tables[i].current[id]) return tables[i].current[id]; };
export const useCommandList = () => useSyncExternalStore((f) => { listeners.add(f); return () => listeners.delete(f); }, () => version);
export let report: (e: Error) => void = () => {};
export const onProblem = (f: (e: Error) => void) => { report = f; };
export function run(id: string) { const c = command(id); if (!c || c.off) return false; try { Promise.resolve(c.run()).catch(report); } catch (e) { report(e as Error); } return true; }

/** id, label, keys, and a few words on what it is for. "-" is a line. A list is a submenu. */
export type Entry = "-" | [id: string, label: string, keys?: string, hint?: string] | { label: string; items: Entry[] | (() => Entry[]) };
export interface Menu { label: string; items: Entry[] | (() => Entry[]) }

const APPLY = (kind: string): Entry[] => [[`${kind}.is`, "Selected"], [`${kind}.not`, "Not Selected"], [`${kind}.and`, "\u2026and Selected"], [`${kind}.or`, "\u2026or Selected"], [`${kind}.andnot`, "\u2026and not Selected"], [`${kind}.ornot`, "\u2026or not Selected"]];
export const FILTER_MENUS: Entry[] = [{ label: "Apply as Filter", items: APPLY("apply") }, { label: "Prepare as Filter", items: APPLY("prepare") }, { label: "Conversation Filter", items: [["convfilter.eth", "Ethernet"], ["convfilter.ip", "IPv4 or IPv6"], ["convfilter.port", "TCP or UDP"]] }];
export const COLORIZE: Entry = { label: "Colorize Conversation", items: [...Array.from({ length: 9 }, (_, i): Entry => [`tint.${i + 1}`, `Color ${i + 1}`, `Ctrl+${i + 1}`]), "-", ["tint.0", "Reset Colorization", "Ctrl+Space"]] };
export const FOLLOW: Entry = { label: "Follow", items: () => ["TCP", "UDP", "TLS", "HTTP", "HTTP2", "QUIC", "SIP", "DCCP"].filter((k) => command(`follow.${k}`)).map((k): Entry => [`follow.${k}`, `${k} Stream`, ({ TCP: "Ctrl+Alt+Shift+T", UDP: "Ctrl+Alt+Shift+U", TLS: "Ctrl+Alt+Shift+S", HTTP: "Ctrl+Alt+Shift+H" } as Record<string, string>)[k]]) };
export const COPY: Entry = { label: "Copy", items: [["copy.text", "As Plain Text"], ["copy.csv", "As CSV"], "-", ["copy.description", "Description", "Ctrl+Alt+Shift+D"], ["copy.field", "Field Name", "Ctrl+Alt+Shift+F"], ["copy.value", "Value", "Ctrl+Alt+Shift+V"], ["copy.filter", "As Filter", "Ctrl+Shift+C"], "-", ["copy.hex", "Bytes as Hex"]] };

export const TIMES: [string, string, string?][] = [["local", "Date and Time of Day, This PC's Time Zone", "Ctrl+Alt+1"], ["localday", "Time of Day, This PC's Time Zone", "Ctrl+Alt+2"], ["date", "Date and Time of Day, UTC", "Ctrl+Alt+7"], ["day", "Time of Day, UTC", "Ctrl+Alt+8"], ["epoch", "Seconds Since 1970-01-01", "Ctrl+Alt+3"], ["first", "Seconds Since First Captured Packet", "Ctrl+Alt+4"], ["captured", "Seconds Since Previous Captured Packet", "Ctrl+Alt+5"], ["displayed", "Seconds Since Previous Displayed Packet", "Ctrl+Alt+6"]];

/** Everything Wireshark does not have, in one place. */
export const INSIGHTS: Entry[] = [["case.firstlook", "First Look", undefined, "what is in this capture"], ["case.alerts", "Alerts", undefined, "what stands out"], ["case.story", "What Happened", undefined, "the events in order"], "-", ["case.overview", "Overview", undefined, "charts to click"], ["case.graph", "Link Graph", undefined, "who talks to whom"], ["case.space", "3D View", undefined, "traffic through time"], "-", ["case.entities", "Who and What", undefined, "devices, accounts, files"], ["case.indicators", "Indicators", undefined, "lists to export"], ["case.sweep", "Check a List\u2026", undefined, "is any of these here?"], "-", ["case.assistant", "Ask in Plain Words\u2026"]];
export function menus(recent: () => Entry[], samples: () => Entry[] = () => []): Menu[] {
  return [
    { label: "File", items: [["file.open", "Open\u2026", "Ctrl+O"], { label: "Open Recent", items: recent }, { label: "Open Sample", items: samples }, ["file.merge", "Merge\u2026"], { label: "Case", items: [["file.case", "New Case\u2026"], ["file.add", "Add Evidence to This Case\u2026"], "-", ["case.board", "Case Board"], ["case.intake", "Intake and Custody"], ["case.casefile", "Case File and Report"]] }, "-", ["file.save", "Export Specified Packets\u2026", "Ctrl+Shift+S"], { label: "Export Packet Dissections", items: [["file.txt", "As Plain Text\u2026"], ["file.csv", "As CSV\u2026"], ["file.json", "As JSON\u2026"], ["file.splunk", "As Splunk Events\u2026"]] }, ["file.bytes", "Export Packet Bytes\u2026", "Ctrl+Shift+X"], ["file.objects", "Export Objects\u2026"], "-", ["file.wireshark", "Open Displayed Packets in Wireshark"], "-", ["file.properties", "Capture File Properties"], "-", ["file.quit", "Quit", "Ctrl+Q"]] },
    { label: "Edit", items: [COPY, ["edit.find", "Find Packet\u2026", "Ctrl+F"], ["find.anywhere", "Find Anywhere\u2026", "Ctrl+Shift+F"], ["edit.findnext", "Find Next", "Ctrl+N"], ["edit.findprev", "Find Previous", "Ctrl+B"], "-", ["edit.mark", "Mark/Unmark Selected", "Ctrl+M"], ["edit.unmarkall", "Unmark All", "Ctrl+Alt+M"], ["edit.nextmark", "Next Mark", "Ctrl+Shift+N"], ["edit.prevmark", "Previous Mark", "Ctrl+Shift+B"], ["edit.showmarked", "Show Marked Packets Only"], "-", ["edit.ref", "Set/Unset Time Reference", "Ctrl+T"], ["edit.unrefall", "Unset All Time References", "Ctrl+Alt+T"], "-", ["edit.pin", "Pin Packet to Case File", "P"], ["edit.pinlist", "Pin This List to Case File"], ["edit.saveview", "Save Filter as Button\u2026"]] },
    { label: "View", items: [["view.details", "Packet Details"], ["view.bytes", "Packet Bytes"], ["view.plain", "Packet in Plain Words"], ["view.minimap", "Color Map in Scroll Bar"], "-", { label: "Time Display Format", items: TIMES.map(([k, l, s]): Entry => [`time.${k}`, l, s]) }, ["view.names", "Name Resolution"], "-", { label: "Zoom", items: [["view.zoomin", "Zoom In", "Ctrl+="], ["view.zoomout", "Zoom Out", "Ctrl+-"], ["view.zoom0", "Normal Size", "Ctrl+0"]] }, ["view.fit", "Resize Columns", "Ctrl+Shift+R"], "-", ["view.expandsub", "Expand Subtrees", "Shift+Right"], ["view.collapsesub", "Collapse Subtrees", "Shift+Left"], ["view.expand", "Expand All", "Ctrl+Right"], ["view.collapse", "Collapse All", "Ctrl+Left"], "-", ["view.colors", "Colorize Packet List"], ["view.rules", "Coloring Rules\u2026"], COLORIZE, "-", { label: "Theme", items: THEMES.map(([k, l]): Entry => [`theme.${k}`, l]) }, "-", ["view.reset", "Reset Layout", "Ctrl+Shift+W"], ["view.window", "Show Packet in New Window"], ["view.reload", "Reload", "Ctrl+R"]] },
    { label: "Go", items: [["go.to", "Go to Packet\u2026", "Ctrl+G"], ["go.linked", "Go to Linked Packet"], "-", ["go.next", "Next Packet", "Ctrl+Down"], ["go.prev", "Previous Packet", "Ctrl+Up"], ["go.first", "First Packet", "Ctrl+Home"], ["go.last", "Last Packet", "Ctrl+End"], ["go.convnext", "Next Packet in Conversation", "Ctrl+."], ["go.convprev", "Previous Packet in Conversation", "Ctrl+,"], "-", ["go.forward", "Next Packet in History", "Alt+Right"], ["go.back", "Previous Packet in History", "Alt+Left"]] },
    { label: "Analyze", items: [["analyze.filters", "Display Filters\u2026"], ["analyze.column", "Apply as Column", "Ctrl+Shift+I"], ...FILTER_MENUS, "-", FOLLOW, "-", ["stats.expert", "Expert Information"]] },
    { label: "Statistics", items: [["stats.properties", "Capture File Properties", "Ctrl+Alt+Shift+C"], ["stats.resolved", "Resolved Addresses"], ["stats.hierarchy", "Protocol Hierarchy"], ["stats.conversations", "Conversations"], ["stats.endpoints", "Endpoints"], ["stats.lengths", "Packet Lengths"], ["stats.io", "I/O Graphs"], ["stats.flow", "Flow Graph"], "-", ["stats.captures", "Compare Captures"], "-", ["stats.dns", "DNS"], ["stats.http", "HTTP"], { label: "TCP Stream Graphs", items: [["tcp.stevens", "Time Sequence (Stevens)"], ["tcp.throughput", "Throughput"], ["tcp.rtt", "Round Trip Time"], ["tcp.window", "Window Scaling"]] }] },
    { label: "Telephony", items: [["stats.calls", "VoIP Calls"]] },
    { label: "Tools", items: () => ([["transform.zeek", "Zeek Logs"], ["transform.pipeline", "Pipelines"], ["transform.trace", "Trace This Conversation", "Ctrl+Shift+Y"]] as Entry[]).filter((e) => command(e[0 as never])) },
    { label: "Insights", items: INSIGHTS },
    { label: "Help", items: [["help.tour", "Take the Tour"], ["help.keys", "Keyboard Shortcuts", "F1"], ["palette", "Find a Command\u2026", "Ctrl+K"], "-", ["help.compare", "Old Way, New Way"], ["help.about", `About ${APP}`]] },
  ];
}
export const items = (e: Entry[] | (() => Entry[])) => (typeof e === "function" ? e() : e);
const KEYS = new Map<string, string>(), LABELS = new Map<string, string>();
{ const walk = (e: Entry) => { if (e === "-") return; if (Array.isArray(e)) { LABELS.set(e[0], e[1]); if (e[2]) KEYS.set(e[2].toLowerCase(), e[0]); } else if (typeof e.items !== "function") e.items.forEach(walk); }; for (const m of menus(() => [])) if (typeof m.items !== "function") m.items.forEach(walk); }
for (const [k, v] of [["ctrl+alt+shift+t", "follow.TCP"], ["ctrl+alt+shift+u", "follow.UDP"], ["ctrl+alt+shift+s", "follow.TLS"], ["ctrl+alt+shift+h", "follow.HTTP"], ["ctrl+shift+y", "transform.trace"], ["f7", "go.prev"], ["f8", "go.next"], ["ctrl++", "view.zoomin"], ["ctrl+shift++", "view.zoomin"], ["ctrl+/", "filter.focus"], ["/", "filter.focus"], ["?", "help.keys"], ["ctrl+k", "palette"], ["ctrl+shift+p", "palette"]]) KEYS.set(k, v);
export const shortcuts = () => [...KEYS].map(([k, id]) => [k, LABELS.get(id) ?? ({ "filter.focus": "Type a display filter", palette: "Find any command", "go.next": "Next Packet", "go.prev": "Previous Packet", "follow.TCP": "Follow TCP Stream", "follow.UDP": "Follow UDP Stream", "follow.TLS": "Follow TLS Stream", "follow.HTTP": "Follow HTTP Stream", "transform.trace": "Trace This Conversation" } as Record<string, string>)[id] ?? id] as const);
let shownMenus: Menu[] | null = null;
/** The menus as they are on screen, with the open cases and samples in them. */
export const showMenus = (m: Menu[]) => { shownMenus = m; return m; };
export const allCommands = () => { const out: { id: string; label: string; path: string; keys?: string }[] = []; const walk = (e: Entry, p: string) => { if (e === "-") return; if (Array.isArray(e)) out.push({ id: e[0], label: e[1], path: p, keys: e[2] }); else items(e.items).forEach((x) => walk(x, `${p} \u203A ${e.label}`)); }; for (const m of shownMenus ?? menus(() => [])) items(m.items).forEach((e) => walk(e, m.label)); return out; };

/** Which command a key press stands for. Typing in a field keeps its own keys, except those with Ctrl that are not for editing. */
export function commandFor(e: KeyboardEvent): string | undefined {
  const el = e.target as HTMLElement, typing = /INPUT|TEXTAREA|SELECT/.test(el.tagName);
  const key = ({ ArrowUp: "up", ArrowDown: "down", ArrowLeft: "left", ArrowRight: "right", " ": "space" } as Record<string, string>)[e.key] ?? (e.altKey && /^(Key|Digit)/.test(e.code) ? e.code.replace(/Key|Digit/, "") : e.key).toLowerCase();
  const mods = `${e.ctrlKey || e.metaKey ? "ctrl+" : ""}${e.altKey ? "alt+" : ""}${e.shiftKey && (key.length > 1 || /[a-z0-9+]/.test(key)) ? "shift+" : ""}`;
  if (typing && (!mods.includes("ctrl") || /^ctrl\+(shift\+)?(c|v|x|z|y|a|left|right|home|end|space|up|down)$/.test(mods + key))) return key === "f1" ? "help.keys" : undefined;
  return KEYS.get(mods + key);
}
