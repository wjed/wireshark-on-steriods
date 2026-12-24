// The pipeline: records go through routes and functions, and every step can be looked at.
// The ideas (routes, functions with a filter each, before and after) are common in log pipelines such as
// Cribl Stream. This is Wiretrail's own engine. It is not Cribl and does not contain any of it.
// SPDX-License-Identifier: GPL-2.0-or-later
import { compile, ExprError, getField, inNet, regex, type Env, type Rec } from "./expr.ts";

export interface Step { key: string; id: string; filter: string; disabled?: boolean; final?: boolean; description?: string; conf: Rec }
export interface Pipeline { id: string; name: string; functions: Step[] }
export interface Route { id: string; name: string; filter: string; pipeline: string; output: string; final: boolean; disabled?: boolean }
export interface Output { id: string; name: string; type: "ndjson" | "csv" | "splunk" | "elastic" | "discard" }
export interface Flow { id: string; name: string; note?: string; source: { kind: string; filter: string }; routes: Route[]; pipelines: Pipeline[]; outputs: Output[] }

/** One record. f is never changed in place: a function that changes something makes a new one. */
export interface Ev { id: number; f: Rec; src: number[]; size?: number }
export const sizeOf = (e: Ev) => (e.size ??= Buffer.byteLength(JSON.stringify(e.f)));
export interface Tables { [name: string]: { columns: string[]; rows: string[][] } }
export interface Ctx { env: Env; tables: Tables; pipelines: Pipeline[]; nextId: () => number; depth: number }
interface Proc { run: (e: Ev) => Ev[]; flush?: () => Ev[] }

// What each function asks for. The page builds its forms from this.
export interface Field { key: string; label: string; type: "expr" | "text" | "lines" | "number" | "check" | "select" | "list" | "pairs" | "rules" | "code"; options?: [string, string][]; columns?: [string, string, ("expr" | "text" | "number")?][]; help?: string; default?: any }
export interface Spec { label: string; group: "Shape" | "Reduce" | "Protect" | "Enrich" | "Flow"; help: string; fields: Field[]; make: (conf: Rec, c: Ctx) => Proc }

const wild = (names: string[]) => { const re = names.map((n) => n.trim()).filter(Boolean).map((n) => new RegExp("^" + n.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$")); return (k: string) => re.some((r) => r.test(k)); };
const list = (v: any): string[] => (Array.isArray(v) ? v : String(v ?? "").split(/[,\n]/)).map((x) => String(x).trim()).filter(Boolean);
const same = (f: Rec, e: Ev): Ev => ({ id: e.id, f, src: e.src });
const seconds = (v: string, fallback = 0) => { const m = /^\s*(\d+(?:\.\d+)?)\s*(s|m|h|d)?\s*$/.exec(String(v ?? "")); if (!m) return fallback; return Number(m[1]) * ({ s: 1, m: 60, h: 3600, d: 86400 } as Rec)[m[2] ?? "s"]; };
const txt = (v: any) => (v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));
const csvLine = (v: any[]) => v.map((x) => { const s = txt(x); return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; }).join(",");
export function parseCsv(text: string, sep = ","): string[][] {
  const rows: string[][] = []; let row: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) { const c = text[i]; if (q) { if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; } else cell += c; } else if (c === '"' && !cell) q = true; else if (c === sep) { row.push(cell); cell = ""; } else if (c === "\n") { row.push(cell.replace(/\r$/, "")); rows.push(row); row = []; cell = ""; } else cell += c; }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows;
}
const need = (v: any, what: string) => { if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) throw new ExprError(what); return v; };

// Aggregations are written as sum(resp_bytes).as(received), like in other pipelines.
const AGG: Record<string, (vals: any[], n: number, arg: string) => any> = {
  count: (_, n) => n, sum: (v) => v.reduce((a, x) => a + (Number(x) || 0), 0), avg: (v) => { const w = v.map(Number).filter(Number.isFinite); return w.length ? w.reduce((a, x) => a + x, 0) / w.length : null; },
  min: (v) => { const w = v.map(Number).filter(Number.isFinite); return w.length ? w.reduce((a, x) => Math.min(a, x), Infinity) : null; }, max: (v) => { const w = v.map(Number).filter(Number.isFinite); return w.length ? w.reduce((a, x) => Math.max(a, x), -Infinity) : null; },
  dc: (v) => new Set(v.map(txt)).size, first: (v) => v[0] ?? null, last: (v) => v[v.length - 1] ?? null, values: (v) => [...new Set(v.map(txt))].slice(0, 100),
  perc: (v, _, p) => { const w = v.map(Number).filter(Number.isFinite).sort((a, b) => a - b); return w.length ? w[Math.min(w.length - 1, Math.ceil((Number(p) / 100) * w.length) - 1)] : null; },
};
function aggregate(text: string) {
  const m = /^\s*(\w+)\s*\(([\s\S]*)\)\s*\.as\(\s*['"]?([\w.]+)['"]?\s*\)\s*$/.exec(text) ?? /^\s*(\w+)\s*\(([\s\S]*)\)()\s*$/.exec(text);
  if (!m || !Object.hasOwn(AGG, m[1])) throw new ExprError(`"${text}" is not an aggregation. Write for example sum(resp_bytes).as(received). Known: ${Object.keys(AGG).join(", ")}`);
  let arg = m[2].trim(), p = "";
  if (m[1] === "perc") { const q = /^(\d+(?:\.\d+)?)\s*,\s*([\s\S]+)$/.exec(arg); if (!q) throw new ExprError("Write perc(95, field)"); p = q[1]; arg = q[2]; }
  if (m[1] !== "count" && !arg) throw new ExprError(`${m[1]}() needs a field`);
  return { fn: AGG[m[1]], get: arg ? compile(arg) : null, p, name: m[3] || (arg ? `${m[1]}_${arg.replace(/\W+/g, "_")}` : m[1]) };
}

export const SPECS: Record<string, Spec> = {
  eval: { label: "Eval", group: "Shape", help: "Adds, changes and removes fields.", fields: [{ key: "add", label: "Add or change fields", type: "pairs", columns: [["name", "Field"], ["value", "Value (expression)", "expr"]] }, { key: "keep", label: "Keep fields", type: "list", help: "These stay, even if the next line removes them. * stands for anything." }, { key: "remove", label: "Remove fields", type: "list", help: "* removes everything that is not kept." }],
    make: (conf, c) => {
      const add = (conf.add ?? []).filter((x: any) => x.name || x.value).map((x: any) => ({ name: need(x.name, "A field needs a name"), get: compile(need(x.value, `${x.name} needs a value`)) })), keep = wild(list(conf.keep)), gone = wild(list(conf.remove)), any = list(conf.remove).length > 0;
      return { run: (e) => { let f: Rec = { ...e.f }; for (const a of add) { const v = a.get(f, c.env); if (v !== undefined) f[a.name] = v instanceof RegExp ? String(v) : v; } if (any) f = Object.fromEntries(Object.entries(f).filter(([k]) => keep(k) || !gone(k))); return [same(f, e)]; } };
    } },
  rename: { label: "Rename", group: "Shape", help: "Gives fields other names.", fields: [{ key: "rename", label: "Names", type: "pairs", columns: [["currentName", "Now"], ["newName", "New"]] }],
    make: (conf) => { const m = new Map<string, string>((conf.rename ?? []).filter((x: any) => x.currentName && x.newName).map((x: any) => [x.currentName, x.newName])); need([...m], "Name at least one field"); return { run: (e) => ([...m.keys()].some((k) => k in e.f) ? [same(Object.fromEntries(Object.entries(e.f).map(([k, v]) => [m.get(k) ?? k, v])), e)] : [e]) }; } },
  regex_extract: { label: "Regex Extract", group: "Shape", help: "Pulls new fields out of a text with a pattern and named groups.", fields: [{ key: "source", label: "From field", type: "text", default: "info" }, { key: "regex", label: "Pattern", type: "text", help: "Named groups become fields: /port (?<port>\\d+)/", default: "/(?<word>\\w+)/" }],
    make: (conf) => { const re = regex(need(conf.regex, "Write a pattern")), src = need(conf.source, "Name the field to read"); return { run: (e) => { re.lastIndex = 0; const m = re.exec(txt(getField(e.f, src)))?.groups; return m ? [same({ ...e.f, ...Object.fromEntries(Object.entries(m).filter(([, v]) => v !== undefined)) }, e)] : [e]; } }; } },
  serde: { label: "Parser", group: "Shape", help: "Reads fields out of a text that holds JSON, CSV, key=value pairs or separated values.", fields: [{ key: "type", label: "Format", type: "select", options: [["json", "JSON"], ["csv", "CSV"], ["kvp", "key=value"], ["delim", "separated by a character"]], default: "json" }, { key: "srcField", label: "From field", type: "text", default: "_raw" }, { key: "dstField", label: "Into field (empty: into the record)", type: "text" }, { key: "fields", label: "Names of the columns (CSV and separated)", type: "list" }, { key: "delimChar", label: "Separator", type: "text", default: "\\t" }],
    make: (conf) => {
      const names = list(conf.fields), sep = conf.type === "csv" ? "," : ({ "\\t": "\t" } as Rec)[conf.delimChar] ?? (conf.delimChar || "\t"), src = need(conf.srcField, "Name the field to read");
      return { run: (e) => {
        const s = txt(getField(e.f, src));
        let got: Rec | null = null;
        if (conf.type === "json") { try { const v = JSON.parse(s); if (v && typeof v === "object" && !Array.isArray(v)) got = v; } catch { /* not JSON: the record stays as it is */ } }
        else if (conf.type === "kvp") { got = {}; for (const m of s.matchAll(/([\w.-]+)=(?:"([^"]*)"|(\S*))/g)) got[m[1]] = m[2] ?? m[3]; if (!Object.keys(got).length) got = null; }
        else if (s) { const cells = conf.type === "csv" ? parseCsv(s)[0] : s.split(sep); got = Object.fromEntries(cells.map((v, i) => [names[i] ?? `c${i}`, v])); }
        return got ? [same(conf.dstField ? { ...e.f, [conf.dstField]: got } : { ...e.f, ...got }, e)] : [e];
      } };
    } },
  serialize: { label: "Serialize", group: "Shape", help: "Writes fields into one text, for a destination that wants a single line.", fields: [{ key: "type", label: "Format", type: "select", options: [["json", "JSON"], ["csv", "CSV"], ["kvp", "key=value"]], default: "json" }, { key: "fields", label: "Fields (empty: all)", type: "list" }, { key: "dstField", label: "Into field", type: "text", default: "_raw" }, { key: "only", label: "Drop all other fields except _time", type: "check" }],
    make: (conf) => { const names = list(conf.fields), dst = conf.dstField || "_raw"; return { run: (e) => { const keys = names.length ? names : Object.keys(e.f).filter((k) => k !== dst), v = keys.map((k) => [k, getField(e.f, k)] as const).filter(([, x]) => x !== undefined && x !== null), s = conf.type === "csv" ? csvLine(keys.map((k) => getField(e.f, k))) : conf.type === "kvp" ? v.map(([k, x]) => { const t = txt(x); return `${k}=${/[\s"=]/.test(t) ? `"${t.replace(/"/g, "'")}"` : t}`; }).join(" ") : JSON.stringify(Object.fromEntries(v)); return [same(conf.only ? { ...("_time" in e.f ? { _time: e.f._time } : {}), [dst]: s } : { ...e.f, [dst]: s }, e)]; } }; } },
  flatten: { label: "Flatten", group: "Shape", help: "Turns nested values and lists into plain fields.", fields: [{ key: "fields", label: "Fields (empty: all)", type: "list" }, { key: "delimiter", label: "Between the names", type: "text", default: "_" }, { key: "depth", label: "Levels at most", type: "number", default: 5 }],
    make: (conf) => { const which = list(conf.fields).length ? wild(list(conf.fields)) : () => true, d = conf.delimiter || "_", max = Number(conf.depth) || 5; return { run: (e) => { const f: Rec = {}; let hit = false; const put = (k: string, v: any, n: number) => { if (v && typeof v === "object" && n < max && Object.keys(v).length) { hit = true; for (const [x, y] of Object.entries(v)) put(`${k}${d}${x}`, y, n + 1); } else f[k] = v; }; for (const [k, v] of Object.entries(e.f)) which(k) ? put(k, v, 0) : (f[k] = v); return [hit ? same(f, e) : e]; } }; } },
  unroll: { label: "Unroll", group: "Shape", help: "Makes one record for each entry of a list.", fields: [{ key: "srcExpr", label: "List (expression)", type: "expr" }, { key: "dstField", label: "Each entry goes into", type: "text", default: "entry" }],
    make: (conf, c) => { const get = compile(need(conf.srcExpr, "Name the list")), dst = need(conf.dstField, "Name the field for the entry"); return { run: (e) => { const v = get(e.f, c.env); return Array.isArray(v) && v.length ? v.slice(0, 10_000).map((x) => ({ id: c.nextId(), f: { ...e.f, [dst]: x }, src: e.src })) : [e]; } }; } },
  numerify: { label: "Numerify", group: "Shape", help: "Turns texts that are numbers into numbers.", fields: [{ key: "ignoreFields", label: "Leave alone", type: "list" }],
    make: (conf) => { const skip = wild(list(conf.ignoreFields)); return { run: (e) => { let hit = false; const f = Object.fromEntries(Object.entries(e.f).map(([k, v]) => { if (typeof v === "string" && !skip(k) && /^-?(0|[1-9]\d{0,14})(\.\d+)?$/.test(v)) { hit = true; return [k, Number(v)]; } return [k, v]; })); return [hit ? same(f, e) : e]; } }; } },

  drop: { label: "Drop", group: "Reduce", help: "Throws away every record that its filter lets in.", fields: [], make: () => ({ run: () => [] }) },
  regex_filter: { label: "Regex Filter", group: "Reduce", help: "Throws away records in which a field matches a pattern.", fields: [{ key: "field", label: "Field", type: "text", default: "info" }, { key: "regex", label: "Pattern", type: "text" }], make: (conf) => { const re = regex(need(conf.regex, "Write a pattern")), k = need(conf.field, "Name the field"); return { run: (e) => { re.lastIndex = 0; return re.test(txt(getField(e.f, k))) ? [] : [e]; } }; } },
  sampling: { label: "Sampling", group: "Reduce", help: "Keeps one in every so many records, and writes the rate into the field sampled.", fields: [{ key: "rules", label: "Rules, first match counts", type: "pairs", columns: [["filter", "Records (expression)", "expr"], ["rate", "Keep 1 in", "number"]], default: [{ filter: "true", rate: 10 }] }],
    make: (conf, c) => { const rules = (conf.rules ?? []).map((r: any) => ({ on: compile(r.filter || "true"), rate: Math.max(1, Math.floor(Number(r.rate) || 1)), n: 0 })); return { run: (e) => { const r = rules.find((x: any) => x.on(e.f, c.env)); if (!r || r.rate === 1) return [e]; return r.n++ % r.rate === 0 ? [same({ ...e.f, sampled: r.rate }, e)] : []; } }; } },
  dynamic_sampling: { label: "Dynamic Sampling", group: "Reduce", help: "The more often a key appears, the fewer of its records are kept. Rare ones all stay.", fields: [{ key: "keyGroupExpr", label: "Key (expression)", type: "expr", default: "src" }, { key: "mode", label: "How the rate grows", type: "select", options: [["log", "logarithm of the count"], ["sqrt", "square root of the count"]], default: "log" }, { key: "samplePeriod", label: "Counted per", type: "text", default: "30s" }, { key: "minEvents", label: "All are kept below", type: "number", default: 30 }],
    make: (conf, c) => { const key = compile(need(conf.keyGroupExpr, "Write a key")), per = seconds(conf.samplePeriod, 30) || 30, min = Number(conf.minEvents) || 0, seen = new Map<string, { at: number; n: number; rate: number; k: number }>(); return { run: (e) => { const k = txt(key(e.f, c.env)), t = Math.floor((Number(e.f._time) || 0) / per); let s = seen.get(k); if (!s) seen.set(k, (s = { at: t, n: 0, rate: 1, k: 0 })); if (s.at !== t) { s.rate = s.at === t - 1 && s.n >= min ? Math.max(1, Math.ceil(conf.mode === "sqrt" ? Math.sqrt(s.n) : Math.log(s.n))) : 1; s.at = t; s.n = 0; s.k = 0; } s.n++; return s.rate === 1 ? [e] : s.k++ % s.rate === 0 ? [same({ ...e.f, sampled: s.rate }, e)] : []; } }; } },
  suppress: { label: "Suppress", group: "Reduce", help: "Lets only the first few records with the same key through in each period.", fields: [{ key: "keyExpr", label: "Key (expression)", type: "expr", default: "src + dst" }, { key: "allow", label: "Let through", type: "number", default: 1 }, { key: "suppressPeriodSec", label: "In each period of", type: "text", default: "300s", help: "For example 30s, 10m or 1h, by the time in the records." }],
    make: (conf, c) => { const key = compile(need(conf.keyExpr, "Write a key")), allow = Math.max(1, Number(conf.allow) || 1), per = seconds(conf.suppressPeriodSec, 30), seen = new Map<string, { until: number; n: number; held: number }>(); return { run: (e) => { const k = txt(key(e.f, c.env)), t = Number(e.f._time) || 0; let s = seen.get(k); if (!s || t >= s.until) { const held = s?.held ?? 0; seen.set(k, (s = { until: t + per, n: 1, held: 0 })); return [held ? same({ ...e.f, suppressCount: held }, e) : e]; } if (s.n < allow) { s.n++; return [e]; } s.held++; return []; } }; } },
  aggregation: { label: "Aggregations", group: "Reduce", help: "Replaces many records by one summary for each group and time window.", fields: [{ key: "timeWindow", label: "Time window (empty: all at once)", type: "text", default: "1h", help: "30s, 10m, 1h, 1d" }, { key: "groupbys", label: "Group by (expressions)", type: "list", default: ["src"] }, { key: "aggregations", label: "Work out", type: "lines", default: ["count().as(records)"], help: `One for each line, for example sum(len).as(bytes). Known: ${Object.keys(AGG).join(", ")}.` }],
    make: (conf, c) => {
      const w = seconds(conf.timeWindow, 0), by = list(conf.groupbys).map((g) => ({ name: g, get: compile(g) })), aggs = (Array.isArray(conf.aggregations) ? conf.aggregations : String(conf.aggregations ?? "").split("\n")).filter((x: string) => x.trim()).map(aggregate);
      need(aggs, "Write at least one aggregation");
      const groups = new Map<string, { t: number; keys: any[]; n: number; vals: any[][]; src: number[] }>();
      return { run: (e) => {
        const t = w ? Math.floor((Number(e.f._time) || 0) / w) * w : 0, keys = by.map((g) => g.get(e.f, c.env) ?? null), k = JSON.stringify([t, ...keys]);
        let g = groups.get(k);
        if (!g) groups.set(k, (g = { t: w ? t : Number(e.f._time) || 0, keys, n: 0, vals: aggs.map(() => []), src: [] }));
        g.n++;
        for (const s of e.src) g.src.push(s);
        aggs.forEach((a: any, i: number) => { if (a.get) { const v = a.get(e.f, c.env); if (v !== null && v !== undefined) g!.vals[i].push(v); } });
        return [];
      }, flush: () => [...groups.values()].sort((a, b) => a.t - b.t).map((g) => ({ id: c.nextId(), src: g.src, f: { _time: g.t, ...Object.fromEntries(by.map((b, i) => [b.name, g.keys[i]])), ...Object.fromEntries(aggs.map((a: any, i: number) => [a.name, a.fn(g.vals[i], g.n, a.p)])) } })) };
    } },

  mask: { label: "Mask", group: "Protect", help: "Finds patterns in fields and puts something else in their place.", fields: [{ key: "rules", label: "Rules", type: "pairs", columns: [["matchRegex", "Pattern"], ["replaceExpr", "Replace by (expression, g0 is the match, g1 the first group)", "expr"]], default: [{ matchRegex: "/\\b\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\b/g", replaceExpr: "maskip(g0)" }] }, { key: "fields", label: "In fields (empty: all texts)", type: "list" }],
    make: (conf, c) => { const rules = (conf.rules ?? []).filter((r: any) => r.matchRegex).map((r: any) => ({ re: regex(r.matchRegex), by: compile(r.replaceExpr || "''") })), on = list(conf.fields).length ? wild(list(conf.fields)) : () => true; need(rules, "Write at least one rule"); return { run: (e) => { let hit = false; const f: Rec = { ...e.f }; for (const [k, v] of Object.entries(f)) { if (typeof v !== "string" || !on(k)) continue; let s = v; for (const r of rules) { r.re.lastIndex = 0; s = s.replace(r.re, (...m: any[]) => { const g: Rec = { ...e.f }; for (let i = 0; i < m.length && (typeof m[i] === "string" || m[i] === undefined); i++) g[`g${i}`] = m[i]; return txt(r.by(g, c.env)); }); } if (s !== v) { f[k] = s; hit = true; } } return [hit ? same(f, e) : e]; } }; } },

  lookup: { label: "Lookup", group: "Enrich", help: "Adds fields from a table: the devices of this case, or a list of your own.", fields: [{ key: "file", label: "Table", type: "select", options: [["case:devices", "Devices of this case (item, ip, name, mac, local)"], ["case:names", "Names seen in this case (ip, name)"], ["own", "Own list, written below"]], default: "case:devices" }, { key: "table", label: "Own list as CSV, first line names the columns", type: "code", default: "ip,label\n192.0.2.20,Update server" }, { key: "matchMode", label: "Match", type: "select", options: [["exact", "exactly"], ["cidr", "address in network"], ["regex", "pattern"]], default: "exact" }, { key: "inFields", label: "Compare", type: "pairs", columns: [["eventField", "Field of the record"], ["lookupField", "Column of the table"]], default: [{ eventField: "src", lookupField: "ip" }] }, { key: "outFields", label: "Add", type: "pairs", columns: [["lookupField", "Column of the table"], ["eventField", "As field"]], default: [{ lookupField: "name", eventField: "src_name" }] }],
    make: (conf, c) => {
      const own = conf.file === "own" || !conf.file, rowsAll = own ? parseCsv(String(conf.table ?? "")) : [], t = own ? { columns: rowsAll[0] ?? [], rows: rowsAll.slice(1).filter((r) => r.length > 1 || r[0]) } : c.tables[conf.file];
      if (!t) throw new ExprError("This table is not there");
      const col = (n: string) => { const i = t.columns.indexOf(n); if (i < 0) throw new ExprError(`The table has no column ${n}. It has ${t.columns.join(", ")}`); return i; };
      const ins = need((conf.inFields ?? []).filter((x: any) => x.eventField && x.lookupField), "Say what to compare").map((x: any) => ({ f: x.eventField, i: col(x.lookupField) })), outs = need((conf.outFields ?? []).filter((x: any) => x.eventField && x.lookupField), "Say what to add").map((x: any) => ({ f: x.eventField, i: col(x.lookupField) }));
      let find: (v: string[]) => string[] | undefined;
      if (conf.matchMode === "cidr") find = (v) => t.rows.filter((r) => ins.every((x: any, k: number) => inNet(v[k], r[x.i]))).sort((a, b) => Number(b[ins[0].i].split("/")[1] ?? 32) - Number(a[ins[0].i].split("/")[1] ?? 32))[0];
      else if (conf.matchMode === "regex") { const res = t.rows.map((r) => ins.map((x: any) => regex(r[x.i]))); find = (v) => t.rows[res.findIndex((r) => r.every((re: RegExp, k: number) => { re.lastIndex = 0; return re.test(v[k]); }))]; }
      else { const m = new Map<string, string[]>(); for (const r of t.rows) { const k = ins.map((x: any) => r[x.i]).join("\x1f"); if (!m.has(k)) m.set(k, r); } find = (v) => m.get(v.join("\x1f")); }
      return { run: (e) => { const r = find(ins.map((x: any) => txt(getField(e.f, x.f)))); return r ? [same({ ...e.f, ...Object.fromEntries(outs.map((o: any) => [o.f, r[o.i]]).filter(([, v]: any) => v !== "" && v !== undefined)) }, e)] : [e]; } };
    } },

  clone: { label: "Clone", group: "Flow", help: "Makes a copy of each record with some fields set differently. Both go on.", fields: [{ key: "set", label: "Fields of the copy", type: "pairs", columns: [["name", "Field"], ["value", "Value (expression)", "expr"]], default: [{ name: "copy", value: "true" }] }], make: (conf, c) => { const set = (conf.set ?? []).filter((x: any) => x.name).map((x: any) => ({ name: x.name, get: compile(x.value || "null") })); return { run: (e) => [e, { id: c.nextId(), src: e.src, f: { ...e.f, ...Object.fromEntries(set.map((s: any) => [s.name, s.get(e.f, c.env)])) } }] }; } },
  chain: { label: "Chain", group: "Flow", help: "Sends the records through another pipeline of this flow and back.", fields: [{ key: "processor", label: "Pipeline", type: "text" }], make: (conf, c) => { const p = c.pipelines.find((x) => x.id === conf.processor || x.name === conf.processor); if (!p) throw new ExprError("There is no such pipeline in this flow"); if (c.depth > 5) throw new ExprError("Pipelines call each other in a circle"); const r = new Runner(p.functions, { ...c, depth: c.depth + 1 }); const bad = r.stats.find((s) => s.error); if (bad) throw new ExprError(`In ${p.name}: ${bad.error}`); return { run: (e) => r.push(e), flush: () => r.flush() }; } },
  comment: { label: "Comment", group: "Flow", help: "A note for whoever reads this pipeline. It changes nothing.", fields: [{ key: "comment", label: "Note", type: "text" }], make: () => ({ run: (e) => [e] }) },
};

export interface StepStats { key: string; id: string; in: number; out: number; bytesIn: number; bytesOut: number; ms: number; touched: number; error: string; problems: number; problem: string }

/** Runs records through a list of functions. With trace, it keeps what came out of every step. */
export class Runner {
  readonly stats: StepStats[];
  readonly trace: Ev[][] = [];
  /** Records that left early, at a step marked final. */
  readonly exits = new Map<number, number>();
  private procs: { step: Step; on: ReturnType<typeof compile>; proc: Proc }[] = [];
  constructor(steps: Step[], private c: Ctx, private tracing = false) {
    this.stats = steps.map((s) => ({ key: s.key, id: s.id, in: 0, out: 0, bytesIn: 0, bytesOut: 0, ms: 0, touched: 0, error: "", problems: 0, problem: "" }));
    const pass: Proc = { run: (e) => [e] };
    steps.forEach((step, i) => {
      let proc = pass, on: ReturnType<typeof compile> = () => true;
      if (tracing) this.trace.push([]);
      if (!step.disabled) try {
        const spec = Object.hasOwn(SPECS, step.id) ? SPECS[step.id] : null;
        if (!spec) throw new ExprError(`There is no function called ${step.id}`);
        on = compile(step.filter?.trim() || "true");
        proc = spec.make(step.conf ?? {}, c);
      } catch (e) { this.stats[i].error = (e as Error).message; proc = pass; on = () => true; }
      this.procs.push({ step, on, proc });
    });
  }
  push(e: Ev): Ev[] { return this.from(0, [e]); }
  /** From one step to the end. What a final step lets out leaves at once. */
  private from(at: number, events: Ev[]): Ev[] {
    const done: Ev[] = [];
    for (let i = at; i < this.procs.length && events.length; i++) {
      const { step, on, proc } = this.procs[i], s = this.stats[i], next: Ev[] = [];
      for (const e of events) {
        s.in++; s.bytesIn += sizeOf(e);
        let out: Ev[];
        const t = performance.now();
        try { const hit = !step.disabled && !!on(e.f, this.c.env); out = hit ? proc.run(e) : [e]; if (hit) s.touched++; if (hit && step.final) { this.leave(i, out); if (this.tracing) for (const o of out) this.exits.set(o.id, i); done.push(...out); s.ms += performance.now() - t; continue; } }
        catch (x) { s.problems++; s.problem ||= (x as Error).message; out = [e]; }
        s.ms += performance.now() - t;
        this.leave(i, out);
        for (const o of out) next.push(o);
      }
      events = next;
    }
    return done.length ? [...done, ...events] : events;
  }
  private leave(i: number, out: Ev[]) { const s = this.stats[i]; for (const o of out) { s.out++; s.bytesOut += sizeOf(o); if (this.tracing) this.trace[i].push(o); } }
  /** The end of the records: summaries come out now. */
  flush(): Ev[] {
    const out: Ev[] = [];
    for (let i = 0; i < this.procs.length; i++) {
      const { proc, step } = this.procs[i];
      if (!proc.flush) continue;
      const t = performance.now();
      let made: Ev[] = [];
      try { made = proc.flush(); } catch (x) { this.stats[i].problems++; this.stats[i].problem ||= (x as Error).message; }
      this.stats[i].ms += performance.now() - t;
      this.leave(i, made);
      for (const o of step.final ? made : this.from(i + 1, made)) out.push(o);
    }
    return out;
  }
}

/** One record as a line of an output file. */
export function line(o: Output, e: Ev, columns: string[], kind: string): string {
  if (o.type === "csv") return csvLine(columns.map((k) => { const v = e.f[k]; return typeof v === "string" && /^[=+\-@\t\r]/.test(v) && !/^-?\d/.test(v) ? `'${v}` : v; })) + "\r\n";
  if (o.type === "splunk") { const { _time, ...event } = e.f; return JSON.stringify({ ...(_time !== undefined ? { time: _time } : {}), source: "wiretrail", sourcetype: `wiretrail:${kind.replace(/\W+/g, "_")}`, event }) + "\n"; }
  if (o.type === "elastic") { const { _time, ...rest } = e.f; return `{"index":{}}\n${JSON.stringify({ ...(_time !== undefined ? { "@timestamp": new Date(Number(_time) * 1000).toISOString() } : {}), ...rest })}\n`; }
  return JSON.stringify(e.f) + "\n";
}
