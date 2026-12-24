// Wireshark display filters, answered from the database where that is exact, and by the engine otherwise.
// SPDX-License-Identifier: GPL-2.0-or-later
//
// parse() reads the filter language. toSql() turns a part of it into SQL and throws NotHere for
// anything it cannot answer exactly the way Wireshark would. Those parts go to the engine.
import crypto from "node:crypto";
import { BY_FIELD, PAIRS, SEP } from "./fields.ts";
import { quote } from "./facts.ts";

export type Node =
  | { k: "and" | "or"; a: Node; b: Node }
  | { k: "not"; a: Node }
  | { k: "has"; field: string }
  | { k: "cmp"; field: string; op: string; value: Value }
  | { k: "in"; field: string; values: (Value | [Value, Value])[] };
interface Value { text: string; quoted: boolean }

export class NotHere extends Error {}
export class FilterError extends Error {}

interface Token { t: "word" | "str" | "op"; v: string; at: number }
const OPS = ["===", "!==", "&&", "||", "==", "!=", "~=", ">=", "<=", "..", "(", ")", "{", "}", ">", "<", "!", "~", ","];
const WORD_OPS: Record<string, string> = { and: "&&", or: "||", not: "!", eq: "==", ne: "!=", gt: ">", lt: "<", ge: ">=", le: "<=", contains: "contains", matches: "matches", in: "in", any_ne: "~=", all_eq: "===" };

function tokens(text: string): Token[] {
  const out: Token[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (/\s/.test(c)) { i++; continue; }
    if (c === '"' || (c === "r" && text[i + 1] === '"')) {
      const raw = c === "r";
      let j = i + (raw ? 2 : 1), v = "";
      for (; j < text.length && text[j] !== '"'; j++) {
        if (text[j] === "\\" && j + 1 < text.length) {
          if (raw) { v += text[j] + text[j + 1]; j++; continue; }
          const n = text[++j];
          if (n === '"' || n === "\\") v += n;
          else throw new NotHere("escape in string");
        } else v += text[j];
      }
      if (j >= text.length) throw new FilterError("A quotation mark is missing.");
      out.push({ t: "str", v, at: i });
      i = j + 1;
      continue;
    }
    const op = OPS.find((o) => text.startsWith(o, i));
    if (op) { out.push({ t: "op", v: op, at: i }); i += op.length; continue; }
    const m = /^[A-Za-z0-9_.:\-\/%@]+?(?=\.\.|[^A-Za-z0-9_.:\-\/%@]|$)/.exec(text.slice(i));
    if (!m) throw new NotHere(`character ${c}`);
    const w = WORD_OPS[m[0].toLowerCase()];
    out.push(w ? { t: "op", v: w, at: i } : { t: "word", v: m[0], at: i });
    i += m[0].length;
  }
  return out;
}

const FIELD = /^[a-zA-Z_][a-zA-Z0-9_\-]*(\.[a-zA-Z0-9_\-]+)*$/;

export function parse(text: string): Node {
  const ts = tokens(text);
  let i = 0;
  const op = (v: string) => (ts[i]?.t === "op" && ts[i].v === v ? (i++, true) : false);
  const or = (): Node => { let a = and(); while (op("||")) a = { k: "or", a, b: and() }; return a; };
  const and = (): Node => { let a = unary(); while (op("&&")) a = { k: "and", a, b: unary() }; return a; };
  const unary = (): Node => {
    if (op("!")) return { k: "not", a: unary() };
    if (op("(")) { const a = or(); if (!op(")")) throw new NotHere("bracket"); return a; }
    return test();
  };
  const value = (): Value => {
    const t = ts[i++];
    if (!t || t.t === "op") throw new NotHere("value");
    return { text: t.v, quoted: t.t === "str" };
  };
  const test = (): Node => {
    const t = ts[i++];
    if (!t || t.t !== "word" || !FIELD.test(t.v)) throw new NotHere("test");
    const next = ts[i];
    if (next?.t === "op") {
      if (["==", "!=", "~=", "===", "!==", ">", "<", ">=", "<=", "contains", "matches", "~"].includes(next.v)) {
        i++;
        const v = value();
        return { k: "cmp", field: t.v, op: next.v === "~" ? "matches" : next.v, value: v };
      }
      if (next.v === "in") {
        i++;
        if (!op("{")) throw new NotHere("set");
        const values: (Value | [Value, Value])[] = [];
        while (!op("}")) {
          const a = value();
          values.push(op("..") ? [a, value()] : a);
          op(",");
          if (i >= ts.length) throw new NotHere("set");
        }
        return { k: "in", field: t.v, values };
      }
    }
    return { k: "has", field: t.v };
  };
  const tree = or();
  if (i !== ts.length) throw new NotHere("rest");
  return tree;
}

// Protocols whose presence frame.protocols shows exactly. tests/filters.ts checks each against the engine.
const PROTOCOLS = new Set(["eth", "ip", "ipv6", "tcp", "udp", "icmp", "icmpv6", "arp", "dhcp", "rtp", "rtcp", "ntp", "mdns", "llmnr", "nbns"]);
const STRINGS = new Set(["dns.qry.name", "dns.cname", "http.request.method", "http.host", "http.request.uri", "http.user_agent", "http.cookie", "http.set_cookie", "http.content_type",
  "http.referer", "http.date", "http.authbasic", "urlencoded-form.key", "urlencoded-form.value", "tls.handshake.extensions_server_name", "tls.handshake.ja4", "dhcp.option.hostname",
  "ftp.request.command", "ftp.request.arg", "smtp.req.command", "imf.subject", "sip.Method", "sip.from.user", "sip.to.user", "sip.Call-ID", "frame.coloring_rule.name"]);
const COUNTS = new Set(["tls.handshake.type", "tls.record.content_type"]);
const FLAGS: Record<string, number> = { "tcp.flags.fin": 1, "tcp.flags.syn": 2, "tcp.flags.reset": 4, "tcp.flags.push": 8, "tcp.flags.ack": 16, "tcp.flags.urg": 32 };
const PRESENCE: Record<string, string> = { "http.request": "http_request_method", "http.response": "http_response_code" };
const OWN: Record<string, { column: string; type: "text" | "num" }> = {
  "frame.number": { column: "num", type: "num" }, "frame.len": { column: "len", type: "num" }, "frame.cap_len": { column: "caplen", type: "num" },
  "wr.conv": { column: "conv", type: "num" }, "wr.src": { column: "src", type: "text" }, "wr.dst": { column: "dst", type: "text" }, "wr.proto": { column: "col_protocol", type: "text" },
};
const PAIR_OWN: Record<string, string[]> = { "wr.addr": ["wr.src", "wr.dst"] };

export interface Names { item(letter: string): number | null }

const whole = (v: Value) => {
  if (v.quoted || !/^(0x[0-9a-f]+|\d+)$/i.test(v.text)) {
    if (!v.quoted && /^(true|false)$/i.test(v.text)) return /^t/i.test(v.text) ? 1 : 0;
    throw new NotHere("number");
  }
  if (/^0\d/.test(v.text)) throw new NotHere("octal");
  return Number(v.text);
};

/** SQL that is true for exactly the packets the engine would show. */
export function toSql(n: Node, names: Names): string {
  switch (n.k) {
    case "and": return `(${toSql(n.a, names)} AND ${toSql(n.b, names)})`;
    case "or": {
      // A pasted list of addresses becomes one look-up instead of thousands of comparisons.
      const all: Node[] = [], lists = new Map<string, string[]>(), rest: string[] = [];
      const spread: Node[] = [n];
      while (spread.length) { const x = spread.pop()!; if (x.k === "or") spread.push(x.b, x.a); else all.push(x); }
      for (const x of all) if (x.k === "cmp" && x.op === "==" && plainIp(x.field, x.value)) lists.set(x.field, [...(lists.get(x.field) ?? []), x.value.text]); else rest.push(toSql(x, names));
      return `(${[...[...lists].map(([f, l]) => ipList(f, l)), ...rest].join(" OR ")})`;
    }
    case "not": return `(NOT ${toSql(n.a, names)})`;
    case "has": return has(n.field);
    case "in": {
      if (n.field === "wr.line") return zeekLines(n.values.map((v) => (Array.isArray(v) ? NaN : whole(v))).filter(Number.isFinite).join(",") || "NULL");
      const each = n.values.map((v) => Array.isArray(v)
        ? both(n.field, (f) => `(${compare(f, ">=", v[0], names)} AND ${compare(f, "<=", v[1], names)})`, " OR ")
        : compare(n.field, "==", v, names));
      // Long lists of plain numbers are common for proofs, so give the database one list.
      if (each.length > 8 && OWN[n.field]?.type === "num" && n.values.every((v) => !Array.isArray(v)))
        return `(${OWN[n.field].column} IN (${n.values.map((v) => whole(v as Value)).join(",")}))`;
      if (n.values.length && n.values.every((v) => !Array.isArray(v) && plainIp(n.field, v))) return ipList(n.field, n.values.map((v) => (v as Value).text));
      return each.length ? `(${each.join(" OR ")})` : "false";
    }
    case "cmp": return compare(n.field, n.op, n.value, names);
  }
}

const plainIp = (field: string, v: Value) => ["ip.addr", "ip.src", "ip.dst"].includes(field) && !v.quoted && /^\d+\.\d+\.\d+\.\d+$/.test(v.text);
const ipList = (field: string, l: string[]) => { const set = [...new Set(l)].map(quote).join(","); return both(field, (f) => `(COALESCE(${BY_FIELD.get(f)!.column} IN (${set}), false) OR (id IN (SELECT id FROM more WHERE field=${quote(f)} AND value IN (${set}))))`, " OR "); };

const both = (field: string, make: (f: string) => string, glue: string) => {
  const p = PAIRS[field] ?? PAIR_OWN[field];
  return p ? `(${p.map(make).join(glue)})` : make(field);
};

function has(field: string): string {
  if (field === "wr.seen") return "(id IN (SELECT id FROM sight))";
  if (field === "wr.again") return "(id IN (SELECT id FROM sight WHERE other < item))";
  if (PROTOCOLS.has(field)) return `COALESCE(contains(':' || frame_protocols || ':', ':${field}:'), false)`;
  if (PRESENCE[field]) return `(${PRESENCE[field]} IS NOT NULL)`;
  if (OWN[field] && field.startsWith("frame.")) return "true";
  if (FLAGS[field]) return "(tcp_flags IS NOT NULL)";
  return both(field, (f) => {
    const spec = BY_FIELD.get(f);
    if (!spec || f.startsWith("_ws.col")) throw new NotHere(field);
    if (spec.type === "flag") return `COALESCE(${spec.column}, false)`;
    return `(${spec.column} IS NOT NULL)`;
  }, " OR ");
}

const zeekLines = (ids: string) => `(id IN (SELECT q.id FROM packets q JOIN zeek z ON q.conv=z.conv AND q.ts BETWEEN z.w0 AND z.w1 WHERE z.id IN (${ids})))`;

function compare(field: string, op: string, v: Value, names: Names): string {
  if (op === "===" || op === "!==" || op === "~=") throw new NotHere(op);
  if (op === "!=") {                          // every value differs, and there is one
    const any = compare(field, "==", v, names);
    return field === "wr.item" || field === "wr.seen" ? `(NOT ${any})` : `(${has2(field)} AND NOT ${any})`;
  }
  if (field === "wr.item") {
    if (op !== "==") throw new FilterError("wr.item can only be compared with == or !=.");
    const item = names.item(v.text);
    if (item === null) throw new FilterError(`There is no evidence item ${v.text}.`);
    return `(item = ${item})`;
  }
  if (field === "wr.seen") {                // the packet was also recorded in another capture
    if (op !== "==") throw new FilterError("wr.seen can only be compared with == or !=.");
    const other = names.item(v.text);
    if (other === null) throw new FilterError(`There is no evidence item ${v.text}.`);
    return `(id IN (SELECT id FROM sight WHERE other=${other}))`;
  }
  if (field === "wr.app") {                 // the protocol of the whole conversation, not of one packet
    if (op !== "==") throw new FilterError("wr.app can only be compared with ==.");
    return `(conv IN (SELECT conv FROM convs WHERE ${v.text === "not decoded" ? "app IS NULL" : `app = ${quote(v.text)}`}))`;
  }
  if (field === "wr.out") {                 // the packets behind one record that came out of a pipeline
    const m = /^(\d{8,20})\/(\d{1,9})$/.exec(v.text);
    if (op !== "==" || !m) throw new FilterError('Write wr.out == "run/record".');
    const r = `SELECT src FROM flow_ref WHERE run=${quote(m[1])} AND n=${m[2]}`, k = `(SELECT any_value(kind) FROM flow_out WHERE run=${quote(m[1])})`;
    return `CASE WHEN ${k} = 'packets' THEN id IN (${r}) WHEN ${k} = 'conversations' THEN conv IN (${r}) ELSE ${zeekLines(r)} END`;
  }
  if (field === "wr.layer") {               // a name in the decoder's list of layers of a packet
    if (op !== "==") throw new FilterError("wr.layer can only be compared with ==.");
    return `COALESCE(contains(':' || frame_protocols || ':', ${quote(`:${v.text}:`)}), false)`;
  }
  if (field === "wr.line") {                // the packets of the connection behind one line of Zeek
    if (op !== "==") throw new FilterError("wr.line can only be compared with == or in { }.");
    return zeekLines(String(whole(v)));
  }
  if (field === "wr.expert") {              // one message of Wireshark's expert, word for word
    if (op !== "==") throw new FilterError("wr.expert can only be compared with ==.");
    return `COALESCE(list_contains(string_split(expert, ${quote(SEP)}), ${quote(v.text)}), false)`;
  }
  if (field === "frame.time_epoch" || field === "frame.time" || field === "frame.time_utc") {
    const ns = field === "frame.time_epoch" ? epochNs(v.text) : dateNs(v.text);
    return `(ts ${sqlOp(op)} ${ns})`;
  }
  if (FLAGS[field]) {
    if (op !== "==") throw new NotHere(op);
    return `COALESCE((tcp_flags & ${FLAGS[field]}) ${whole(v) ? "<>" : "="} 0, false)`;
  }
  return both(field, (f) => one(f, op, v), " OR ");
}
const has2 = (field: string) => OWN[field] || PAIR_OWN[field] || field.startsWith("frame.") ? "true" : has(field);

const sqlOp = (op: string) => { const o = { "==": "=", ">": ">", "<": "<", ">=": ">=", "<=": "<=" }[op]; if (!o) throw new NotHere(op); return o; };

function epochNs(text: string) {
  const m = /^(\d{1,11})(?:\.(\d{1,9}))?$/.exec(text);
  if (!m) throw new NotHere("time");
  return m[1] + (m[2] ?? "").padEnd(9, "0");
}
function dateNs(text: string) {
  const m = /^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d(?::\d\d)?)(?:\.(\d{1,9}))?(Z| UTC)?$/.exec(text);
  if (!m) throw new NotHere("time");
  const s = Date.parse(`${m[1]}T${m[2].length === 5 ? m[2] + ":00" : m[2]}Z`) / 1000;
  if (!Number.isFinite(s)) throw new FilterError("That is not a date.");
  return s + (m[3] ?? "").padEnd(9, "0");
}

/** One field against one value. A packet matches if any of the field's values does. */
function one(field: string, op: string, v: Value): string {
  const own = OWN[field];
  if (own) {
    if (own.type === "num") return `COALESCE(${own.column} ${sqlOp(op)} ${whole(v)}, false)`;
    return `COALESCE(${text(own.column, op, v.text)}, false)`;
  }
  const spec = BY_FIELD.get(field);
  if (!spec || spec.type === "flag" || field.startsWith("_ws.")) throw new NotHere(field);
  const c = spec.column;
  const also = (test: string) => `(id IN (SELECT id FROM more WHERE field=${quote(field)} AND ${test}))`;
  if (spec.type === "real") throw new NotHere(field);
  if (spec.type === "num" || spec.type === "big") {
    const o = sqlOp(op), x = whole(v);
    return `(COALESCE(${c} ${o} ${x}, false) OR ${also(`TRY_CAST(value AS BIGINT) ${o} ${x}`)})`;
  }
  if (spec.type === "mac") {
    if (op !== "==" || v.quoted || !/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(v.text)) throw new NotHere("mac");
    const x = quote(v.text.toLowerCase().replace(/-/g, ":"));
    return `(COALESCE(${c} = ${x}, false) OR ${also(`value = ${x}`)})`;
  }
  if (spec.type === "ip") {
    if (op !== "==" || v.quoted) throw new NotHere("address");
    if (/^\d+\.\d+\.\d+\.\d+$/.test(v.text)) return `(COALESCE(${c} = ${quote(v.text)}, false) OR ${also(`value = ${quote(v.text)}`)})`;
    // An IPv6 address can be written in many ways. The engine prints one of them, and so does this.
    if (/^[0-9a-f:]{2,39}$/i.test(v.text) && v.text.includes("::") || /^([0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$/i.test(v.text)) {
      let canon = "";
      try { canon = new URL(`http://[${v.text}]/`).hostname.slice(1, -1); } catch { throw new NotHere("address"); }
      if (/^::(ffff:)?[0-9a-f]{1,4}:[0-9a-f]{1,4}$|:5efe:/.test(canon)) throw new NotHere("an IPv4 address inside, printed with dots");
      return `(COALESCE(${c} = ${quote(canon)}, false) OR ${also(`value = ${quote(canon)}`)})`;
    }
    const net = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(8|16|24|32)$/.exec(v.text);
    if (!net) throw new NotHere("address");
    const n = +net[5] / 8, prefix = net.slice(1, 1 + n).join(".") + (n < 4 ? "." : "");
    const t = (x: string) => (n < 4 ? `starts_with(${x}, ${quote(prefix)})` : `${x} = ${quote(prefix)}`);
    return `(COALESCE(${t(c)}, false) OR ${also(t("value"))})`;
  }
  if (COUNTS.has(field)) {
    if (op !== "==") throw new NotHere(op);
    const x = quote(String(whole(v)));
    return `COALESCE(${c} = ${x} OR (contains(${c}, ${quote(SEP)}) AND list_contains(string_split(${c}, ${quote(SEP)}), ${x})), false)`;
  }
  if (!STRINGS.has(field)) throw new NotHere(field);
  if (!v.quoted && op !== "==" && op !== "contains") throw new NotHere("unquoted");
  if (/[^\x20-\x7e]/.test(v.text)) throw new NotHere("not plain text");
  if (op === "==") return `COALESCE(${c} = ${quote(v.text)} OR (contains(${c}, ${quote(SEP)}) AND list_contains(string_split(${c}, ${quote(SEP)}), ${quote(v.text)})), false)`;
  return `COALESCE(${text(c, op, v.text)}, false)`;
}

function text(c: string, op: string, v: string): string {
  if (op === "==") return `${c} = ${quote(v)}`;
  if (op === "contains") return `contains(${c}, ${quote(v)})`;
  if (op === "matches" && /^[\w .\-@/|()?*+:=&%^$\[\]\\]*$/.test(v) && !/[?*+]{2}|\(\?|\\[^.?*+()|\\/\[\]^$dws-]/.test(v)) return `regexp_matches(${c}, ${quote(v)}, 'i')`;
  throw new NotHere(op);
}

/** Writes a filter back as text the engine understands. */
export function show(n: Node): string {
  const val = (v: Value) => (v.quoted ? `"${v.text.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"` : v.text);
  switch (n.k) {
    case "and": return `(${show(n.a)} && ${show(n.b)})`;
    case "or": return `(${show(n.a)} || ${show(n.b)})`;
    case "not": return `!${n.a.k === "and" || n.a.k === "or" ? show(n.a) : `(${show(n.a)})`}`;
    case "has": return n.field;
    case "in": return `${n.field} in {${n.values.map((v) => (Array.isArray(v) ? `${val(v[0])}..${val(v[1])}` : val(v))).join(", ")}}`;
    case "cmp": return `${n.field} ${n.op} ${val(n.value)}`;
  }
}

const OURS = /\bwr\.[a-z]+|\bframe\.coloring_rule\.name\b|\bframe\.number\b|\b(tcp|udp)\.stream\b/;

export interface Plan {
  /** SQL for the part the database answers. */
  sql: string;
  /** Filter text for the engine, or "" when the database answers everything. */
  engine: string;
  key: string;
}

/** Decides who answers what. Conditions joined by && can be shared between the two. */
export function plan(filter: string, names: Names, only?: "engine"): Plan {
  const text = filter.trim();
  const key = crypto.createHash("sha1").update(text).digest("hex").slice(0, 16);
  if (!text) return { sql: "true", engine: "", key };
  let tree: Node;
  try { tree = parse(text); } catch (e) {
    if (!(e instanceof NotHere)) throw e;
    if (OURS.test(text)) throw new FilterError("This filter mixes fields that only the database knows (wr.*, frame.number, tcp.stream, udp.stream) with something only the engine can answer. Join them with && and keep each side simple.");
    return { sql: "true", engine: text, key };
  }
  const parts: Node[] = [];
  const flat = (n: Node) => { if (n.k === "and") { flat(n.a); flat(n.b); } else parts.push(n); };
  flat(tree);
  const sql: string[] = [], engine: string[] = [];
  for (const p of parts) {
    const s = show(p);
    try {
      if (only === "engine" && !OURS.test(s)) throw new NotHere("asked for the engine");
      sql.push(toSql(p, names));
    } catch (e) {
      if (!(e instanceof NotHere)) throw e;
      if (OURS.test(s)) throw new FilterError(`"${s}" mixes fields that only the database knows (wr.*, frame.number, tcp.stream) with something only the engine can answer. Join the two with &&.`);
      engine.push(s);
    }
  }
  const joined = engine.join(" && ");
  return { sql: sql.length ? sql.join(" AND ") : "true", engine: joined, key: joined ? crypto.createHash("sha1").update(joined).digest("hex").slice(0, 16) : key };
}
