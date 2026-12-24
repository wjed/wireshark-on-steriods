// The expressions of the pipeline: a small language that looks like JavaScript and is not.
// Text is parsed into closures. Nothing is ever handed to eval, so an expression can only read the
// record in front of it and call the functions listed here.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";

export class ExprError extends Error {}
export type Rec = Record<string, any>;
export interface Env { names?: (item: string, ip: string) => string }
type Fn = (r: Rec, env: Env) => any;
type Tok = { t: "num" | "str" | "id" | "re" | "op"; v: string; flags?: string; at: number };

const OPS = ["===", "!==", "=>", "&&", "||", "??", "==", "!=", ">=", "<=", "+", "-", "*", "/", "%", "(", ")", "[", "]", ",", "?", ":", "!", ">", "<", "."];
function lex(s: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i], at = i, prev = out[out.length - 1];
    if (/\s/.test(c)) { i++; continue; }
    if (/\d/.test(c)) { const m = /^(0x[0-9a-f]+|\d+(\.\d+)?(e[+-]?\d+)?)/i.exec(s.slice(i))!; out.push({ t: "num", v: m[0], at }); i += m[0].length; continue; }
    if (c === '"' || c === "'" || c === "`") {
      let v = "";
      for (i++; i < s.length && s[i] !== c; i++) { if (s[i] === "\\" && i + 1 < s.length) { const n = s[++i]; v += ({ n: "\n", t: "\t", r: "\r" } as Rec)[n] ?? n; } else v += s[i]; }
      if (i >= s.length) throw new ExprError(`The text that begins at character ${at + 1} has no closing ${c}`);
      i++;
      out.push({ t: "str", v, at });
      continue;
    }
    if (/[A-Za-z_$@]/.test(c)) { const m = /^[A-Za-z_$@][\w$@]*/.exec(s.slice(i))!; out.push({ t: "id", v: m[0], at }); i += m[0].length; continue; }
    if (c === "/" && (!prev || (prev.t === "op" && prev.v !== ")" && prev.v !== "]"))) {
      let j = i + 1, set = false;
      for (; j < s.length && (s[j] !== "/" || set); j++) { if (s[j] === "\\") j++; else if (s[j] === "[") set = true; else if (s[j] === "]") set = false; }
      if (j >= s.length) throw new ExprError(`The pattern that begins at character ${at + 1} has no closing /`);
      const flags = /^[a-z]*/.exec(s.slice(j + 1))![0];
      out.push({ t: "re", v: s.slice(i + 1, j), flags, at });
      i = j + 1 + flags.length;
      continue;
    }
    const op = OPS.find((o) => s.startsWith(o, i));
    if (!op) throw new ExprError(`"${c}" at character ${at + 1} means nothing here`);
    out.push({ t: "op", v: op, at });
    i += op.length;
  }
  return out;
}

export function regex(text: string): RegExp {
  const m = /^\/([\s\S]*)\/([gimsu]*)$/.exec(text.trim());
  try { return m ? new RegExp(m[1], m[2]) : new RegExp(text); } catch (e) { throw new ExprError(`This pattern is not valid: ${(e as Error).message.replace(/^Invalid regular expression: /, "")}`); }
}
const str = (v: any): string => (v === null || v === undefined ? "" : typeof v === "object" ? JSON.stringify(v) : String(v));
const hash = (how: string) => (v: any) => (v === null || v === undefined ? v : crypto.createHash(how).update(str(v)).digest("hex"));
const v4 = (s: string) => { const p = s.split(".").map(Number); return p.length === 4 && p.every((x) => x >= 0 && x < 256) ? ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0 : null; };
export function inNet(ip: any, net: string): boolean {
  const [base, bits] = String(net).split("/"), a = v4(str(ip)), b = v4(base);
  if (a === null || b === null) return str(ip) === net;
  const n = bits === undefined ? 32 : +bits;
  return n === 0 || (a >>> (32 - n)) === (b >>> (32 - n));
}
export const isPrivate = (ip: any) => ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"].some((n) => inNet(ip, n)) || /^(f[cdf][0-9a-f]{0,2}:|fe80:|::1$)/i.test(str(ip));
const entropy = (v: any) => { const s = str(v), n = new Map<string, number>(); for (const c of s) n.set(c, (n.get(c) ?? 0) + 1); let e = 0; for (const x of n.values()) e -= (x / s.length) * Math.log2(x / s.length); return Math.round(e * 1000) / 1000; };

/** name: [what it does, how]. The help on the page is made from this list. */
export const FUNCTIONS: Record<string, [string, (args: any[], r: Rec, env: Env) => any]> = {
  md5: ["md5(x): hash of a value, for joining records without showing it", ([v]) => hash("md5")(v)],
  sha256: ["sha256(x): longer hash of a value", ([v]) => hash("sha256")(v)],
  redact: ["redact(x, keep): stars for all but the last keep characters", ([v, k = 0]) => { const s = str(v); return "*".repeat(Math.max(0, s.length - k)) + (k ? s.slice(-k) : ""); }],
  maskip: ["maskip(ip): the last number of an IPv4 address becomes 0", ([v]) => str(v).replace(/^(\d+\.\d+\.\d+)\.\d+$/, "$1.0")],
  cidr: ["cidr(ip, '10.0.0.0/8'): is the address inside this network?", ([ip, n]) => inNet(ip, str(n))],
  isPrivate: ["isPrivate(ip): does it stay inside a network (private, local, broadcast or multicast address)?", ([v]) => isPrivate(v)],
  name: ["name(ip): the name this capture gives the address, or the address", ([ip], r, env) => env.names?.(str(r.item), str(ip)) ?? ip],
  entropy: ["entropy(x): how random the text looks, in bits per character", ([v]) => entropy(v)],
  lower: ["lower(x)", ([v]) => str(v).toLowerCase()], upper: ["upper(x)", ([v]) => str(v).toUpperCase()],
  len: ["len(x): characters, or entries of a list", ([v]) => (Array.isArray(v) ? v.length : str(v).length)],
  number: ["number(x)", ([v]) => { const n = Number(v); return v === "" || v === null || Number.isNaN(n) ? null : n; }], string: ["string(x)", ([v]) => str(v)],
  round: ["round(x, digits)", ([v, d = 0]) => Math.round(Number(v) * 10 ** d) / 10 ** d], floor: ["floor(x)", ([v]) => Math.floor(Number(v))], min: ["min(a, b, ...)", (a) => Math.min(...a.map(Number))], max: ["max(a, b, ...)", (a) => Math.max(...a.map(Number))], abs: ["abs(x)", ([v]) => Math.abs(Number(v))],
  coalesce: ["coalesce(a, b, ...): the first one that has a value", (a) => a.find((v) => v !== null && v !== undefined && v !== "") ?? null],
  matches: ["matches(x, /pattern/)", ([v, re]) => { const x = re instanceof RegExp ? re : regex(str(re)); x.lastIndex = 0; return x.test(str(v)); }],
  isotime: ["isotime(_time): seconds since 1970 as a date in UTC", ([v]) => (Number.isFinite(Number(v)) && v !== null ? new Date(Number(v) * 1000).toISOString() : null)],
  hour: ["hour(_time): hour of the day in UTC", ([v]) => new Date(Number(v) * 1000).getUTCHours()],
  json: ["json(x): text into a record", ([v]) => { try { return JSON.parse(str(v)); } catch { return null; } }],
};
const METHODS: Record<string, (v: any, a: any[]) => any> = {
  toLowerCase: (v) => str(v).toLowerCase(), toUpperCase: (v) => str(v).toUpperCase(), trim: (v) => str(v).trim(), includes: (v, [x]) => (Array.isArray(v) ? v.includes(x) : str(v).includes(str(x))), startsWith: (v, [x]) => str(v).startsWith(str(x)), endsWith: (v, [x]) => str(v).endsWith(str(x)),
  indexOf: (v, [x]) => (Array.isArray(v) ? v.indexOf(x) : str(v).indexOf(str(x))), slice: (v, [a, b]) => (Array.isArray(v) ? v.slice(a, b) : str(v).slice(a, b)), split: (v, [x]) => str(v).split(x instanceof RegExp ? x : str(x)), join: (v, [x]) => (Array.isArray(v) ? v.join(x ?? ",") : str(v)),
  replace: (v, [a, b]) => str(v).replace(a instanceof RegExp ? a : str(a), str(b)), match: (v, [a]) => str(v).match(a instanceof RegExp ? a : regex(str(a))), test: (v, [x]) => { if (!(v instanceof RegExp)) throw new ExprError(".test needs a /pattern/ in front of it"); v.lastIndex = 0; return v.test(str(x)); },
};
const loose = (a: any, b: any) => (a === undefined ? null : a) == (b === undefined ? null : b);

/** Field names may contain dots, as in Zeek's id.orig_h. The longest name that exists wins. */
export function getField(r: Rec, path: string): any {
  if (Object.hasOwn(r, path)) return r[path];
  const p = path.split(".");
  for (let n = p.length - 1; n > 0; n--) { const head = p.slice(0, n).join("."); if (Object.hasOwn(r, head)) { const v = r[head]; return v && typeof v === "object" ? getField(v, p.slice(n).join(".")) : undefined; } }
  return undefined;
}

export function compile(text: string): Fn {
  if (text.length > 4000) throw new ExprError("This expression is too long.");
  const ts = lex(text);
  let i = 0, depth = 0;
  const peek = (v: string) => ts[i]?.t === "op" && ts[i].v === v, eat = (v: string) => (peek(v) ? (i++, true) : false);
  const need = (v: string) => { if (!eat(v)) throw new ExprError(ts[i] ? `Expected ${v} before "${ts[i].v}" at character ${ts[i].at + 1}` : `Expected ${v} at the end`); };
  const args = (end: string): Fn[] => { const a: Fn[] = []; if (!eat(end)) { do a.push(ternary()); while (eat(",")); need(end); } return a; };

  const primary = (): Fn => {
    const t = ts[i++];
    if (!t) throw new ExprError("Something is missing at the end");
    if (t.t === "num") { const n = Number(t.v); return () => n; }
    if (t.t === "str") return () => t.v;
    if (t.t === "re") { const re = regex(`/${t.v}/${t.flags}`); return () => re; }
    if (t.t === "op" && t.v === "(") { const e = ternary(); need(")"); return e; }
    if (t.t === "op" && t.v === "[") { const a = args("]"); return (r, x) => a.map((f) => f(r, x)); }
    if (t.t !== "id") throw new ExprError(`"${t.v}" at character ${t.at + 1} is not expected here`);
    if (t.v === "true" || t.v === "false") { const b = t.v === "true"; return () => b; }
    if (t.v === "null" || t.v === "undefined") return () => null;
    if (peek("(")) {
      const f = FUNCTIONS[t.v];
      if (!f || !Object.hasOwn(FUNCTIONS, t.v)) throw new ExprError(`There is no function ${t.v}()`);
      i++;
      const a = args(")");
      return (r, x) => f[1](a.map((g) => g(r, x)), r, x);
    }
    // A field, with as many dots as follow, unless the last part is a call or .length
    let path = t.v;
    while (peek(".") && ts[i + 1]?.t === "id" && ts[i + 1].v !== "length" && !(ts[i + 2]?.t === "op" && ts[i + 2].v === "(")) { path += "." + ts[i + 1].v; i += 2; }
    return (r) => getField(r, path);
  };
  const postfix = (): Fn => {
    let e = primary();
    for (;;) {
      if (eat("[")) { const k = ternary(), o = e; need("]"); e = (r, x) => { const v = o(r, x), key = k(r, x); return v === null || v === undefined ? undefined : typeof v === "string" ? v[Number(key)] : Object.hasOwn(v, key) ? v[key] : undefined; }; }
      else if (peek(".") && ts[i + 1]?.t === "id") {
        const name = ts[i + 1].v, o = e;
        i += 2;
        if (name === "length") { e = (r, x) => { const v = o(r, x); return Array.isArray(v) ? v.length : str(v).length; }; continue; }
        if (!eat("(")) { e = (r, x) => { const v = o(r, x); return v && typeof v === "object" && Object.hasOwn(v, name) ? v[name] : undefined; }; continue; }
        const m = Object.hasOwn(METHODS, name) ? METHODS[name] : null;
        if (!m) throw new ExprError(`There is no .${name}()`);
        const a = args(")");
        e = (r, x) => m(o(r, x), a.map((g) => g(r, x)));
      } else return e;
    }
  };
  const unary = (): Fn => { if (++depth > 200) throw new ExprError("This expression is nested too deeply."); try { if (eat("!")) { const e = unary(); return (r, x) => !e(r, x); } if (eat("-")) { const e = unary(); return (r, x) => -e(r, x); } return postfix(); } finally { depth--; } };
  const LEVELS: Record<string, (a: any, b: any) => any>[] = [
    { "*": (a, b) => a * b, "/": (a, b) => a / b, "%": (a, b) => a % b },
    { "+": (a, b) => (typeof a === "string" || typeof b === "string" ? str(a) + str(b) : a + b), "-": (a, b) => a - b },
    { ">=": (a, b) => a >= b, "<=": (a, b) => a <= b, ">": (a, b) => a > b, "<": (a, b) => a < b },
    { "===": loose, "!==": (a, b) => !loose(a, b), "==": loose, "!=": (a, b) => !loose(a, b) },
  ];
  const binary = (l: number): Fn => { if (l < 0) return unary(); let a = binary(l - 1); for (;;) { const op = ts[i]?.t === "op" && Object.hasOwn(LEVELS[l], ts[i].v) ? ts[i].v : ""; if (!op) return a; i++; const f = LEVELS[l][op], x = a, y = binary(l - 1); a = (r, e) => f(x(r, e), y(r, e)); } };
  const and = (): Fn => { let a = binary(LEVELS.length - 1); while (eat("&&")) { const x = a, y = binary(LEVELS.length - 1); a = (r, e) => x(r, e) && y(r, e); } return a; };
  const or = (): Fn => { let a = and(); for (;;) { if (eat("||")) { const x = a, y = and(); a = (r, e) => x(r, e) || y(r, e); } else if (eat("??")) { const x = a, y = and(); a = (r, e) => x(r, e) ?? y(r, e); } else return a; } };
  const ternary = (): Fn => { if (++depth > 200) throw new ExprError("This expression is nested too deeply."); try { const c = or(); if (!eat("?")) return c; const a = ternary(); need(":"); const b = ternary(); return (r, e) => (c(r, e) ? a(r, e) : b(r, e)); } finally { depth--; } };

  if (!ts.length) throw new ExprError("The expression is empty");
  const f = ternary();
  if (ts[i]) throw new ExprError(`"${ts[i].v}" at character ${ts[i].at + 1} is not expected here${ts[i].v === "=" ? ". To compare, write ==" : ""}`);
  return f;
}
