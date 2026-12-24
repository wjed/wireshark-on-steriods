// The pipeline: its expressions, and every function on records whose result is known.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import { compile, ExprError } from "../server/src/expr.ts";
import { line, parseCsv, Runner, SPECS, type Ctx, type Ev, type Step } from "../server/src/flow.ts";
import { check } from "./check.ts";

let id = 1000;
const ctx = (): Ctx => ({ env: { names: (i, ip) => (ip === "10.0.0.5" ? `laptop-${i}` : ip) }, tables: { "case:devices": { columns: ["item", "ip", "name"], rows: [["A", "10.0.0.5", "laptop"]] } }, pipelines: [{ id: "p2", name: "Second", functions: [{ key: "x", id: "eval", filter: "true", conf: { add: [{ name: "chained", value: "true" }] } }] }], nextId: () => id++, depth: 0 });
const step = (fn: string, conf: any = {}, more: Partial<Step> = {}): Step => ({ key: fn, id: fn, filter: "true", conf, ...more });
export function pass(steps: Step[], records: any[], trace = false) {
  const r = new Runner(steps, ctx(), trace), out: Ev[] = [];
  records.forEach((f, i) => out.push(...r.push({ id: i, f, src: [i] })));
  out.push(...r.flush());
  return { out: out.map((e) => e.f), events: out, r };
}

export async function flowTests() {
  await check("expressions give what JavaScript would give", () => {
    const r = { a: 5, s: "Hello World", n: null, list: [1, 2, 3], "id.orig_h": "10.0.0.5", nested: { deep: { x: 7 } }, _time: 1772434234.5, item: "A" };
    const CASES: [string, any][] = [["1 + 2 * 3", 7], ["(1 + 2) * 3", 9], ["10 - 2 - 3", 5], ["a > 3 && s.includes('World')", true], ["a > 9 ? 'big' : 'small'", "small"], ["s.toLowerCase()", "hello world"], ["id.orig_h", "10.0.0.5"], ["nested.deep.x + 1", 8], ["missing ?? 'none'", "none"], ["!missing", true], ["list[1]", 2], ["list.length", 3], ["s.length", 11], ["'a' + a", "a5"], ["s.replace(/o/g, '0')", "Hell0 W0rld"], ["/^hello/i.test(s)", true], ["-a + 1", -4], ["a / 2", 2.5], ["a % 2 == 1", true], ["cidr(id.orig_h, '10.0.0.0/8')", true], ["cidr(id.orig_h, '192.168.0.0/16')", false], ["redact('4111222233334444', 4)", "************4444"], ["maskip(id.orig_h)", "10.0.0.0"], ["name(id.orig_h)", "laptop-A"], ["round(2.345, 1)", 2.3], ["isotime(_time)", "2026-03-02T06:50:34.500Z"], ["md5('abc')", "900150983cd24fb0d6963f7d28e17f72"], ["n == null", true], ["missing == null", true], ["'5' == 5", true], ["s.split(' ')[1]", "World"], ["s.slice(0, 5)", "Hello"], ["['x', 'y'].includes('y')", true], ["true ? false ? 1 : 2 : 3", 2], ["a >= 5 || boom()", null]];
    for (const [e, want] of CASES.slice(0, -1)) assert.deepEqual(compile(e)(r, ctx().env), want, e);
    assert.throws(() => compile("a >= 5 || boom()"), ExprError);
  });
  await check("expressions cannot reach outside the record", () => {
    const r = { s: "x", list: [1] };
    for (const e of ["constructor", "s.constructor", "list.constructor", "__proto__", "s['constructor']", "list['constructor']", "list['map']", "process", "globalThis", "toString"]) { const v = compile(e)(r, {}); assert.ok(v === undefined || v === null, `${e} gave ${String(v)}`); }
    for (const e of ["s.constructor('x')", "constructor('x')", "process.exit()", "toString()", "s.__defineGetter__('a')", "a = 5", "function(){}", "x => 1", "`${s}`.big()", "new Date()", "(((", "'open", "/open", "1 +", ")", "a b", "#", ""]) assert.throws(() => compile(e), ExprError, e);
    assert.throws(() => compile("(".repeat(900) + "1" + ")".repeat(900)), ExprError);
    assert.throws(() => compile("!".repeat(3000) + "1"), ExprError);
  });
  const DOES: [string, any, any[], any[]][] = [
    ["eval", { add: [{ name: "sum", value: "a + b" }], remove: ["b"] }, [{ a: 1, b: 2 }], [{ a: 1, sum: 3 }]],
    ["eval", { add: [], keep: ["id.*", "_time"], remove: ["*"] }, [{ "id.orig_h": "x", uid: "y", _time: 1 }], [{ "id.orig_h": "x", _time: 1 }]],
    ["rename", { rename: [{ currentName: "id.orig_h", newName: "src_ip" }] }, [{ "id.orig_h": "x", b: 1 }, { b: 2 }], [{ src_ip: "x", b: 1 }, { b: 2 }]],
    ["regex_extract", { source: "info", regex: "/GET (?<path>\\S+)/" }, [{ info: "GET /a HTTP" }, { info: "none" }], [{ info: "GET /a HTTP", path: "/a" }, { info: "none" }]],
    ["serde", { type: "json", srcField: "_raw" }, [{ _raw: '{"x":1}' }, { _raw: "not json" }], [{ _raw: '{"x":1}', x: 1 }, { _raw: "not json" }]],
    ["serde", { type: "csv", srcField: "_raw", fields: ["p", "q"] }, [{ _raw: 'a,"b, c",d' }], [{ _raw: 'a,"b, c",d', p: "a", q: "b, c", c2: "d" }]],
    ["serde", { type: "kvp", srcField: "_raw" }, [{ _raw: 'src=1.2.3.4 msg="two words"' }], [{ _raw: 'src=1.2.3.4 msg="two words"', src: "1.2.3.4", msg: "two words" }]],
    ["serialize", { type: "kvp", fields: ["a", "b"], dstField: "_raw", only: true }, [{ _time: 5, a: 1, b: "x y" }], [{ _time: 5, _raw: 'a=1 b="x y"' }]],
    ["flatten", {}, [{ a: { b: { c: 1 }, d: [5, 6] }, e: 2 }], [{ a_b_c: 1, a_d_0: 5, a_d_1: 6, e: 2 }]],
    ["unroll", { srcExpr: "answers", dstField: "answer" }, [{ q: 1, answers: ["x", "y"] }, { q: 2 }], [{ q: 1, answers: ["x", "y"], answer: "x" }, { q: 1, answers: ["x", "y"], answer: "y" }, { q: 2 }]],
    ["numerify", { ignoreFields: ["zip"] }, [{ a: "12", b: "1.5", c: "012", zip: "123", d: "x" }], [{ a: 12, b: 1.5, c: "012", zip: "123", d: "x" }]],
    ["drop", {}, [{ a: 1 }], []],
    ["regex_filter", { field: "m", regex: "/^noise/" }, [{ m: "noise 1" }, { m: "signal" }], [{ m: "signal" }]],
    ["sampling", { rules: [{ filter: "k == 'a'", rate: 3 }] }, [{ k: "a", n: 1 }, { k: "a", n: 2 }, { k: "b" }, { k: "a", n: 3 }, { k: "a", n: 4 }], [{ k: "a", n: 1, sampled: 3 }, { k: "b" }, { k: "a", n: 4, sampled: 3 }]],
    ["suppress", { keyExpr: "k", allow: 1, suppressPeriodSec: "10s" }, [{ _time: 0, k: 1 }, { _time: 5, k: 1 }, { _time: 6, k: 2 }, { _time: 9, k: 1 }, { _time: 12, k: 1 }], [{ _time: 0, k: 1 }, { _time: 6, k: 2 }, { _time: 12, k: 1, suppressCount: 2 }]],
    ["aggregation", { timeWindow: "1m", groupbys: ["h"], aggregations: ["count().as(n)", "sum(b).as(total)", "dc(p).as(ports)", "avg(b)", "max(b).as(top)", "perc(50, b).as(mid)", "values(p).as(all)"] }, [{ _time: 1, h: "x", b: 10, p: 1 }, { _time: 2, h: "x", b: 20, p: 1 }, { _time: 3, h: "y", b: 1, p: 9 }, { _time: 61, h: "x", b: 5, p: 2 }], [{ _time: 0, h: "x", n: 2, total: 30, ports: 1, avg_b: 15, top: 20, mid: 10, all: ["1"] }, { _time: 0, h: "y", n: 1, total: 1, ports: 1, avg_b: 1, top: 1, mid: 1, all: ["9"] }, { _time: 60, h: "x", n: 1, total: 5, ports: 1, avg_b: 5, top: 5, mid: 5, all: ["2"] }]],
    ["mask", { rules: [{ matchRegex: "/\\d+\\.\\d+\\.\\d+\\.\\d+/g", replaceExpr: "maskip(g0)" }, { matchRegex: "/(pass=)(\\S+)/", replaceExpr: "g1 + redact(g2)" }], fields: ["t*"] }, [{ t: "10.1.2.3 to 10.4.5.6 pass=abc", u: "10.1.2.3" }], [{ t: "10.1.2.0 to 10.4.5.0 pass=***", u: "10.1.2.3" }]],
    ["lookup", { file: "case:devices", matchMode: "exact", inFields: [{ eventField: "src", lookupField: "ip" }], outFields: [{ lookupField: "name", eventField: "who" }] }, [{ src: "10.0.0.5" }, { src: "1.1.1.1" }], [{ src: "10.0.0.5", who: "laptop" }, { src: "1.1.1.1" }]],
    ["lookup", { file: "own", table: "net,zone\n10.0.0.0/8,inside\n10.9.0.0/16,lab\n", matchMode: "cidr", inFields: [{ eventField: "src", lookupField: "net" }], outFields: [{ lookupField: "zone", eventField: "zone" }] }, [{ src: "10.9.1.1" }, { src: "10.1.1.1" }], [{ src: "10.9.1.1", zone: "lab" }, { src: "10.1.1.1", zone: "inside" }]],
    ["clone", { set: [{ name: "copy", value: "1" }] }, [{ a: 1 }], [{ a: 1 }, { a: 1, copy: 1 }]],
    ["chain", { processor: "p2" }, [{ a: 1 }], [{ a: 1, chained: true }]],
    ["comment", { comment: "hi" }, [{ a: 1 }], [{ a: 1 }]],
  ];
  for (const [fn, conf, before, after] of DOES) await check(`${SPECS[fn].label} does what it says${conf.type ? ` (${conf.type})` : ""}`, () => { const input = structuredClone(before), { out, r } = pass([step(fn, conf)], input); assert.equal(r.stats[0].error, ""); assert.deepEqual(out, after); assert.deepEqual(input, before, "a function changed its input"); });
  await check("every function in the list is tested, and starts with settings that work", () => {
    const tested = new Set(DOES.map((d) => d[0]).concat("dynamic_sampling"));
    for (const [k, s] of Object.entries(SPECS)) { assert.ok(tested.has(k), k); if (["chain", "unroll", "regex_filter", "rename"].includes(k)) continue; const conf = Object.fromEntries(s.fields.filter((f) => f.default !== undefined).map((f) => [f.key, f.default])); assert.equal(pass([step(k, conf)], [{ _time: 1, src: "10.0.0.5", dst: "x", len: 1, info: "i" }]).r.stats[0].error, "", k); }
  });
  await check("Dynamic Sampling thins out what is frequent and keeps what is rare", () => {
    const records = Array.from({ length: 6000 }, (_, i) => ({ _time: i / 100, k: i % 600 === 0 ? "rare" : "often" })), { out } = pass([step("dynamic_sampling", { keyGroupExpr: "k", mode: "log", samplePeriod: "10s", minEvents: 30 })], records);
    assert.equal(out.filter((e) => e.k === "rare").length, 10);
    const often = out.filter((e) => e.k === "often"), stands = often.reduce((a, e) => a + (e.sampled ?? 1), 0);
    assert.ok(often.length < 2200, String(often.length));
    assert.ok(Math.abs(stands - 5990) < 60, `the kept ones stand for ${stands} of 5990`);
  });
  await check("filters, final, disabled and broken steps", () => {
    const S = [step("eval", { add: [{ name: "one", value: "1" }] }, { filter: "k == 'a'", final: true }), step("eval", { add: [{ name: "two", value: "2" }] }), step("drop", {}, { disabled: true })];
    assert.deepEqual(pass(S, [{ k: "a" }, { k: "b" }]).out, [{ k: "a", one: 1 }, { k: "b", two: 2 }]);
    const bad = pass([step("eval", { add: [{ name: "x", value: "1 +" }] }), step("nonsense")], [{ k: 1 }]);
    assert.deepEqual(bad.out, [{ k: 1 }]);
    assert.ok(bad.r.stats[0].error && bad.r.stats[1].error);
    const circle = new Runner([step("chain", { processor: "loop" })], { ...ctx(), pipelines: [{ id: "loop", name: "loop", functions: [step("chain", { processor: "loop" })] }] });
    assert.match(circle.stats[0].error, /circle/);
  });
  await check("counts and origins add up at every step", () => {
    const { r, events } = pass([step("drop", {}, { filter: "n % 5 == 0" }), step("aggregation", { timeWindow: "", groupbys: ["n % 2"], aggregations: ["count().as(c)"] }), step("clone")], Array.from({ length: 100 }, (_, n) => ({ _time: n, n })), true);
    assert.deepEqual(r.stats.map((s) => [s.in, s.out]), [[100, 80], [80, 2], [2, 4]]);
    assert.deepEqual(r.trace.map((t) => t.length), [80, 2, 4]);
    assert.equal(new Set(events.flatMap((e) => e.src)).size, 80);
    assert.equal(events[0].f.c, events[0].src.length);
  });
  await check("output lines are valid and CSV cannot carry a formula", () => {
    const e: Ev = { id: 1, src: [], f: { _time: 1772434234.5, a: 'x,"y"', b: "=1+1" } }, o = (type: any) => ({ id: "o", name: "o", type });
    assert.deepEqual(parseCsv(line(o("csv"), e, ["a", "b"], "k"))[0], ['x,"y"', "'=1+1"]);
    assert.deepEqual(JSON.parse(line(o("splunk"), e, [], "zeek:conn")), { time: 1772434234.5, source: "wiretrail", sourcetype: "wiretrail:zeek_conn", event: { a: 'x,"y"', b: "=1+1" } });
    assert.equal(JSON.parse(line(o("elastic"), e, [], "k").split("\n")[1])["@timestamp"], "2026-03-02T06:50:34.500Z");
  });
}
