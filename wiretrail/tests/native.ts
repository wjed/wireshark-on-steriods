// The parts of Wireshark's own window that Wiretrail rebuilds: each number is compared with tshark's.
// SPDX-License-Identifier: GPL-2.0-or-later
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import type { Case } from "../server/src/case.ts";
import { engineEnv, tool } from "../server/src/config.ts";
import { decodeSettings } from "../server/src/engine.ts";
import { refsFor, writeMixed } from "../server/src/slices.ts";
import { coloringRules, statistics } from "../server/src/stats.ts";
import { findPacket, packetList, positionOf } from "../server/src/views.ts";
import { check } from "./check.ts";

export async function nativeTests(c: Case, letters: string[]) {
  const total = async (f: string) => (await packetList(c, f, 0, 1)).total;
  for (const letter of letters) {
    const item = c.item(letter), only = `wr.item == "${letter}"`, whole = path.join(c.dir, "derived", `whole-${letter}.pcapng`);
    writeMixed(c, (await refsFor(c, `item=${item.id}`, 1e9)).sort((a, b) => a.num - b.num), whole);
    const run = (...args: string[]) => { const r = spawnSync(tool("tshark"), [...decodeSettings().options, "-r", whole, ...args], { env: engineEnv(), encoding: "utf8", maxBuffer: 1 << 29, windowsHide: true }); assert.equal(r.status, 0, r.stderr.slice(0, 300)); return r.stdout.split(/\r?\n/); };
    const stats = (...z: string[]) => run("-q", ...z.flatMap((x) => ["-z", x]));

    await check(`item ${letter}: every packet has the coloring rule Wireshark gives it`, async () => {
      const ours = await c.facts.rows<{ rule: string | null; expert: string | null }>(`SELECT color_rule rule, expert FROM packets WHERE item=${item.id} ORDER BY num`), theirs = run("-T", "fields", "-e", "frame.coloring_rule.name").slice(0, ours.length);
      const wrong = ours.findIndex((r, i) => (r.rule ?? "") !== theirs[i]);
      assert.equal(wrong, -1, `packet ${wrong + 1}: ${ours[wrong]?.rule} against ${theirs[wrong]}`);
      const names = new Set(coloringRules().map((r) => r.name));
      for (const r of ours) if (r.rule) assert.ok(names.has(r.rule), r.rule);
    });
    await check(`item ${letter}: protocol hierarchy equals tshark's`, async () => {
      // tshark lists a repeated protocol as its own child, and marks cut packets as a protocol. Wiretrail does neither.
      const path: string[] = [], sums = new Map<string, [number, number]>();
      for (const l of stats("io,phs")) {
        const m = /^(\s*)(\S+)\s+frames:(\d+) bytes:(\d+)/.exec(l);
        if (!m) continue;
        path.length = m[1].length / 2;
        path.push(m[2]);
        if (m[2] === "_ws.short" || m[2] === path[path.length - 2]) continue;
        const key = path.filter((x, i) => x !== path[i - 1]).slice(1).join("/"), v = sums.get(key) ?? [0, 0];
        sums.set(key, [v[0] + +m[3], v[1] + +m[4]]);
      }
      sums.delete("");
      const theirs = [...sums].map(([k, v]) => `${k} ${v.join(" ")}`).sort();
      const ours = (await statistics(c, "hierarchy", only, {})).rows.filter((r: any) => r.depth).map((r: any) => `${r.id.replace(/^\/frame\//, "")} ${r.n} ${r.bytes}`).sort();
      assert.deepEqual([ours.filter((x: string) => !theirs.includes(x)), theirs.filter((x) => !ours.includes(x))], [[], []], `only here: ${ours.filter((x: string) => !theirs.includes(x)).join(" | ")}; only tshark: ${theirs.filter((x) => !ours.includes(x)).join(" | ")}`);
    });
    for (const kind of ["eth", "ip", "ipv6", "tcp", "udp"]) {
      await check(`item ${letter}: ${kind} conversations equal tshark's`, async () => {
        const theirs = stats(`conv,${kind}`).flatMap((l) => { const m = /^(\S+)\s+<->\s+(\S+)\s+(\d+) .*?\s(\d+) .*?\s(\d+) [\d.]*/.exec(l); return m ? [`${[m[1], m[2]].sort().join(" ")} ${m[5]}`] : []; }).sort();
        const r = await statistics(c, "conversations", only, { kind }), p = (a: string, port: number | null) => (port === null || port === undefined ? a : `${a}:${port}`);
        assert.equal(r.total, r.counts.find((x: any) => x.kind === kind).n);
        if (r.total > r.rows.length) return;
        assert.deepEqual(r.rows.map((x: any) => `${[p(x.a, x.ap), p(x.b, x.bp)].sort().join(" ")} ${x.n}`).sort(), theirs);
        for (const x of r.rows.slice(0, 4)) assert.equal(await total(x.filter), x.n, x.filter);
      });
      await check(`item ${letter}: ${kind} endpoints equal tshark's`, async () => {
        const theirs = stats(`endpoints,${kind}`).flatMap((l) => { const m = (kind === "tcp" || kind === "udp" ? /^(\S+)\s+(\d+)\s+(\d+) / : /^(\S+)()\s+(\d+) /).exec(l); return m && /[.:]/.test(m[1]) && !/^(Filter|=)/.test(m[1]) ? [`${m[1]}|${m[2]}|${m[3]}`] : []; }).sort();
        const r = await statistics(c, "endpoints", only, { kind });
        assert.equal(r.total, r.counts.find((x: any) => x.kind === kind).n);
        if (r.total > r.rows.length) return;
        assert.deepEqual(r.rows.map((x: any) => `${x.a}|${x.ap ?? ""}|${x.n}`).sort(), theirs);
        for (const x of r.rows.slice(0, 4)) assert.equal(await total(x.filter), x.n, x.filter);
      });
    }
    await check(`item ${letter}: expert information equals tshark's`, async () => {
      let level = ""; const theirs: string[] = [];
      for (const l of stats("expert")) { const h = /^(Errors|Warns|Notes|Chats) \(/.exec(l); if (h) level = { Errors: "Error", Warns: "Warning", Notes: "Note", Chats: "Chat" }[h[1]]!; const m = /^\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+?)\s*$/.exec(l); if (m) theirs.push(`${level} ${m[2]} ${m[4]} ${m[1]}`); }
      const sums = new Map<string, number>(), cut = (list: string[]) => { sums.clear(); for (const x of list) { const m = /^(.*) (\d+)$/.exec(x)!; sums.set(m[1], (sums.get(m[1]) ?? 0) + +m[2]); } return [...sums].map((x) => x.join(" ")).sort(); };
      const r = await statistics(c, "expert", only, {});
      assert.deepEqual(cut(r.rows.map((x: any) => `${x.level} ${x.group} ${x.m} ${x.n}`)), cut(theirs));
      for (const x of r.rows.slice(0, 5)) assert.ok((await total(x.filter)) > 0 && (await total(x.filter)) <= x.n, x.filter);
    });
    fs.rmSync(whole);
  }

  await check("every row of every statistic opens exactly the packets it counts", async () => {
    for (const what of ["hierarchy", "lengths", "dns", "http"]) for (const f of ["", "tcp"]) for (const r of (await statistics(c, what, f, {})).rows.slice(0, 30)) if (/^[\w.-]+$|\s/.test(r.name)) { const n = await total(r.filter); if (what === "hierarchy" && (r.depth > 4 || /^(data|_ws|[\w-]*-text)/.test(r.name))) assert.ok(n >= r.n, `${what} ${r.name}`); else assert.ok(what === "hierarchy" ? n >= r.n : n === r.n, `${what} ${r.name}: ${n} against ${r.n} (${r.filter})`); }
  });
  await check("sorting by any column keeps every packet, in order, on every page", async () => {
    for (const by of ["src", "dst", "proto", "len", "info", "no", "tcp.stream", "ip.id"]) for (const down of [false, true]) {
      const f = "dns || tcp.flags.syn == 1", sort = { by, down }, a = await packetList(c, f, 0, 300, undefined, sort, ["ip.ttl"]), b = await packetList(c, f, 299, 300, undefined, sort, ["ip.ttl"]), key = (r: any) => `${r.item}-${r.num}`;
      assert.equal(key(a.rows[299]), key(b.rows[0]), by);
      if (by === "len") assert.ok(a.rows.every((r: any, i: number) => !i || (down ? a.rows[i - 1].len >= r.len : a.rows[i - 1].len <= r.len)));
      assert.equal((await positionOf(c, f, a.rows[120].item, a.rows[120].num, sort)).index, 120, by);
    }
  });
  await check("find goes to the next and the previous match, and around the end", async () => {
    const sort = { by: "time", down: false }, all = (await packetList(c, "", 0, 1000)).rows, hits = all.flatMap((r: any, i: number) => (r.proto === "DNS" ? [i] : [])), at = all[hits[1]] as any;
    const f = (back: boolean, s = sort) => findPacket(c, "", "filter", `wr.proto == "DNS"`, `${at.item}-${at.num}`, back, s);
    assert.equal((await f(false)).index, hits[2]);
    assert.equal((await f(true)).index, hits[0]);
    const len = { by: "len", down: true }, pos = (await positionOf(c, "", at.item, at.num, len)).index, next = await f(false, len), prev = await f(true, len);
    assert.ok(next.index > pos || (next as any).around); assert.ok(prev.index < pos || (prev as any).around);
    assert.ok((await findPacket(c, "", "bytes", "GET /", "", false, sort)).index >= 0);
    assert.equal((await findPacket(c, "", "text", "no such words anywhere", "", false, sort)).index, -1);
  });
  await check("a field the database does not keep can still be a column", async () => {
    const r = await packetList(c, "tcp", 0, 50, undefined, undefined, ["ip.id", "tcp.options.mss_val"]);
    assert.ok(r.rows.every((x: any) => /^0x/.test(x.x[0]) || x.x[0] === ""));
    await assert.rejects(packetList(c, "", 0, 1, undefined, undefined, ["no.such.field"]));
  });
}
