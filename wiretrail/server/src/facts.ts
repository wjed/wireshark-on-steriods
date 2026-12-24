// The facts: one row per packet in DuckDB, plus the tables computed from them.
// Everything in here can be deleted and rebuilt from the evidence.
// SPDX-License-Identifier: GPL-2.0-or-later
import { DuckDBInstance, type DuckDBConnection } from "@duckdb/node-api";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { CORES } from "./config.ts";
import { FIELDS, SEP } from "./fields.ts";

export const quote = (s: string) => `'${s.replace(/'/g, "''")}'`;
const S = quote(SEP);

/** Packet ids: the item's number in the upper half, the original packet number in the lower. */
export const packetId = (item: number, num: number) => item * 4294967296 + num;
export const fromId = (id: number) => ({ item: Math.floor(id / 4294967296), num: id % 4294967296 });

const TYPE: Record<string, string> = { text: "VARCHAR", ip: "VARCHAR", mac: "VARCHAR", num: "INTEGER", big: "BIGINT", real: "DOUBLE", flag: "BOOLEAN" };
const first = (c: string) => `CASE WHEN contains(${c}, ${S}) THEN split_part(${c}, ${S}, 1) ELSE ${c} END`;

/** Where the decoder's text mentions another packet by its number inside the part. */
export const LOCAL_REF = "([Rr]eassembled in #?|\\((?:request|reply|Call|Reply) [Ii]n |Dup ACK |Retrans |\\[req: #|Original Packet |\\[response to )(\\d+)";

/** The same in the notes of the expert. */
export const EXPERT_REF = "(in frame |\\(id=)(\\d+)";

export class Facts {
  /** True when the stored facts came from an older version and have to be worked out again. */
  outdated = false;
  zeekOutdated = false;
  private constructor(private instance: DuckDBInstance, private pool: DuckDBConnection[], readonly file: string) {}

  static async open(file: string) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const instance = await DuckDBInstance.create(file, { threads: String(CORES), memory_limit: `${Math.max(2, Math.min(8, Math.floor((os.totalmem() / 1e9) * 0.4)))}GB`, enable_external_access: "true" });
    const facts = new Facts(instance, [await instance.connect()], file);
    await facts.run(`SET preserve_insertion_order=false`);
    await facts.schema();
    return facts;
  }

  close() { for (const c of this.pool) c.closeSync(); this.instance.closeSync(); }

  /** Queries run on their own connections so that a long one does not hold up a click. */
  private async connection<T>(work: (c: DuckDBConnection) => Promise<T>): Promise<T> {
    const c = this.pool.pop() ?? (await this.instance.connect());
    try { return await work(c); } finally { if (this.pool.length < 8) this.pool.push(c); else c.closeSync(); }
  }

  async run(sql: string) { await this.connection((c) => c.run(sql)); }

  async rows<T = Record<string, any>>(sql: string): Promise<T[]> {
    return this.connection(async (c) => {
      const reader = await c.runAndReadAll(sql).catch((e) => { throw new Error(`${e.message}\n  in: ${sql.slice(0, 600)}`); });
      const names = reader.deduplicatedColumnNames();
      const columns = reader.getColumns() as unknown[][];
      const count = columns[0]?.length ?? 0;
      const out: any[] = new Array(count);
      for (let r = 0; r < count; r++) {
        const row: any = {};
        for (let k = 0; k < names.length; k++) row[names[k]] = plain(columns[k][r]);
        out[r] = row;
      }
      return out;
    });
  }
  async one<T = Record<string, any>>(sql: string): Promise<T> { return (await this.rows<T>(sql))[0]; }
  async numbers(sql: string): Promise<number[]> {
    return this.connection(async (c) => {
      const reader = await c.runAndReadAll(sql);
      return ((reader.getColumns()[0] ?? []) as (number | bigint)[]).map(Number);
    });
  }

  private async schema() {
    const have = (await this.rows<{ column_name: string }>(`SELECT column_name FROM information_schema.columns WHERE table_name='packets'`)).map((r) => r.column_name);
    if (have.length && FIELDS.some((f) => !have.includes(f.column))) {
      this.outdated = true;
      for (const t of ["packets", "more"]) await this.run(`DROP TABLE IF EXISTS ${t}`);
    }
    const columns = FIELDS.map((f) => `${f.column} ${TYPE[f.type]}`).join(", ");
    await this.run(`CREATE TABLE IF NOT EXISTS packets (id BIGINT, item INTEGER, num INTEGER, ts BIGINT, len INTEGER, caplen INTEGER, part SMALLINT, seq INTEGER, off BIGINT,
      flag TINYINT, decoded BOOLEAN, conv INTEGER, src VARCHAR, dst VARCHAR, sport INTEGER, dport INTEGER, ${columns})`);
    // Values beyond the first, for the few packets where one field appears more than once.
    await this.run(`CREATE TABLE IF NOT EXISTS more (id BIGINT, field VARCHAR, value VARCHAR)`);
    // What Zeek and the pipeline make out of the packets.
    // w0 and w1: first and last packet of the connection a line belongs to. One conversation can hold several of Zeek's.
    const zeek = (await this.rows<{ column_name: string }>(`SELECT column_name FROM information_schema.columns WHERE table_name='zeek'`)).map((r) => r.column_name);
    if (zeek.length && !zeek.includes("w1")) { this.zeekOutdated = true; await this.run(`DROP TABLE zeek`); }
    await this.run(`CREATE TABLE IF NOT EXISTS zeek (id BIGINT, item INTEGER, part SMALLINT, log VARCHAR, ts BIGINT, uid VARCHAR, conv INTEGER, num INTEGER, w0 BIGINT, w1 BIGINT, json VARCHAR)`);
    await this.run(`CREATE TABLE IF NOT EXISTS flow_out (run VARCHAR, kind VARCHAR, n INTEGER, route VARCHAR, output VARCHAR, json VARCHAR)`);
    await this.run(`CREATE TABLE IF NOT EXISTS flow_ref (run VARCHAR, n INTEGER, src BIGINT)`);
    // The same packet in several captures: a fingerprint for each packet, and who else recorded it, how much later.
    await this.run(`CREATE TABLE IF NOT EXISTS prints (id BIGINT, item INTEGER, fp UBIGINT, kind TINYINT, ts BIGINT, stamp VARCHAR)`);
    await this.run(`CREATE TABLE IF NOT EXISTS sight (id BIGINT, item INTEGER, oid BIGINT, other INTEGER, dt BIGINT)`);
    // The analysis fills this one. It has to exist before, because lists show host names.
    await this.run(`CREATE TABLE IF NOT EXISTS hosts (item INTEGER, ip VARCHAR, mac VARCHAR, local BOOLEAN, name VARCHAR)`);
  }

  async dropItem(item: number) {
    await this.run(`DELETE FROM packets WHERE item=${item}`);
    await this.run(`DELETE FROM more WHERE (id >> 32)=${item}`);
  }

  /** Loads the decoded rows of one item. Packets the engine could not decode keep their row, marked. */
  async loadItem(item: number, indexFile: string, tsv: string[]) {
    await this.dropItem(item);
    const p = (s: string) => quote(s.replace(/\\/g, "/"));
    const cols = ["seq", ...FIELDS.map((f) => f.column)].map((c) => `'${c}':'VARCHAR'`).join(",");
    const raw = `raw_${item}`, idx = `idx_${item}`;
    await this.run(`CREATE OR REPLACE TABLE ${idx} AS SELECT * FROM read_csv(${p(indexFile)}, header=false, auto_detect=false, delim=',',
      columns={'num':'INTEGER','part':'SMALLINT','seq':'INTEGER','off':'BIGINT','caplen':'INTEGER','len':'INTEGER','ts':'BIGINT','flag':'TINYINT'})`);
    const files = tsv.filter((f) => fs.existsSync(f) && fs.statSync(f).size > 0);
    if (files.length) {
      await this.run(`CREATE OR REPLACE TABLE ${raw} AS SELECT * REPLACE (TRY_CAST(seq AS INTEGER) AS seq), CAST(regexp_extract(filename, 'part-(\\d+)', 1) AS SMALLINT) AS part
        FROM read_csv([${files.map(p).join(",")}], header=false, auto_detect=false, delim='\t', quote='', escape='', columns={${cols}}, nullstr='', filename=true,
        ignore_errors=true, max_line_size=33554432, strict_mode=false)`);
    } else {
      await this.run(`CREATE OR REPLACE TABLE ${raw} (seq INTEGER, ${FIELDS.map((f) => `${f.column} VARCHAR`).join(", ")}, part SMALLINT)`);
    }
    const select = FIELDS.map((f) =>
      f.field === "tcp.stream" || f.field === "udp.stream" ? `CASE WHEN r.${f.column} IS NOT NULL THEN ck.s END AS ${f.column}` : f.type === "num" || f.type === "big" ? `${numeric(`r.${f.column}`, TYPE[f.type])} AS ${f.column}` : f.type === "real" ? `TRY_CAST(${first(`r.${f.column}`)} AS DOUBLE) AS ${f.column}`
        : f.type === "flag" ? `(r.${f.column} IS NOT NULL) AS ${f.column}` : f.type === "text" ? `r.${f.column}` : `${first(`r.${f.column}`)} AS ${f.column}`).join(", ");
    const a = (v: string) => `COALESCE(${first(`r.ip_${v}`)}, ${first(`r.ipv6_${v}`)}, ${v === "src" ? first("r.arp_src_proto_ipv4") : first("r.arp_dst_proto_ipv4")}, ${first(`r.eth_${v}`)}, ${first(`r.col_def_${v}`)})`;
    const port = (v: string) => `COALESCE(${numeric(`r.tcp_${v}`)}, ${numeric(`r.udp_${v}`)})`;
    // Every conversation gets a number of its own, because the decoder counts from 0 in each part. The stream
    // numbers (s) are counted again over the whole item, in order of appearance, as Wireshark does on one file.
    const ckey = `CASE WHEN r.tcp_stream IS NOT NULL THEN i.part*10000000000 + ${numeric("r.tcp_stream")}::BIGINT*2
           WHEN r.udp_stream IS NOT NULL THEN i.part*10000000000 + ${numeric("r.udp_stream")}::BIGINT*2+1
           ELSE -1 - (hash(least(${a("src")},${a("dst")}), greatest(${a("src")},${a("dst")}), r.col_protocol) >> 2)::BIGINT END`;
    const base = (await this.one<{ m: number | null }>(`SELECT max(conv) m FROM packets`)).m ?? 0;
    await this.run(`CREATE OR REPLACE TABLE ck AS SELECT ckey, ${base} + (row_number() OVER (ORDER BY min(num)))::INTEGER AS c,
      (row_number() OVER (PARTITION BY ckey % 2, ckey < 0 ORDER BY min(num)) - 1)::INTEGER AS s FROM (SELECT i.num, ${ckey} AS ckey FROM ${idx} i LEFT JOIN ${raw} r ON r.part=i.part AND r.seq=i.seq) GROUP BY ckey`);
    await this.run(`INSERT INTO packets SELECT * FROM (SELECT ${item}::BIGINT*4294967296 + i.num AS id, ${item} AS item, i.num, i.ts, i.len, i.caplen, i.part, i.seq, i.off, i.flag, r.seq IS NOT NULL AS decoded, ck.c AS conv,
      ${a("src")} AS src, ${a("dst")} AS dst, ${port("srcport")} AS sport, ${port("dstport")} AS dport, ${select}
      FROM ${idx} i LEFT JOIN ${raw} r ON r.part=i.part AND r.seq=i.seq JOIN ck ON ck.ckey=(${ckey})) ORDER BY ts, id`);
    // A packet inside a tunnel belongs to several streams, and Wireshark counts all of them. Count again if there are any.
    for (const c of ["tcp_stream", "udp_stream"]) {
      if (!(await this.one<{ n: number }>(`SELECT count(*)::INTEGER n FROM ${raw} WHERE contains(${c}, ${S})`)).n) continue;
      await this.run(`CREATE OR REPLACE TABLE st AS SELECT part, v, (row_number() OVER (ORDER BY min(num*1000 + pos)) - 1)::INTEGER s FROM (SELECT i.part, i.num, unnest(string_split(r.${c}, ${S})) v, generate_subscripts(string_split(r.${c}, ${S}), 1) pos FROM ${raw} r JOIN ${idx} i ON r.part=i.part AND r.seq=i.seq WHERE r.${c} IS NOT NULL) GROUP BY 1,2`);
      await this.run(`UPDATE packets SET ${c} = m.s FROM (SELECT i.num, st.s FROM ${raw} r JOIN ${idx} i ON r.part=i.part AND r.seq=i.seq JOIN st ON st.part=r.part AND st.v=${first(`r.${c}`)} WHERE r.${c} IS NOT NULL) m WHERE packets.item=${item} AND packets.num=m.num`);
      await this.run(`INSERT INTO more SELECT ${item}::BIGINT*4294967296 + x.num, '${c.replace("_", ".")}', st.s::VARCHAR FROM (SELECT i.part, i.num, unnest(string_split(r.${c}, ${S})) v FROM ${raw} r JOIN ${idx} i ON r.part=i.part AND r.seq=i.seq WHERE contains(r.${c}, ${S})) x JOIN st USING (part, v)`);
      await this.run(`DROP TABLE st`);
    }
    await this.run(`DROP TABLE ck`);
    for (const f of FIELDS) {
      if (f.type === "flag" || f.field.endsWith(".stream") || f.field.startsWith("_ws.expert")) continue;
      await this.run(`INSERT INTO more SELECT ${item}::BIGINT*4294967296 + i.num, '${f.field}', unnest(string_split(r.${f.column}, ${S}))
        FROM (SELECT part, seq, ${f.column} FROM ${raw} WHERE contains(${f.column}, ${S})) r JOIN ${idx} i ON r.part=i.part AND r.seq=i.seq`);
    }
    // The decoder writes "(request in 321)" with the part's own count. Put the original packet number there,
    // unless the words come from the traffic itself.
    const R = quote(LOCAL_REF);
    await this.run(`UPDATE packets SET col_info = replace(col_info, m.said, m.kind || m.num) FROM (
      SELECT x.id, x.said, x.kind, t.num FROM (SELECT id, part, regexp_extract(col_info, ${R}, 0) said, regexp_extract(col_info, ${R}, 1) kind, TRY_CAST(regexp_extract(col_info, ${R}, 2) AS INTEGER) seq
        FROM packets WHERE item=${item} AND regexp_matches(col_info, ${R}) AND NOT contains(COALESCE(http_request_uri,'') || COALESCE(dns_qry_name,'') || COALESCE(ftp_request_arg,''), regexp_extract(col_info, ${R}, 0))) x
      JOIN ${idx} t ON t.part=x.part AND t.seq=x.seq) m WHERE packets.id=m.id`);
    const E = quote(EXPERT_REF);
    await this.run(`UPDATE packets SET expert = replace(expert, m.said, m.kind || m.num) FROM (
      SELECT x.id, x.said, x.kind, t.num FROM (SELECT id, part, regexp_extract(expert, ${E}, 0) said, regexp_extract(expert, ${E}, 1) kind, TRY_CAST(regexp_extract(expert, ${E}, 2) AS INTEGER) seq FROM packets WHERE item=${item} AND regexp_matches(expert, ${E})) x
      JOIN ${idx} t ON t.part=x.part AND t.seq=x.seq) m WHERE packets.id=m.id`);
    await this.run(`DROP TABLE ${raw}`);
    await this.run(`DROP TABLE ${idx}`);
  }
}

/** Decoder numbers come as 12, 0x0018, True or False. */
function numeric(c: string, type = "INTEGER") {
  const v = first(c);
  return `CASE WHEN ${c} IS NULL THEN NULL WHEN starts_with(${c}, '0x') THEN TRY_CAST(${v} AS ${type}) WHEN ${v}='True' THEN 1 WHEN ${v}='False' THEN 0 ELSE TRY_CAST(${v} AS ${type}) END`;
}

function plain(v: unknown): unknown {
  if (typeof v === "bigint") return v >= -9007199254740991n && v <= 9007199254740991n ? Number(v) : v.toString();
  if (v && typeof v === "object") {
    if ("items" in v && Array.isArray((v as any).items)) return (v as any).items.map(plain);
    if ("entries" in v) return Object.fromEntries(Object.entries((v as any).entries).map(([k, x]) => [k, plain(x)]));
    return String(v);
  }
  return v;
}
