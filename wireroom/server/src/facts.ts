// The facts: one row per packet in DuckDB, plus the tables computed from them.
// Everything in here can be deleted and rebuilt from the evidence.
// SPDX-License-Identifier: GPL-2.0-or-later
import { DuckDBInstance, type DuckDBConnection } from "@duckdb/node-api";
import fs from "node:fs";
import path from "node:path";
import { CORES } from "./config.ts";
import { FIELDS, SEP } from "./fields.ts";

export const quote = (s: string) => `'${s.replace(/'/g, "''")}'`;
const S = quote(SEP);

/** Packet ids: the item's number in the upper half, the original packet number in the lower. */
export const packetId = (item: number, num: number) => item * 4294967296 + num;
export const fromId = (id: number) => ({ item: Math.floor(id / 4294967296), num: id % 4294967296 });

const TYPE: Record<string, string> = { text: "VARCHAR", ip: "VARCHAR", mac: "VARCHAR", num: "INTEGER" };
const first = (c: string) => `CASE WHEN contains(${c}, ${S}) THEN split_part(${c}, ${S}, 1) ELSE ${c} END`;

export class Facts {
  private constructor(private instance: DuckDBInstance, private pool: DuckDBConnection[], readonly file: string) {}

  static async open(file: string) {
    fs.mkdirSync(path.dirname(file), { recursive: true });
    const instance = await DuckDBInstance.create(file, { threads: String(CORES), memory_limit: "8GB", enable_external_access: "true" });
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
    const columns = FIELDS.map((f) => `${f.column} ${TYPE[f.type]}`).join(", ");
    await this.run(`CREATE TABLE IF NOT EXISTS packets (id BIGINT, item INTEGER, num INTEGER, ts BIGINT, len INTEGER, caplen INTEGER, part SMALLINT, seq INTEGER, off BIGINT,
      flag TINYINT, decoded BOOLEAN, conv INTEGER, src VARCHAR, dst VARCHAR, sport INTEGER, dport INTEGER, ckey BIGINT, ${columns})`);
    // Values beyond the first, for the few packets where one field appears more than once.
    await this.run(`CREATE TABLE IF NOT EXISTS more (id BIGINT, field VARCHAR, value VARCHAR)`);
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
      f.type === "num" ? `${numeric(`r.${f.column}`)} AS ${f.column}`
        : f.type === "text" ? `r.${f.column}` : `${first(`r.${f.column}`)} AS ${f.column}`).join(", ");
    const a = (v: string) => `COALESCE(${first(`r.ip_${v}`)}, ${first(`r.ipv6_${v}`)}, ${v === "src" ? first("r.arp_src_proto_ipv4") : first("r.arp_dst_proto_ipv4")}, ${first(`r.eth_${v}`)})`;
    const port = (v: string) => `COALESCE(${numeric(`r.tcp_${v}`)}, ${numeric(`r.udp_${v}`)})`;
    await this.run(`INSERT INTO packets SELECT ${item}::BIGINT*4294967296 + i.num, ${item}, i.num, i.ts, i.len, i.caplen, i.part, i.seq, i.off, i.flag, r.seq IS NOT NULL, NULL,
      ${a("src")}, ${a("dst")}, ${port("srcport")}, ${port("dstport")},
      CASE WHEN r.tcp_stream IS NOT NULL THEN ${item}::BIGINT*10000000000000 + i.part*10000000000 + ${numeric("r.tcp_stream")}::BIGINT*2
           WHEN r.udp_stream IS NOT NULL THEN ${item}::BIGINT*10000000000000 + i.part*10000000000 + ${numeric("r.udp_stream")}::BIGINT*2+1
           ELSE -1 - (hash(${item}, least(${a("src")},${a("dst")}), greatest(${a("src")},${a("dst")}), r.col_protocol) >> 2)::BIGINT END,
      ${select} FROM ${idx} i LEFT JOIN ${raw} r ON r.part=i.part AND r.seq=i.seq`);
    for (const f of FIELDS) {
      await this.run(`INSERT INTO more SELECT ${item}::BIGINT*4294967296 + i.num, '${f.field}', unnest(string_split(r.${f.column}, ${S}))
        FROM (SELECT part, seq, ${f.column} FROM ${raw} WHERE contains(${f.column}, ${S})) r JOIN ${idx} i ON r.part=i.part AND r.seq=i.seq`);
    }
    await this.run(`DROP TABLE ${raw}`);
    await this.run(`DROP TABLE ${idx}`);
  }

  /** Puts all packets in time order and gives every conversation a number of its own. */
  async finish() {
    await this.run(`CREATE OR REPLACE TABLE ck AS SELECT ckey, row_number() OVER (ORDER BY min(ts), min(id))::INTEGER AS c FROM packets GROUP BY ckey`);
    await this.run(`CREATE OR REPLACE TABLE packets2 AS SELECT p.* REPLACE (ck.c AS conv) FROM packets p JOIN ck USING (ckey) ORDER BY p.ts, p.id`);
    await this.run(`DROP TABLE ck`);
    await this.run(`DROP TABLE packets`);
    await this.run(`ALTER TABLE packets2 RENAME TO packets`);
    await this.run(`CHECKPOINT`);
  }
}

/** Decoder numbers come as 12, 0x0018, True or False. */
function numeric(c: string) {
  const v = first(c);
  return `CASE WHEN ${c} IS NULL THEN NULL WHEN starts_with(${c}, '0x') THEN TRY_CAST(${v} AS INTEGER) WHEN ${v}='True' THEN 1 WHEN ${v}='False' THEN 0 ELSE TRY_CAST(${v} AS INTEGER) END`;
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
