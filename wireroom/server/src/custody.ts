// The custody log. Each entry contains the hash of the one before it, so a later change shows.
// Tamper-evident, not tamper-proof: someone who controls the PC could rewrite all of it.
// SPDX-License-Identifier: GPL-2.0-or-later
import crypto from "node:crypto";
import fs from "node:fs";

export interface CustodyEntry { seq: number; time: string; role: string; action: string; item: string; detail: Record<string, unknown>; prev: string; hash: string }

const digest = (e: Omit<CustodyEntry, "hash">) =>
  crypto.createHash("sha256").update(JSON.stringify([e.seq, e.time, e.role, e.action, e.item, e.detail, e.prev])).digest("hex");
export const GENESIS = "0".repeat(64);

export class CustodyLog {
  private last: { seq: number; hash: string };
  /** `head` is a second copy of the last entry's number and hash, kept outside the log to catch a shortened one. */
  /** Who is at the screen, if they gave a name. There are no logins in this demonstration. */
  person = "";
  constructor(readonly file: string, private head: { get(): { seq: number; hash: string } | null; set(v: { seq: number; hash: string }): void }) {
    this.last = head.get() ?? { seq: 0, hash: GENESIS };
  }

  add(role: string, action: string, item = "", detail: Record<string, unknown> = {}): CustodyEntry {
    const body = { seq: this.last.seq + 1, time: new Date().toISOString(), role, action, item, detail: JSON.parse(JSON.stringify(this.person && role !== "system" ? { ...detail, person: this.person } : detail)), prev: this.last.hash };
    const entry = { ...body, hash: digest(body) };
    const fd = fs.openSync(this.file, "a");
    try { fs.writeSync(fd, JSON.stringify(entry) + "\n"); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
    this.last = { seq: entry.seq, hash: entry.hash };
    this.head.set(this.last);
    return entry;
  }

  read(): CustodyEntry[] {
    if (!fs.existsSync(this.file)) return [];
    return fs.readFileSync(this.file, "utf8").split("\n").filter(Boolean).map((l) => { try { return JSON.parse(l); } catch { return { seq: -1, action: "unreadable entry", hash: "", prev: "" } as CustodyEntry; } });
  }

  /** Recomputes the whole chain. */
  verify(): { ok: boolean; entries: number; problem: string; badEntry: number } {
    let prev = GENESIS, seq = 0;
    const entries = this.read();
    for (const e of entries) {
      seq++;
      const bad = (problem: string) => ({ ok: false, entries: entries.length, problem, badEntry: seq });
      if (e.seq !== seq) return bad(`Entry ${seq} is missing, moved or unreadable.`);
      if (e.prev !== prev) return bad(`Entry ${seq} does not follow from entry ${seq - 1}.`);
      if (digest(e) !== e.hash) return bad(`Entry ${seq} was changed after it was written.`);
      prev = e.hash;
    }
    const head = this.head.get();
    if (head && (head.seq !== seq || head.hash !== prev)) return { ok: false, entries: entries.length, problem: `The log should end at entry ${head.seq}, but it ends at entry ${seq}.`, badEntry: seq };
    return { ok: true, entries: entries.length, problem: "", badEntry: 0 };
  }
}
