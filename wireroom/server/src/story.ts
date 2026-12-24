// "What happened": the few events that matter, in time order, in plain words, each with its proof.
// Built only from alerts, files, calls and device matches. Low-ranked alerts never appear here.
// SPDX-License-Identifier: GPL-2.0-or-later
import { hostNames, type Proof } from "./analysis.ts";
import type { Case } from "./case.ts";
import { clock, mb, type Alert, type Found } from "./detect.ts";

export interface StoryEvent {
  id: string; time: string; end: string; title: string; text: string; severity: "serious" | "notable"; items: string[]; alerts: string[]; proofs: { label: string; item: string; proof: Proof }[]; match?: string; call?: string; files: string[];
}

export async function tellStory(c: Case, found: Found & { alerts: Alert[] }): Promise<StoryEvent[]> {
  const name = await hostNames(c), out: StoryEvent[] = [];
  const used = new Set<string>();
  const alerts = found.alerts.filter((a) => a.severity !== "low").sort((a, b) => (BigInt(a.start) < BigInt(b.start) ? -1 : 1));
  const within = (a: string, b: string, seconds: number) => { const d = BigInt(b) - BigInt(a); return d >= 0n && d <= BigInt(seconds) * 1_000_000_000n; };
  const event = (id: string, list: Alert[], title: string, text: string, more: Partial<StoryEvent> = {}) => {
    for (const a of list) used.add(a.id);
    out.push({ id, time: list[0].start, end: list[list.length - 1].end, title, text, severity: list.some((a) => a.severity === "serious") ? "serious" : "notable", items: [...new Set(list.map((a) => a.item))], alerts: list.map((a) => a.id),
      proofs: list.map((a) => ({ label: a.title, item: a.item, proof: a.proof })), files: [], ...more });
  };
  const say = (item: string, ip: string) => name(c.names.item(item)!, ip);
  const sameFile = found.alerts.find((a) => a.detector === "samefile" && a.severity === "serious");
  const copies = new Set<string>(sameFile?.data.transfers ?? []);

  // A device that turns up in a second capture.
  for (const m of found.matches.filter((x) => x.confidence === "high" && x.a.mac && x.b.mac && x.a.mac !== x.b.mac)) {
    const first = await c.facts.one<{ t: string; n: number }>(`SELECT min(ts)::VARCHAR t, min(num) n FROM packets WHERE item=${c.names.item(m.b.item)} AND src='${m.b.ip}'`);
    const proof = m.for.flatMap((s) => s.proofs.map((p) => ({ s, p })));
    const { prove } = await import("./analysis.ts");
    const proofs = [];
    for (const { s, p } of proof.slice(0, 8)) proofs.push({ label: `${s.kind}, item ${p.item}`, item: p.item, proof: await prove(c, p.filter) });
    out.push({ id: `match-${m.id}`, time: first.t, end: first.t, severity: "serious", title: `${m.a.name || m.a.ip} turns up in a second capture`, items: [m.a.item, m.b.item], alerts: [], files: [], match: m.id, proofs,
      text: `A device in item ${m.b.item} is very likely the same one as ${m.a.name || m.a.ip} in item ${m.a.item}, although its hardware address is different (${m.b.mac} instead of ${m.a.mac}). What gives it away: ${m.for.slice(0, 4).map((s) => s.kind.replace(/^[A-Z](?=[a-z])/, (x) => x.toLowerCase())).join(", ")}. Confidence: ${m.confidence}.` });
  }

  for (const a of alerts) {
    if (used.has(a.id) || a.detector === "samefile") continue;
    const near = (test: (b: Alert) => boolean, seconds: number) => alerts.filter((b) => !used.has(b.id) && b.id !== a.id && b.item === a.item && b.who === a.who && within(a.start, b.start, seconds) && test(b));
    if (a.detector === "scan") {
      const login = near((b) => b.detector === "password", 3600 * 2)[0];
      const taken = login ? found.files.filter((f) => f.item === a.item && f.to === a.who && f.from === login.data.host && within(login.start, f.ts, 3600)) : [];
      const big = taken.sort((x, y) => y.size - x.size)[0];
      event(`story-${a.id}`, login ? [a, login] : [a], login ? `${a.whoName} searches the network and logs in to a file server` : a.title,
        `${a.sentence}${login ? ` At ${clock(login.start).slice(11)} it logged in to ${login.data.host} as ${login.data.user}, with a password anyone could read.` : ""}${big ? ` It then copied ${big.name} (${mb(big.size)}).` : ""}`, { files: taken.map((f) => f.id) });
      if (big) { const { prove } = await import("./analysis.ts"); out[out.length - 1].proofs.push({ label: `Copy of ${big.name}`, item: big.item, proof: await prove(c, big.filter) }); }
      continue;
    }
    if (a.detector === "upload" || a.detector === "dns") {
      const other = near((b) => (a.detector === "upload" ? b.detector === "dns" : b.detector === "upload"), 3600)[0];
      const up = a.detector === "upload" ? a : other, dns = a.detector === "dns" ? a : other;
      // The same bytes seen leaving through a web form are told once, with the login before it.
      if (up) {
        const form = alerts.find((b) => b.detector === "formfile" && b.item === up.item && b.who === up.who && b.other === up.other);
        if (form) {
          const login = alerts.find((b) => b.detector === "password" && b.item === up.item && b.who === up.who && Math.abs(Number(BigInt(b.start) - BigInt(form.start))) < 3600e9);
          const f = found.files.find((x) => x.id === form.data.file)!;
          event(`story-${up.id}`, [login, up, form].filter((x) => x !== undefined), `${up.whoName} sends ${f.name} through ${f.host}`,
            `${login ? `Someone at ${up.whoName} logged in to ${login.data.host} as ${login.data.user}. ` : ""}The file ${f.name} (${mb(f.size)}) then went out through ${f.host}.${copies.has(f.id) ? ` Its hash is the same as that of the file seen earlier in this case.` : ""}`, { files: [f.id] });
          continue;
        }
        const recovered = found.files.filter((f) => f.item === up.item && f.from === up.who && f.to === up.other);
        const passed = recovered.find((f) => found.files.some((g) => g.sha256 === f.sha256 && g.item === f.item && g.to === f.from && BigInt(g.ts) < BigInt(f.ts)));
        if (passed) {
          const g = found.files.find((x) => x.sha256 === passed.sha256 && x.item === passed.item && x.to === passed.from)!;
          event(`story-${up.id}`, [up], `${up.whoName} passes the file on to ${up.otherName}`, `The server ${up.whoName} had received ${passed.name} (${mb(passed.size)}) from ${say(g.item, g.from)} at ${clock(g.ts).slice(11)}. At ${clock(up.start).slice(11)} it sent the same file, byte for byte, to ${up.otherName}.${passed.via === "http" ? " The keys delivered with this item made the file readable." : ""}`, { files: [g.id, passed.id] });
          const { prove } = await import("./analysis.ts");
          out[out.length - 1].proofs.unshift({ label: `Receives ${g.name}`, item: g.item, proof: await prove(c, g.filter) });
          continue;
        }
      }
      const list = [up, dns].filter((x) => x !== undefined).sort((x, y) => (BigInt(x.start) < BigInt(y.start) ? -1 : 1));
      event(`story-${(up ?? dns)!.id}`, list, up ? up.title : dns!.title, `${up?.sentence ?? ""}${up && dns ? ` Around the same time it sent data out hidden in ${dns.data.names} DNS lookups under ${dns.data.zone}.` : ""}${!up ? dns!.sentence : ""}`);
      if (up) out[out.length - 1].time = up.start;
      continue;
    }
    if (a.detector === "formfile" || a.detector === "password") {
      // Told together with the upload or the scan if there is one; otherwise on its own.
      const partner = alerts.some((b) => (b.detector === "upload" || b.detector === "scan") && b.item === a.item && b.who === a.who && Math.abs(Number(BigInt(b.start) - BigInt(a.start))) < 2 * 3600e9);
      if (partner && !used.has(a.id)) continue;
    }
    // A check-in that goes on in another capture belongs to the device match.
    if (a.detector === "checkin" && found.matches.some((m) => m.confidence === "high" && m.b.item === a.item && m.b.ip === a.who)) {
      const e = out.find((x) => x.match && x.items.includes(a.item));
      if (e) { used.add(a.id); e.alerts.push(a.id); e.proofs.push({ label: a.title, item: a.item, proof: a.proof }); e.text += ` It keeps checking in with ${a.otherName} from there.`; continue; }
    }
    event(`story-${a.id}`, [a], a.title, a.sentence, { call: a.data.call, files: a.data.file ? [a.data.file] : [] });
  }
  return out.sort((x, y) => (BigInt(x.time) < BigInt(y.time) ? -1 : 1));
}
