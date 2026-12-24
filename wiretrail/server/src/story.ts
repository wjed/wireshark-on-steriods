// "What happened": the few events that matter, in time order, in plain words, each with its proof.
// Built only from alerts, files, calls and device matches. Low-ranked alerts never appear here.
// SPDX-License-Identifier: GPL-2.0-or-later
import { hostNames, prove, type Proof } from "./analysis.ts";
import type { Case } from "./case.ts";
import { clock, mb, plural, type Alert, type Found } from "./detect.ts";

export interface StoryEvent {
  id: string; time: string; end: string; title: string; text: string; severity: "serious" | "notable"; items: string[]; alerts: string[]; proofs: { label: string; item: string; proof: Proof }[]; match?: string; call?: string; files: string[]; /** What was written, if it is a chat. */ chat?: { item: string; num: number; ts: string; who: string; text: string }[];
}

export async function tellStory(c: Case, found: Found & { alerts: Alert[] }): Promise<StoryEvent[]> {
  const name = await hostNames(c), out: StoryEvent[] = [];
  const used = new Set<string>();
  const alerts = found.alerts.filter((a) => a.severity !== "low").sort((a, b) => (BigInt(a.start) < BigInt(b.start) ? -1 : 1));
  const within = (a: string, b: string, seconds: number) => { const d = BigInt(b) - BigInt(a); return d >= 0n && d <= BigInt(seconds) * 1_000_000_000n; };
  const event = (id: string, list: Alert[], title: string, text: string, more: Partial<StoryEvent> = {}) => {
    for (const a of list) used.add(a.id);
    out.push({ id, time: list[0].start, end: list[list.length - 1].end, title, text, severity: list.some((a) => a.severity === "serious") ? "serious" : "notable", items: [...new Set(list.map((a) => a.item))], alerts: list.map((a) => a.id),
      proofs: list.filter((a, i) => list.findIndex((b) => b.proof.digest === a.proof.digest) === i).map((a) => ({ label: a.title, item: a.item, proof: a.proof })), files: [], ...more });
  };
  // Until a person has decided that two devices are the same, the second one is only what it calls itself.
  const undecided = found.matches.filter((m) => m.confidence !== "low" && m.a.mac && m.b.mac);
  const calls = (item: string, ip: string, own: string) => (undecided.some((m) => m.b.item === item && m.b.ip === ip && m.b.name) ? `the device calling itself ${own}` : own);
  const upper = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
  const say = (item: string, ip: string) => name(c.names.item(item)!, ip);
  const twins = found.alerts.filter((x) => x.detector === "sameconn");
  /** An address that a shared connection showed to be another item's network. */
  const outside = (item: string, ip: string) => { const t = twins.map((x) => x.data.shared).find((s) => s.b.item === item && s.b.from === ip && !s.sameAddress); return t ? `${ip}, the outside address of the network in item ${t.a.item},` : say(item, ip); };
  const sameFile = found.alerts.find((a) => a.detector === "samefile" && a.severity === "serious");
  const copies = new Set<string>(sameFile?.data.transfers ?? []);

  const paused = (item: string, ip: string, at: string) => { const p = alerts.find((x) => x.detector === "checkin" && x.item === item && x.who === ip)?.data.pause; return p && BigInt(p.from) <= BigInt(at) && BigInt(p.to) >= BigInt(at) ? ` This falls into the ${p.length} in which the check-ins in item ${item} paused.` : ""; };

  // A login that is part of a larger finding is not told again on its own.
  const taken = alerts.filter((x) => x.detector === "account");
  for (const p of alerts.filter((x) => x.detector === "password")) if (taken.some((t) => t.item === p.item && p.data.host.split(":")[0] === t.other && [t.who, t.data.usual].includes(p.who))) used.add(p.id);

  // A device that turns up in a second capture.
  for (const m of found.matches.filter((x) => x.confidence === "high" && x.a.mac && x.b.mac && x.a.mac !== x.b.mac)) {
    const first = await c.facts.one<{ t: string; n: number }>(`SELECT min(ts)::VARCHAR t, min(num) n FROM packets WHERE item=${c.names.item(m.b.item)} AND src='${m.b.ip}'`), stay = await c.facts.one<{ a: string; b: string }>(`SELECT min(ts)::VARCHAR a, max(ts)::VARCHAR b FROM packets WHERE item=${c.names.item(m.a.item)} AND src='${m.a.ip}'`);
    const visit = Number(BigInt(stay.b) - BigInt(stay.a)) / 3600e9 < 24 ? ` In item ${m.a.item} it was there only from ${clock(stay.a)} to ${clock(stay.b).slice(11)}.` : "";
    const proof = m.for.flatMap((s) => s.proofs.map((p) => ({ s, p })));
    const proofs = [];
    for (const { s, p } of proof.slice(0, 8)) proofs.push({ label: `${s.kind}, item ${p.item}`, item: p.item, proof: await prove(c, p.filter) });
    out.push({ id: `match-${m.id}`, time: first.t, end: first.t, severity: "serious", title: `A device calling itself ${m.b.name || m.b.ip} turns up in a second capture`, items: [m.a.item, m.b.item], alerts: [], files: [], match: m.id, proofs,
      text: `A device in item ${m.b.item} is very likely the same one as ${m.a.name || m.a.ip} in item ${m.a.item}, although its hardware address is different (${m.b.mac} instead of ${m.a.mac}). What gives it away: ${m.for.slice(0, 4).map((s) => s.kind.replace(/^[A-Z](?=[a-z])/, (x) => x.toLowerCase())).join(", ")}. Confidence: ${m.confidence}.${visit}${paused(m.a.item, m.a.ip, first.t)}` });
  }

  for (const a of alerts) {
    if (used.has(a.id) || a.detector === "samefile" || a.detector === "sameconn") continue;
    const near = (test: (b: Alert) => boolean, seconds: number) => alerts.filter((b) => !used.has(b.id) && b.id !== a.id && b.item === a.item && b.who === a.who && within(a.start, b.start, seconds) && test(b));
    // Streams that stop, controllers that are switched and a borrowed account within a few minutes are one event.
    if (["silence", "control", "account"].includes(a.detector)) {
      const all = alerts.filter((b) => !used.has(b.id) && ["silence", "control", "account"].includes(b.detector) && Math.abs(Number(BigInt(b.start) - BigInt(a.start))) < 900e9), quiet = all.find((b) => b.detector === "silence"), turned = all.find((b) => b.detector === "control"), account = all.find((b) => b.detector === "account");
      if (all.length > 1) {
        const boss = turned?.data.boss || account?.who, bossName = turned?.data.boss ? turned.data.bossName : account?.data.name, parts = [quiet && `${plural(quiet.data.devices.length, "device")} ${quiet.data.devices.length === 1 ? "goes" : "go"} silent`, turned && `${plural(turned.data.outputs.length, "output")} of ${turned.otherName} ${turned.data.outputs.length === 1 ? "is" : "are"} switched`, !(quiet && turned) && account && `the account ${account.data.user} is used on two computers`].filter(Boolean).join(", ");
        event(`story-${a.id}`, all, upper(`${parts}${boss ? `. The orders come from ${bossName}` : ""}`), [quiet, turned, account].filter((x) => x !== undefined).map((x) => x.sentence).join("\n"));
        const e = out[out.length - 1]; e.time = all.map((x) => x.start).sort((x, y) => (BigInt(x) < BigInt(y) ? -1 : 1))[0];
        continue;
      }
    }
    if (a.detector === "chat") { event(`story-${a.id}`, [a], a.title, a.sentence, { chat: a.data.lines.map((l: any) => ({ item: a.item, ...l })) }); continue; }
    // A message from a web page, with the login before it and the files that went with it.
    if (["message", "formfile", "password"].includes(a.detector)) {
      const all = alerts.filter((b) => !used.has(b.id) && b.item === a.item && b.who === a.who && Math.abs(Number(BigInt(b.start) - BigInt(a.start))) < 3600e9 && (b.detector === "message" || b.detector === "formfile" || (b.detector === "password" && b.data.service === "Web form"))), letter = all.find((b) => b.detector === "message" && b.data.to), sent = all.filter((b) => b.detector === "formfile"), login = all.find((b) => b.detector === "password" && b.data.host === letter?.data.host);
      if (letter && sent.length && all.includes(a) && !alerts.some((b) => b.detector === "upload" && b.item === a.item && b.who === a.who && b.other === sent[0].other)) {
        const files = sent.map((b) => found.files.find((x) => x.id === b.data.file)!).filter(Boolean), me = calls(a.item, a.who, a.whoName);
        event(`story-${letter.id}`, [login, ...sent, letter].filter((x) => x !== undefined), upper(`${me} sends ${files.map((x) => x.name).join(", ")} and a message to ${letter.data.to}`), `${login ? `Someone at ${me} logged in to ${login.data.host} as ${login.data.user} and attached` : `${upper(me)} attached`} ${files.map((x) => `${x.name} (${mb(x.size)})`).join(", ")}. ${letter.sentence.slice(letter.sentence.indexOf("The text begins"))}`, { files: files.map((x) => x.id) });
        continue;
      }
    }
    if (a.detector === "scan") {
      const login = near((b) => b.detector === "password", 3600 * 2)[0];
      const taken = login ? found.files.filter((f) => f.item === a.item && f.to === a.who && f.from === login.data.host && within(login.start, f.ts, 3600)) : [];
      const big = taken.sort((x, y) => y.size - x.size)[0];
      event(`story-${a.id}`, login ? [a, login] : [a], login ? `${a.whoName} searches the network and logs in to a file server` : a.title,
        `${a.sentence}${login ? ` At ${clock(login.start).slice(11)} it logged in to ${login.data.host} as ${login.data.user}, with a password that was sent unencrypted.` : ""}${big ? ` It then copied ${plural(taken.length, "file")}: ${taken.slice(0, 5).map((f) => `${f.name} (${mb(f.size)}, ${clock(f.ts).slice(11)})`).join(", ")}${taken.length > 5 ? " and others" : ""}.` : ""}`, { files: taken.map((f) => f.id) });
      if (big) { out[out.length - 1].proofs.push({ label: `Copy of ${big.name}`, item: big.item, proof: await prove(c, big.filter) }); }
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
          event(`story-${up.id}`, [login, up, form].filter((x) => x !== undefined), `${upper(calls(up.item, up.who, up.whoName))} sends ${f.name} through ${f.host}`,
            `${login ? `Someone at ${calls(up.item, up.who, up.whoName)} logged in to ${login.data.host} as ${login.data.user}. ` : ""}The file ${f.name} (${mb(f.size)}) then went out through ${f.host}.${copies.has(f.id) ? ` Its SHA-256 hash, ${f.sha256.slice(0, 16)}..., is the same as that of the file seen earlier in this case.` : ""}`, { files: [f.id], ...(copies.has(f.id) ? { severity: "serious" as const } : {}) });
          continue;
        }
        const recovered = found.files.filter((f) => f.item === up.item && f.from === up.who && f.to === up.other);
        const passed = recovered.find((f) => found.files.some((g) => g.sha256 === f.sha256 && g.item === f.item && g.to === f.from && BigInt(g.ts) < BigInt(f.ts)));
        if (passed) {
          const g = found.files.find((x) => x.sha256 === passed.sha256 && x.item === passed.item && x.to === passed.from)!;
          event(`story-${up.id}`, [up], `${up.whoName} passes the file on to ${up.otherName}`, `The server ${up.whoName} had received ${passed.name} (${mb(passed.size)}) from ${outside(g.item, g.from)} at ${clock(g.ts).slice(11)}. At ${clock(up.start).slice(11)} it sent the same file, byte for byte, to ${up.otherName}.${passed.via === "http" ? " The keys delivered with this item made the file readable." : ""}`, { files: [g.id, passed.id], ...(copies.has(passed.id) ? { severity: "serious" as const } : {}) });
          out[out.length - 1].proofs.unshift({ label: `Receives ${g.name}`, item: g.item, proof: await prove(c, g.filter) });
          continue;
        }
      }
      const list = [up, dns].filter((x) => x !== undefined);
      event(`story-${(up ?? dns)!.id}`, list, up ? up.title : dns!.title, `${up?.sentence ?? ""}${up && dns ? ` Around the same time it made ${dns.data.names} DNS lookups under ${dns.data.zone} that look like data carried out in numbered pieces.` : ""}${!up ? dns!.sentence : ""}`);
      const e = out[out.length - 1];
      if (up) {
        e.time = up.start;
        if (up.who && calls(up.item, up.who, "") !== "") e.title = upper(e.title.replace(up.whoName, calls(up.item, up.who, up.whoName)));
        // The other end of the same connection, recorded elsewhere, can show what was in it.
        const twin = twins.find((x) => x.item === up.item && x.who === up.who && x.other === up.other);
        if (twin) {
          const s = twin.data.shared, f = found.files.find((x) => x.item === s.b.item && x.conv === s.b.conv && x.size > 100_000);
          used.add(twin.id); e.alerts.push(twin.id); e.items.push(s.b.item);
          e.proofs.push({ label: twin.title, item: s.a.item, proof: twin.proof });
          e.text += ` Item ${s.b.item} recorded the same connection at the other end: exactly the same number of bytes, ${Math.abs(s.apartMs).toFixed(0)} ms apart.${f ? ` There it can be read. It carried ${f.name}, with the SHA-256 hash ${f.sha256.slice(0, 16)}...` : ""}`;
          if (f) { e.files.push(f.id); e.proofs.push({ label: `${f.name} in item ${f.item}`, item: f.item, proof: await prove(c, f.filter) }); }
        }
      }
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
    event(`story-${a.id}`, [a], calls(a.item, a.who, "") ? upper(a.title.replace(a.whoName, calls(a.item, a.who, a.whoName))) : a.title, a.sentence, { call: a.data.call, files: a.data.file ? [a.data.file] : [] });
  }
  return out.sort((x, y) => (BigInt(x.time) < BigInt(y.time) ? -1 : 1));
}
