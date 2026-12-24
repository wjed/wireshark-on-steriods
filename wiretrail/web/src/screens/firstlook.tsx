// First look: the questions everyone asks about a capture, answered from its packets.
// SPDX-License-Identifier: GPL-2.0-or-later
import { href, qs, useGet, useShared } from "../api.ts";
import { Empty, Source } from "../ui.tsx";

const MARK: Record<string, [string, string]> = { ok: ["\u2713", "In order"], look: ["\u25C6", "Worth a look"], warn: ["\u25B2", "Important"] };
export function FirstLook() {
  const { caseId, data, say, go } = useShared(), ready = data.items.some((i: any) => i.split), r = useGet<any>(ready ? `/cases/${caseId}/first-look?${qs({ v: data.analysis?.at })}` : null), d = r.data;
  if (!ready) return <Empty>The first look is ready as soon as a capture has been read.</Empty>;
  if (!d) return r.error ? <div className="error">{r.error}</div> : <Empty>Looking...</Empty>;
  const copy = async () => { await navigator.clipboard.writeText(d.asks.map((a: any) => `${a.what}\n  Time: ${a.when}\n  Because: ${a.why}`).join("\n\n")); say("Copied, with exact times."); };
  return <><div className="head"><div className="grow"><h1>First look</h1><p>What to know before the first filter. Every line opens its packets.</p></div><button className="btn" onClick={() => go("indicators")}>Indicators</button><button className="btn main" onClick={() => go("explore")}>Go to the packets</button></div>
    <div className="look"><div className="answers">{d.answers.map((a: any) => <section key={a.id} className={`answer ${a.tone}`}><header><span className={`mark-${a.tone}`} title={MARK[a.tone][1]}>{MARK[a.tone][0]}</span><h3>{a.question}</h3></header><p>{a.answer}</p>
      {a.lines.length > 0 && <table><tbody>{a.lines.map((l: any, i: number) => <tr key={i}><td>{l.alert ? <a href={href(caseId, "alerts", { alert: l.alert })}>{l.label}</a> : l.filter ? <Source filter={l.filter}>{l.label}</Source> : l.label}</td><td>{l.value}{l.note && <div className="faint small">{l.note}</div>}</td></tr>)}</tbody></table>}</section>)}</div>
      <aside><section className="answer"><header><h3 className="grow">What others may know</h3>{d.asks.length > 0 && <button className="btn small" onClick={copy}>Copy</button>}</header><p className="dim small">Records that a provider, an owner or an administrator may hold. They need the exact time in UTC, and often the port. Whether you may ask, and how, is a legal question.</p>
        {d.asks.length ? <ol className="asks">{d.asks.map((a: any, i: number) => <li key={i}><b>{a.what}</b><div className="mono small">{a.when}</div><div className="small dim"><Source filter={a.filter}>{a.why}</Source></div></li>)}</ol> : <p className="dim">Nothing stands out that would call for it.</p>}</section></aside></div></>;
}
