// Small line icons, drawn for Wiretrail. SPDX-License-Identifier: GPL-2.0-or-later
import { allCommands, command, run, useCommandList } from "../commands.ts";
const P: Record<string, string> = {
  open: "M2 13V4h4l1.5 2H14v7z M2 8h12", save: "M8 2v8 M5 7l3 3 3-3 M2 11v3h12v-3", fin: "M2 13C5 12 7 8 8 3c1 5 3 9 6 10z", find: "M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z M10.3 10.3L14 14", up: "M8 13V3 M4 7l4-4 4 4", down: "M8 3v10 M4 9l4 4 4-4", goto: "M2 8h9 M8 5l3 3-3 3 M13.5 3v10", first: "M3 2.5h10 M8 14V5.5 M4.5 9L8 5.5 11.5 9", last: "M3 13.5h10 M8 2v8.5 M4.5 7L8 10.500 11.5 7", back: "M13 8H3 M7 4L3 8l4 4", forward: "M3 8h10 M9 4l4 4-4 4",
  color: "M2 3.500h12 M2 8h12 M2 12.500h12", zoomin: "M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z M10.3 10.300L14 14 M7 5v4 M5 7h4", zoomout: "M7 2.5a4.5 4.5 0 1 0 0 9 4.5 4.5 0 0 0 0-9z M10.3 10.300L14 14 M5 7h4", columns: "M2 3h12v10H2z M6 3v10 M10 3v10", conv: "M2 5h10 M9 2l3 3-3 3 M14 11H4 M7 8l-3 3 3 3", tree: "M3 2v11h4 M3 6h4 M9 4.500h5v3H9z M9 11.500h5v3H9z", graph: "M2 2v12h12 M4 11l3-4 3 2 4-6", expert: "M8 2.500a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11z M8 5v4 M8 11v.6", zeek: "M3 3h10 M3 6.300h10 M3 9.600h7 M3 13h5", pipe: "M1 8h3 M12 8h3 M4 4h8v8H4z M6.500 6.500l3 1.500-3 1.500z", trace: "M3 3h3v3H3z M10 10h3v3h-3z M6 4.500h5.500V10",
};
export const Icon = ({ name }: { name: string }) => <svg className="ic" viewBox="0 0 16 16" aria-hidden><path d={P[name]} /></svg>;
let names: Map<string, { label: string; keys?: string }> | null = null;
export function Tool({ id, icon, text }: { id: string; icon: string; text?: string }) {
  useCommandList();
  names ??= new Map(allCommands().map((c) => [c.id, c]));
  const c = command(id), n = names.get(id);
  if (!c && id.startsWith("transform.")) return null;
  const label = (n?.label ?? text ?? id).replace("\u2026", "");
  return <button className="tool" aria-label={label} aria-pressed={c?.on} aria-disabled={c?.off || undefined} title={`${label}${n?.keys ? ` (${n.keys})` : ""}${c?.off && c.why ? `\n${c.why}` : ""}`} onMouseDown={(e) => e.preventDefault()} onClick={() => run(id)}><Icon name={icon} />{text && <span>{text}</span>}</button>;
}
