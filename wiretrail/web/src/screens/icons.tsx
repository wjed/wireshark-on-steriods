// The toolbar uses Wireshark's own pictures (../stock). The small line icons were drawn for Wiretrail. SPDX-License-Identifier: GPL-2.0-or-later
import { allCommands, command, run, useCommandList } from "../commands.ts";
// Each icon is a list of strokes: color, path, and "f" for a filled shape. b blue, c cyan, g green, y amber, r red, p violet, w light.
type Stroke = [color: string, path: string, fill?: "f"];
const LENS: Stroke = ["w", "M7 2.500a4.500 4.500 0 1 0 0 9 4.500 4.500 0 0 0 0-9z M10.300 10.300L14 14"];
const P: Record<string, Stroke[]> = {
  open: [["y", "M1.500 13V3.500h4.500l1.500 2h6V7", "f"], ["y", "M1.500 13L3.500 7h12l-2 6z"]], save: [["b", "M2 2h9.500L14 4.500V14H2z", "f"], ["w", "M4.500 14V9h7v5 M5 2v3.500h5V2"]], fin: [["b", "M2.500 13.500C5 11 5.500 6.500 3 2.500c5.500 1.200 9 5.500 10.500 11z", "f"]], reload: [["g", "M13 8a5 5 0 1 1-1.600-3.700 M13.500 1.500v3.500H10"]],
  find: [LENS], back: [["g", "M13.500 8H3 M7 3.500L2.500 8 7 12.500"]], forward: [["g", "M2.500 8H13 M9 3.500L13.500 8 9 12.500"]], goto: [["c", "M2 8h7.500 M6.500 5l3 3-3 3"], ["w", "M13 2.500v11"]], first: [["w", "M3 2.500h10"], ["c", "M8 14V5.500 M4.500 9L8 5.500 11.500 9"]], last: [["w", "M3 13.500h10"], ["c", "M8 2v8.500 M4.500 7L8 10.500 11.500 7"]], up: [["c", "M8 13V3 M4 7l4-4 4 4"]], down: [["c", "M8 3v10 M4 9l4 4 4-4"]],
  color: [["r", "M2 3.200h12"], ["y", "M2 6.400h12"], ["g", "M2 9.600h12"], ["b", "M2 12.800h12"]], zoomin: [LENS, ["g", "M7 5v4 M5 7h4"]], zoomout: [LENS, ["r", "M5 7h4"]], zoom0: [LENS, ["y", "M7.200 9V5.200L6 6"]], columns: [["w", "M2 3v10 M14 3v10"], ["c", "M4.500 8h7 M6.500 6l-2 2 2 2 M9.500 6l2 2-2 2"]], layout: [["w", "M2 2.500h12v11H2z M2 7h12"], ["c", "M8 7v6.500"]],
  conv: [["b", "M2 5.500h10 M9 2.500l3 3-3 3"], ["g", "M14 11H4 M7 8l-3 3 3 3"]], tree: [["w", "M3 2v10h5 M3 5.500h5"], ["y", "M9 4h5v3H9z", "f"], ["c", "M9 10.500h5v3H9z", "f"]], graph: [["w", "M2 2v12h12"], ["g", "M4 11l3-4 3 2 4-6"]], expert: [["y", "M8 2.500a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11z"], ["w", "M8 5v4 M8 11v.500"]], led: [["w", "M8 2.500a5.500 5.500 0 1 0 0 11 5.500 5.500 0 0 0 0-11z", "f"]], file: [["w", "M3.500 1.500h6l3 3v10h-9z M9.500 1.500v3h3"], ["c", "M5.500 8h5 M5.500 11h5"]],
  zeek: [["p", "M3 3h10 M3 6.300h10 M3 9.600h7 M3 13h5"]], pipe: [["w", "M1 8h3 M12 8h3"], ["p", "M4 4h8v8H4z"], ["c", "M6.500 6.500l3 1.500-3 1.500z", "f"]], trace: [["b", "M2.500 2.500h3.500v3.500H2.500z", "f"], ["g", "M10 10h3.500v3.500H10z", "f"], ["w", "M6 4.300h5.700V10"]], mark: [["b", "M4 1.500h8v13l-4-3.500-4 3.500z", "f"]], clear: [["w", "M4 4l8 8 M12 4l-8 8"]], apply: [["w", "M2.500 8H13 M9 3.500L13.500 8 9 12.500"]], plus: [["w", "M8 3v10 M3 8h10"]],
};
export const Icon = ({ name }: { name: string }) => <svg className="ic" viewBox="0 0 16 16" aria-hidden>{P[name].map(([c, d, f], i) => <path key={i} d={d} className={`i-${c} ${f ? "i-f" : ""}`} />)}</svg>;
const STOCK = import.meta.glob("../stock/*.png", { eager: true, import: "default", query: "?url" }) as Record<string, string>;
let names: Map<string, { label: string; keys?: string }> | null = null;
export function Tool({ id, icon, text }: { id: string; icon: string; text?: string }) {
  useCommandList();
  names ??= new Map(allCommands().map((c) => [c.id, c]));
  const c = command(id), n = names.get(id);
  if (!c && id.startsWith("transform.")) return null;
  const label = (n?.label ?? text ?? id).replace("\u2026", "");
  return <button className="tool" aria-label={label} aria-pressed={c?.on} aria-disabled={c?.off || undefined} title={`${label}${n?.keys ? ` (${n.keys})` : ""}${c?.off && c.why ? `\n${c.why}` : ""}`} onMouseDown={(e) => e.preventDefault()} onClick={() => run(id)}>{STOCK[`../stock/${icon}.png`] ? <img src={STOCK[`../stock/${icon}.png`]} alt="" draggable={false} className={/^(edit-find|zoom)/.test(icon) ? "line" : undefined} /> : <Icon name={icon} />}{text && <span>{text}</span>}</button>;
}
