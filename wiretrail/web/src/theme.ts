// The look of the window. The default is Wireshark's own light one, with the colors of its built-in theme.
// SPDX-License-Identifier: GPL-2.0-or-later
export const THEMES = [["wireshark", "Wireshark"], ["midnight", "Midnight"], ["blue", "Deep Blue"]] as const;
export type Theme = (typeof THEMES)[number][0];
export const theme = (): Theme => { const t = localStorage.getItem("theme"); return THEMES.some(([k]) => k === t) ? (t as Theme) : "wireshark"; };
/** The title bar of Wiretrail.exe: background, text, and whether it is dark. */
const BAR: Record<Theme, string> = { wireshark: "bar:ffffff:000000:0", midnight: "bar:1c1c1c:e6e6e6:1", blue: "bar:141c38:ffffff:1" };
export function setTheme(t: Theme) { localStorage.setItem("theme", t); known.clear(); document.documentElement.dataset.theme = t; (window as any).chrome?.webview?.postMessage(BAR[t]); }
/** A color of the theme for drawings that cannot use CSS: charts, canvas, 3D. */
const known = new Map<string, string>();
export function css(name: string, el?: Element) { let v = el ? undefined : known.get(name); if (v === undefined) { v = getComputedStyle(el ?? document.documentElement).getPropertyValue(`--${name}`).trim(); if (!el) known.set(name, v); } return v; }
