// The guided tour. It points at the real window and opens the real views, so nothing in it can go out of date unnoticed.
// The highlighting is Driver.js by Kamran Ahmed (MIT).
// SPDX-License-Identifier: GPL-2.0-or-later
import { driver, type DriveStep } from "driver.js";
import "driver.js/dist/driver.css";

export interface Way { /** Shows a view of the open case. */ go: (screen: string) => void; /** Back to the packets alone. */ home: () => void }
interface Stop { at?: () => Element | null; title: string; text: string; side?: "top" | "bottom" | "left" | "right"; /** Which view has to be open: none means the packets alone. */ view?: string; first?: () => void }

const one = (s: string) => () => document.querySelector(s);
const menu = (name: string) => () => [...document.querySelectorAll(".mtop>button")].find((x) => x.firstChild?.textContent === name) ?? null;
const pick = () => { if (!document.querySelector(".prow.sel")) document.querySelectorAll(".prow")[2]?.querySelectorAll("span")[4]?.dispatchEvent(new MouseEvent("mousedown", { bubbles: true })); };
const STOPS: Stop[] = [
  { title: `Welcome to ${APP}`, text: "This is Wireshark's window, for all the recordings of a case at once. The tour has a few short stops and takes about two minutes. Esc ends it. You can start it again from the Help menu." },
  { at: one(".plist"), side: "bottom", title: "Every packet, in one list", text: "All recordings are here together, in order of time. The first column says which recording a packet is from. Click, scroll and right-click as in Wireshark." },
  { at: one(".explore .filter"), side: "bottom", title: "Ask for what you need", text: "The same filter language as Wireshark. Try <code>dns</code> or <code>http</code>. You do not have to write it yourself: right-click any value and choose Apply as Filter." },
  { at: one(".words"), side: "top", first: pick, title: "In plain words", text: "One sentence says what the chosen packet does. If the packet belongs to a finding, or another recording holds it too, it says so here." },
  { at: one(".detail"), side: "top", first: pick, title: "Down to the last byte", text: "All fields on the left, the bytes on the right. Click a field, and its bytes light up." },
  { at: menu("Insights"), side: "bottom", title: "What Wireshark does not have", text: "Alerts, the story, a graph, 3D and more are in this one menu. The red number counts the serious alerts." },
  { at: one(".sheet"), side: "left", view: "story", title: "What happened", text: "The few events that matter, in order of time and in plain words. This is a good place to begin with a case you do not know." },
  { at: one(".event.serious .proofs, .event .proofs"), side: "top", view: "story", title: "Check every statement", text: "Each underlined line leads to the packets that prove it. Nothing here is a guess without a source, and the alerts also name an innocent explanation." },
  { at: one(".sheet>header"), side: "bottom", view: "story", title: "Put it where you want it", text: "Pull a window by its title. Pull its edges to resize it, or double-click the title to fill the space. It stays open while you work in the packet list beside it." },
  { at: one(".stage3"), side: "right", view: "space", title: "The same traffic in 3D", text: "Devices stand in the middle, the internet around them, and time goes up. Something that repeats becomes a ladder. Choose a finding on the right, and only its traffic lights up." },
  { at: menu("File"), side: "bottom", title: "Bring your own", text: "Open any capture that Wireshark reads, or drop it on the window. Merge puts recordings of the same event together and compares their clocks. Open Sample has captures to practice on." },
  { at: menu("Help"), side: "bottom", title: "That is all", text: "The tour is here if you want it again. Next to it, Find a Command knows every function by name (Ctrl+K)." },
];

let running = false;
/** True while the tour has the screen. */
export const touring = () => running;
export const tourSeen = () => localStorage.getItem("tour") === "seen";
export const markTour = () => localStorage.setItem("tour", "seen");

const shown = (e: Element | null) => !!e && e.getBoundingClientRect().height > 0;
async function wait(find: () => Element | null, ms: number) { for (const end = performance.now() + ms; performance.now() < end; await new Promise((r) => setTimeout(r, 60))) if (shown(find())) return true; return false; }

export function startTour(way: Way) {
  if (running) return;
  running = true; markTour();
  let view = "", moving = false;
  /** Opens what a stop needs. False if this case does not have it, such as a story in a capture where nothing happened. */
  const ready = async (s: Stop) => {
    if ((s.view ?? "") !== view) { view = s.view ?? ""; if (view) way.go(view); else way.home(); }
    s.first?.();
    if (!s.at) return true;
    const ok = await wait(s.at, s.view ? 9000 : 2500);
    if (ok) { s.at()!.scrollIntoView({ block: "nearest" }); await new Promise((r) => setTimeout(r, s.view ? 350 : 60)); }
    return ok;
  };
  const step = async (by: 1 | -1) => {
    if (moving) return;
    moving = true;
    try { for (let i = d.getActiveIndex()! + by; ; i += by) { if (i >= STOPS.length) return d.destroy(); if (i < 0) return; if (await ready(STOPS[i])) { if (running) d.drive(i); return; } } } finally { moving = false; }
  };
  const d = driver({
    steps: STOPS.map((s, i): DriveStep => ({ ...(s.at ? { element: s.at as () => Element } : {}), popover: { title: s.title, description: s.text, side: s.side, align: "center", showButtons: i ? ["next", "previous", "close"] : ["next", "close"], nextBtnText: i ? i === STOPS.length - 1 ? "Done" : "Next" : "Show me", prevBtnText: "Back" } })),
    showProgress: true, progressText: "{{current}} of {{total}}", animate: !matchMedia("(prefers-reduced-motion: reduce)").matches, smoothScroll: false, overlayOpacity: .55, stagePadding: 5, stageRadius: 7, popoverClass: "tour", disableActiveInteraction: true,
    onNextClick: () => void step(1), onPrevClick: () => void step(-1),
    onDestroyed: () => { running = false; way.home(); },
  });
  way.home();
  d.drive();
}
