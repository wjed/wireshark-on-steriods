// The case in three dimensions. Inside devices stand in the middle, outside addresses around them, and time
// goes up. What repeats becomes a ladder, what happens once stands alone. Every beam is real and opens its packets.
// SPDX-License-Identifier: GPL-2.0-or-later
import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { get, href, num, qs, size, useGet, useShared, utc } from "../api.ts";
import { Act, Empty, PinDialog, type PinWhat } from "../ui.tsx";

const KINDS = [["mark", "In an alert", "#ffd61a"], ["sealed", "Encrypted", "#3f8fe0"], ["open", "Readable", "#009d7d"], ["other", "Not recognized", "#6d7f95"]] as const;
type Kind = (typeof KINDS)[number][0];
const kindOf = (b: any[]): Kind => (b[6] >= 0 ? "mark" : /^(TLS|SSL|DTLS|QUIC|SSH|ESP|ISAKMP|IKE|WireGuard|SRTP)/.test(b[8]) ? "sealed" : !b[8] || b[8] === "TCP" || b[8] === "UDP" ? "other" : "open");
const HEIGHT = 150, RING = 112;

export function Space() {
  const { caseId, data, boot } = useShared(), [item, setItem] = useState(""), [slices, setSlices] = useState(160), g = useGet<any>(data.analysis ? `/cases/${caseId}/space?${qs({ slices, item, v: data.analysis.at })}` : null), items = data.items.filter((i: any) => i.split);
  if (!data.analysis) return <Empty>This view appears when a capture has been analyzed.</Empty>;
  if (g.error) return <div className="error" style={{ margin: 14 }}>{g.error}</div>;
  if (!g.data) return <Empty>Building...</Empty>;
  if (!g.data.beams.length) return <Empty>No connections to draw.</Empty>;
  return <Scene key={`${item}/${slices}/${g.data.beams.length}`} g={g.data} boot={boot} controls={<>{items.length > 1 && <select aria-label="Item" value={item} onChange={(e) => setItem(e.target.value)}><option value="">All items</option>{items.map((i: any) => <option key={i.letter} value={i.letter}>Item {i.letter}: {i.title}</option>)}</select>}<select aria-label="Detail in time" value={slices} onChange={(e) => setSlices(+e.target.value)}>{[80, 160, 320].map((n) => <option key={n} value={n}>{n} slices of {span(((g.data.step * g.data.slices) / n) / 1000)}</option>)}</select></>} />;
}
const span = (s: number) => (s >= 5400 ? `${(s / 3600).toFixed(1)} h` : s >= 90 ? `${(s / 60).toFixed(0)} min` : `${s.toFixed(s < 10 ? 1 : 0)} s`);

/** Where everything stands: devices of one item together in the middle, outside addresses on a ring next to whom they talk to most. */
function places(g: any): THREE.Vector2[] {
  const pos: THREE.Vector2[] = new Array(g.nodes.length), items = [...new Set(g.nodes.filter((n: any) => n.kind === "device").map((n: any) => n.item))] as string[], center = new Map<string, THREE.Vector2>(), spread = items.length > 1 ? 52 : 0;
  items.forEach((l, i) => { const a = (i / items.length) * Math.PI * 2 + .6; center.set(l, new THREE.Vector2(Math.cos(a) * spread, Math.sin(a) * spread)); });
  for (const l of items) g.nodes.filter((n: any) => n.kind === "device" && n.item === l).sort((a: any, b: any) => Number(b.mark) - Number(a.mark) || b.bytes - a.bytes).forEach((n: any, k: number) => { const r = 4.4 * Math.sqrt(k), a = k * 2.39996, c = center.get(l)!; pos[n.i] = new THREE.Vector2(c.x + Math.cos(a) * r, c.y + Math.sin(a) * r); });
  const pull = new Map<number, [number, number]>();
  for (const b of g.beams) { const [x, y] = pos[b[0]] && !pos[b[1]] ? [b[1], b[0]] : pos[b[1]] && !pos[b[0]] ? [b[0], b[1]] : [-1, -1]; if (x < 0) continue; const w = Math.log10(10 + b[4]) * (b[6] >= 0 ? 6 : 1), p = pull.get(x) ?? [0, 0]; pull.set(x, [p[0] + pos[y].x * w, p[1] + pos[y].y * w]); }
  const outside = g.nodes.filter((n: any) => !pos[n.i]).map((n: any) => { const p = pull.get(n.i) ?? [1, 0]; return { n, a: Math.atan2(p[1], p[0]) }; }).sort((x: any, y: any) => x.a - y.a);
  // Even steps, but whoever is part of an alert gets more room.
  const room = outside.map((o: any) => (o.n.mark ? 1 + outside.length / 28 : 1)), all = room.reduce((a: number, b: number) => a + b, 0); let at = 0;
  outside.forEach((o: any, i: number) => { const a = ((at + room[i] / 2) / all) * Math.PI * 2 - Math.PI; at += room[i]; pos[o.n.i] = new THREE.Vector2(Math.cos(a) * RING, Math.sin(a) * RING); });
  return pos;
}

function Scene({ g, boot, controls: extra }: { g: any; boot: any; controls: React.ReactNode }) {
  const { caseId, go, role } = useShared(), box = useRef<HTMLDivElement>(null), tags = useRef<HTMLDivElement>(null), [mode, setMode] = useState<"time" | "land">("time"), [off, setOff] = useState<Set<Kind>>(new Set()), [sel, setSel] = useState<any>(null), [hover, setHover] = useState<any>(null), [until, setUntil] = useState<number>(g.slices), [play, setPlay] = useState(false), [pin, setPin] = useState<PinWhat | null>(null), [broken, setBroken] = useState("");
  const pos = useMemo(() => places(g), [g]), world = useRef<any>(null), when = (s: number) => g.t0 + s * g.step, state = useRef({ off, until, sel, hover }); state.current = { off, until, sel, hover };
  // Bars of the landscape: what each device sent in each slice.
  const land = useMemo(() => { const rows = new Map<number, Map<string, any>>(); for (const b of g.beams) for (const [i, sent] of [[b[0], b[5]], [b[1], b[4] - b[5]]]) { if (g.nodes[i].kind !== "device" || !sent) continue; const m = rows.get(i) ?? new Map(), k = kindOf(b), key = `${b[2]}`, o = m.get(key) ?? { node: i, s: b[2], sent: 0, n: 0, parts: {} }; o.sent += sent; o.n += b[3]; o.parts[k] = (o.parts[k] ?? 0) + sent; m.set(key, o); rows.set(i, m); } const order = [...rows].map(([i, m]) => ({ i, m, sum: [...m.values()].reduce((a, x) => a + x.sent, 0) })).sort((a, b) => Number(g.nodes[b.i].mark) - Number(g.nodes[a.i].mark) || b.sum - a.sum).slice(0, 36); return order.map((o, row) => ({ ...o, row })); }, [g]);

  useEffect(() => {
    const el = box.current!; let renderer: THREE.WebGLRenderer;
    try { renderer = new THREE.WebGLRenderer({ antialias: true, preserveDrawingBuffer: true, powerPreference: "low-power" }); } catch { setBroken("This PC's graphics driver does not offer 3D drawing (WebGL). The link graph shows the same connections in two dimensions."); return; }
    const scene = new THREE.Scene(), camera = new THREE.PerspectiveCamera(42, 1, 1, 2000), orbit = new OrbitControls(camera, renderer.domElement), group = new THREE.Group();
    scene.background = new THREE.Color("#02070f"); scene.fog = new THREE.Fog("#02070f", 420, 900); scene.add(group, new THREE.AmbientLight("#ffffff", 1.5)); const sun = new THREE.DirectionalLight("#ffffff", 1.6); sun.position.set(120, 260, 90); scene.add(sun);
    renderer.setPixelRatio(Math.min(2, devicePixelRatio)); renderer.domElement.style.display = "block"; el.prepend(renderer.domElement);
    // Nothing is drawn while nothing changes, so the graphics card rests.
    let due = 0; const draw = () => { due = 0; renderer.render(scene, camera); label(); }, ask = () => { if (!due) due = requestAnimationFrame(draw); };
    const tagList: { el: HTMLElement; at: THREE.Vector3; hide?: () => boolean }[] = [], v = new THREE.Vector3();
    const label = () => { const w = el.clientWidth, h = el.clientHeight, used: number[][] = []; for (const t of tagList) { v.copy(t.at).project(camera); const x = (v.x + 1) * w / 2, y = (1 - v.y) * h / 2, clash = used.some((u) => Math.abs(u[0] - x) < 92 && Math.abs(u[1] - y) < 15), show = v.z < 1 && x > -20 && x < w && y > 0 && y < h && !clash && !t.hide?.(); t.el.style.display = show ? "" : "none"; if (show) { t.el.style.transform = `translate(${x.toFixed(1)}px,${y.toFixed(1)}px)`; used.push([x, y]); } } };
    const tag = (text: string, at: THREE.Vector3, cls = "", hide?: () => boolean) => { const d = document.createElement("div"); d.className = `tag3 ${cls}`; d.textContent = text; tags.current!.appendChild(d); tagList.push({ el: d, at, hide }); };
    orbit.enableDamping = false; orbit.maxPolarAngle = Math.PI * .49; orbit.minDistance = 40; orbit.maxDistance = 620; orbit.addEventListener("change", ask);
    const size3 = () => { const w = el.clientWidth, h = el.clientHeight; if (!w || !h) return; renderer.setSize(w, h); camera.aspect = w / h; camera.updateProjectionMatrix(); ask(); }, watch = new ResizeObserver(size3); watch.observe(el);
    world.current = { scene, camera, orbit, group, renderer, ask, tag, tagList, meshes: [], home: () => {} };
    size3();
    return () => { watch.disconnect(); cancelAnimationFrame(due); orbit.dispose(); scene.traverse((o: any) => { o.geometry?.dispose(); (Array.isArray(o.material) ? o.material : [o.material]).forEach((m: any) => m?.dispose()); }); renderer.dispose(); renderer.domElement.remove(); world.current = null; };
  }, [g]);

  useEffect(() => {                         // what stands in the scene
    const w = world.current; if (!w) return;
    for (const o of [...w.group.children]) { w.group.remove(o); (o as any).geometry?.dispose(); (o as any).material?.dispose(); }
    tags.current!.replaceChildren(); w.tagList.length = 0; w.meshes = [];
    const m = new THREE.Matrix4(), q = new THREE.Quaternion(), up = new THREE.Vector3(0, 1, 0), dir = new THREE.Vector3(), mid = new THREE.Vector3(), scale = new THREE.Vector3(), color = new THREE.Color();
    const days = () => { const DAY = 86400e3, total = g.step * g.slices, unit = [DAY, DAY / 4, DAY / 24, 600e3, 60e3, 10e3, 1e3].find((u) => total / u >= 3) ?? 1e3, every = unit * Math.max(1, Math.ceil(total / unit / 12)), out: number[] = []; for (let t = Math.ceil(g.t0 / every) * every; t < g.t0 + total; t += every) out.push(t); return { out, fmt: (t: number) => (every >= DAY ? utc(t, "min").slice(5, 10) : every >= 60e3 ? utc(t, "min").slice(5) : utc(t).slice(11)) }; };
    if (mode === "time") {
      const y = (s: number) => (s / g.slices) * HEIGHT, floor = new THREE.Mesh(new THREE.CircleGeometry(RING + 9, 96), new THREE.MeshBasicMaterial({ color: "#04142a", side: THREE.DoubleSide })); floor.rotation.x = -Math.PI / 2; floor.position.y = -.4; w.group.add(floor);
      const { out, fmt } = days(); for (const t of out) { const h = y((t - g.t0) / g.step), ring = new THREE.LineLoop(new THREE.BufferGeometry().setFromPoints(new THREE.EllipseCurve(0, 0, RING, RING, 0, Math.PI * 2, false, 0).getPoints(128).map((p) => new THREE.Vector3(p.x, h, p.y))), new THREE.LineBasicMaterial({ color: "#1d3c63" })); w.group.add(ring); w.tag(fmt(t), new THREE.Vector3(0, h, -RING), "time"); }
      const pins = new THREE.InstancedMesh(new THREE.CylinderGeometry(1, 1, 1, 10), new THREE.MeshLambertMaterial(), g.nodes.length);
      g.nodes.forEach((n: any, i: number) => { const r = (n.mark ? 1.5 : .75) + Math.min(1.3, Math.log10(1 + n.bytes / 1e6) * .4), p = pos[i]; m.compose(mid.set(p.x, .5, p.y), q.identity(), scale.set(r, n.kind === "device" ? 2 : 1, r)); pins.setMatrixAt(i, m); pins.setColorAt(i, color.set(n.mark ? "#ffd61a" : n.kind === "device" ? "#7db8f5" : "#8b96a6")); if (n.mark) { const lift = new THREE.Vector3(p.x, 4, p.y); w.tag(`${n.kind === "device" && g.letters.length > 1 ? `${n.item} ` : ""}${n.label}`, lift, "node"); } });
      pins.userData = { k: "pin", list: g.nodes, mode: "pin", slice: () => -1, full: pins.instanceMatrix.array.slice() }; pins.computeBoundingSphere(); w.group.add(pins); w.pins = pins;
      const poles = g.nodes.filter((n: any) => n.mark).flatMap((n: any) => [new THREE.Vector3(pos[n.i].x, 0, pos[n.i].y), new THREE.Vector3(pos[n.i].x, HEIGHT, pos[n.i].y)]); w.group.add(new THREE.LineSegments(new THREE.BufferGeometry().setFromPoints(poles), new THREE.LineBasicMaterial({ color: "#5d5630" })));
      for (const [k, , c] of KINDS) {
        const list = g.beams.filter((b: any) => kindOf(b) === k && b[0] !== b[1]); if (!list.length) continue;
        const mesh = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), new THREE.MeshLambertMaterial({ color: c, transparent: k !== "mark", opacity: k === "mark" ? 1 : k === "other" ? .3 : .55, emissive: k === "mark" ? "#4a3b00" : "#000" }), list.length);
        list.forEach((b: any, i: number) => { const a = pos[b[0]], e = pos[b[1]]; dir.set(e.x - a.x, 0, e.y - a.y); const len = dir.length(); dir.normalize(); q.setFromUnitVectors(new THREE.Vector3(1, 0, 0), dir); if (dir.x < -.9999) q.setFromAxisAngle(up, Math.PI); const t = (k === "mark" ? .3 : .1) + Math.min(1.7, Math.max(0, Math.log10(b[4] / 2e4)) * .42); m.compose(mid.set((a.x + e.x) / 2, y(b[2] + .5), (a.y + e.y) / 2), q, scale.set(len, t, t)); mesh.setMatrixAt(i, m); });
        mesh.userData = { k, list, mode, slice: (i: number) => list[i][2] }; w.group.add(mesh); w.meshes.push(mesh);
      }
      w.home = () => { w.camera.position.set(170, 190, 215); w.orbit.target.set(0, HEIGHT * .42, 0); w.orbit.update(); w.ask(); };
    } else {
      const W = 300, D = Math.max(60, land.length * 7), x = (s: number) => (s / g.slices - .5) * W, z = (r: number) => (r - (land.length - 1) / 2) * 7, cells = land.flatMap((r) => [...r.m.values()].map((c: any) => ({ ...c, row: r.row }))), top = Math.log10(1 + Math.max(...cells.map((c) => c.sent)) / 1000), h = (v: number) => (Math.log10(1 + v / 1000) / top) * 70;
      const floor = new THREE.Mesh(new THREE.PlaneGeometry(W + 8, D + 8), new THREE.MeshBasicMaterial({ color: "#04142a" })); floor.rotation.x = -Math.PI / 2; floor.position.y = -.2; w.group.add(floor);
      for (const [k, , c] of KINDS) {
        const list = cells.filter((q2) => (Object.entries(q2.parts) as [Kind, number][]).sort((a, b) => Number(b[0] === "mark") - Number(a[0] === "mark") || b[1] - a[1])[0][0] === k); if (!list.length) continue;
        const mesh = new THREE.InstancedMesh(new THREE.BoxGeometry(1, 1, 1), new THREE.MeshLambertMaterial({ color: c }), list.length); list.forEach((c2, i) => { const t = Math.max(.25, h(c2.sent)); m.compose(mid.set(x(c2.s + .5), t / 2, z(c2.row)), q.identity(), scale.set((W / g.slices) * .92, t, 4.6)); mesh.setMatrixAt(i, m); }); mesh.userData = { k, list, mode, slice: (i: number) => list[i].s }; w.group.add(mesh); w.meshes.push(mesh);
      }
      for (const r of land) { const n = g.nodes[r.i]; w.tag(`${g.letters.length > 1 ? `${n.item} ` : ""}${n.label}`, new THREE.Vector3(W / 2 + 6, 0, z(r.row)), n.mark ? "node" : ""); }
      const { out, fmt } = days(); for (const t of out) { const at = x((t - g.t0) / g.step); w.group.add(new THREE.Line(new THREE.BufferGeometry().setFromPoints([new THREE.Vector3(at, 0, -D / 2), new THREE.Vector3(at, 0, D / 2)]), new THREE.LineBasicMaterial({ color: "#1d3c63" }))); w.tag(fmt(t), new THREE.Vector3(at, 0, D / 2 + 6), "time"); }
      w.pins = null; w.home = () => { w.camera.position.set(60, 170, D / 2 + 210); w.orbit.target.set(8, 8, 0); w.orbit.update(); w.ask(); };
    }
    setSel(null); setHover(null); w.home();
  }, [g, mode, pos, land]);

  useEffect(() => {                         // what is hidden: kinds, and everything later than the slider
    const w = world.current; if (!w) return;
    for (const mesh of w.meshes) { mesh.visible = !off.has(mesh.userData.k); const list = mesh.userData.list; mesh.userData.full ??= mesh.instanceMatrix.array.slice(); const from = mesh.userData.full as Float32Array, to = mesh.instanceMatrix.array as Float32Array; for (let i = 0; i < list.length; i++) { if (mesh.userData.slice(i) < until) to.set(from.subarray(i * 16, i * 16 + 16), i * 16); else to.fill(0, i * 16, i * 16 + 16); } mesh.instanceMatrix.needsUpdate = true; mesh.computeBoundingSphere(); }
    w.ask();
  }, [off, until, mode, g]);
  useEffect(() => { if (!play) return; let id = 0, last = performance.now(); const f = (t: number) => { const d = t - last; last = t; setUntil((u) => { const n = u + (g.slices / 20000) * d; if (n >= g.slices) { setPlay(false); return g.slices; } return n; }); id = requestAnimationFrame(f); }; id = requestAnimationFrame(f); return () => cancelAnimationFrame(id); }, [play]);
  const toggle = () => { if (!play && until >= g.slices) setUntil(0); setPlay(!play); };
  useEffect(() => { const f = (e: KeyboardEvent) => { if (/INPUT|TEXTAREA|SELECT|BUTTON/.test((e.target as HTMLElement).tagName) || document.querySelector(".modal")) return; if (e.key === " ") { e.preventDefault(); toggle(); } else if (e.key === "Escape") setSel(null); else if (e.key === "Home") world.current?.home(); }; addEventListener("keydown", f); return () => removeEventListener("keydown", f); });
  useEffect(() => {                         // a frame around what is chosen
    const w = world.current; if (!w) return;
    w.frame ??= new Map(); for (const [name, x, c] of [["sel", sel, "#ffffff"], ["hover", hover, "#ff8aa6"]] as const) { const old = w.frame.get(name); if (old) { w.group.remove(old); old.geometry.dispose(); w.frame.delete(name); } if (!x) continue; const m = new THREE.Matrix4(); m.fromArray(x.mesh.userData.full, x.i * 16); const s = new THREE.Vector3(), p = new THREE.Vector3(), r = new THREE.Quaternion(); m.decompose(p, r, s); const f = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(s.x + .6, s.y + 1.1, s.z + 1.1)), new THREE.LineBasicMaterial({ color: c, depthTest: false })); f.position.copy(p); f.quaternion.copy(r); w.group.add(f); w.frame.set(name, f); }
    w.ask();
  }, [sel, hover]);

  const ray = useRef({ r: new THREE.Raycaster(), last: 0, down: [0, 0] });
  const hit = (e: React.PointerEvent) => { const w = world.current; if (!w) return null; const b = w.renderer.domElement.getBoundingClientRect(), all = [...w.meshes.filter((x: any) => x.visible), ...(w.pins ? [w.pins] : [])];
    // Beams are thin, so the nearest few pixels count too.
    for (const [dx, dy] of e.type === "pointerup" ? [[0, 0], [0, 3], [0, -3], [3, 0], [-3, 0], [0, 6], [0, -6]] : [[0, 0], [0, 3], [0, -3]]) { ray.current.r.setFromCamera(new THREE.Vector2(((e.clientX + dx - b.left) / b.width) * 2 - 1, -((e.clientY + dy - b.top) / b.height) * 2 + 1), w.camera); const h = ray.current.r.intersectObjects(all, false).find((x: any) => x.instanceId !== undefined); if (h) return { mesh: h.object, i: h.instanceId!, x: e.clientX - b.left, y: e.clientY - b.top }; }
    return null;
  };
  const info = (x: any) => { const o = x.mesh.userData.list[x.i]; if (x.mesh.userData.mode === "pin") return { title: o.label, sub: o.label === o.ip ? "" : o.ip, s: -1, text: `${size(o.bytes)} in this view, ${o.kind === "device" ? "an inside device" : "an outside address"}`, item: o.item, alert: null, params: null, node: o }; if (x.mesh.userData.mode === "land") { const n = g.nodes[o.node]; return { title: n.label, sub: n.label === n.ip ? "" : n.ip, s: o.s, text: `${size(o.sent)} sent in ${num(o.n)} connection${o.n === 1 ? "" : "s"}`, item: n.item, alert: null, params: { a: n.ip, item: n.item, s: o.s } }; } const a = g.nodes[o[0]], b = g.nodes[o[1]], it = g.letters[o[7] - 1]; return { title: `${a.label} \u2192 ${b.label}`, sub: [a, b].filter((n) => n.label !== n.ip).map((n) => n.ip).join(", "), s: o[2], text: `${num(o[3])} connection${o[3] === 1 ? "" : "s"}, ${size(o[4])}, of that ${size(o[5])} from ${a.label}${o[8] ? `. ${o[8]}` : ""}`, item: it, alert: o[6] >= 0 ? g.alerts[o[6]] : null, params: { a: a.ip, b: b.ip, item: it, s: o[2] } }; };
  const beam = (x: any): Promise<{ filter: string }> => info(x).node ? Promise.resolve({ filter: info(x).node.filter }) : get(`/cases/${caseId}/space/beam?${qs({ ...info(x).params, slices: g.slices, only: g.only })}`), d = sel ? info(sel) : null, h = hover && hover.i !== sel?.i ? info(hover) : null, picture = () => { const c = world.current.renderer.domElement as HTMLCanvasElement, k = Math.min(1, 1500 / c.width), t = document.createElement("canvas"); t.width = c.width * k; t.height = c.height * k; t.getContext("2d")!.drawImage(c, 0, 0, t.width, t.height); return t.toDataURL("image/png"); };
  const biggest = useMemo(() => g.beams.map((b: any, k: number) => ({ b, k })).filter((x: any) => x.b[6] >= 0).sort((x: any, y: any) => y.b[4] - x.b[4]).slice(0, 12), [g]);
  const choose = (b: any) => { const w = world.current, mesh = w?.meshes.find((m: any) => m.userData.k === "mark"); if (mesh && mode === "time") setSel({ mesh, i: mesh.userData.list.indexOf(b) }); };
  void boot;
  if (broken) return <Empty>{broken} <a href={href(caseId, "graph")}>Open the link graph</a></Empty>;
  return <div className="xform"><div className="toolbar"><div className="roles"><button aria-pressed={mode === "time"} onClick={() => setMode("time")}>Through time</button><button aria-pressed={mode === "land"} onClick={() => setMode("land")}>Landscape</button></div>{extra}<i />{KINDS.map(([k, l, c]) => <label key={k} className="small key3"><input type="checkbox" checked={!off.has(k)} onChange={() => setOff((o) => { const n = new Set(o); if (!n.delete(k)) n.add(k); return n; })} /><i style={{ background: c }} />{l}</label>)}<span className="grow" /><span className="dim small">{g.shown < g.total ? `The ${num(g.shown)} largest of ${num(g.total)} beams` : `${num(g.total)} beams`}, {num(g.nodes.length)} addresses</span><button className="btn small" onClick={() => world.current?.home()} title="Home">Reset view</button></div>
    <div className="space"><div className="stage3" ref={box} onPointerDown={(e) => { ray.current.down = [e.clientX, e.clientY]; }} onPointerUp={(e) => { const [x, y] = ray.current.down; if (e.button === 0 && Math.hypot(e.clientX - x, e.clientY - y) < 5 && (e.target as HTMLElement).tagName === "CANVAS") { const p = hit(e); setSel(p); } }} onPointerMove={(e) => { if (e.buttons || play || performance.now() - ray.current.last < 90) return; ray.current.last = performance.now(); const p = hit(e); setHover((o: any) => (p && o && p.i === o.i && p.mesh === o.mesh ? o : p)); }} onPointerLeave={() => setHover(null)} onDoubleClick={async () => { if (sel) go("explore", { filter: (await beam(sel)).filter }); }}><div ref={tags} className="tags3" aria-hidden />{h && <div className="tip3" style={{ left: Math.min(hover.x + 14, (box.current?.clientWidth ?? 900) - 340), top: hover.y + 14 }}><b>{h.title}</b><br />{h.s >= 0 && `${utc(when(h.s), "min")} UTC, `}{h.text}</div>}</div>
      <aside className="side3">{d ? <><h3>{d.title}</h3>{d.sub && <div className="mono small dim">{d.sub}</div>}<p>Item {d.item}{d.s >= 0 && `, ${utc(when(d.s))} to ${utc(when(d.s + 1)).slice(11)} UTC`}</p><p>{d.text}</p>{d.alert && <p><a href={href(caseId, "alerts", { alert: d.alert.id })}>{"\u25B2"} {d.alert.title}</a></p>}<div className="row"><Act className="main" run={async () => go("explore", { filter: (await beam(sel)).filter })}>Show packets</Act>{d.node && <a className="btn" href={href(caseId, "entities", { kind: d.node.kind === "device" ? "device" : "address", id: d.node.ip, item: d.node.kind === "device" ? d.node.item : undefined })}>Who is it?</a>}{(role === "analysis" || role === "review") && <Act run={async () => setPin({ kind: "graph", filter: (await beam(sel)).filter, title: d.title, label: d.node ? "Packets of this address" : "Connections in this slice of time", sentence: d.node ? `${d.title}, item ${d.item}: ${d.text}.` : `${d.title}, item ${d.item}, from ${utc(when(d.s))} UTC: ${d.text}.`, image: picture() })}>Pin</Act>}</div><hr /></> : <p className="dim">{mode === "time" ? "Devices stand in the middle, outside addresses around them. Time goes up. A connection that repeats becomes a ladder. Drag to turn, wheel to zoom, right button to move, click a beam." : "One row for each device, time from left to right. The height is what it sent, on a logarithmic scale. Click a bar."}</p>}
        {biggest.length > 0 && mode === "time" && <><h3>Largest in an alert</h3>{biggest.map(({ b, k }: any) => <button key={k} className="hb" onClick={() => choose(b)}><span className="l">{g.nodes[b[0]].label} {"\u2192"} {g.nodes[b[1]].label}</span><span className="small dim">{size(b[4])}</span><span className="faint small">{utc(when(b[2]), "min")}</span></button>)}</>}</aside></div>
    <div className="row bar2"><button className="btn small main" style={{ width: 70, justifyContent: "center" }} onClick={toggle}>{play ? "Pause" : "Play"}</button><input type="range" aria-label="Show until" min={0} max={g.slices} step={1} value={until} onChange={(e) => { setPlay(false); setUntil(+e.target.value); }} style={{ flex: 1, accentColor: "#ffd61a", padding: 0, border: 0 }} /><b style={{ width: 190, textAlign: "right" }}>until {utc(when(until), "min")} UTC</b></div>{pin && <PinDialog what={pin} onClose={() => setPin(null)} />}</div>;
}
