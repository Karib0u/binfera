import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { FILE_MAP, OVERVIEW_HTML } from "./heroSnapshot";

/**
 * The hero's picture: Binfera's real WannaCry overview, the screen the app opens on, rendered from a
 * frozen copy of its markup (heroSnapshot.ts). It uses the app's own stylesheet, so it is sharp at any
 * size and follows the theme, and it needs no engine, rules or fingerprint packs. Three points below
 * it; pointing at one outlines the part of the overview it is about.
 */

/** The width the overview was laid out at in the app; the copy is drawn at this width, then scaled. */
const APP_WIDTH = 1440;
/** How much of the app's height the frame shows before the fade. */
const APP_HEIGHT = 780;

// The copy's file title is drawn, not a heading: the page keeps one <h1>, the hero's own.
const HTML = OVERVIEW_HTML.replace("<h1>", '<div class="lp-live-title">').replace("</h1>", "</div>").replace("@@FM@@", FILE_MAP.runs.split(",").map((run) => {
  const [kind, n] = run.split(":");
  return Array.from({ length: Number(n) }, (_, i) => `<i class="fm-cell section-${kind}${i ? "" : " seg"}"></i>`).join("");
}).join(""));

const POINTS = [
  {
    title: "Know what it is",
    text: <>A strong match to <b>win.wannacryptor</b>, from code and strings, at 97% confidence.</>,
    target: ".origin-banner",
    icon: <><circle cx="11" cy="11" r="6.5" /><path d="M20 20l-4.4-4.4M11 8v6M8 11h6" /></>,
  },
  {
    title: "See what it does",
    text: <><b>31 capabilities</b> from capa rules, grouped by ATT&amp;CK tactic and tied to the code.</>,
    target: ".first-look .fl-row:nth-child(5)",
    icon: <><path d="M4 6h16M4 12h10M4 18h13" /><circle cx="19" cy="12" r="1.6" /></>,
  },
  {
    title: "Map the whole file",
    text: <>Every byte on one map: <b>sections</b>, entropy, functions and capabilities, one click from the code.</>,
    target: ".feature-map",
    icon: <><rect x="4" y="4" width="16" height="16" rx="2.5" /><path d="M4 10h16M10 10v10" /></>,
  },
];

type Box = { left: number; top: number; width: number; height: number };

export default function HeroShot({ onOpen, busy }: { onOpen: () => void; busy: boolean }) {
  const frame = useRef<HTMLDivElement>(null);
  const app = useRef<HTMLDivElement>(null);
  const [scale, setScale] = useState(0);
  const [active, setActive] = useState<number | null>(null);
  const [box, setBox] = useState<Box | null>(null);

  // Draw the copy at the app's width, then scale it to the frame.
  useLayoutEffect(() => {
    const el = frame.current;
    if (!el) return;
    const fit = () => setScale(el.clientWidth / APP_WIDTH);
    fit();
    const ro = new ResizeObserver(fit);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // The outline measures the real element, so it stays on target whatever the scale.
  useEffect(() => {
    const el = frame.current, t = active === null ? null : app.current?.querySelector(POINTS[active].target);
    if (!el || !t) return setBox(null);
    const f = el.getBoundingClientRect(), r = t.getBoundingClientRect();
    setBox({ left: r.left - f.left - 8, top: r.top - f.top - 6, width: r.width + 16, height: r.height + 12 });
  }, [active, scale]);

  return (
    <figure className="lp-shot">
      <div ref={frame} className={"lp-shot-frame" + (box ? " is-focus" : "")} style={{ "--s": scale, aspectRatio: `${APP_WIDTH} / ${APP_HEIGHT}` } as React.CSSProperties}>
        <div ref={app} className="lp-live" inert aria-hidden dangerouslySetInnerHTML={{ __html: HTML }} />
        <span className={"lp-shot-area" + (box ? " is-on" : "")} style={box ?? undefined} aria-hidden />
        <button type="button" className="lp-shot-hit" onClick={onOpen} disabled={busy}
          aria-label="Open the WannaCry demo: Binfera's overview of WannaCry, with a strong win.wannacryptor family match and 31 capabilities">
          <span className="lp-shot-open" aria-hidden>{busy ? "Opening…" : "Open the demo →"}</span>
        </button>
      </div>
      <ul className="lp-shot-points">
        {POINTS.map((p, i) => (
          <li key={i} onPointerEnter={() => setActive(i)} onPointerLeave={() => setActive(null)} className={active === i ? "is-on" : undefined}>
            <svg viewBox="0 0 24 24" aria-hidden>{p.icon}</svg>
            <h3>{p.title}</h3>
            <p>{p.text}</p>
          </li>
        ))}
      </ul>
    </figure>
  );
}
