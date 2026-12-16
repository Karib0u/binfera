import { useEffect, useRef, useState } from "react";
import { useTheme } from "./theme";

const REPO = "https://github.com/Karib0u/binfera";

const FEATURES = [
  // The overview ("Know what it is") is the hero's live picture, so the tour starts after it.
  { title: "Read every function", image: "code", alt: "A decompiled function beside its control-flow graph, with the capabilities it matches",
    text: "Typed C with named Windows constants and resolved APIs, plus assembly, listing, control flow, call graph and hex in synced panes, sorted by what matters first." },
  { title: "Work with your AI agent", badge: "Desktop app", image: "ai", alt: "The agent panel open beside a decompiled function in the desktop app",
    text: "Run Claude Code, Codex, Mistral Vibe or any MCP agent beside the code. It reads the analysis through Binfera and saves names, comments and reports. Every run can be undone." },
  { title: "See what changed", image: "compare", alt: "Two builds compared, with a changed function shown as a diff",
    text: "Compare two builds, with the changes worth a look first, down to the instruction." },
  { title: "Follow the data", image: "data", alt: "WannaCry's strings, each linked to the functions that use it",
    text: "Every string links to the functions using it, with library strings filtered out. Open any bytes in hex beside the code, or analyze embedded executables and overlays in one click." },
];

/** How long each feature stays up before the next, while nobody has picked one. */
const STEP_MS = 6500;

/**
 * What the product does: a compact list where the current feature opens with its text and a thin
 * progress line, and one screenshot beside it follows. It moves on by itself while the section is in
 * view, pauses while pointed at, and stops once someone picks a feature. On small screens each
 * feature sits above its own screenshot.
 */
export default function LandingTour() {
  const [shown, setShown] = useState(0);
  const [picked, setPicked] = useState(false);
  const [paused, setPaused] = useState(false);
  const [inView, setInView] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  // Each screenshot exists in both themes, so the app in the picture matches the page around it.
  const [theme] = useTheme();
  const suffix = theme === "dark" ? "-dark" : "";

  useEffect(() => {
    const el = root.current;
    if (!el || typeof IntersectionObserver !== "function") return;
    const io = new IntersectionObserver(([e]) => setInView(e.isIntersecting), { threshold: 0.4 });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const auto = inView && !picked && !paused && !matchMedia("(prefers-reduced-motion: reduce)").matches;
  useEffect(() => {
    if (!auto) return;
    const t = window.setTimeout(() => setShown((n) => (n + 1) % FEATURES.length), STEP_MS);
    return () => clearTimeout(t);
  }, [auto, shown]);

  return (
    <section className="lp-section" id="lp-features" aria-labelledby="lp-tour-title">
      <div className="lp-head">
        <h2 id="lp-tour-title">Built for the <span className="lp-o">first hours</span>. <span className="lp-dim">With an unknown file.</span></h2>
        <p>Read the code, work with your agent, see what changed and follow the data.</p>
      </div>
      <div ref={root} className="lp-tabs2" onPointerEnter={() => setPaused(true)} onPointerLeave={() => setPaused(false)}>
        <ol className="lp-steps">
          {FEATURES.map((f, i) => (
            <li key={f.image} className={"lp-step" + (i === shown ? " on" : "")}>
              <button type="button" aria-expanded={i === shown} onClick={() => { setPicked(true); setShown(i); }}>
                <h3>{f.title}{f.badge && <em>{f.badge}</em>}</h3>
                <span className="lp-step-body"><p>{f.text}</p></span>
                {i === shown && auto && <i key={shown} className="lp-step-progress" style={{ animationDuration: `${STEP_MS}ms` }} aria-hidden />}
              </button>
              <figure className="lp-step-shot"><img src={`/landing/${f.image}${suffix}.webp`} width="1600" height="903" loading="lazy" alt={f.alt} /></figure>
            </li>
          ))}
        </ol>
        <div className="lp-tourshot" aria-hidden>
          <div className="lp-tourshot-frame">
            {FEATURES.map((f, i) => (
              <img key={f.image} className={i === shown ? "on" : undefined} src={`/landing/${f.image}${suffix}.webp`} width="1600" height="903" loading="lazy" alt="" />
            ))}
          </div>
        </div>
      </div>

      <div className="lp-head lp-bento-head">
        <h2>Everything else, <span className="lp-dim">built in.</span></h2>
      </div>
      <div className="lp-bento">
        <div className="lp-card lp-card-fast">
          <span className="lp-card-icon" aria-hidden><svg viewBox="0 0 24 24"><path d="M13 3 5 14h6l-1 7 8-11h-6l1-7z" /></svg></span>
          <h3>Fast first look</h3>
          <p className="lp-big"><b>55<i>×</i></b><span>sooner to a function list</span></p>
          <div className="lp-race" aria-hidden>
            <div><span>Ghidra headless</span><i style={{ width: "100%" }} /></div>
            <div className="is-us"><span>binfera</span><i style={{ width: `${100 / 55}%` }} /></div>
          </div>
          <p>The median against Ghidra's headless analyzer, on PE, ELF and Mach-O files. <a href={`${REPO}/blob/main/docs/benchmarks.md`} target="_blank" rel="noreferrer">Caveats</a></p>
        </div>
        <div className="lp-card lp-card-formats">
          <span className="lp-card-icon" aria-hidden><svg viewBox="0 0 24 24"><path d="M6 3h8l4 4v14H6z" /><path d="M14 3v4h4M9 13h6M9 17h4" /></svg></span>
          <h3>Whatever you're handed</h3>
          <p>Directly or inside zip and 7z, on desktop, browser and mobile.</p>
          <div className="lp-chips">
            {["PE", "ELF", "Mach-O", ".NET", "shellcode", "zip", "7z"].map((f) => <span key={f}>{f}</span>)}
          </div>
          <div className="lp-chips lp-chips-dim">
            {["x86", "x64", "AArch64", "ARM32", "MIPS32"].map((f) => <span key={f}>{f}</span>)}
          </div>
        </div>
        <div className="lp-card lp-card-origin">
          <span className="lp-card-icon" aria-hidden><svg viewBox="0 0 24 24"><circle cx="11" cy="11" r="6.5" /><path d="M20 20l-4.4-4.4M11 8v6M8 11h6" /></svg></span>
          <h3>Code origin and libraries</h3>
          <p>Offline fingerprint packs, FLIRT and Function ID name library code and spot known malware families. Layer your own organization's packs locally.</p>
        </div>
        <div className="lp-card lp-card-emul">
          <span className="lp-card-icon" aria-hidden><svg viewBox="0 0 24 24"><rect x="6" y="6" width="12" height="12" rx="2" /><path d="M10 10h4v4h-4zM9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3" /></svg></span>
          <h3>Function emulation</h3>
          <p>From the command line or MCP, run a function on emulated memory. Sample code never executes on your CPU.</p>
        </div>
        <div className="lp-card lp-card-work">
          <span className="lp-card-icon" aria-hidden><svg viewBox="0 0 24 24"><path d="M6 4h12v16l-6-4-6 4z" /></svg></span>
          <h3>Your work stays</h3>
          <p>The desktop app keeps renames, comments and recent files, and browses whole folders of samples. <a href={`${REPO}/releases`} target="_blank" rel="noreferrer">Download</a></p>
        </div>
        <div className="lp-card lp-card-ci">
          <span className="lp-card-icon" aria-hidden><svg viewBox="0 0 24 24"><path d="m5 8 4 4-4 4M12 17h7" /></svg></span>
          <h3>Scripts and CI</h3>
          <p><code>binfera diff</code> checks builds in a pipeline, and Python bindings expose inspection and decompilation.</p>
          <pre className="lp-term" aria-hidden><span>$</span> binfera diff old.exe new.exe --json</pre>
        </div>
      </div>
    </section>
  );
}
