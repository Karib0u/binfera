import { useEffect, useRef, useState } from "react";
import { listDemos, loadDemo, type DemoSample } from "./demos";
import { bytes } from "./workspace/labels";
import type { Target } from "./workspace/location";
import type { CompareState } from "./views/CompareView";
import { Tag } from "./views/FunctionDiff";
import Wordmark from "./Wordmark";
import ThemeToggle from "./ThemeToggle";
import RecentFiles from "./RecentFiles";
import LandingSamples from "./LandingSamples";
import LandingTour from "./LandingTour";
import BuildVersion from "./BuildVersion";
import GitHubStars from "./GitHubStars";
import HeroShot from "./HeroShot";
import { desktop } from "./project/client";
import type { Folder, Recent } from "./project/types";
import "./landing.css";

/** Where a file dragged over the page would go. */
type Aim = "analyze" | "a" | "b";

const REPO = "https://github.com/Karib0u/binfera";

function Slot({ side, label, file, over, disabled, onFile }: {
  side: "a" | "b"; label: string; file: File | null; over: boolean; disabled: boolean; onFile: (f: File) => void;
}) {
  return (
    <label className={"lp-slot" + (over ? " is-over" : "")} data-slot={side}>
      <input className="sr-only" type="file" disabled={disabled} onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ""; }} />
      <Tag side={side} />
      {file
        ? <><strong className="lp-slot-file" title={file.name}>{file.name}</strong><small>{bytes(file.size)}</small></>
        : <><strong>Drop, or <u>browse</u></strong><small>{label}</small></>}
    </label>
  );
}

/** One box takes the visitor's file; everything below it is for people who don't have one yet. */
export default function Landing({ onFile, compare, error, resume, link, onRaw, folder, onFolder, onFolderBack }: {
  /** Desktop: the folder opened before, to return to its tree. */
  folder?: Folder | null;
  onFolder?: (f: Folder) => void;
  onFolderBack?: () => void;
  onFile: (f: File, demo?: DemoSample, place?: Target) => void;
  compare: CompareState;
  error?: string | null;
  onRaw?: (format: "sc32" | "sc64") => void;
  /** The analysis still open behind this page, to return to. */
  resume?: { name: string; detail: string; go: () => void } | null;
  /** The place a shared or reloaded URL names: it can only be shown once the file is opened again. */
  link?: Target;
}) {
  const [comparing, setComparing] = useState(() => !!(compare.a || compare.b));
  const [aim, setAim] = useState<Aim | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState<string | null>(null);
  const [samples, setSamples] = useState<DemoSample[]>([]);
  const fileInput = useRef<HTMLInputElement>(null);
  // The header is clear over the hero and turns frosted once the page moves under it.
  const [scrolled, setScrolled] = useState(false);
  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  // Once the hero's file box has scrolled away, the header's button takes over its job.
  const [heroGone, setHeroGone] = useState(false);
  useEffect(() => {
    const box = document.querySelector(".lp-hero-work");
    if (!box || typeof IntersectionObserver !== "function") return;
    const io = new IntersectionObserver(([e]) => setHeroGone(!e.isIntersecting && e.boundingClientRect.top < 0));
    io.observe(box);
    return () => io.disconnect();
  }, []);
  const chooseFile = () => { setComparing(false); if (desktop) void pickNative(); else fileInput.current?.click(); };
  // The phone menu: closes on a pick, on Escape, and when the page grows wide again.
  const [menu, setMenu] = useState(false);
  useEffect(() => {
    if (!menu) return;
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") setMenu(false); };
    const wide = matchMedia("(min-width: 761px)");
    const resize = () => { if (wide.matches) setMenu(false); };
    window.addEventListener("keydown", key);
    wide.addEventListener("change", resize);
    return () => { window.removeEventListener("keydown", key); wide.removeEventListener("change", resize); };
  }, [menu]);
  const goTo = (...ids: string[]) => {
    setMenu(false);
    const el = ids.map((id) => document.getElementById(id)).find(Boolean);
    (el?.closest("section") ?? el)?.scrollIntoView({ behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth" });
  };
  useEffect(() => { listDemos().then(setSamples); }, []);

  const attempt = async (id: string, work: () => Promise<void>) => {
    setNotice(null);
    setLoading(id);
    try {
      await work();
    } catch (e) {
      setNotice(String((e as Error).message ?? e));
    } finally {
      setLoading(null);
    }
  };
  // The desktop build opens files with the system dialog, which also tells the history where they are.
  const pickNative = (expect?: string) => attempt("pick", async () => {
    const picked = await desktop!.pick(expect);
    if (picked) onFile(picked.file);
  });
  const pickFolder = () => attempt("folder", async () => {
    const picked = await desktop!.pickFolder();
    if (picked) onFolder?.(picked);
  });
  const reopen = (r: Recent) => attempt("recent:" + r.sha256, async () => onFile(await desktop!.open(r)));
  const trySample = (s: DemoSample) => attempt(s.id, async () => onFile(await loadDemo(s), s));
  // The hero shows the WannaCry overview; this opens the sample on that same screen.
  const openShot = () => attempt("shot", async () => {
    const s = samples.find((d) => d.id === "wannacry") ?? (await listDemos()).find((d) => d.id === "wannacry");
    if (!s) throw new Error("The WannaCry sample is unavailable.");
    onFile(await loadDemo(s), s);
  });
  // A small harmless program bundled with the site (see demo/), so people can try the tool without a binary.
  const tryHarmless = () => attempt("harmless", async () => {
    const res = await fetch(`${import.meta.env.BASE_URL}demo.exe`);
    if (!res.ok) throw new Error(`demo sample unavailable (${res.status})`);
    onFile(new File([await res.blob()], "binfera-demo.exe"));
  });

  const running = compare.stage !== null;
  const aimOf = (target: EventTarget): Aim => {
    const slot = (target as Element).closest("[data-slot]")?.getAttribute("data-slot");
    if (slot === "a" || slot === "b") return slot;
    if (!comparing) return "analyze";
    return !compare.a ? "a" : "b";
  };
  // The whole page takes files: one goes to the open tab, two are compared.
  const drop = (e: React.DragEvent) => {
    e.preventDefault();
    setAim(null);
    setNotice(null);
    const files = [...e.dataTransfer.files];
    if (!files.length) return;
    if (files.length > 2) return setNotice("Drop one file to analyze it, or two to compare them.");
    if (files.length === 2) return void compare.run(files[0], files[1]);
    const to = aimOf(e.target);
    if (to === "analyze") return onFile(files[0]);
    if (!running) (to === "a" ? compare.setA : compare.setB)(files[0]);
  };
  const linkedAddress = !link?.demo && typeof link?.sel === "number" ? link.sel : null;

  return (
    <div
      className="lp"
      onDragOver={(e) => { e.preventDefault(); setAim(aimOf(e.target)); }}
      onDragLeave={(e) => { if (!e.currentTarget.contains(e.relatedTarget as Node)) setAim(null); }}
      onDrop={drop}
    >
      <header className={"lp-nav" + (scrolled || menu ? " is-scrolled" : "")}>
        <div className="lp-nav-left">
          <div className="brand sm"><Wordmark /></div>
          {!desktop && (
            <nav className="lp-nav-links" aria-label="Main">
              <button type="button" className="lp-navlink" onClick={() => goTo("lp-pick-title", "lp-example-title")}>Samples</button>
              <button type="button" className="lp-navlink" onClick={() => goTo("lp-features")}>Features</button>
              <a className="lp-navlink" href="https://docs.binfera.io/">Docs</a>
            </nav>
          )}
        </div>
        <div className="lp-nav-right">
          {resume && (
            <button type="button" className="lp-resume" onClick={resume.go} title={`Back to ${resume.name} · ${resume.detail}`} aria-label={`Back to ${resume.name}`}>
              <span><span className="lp-resume-verb">Back to </span>{resume.name}</span> <span aria-hidden>→</span>
            </button>
          )}
          <GitHubStars repo={REPO} />
          <ThemeToggle />
          {!desktop && (heroGone
            ? <button type="button" className="lp-nav-cta is-primary" onClick={chooseFile}>Choose a file</button>
            : <a className="lp-nav-cta" href={`${REPO}/releases`} target="_blank" rel="noreferrer">Download</a>)}
          {!desktop && (
            <button type="button" className="lp-menu-btn" aria-expanded={menu} aria-controls="lp-menu" aria-label={menu ? "Close menu" : "Open menu"} onClick={() => setMenu(!menu)}>
              <svg viewBox="0 0 24 24" aria-hidden>{menu ? <path d="M6 6l12 12M18 6 6 18" /> : <path d="M4 8h16M4 16h16" />}</svg>
            </button>
          )}
        </div>
        {menu && (
          <div className="lp-menu" id="lp-menu">
            <button type="button" onClick={() => goTo("lp-pick-title", "lp-example-title")}>Samples</button>
            <button type="button" onClick={() => goTo("lp-features")}>Features</button>
            <a href="https://docs.binfera.io/">Docs</a>
            <a href={REPO} target="_blank" rel="noreferrer">GitHub</a>
            <a href={`${REPO}/releases`} target="_blank" rel="noreferrer">Download the desktop app</a>
          </div>
        )}
      </header>

      <main>
        <section className={"lp-hero" + (desktop ? "" : " lp-hero-web")}>
          <div className="lp-hero-text">
            <a className="lp-pill" href={REPO} target="_blank" rel="noreferrer">
              <span className="lp-pill-dot" aria-hidden />
              Free and open source, Apache 2.0
              <span className="lp-pill-arrow" aria-hidden>→</span>
            </a>
            <h1>See what a <span className="lp-o">binary</span> does.</h1>
            <p className="lp-lede">Decompiled C, capabilities, code origin and binary diffs for Windows, Linux and macOS executables, {desktop ? "right on this machine" : "right in your browser"}.</p>
            <ul className="lp-trust">
              <li>Nothing uploaded</li>
              {desktop ? <><li>Runs natively</li><li>Your notes are kept</li></> : <><li>No install</li><li>No account</li></>}
            </ul>
          </div>

          <div className="lp-hero-work">
            <div className="lp-work">
              <div className="lp-seg" role="tablist" aria-label="What to do" style={{ "--seg": comparing ? 1 : 0 } as React.CSSProperties}>
                <span className="lp-seg-pill" aria-hidden />
                <button type="button" role="tab" id="lp-tab-analyze" aria-controls="lp-analyze" aria-selected={!comparing} onClick={() => setComparing(false)}>Analyze a file</button>
                <button type="button" role="tab" id="lp-tab-compare" aria-controls="lp-compare" aria-selected={comparing} onClick={() => setComparing(true)}>Compare two files</button>
              </div>

              <div className="lp-panel" id="lp-analyze" role="tabpanel" aria-labelledby="lp-tab-analyze" hidden={comparing}>
                <label className={"lp-drop" + (aim === "analyze" ? " is-over" : "")}>
                  <input ref={fileInput} className="sr-only" type="file" onClick={desktop ? (e) => { e.preventDefault(); void pickNative(); } : undefined} onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ""; }} />
                  <span className="lp-drop-icon" aria-hidden>
                    <svg viewBox="0 0 24 24"><path d="M12 15V4M7.5 8.5 12 4l4.5 4.5" /><path d="M5 14v3.5A2.5 2.5 0 0 0 7.5 20h9a2.5 2.5 0 0 0 2.5-2.5V14" /></svg>
                  </span>
                  <strong><span className="lp-mouse">Drop a binary to analyze</span><span className="lp-touch">Pick a binary to analyze</span></strong>
                  <span className="lp-drop-sub">Decompiled C, capabilities and code origin in seconds. The file stays on this {desktop ? "machine" : "device"}.</span>
                  <span className="lp-cta">{loading === "pick" ? "Opening…" : "Choose a file"}</span>
                  <span className="lp-fmt">{["PE", "ELF", "Mach-O", ".NET", "shellcode", "zip", "7z"].map((f) => <i key={f}>{f}</i>)}</span>
                </label>
                {desktop && (
                  <p className="lp-folder">
                    <button type="button" onClick={pickFolder} disabled={loading !== null}>{loading === "folder" ? "Scanning…" : "Open a folder…"}</button>
                    {folder && <button type="button" onClick={onFolderBack}>Back to {folder.name}</button>}
                  </p>
                )}
              </div>

              <div className="lp-panel" id="lp-compare" role="tabpanel" aria-labelledby="lp-tab-compare" hidden={!comparing}>
                <div className="lp-slots">
                  <Slot side="a" label="Older or reference" file={compare.a} over={aim === "a"} disabled={running} onFile={compare.setA} />
                  <Slot side="b" label="To compare" file={compare.b} over={aim === "b"} disabled={running} onFile={compare.setB} />
                </div>
                {compare.stage ? (
                  <div className="lp-progress" role="status">
                    <span>{compare.stage.label}…</span>
                    <button type="button" onClick={compare.cancel}>Cancel</button>
                  </div>
                ) : (
                  <button type="button" className="lp-cta lp-go" disabled={!compare.a || !compare.b} onClick={() => compare.run(compare.a, compare.b)}>Compare</button>
                )}
              </div>
            </div>

            {(error || notice) && <p className="error lp-message" role="alert">{error ?? notice}</p>}
            {compare.error && <p className="error lp-message" role="alert">{compare.error}</p>}
            {error && onRaw && (
              <div className="lp-message">
                <p>Know this is raw code? Choose its architecture to bypass detection, then adjust the start offset if needed.</p>
                <button className="ghost" onClick={() => onRaw("sc32")}>Open as raw x86</button>{" "}
                <button className="ghost" onClick={() => onRaw("sc64")}>Open as raw x64</button>
              </div>
            )}
            {linkedAddress !== null && !error && <p className="fine lp-message">This link points to function 0x{linkedAddress.toString(16)}. Open the same file to return to it.</p>}
          </div>

          {!desktop && <HeroShot onOpen={openShot} busy={loading === "shot"} />}
        </section>

        <RecentFiles busy={loading !== null} onOpen={reopen} onLocate={(r) => pickNative(r.sha256)} onError={setNotice} />

        {comparing ? (
          <section className="lp-section" aria-labelledby="lp-example-title">
            <div className="lp-head">
              <h2 id="lp-example-title">No files? Try an <span className="lp-o">example</span>.</h2>
              <p>Two harmless builds of one small program.</p>
            </div>
            <div className="lp-cabinet lp-versus">
              <div className="lp-match">
                <div className="lp-fighter"><img src="/mark.png" alt="" /><code>demo-v1.exe</code></div>
                <div className="lp-vs">VS</div>
                <div className="lp-fighter"><img src="/mark.png" alt="" /><code>demo-v2.exe</code></div>
              </div>
              {/* Real engine output, copied here. Re-copy it if the compare example changes. */}
              <div className="lp-result">
                <div><b>80.4%</b> <span>similar</span></div>
                <p>3 new · 4 changed · 8 unchanged functions</p>
                <button type="button" className="lp-start" onClick={compare.example} disabled={running}>Open this comparison →</button>
              </div>
            </div>
          </section>
        ) : (
          <LandingSamples samples={samples} loading={loading} onSample={trySample} onHarmless={tryHarmless} own={!desktop && (
            <p className="lp-own">
              <label className="lp-ghost">
                <input className="sr-only" type="file" onChange={(e) => { const f = e.target.files?.[0]; if (f) onFile(f); e.target.value = ""; }} />
                Open your own file
              </label>
              <span>The file stays on this device.</span>
            </p>
          )} />
        )}

        {!desktop && <LandingTour />}
      </main>

      {/* The last word before the footer: the same two ways in as the hero. */}
      <section className="lp-close" aria-labelledby="lp-close-title">
        <h2 id="lp-close-title">See what your binary <span className="lp-o">does</span>.</h2>
        <p>Decompiled C, capabilities and code origin in seconds. {desktop ? "Everything stays on this machine." : "Nothing to install, nothing uploaded."}</p>
        <div className="lp-close-cta">
          <button type="button" className="lp-cta" onClick={() => { setComparing(false); if (desktop) void pickNative(); else fileInput.current?.click(); }}>Choose a file</button>
          <button type="button" className="lp-ghost" onClick={openShot} disabled={loading !== null}>{loading === "shot" ? "Opening…" : "Try the WannaCry demo →"}</button>
        </div>
      </section>

      <footer className="lp-foot">
        <div className="lp-foot-top">
          <div className="lp-foot-brand">
            <div className="brand sm"><Wordmark /></div>
            <p>See what a binary does: decompiled C, capabilities and code origin, on your own machine.</p>
            <a className="lp-pill" href={REPO} target="_blank" rel="noreferrer"><span className="lp-pill-dot" aria-hidden />Free and open source, Apache 2.0</a>
          </div>
          <nav className="lp-foot-cols" aria-label="Footer">
            <div>
              <h3>Product</h3>
              <button type="button" className="lp-not-phone" onClick={() => { setComparing(false); scrollTo({ top: 0, behavior: "smooth" }); }}>Analyze a file</button>
              <button type="button" className="lp-not-phone" onClick={() => { setComparing(true); scrollTo({ top: 0, behavior: "smooth" }); }}>Compare two files</button>
              <a href={`${REPO}/releases`} target="_blank" rel="noreferrer">Desktop app</a>
              {!desktop && <a href="https://docs.binfera.io/">Docs</a>}
            </div>
            <div>
              <h3>Resources</h3>
              {!desktop && <a href="https://docs.binfera.io/getting-started/">Quickstart</a>}
              {!desktop && <a href="https://docs.binfera.io/faq/">FAQ</a>}
              <a href={`${REPO}/blob/main/docs/benchmarks.md`} target="_blank" rel="noreferrer">Benchmarks</a>
              <a href={`${REPO}/blob/main/CHANGELOG.md`} target="_blank" rel="noreferrer">Changelog</a>
            </div>
            <div>
              <h3>Project</h3>
              <a href={REPO} target="_blank" rel="noreferrer">GitHub</a>
              <a href={`${REPO}/releases`} target="_blank" rel="noreferrer">Releases</a>
              <a href={`${REPO}/blob/main/LICENSE`} target="_blank" rel="noreferrer">License</a>
            </div>
            <div>
              <h3>From the author</h3>
              <a className="lp-foot-sister" href="https://rustinel.io" target="_blank" rel="noreferrer"><b>Rustinel</b><small>Open-source EDR</small></a>
              <a href="https://github.com/Karib0u" target="_blank" rel="noreferrer">Karib0u on GitHub</a>
            </div>
          </nav>
        </div>
        <div className="lp-foot-bottom">
          <p>Built by <a href="https://github.com/Karib0u" target="_blank" rel="noreferrer">Karib0u</a>, a malware analyst of 10+ years. Decompiler: Ghidra's C++ core. Rules: capa.</p>
          <BuildVersion short />
        </div>
      </footer>
    </div>
  );
}
