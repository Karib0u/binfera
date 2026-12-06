import { useEffect, useRef, useState } from "react";
import { ProgressTracker, type Estimate, type Step } from "../progressModel";
import type { Analysis } from "../types";

// One tracker per run, shared by the toolbar pill, the mobile header and the status bar, so each
// shows the same estimate. A compare view runs two analyses at once; a few more are kept for
// switching between files.
const trackers = new Map<string, ProgressTracker>();
function trackerFor(key: string) {
  let t = trackers.get(key);
  if (!t) {
    if (trackers.size >= 8) trackers.delete(trackers.keys().next().value!);
    trackers.set(key, (t = new ProgressTracker()));
  }
  return t;
}

/** The run's estimate, refreshed four times a second while it runs so a stalled bar keeps moving. */
function useEstimate(a: Analysis, runKey: string): Estimate {
  const [, tick] = useState(0);
  useEffect(() => {
    if (a.done) return;
    const id = setInterval(() => tick((x) => x + 1), 250);
    return () => clearInterval(id);
  }, [a.done, runKey]);
  return trackerFor(runKey).update(a, performance.now());
}


function Track({ fraction }: { fraction: number | null }) {
  return (
    <span className={"run-track" + (fraction === null ? " indeterminate" : "")} aria-hidden>
      <i style={fraction === null ? undefined : { width: `${Math.max(2, fraction * 100)}%` }} />
    </span>
  );
}

function Steps({ steps }: { steps: Step[] }) {
  return (
    <ol className="run-steps">
      {steps.map((s) => (
        <li key={s.id} className={s.state}>
          <span className="run-step-name">{s.name}</span>
          <span className="run-step-note">{s.state === "todo" ? "Waiting" : s.note}</span>
        </li>
      ))}
    </ol>
  );
}

const valueText = (e: Estimate) => e.label;

/**
 * The desktop toolbar's status: what is running and a progress line, opening onto the
 * steps. When the run ends the line fills, the pill says so for a moment, then steps aside.
 */
export function StatusPill({ a, runKey }: { a: Analysis; runKey: string }) {
  const e = useEstimate(a, runKey);
  const [open, setOpen] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const wasRunning = useRef(!a.done);
  const root = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!a.done) { wasRunning.current = true; setLeaving(false); return; }
    if (!wasRunning.current) return;
    setLeaving(true);
    const id = setTimeout(() => { setLeaving(false); wasRunning.current = false; setOpen(false); }, 1600);
    return () => clearTimeout(id);
  }, [a.done]);
  useEffect(() => {
    if (!open) return;
    const away = (ev: PointerEvent) => { if (!root.current?.contains(ev.target as Node)) setOpen(false); };
    const esc = (ev: KeyboardEvent) => { if (ev.key === "Escape") setOpen(false); };
    document.addEventListener("pointerdown", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("keydown", esc); };
  }, [open]);
  if (a.done && !leaving) return null;
  return (
    <div ref={root} className={"run-pill-wrap" + (leaving ? " leaving" : "")}>
      <button type="button" className="run-pill" aria-expanded={open} aria-haspopup="dialog" onClick={() => setOpen(!open)}
        role="progressbar" aria-label="Analysis progress" aria-valuemin={0} aria-valuemax={100}
        aria-valuenow={e.fraction === null ? undefined : Math.round(e.fraction * 100)} aria-valuetext={a.done ? "Done" : valueText(e)}>
        <span className="run-label">{a.done ? "Done" : e.label}</span>
        <Track fraction={a.done ? 1 : e.fraction} />
      </button>
      {open && (
        <div className="run-pop" role="dialog" aria-label="Analysis steps">
          <Steps steps={e.steps} />
          <p className="fine">Everything runs on your device. Nothing is uploaded.</p>
        </div>
      )}
    </div>
  );
}

/** The mobile header's progress: a hairline across the bottom of the header. */
export function ProgressLine({ a, runKey }: { a: Analysis; runKey: string }) {
  const e = useEstimate(a, runKey);
  if (a.done) return null;
  return (
    <div className={"bar" + (e.fraction === null ? " indeterminate" : "")} role="progressbar" aria-label="Analysis progress"
      aria-valuemin={0} aria-valuemax={100} aria-valuenow={e.fraction === null ? undefined : Math.round(e.fraction * 100)} aria-valuetext={valueText(e)}>
      <i style={e.fraction === null ? undefined : { width: `${Math.max(2, e.fraction * 100)}%` }} />
    </div>
  );
}

/** The status line's words while a run goes, kept current between analysis updates. */
export function RunLabel({ a, runKey }: { a: Analysis; runKey: string }) {
  return <>{useEstimate(a, runKey).label}</>;
}

/** The steps on their own, for the analysis card. */
export { Steps as RunSteps };
