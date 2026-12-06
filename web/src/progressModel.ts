import type { Analysis } from "./types";

/**
 * The analysis progress shown in the toolbar: what is running and how far along the whole run is.
 * It gives no time left: one function can take seconds or a quarter of the run, and nothing about
 * it says which beforehand (Hive has one that takes 15 seconds), so any figure would swing.
 *
 * The bar measures time, not stages: `elapsed / (elapsed + remaining)`, with `remaining` the
 * longest of the tracks still running (decompiling, capability matching, code origin), each
 * estimated from how fast it has gone so far. Until there is something to measure (downloads,
 * finding functions, the first decompiled functions) the bar is indeterminate rather than a guess.
 * Decompiling is measured in instructions, not functions: one large function can cost what a
 * thousand thunks do.
 */

type Tracked = Pick<Analysis,
  "loading" | "ready" | "image" | "size" | "order" | "functions" | "weights" | "shards" | "shardWork" | "settled" | "done" |
  "engineProgress" | "capa" | "capaError" | "capaTooLarge" | "family" | "familyError" | "familyRunning" | "tooLarge" | "decompileError">;

export type StepState = "todo" | "active" | "done";
export interface Step { id: "download" | "recover" | "decompile" | "capa" | "family"; name: string; state: StepState; note: string; fraction: number | null }

export interface Estimate {
  /** 0 to 1, or null while there is nothing yet to measure (show an indeterminate bar). */
  fraction: number | null;
  /** What is happening now, e.g. "Decompiling · 1,240 of 1,738". */
  label: string;
  steps: Step[];
}

/** Decompiling time grows about in step with a function's size (measured over the demo samples). */
const cost = (weight: number) => Math.max(1, weight);
/** Capability matching per function, relative to extracting its features. */
const MATCH_PER_EXTRACT = 0.5;

const n = (v: number) => v.toLocaleString("en-US");

/** Follows one analysis; feed it every snapshot (and a timer tick) with the time in milliseconds. */
export class ProgressTracker {
  private startedAt: number | null = null;
  private decompileFrom: number | null = null;
  private shardSeen: { done: number; at: number }[] = [];
  private history: [number, number, number][] = [];
  private shown: number | null = null;
  private lastAt: number | null = null;
  private capaPhase: { phase: string; at: number } | null = null;

  update(a: Tracked, now: number): Estimate {
    this.startedAt ??= now;
    const dt = this.lastAt === null ? 0 : now - this.lastAt;
    this.lastAt = now;

    // Decompiling, in cost units: every listed function, and those finished (a retry pending is not).
    const weights = a.weights;
    let total = 0, finished = 0, left = 0;
    for (const address of a.order) {
      const c = cost(weights?.get(address) ?? 1);
      total += c;
      const f = a.functions.get(address);
      if (f && !f.retry_pending) finished += c; else left++;
    }
    const listed = a.order.length > 0;
    if (listed && this.decompileFrom === null) this.decompileFrom = now;
    // Each worker goes at its own pace through what it was dealt, and the slowest one decides
    // when decompiling ends. Without per-worker figures (desktop runs one process), the whole.
    let decompileLeft: number | null = null;
    const elapsed = this.decompileFrom === null ? 0 : now - this.decompileFrom;
    if (a.settled) decompileLeft = 0;
    else if (listed && elapsed >= 800 && finished >= total * 0.02) {
      const work = a.shardWork && a.shardWork.length === (a.shards ?? 1) && a.shardWork.every(Boolean) ? a.shardWork : [{ planned: total, done: finished }];
      // Workers run at the same speed per instruction, so the rate is pooled: a worker deep in
      // one huge function has finished little, but is not slower. A worker that is through counts
      // its time only until it finished.
      // Work counts when a function finishes, so the rate is over the time that finished work
      // took (up to each worker's last finish), and each worker is credited for the time it has
      // spent on the function it is in.
      let busy = 0, through = 0;
      work.forEach((w, i) => {
        if (w.done !== this.shardSeen[i]?.done) this.shardSeen[i] = { done: w.done, at: now };
        busy += this.shardSeen[i].at - this.decompileFrom!;
        through += Math.min(w.done, w.planned);
      });
      // Decompiling slows as a run goes on (larger functions, a fuller memory), so a slower recent
      // rate pulls the estimate down: better a little late than early.
      const h = this.history;
      if (!h.length || now - h[h.length - 1][0] >= 250) h.push([now, through, busy]);
      const from = now - Math.max(3000, 0.4 * elapsed);
      while (h.length > 2 && h[1][0] <= from) h.shift();
      const overall = busy > 0 ? through / busy : 0;
      const [, t0, b0] = h[0];
      const recent = busy - b0 > 0 && through > t0 ? (through - t0) / (busy - b0) : overall * 0.5;
      // Recent rates are noisy (one large function is a lot of work at once), so only halfway.
      const rate = Math.min(overall, (overall + recent) / 2);
      decompileLeft = rate > 0 ? Math.max(0, ...work.map((w, i) => {
        const left = Math.max(0, w.planned - w.done);
        if (!left) return 0;
        const inFunction = now - this.shardSeen[i].at;
        // Past its estimate, a worker is still expected to need a while yet.
        return Math.max(left / rate - inFunction, inFunction * 0.25);
      })) : null;
    }

    // Capabilities: extraction then matching, each walking the functions.
    const capaDone = !!(a.capa || a.capaError || a.capaTooLarge);
    const cp = a.engineProgress?.capa;
    if (cp && cp.phase !== this.capaPhase?.phase) this.capaPhase = { phase: cp.phase, at: now };
    let capaLeft: number | null = capaDone ? 0 : null;
    if (!capaDone && cp && cp.total > 0 && cp.done > 0 && this.capaPhase) {
      const rate = cp.done / Math.max(1, now - this.capaPhase.at);
      if (cp.phase === "match") capaLeft = (cp.total - cp.done) / rate;
      else if (cp.phase === "extract") capaLeft = (cp.total - cp.done) / rate + cp.total * MATCH_PER_EXTRACT / rate;
    }

    // The whole run, from the time it has taken and the longest track still going.
    const running = [decompileLeft, capaLeft].filter((v): v is number => v !== null);
    const known = decompileLeft !== null && (capaDone || capaLeft !== null || decompileLeft > 0);
    let target: number | null = null;
    if (a.done) target = 1;
    else if (known) {
      const remaining = Math.max(...running);
      const elapsed = now - this.startedAt;
      target = elapsed / (elapsed + remaining);
    }
    // Shown: eases toward the target, never back. Once determinate it stays so, and if the
    // estimate stalls it keeps creeping, slowly, so the bar never looks frozen.
    if (a.done) this.shown = 1;
    else if (target !== null || this.shown !== null) {
      // The first estimate is shown as it is: the bar starts where the run is, not at zero.
      const from = this.shown ?? Math.min(0.99, target ?? 0);
      const goal = Math.min(0.99, target ?? from);
      const next = goal > from ? from + (goal - from) * Math.min(1, dt / 500 || 1) : from + (0.99 - from) * Math.min(1, dt / 90000);
      this.shown = Math.max(from, next);
    }

    return { fraction: this.shown, label: label(a, left, capaDone), steps: steps(a, finished, total, capaDone) };
  }
}

function label(a: Tracked, left: number, capaDone: boolean): string {
  if (!a.ready) return a.loading?.label ?? (a.image ? "Reading the file" : "Getting ready");
  const listed = a.order.length;
  if (!listed) return a.engineProgress?.recovery === "decompiler" ? "Preparing the decompiler…" : "Finding functions…";
  if (!a.settled) {
    const shards = a.shards ?? 1;
    if (left > 0 && left <= Math.max(3, shards) && a.functions.size > listed * 0.5) return `Finishing up · ${left} ${left === 1 ? "function" : "functions"} left`;
    return `Decompiling · ${n(Math.min(a.functions.size, listed))} of ${n(listed)}`;
  }
  const retrying = [...a.functions.values()].filter((f) => f.retry_pending).length;
  if (retrying) return `Retrying ${n(retrying)} large ${retrying === 1 ? "function" : "functions"}`;
  const cp = a.engineProgress?.capa;
  if (!capaDone) return cp && cp.total ? `Matching capabilities · ${n(cp.done)} of ${n(cp.total)}` : "Matching capabilities…";
  if (a.familyRunning) return "Matching code origin…";
  return "Finishing up…";
}

/** The steps on their own, for the analysis card. */
export function progressSteps(a: Tracked): Step[] {
  let total = 0, finished = 0;
  for (const address of a.order) {
    const c = cost(a.weights?.get(address) ?? 1);
    total += c;
    const f = a.functions.get(address);
    if (f && !f.retry_pending) finished += c;
  }
  return steps(a, finished, total, !!(a.capa || a.capaError || a.capaTooLarge));
}

function steps(a: Tracked, finished: number, total: number, capaDone: boolean): Step[] {
  const downloading = !a.ready;
  const listed = a.order.length;
  const cp = a.engineProgress?.capa;
  const out: Step[] = [];
  if (a.loading || downloading) {
    out.push({ id: "download", name: "Engine and rules", state: downloading ? "active" : "done",
      note: downloading ? a.loading?.label ?? "Reading the file" : "Cached by your browser after the first visit", fraction: downloading ? a.loading?.fraction ?? null : 1 });
  }
  out.push({ id: "recover", name: "Find functions", state: downloading ? "todo" : listed ? "done" : "active",
    note: listed ? `${n(listed)} found` : a.engineProgress?.recovery === "decompiler" ? "Preparing the decompiler" : "Reading the code", fraction: null });
  out.push({ id: "decompile", name: "Decompile", state: a.settled ? "done" : listed ? "active" : "todo",
    note: a.decompileError ? "Unavailable for this file" : listed ? `${n(Math.min(a.functions.size, listed))} of ${n(listed)}` : "Waiting for the function list",
    fraction: listed && total ? finished / total : null });
  out.push({ id: "capa", name: "Match capabilities", state: capaDone ? "done" : downloading ? "todo" : "active",
    note: a.capaError ? "Failed" : a.capaTooLarge ? "Too large for the browser" : a.capa ? `${n(a.capa.rules.filter((r) => !r.lib).length)} matched`
      : cp?.phase === "match" ? `Matching rules · ${n(cp.done)} of ${n(cp.total)} functions`
      : cp?.phase === "extract" ? `Reading features · ${n(cp.done)} of ${n(cp.total)} functions` : "Reading the code",
    fraction: capaDone ? 1 : cp && cp.total ? (cp.phase === "match" ? (1 + cp.done / cp.total * MATCH_PER_EXTRACT) / (1 + MATCH_PER_EXTRACT) : cp.done / cp.total / (1 + MATCH_PER_EXTRACT)) : null });
  if (a.familyRunning || a.family || a.familyError) {
    out.push({ id: "family", name: "Code origin", state: a.familyRunning ? "active" : "done", note: a.familyError ? "Failed" : a.family ? "Matched" : "Comparing with packs", fraction: null });
  }
  return out;
}
