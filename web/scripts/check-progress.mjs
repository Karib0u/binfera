// The analysis progress model: indeterminate until there is something to measure, then a bar that
// follows time (not stages), never goes back, names what is happening, and fills on completion.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { stripTypes } from "./strip-types.mjs";

const js = stripTypes(await readFile(new URL("../src/progressModel.ts", import.meta.url), "utf8"));
const { ProgressTracker, progressSteps } = await import(`data:text/javascript;base64,${Buffer.from(js).toString("base64")}`);


const base = () => ({
  loading: null, ready: false, image: null, size: 1, order: [], functions: new Map(), weights: undefined, shards: 4, shardWork: undefined,
  settled: false, done: false, engineProgress: undefined, capa: null, capaError: null, capaTooLarge: null, family: null, familyError: null,
  familyRunning: false, tooLarge: null, decompileError: null,
});

// A deterministic program: 4 workers dealt functions by size, a few of them huge, decompiled one
// after another at a fixed number of instructions per millisecond, as the engine does.
let seed = 7;
const random = () => ((seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31);
const functions = Array.from({ length: 600 }, (_, i) => ({ address: 0x1000 + i * 16, weight: random() < 0.01 ? 4000 + Math.floor(random() * 6000) : 5 + Math.floor(random() ** 3 * 400) }));
const shards = [[], [], [], []];
const loads = [0, 0, 0, 0];
for (const f of [...functions].sort((x, y) => y.weight - x.weight)) {
  const i = loads.indexOf(Math.min(...loads));
  shards[i].push(f); loads[i] += f.weight;
}
const SPEED = 6; // instructions per millisecond
const DOWNLOAD = 800, RECOVERY = 2500, CAPA = 9000;
const finishAt = new Map();
shards.forEach((list) => { let t = DOWNLOAD + RECOVERY; for (const f of list.sort((x, y) => x.address - y.address)) finishAt.set(f.address, (t += f.weight / SPEED)); });
const decompiled = Math.max(...finishAt.values());
const END = Math.ceil((Math.max(decompiled, DOWNLOAD + CAPA) + 50) / 100) * 100;

const tracker = new ProgressTracker();
let last = 0, determinateAt = null, worst = 0;
const labels = new Set();
for (let t = 0; t <= END; t += 100) {
  const a = base();
  if (t < DOWNLOAD) a.loading = { label: "Downloading the analysis engine · 3 / 20 MB", fraction: t / DOWNLOAD, stage: "engine" };
  else a.ready = true;
  if (t >= DOWNLOAD + RECOVERY) {
    a.order = functions.map((f) => f.address);
    a.weights = new Map(functions.map((f) => [f.address, f.weight]));
    a.shardWork = shards.map((list) => ({ planned: list.reduce((s, f) => s + f.weight, 0), done: 0 }));
    shards.forEach((list, i) => { for (const f of list) if (finishAt.get(f.address) <= t) { a.functions.set(f.address, {}); a.shardWork[i].done += f.weight; } });
    a.settled = t >= decompiled;
  } else if (a.ready) a.engineProgress = { recovery: t < DOWNLOAD + RECOVERY - 600 ? "recover" : "decompiler" };
  if (a.ready) {
    const into = t - DOWNLOAD, total = functions.length;
    if (into >= CAPA) a.capa = { rules: [{ lib: false }, { lib: true }] };
    else if (into > CAPA * 0.3) a.engineProgress = { ...a.engineProgress, capa: { phase: "match", done: Math.floor(total * (into - CAPA * 0.3) / (CAPA * 0.7)), total } };
  }
  a.done = t >= END;
  const e = tracker.update(a, t);
  labels.add(e.label.replace(/[\d,]+/g, "#"));
  if (t < DOWNLOAD + RECOVERY) assert.equal(e.fraction, null, `nothing is measured yet at ${t} ms, so the bar is indeterminate`);
  if (e.fraction !== null) {
    determinateAt ??= t;
    assert.ok(e.fraction >= last, `the bar went back at ${t} ms`);
    last = e.fraction;
    if (!a.done) worst = Math.max(worst, Math.abs(e.fraction - t / END));
  } else assert.equal(determinateAt, null, "once determinate, the bar stays so");
}
assert.equal(last, 1, "a finished run fills the bar");
assert.ok(worst < 0.15, `the bar follows time within 15 points (worst ${worst.toFixed(3)})`);
for (const want of ["Downloading the analysis engine · # / # MB", "Finding functions…", "Preparing the decompiler…", "Decompiling · # of #"]) {
  assert.ok(labels.has(want), `says "${want}" (said ${[...labels].join(" | ")})`);
}

// The steps: what was found, what is left, and code origin only when it runs.
const steps = progressSteps({ ...base(), ready: true, order: [1, 2], weights: new Map([[1, 10], [2, 30]]), functions: new Map([[1, {}]]), engineProgress: { capa: { phase: "extract", done: 3, total: 10 } } });
assert.deepEqual(steps.map((s) => [s.id, s.state]), [["recover", "done"], ["decompile", "active"], ["capa", "active"]]);
assert.equal(steps[1].fraction, 0.25);
assert.equal(steps[2].note, "Reading features · 3 of 10 functions");
console.log(`Progress: indeterminate until measured, then follows time (worst ${Math.round(worst * 100)} points), never back, fills on completion: passed`);
