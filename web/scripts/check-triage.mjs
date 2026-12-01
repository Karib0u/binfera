// The function list's triage order: importance, bottom-up depth and the examined / documented progress.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { build } from "esbuild";
import { fileURLToPath } from "node:url";

const bundle = async (entry) => {
  const out = await build({ entryPoints: [fileURLToPath(new URL(entry, import.meta.url))], bundle: true, format: "esm", write: false, logLevel: "error" });
  return await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString("base64")}`);
};
const { importance, compareImportance, callDepths, progress, triageFunctions, triageScore } = await bundle("../src/triage.ts");

// main -> payload -> (crypt, send) ; crypt -> helper ; helper <-> loop (a cycle) ; lib is library code.
const fns = [
  { address: 1, calls: [2] },
  { address: 2, calls: [3, 4] },
  { address: 3, calls: [5] },
  { address: 4, calls: [] },
  { address: 5, calls: [6] },
  { address: 6, calls: [5] },
  { address: 7, calls: [] },
];
const depth = callDepths(fns);
assert.equal(depth.get(4), 0, "a leaf is depth 0");
assert.ok(depth.get(3) > depth.get(5), "a caller sits above its callee");
assert.equal(depth.get(2), 1 + Math.max(depth.get(3), depth.get(4)));
assert.equal(depth.get(1), 1 + depth.get(2));
assert.equal(depth.size, fns.length, "a cycle terminates and every function gets a depth");
const chain = Array.from({ length: 50000 }, (_, i) => ({ address: i, calls: i ? [i - 1] : [] }));
assert.equal(callDepths(chain).get(49999), 49999, "a very deep chain does not overflow the stack");

const vector = () => Array(33).fill(0);
const network = vector();
network[21] = 2;
network[26] = 1;
const profiles = new Map([
  [4096, { features: vector(), sites: [[4096, "35"]] }],
  [8192, { features: network, sites: [] }],
  [8193, { features: network, sites: [], library: true }],
]);
const pre = importance(profiles);
assert.deepEqual(pre.get(8192).reasons.map(({label}) => label), ["network APIs", "runtime loader"]);
assert.deepEqual([...profiles.keys()].sort((a, b) => compareImportance(pre, a, b)), [8192, 8193, 4096]);
const rule = (name, addresses, more = {}) => ({ name, addresses, scope: "function", namespace: null, lib: false, ...more });
const post = importance(profiles, [
  rule("behavior", [4096, 4099], { scope: "instruction" }),
  rule("block", [4099], { scope: "basic block" }),
  rule("invalid ownership", [4097]),
  rule("family", [8192], { namespace: "malware-family" }),
  rule("family child", [8192], { namespace: "malware-family/example" }),
  rule("resolve function by FIN8 fasthash", [8192]),
  rule("resolve function by Brute Ratel Badger hash", [8192]),
  rule("library", [8192], { lib: true }),
  rule("subscope", [8192], { subscope: true }),
  rule("file", [8192], { scope: "file" }),
]);
assert.equal(post.get(4096).reasons[0].label, "2 capabilities");
assert.ok(post.get(4096).score > post.get(8192).score, "completed capa promotes the function with two eligible rules");
assert.deepEqual(post.get(8192), importance(profiles, []).get(8192), "post-capa ignores family, library and file rules");
assert.ok(compareImportance(post, 9999, 8192) > 0, "entries without native profiles follow learned scores");

const hidden = triageFunctions({ order: [1, 2], functions: new Map([[2, { calls: [9] }]]) }, new Map([[1, [2]]]));
assert.deepEqual(hidden, [{ address: 1, calls: [2] }, { address: 2, calls: [9] }]);

const fixture = readFileSync(new URL("../../binfera/tests/fixtures/triage/logits.csv", import.meta.url), "utf8");
const bits = new DataView(new ArrayBuffer(8));
let maxError = 0;
for (const line of fixture.trimEnd().split("\n")) {
  if (line.startsWith("#")) continue;
  const fields = line.split(",");
  const features = fields.slice(0, -2).map(Number);
  for (const phase of [0, 1]) {
    const expected = BigInt(`0x${fields[34 + phase]}`);
    bits.setBigUint64(0, expected);
    const actual = triageScore(features, phase === 1).score;
    maxError = Math.max(maxError, Math.abs(actual - bits.getFloat64(0)));
    bits.setFloat64(0, actual);
    assert.equal(bits.getBigUint64(0), expected, `Python logit for phase ${phase}: ${line}`);
  }
}
assert.ok(maxError < 1e-12);

const p = progress([1, 2, 3, 4], new Set([4]), (ad) => ad <= 2, (ad) => ad === 2 || ad === 4);
assert.deepEqual(p, { total: 3, examined: 2, documented: 1 }, "library functions are not counted");
console.log("Triage: bit-exact Python logits, two-phase ranking, bottom-up depth and progress: passed");
