// Run the same Python-reference test in the browser engine's Emscripten target.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const output = execFileSync("cargo", [
  "test", "--locked", "-p", "binfera", "--test", "triage_model", "--profile", "wasm",
  "--target", "wasm32-unknown-emscripten", "--no-run", "--message-format=json",
], { cwd: new URL("../..", import.meta.url), encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] });
const artifact = output.trim().split("\n").map(line => JSON.parse(line))
  .find(item => item.reason === "compiler-artifact" && item.target.name === "triage_model" && item.executable);
assert.ok(artifact, "missing WASM test artifact");
const { default: createModule } = await import(pathToFileURL(artifact.executable).href);
const lines = [];
const module = await createModule({ print: line => lines.push(line) });
let status;
try { status = module.callMain([]); } catch (error) {
  if (typeof error?.status !== "number") throw error;
  status = error.status;
}
assert.equal(status ?? 0, 0, lines.join("\n"));
assert.ok(lines.some(line => line.includes("python_logits_are_bit_exact") && line.endsWith("ok")), lines.join("\n"));
console.log("Triage WASM: bit-exact Python logits passed");
