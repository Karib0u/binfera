import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import createBinfera from "../src/wasm/binfera.js";

const root = new URL("../../", import.meta.url);
const repository = fileURLToPath(root);
const fixtures = new URL("binfera/tests/fixtures/packing-v1/", root);
const lab = process.env.BINFERA_PACKING_FIXTURES;
const cases = JSON.parse(readFileSync(new URL("portable.json", fixtures), "utf8"))
  .map(test => ({ ...test, file: join(repository, test.path) }));
if (lab) {
  cases.push(...JSON.parse(readFileSync(new URL("lab.json", fixtures), "utf8"))
    .map(test => ({ ...test, file: join(lab, test.path) })));
}

let binary = process.env.BINFERA_NATIVE;
if (!binary) {
  execFileSync("cargo", ["build", "--locked", "-p", "binfera-cli"], { cwd: root, stdio: "inherit" });
  binary = join(repository, "target", "debug", process.platform === "win32" ? "binfera.exe" : "binfera");
}

const wasmBinary = readFileSync(new URL("../src/wasm/binfera.wasm", import.meta.url));
async function wasm(bytes, command) {
  const lines = [];
  const runtime = await createBinfera({ wasmBinary, print: line => lines.push(line) });
  runtime.FS.writeFile("/sample", bytes);
  let status;
  try {
    status = runtime.callMain(["/sample", command, "--json"]);
  } catch (error) {
    if (typeof error?.status !== "number") throw error;
    status = error.status;
  }
  assert.equal(status ?? 0, 0, lines.join("\n"));
  return JSON.parse(lines.join("\n")).packed;
}

function native(file, command) {
  return JSON.parse(execFileSync(binary, [file, command, "--json"], { encoding: "utf8", maxBuffer: 8 << 20 })).packed;
}

for (const test of cases) {
  const bytes = readFileSync(test.file);
  assert.equal(createHash("sha256").update(bytes).digest("hex"), test.sha256, test.name);
  const output = native(test.file, "--packing");
  assert.equal(output?.kind ?? null, test.kind, test.name);
  assert.equal(output?.packer ?? null, test.packer, test.name);
  assert.equal(output?.location, test.location, test.name);
  assert.deepEqual(await wasm(bytes, "--packing"), output, test.name);
  // Image metadata supplies the diagnosis to Desktop, the browser overview and MCP.
  assert.deepEqual(native(test.file, "--image-info"), output, test.name);
  assert.deepEqual(await wasm(bytes, "--image-info"), output, test.name);
}

console.log(`Packing native and browser WASM parity: ${cases.length} reference fixtures`);
