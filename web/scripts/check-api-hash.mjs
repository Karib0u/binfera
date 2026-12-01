import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import createBinfera from "../src/wasm/binfera.js";

const root = new URL("../../", import.meta.url);
const fixture = new URL("binfera/tests/fixtures/api_hash/", root);
const sample = new Uint8Array(readFileSync(new URL("ror13.exe", fixture)));
const pack = new Uint8Array(readFileSync(new URL("../public/sigs/api-hash-v1.pack", import.meta.url)));
const engine = readFileSync(new URL("../src/wasm/binfera.wasm", import.meta.url));
assert.equal(pack.length, 2_096_328);
assert.equal(engine.includes(pack), false, "lazy pack must stay outside the WASM binary");
const sigs = new URL("../public/sigs/", import.meta.url);
const signatures = ["winapi64.pack", "1_flare_msvc_rtf_32_64.sig", "2_flare_msvc_atlmfc_32_64.sig", "3_flare_common_libs.sig"]
  .map((name) => [name, new Uint8Array(readFileSync(new URL(name, sigs)))]);
signatures.push(["fid-x64.pack", new Uint8Array(gunzipSync(readFileSync(new URL("fid-x64.packz", sigs))))]);

async function result(bytes, apiHashes) {
  const lines = [];
  const runtime = await createBinfera({ wasmBinary: engine, print: (line) => lines.push(line) });
  runtime.FS.mkdir("/sigs");
  for (const [name, sig] of signatures) runtime.FS.writeFile(`/sigs/${name}`, sig);
  runtime.FS.writeFile("/sample", bytes);
  const flags = ["/sample", "--decompile-function", "0x140001000", "--json"];
  if (apiHashes) {
    runtime.FS.writeFile("/sigs/api-hash-v1.pack", pack);
    flags.push("--api-hash-pack", "/sigs/api-hash-v1.pack");
  }
  assert.equal(runtime.callMain(flags) ?? 0, 0);
  return JSON.parse(lines.join("\n"));
}

const found = await result(sample, true);
assert.equal(found.resolved_api_hashes.length, 6);
assert.ok(found.resolved_api_hashes.some((hit) => hit.name === "VirtualAlloc" && hit.indirect_call_site));
assert.match(found.text, /VirtualAlloc\(/);
assert.match(found.text, /\/\* kernel32\.dll!VirtualAlloc \(ror13\/exact/);
assert.equal((await result(sample, false)).resolved_api_hashes, undefined);

const isolated = sample.slice();
const view = new DataView(isolated.buffer);
for (let at = 0; at + 4 <= isolated.length; at++) {
  if ([0x7946c61b, 0x7c0dfcaa].includes(view.getUint32(at, true))) view.setUint32(at, 0x01020304, true);
}
assert.equal((await result(isolated, true)).resolved_api_hashes, undefined);

const temporary = mkdtempSync(join(tmpdir(), "binfera-api-hash-"));
try {
  const wasm = join(temporary, "vectors.wasm");
  execFileSync("rustc", ["--edition", "2021", "--crate-type", "cdylib", "--target", "wasm32-unknown-unknown",
    fileURLToPath(new URL("pure_wasm.rs", fixture)), "-o", wasm], { cwd: root, stdio: "inherit" });
  const { instance } = await WebAssembly.instantiate(readFileSync(wasm));
  assert.equal(instance.exports.verify_api_hash_vectors(), 31);
} finally {
  rmSync(temporary, { recursive: true, force: true });
}

console.log("API hashes: 31 shared WASM checks, typed PE call and table, isolated constant, absent pack, separate asset");
