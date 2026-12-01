// Verify asset selection and ownership without downloading the real engine or databases.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { stripTypes } from "./strip-types.mjs";
import { gzipSync } from "node:zlib";

const moduleUrl = source => `data:text/javascript;base64,${Buffer.from(source).toString("base64")}`;
const resultCache = stripTypes(await readFile(new URL("../src/engine/resultCache.ts", import.meta.url), "utf8"));
const source = (await readFile(new URL("../src/engine/assets.ts", import.meta.url), "utf8"))
  .replace('from "./resultCache"', `from "${moduleUrl(resultCache)}"`)
  .replace(/import wasmUrl from [^;]+;/, 'const wasmUrl = "/engine.wasm";')
  .replace("import.meta.env.BASE_URL", '"/"');
const compiled = stripTypes(source);
const requested = [];
let hashAsset = null;
globalThis.fetch = async url => {
  requested.push(url);
  if (url === "/sigs/api-hash-v1.pack") return hashAsset ? new Response(hashAsset) : new Response(null, { status: 404 });
  const bytes = url === "/engine.wasm" ? new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0])
    : url === "/rules.json" ? new TextEncoder().encode("{}")
    : url.endsWith(".packz") ? gzipSync(new Uint8Array([4, 5, 6])) : new Uint8Array([1, 2, 3]);
  return new Response(bytes, { headers: { "content-length": String(bytes.length) } });
};
const { loadAssets, winApiFor } = await import(moduleUrl(compiled));
const other = await loadAssets(null, () => {}, false);
assert.deepEqual(requested.sort(), ["/engine.wasm", "/rules.json"]);
assert.deepEqual(other.data("capa"), {});
assert.deepEqual(other.data("decompile"), {});

const pe = await loadAssets("x86", () => {}, true, "32");
const capability = pe.data("capa");
const decompile = pe.data("decompile");
assert.equal(Object.keys(capability).length, 3);
assert.deepEqual(Object.keys(decompile).sort(), [...Object.keys(capability), "fid-x86.pack", "winapi32.pack"].sort());
assert.equal(requested.filter(url => url === "/engine.wasm").length, 1);
assert.equal(requested.filter(url => url === "/rules.json").length, 1);
assert.ok(requested.includes("/sigs/fid-x86.packz"));
assert.ok(!requested.some(url => url.endsWith("fid-x86.pack")));
assert.deepEqual([...new Uint8Array(decompile["fid-x86.pack"])], [4, 5, 6]);
assert.ok(requested.includes("/sigs/winapi32.pack"));
assert.ok(!requested.includes("/sigs/winapi64.pack"));
assert.ok(!("winapi32.pack" in capability));
assert.equal(winApiFor("x86", "pe"), "32");
assert.equal(winApiFor("aarch64", "pe"), "64");
assert.equal(winApiFor("x64", "elf"), null);
const signature = Object.keys(capability)[0];
new Uint8Array(capability[signature])[0] = 9;
assert.equal(new Uint8Array(decompile[signature])[0], 1);
assert.equal(new Uint8Array(pe.data("capa")[signature])[0], 1);
assert.ok(!requested.includes("/sigs/api-hash-v1.pack"));
const missing = await loadAssets(null, () => {}, false, null, false, true);
assert.equal(missing.apiHashLoaded, false);
assert.deepEqual(missing.data("decompile"), {});
hashAsset = new TextEncoder().encode("APIHDB01fixture");
const found = await loadAssets(null, () => {}, false, null, false, true);
assert.equal(found.apiHashLoaded, true);
assert.deepEqual(found.data("capa"), {});
assert.deepEqual(new Uint8Array(found.data("decompile")["api-hash-v1.pack"]), hashAsset);
console.log("Format-specific assets, lazy API hashes, download reuse and independent worker buffers: passed");
