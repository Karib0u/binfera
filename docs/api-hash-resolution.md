---
description: "How Binfera resolves Windows API hashes offline during x86 and x64 decompilation, from grouped resolver calls to typed API slots in the listing."
---

# Offline API hash resolution

Binfera can identify APIs hidden behind hash constants during x86 and x64 decompilation. The analysis uses the native recovery's instruction blocks. It groups nearby function constants, referenced aligned tables and calls with the same resolver target and argument position. A function or table needs three distinct core APIs with distinct values under one variant. Verified export-directory traversal or an indirect transfer through the resolver's return register can reduce that to two. Weak algorithms and masked variants need four. A single hash never produces a finding.

When a grouped resolver call stores its result in an unambiguous writable global, the decompiler registers the slot as an API and applies a known prototype. The listing annotates the hash operand. The selected DLL is a ranked candidate for bare-name hashes. Other core DLLs that expose the same spelling appear alongside it.

## Pack discovery

Native engines carry the Core pack. To change it, pass `--api-hash-pack PATH`, set `BINFERA_API_HASH_PACK`, or place a pack named `api-hash.pack` in the analysis data directory or next to the executable. That list is the order of precedence. Desktop also accepts the flag at application startup. MCP passes the chosen pack to both batch and on-demand engine processes. Native decompilation caches use the pack identity in their keys.

The browser fetches `sigs/api-hash-v1.pack` from the same origin when analyzing compatible x86 or x64 inputs. It mounts the file separately from the WASM module. Analysis proceeds without hash findings if the asset is unavailable.

```sh
binfera sample.exe --decompile-all --json
binfera sample.exe --decompile-function 0x140001000 --api-hash-pack full-desktop.pack --json
binfera mcp --api-hash-pack full-desktop.pack
```

The `resolved_api_hashes` array appears in the batch start and function records, single-function JSON and the MCP overview and function tools. Each row has an algorithm `variant`, optional `xor_key`, `module`, `name`, `module_alternatives`, an absolute `address`, its `site_rva`, owning `function`, and the raw `value` as hexadecimal. A table records its code `reference_address`. A linked resolver call records `resolver_call`. When recovered, `indirect_call_target` is the global pointer slot and `indirect_call_site` is the instruction that consumes it. The Imports and Code views link to the code location, and the Imports view can open the table value in Hex.

## Pack provenance and validation

The bundled `binfera/data/api-hash.pack` is the Core Web pack from the `api-hash-db-v1` experiment. It is 2,096,328 bytes with SHA-256 `d3fd612570ba7c6c6e2f9d16fa7660ccc2b49f66cb966033ffd36cf9e97f0d37`. Its Windows dictionary is derived from named PE exports, supplemented by Binfera's type packs and POSIX ELF exports. The experiment's separate static auditor measured 94.39% retention of Full Desktop's holdout sites and zero triggers in 150 benign PEs. Integrated recovery can expose a different set of candidate sites. The Full Desktop pack is 209,835,155 bytes and can be supplied as an override.

The pack reader validates the little-endian `APIHDB01` header and directory bounds in `Pack::open`. `Pack::validate` checks the ordered indexes and identity references. The optional lookup has no external dependencies. Integrators can leave `BatchOptions::api_hash_pack` empty to keep decompilation independent of the database.

```sh
cargo test --workspace --features decompiler
cd web
npm run build:wasm
npm run test:api-hash
```

The Web check also compiles the shared fixture with `rustc --target wasm32-unknown-unknown`. Install that target alongside `wasm32-unknown-emscripten` for the Web checks.
