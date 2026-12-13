# Command line

`binfera` is a plain command-line tool: no server, no network. Output is JSON with `-j`, and the exit status says what happened, so it fits a shell script or a CI job. For the AI agent server, see [Binfera MCP server](mcp.md).

![binfera in a terminal: the capability report for WannaCry, one function decompiled to C, then all 134 functions decompiled](images/cli.gif)

## Recipes

```sh
# What can this file do? One capability per line.
binfera sample.exe -j -q | jq -r '.rules | keys[]'

# Fail the build if a binary gains a capability you do not expect.
binfera build/app.exe -j -q | jq -e '.rules | has("create service") | not' >/dev/null

# What changed between two builds? Exits 1 when they differ, 0 when they do not.
binfera diff old.exe new.exe -j > diff.json
jq '{verdict, similarity: .similarity.overall, added: [.capability_delta.added[].name]}' diff.json

# Keep a small baseline instead of the old binary, and compare against it later.
binfera fingerprint release-1.0.exe > release-1.0.fp
binfera diff release-1.0.fp new.exe

# Decompile one function as JSON (needs a build with the decompiler).
binfera sample.exe --decompile-function 0x140001000 --json

# Who calls CreateFileW? Find its import slot, then the functions that call through it.
slot=$(binfera sample.exe --image-info | jq '.imports[] | select(.name == "CreateFileW") | .va')
binfera sample.exe --query callers --address "$(printf '%x' "$slot")"

# Decompile every function, one JSON object per line, using four worker processes.
binfera sample.exe --decompile-all --jobs 4
```

## Code Origin

```bash
binfera family info --json
binfera family match sample.exe --json
binfera family match --pack /path/to/custom.bxfam sample.exe
binfera family match --pack base.bxfam --pack my-org-trusted.bxfam sample.exe
```

Both commands look for packs in this order:

1. The paths passed with `--pack`
2. The existing files listed in `BINFERA_FAMILY_PACKS`, or else in `BINFERA_FAMILY_PACK`. Either holds one path or a path list (`:`-separated on macOS and Linux, `;` on Windows).
3. `family.bxfam` in the [user data directory](mcp.md#what-is-stored)
4. `family.bxfam` beside the executable

`family info` reads one pack's header: the format (`BXFAM002` or `BXFAM003`), counts, and LSH configuration. For `BXFAM003` it also reports the trusted symbol, trusted string, and exclusive malware string counts. The format has no build metadata. `family match` loads the fingerprint tables and reports trusted, malware-family, shared and unique functions. The desktop app also checks these default locations and lets you select a local pack from **Fingerprint packs…** (status bar or menu).

`family match` layers several packs, base first. A function or string that any pack trusts is Trusted, so an organization's Trusted overlay silences false positives from the base pack. Trusted names come from the last pack that has one. A malware family matched by several packs counts each function once, and each match records its `pack_name`.

`BXFAM003` packs can add two optional sections, and `BXFAM002` packs stay readable:

- **Trusted symbols:** names for Trusted functions, reported as `trusted_symbols`.
- **String Reuse:** a Trusted string filter and an index of strings exclusive to up to three malware families. `family match` extracts ASCII and UTF-16LE strings, normalizes them (whitespace collapsed, at least 8 characters, no pure hex, numbers, UUIDs, boilerplate or common Win32 API names), and reports them under `strings` as malware, shared, unique or trusted.

With a compatible pack, the [fusion model](family-evidence-fusion.md) reports a sample-level `verdict` alongside the four-way code breakdown. A match includes the family, calibrated confidence, evidence basis and the strongest contributing reasons. When the evidence falls below the threshold or candidates tie, the verdict abstains. The `families` field still describes code attribution. The heuristic `string_only_hint` remains available when code attribution abstains and one family leads with at least three distinct exclusive malware strings.

The web and desktop header shows the family verdict and evidence basis, and opens the attributed code or matching strings when available. First look lists libraries, code matches for other families, and unique functions when code attribution abstains. The function list and Strings view each have an origin filter. **Fingerprint packs…**, in the status bar and menu, lists active packs and manages overlays. Matching runs again when a pack changes. Browser packs stay in the tab. A library function with no analyst name, file symbol, signature name or export uses its pack symbol. With `BXFAM002` packs, the header shows the top code match when one is available. Reports and the JSON export include the verdict, string summary, and pack-derived names when available.

## Input formats

PE and ELF inputs use recovered code scopes with FLIRT library-function exclusion. Raw x86/x64 shellcode (`-f sc32` or `-f sc64`) uses no FLIRT signatures. Capability results place it at capa's [shellcode base address](https://github.com/Karib0u/binfera/blob/main/binfera/src/extract/loader/image.rs), `0x690000`, so addresses match Python capa; decompilation and emulation map it at zero, so their addresses are offsets in the file. Freeze files are also accepted.

Managed PE inputs are automatically routed to `dotnet` before native PE detection. They use CIL decoding without FLIRT. Mixed-mode assemblies expose only their managed methods; there is no cross-runtime call graph into the native code. Use `-f pe` to force native extraction. Native PE supports x86/x64 and ARM64, plus ARM32/Thumb (see [Decompiler](decompiler.md#windows-pe)).

Mach-O is detected automatically (or forced with `-f macho`), for thin or universal x86_64, arm64 and arm64e files. Use `--arch` to select a universal slice.

## Exit status

| Status | Meaning |
|---|---|
| `0` | Done (for `diff`: nothing differs) |
| `1` | `diff` only: the two inputs differ |
| `11` | Input file does not exist |
| `12` | Invalid rule |
| `13` | Corrupt or unreadable file |
| `14` | File refused as too large (see `--max-instructions`) |
| `15` | Invalid signature file (`-s`) |
| `16` | Format not recognized (pass `-f` for raw shellcode) |

## Useful flags

| Flag | What it does |
|---|---|
| `-j`, `--json` | JSON instead of text |
| `-q`, `--quiet` | Errors only |
| `-r`, `--rules <DIR>` | Rules to use. Default: `BINFERA_RULES_DIR`, then `./rules`, then `rules/` beside the executable, then the rules built into the binary |
| `-t`, `--tag <TAG>` | Filter rules by a meta field value |
| `-f`, `--format <FORMAT>` | `auto`, `pe`, `elf`, `macho`, `dotnet`, `sc32`, `sc64` (raw shellcode), `freeze` |
| `--os <OS>`, `--arch <ARCH>` | Override detection |
| `--jobs <N>` | Threads for rules and matching; with `--decompile-all`, worker processes |
| `--decompiler <ENGINE>` | `ghidra` (built in, the default) or `zword`, a separate program (experimental). Also `BINFERA_DECOMPILER`. See [Another decompiler: zword](decompiler.md#another-decompiler-zword) |
| `--zword <PATH>` | The zword executable. Also `BINFERA_ZWORD` |
| `--max-instructions <N>` | Refuse a file once recovery has decoded N instructions (exit status 14) |
| `--timing` | Per-phase timings on stderr and `timings` in decompiler JSON |
| `--progress` | Progress through recovery, capability extraction and matching on stderr, one JSON line each: `{"type":"progress","phase":"match","done":120,"total":480}`. Phases are `recover` and `decompiler` (no count), then `extract` and `match` (per function); at most ten lines a second per phase |
| `--no-resource-retry` | With `--decompile-all`, emit resource-limited records without automatically retrying them |
| `--resource-retry` | With `--decompile-function`, retry with a larger budget for baseline analysis |

`binfera --help` and `binfera diff --help` list the rest. Python users can call the same engine (capability analysis, diff, image inspection and decompilation) through [`binfera-python`](https://github.com/Karib0u/binfera/tree/main/binfera-python/). The decompiler's scope and limits are in [Decompiler](decompiler.md), its API in [Decompiler design](decompiler-design.md).

## Function triage

`binfera sample.exe --triage --json` ranks recovered native functions by importance and gives up to three positive feature contributions per function. It runs native recovery once. `--triage-capa report.json` accepts the result of `binfera sample.exe --json` and uses the with-capa model. Malware-family, library, file-scope and generated subscope rules are excluded from the capability count.

Use `--triage-pack base.bxfam` to apply the pack's trusted string filter. Without a trusted string table, the model counts eligible normalized string references as untrusted. Desktop, MCP and the browser use the available base pack when the profile is created.

`--decompile-all --triage` adds a `triage` object keyed by decimal function address to the `start` record. The inventory includes native recovery features and instruction starts for later capa attribution. The desktop and browser sidebar and MCP `list_functions` use these profiles to show an initial ranking and update it when capa finishes.

## Decompilation stream

`--decompile-all` emits NDJSON in this order:

1. `start`: sorted `functions` with their sizes in instructions (`weights`, in the same order), optional `names` (decimal address keys to supplied names), optional `resolved` (decimal addresses of globals the program fills with `GetProcAddress` and a literal name, to the API each holds), architecture, packing and warnings.
2. `function`: text when available, assembly, graph, calls and data references. A resource-limited attempt retains its name and supporting data and sets `retry_pending: true`.
3. `settled`: all ordinary attempts have finished. Consumers can build indexes and enable reports now.
4. Deferred retry results, followed by `done`. A later record replaces an earlier record for the same address. Retries can discover additional callees after `settled`. With worker processes, a retry starts as soon as a worker is free, so its result can also arrive before `settled`.

On native builds, `--decompile-all` uses up to eight available cores when native recovery finds at least 16 functions. Smaller batches run in-process by default. Use `--jobs 1` for serial decompilation or `--jobs N` to set a worker limit explicitly, capped at 16 and the available cores. With multiple workers, function records stream as they finish.

`--shard INDEX/COUNT` assigns the largest recovered functions first, by instruction count, to the lightest shard, and each shard decompiles its largest functions first. Every shard lists the full inventory, and the shards collectively cover it once. Each shard's `start` record gives the instructions it was dealt as `shard_weight`, so a consumer can tell which shard will finish last. Consumers deduplicate by address because shards can discover the same additional callee.

The default retry policy is deferred, capped at 16 resource retries per image. The CLI runs a retry in a worker of its own as soon as a shard finishes, so a long retry overlaps the rest of the batch; it never takes more workers than `--jobs` allows. Each retry worker has one session and the same recovery snapshot. Each retry uses baseline analysis and has 25 seconds and 60,000,000 work units for the whole native request, with a 100,000-instruction limit. `--no-resource-retry` leaves the pending records in the completed stream. An explicit `--decompile-function ADDRESS --resource-retry --json` retries one function with these limits and includes available line mappings and stack symbols.

Records carry `ms` by default; `timings` needs `--timing`. Older streams without `settled` can use `done` as the readiness signal. The library side of the stream is in [Decompiler design](decompiler-design.md#batch-stream).

## Query contract

`--query` and `--decompile-serve` answer read-only questions about a native image (PE, ELF, Mach-O, raw shellcode) from one analysis of it. They are meant for tools and AI agents that drive `binfera` as a subprocess. Nothing here runs or changes the sample; emulation is a separate option (`--emulate`). Both need a build with the decompiler, which every release has.

Every query record carries `"schema": 1`. Fields may be added within a schema version; renaming or removing one, or changing its meaning, bumps it. `binfera version --json` prints the version, rules release, commit and `query_schema`, so a tool can record exactly which build answered.

### One question: `--query`

```sh
binfera sample.exe --query functions                       # inventory
binfera sample.exe --query strings                         # strings with addresses
binfera sample.exe --query disasm  --address 0x140001000   # one function's instructions
binfera sample.exe --query callees --address 0x140001000
binfera sample.exe --query callers --address 0x140003010   # a function or an import slot
binfera sample.exe --query xrefs   --address 0x140003010
binfera sample.exe --query decompile --address 0x140001000 # the --decompile-all function record
```

`--address` is hexadecimal, with or without `0x`, as for `--decompile-function`. The command prints one JSON record. If the request cannot be answered (no address, no recovered function at it), the record has `"type": "error"` and the exit status is `2`.

### A session: `--decompile-serve`

`--decompile-serve` analyses the file once, prints a `ready` record, then reads one JSON request per line on stdin and answers each with one line on stdout, until stdin closes. Repeat questions do not analyse the image again, so a tool asking many questions about one file should use it.

The `ready` record holds `schema`, `binfera` (the version string), `functions` (entry addresses), `names` (decimal address keys), `arch`, `resolved_api_hashes`, `ops` (the operations this build answers) and, when profiles exist, `triage`. With `--decompiler zword`, `engine` names the program and version that writes the text; the `--decompile-all` `start` record has the same field.

A request is `{"op": "<op>", "address": <address>}`. `address` is a number, or a string read as hexadecimal. Without `op`, the request is a decompilation, as before the query operations existed. An unknown op, a missing address or an address with no function gives an `error` record (`op`, `error`, and `address` when one was given); the session goes on.

### Records

| `op` | Needs `address` | Record fields |
|---|---|---|
| `functions` | no | `functions`: `address`, `name` (when known), `bounds` (`[first instruction, end of last]`), `instructions` (count). Bounds need not be contiguous; a function found outside recovery has neither. |
| `strings` | no | `strings`: `address`, `value`, `encoding` (`ascii`, `utf16`), `kind` (`static` in a non-executable section; `stack` or `stack_xmm_xor` when code builds it), `function` (stack strings, when known), `truncated` (values over 1,024 characters). Static strings are runs of at least 4 printable characters. |
| `disasm` | a function | `address`, `instructions`: `[address, hex bytes, text]` rows in address order, for every recovered block. |
| `callees` | a function | `address`, `callees`: `address`, `name`, `import` (an import called through its slot), `tail` (reached only by a jump to another function's entry). |
| `callers` | a function, an import slot or a call target | `address`, `callers`: the functions that call it, with `name` and `tail`. |
| `xrefs` | any address | `address`, `code` and `data`: `from` (the referring instruction) and `functions` (the recovered functions holding it; several when bodies are shared). |
| `decompile` | any address | The `function` record of the [decompilation stream](#decompilation-stream), with no `schema` field. |

Callers and callees come from the instructions recovery decoded: direct calls, calls through an import slot, and jumps to another function's entry. Calls through registers or computed tables are not resolved. Addresses are virtual addresses, as decimal numbers in records.

