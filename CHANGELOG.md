# Changelog

Notable changes to binfera. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses [semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **A query contract for tools and agents.** `--query` answers one read-only question about a native image and `--decompile-serve` answers many from one analysis: the function inventory with bounds, strings with addresses (static and stack-built), one function's disassembly, callers and callees (imports and tail calls included) and cross-references. Records carry a schema version, and `binfera version --json` names the build that answered. [Query contract](docs/cli.md#query-contract)

### Changed

- **Analysis progress you can see and trust.** The browser and desktop toolbars show what is running and how far along it is, and open onto each step; it is the one place progress shows. The bar follows time rather than fixed stage shares: it waits until it can measure, follows each decompiler worker's pace by function size, and fills when the run ends. Mobile shows the same estimate. The search box stays centred while the status comes and goes.
- **`--progress`.** The CLI reports recovery, capability extraction and matching progress on stderr, and `--decompile-all` records carry function sizes (`weights`) and each shard's share (`shard_weight`). [CLI guide](docs/cli.md#useful-flags)

## [1.2.0]

### Added

- **Emulate in the browser and desktop app.** Run an isolated function with chosen arguments, inspect its return value, memory writes and import calls, or compare writes across recovered call sites. [Emulation guide](docs/emulation.md)
- **On-demand MCP decompilation.** List and read native functions while the full index builds in the background. [MCP guide](docs/mcp.md)
- **FileBus handoffs.** Open directly at the function address included with a binary handoff.

### Changed

- **Faster native batch decompilation.** Larger batches run in parallel by default, CLI shards balance work by instruction count, and workers reuse analysis data across requests. Resource-limited retries use a shorter budget. [CLI guide](docs/cli.md#decompilation-stream)
- **Workbench navigation.** The command palette supports more keyboard actions, menus and dialogs improve keyboard accessibility, and mobile Strings filters are easier to use.

#### Native decompilation benchmarks

New timings are from a native release build at `dff1d93`. Batch timings use `--decompile-all`. Agents previously waited for the full batch. The `--decompile-serve` worker now returns individual functions on demand.

| Binary | Previous default batch | Previous `--jobs 8` batch | New default batch | New MCP first function |
| --- | ---: | ---: | ---: | ---: |
| `register_abi.exe` (PE64 Go) | 42.24 s | 38.19 s | 5.27 s (8.0× faster) | 1,071 ms |
| `libjq.1.dylib` (Mach-O arm64) | 16.22 s | 4.34 s | 2.58 s (6.3× faster) | 272 ms |
| `/usr/bin/curl` (Mach-O x86-64) | 15.72 s | 8.34 s | 8.05 s (2.0× faster) | 131 ms |

Single-worker wall time fell by 5% to 52%, depending on the sample. Output matched between `--jobs 1` and the new default on all three samples.

### Fixed

- **Decompiling mingw x64 programs:** a call followed only by padding up to the next function's unwind entry (mingw's `__stack_chk_fail` and `__report_error`) was treated as returning, so every function with a stack cookie check ran on into the functions after it. On a 1 MB jq build a 46-byte check came out as 657 lines and decompiling the whole file took over half an hour; the check is now 6 lines and the file decompiles in about 30 s. Capability analysis is unchanged: the rule applies to the decompiler's recovery only.

## [1.1.0] - 2026-11-26

- **Code Origin.** Recognize known malware families and library code offline, then focus on unfamiliar functions.
- **A simpler workbench.** Analyze in stages, compare from an open file, and navigate more easily on a phone.
- **Clearer decompilation.** More Windows APIs show up by name, and function recovery improves across PE, ELF, and Go binaries.
- **Mistral Vibe.** Use it with the desktop Agent panel or the MCP server.

## [1.0.1]

### Fixed

- **Analysis progress bar:** on a first visit the bar filled three times (engine download, then signatures, then decompiling) and the second download was also labeled "analysis engine". It is now one bar that only moves forward, with each stage named, and the 22 MB family pack's download is counted instead of running silently afterwards.
- **Sample picker:** the roster lines up with the stage beside it, and **Random sample** is a full-width row (above the roster on phones, next to Analyze) instead of a stray tile.
- **Code panes opened for you:** following an address to Hex, Strings, Imports or the Listing rebuilt the whole pane layout, flattening splits and sizes, and with three panes replaced the last one. Now the analyst's panes are never touched: the view opens in one side column at the right edge of the workspace, later lookups reuse it, closing it gives back the exact previous layout, and a toast offers **Undo**.
- **Phone menus:** the ⋯ menu and other bottom sheets opened inside the header and ran off the top of the screen. Sheets now render at the top of the page.
- **Windows install script:** `install.ps1` found no release under Windows PowerShell 5.1, the version built into Windows, because it passes the whole release list down the pipeline as one object.
- **Desktop app:** opening a file no longer starts the analyst's Claude Code or Codex. The hidden agent panel mounted with every file and asked the agent for its model list, so each file opened made the agent contact its provider, with no file data sent. The panel now mounts the first time it is opened.
- **Desktop app:** the Linux AppImage aborted at start-up on recent Wayland desktops such as Ubuntu 26.04. Its bundled GTK now runs through XWayland. The `.deb` and `.rpm` packages were not affected.

### Changed

- **One release per version:** the command-line archives and the desktop installers now ship together in one `vX.Y.Z` release. The desktop app's interim `desktop-v1.0.1` release is replaced by this one.

## [1.0.0]

First public release: a native Rust backend for unmodified upstream capa rules, with a decompiler, a desktop and browser app, a command-line tool, an MCP server and Python bindings.

### Analysis

- **Formats:** PE and ELF (x86, x86-64, AArch64), Mach-O (thin and fat, including chained fixups), raw shellcode, .NET/CLR and capa freeze files.
- **Code recovery and features:** native loaders, function discovery, FLIRT and Function ID signature matching, and capa-compatible feature extraction, checked against pinned Python capa ([`PINNED.md`](PINNED.md), [`docs/compatibility.md`](docs/compatibility.md)).
- **Decompiler:** the Ghidra decompiler core and SLEIGH specs, embedded with no JVM. Decompiled C for x86, x86-64, AArch64, ARM32/Thumb and classic MIPS32 ([`docs/decompiler.md`](docs/decompiler.md)).
- **Binary comparison:** `binfera diff` reports changed capabilities, functions and file contents ([`docs/comparison.md`](docs/comparison.md)).

### Interfaces

- **Command line:** JSON output, `--jobs N` bounded parallelism (byte-identical to `--jobs 1`), `--timing`, `fetch-rules`, `diff` and `fingerprint` ([`docs/cli.md`](docs/cli.md)).
- **MCP server:** `binfera mcp` lets an agent open binaries, read decompiled code and save reversible work ([`docs/mcp.md`](docs/mcp.md)).
- **Desktop and web apps:** the same UI in the browser (WebAssembly) and as a Tauri app with saved projects, analyst comments, starred functions and session undo.
- **Archives:** ZIP and 7z inputs are opened in the app, with limits on input size, expanded size and entry count.
- **Python:** a binding for CPython 3.9 and later, installed from source, with `Rules.from_directory`, `analyze`, `inspect`, `Decompiler` and `decompile_all`; it includes the decompiler.

### Distribution

- Release archives for Linux (x86_64, arm64; glibc 2.35 or newer), macOS (arm64, x86_64; signed and notarised) and Windows (x86_64), each carrying the pinned capa-rules.
- Desktop installers for macOS (signed and notarised), Windows (unsigned) and Linux.
- Declared `rust-version = "1.89"`, guarded by a CI job on exactly that toolchain.
- Measurements: a function list a median of 23 times sooner than Ghidra's headless analyzer on 39 files across PE, ELF and Mach-O, and identical results to Python capa on 376 of 376 corpus files ([`docs/benchmarks.md`](docs/benchmarks.md)).
