# Changelog

Notable changes to binfera. Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses [semantic versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.3.0] - 2026-12-17

### Added

- **A query contract for tools and agents.** `--query` answers one read-only question about a native image and `--decompile-serve` answers many from one analysis: the function inventory with bounds, strings with addresses (static and stack-built), one function's disassembly, callers and callees (imports and tail calls included) and cross-references. Records carry a schema version, and `binfera version --json` names the build that answered. [Query contract](docs/cli.md#query-contract)
- **Calibrated family verdicts.** Code Origin combines code and string evidence into one calibrated score, and reports the verdict, the evidence it rests on and up to three reasons. The CLI, MCP server, desktop app and browser share it. On the pinned holdouts, recall on unpacked malware rose from 28% to 32% at the same 92% precision, with no false positives on 155 benign files.
- **Functions ranked by how worth reading they are.** Learned triage models rank functions from native recovery, then again once capa finishes. The function list defaults to that order, and tooltips and MCP `list_functions` give the top reasons.
- **API hash resolution.** x86 and x64 API hashes resolve from offline packs; the Core pack is bundled and the desktop app accepts a Full pack. Resolved calls get their prototypes in decompiled code. [API hash resolution](docs/api-hash-resolution.md)
- **Packing diagnosis.** PE, ELF and Mach-O files are classified as packed in place, carrying an embedded payload or wrapped by an installer, with the evidence for each, in `--packing`, `--image-info`, the MCP overview, First Look and comparisons.
- **Stack strings.** Strings that code builds on the stack are recovered without emulation, on x86 and x64 (XMM-decoded ones included) and AArch64, with the instructions they came from. They appear in `--image-info`, `--query strings` and the MCP server's string search.

### Changed

- **Faster function discovery.** Binfera lists a file's functions a median of 55 times sooner than Ghidra 12.2's headless analyzer, up from 15 times for 1.2.0. [Benchmarks](docs/benchmarks.md#speed-against-ghidra)
- **Faster decompiling in virtual machines.** The decompiler checked its time limit with a clock read that a hypervisor traps on many Windows and Linux guests. A cheap clock now gates it, so the precise clock is read only near the limit, which still fires exactly when it did. On a Windows 11 KVM guest, the largest function in a Go test file decompiles in 2.6 s instead of 6.9 s, and a whole-file decompile takes 11.8 s instead of 16.2 s; output is identical.
- **Larger executable.** The command-line executable is about 45 MB larger, because it now carries precompiled FLIRT signature indexes (about 80 MB to 125 MB in a macOS arm64 build).
- **Analysis progress you can see and trust.** The browser and desktop toolbars show what is running and how far along it is, and open onto each step; it is the one place progress shows. The bar follows time rather than fixed stage shares: it waits until it can measure, follows each decompiler worker's pace by function size, and fills when the run ends. Mobile shows the same estimate. The search box stays centred while the status comes and goes.
- **`--progress`.** The CLI reports recovery, capability extraction and matching progress on stderr, and `--decompile-all` records carry function sizes (`weights`) and each shard's share (`shard_weight`). [CLI guide](docs/cli.md#useful-flags)
- **Calmer workspace.** The family verdict, triage reasons, resolved API hashes and packing notices fit the existing layout. The banner above decompiled code now appears only for in-place packing.
- **Faster whole-file decompiling with workers.** Each worker starts with its largest functions, and a function retried after a resource limit no longer waits for every other function: its retry starts as soon as a worker slot is free, with multiple retries running in parallel across free slots. Retry results can now arrive before `settled`. Files with a retry finished 13% to 26% sooner (`Coreinfo64.exe` 15.8 s to 13.7 s); elsewhere the change was within measurement noise.
- **Faster native builds.** Release executables use thin link-time optimisation and the mimalloc allocator. A capability run on a small Go binary went from 0.78 s to 0.70 s on macOS arm64; rule parsing and matching gained most.
- **Embedded rules load from memory.** Standalone executables parse their bundled capa rules in memory instead of first writing about 1,057 files to the data directory, so antivirus scanners have nothing to lock and nothing is left on disk.
- **Less overhead on Windows and in VMs.** `--progress` no longer takes a lock and reads the clock for every function. `--decompile-all` workers read the input where it is instead of copying it to the temp directory, detect packing once, and buffer their output. The MCP server buffers its JSON files.
- **Windows data in LocalAppData.** Projects, the cache and retained samples live in `%LOCALAPPDATA%\binfera` rather than the roaming profile. An existing database in `%APPDATA%\binfera` is still used.
- **One look across the web and desktop app.** Buttons, tabs, filters, menus, headings and notices share one set of sizes and styles; the accent marks what you can act on and one colour marks what is selected. Phone and desktop use the same icons and the same names for each view, every menu and the search palette list the same actions under the same names with their shortcuts, and the Overview shows Findings first.
- **One place for what to look at first.** On the Overview, Findings leads with the packing verdict and points it at the resource that holds the payload, instead of repeating it in a banner and a second finding. Findings is one slim row, the analysis progress is a chip the size of the other toolbar controls, and the status bar shows the short commit.
- **Phones go straight to the samples.** On binfera.io at phone width, the home page leads with "Analyze a sample" and a button for your own file, a long "Back to" file name no longer covers the logo, and the GitHub button matches rustinel.io's.

### Fixed

- **`BINFERA_RULES_DIR` no longer blocks other modes.** With the variable set, `--decompile-serve`, `--decompile-all`, `--decompile-function`, `--emulate`, `--image-info` and `--query` were refused with "cannot be used with '--rules'". An explicit `--rules` with those modes is still an error.
- **MIPS recovery.** Every MIPS function was treated as never returning, because the delay slot after `jr $ra` hid the return, so recovery cut each one short at its first call and lost about two thirds of the instructions.
- **x86 and x64 padding.** Native recovery stops at 16 or more zero bytes instead of decoding the padding as code.
- **Desktop layout.** The status bar stays in view, and the Agent transcript scrolls on its own as messages arrive.
- **Decompiled output no longer depends on request order.** `--decompile-all` could print different pseudocode for a few functions with `--jobs 1` than with the default worker pool (seen in `ntdll.dll`). The cause was Ghidra's range map merging sub-ranges it should have kept apart; binfera patches it at build time and leaves the pinned sources unchanged.
- **Windows executables run without the Visual C++ runtime.** The release `binfera.exe` and the desktop app's engine link the C runtime statically, so they start on machines without `VCRUNTIME140.dll`.
- **Windows stack, console windows and Explorer.** Windows builds get a 16 MiB main-thread stack instead of 1 MiB, so deeply nested decompiler and demangler work no longer overflows. Worker processes no longer flash console windows, and Show in Explorer works for stored paths.
- **Windows file locking.** Two processes retaining the same sample, or writing API-hash pack stamps, no longer fail with access-denied or sharing errors, and cache files are no longer reopened for writing on every lookup.
- **MCP timeouts end the whole job.** A timed-out `--decompile-all` job no longer leaves its shard workers and temporary directories behind.

### Security

- `serde_json` 1.0.157 for RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659, and `serde` 1.0.230 in place of the yanked 1.0.229.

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
