# Benchmarks

Code recovery against Ghidra, Binary Ninja Free and rev.ng, and capability agreement with Python capa. The results apply to the files, versions and machines listed below.

<div class="grid cards" markdown>

-   **55×** median

    Sooner to a function list than Ghidra headless, on 33 comparable files.

-   **376 / 376**

    Corpus files with capa results identical to Python capa.

</div>

## Speed against Ghidra

**Binfera lists the functions of a file a median of 55 times sooner than Ghidra's headless analyzer** (geometric mean 45.4×, range 13× to 264×). On files of 1 MB and more it is 29.7× on average (geometric mean).

| File | Binfera | Ghidra |
|---|---:|---:|
| BlackCat (Rust, 1.2 MB) | 1.5 s | 20.5 s |
| elf.sshdoor (MIPS32 ELF, 1.5 MB) | 0.3 s | 19.2 s |
| ARM32 ELF (5.3 MB) | 1.6 s | 38.2 s |

### By file type

| Type | Files | Speed-up (geometric mean) | Range |
|---|---:|---:|---:|
| PE32 x86 EXE | 5 | 26× | 14× to 60× |
| PE32 x86 DLL | 3 | 26× | 15× to 40× |
| PE32+ x64 EXE | 2 | 22× | 13× to 36× |
| PE32+ x64 DLL | 2 | 17× | 14× to 22× |
| PE32+ x64 driver | 1 | 75× | |
| ELF x86 | 2 | 38× | 18× to 77× |
| ELF x86-64 | 3 | 42× | 27× to 57× |
| ELF ARM32 | 3 | 53× | 24× to 116× |
| ELF AArch64 | 2 | 42× | 17× to 100× |
| ELF MIPS32 | 2 | 96× | 68× to 136× |
| Mach-O x86_64 | 4 | 91× | 55× to 119× |
| Mach-O arm64 | 4 | 102× | 47× to 264× |

!!! info "Why small files show the biggest ratios"
    Each Ghidra run pays about 5 s to start the JVM and create a project, most of its time on a 50 KB file. Binfera pre-compiles its bundled FLIRT signature indexes at build time, so small PE files finish in ~0.1 s. The weakest results are two medium x64 PEs (`152d4c9f…`, 1.0 s against 13.2 s; `03b236b2…`, 1.1 s against 14.5 s) and BlackCat (1.5 s against 20.5 s).

### Method

| | |
|---|---|
| **Binfera** | Time until `binfera FILE --decompile-all --jobs 1` prints its first record: the list of every recovered function. |
| **Ghidra** | `analyzeHeadless -import FILE` with default auto-analysis, JVM start-up and project creation included. Ghidra does more than find functions (types, references, many analyzers), so this is its time to a fully analysed program. |
| **Comparable** | Function counts agree within 25%, excluding Ghidra's import thunks (ELF PLT entries, Mach-O stubs). 33 of 45 files. |
| **Runs** | Median of three; files where Ghidra took over 60 s were run once in Ghidra (one file, osx.insidiousgh0st). |
| **Machine** | Apple M1 Max (10 cores, 64 GB), macOS 27.2.1, warm disk cache, 2026-12-06. Ghidra 12.2 times are from a quiet run (CPU sampled every 10 s); Binfera times were measured on the same machine with the stock bundled API-hash pack (`BINFERA_DATA_DIR` isolated) under light background load. |
| **Versions** | Binfera release build with the decompiler (commit `c4e8e8c`); Ghidra 12.2 on Temurin JDK 27.0.1.1. |
| **Raw results** | [`scripts/bench/results/ghidra-12.2-binfera-c4e8e8c-2026-12-06.jsonl`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/ghidra-12.2-binfera-c4e8e8c-2026-12-06.jsonl), with the SHA-256 and source of every file. |

Both tools decompile with Ghidra's C++ core, so the difference measured here is discovery, not decompilation.

!!! note "Change from earlier measurements"
    The 1.0.0 figure was a median of 23× on 39 files against Ghidra 12.1.4 (2026-11-16). Re-measuring Binfera 1.2.0 against Ghidra 12.2 (whose per-file median dropped 39%) gave 15× on 33 comparable files. Fixing MIPS delay-slot `noreturn` propagation, pre-compiling bundled FLIRT packs at build time, skipping the redundant compatibility pass on non-x86 architectures, and caching decoded instructions across `noreturn` passes lifted the median to 36×. Adding O(1) reverse xref indexes for FLIRT reference matching, `FxHash`-backed reachability and flow indexes, multi-hop in-memory `noreturn` propagation, and compact per-shape `CXFLRT02` packs lifted the median to **55×** against Ghidra 12.2 with identical recovered function counts across all 45 files.

??? note "Twelve files that are not comparable"
    Function counts differ by more than 25%:

    - **DarkGate** (Delphi, PE32, 0.24 MB): Binfera 1,483, Ghidra 967.
    - **Hive** (Go, PE32, 2.29 MB): Binfera 2,324, Ghidra 1,735.
    - **elf.chalubo** (MIPS32 ELF, 0.89 MB): Binfera 2,491, Ghidra 1,857.
    - **elf.xagent** (x86 ELF, 0.18 MB): Binfera 406, Ghidra 308.
    - **Mirai** (x86 ELF, 0.05 MB): Binfera 91, Ghidra 140.
    - **elf.nextcry** (x86-64 ELF, 5.38 MB): Binfera 81, Ghidra 62.
    - **Stuxnet driver** (PE32, 0.02 MB): Binfera 82, Ghidra 65.
    - Three PE32+ files from capa-testfiles: `0a30182f…` (0.09 MB, Binfera 166, Ghidra 101), `0f33c2fe…` (0.05 MB, 270 and 165) and `0da87fcc…` (5.25 MB, 577 and 438).
    - Two PE32 files in which both tools find almost no code, one packed with Themida (1.6 MB) and one 2.6 MB DLL: Binfera 12 and 10, Ghidra 3 each.

??? note "All 45 files"
    Families are from [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/) and the demos on [binfera.io](https://binfera.io); hash prefixes are files from [capa-testfiles](https://github.com/mandiant/capa-testfiles). Functions are Binfera / Ghidra without thunks; n/c is not comparable.

    | File | Type | Size | binfera | Ghidra | Functions | Speed-up |
    |---|---|---:|---:|---:|---:|---:|
    | Industroyer2 (C/C++) | PE32 x86 EXE | 0.04 MB | 0.13 s | 7.6 s | 159 / 159 | 57× |
    | `009c2377…` | PE32 x86 EXE | 0.09 MB | 0.12 s | 7.5 s | 239 / 239 | 60× |
    | DarkGate (Delphi) | PE32 x86 EXE | 0.24 MB | 1.05 s | 11.5 s | 1,483 / 967 | n/c |
    | `02179f3b…` | PE32 x86 EXE | 0.27 MB | 0.35 s | 6.1 s | 6 / 6 | 18× |
    | BlackCat (Rust) | PE32 x86 EXE | 1.18 MB | 1.46 s | 20.5 s | 1,704 / 1,651 | 14× |
    | `2826b762…` | PE32 x86 EXE | 1.60 MB | 0.26 s | 6.4 s | 12 / 3 | n/c |
    | Hive (Go) | PE32 x86 EXE | 2.29 MB | 2.00 s | 24.5 s | 2,324 / 1,735 | n/c |
    | WannaCry (C/C++) | PE32 x86 EXE | 3.51 MB | 0.49 s | 7.5 s | 134 / 119 | 15× |
    | `09bf850b…` | PE32 x86 DLL | 0.12 MB | 0.31 s | 9.6 s | 591 / 489 | 31× |
    | NotPetya (C/C++) | PE32 x86 DLL | 0.36 MB | 0.19 s | 7.8 s | 172 / 171 | 40× |
    | `17264e31…` | PE32 x86 DLL | 0.54 MB | 1.08 s | 15.7 s | 1,648 / 1,655 | 15× |
    | `8a132663…` | PE32 x86 DLL | 2.58 MB | 0.59 s | 6.3 s | 10 / 3 | n/c |
    | Stuxnet (C/C++) | PE32 x86 driver | 0.02 MB | 0.06 s | 6.0 s | 82 / 65 | n/c |
    | `0a30182f…` | PE32+ x64 EXE | 0.09 MB | 0.13 s | 7.5 s | 166 / 101 | n/c |
    | `152d4c9f…` | PE32+ x64 EXE | 0.41 MB | 0.99 s | 13.2 s | 1,093 / 969 | 13× |
    | NimBlackout (Nim) | PE32+ x64 EXE | 0.50 MB | 0.33 s | 11.6 s | 593 / 540 | 36× |
    | `0da87fcc…` | PE32+ x64 EXE | 5.25 MB | 0.42 s | 10.1 s | 577 / 438 | n/c |
    | `0f33c2fe…` | PE32+ x64 DLL | 0.05 MB | 0.18 s | 7.3 s | 270 / 165 | n/c |
    | `03b236b2…` | PE32+ x64 DLL | 0.58 MB | 1.06 s | 14.5 s | 1,756 / 1,696 | 14× |
    | `7cd03db8…` | PE32+ x64 DLL | 1.72 MB | 0.46 s | 10.2 s | 610 / 570 | 22× |
    | `3e528207…` | PE32+ x64 driver | 0.04 MB | 0.08 s | 6.3 s | 50 / 40 | 75× |
    | Mirai (C/C++) | ELF x86 | 0.05 MB | 0.07 s | 6.0 s | 91 / 140 | n/c |
    | elf.torii | ELF x86 | 0.07 MB | 0.06 s | 4.8 s | 49 / 43 | 77× |
    | elf.xagent | ELF x86 | 0.18 MB | 0.16 s | 8.7 s | 406 / 308 | n/c |
    | elf.clop | ELF x86 | 1.25 MB | 1.41 s | 25.6 s | 3,331 / 3,130 | 18× |
    | elf.hideandseek | ELF x86-64 | 0.07 MB | 0.12 s | 6.1 s | 328 / 292 | 50× |
    | elf.boldmove | ELF x86-64 | 0.29 MB | 0.32 s | 8.7 s | 893 / 803 | 27× |
    | Cloud Snooper (C/C++) | ELF x86-64 | 0.31 MB | 0.14 s | 7.7 s | 468 / 442 | 57× |
    | elf.nextcry | ELF x86-64 | 5.38 MB | 0.06 s | 5.2 s | 81 / 62 | n/c |
    | elf.owari | ELF ARM32 | 0.13 MB | 0.06 s | 7.2 s | 268 / 255 | 116× |
    | elf.vpnfilter | ELF ARM32 | 0.28 MB | 0.17 s | 9.2 s | 863 / 839 | 55× |
    | elf.r2r2 | ELF ARM32 | 5.29 MB | 1.62 s | 38.2 s | 4,901 / 4,920 | 24× |
    | `687e79cd…` | ELF AArch64 | 0.07 MB | 0.05 s | 5.2 s | 52 / 50 | 100× |
    | elf.peer_time | ELF AArch64 | 0.71 MB | 0.39 s | 6.7 s | 267 / 254 | 17× |
    | elf.jenx | ELF MIPS32 | 0.05 MB | 0.04 s | 5.6 s | 94 / 108 | 136× |
    | elf.chalubo | ELF MIPS32 | 0.89 MB | 0.68 s | 16.8 s | 2,491 / 1,857 | n/c |
    | elf.sshdoor | ELF MIPS32 | 1.47 MB | 0.28 s | 19.2 s | 909 / 909 | 68× |
    | 3CX (C/C++) | Mach-O x86_64 | 0.04 MB | 0.04 s | 5.0 s | 11 / 11 | 111× |
    | osx.retefe | Mach-O x86_64 | 0.10 MB | 0.05 s | 6.3 s | 53 / 53 | 119× |
    | osx.proton_rat | Mach-O x86_64 | 0.72 MB | 0.26 s | 14.3 s | 1,425 / 1,416 | 55× |
    | osx.komplex | Mach-O x86_64 | 1.77 MB | 0.06 s | 5.8 s | 63 / 63 | 95× |
    | osx.amodaltea | Mach-O arm64 | 0.04 MB | 0.04 s | 5.4 s | 13 / 13 | 130× |
    | RustBucket (Swift) | Mach-O arm64 | 0.11 MB | 0.05 s | 12.6 s | 77 / 75 | 264× |
    | osx.lockbit | Mach-O arm64 | 0.41 MB | 0.14 s | 9.2 s | 373 / 343 | 66× |
    | osx.insidiousgh0st | Mach-O arm64 | 5.67 MB | 1.45 s | 68.1 s | 5,136 / 5,136 | 47× |

## Called as a provider

How long a tool waits when it drives binfera, [Kuna](https://github.com/Noelo-Lab/kuna) or Ghidra headless as a subprocess, on the small fixtures in this repository. Unlike the comparison above, this is not a controlled benchmark: the machine was in ordinary desktop use. Each figure is a median of three, wall time including process start.

| File | Size | Functions (binfera / Kuna / Ghidra) | Function list: binfera | Kuna | Ghidra | One function: binfera | Kuna | Whole program: binfera | Kuna | 11 questions: binfera | Kuna |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `i686.exe` (PE32 x86) | 5 KB | 3 / 3 / 3 | 0.07 s | 0.05 s | 5.79 s | 0.07 s | 0.06 s | 0.07 s | 0.06 s | 0.07 s | 0.54 s |
| `rtti32.dll` (PE32 x86 DLL) | 4 KB | 21 / 23 / 20 | 0.07 s | 0.05 s | 6.56 s | 0.07 s | 0.06 s | 0.08 s | 0.07 s | 0.08 s | 0.54 s |
| `demo.exe` (PE32+ x64) | 8 KB | 12 / 23 / 12 | 0.08 s | 0.07 s | 6.23 s | 0.14 s | 0.10 s | 0.72 s | 0.44 s | 0.58 s | 0.91 s |
| `register_abi.exe` (Go, PE32+ x64) | 1,476 KB | 1,786 / 1,833 / 1,618 | 0.62 s | 0.09 s | 22.31 s | 2.00 s | 0.98 s | 20.36 s | 13.54 s | 2.73 s | 3.63 s |
| `go.elf` (Go, ELF x86-64) | 1,847 KB | 1,483 / 1,483 / 1,483 | 0.45 s | 0.10 s | 17.32 s | 0.76 s | 0.59 s | 13.77 s | 10.57 s | 1.33 s | 3.21 s |
| `rtti64.elf` (ELF x86-64 .so) | 10 KB | 25 / 30 / 34 | 0.08 s | 0.06 s | 4.85 s | 0.08 s | n/c | 0.09 s | 0.08 s | 0.09 s | n/c |
| `classic-arm64` (Mach-O arm64) | 49 KB | 8 / 13 / 10 | 0.04 s | 0.06 s | 4.82 s | 0.05 s | 0.06 s | 0.05 s | 0.07 s | 0.05 s | 0.61 s |

- **Function list:** binfera `--query functions`; Kuna `functions --json`; Ghidra `analyzeHeadless -import` with default auto-analysis (its time to an analysed program, JVM start-up included).
- **One function:** the largest function, decompiled to JSON (`--decompile-function`, `kuna decompile --addr --json`).
- **Whole program:** `--decompile-all --jobs 1`; `kuna decompile-all --json` with its defaults.
- **11 questions:** the function list, the strings, then the disassembly, callees and decompiled C of the three largest functions. binfera answers them in one `--decompile-serve` session. Kuna has no session mode, so they are 11 commands (`functions`, `strings --no-xrefs`, `disassemble`, `xrefs --from --kind call`, `decompile`).
- **n/c:** Kuna loads this shared object at a different base address, so the address asked did not exist in its view.
- **Versions:** binfera `262d0a6`; Kuna 1.1016 (macos-arm64 release archive); Ghidra 12.2 on Temurin JDK 27.0.1.1. Apple M1 Max, macOS 27.2.1, 2026-12-06.

Kuna lists functions and decompiles faster than binfera on the larger files. binfera answers a sequence of questions faster because one session analyses the file once.

On Windows (Windows 11 Pro, a 6-vCPU VM on an AMD Ryzen 5 7640HS, Microsoft Defender on), binfera at the same commit:

| File | Function list | 11 questions, one session | One function | Whole program (`--jobs 4`) |
|---|---:|---:|---:|---:|
| `i686.exe` | 0.08 s | 0.09 s | 0.08 s | 0.12 s |
| `rtti32.dll` | 0.08 s | 0.09 s | 0.09 s | 0.14 s |
| `demo.exe` | 0.10 s | 1.03 s | 0.21 s | 0.77 s |
| `register_abi.exe` | 0.83 s | 8.48 s | 6.90 s | 16.20 s |
| `go.elf` | 0.60 s | 2.43 s | 1.23 s | 9.10 s |
| `rtti64.elf` | 0.10 s | 0.11 s | 0.10 s | 0.15 s |
| `classic-arm64` | 0.08 s | 0.09 s | 0.09 s | 0.13 s |

Raw results: [`provider-fixtures-…-macos`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/provider-fixtures-binfera-262d0a6-kuna-1.1016-ghidra-12.2-macos-2026-12-06.jsonl), [`provider-session-…-macos`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/provider-session-binfera-262d0a6-macos-2026-12-06.jsonl) and [`provider-session-…-windows`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/provider-session-binfera-262d0a6-windows-2026-12-06.jsonl); scripts: `scripts/bench/provider_tri_bench.py`, `scripts/bench/provider_session_bench.py`.

## Speed against Binary Ninja Free

**Binfera lists functions sooner on 16 of 20 files with stable inventories.** Seven of the 22 corpus files had stable inventories and at least 80% function-start overlap. Binfera was quicker on all seven.

| File | Binfera | Binary Ninja Free | Start overlap |
|---|---:|---:|---:|
| Hive (Go, 2.3 MB) | 2.77 s | 105.61 s | 93.4% |
| NimBlackout (0.5 MB) | 0.97 s | 13.22 s | 90.5% |
| NotPetya (0.36 MB) | 0.80 s | 7.87 s | 97.2% |
| Small x64 PE fixture | 0.71 s | 0.21 s | 100% |

### Method

| | |
|---|---|
| **Binfera** | Time to the first `--decompile-all --jobs 1` record. |
| **Binary Ninja Free** | Time from opening a file in the running GUI to completion of default analysis, including local [MCP](https://docs.binary.ninja/guide/mcp.html) calls. Default analysis does more work than listing functions. |
| **Overlap** | Shared function starts divided by the union, using file offsets. Counts retain import stubs. DarkGate and the 9.6 MB PE had unstable inventories and are excluded from the stable-file tally. |
| **Runs** | Median of three on 22 corpus files and eight source fixtures. Apple M1 Max, macOS 27.2, warm disk cache, 2026-11-17. |
| **Versions** | Binfera 1.0.1 and Binary Ninja Free 6.0.10905. |

??? note "Decompiler checks on eight source fixtures"

    Of 366 input cases per tool, Binfera passed 358 and compilation blocked eight. Binary Ninja passed 280, failed 16 at runtime and had 70 blocked by compilation.

    | Check | Binfera | Binary Ninja Free |
    |---|---|---|
    | ARM64 floating return | Infers a 16-byte array | Infers `double` |
    | ARM and Thumb branches | Preserves unsigned comparisons | Uses a signed comparison |
    | PE switch | Preserves the default result | Loses the default return path |
    | Forwarded results | Drops the results of `write_hello` and `imported` | Preserves both return expressions |

    The source checks recompile selected functions with Clang. They supply type aliases and an intrinsic definition while preserving inferred types and control flow. Returns are compared at the source width.

## Speed against rev.ng

**On eight source fixtures, Binfera emits its full decompilation output a median of 12.2 times sooner than rev.ng emits its C artifact.** The median ratio for the function list and model was 15.0×. Startup contributes to both timings on files this small.

| File | Binfera batch | rev.ng C |
|---|---:|---:|
| Windows x64 DLL | 1.17 s | 3.79 s |
| Linux x64 ELF | 0.35 s | 3.99 s |
| Windows ARM64 PE | 0.29 s | 3.53 s |
| macOS x64 Mach-O | 0.34 s | 4.60 s |

### Method

| | |
|---|---|
| **Binfera** | Time to the first function list and time to complete the `--decompile-all --jobs 1` JSONL batch. |
| **rev.ng** | `quick analyze` to the default analysis model, and `quick artifact emit-c-as-single-file` to the full PTML output. The model also contains inferred prototypes and data structures. |
| **Runs** | Median of three in the same Linux x86-64 container on an Apple M1 Max. Container startup is outside the timer. Measured 2026-11-17. |
| **Versions** | Binfera 1.0.1 and rev.ng `0e2b259`. |

??? note "Function starts and pseudocode"

    Binfera found 39 of 40 starts verified against ELF text symbols, PE export and entry records, or Mach-O linker metadata. Rev.ng found all 40, including the ARM64 Windows export Binfera missed. Rev.ng also listed six import stubs, two ARM-mode entries in Thumb code and one Mach-O string as a function.

    Both tools preserve the unsigned `mix` comparison and miss the ARM64 scalar floating-point signature. Binfera preserves the return path after `malloc` in both Mach-O fixtures. Rev.ng preserves the string-length return in the ARM64 ELF `imported` wrapper, which Binfera omits.

    Rev.ng passed all 182 source-derived cases that ran on isolated C. The other 184 cases are unscored by this probe, which provides standard headers and leaves out generated stack types, segment data and runtime helpers.

## Agreement with capa

Binfera runs the unmodified capa rules. Results are compared file by file with pinned Python capa 10.0.0 and capa-rules v10.0.0.

| Backend | Reference | Result |
|---|---|---|
| x86 / x64 PE, ELF, shellcode | Python capa | **376 / 376** files identical: same rule names, same match addresses (11,412 matches, none missing or extra) |
| .NET | Python capa with `dnfile` | **8 / 8** files identical |
| AArch64 ELF | Ghidra BinExport2 | **29 / 29** rules, 3 / 3 files identical |
| Mach-O (x86_64, arm64) | hand-built fixtures | 30 / 30 tests pass |
| AArch64 PE | hand-built fixtures | 15 / 15 tests pass |

This benchmark compares rule names and unique match addresses. The reference rejects one further malformed ELF. The results are a snapshot from 2026-10-21. Later recovery changes are tracked in [Compatibility](compatibility.md#function-recovery-differences).

## Reproduce

```bash
cargo build --release -p binfera-cli --features decompiler
```

The Binary Ninja Free and rev.ng scripts use the same eight source fixtures with `--fixtures` and save their results locally.

=== "Against Ghidra"

    ```bash
    # One JSON line per file, then the tables above
    scripts/bench/bench_vs_ghidra.py target/release/binfera /path/to/ghidra_12.2_PUBLIC FILE...
    ```

=== "Against Binary Ninja Free"

    Enable `ui.mcp.enabled` in [Binary Ninja Free](https://binary.ninja/free/) and restart it. The benchmark uses the default local MCP endpoint. Initialize the `tests/testfiles` submodule for the corpus run. Omit `--demos` if the locally packed web demos are unavailable.

    ```bash
    python3 scripts/bench/bench_vs_binja.py --samples scripts/corpus-bench.txt \
      --demos --output /tmp/binfera-binja-corpus
    python3 scripts/bench/bench_vs_binja.py --fixtures \
      --output /tmp/binfera-binja-fixtures
    python3 scripts/bench/bench_vs_binja.py --quality /tmp/binfera-binja-fixtures/results.jsonl \
      --output /tmp/binfera-binja-quality
    ```

=== "Against rev.ng"

    Use the [Linux x86-64 Binfera 1.0.1 release](https://github.com/Karib0u/binfera/releases/tag/v1.0.1) in the same container as rev.ng. Set `WORK` to the directory containing the extracted release.

    ```bash
    REVNG_IMAGE=revng/revng@sha256:9e07c7982cd673bb4861534641b6e63438cf9ac01c8a3f71b302a739cda2ecaa
    docker run --platform linux/amd64 --rm --network none \
      -v "$PWD:/repo:ro" -v "$WORK:/bench" "$REVNG_IMAGE" bash -c '
      source /revng/environment && python3 -B /repo/scripts/bench/bench_vs_revng.py \
        --binfera /bench/binfera-v1.0.1-x86_64-unknown-linux-gnu/binfera \
        --fixtures --output /bench/results'
    docker run --platform linux/amd64 --rm --network none \
      -v "$WORK:/bench" "$REVNG_IMAGE" \
      cp -r /revng/root/share/revng/include /bench/revng-include
    python3 scripts/bench/bench_vs_revng.py --quality "$WORK/results" \
      --headers "$WORK/revng-include"
    ```

=== "Against capa"

    ```bash
    # Needs scripts/setup_dev.sh
    python3 scripts/difftest.py --mode full-exact --samples scripts/corpus-full-static.txt \
      --capa-cli target/release/binfera --no-rust-cache --no-expected
    python3 scripts/difftest.py --mode full-exact --samples scripts/corpus-dotnet.txt \
      --capa-cli target/release/binfera --no-rust-cache --no-expected
    python3 scripts/difftest.py --profile aarch64-binexport --mode full --samples scripts/corpus-aarch64.txt \
      --capa-cli target/release/binfera --no-rust-cache --no-expected
    cargo test --release -p binfera --test macho_features --test aarch64_pe_features
    ```
