---
description: "Benchmarks of Binfera against Ghidra headless, Binary Ninja Free and rev.ng on speed, and against Python capa on results, with versions, files and machines."
---

# Benchmarks

How Binfera compares with other tools on speed and with Python capa on results. Each result holds for the files, versions and machine listed with it.

| Comparison | Result | Versions, date |
|---|---|---|
| [Function list vs Ghidra headless](#speed-against-ghidra) | **55×** sooner, median of 33 files | Binfera `c4e8e8c`, Ghidra 12.2, 2026-12-06 |
| [Called as a provider](#called-as-a-provider) | Kuna is faster on single questions about large files; Binfera answers a series of questions faster | Binfera `262d0a6`, Kuna 1.1016, Ghidra 12.2, 2026-12-06 |
| [Function list vs Binary Ninja Free](#speed-against-binary-ninja-free) | Sooner on 16 of 20 files | Binfera 1.0.1, Binary Ninja Free 6.0, 2026-11-17 |
| [Decompilation vs rev.ng](#speed-against-revng) | **12×** sooner, median of 8 fixtures | Binfera 1.0.1, rev.ng `0e2b259`, 2026-11-17 |
| [Results vs Python capa](#agreement-with-capa) | **376 / 376** files identical | capa 10.0.0, rules v10.0.0, 2026-10-21 |

Binfera's decompiler is Ghidra's C++ core, so the speed comparisons with Ghidra measure function discovery, not decompilation.

## Speed against Ghidra

**Binfera lists a file's functions a median of 55 times sooner than Ghidra's headless analyzer.** The geometric mean is 45×, with a range of 13× to 264×; on files of 1 MB and more the geometric mean is 30×.

| Type | Files | Speed-up (geometric mean) | Range |
|---|---:|---:|---:|
| PE32 x86 EXE / DLL | 5 / 3 | 26× / 26× | 14× to 60× |
| PE32+ x64 EXE / DLL / driver | 2 / 2 / 1 | 22× / 17× / 75× | 13× to 75× |
| ELF x86 / x86-64 | 2 / 3 | 38× / 42× | 18× to 77× |
| ELF ARM32 / AArch64 | 3 / 2 | 53× / 42× | 17× to 116× |
| ELF MIPS32 | 2 | 96× | 68× to 136× |
| Mach-O x86_64 / arm64 | 4 / 4 | 91× / 102× | 47× to 264× |

Small files show the largest ratios because each Ghidra run spends about 5 s starting the JVM and creating a project. The weakest results are two medium x64 PEs (1.0 s against 13.2 s and 1.1 s against 14.5 s) and BlackCat (1.5 s against 20.5 s).

**Method**

- **Binfera:** time until `binfera FILE --decompile-all --jobs 1` prints its first record, the list of recovered functions.
- **Ghidra:** `analyzeHeadless -import FILE` with default auto-analysis, JVM start-up included. That analysis does more than find functions, so this is Ghidra's time to a fully analysed program.
- **Files:** 45 PE, ELF and Mach-O files; 33 are comparable, meaning the function counts agree within 25% (Ghidra's import thunks excluded).
- **Runs:** median of three, except one file that took Ghidra over 60 s and ran once.
- **Machine:** Apple M1 Max, macOS 27.2.1, warm disk cache. Ghidra ran on a quiet machine; Binfera under light background load.
- **Versions:** Binfera `c4e8e8c` with the decompiler; Ghidra 12.2 on Temurin JDK 27.0.1.1.
- **Raw results:** [`ghidra-12.2-binfera-c4e8e8c-2026-12-06.jsonl`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/ghidra-12.2-binfera-c4e8e8c-2026-12-06.jsonl), with every file's SHA-256 and source.

Earlier figures: 23× (Binfera 1.0.0 against Ghidra 12.1.4, 39 files), then 15× (Binfera 1.2.0 against Ghidra 12.2, which is 39% faster than 12.1.4). Recovery work in [#130](https://github.com/Karib0u/binfera/pull/130) and [#131](https://github.com/Karib0u/binfera/pull/131) brought it to 55× with unchanged function counts.

??? note "Twelve files that are not comparable"
    Function counts differ by more than 25% (Binfera / Ghidra):

    - DarkGate (Delphi, PE32, 0.24 MB): 1,483 / 967
    - Hive (Go, PE32, 2.29 MB): 2,324 / 1,735
    - elf.chalubo (MIPS32 ELF, 0.89 MB): 2,491 / 1,857
    - elf.xagent (x86 ELF, 0.18 MB): 406 / 308
    - Mirai (x86 ELF, 0.05 MB): 91 / 140
    - elf.nextcry (x86-64 ELF, 5.38 MB): 81 / 62
    - Stuxnet driver (PE32, 0.02 MB): 82 / 65
    - `0a30182f…` (PE32+, 0.09 MB): 166 / 101; `0f33c2fe…` (0.05 MB): 270 / 165; `0da87fcc…` (5.25 MB): 577 / 438
    - Two PE32 files where both tools find almost no code, one packed with Themida (1.6 MB) and one 2.6 MB DLL: 12 and 10 / 3 each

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

How long a tool waits when it drives Binfera, [Kuna](https://github.com/Noelo-Lab/kuna) or Ghidra headless as a subprocess. The files are the small fixtures in this repository. This is not a controlled benchmark: the machine was in ordinary desktop use. Each figure is a median of three, wall time including process start.

**Function list**

| File | Size | Functions (Binfera / Kuna / Ghidra) | Binfera | Kuna | Ghidra |
|---|---:|---:|---:|---:|---:|
| `i686.exe` (PE32 x86) | 5 KB | 3 / 3 / 3 | 0.07 s | 0.05 s | 5.8 s |
| `rtti32.dll` (PE32 x86 DLL) | 4 KB | 21 / 23 / 20 | 0.07 s | 0.05 s | 6.6 s |
| `demo.exe` (PE32+ x64) | 8 KB | 12 / 23 / 12 | 0.08 s | 0.07 s | 6.2 s |
| `register_abi.exe` (Go, PE32+ x64) | 1.4 MB | 1,786 / 1,833 / 1,618 | 0.62 s | 0.09 s | 22.3 s |
| `go.elf` (Go, ELF x86-64) | 1.8 MB | 1,483 / 1,483 / 1,483 | 0.45 s | 0.10 s | 17.3 s |
| `rtti64.elf` (ELF x86-64 .so) | 10 KB | 25 / 30 / 34 | 0.08 s | 0.06 s | 4.8 s |
| `classic-arm64` (Mach-O arm64) | 49 KB | 8 / 13 / 10 | 0.04 s | 0.06 s | 4.8 s |

**Decompilation** (Binfera / Kuna)

| File | One function | Whole program | 11 questions |
|---|---:|---:|---:|
| `i686.exe` | 0.07 / 0.06 s | 0.07 / 0.06 s | 0.07 / 0.54 s |
| `rtti32.dll` | 0.07 / 0.06 s | 0.08 / 0.07 s | 0.08 / 0.54 s |
| `demo.exe` | 0.14 / 0.10 s | 0.72 / 0.44 s | 0.58 / 0.91 s |
| `register_abi.exe` | 2.00 / 0.98 s | 20.4 / 13.5 s | 2.73 / 3.63 s |
| `go.elf` | 0.76 / 0.59 s | 13.8 / 10.6 s | 1.33 / 3.21 s |
| `rtti64.elf` | 0.08 s / n/c | 0.09 / 0.08 s | 0.09 s / n/c |
| `classic-arm64` | 0.05 / 0.06 s | 0.05 / 0.07 s | 0.05 / 0.61 s |

Kuna lists functions and decompiles faster on the larger files. Binfera answers a series of questions faster, because one session analyses the file once.

- **Function list:** `binfera --query functions`, `kuna functions --json`, and Ghidra's `analyzeHeadless -import` with default auto-analysis.
- **One function:** the largest function, decompiled to JSON.
- **Whole program:** `binfera --decompile-all --jobs 1` and `kuna decompile-all --json`, each with default settings otherwise.
- **11 questions:** the function list, the strings, and the disassembly, callees and C of the three largest functions. Binfera answers them in one `--decompile-serve` session. Kuna has no session mode, so it runs 11 commands.
- **n/c:** Kuna loads this shared object at a different base address, so the requested address does not exist in its view.
- **Versions:** Binfera `262d0a6`; Kuna 1.1016 (macos-arm64 release); Ghidra 12.2. Apple M1 Max, macOS 27.2.1, 2026-12-06.

??? note "Binfera on Windows"
    Windows 11 Pro, a 6-vCPU VM on an AMD Ryzen 5 7640HS, Microsoft Defender on. Binfera `262d0a6`, whole program with `--jobs 4`.

    | File | Function list | 11 questions | One function | Whole program |
    |---|---:|---:|---:|---:|
    | `i686.exe` | 0.08 s | 0.09 s | 0.08 s | 0.12 s |
    | `rtti32.dll` | 0.08 s | 0.09 s | 0.09 s | 0.14 s |
    | `demo.exe` | 0.10 s | 1.03 s | 0.21 s | 0.77 s |
    | `register_abi.exe` | 0.83 s | 8.48 s | 6.90 s | 16.20 s |
    | `go.elf` | 0.60 s | 2.43 s | 1.23 s | 9.10 s |
    | `rtti64.elf` | 0.10 s | 0.11 s | 0.10 s | 0.15 s |
    | `classic-arm64` | 0.08 s | 0.09 s | 0.09 s | 0.13 s |

Raw results and scripts: [`provider-fixtures-…-macos.jsonl`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/provider-fixtures-binfera-262d0a6-kuna-1.1016-ghidra-12.2-macos-2026-12-06.jsonl), [`provider-session-…-macos.jsonl`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/provider-session-binfera-262d0a6-macos-2026-12-06.jsonl), [`provider-session-…-windows.jsonl`](https://github.com/Karib0u/binfera/blob/main/scripts/bench/results/provider-session-binfera-262d0a6-windows-2026-12-06.jsonl); `scripts/bench/provider_tri_bench.py`, `scripts/bench/provider_session_bench.py`.

## Speed against Binary Ninja Free

**Binfera lists functions sooner on 16 of 20 files with stable inventories**, including all 7 where the two tools agree on at least 80% of function starts.

| File | Binfera | Binary Ninja Free | Start overlap |
|---|---:|---:|---:|
| Hive (Go, 2.3 MB) | 2.77 s | 105.61 s | 93.4% |
| NimBlackout (0.5 MB) | 0.97 s | 13.22 s | 90.5% |
| NotPetya (0.36 MB) | 0.80 s | 7.87 s | 97.2% |
| Small x64 PE fixture | 0.71 s | 0.21 s | 100% |

**Method**

- **Binfera:** time to the first `--decompile-all --jobs 1` record.
- **Binary Ninja Free:** from opening the file in the running GUI to the end of default analysis, through its local [MCP](https://docs.binary.ninja/guide/mcp.html) endpoint. Default analysis does more than list functions.
- **Overlap:** shared function starts divided by their union, by file offset. DarkGate and a 9.6 MB PE had unstable inventories and are left out of the tally.
- **Runs:** median of three, on 22 corpus files and 8 source fixtures.
- **Versions:** Binfera 1.0.1 and Binary Ninja Free 6.0.10905. Apple M1 Max, macOS 27.2, 2026-11-17.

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

**On eight source fixtures, Binfera finishes decompiling a median of 12 times sooner than rev.ng emits its C.** Binfera's function list arrives a median of 15 times sooner than rev.ng's analysis model. Start-up counts for both on files this small.

| File | Binfera | rev.ng |
|---|---:|---:|
| Windows x64 DLL | 1.17 s | 3.79 s |
| Linux x64 ELF | 0.35 s | 3.99 s |
| Windows ARM64 PE | 0.29 s | 3.53 s |
| macOS x64 Mach-O | 0.34 s | 4.60 s |

**Method**

- **Binfera:** time to the function list and to the end of the `--decompile-all --jobs 1` batch.
- **rev.ng:** `quick analyze` to its default model (which also holds inferred prototypes and data structures), and `quick artifact emit-c-as-single-file` to its C output.
- **Runs:** median of three, in one Linux x86-64 container on an Apple M1 Max, container start-up excluded. 2026-11-17.
- **Versions:** Binfera 1.0.1 and rev.ng `0e2b259`.

??? note "Function starts and pseudocode"

    Binfera found 39 of 40 starts verified against ELF text symbols, PE export and entry records, or Mach-O linker metadata. Rev.ng found all 40, including the ARM64 Windows export Binfera missed. Rev.ng also listed six import stubs, two ARM-mode entries in Thumb code and one Mach-O string as a function.

    Both tools preserve the unsigned `mix` comparison and miss the ARM64 scalar floating-point signature. Binfera preserves the return path after `malloc` in both Mach-O fixtures. Rev.ng preserves the string-length return in the ARM64 ELF `imported` wrapper, which Binfera omits.

    Rev.ng passed all 182 source-derived cases that ran on isolated C. The other 184 cases are unscored by this probe, which provides standard headers and leaves out generated stack types, segment data and runtime helpers.

## Agreement with capa

Binfera runs the unmodified capa rules. Each file's results are compared with pinned Python capa 10.0.0 and capa-rules v10.0.0: same rule names and same match addresses.

| Backend | Reference | Result |
|---|---|---|
| x86 / x64 PE, ELF, shellcode | Python capa | **376 / 376** files identical (11,412 matches, none missing or extra) |
| .NET | Python capa with `dnfile` | **8 / 8** files identical |
| AArch64 ELF | Ghidra BinExport2 | **29 / 29** rules, 3 / 3 files identical |
| Mach-O (x86_64, arm64) | hand-built fixtures | 30 / 30 tests pass |
| AArch64 PE | hand-built fixtures | 15 / 15 tests pass |

The reference also rejects one malformed ELF. This is a snapshot from 2026-10-21; later recovery changes are tracked in [Compatibility](compatibility.md#function-recovery-differences).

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

=== "Called as a provider"

    ```bash
    # Binfera, Kuna and Ghidra on the same files; one JSON line per file
    python3 scripts/bench/provider_tri_bench.py target/release/binfera /path/to/kuna \
      /path/to/ghidra_12.2_PUBLIC scripts/bench FILE...
    # Binfera's timings alone, for another host (on Windows, too)
    python3 scripts/bench/provider_session_bench.py target/release/binfera rules FILE...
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
