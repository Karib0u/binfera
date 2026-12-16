---
description: "Build, test and release Binfera from source: setup, feedback loops, checks, codebase rules and optional native decompiler checks."
---

# Development

## Setup

Build and run: Rust 1.89+ and the rules submodule.

Development uses Rust 1.99.1, pinned in `rust-toolchain.toml` together with rustfmt, Clippy and the WebAssembly target. Rustup selects and installs these when running Rust commands from the checkout. Normal CI and release jobs use the same version; update their pins with the toolchain file. The packages still support Rust 1.89 (`rust-version` in `Cargo.toml`), which the `msrv` job checks independently.

```bash
git clone https://github.com/Karib0u/binfera.git
cd binfera
git submodule update --init --depth 1 rules
cargo build
```

Parity work also needs `uv`, Python, the test corpus, and the pinned reference. The script initializes submodules, installs the reference into `.venv`, and checks every pin against [`PINNED.md`](https://github.com/Karib0u/binfera/blob/main/PINNED.md):

```bash
scripts/setup_dev.sh
cargo build --release
```

## Feedback loops

Use the cheapest loop that can observe the change.

| Loop | Command | When | Cost |
|---|---|---|---|
| Inner | `cargo test -p binfera --features capa-corpus --test features_parity` | Changes to feature extraction | ~7 s |
| Mid | `python3 scripts/difftest.py --mode full --samples scripts/corpus-smoke.txt --capa-cli target/release/binfera --jobs 6` | Every commit | ~40 s |
| Outer | Mid command with `scripts/corpus-outer.txt` | Before merge or release | ~5 min |

- **Inner** is the transcribed upstream feature contract.
- **Mid** is the smoke regression guard.
- **Outer** measures rule-level agreement and extra rules across the corpus.

Costs are for a 10-core M1 Max after a code change; treat them as orders of magnitude. Results are cached under `.cache/` (Python reference by sample hash, binfera by binary contents), so a rebuild invalidates only the binfera side. The reference side is slow to regenerate (minutes to hours): use `--no-rust-cache` to distrust a binfera result instead of clearing the cache.

`--jobs 1` is the semantic baseline. Any byte difference at another job count is a bug.

Both corpora have a per-sample baseline (`<corpus>.expected.json`), so the exit status reports regressions against known diffs. Re-record with `--write-expected` only for a deliberate change, in the same commit, with the reason stated.

When a recovery improvement changes capa agreement, record the affected formats, the reference backend and version, and the observed change in [Compatibility](compatibility.md#function-recovery-differences). A targeted fixture or sample check can verify the new function starts independently of the differential suite.

## Checks

Before pushing:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
python3 -m unittest discover -s scripts -p 'test_*.py'
```

`cargo test --workspace` takes ~11 s and does not need `tests/testfiles/`.

### Capa corpus tests

The tests that read the pinned capa corpus (`tests/testfiles/`) sit behind the `capa-corpus` feature: extractor parity with capa, recovery and loader checks on real samples, and the slow acceptance and fuzz gates (`#[ignore]`d, about 383 s). Run them when the capa pin in `PINNED.md` moves, or when a change touches what they cover:

```bash
git submodule update --init tests/testfiles
cargo test-corpus                        # alias for the workspace with the feature on
cargo test-corpus -- --include-ignored   # plus the slow gates
cargo test --release -p binfera -p binfera-ghidra -p binfera-cli \
  --features binfera/decompiler,binfera-ghidra/native,binfera-cli/decompiler,binfera/capa-corpus \
  --lib --tests                          # the native decompiler's corpus tests
```

CI runs all of them in the `difftest` job: weekly, on `workflow_dispatch`, or on a pull request with the `difftest` label. A new test that reads `tests/testfiles/` needs `#[cfg(feature = "capa-corpus")]` (or `#![cfg(...)]` for a whole file), or a plain `cargo test` stops compiling without the corpus.

Branch protection requires the `CI result` check. It waits for the web, Rust, determinism, and native decompiler jobs, fails if any required job fails or is cancelled, and accepts jobs skipped by the change filters. Require this check instead of individual matrix jobs, whose platform names are absent when the matrix is skipped.

Before merge or release:

```bash
cargo test-corpus -- --include-ignored
scripts/check_env.sh
python3 scripts/difftest.py --mode full --samples scripts/corpus-outer.txt \
  --capa-cli target/release/binfera --jobs 6
```

Other harnesses:

```bash
python3 scripts/difftest.py --mode <freeze|json|file-features|full> \
  --samples scripts/corpus-smoke.txt --capa-cli target/release/binfera
python3 scripts/determinism.py --samples scripts/corpus-jobs.txt \
  --capa-cli target/release/binfera
python3 scripts/bench.py --samples scripts/corpus-bench.txt --markdown
```

Published measurements and how to reproduce them: [benchmarks.md](benchmarks.md). Never carry a measurement forward from prose or a cached report; rerun it on the commit under evaluation.

## Rules of the codebase

- Never modify `rules/`, `tests/testfiles/`, or `reference/capa/`. They are pinned submodules; bump them only through `PINNED.md` and the gitlink.
- Never silently skip an unknown rule construct, field, or input structure: return a contextual error and a nonzero exit.
- No `unwrap`, `expect`, or unchecked indexing on untrusted sample, rule, or freeze input.
- Keep `#![forbid(unsafe_code)]` on analysis crates. The binding crate is declarations only; its exception is documented in its manifest.
- No Python or external disassembler at runtime.
- Constants copied from Python (limits, byte caps, windows) name the upstream source file in a nearby comment.
- Justify new dependencies in one sentence: maintenance, malformed-input, panic, allocation, unsafe, and license properties.
- Output stays deterministic across job counts.

## Optional native decompiler checks

For changes to the `decompiler` feature, also run:

```sh
cargo test --release -p binfera --features decompiler --test decompiler
cargo test --release -p binfera-ghidra --features native
cargo test --release -p binfera-cli --features decompiler --test decompiler
```

The native CI job runs on Linux, macOS and Windows (MSVC) with Rust 1.89, as a single `cargo test --release -p binfera -p binfera-ghidra -p binfera-cli` call with the three features and `--lib --tests`. See [Decompiler design](decompiler-design.md#tests) for source fixture rebuilding, development reference generation and performance measurements.

## Releasing

1. Set the version in the workspace `Cargo.toml`, `web/src-tauri/Cargo.toml` and `web/src-tauri/tauri.conf.json`, add a `## [X.Y.Z]` section to [`CHANGELOG.md`](https://github.com/Karib0u/binfera/blob/main/CHANGELOG.md) (it becomes the release notes) and check [`PINNED.md`](https://github.com/Karib0u/binfera/blob/main/PINNED.md).
2. Merge to `main` and wait for CI to pass.
3. Run the **Release** workflow by hand with the tag as its input. It builds every archive and desktop installer and publishes nothing.
4. Push the tag: `git tag vX.Y.Z && git push origin vX.Y.Z`. The workflow builds again and creates a **draft** release; it fails if the tag differs from the version in `Cargo.toml`, `web/src-tauri/Cargo.toml` or `web/src-tauri/tauri.conf.json`, or `CHANGELOG.md` has no section for it.
5. Open the draft, check the notes and assets, and publish it. Then run `scripts/install.sh` on a clean machine.

The release holds both the command-line archives and the desktop installers. The **Desktop** workflow, which builds the installers, can also be run on its own by hand; it then publishes nothing.
