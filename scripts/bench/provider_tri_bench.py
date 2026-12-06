#!/usr/bin/env python3
"""binfera vs Kuna vs Ghidra on the same files, each called the way an REA provider would.

usage: tri_bench.py BINFERA KUNA GHIDRA_DIR BENCH_DIR FILE...
Prints one JSON object per file. Median of RUNS for every timing.
"""
import json, os, statistics, subprocess, sys, time

RUNS = 3
binfera, kuna, ghidra_dir, bench_dir, files = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:]
sys.path.insert(0, bench_dir)
import bench_vs_ghidra  # the repository's own Ghidra timing (import + auto-analysis + CountFunctions)

env = {k: v for k, v in os.environ.items() if k != "BINFERA_RULES_DIR"}


def run(cmd, stdin=None):
    t = time.perf_counter()
    p = subprocess.run(cmd, input=stdin, capture_output=True, env=env, timeout=1800)
    return time.perf_counter() - t, p


def med(fn):
    out = [fn() for _ in range(RUNS)]
    return round(statistics.median(t for t, _ in out), 3), out[-1][1]


def chain(cmds):
    """Run commands one after another; total seconds and whether all exited 0."""
    def go():
        t, ok = 0.0, True
        for c in cmds:
            dt, p = run(c)
            t += dt
            ok = ok and p.returncode == 0
        return t, ok
    return go


for f in files:
    inv = json.loads(run([binfera, f, "--query", "functions"])[1].stdout)["functions"]
    big = [hex(x["address"]) for x in sorted((x for x in inv if x.get("instructions")), key=lambda x: -x["instructions"])[:3]]
    row = {"file": os.path.basename(f), "kb": os.path.getsize(f) // 1024, "functions_asked": big}

    # binfera
    row["binfera_list_s"], p = med(lambda: run([binfera, f, "--query", "functions"]))
    row["binfera_functions"] = len(json.loads(p.stdout)["functions"])
    row["binfera_one_s"], p = med(lambda: run([binfera, f, "--decompile-function", big[0], "--json"]))
    row["binfera_one_ok"] = p.returncode == 0
    row["binfera_all_s"], p = med(lambda: run([binfera, f, "--decompile-all", "--jobs", "1"]))
    row["binfera_all_ok"] = p.returncode == 0
    session = "".join(json.dumps(r) + "\n" for r in [{"op": "functions"}, {"op": "strings"}]
                      + [{"op": op, "address": a} for op in ("disasm", "callees", "decompile") for a in big]).encode()
    row["binfera_11q_s"], p = med(lambda: run([binfera, f, "--decompile-serve"], session))
    row["binfera_11q_ok"] = p.returncode == 0 and not any(json.loads(l)["type"] == "error" for l in p.stdout.splitlines())

    # Kuna: no session mode, so each question is its own process.
    row["kuna_list_s"], p = med(lambda: run([kuna, "functions", f, "--json"]))
    try:
        row["kuna_functions"] = json.loads(p.stdout)["count"]
    except Exception:
        row["kuna_functions"] = None
    row["kuna_one_s"], p = med(lambda: run([kuna, "decompile", f, big[0], "--addr", "--json"]))
    row["kuna_one_ok"] = p.returncode == 0
    row["kuna_all_s"], p = med(lambda: run([kuna, "decompile-all", f, "--json"]))
    row["kuna_all_ok"] = p.returncode == 0
    cmds = [[kuna, "functions", f, "--json"], [kuna, "strings", f, "--json", "--no-xrefs"]]
    cmds += [[kuna, "disassemble", f, a, "--addr", "--json"] for a in big]
    cmds += [[kuna, "xrefs", f, "--from", a, "--kind", "call", "--json"] for a in big]
    cmds += [[kuna, "decompile", f, a, "--addr", "--json"] for a in big]
    row["kuna_11q_s"], row["kuna_11q_ok"] = med(chain(cmds))

    # Ghidra headless: time to an analysed program (its function list), JVM start included.
    g = [bench_vs_ghidra.ghidra(ghidra_dir, f) for _ in range(RUNS)]
    row["ghidra_list_s"] = round(statistics.median(x[0] for x in g), 3)
    row["ghidra_functions"], row["ghidra_thunks"] = g[-1][1], g[-1][2]

    print(json.dumps(row), flush=True)
