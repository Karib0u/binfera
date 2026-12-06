#!/usr/bin/env python3
"""Time binfera as a provider would call it. Median of RUNS per measurement.

usage: bench2.py BINFERA RULES_DIR FILE...   (prints one JSON object per file, then a load line)
"""
import json, os, statistics, subprocess, sys, time

RUNS = 3
binfera, rules, files = sys.argv[1], sys.argv[2], sys.argv[3:]
# BINFERA_RULES_DIR would make clap reject the decompiler modes; pass -r to the rules step only.
env = {k: v for k, v in os.environ.items() if k != "BINFERA_RULES_DIR"}


def run(args, stdin=None):
    start = time.perf_counter()
    p = subprocess.run([binfera, *args], input=stdin, capture_output=True, env=env)
    return time.perf_counter() - start, p


def median(args, stdin=None):
    times, last = [], None
    for _ in range(RUNS):
        t, last = run(args, stdin)
        times.append(t)
    return round(statistics.median(times), 3), last


def load():
    try:
        return os.getloadavg()[0]
    except (OSError, AttributeError):
        return None


# Wait (up to 15 minutes) for a quiet machine.
deadline = time.time() + 900
while not os.environ.get("BENCH_NOWAIT") and (load() or 0) > 3 and time.time() < deadline:
    time.sleep(10)
print(json.dumps({"load_start": load()}), flush=True)

for f in files:
    inv = json.loads(run([f, "--query", "functions"])[1].stdout)["functions"]
    big = sorted((x for x in inv if x.get("instructions")), key=lambda x: -x["instructions"])[:3]
    hexes = [hex(x["address"]) for x in big]
    session = "".join(
        json.dumps(r) + "\n"
        for r in [{"op": "functions"}, {"op": "strings"}]
        + [{"op": op, "address": a} for op in ("disasm", "callees", "decompile") for a in hexes]
    ).encode()
    caps_t, caps = median([f, "-j", "-q", "-r", rules])
    inv_t, _ = median([f, "--query", "functions"])
    sess_t, sess = median([f, "--decompile-serve"], session)
    records = [json.loads(l) for l in sess.stdout.splitlines()]
    one_t, one = median([f, "--decompile-function", hexes[0], "--json"])
    all_t, everything = median([f, "--decompile-all", "--jobs", "4"])
    print(json.dumps({
        "file": os.path.basename(f),
        "kb": os.path.getsize(f) // 1024,
        "capabilities_s": caps_t,
        "rules_matched": len(json.loads(caps.stdout)["rules"]),
        "functions_s": inv_t,
        "functions": len(inv),
        "session_s": sess_t,
        "session_records": len(records),
        "session_errors": sum(r["type"] == "error" for r in records),
        "decompile_function_s": one_t,
        "decompile_function_ok": one.returncode == 0,
        "decompile_all_s": all_t,
        "decompile_all_functions": sum(1 for l in everything.stdout.splitlines() if json.loads(l).get("type") == "function"),
        "exit_codes_ok": all(p.returncode == 0 for p in (caps, sess, one, everything)),
    }), flush=True)
print(json.dumps({"load_end": load()}), flush=True)
