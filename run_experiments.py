#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Nishant Singh <nsinghksw@gmail.com>
#
# Companion file for the paper
#   "Investigating Memory Leaks at Runtime on Linux-Based IoT and Edge Systems
#    with eBPF: A Tutorial and Evidence Comparison with LeakSanitizer (LSan)"
#   N. Singh, R. Kumar, and S. Singh. DOI: 10.5281/zenodo.24718870
#   https://doi.org/10.5281/zenodo.24718870
# Repository: https://github.com/nsinghksw/eBPF
#
# Licensed under the MIT License; see the LICENSE file in the repository root.
"""
run_experiments.py - reproduces every measurement reported in Section VI-E of
the paper.  Writes raw tool output to results/raw/ and a summary to
results/summary.json.  Nothing is synthesized: every number in the summary is
parsed from a raw log that is kept next to it.

Usage (as root, on a host with uprobes and BCC/bpftrace installed):
    python3 run_experiments.py [--reps 10] [--bench-iters 200000]
"""
import argparse
import json
import os
import platform
import re
import shutil
import statistics
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "results", "raw")
FIX = os.path.join(HERE, "leak_fixture")
FIX_LSAN = os.path.join(HERE, "leak_fixture_lsan")
PY = "/usr/bin/python3"
MEMLEAK_BCC = shutil.which("memleak-bpfcc") or "/usr/sbin/memleak-bpfcc"
MEMLEAK_LIBBPF = os.environ.get("MEMLEAK_LIBBPF", os.path.join(HERE, "memleak"))
CONTROL_MODES = ["freed", "direct", "indirect", "reachable", "worker"]
LSAN_MODES = CONTROL_MODES + ["abrupt", "explicit"]


def sh(cmd):
    return subprocess.run(cmd, shell=True, capture_output=True, text=True).stdout.strip()


def save(name, text):
    with open(os.path.join(RAW, name), "w") as f:
        f.write(text)


def environment():
    return {
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "cpu_model": sh("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2").strip(),
        "virtualization": sh("systemd-detect-virt 2>/dev/null || true") or "unknown",
        "bpf_jit_enable": sh("cat /proc/sys/net/core/bpf_jit_enable"),
        "gcc": sh("gcc --version | head -1"),
        "glibc": sh("ldd --version | head -1"),
        "bcc_package": sh("dpkg-query -W -f='${Version}' python3-bpfcc 2>/dev/null"),
        "bpftrace": sh("bpftrace --version"),
        "libbpf_tools_memleak": MEMLEAK_LIBBPF,
        "kernel_config_kprobes": sh("zcat /proc/config.gz 2>/dev/null | grep -E '^# CONFIG_KPROBES|^CONFIG_KPROBES='"),
    }


# ---------------------------------------------------------------- E1: LSan
def lsan_run(mode):
    p = subprocess.run([FIX_LSAN, mode], capture_output=True, text=True)
    out = p.stdout + p.stderr
    direct = sum(int(m) for m in re.findall(r"Direct leak of (\d+) byte", out))
    indirect = sum(int(m) for m in re.findall(r"Indirect leak of (\d+) byte", out))
    reports = out.count("ERROR: LeakSanitizer: detected memory leaks")
    return {"exit": p.returncode, "direct_bytes": direct,
            "indirect_bytes": indirect, "reports": reports}, out


# ------------------------------------------------- handshake-driven target
class Target:
    def __init__(self, mode, extra=()):
        self.p = subprocess.Popen([FIX, mode, *extra, "--handshake"],
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, bufsize=1)
        line = self.p.stdout.readline().strip()
        assert line.startswith("READY"), line
        self.pid = self.p.pid

    def go(self):
        self.p.stdin.write("go\n"); self.p.stdin.flush()
        line = self.p.stdout.readline().strip()
        assert line == "DONE", line

    def finish(self):
        self.p.stdin.write("exit\n"); self.p.stdin.flush()
        _, err = self.p.communicate(timeout=60)
        return err


# ---------------------------------------- E2: teaching collector controls
def heap_lifetime_run(mode, tag):
    js = os.path.join(RAW, f"heap_lifetime_{mode}_{tag}.json")
    p = subprocess.run([PY, os.path.join(HERE, "heap_lifetime.py"),
                        "--spawn", f"{FIX} {mode}", "--json", js],
                       capture_output=True, text=True, timeout=300)
    save(f"heap_lifetime_{mode}_{tag}.txt", p.stdout + p.stderr)
    rep = json.load(open(js))
    return {"status": rep["status"],
            "outstanding_bytes": sum(g["bytes"] for g in rep["groups"]),
            "outstanding_objects": sum(g["objects"] for g in rep["groups"]),
            "sizes": sorted(s for g in rep["groups"] for s in g["sizes"]),
            "stack_groups": len(rep["groups"]),
            "health": rep["health"]}


# ------------------------------------------------ E3: established memleak
def wait_for(proc, pattern, timeout=120):
    buf, t0 = [], time.time()
    while time.time() - t0 < timeout:
        line = proc.stdout.readline()
        if not line:
            break
        buf.append(line)
        if re.search(pattern, line):
            return "".join(buf)
    raise RuntimeError(f"pattern {pattern!r} not seen:\n" + "".join(buf))


def memleak_run(tool, mode, tag):
    t = Target(mode)
    cmd = ([PY, MEMLEAK_BCC] if tool == "bcc"
           else ["stdbuf", "-oL", MEMLEAK_LIBBPF])
    cmd += ["-p", str(t.pid), "1"]
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    m = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True, bufsize=1, env=env)
    # Readiness: wait for the first periodic report, which proves the
    # handlers are attached and the report loop is running.
    head = wait_for(m, r"\[\d+:\d+:\d+\]")
    t.go()
    time.sleep(2.5)            # at least two full report intervals after DONE
    m.terminate()
    rest, _ = m.communicate(timeout=30)
    t.finish()
    out = head + rest
    save(f"memleak_{tool}_{mode}_{tag}.txt", out)
    # Use the last complete report block.
    blocks = re.split(r"\[\d+:\d+:\d+\]", out)
    last = blocks[-1] if len(blocks) > 1 else ""
    pairs = [(int(b), int(n)) for b, n in
             re.findall(r"(\d+) bytes in (\d+) allocations from stack", last)]
    return {"reports": len(blocks) - 1,
            "outstanding_bytes": sum(b for b, _ in pairs),
            "outstanding_objects": sum(n for _, n in pairs),
            "stack_groups": len(pairs)}


# ---------------------------------------------------- E4: late attachment
def late_attach_run(tag):
    t = Target("direct")
    t.go()                                         # leak happens before attach
    p = subprocess.run([PY, os.path.join(HERE, "heap_lifetime.py"), "-p",
                        str(t.pid), "--interval", "1",
                        "--json", os.path.join(RAW, f"late_{tag}.json")],
                       capture_output=True, text=True, timeout=300)
    t.finish()
    save(f"late_{tag}.txt", p.stdout + p.stderr)
    rep = json.load(open(os.path.join(RAW, f"late_{tag}.json")))
    return {"outstanding_bytes": sum(g["bytes"] for g in rep["groups"])}


# --------------------------------------------------------- E5: overhead
def bench_once(cond, iters):
    if cond == "lsan":
        p = subprocess.run([FIX_LSAN, "bench", str(iters)],
                           capture_output=True, text=True)
        m = re.search(r"BENCH_NS (\d+)", p.stderr)
        return int(m.group(1))
    t = Target("bench", (str(iters),))
    tracer = None
    env = dict(os.environ, PYTHONUNBUFFERED="1")
    if cond == "heap_lifetime":
        tracer = subprocess.Popen([PY, "-u", "-c", f"""
import sys, time
sys.path.insert(0, {HERE!r})
import heap_lifetime as h
c = h.Collector({t.pid})
print('ATTACHED', flush=True)
sys.stdin.readline()
"""], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, bufsize=1)
        wait_for(tracer, r"ATTACHED")
    elif cond in ("memleak_bcc", "memleak_libbpf"):
        cmd = ([PY, MEMLEAK_BCC] if cond == "memleak_bcc"
               else ["stdbuf", "-oL", MEMLEAK_LIBBPF])
        tracer = subprocess.Popen(cmd + ["-p", str(t.pid), "1"],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True,
                                  bufsize=1, env=env)
        wait_for(tracer, r"\[\d+:\d+:\d+\]")
    elif cond == "uprobe_empty":
        # Dispatch-cost control: same three probe points, empty handlers.
        libc = "/lib/x86_64-linux-gnu/libc.so.6"
        prog = (f"uprobe:{libc}:malloc {{}} uretprobe:{libc}:malloc {{}} "
                f"uprobe:{libc}:free {{}} BEGIN {{ printf(\"READY\\n\"); }}")
        tracer = subprocess.Popen(["bpftrace", "-p", str(t.pid), "-e", prog],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True, bufsize=1)
        wait_for(tracer, r"^READY")
    t.go()
    err = t.finish()
    if tracer:
        tracer.terminate()
        try:
            tracer.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            tracer.kill()
    return int(re.search(r"BENCH_NS (\d+)", err).group(1))


def summarize(xs):
    xs = sorted(xs)
    q = statistics.quantiles(xs, n=4) if len(xs) >= 4 else [xs[0], xs[len(xs)//2], xs[-1]]
    return {"n": len(xs), "median": statistics.median(xs), "q1": q[0],
            "q3": q[2], "min": xs[0], "max": xs[-1]}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=10)
    ap.add_argument("--bench-iters", type=int, default=200000)
    ap.add_argument("--only", default="E1,E2,E3,E4,E5")
    a = ap.parse_args()
    os.makedirs(RAW, exist_ok=True)
    only = set(a.only.split(","))
    summary = {"environment": environment(), "reps": a.reps,
               "bench_iters": a.bench_iters,
               "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    print(json.dumps(summary["environment"], indent=1), flush=True)

    if "E1" in only:
        e1 = {}
        for mode in LSAN_MODES:
            runs = []
            for r in range(a.reps):
                res, out = lsan_run(mode)
                save(f"lsan_{mode}_{r}.txt", out)
                runs.append(res)
            e1[mode] = runs
            print("E1", mode, runs[0], "identical:", all(x == runs[0] for x in runs), flush=True)
        summary["E1_lsan"] = e1

    if "E2" in only:
        e2 = {}
        for mode in CONTROL_MODES:
            e2[mode] = [heap_lifetime_run(mode, r) for r in range(a.reps)]
            print("E2", mode, e2[mode][0], flush=True)
        summary["E2_heap_lifetime"] = e2

    if "E3" in only:
        e3 = {}
        for tool in ("bcc", "libbpf"):
            for mode in CONTROL_MODES:
                key = f"{tool}:{mode}"
                e3[key] = [memleak_run(tool, mode, r) for r in range(min(a.reps, 5))]
                print("E3", key, e3[key], flush=True)
        summary["E3_memleak"] = e3

    if "E4" in only:
        summary["E4_late_attach"] = [late_attach_run(r) for r in range(min(a.reps, 5))]
        print("E4", summary["E4_late_attach"], flush=True)

    if "E5" in only:
        e5 = {}
        conds = ["native", "lsan", "uprobe_empty", "heap_lifetime", "memleak_bcc", "memleak_libbpf"]
        # Interleave conditions across repetitions to spread drift.
        raw = {c: [] for c in conds}
        for r in range(a.reps):
            for c in conds:
                raw[c].append(bench_once(c, a.bench_iters))
            print("E5 rep", r, {c: raw[c][-1] for c in conds}, flush=True)
        for c in conds:
            s = summarize(raw[c])
            s["ns_per_pair_median"] = s["median"] / a.bench_iters
            s["raw_ns"] = raw[c]
            e5[c] = s
        base = e5["native"]["median"]
        for c in conds:
            e5[c]["slowdown_vs_native"] = e5[c]["median"] / base
        summary["E5_overhead"] = e5

    summary["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    path = os.path.join(HERE, "results", f"summary_{'_'.join(sorted(only))}.json")
    with open(path, "w") as f:
        json.dump(summary, f, indent=2)
    print("wrote", path)


if __name__ == "__main__":
    main()
