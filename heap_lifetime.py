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
heap_lifetime.py - teaching collector for observed malloc/free lifetimes.

Companion source for "Investigating Memory Leaks at Runtime ... with eBPF:
A Tutorial and Evidence Comparison with LeakSanitizer (LSan)".

Three BPF handlers run in kernel context when user-space probes fire:
  malloc entry  (uprobe)    -> save requested size + user stack id per thread
  malloc return (uretprobe) -> insert {bytes, birth, tid, stack} keyed by address
  free entry    (uprobe)    -> delete the record for the released address
The Python controller below runs in user space: it selects one process,
resolves the allocator object it actually maps, attaches the handlers,
reads the maps, and prints a report with health counters.

Scope (deliberately narrow): one selected native x86-64 process, malloc/free
only.  realloc, calloc, aligned allocation, mmap and custom pools are NOT
handled.  This is a teaching example, not a validated leak detector.

Requires: BCC (python3-bpfcc), root or CAP_BPF+CAP_PERFMON, uprobe support.

Usage:
  heap_lifetime.py -p PID [-o MIN_AGE_MS] [--interval S] [--json FILE]
  heap_lifetime.py --spawn "CMD ARGS" [...]   # start CMD with a readiness
                                              # handshake (see leak_fixture.c)
"""
import argparse
import hashlib
import json
import os
import shlex
import signal
import subprocess
import sys
import time

from bcc import BPF

# Health-counter indices (shared with the BPF text below).
HEALTH = {
    0: "entry_events",
    1: "free_untracked",        # free of an address with no live record
    2: "pending_update_fail",
    3: "live_update_fail",
    4: "nested_calls",
    5: "stack_capture_fail",
    6: "missing_entry_state",
    7: "address_collision",
    8: "free_events",
    9: "live_inserts",
}

BPF_TEXT = r"""
#include <uapi/linux/ptrace.h>

struct pending_t {
    u64 bytes;
    s64 stack_id;
    u32 depth;
};

struct allocation_t {
    u64 bytes;
    u64 born_ns;
    s64 stack_id;
    u32 tid;
};

BPF_HASH(pending, u64, struct pending_t, 10240);
BPF_HASH(live, u64, struct allocation_t, LIVE_MAX);
BPF_STACK_TRACE(stacks, 16384);
BPF_ARRAY(health, u64, 16);

static __always_inline int selected(u64 id) {
    return (id >> 32) == TARGET_TGID;
}

static __always_inline void count(int idx) {
    u64 *v = health.lookup(&idx);
    if (v) __sync_fetch_and_add(v, 1);
}

int malloc_enter(struct pt_regs *ctx, size_t size) {
    u64 id = bpf_get_current_pid_tgid();
    if (!selected(id)) return 0;
    count(0);
    struct pending_t *p = pending.lookup(&id);
    if (p) { p->depth++; count(4); return 0; }   /* nested: keep outer request */
    struct pending_t n = {};
    n.bytes = size;
    n.depth = 1;
    n.stack_id = stacks.get_stackid(ctx, BPF_F_USER_STACK);
    if (n.stack_id < 0) count(5);
    if (pending.update(&id, &n)) count(2);
    return 0;
}

int malloc_return(struct pt_regs *ctx) {
    u64 id = bpf_get_current_pid_tgid();
    if (!selected(id)) return 0;
    struct pending_t *p = pending.lookup(&id);
    if (!p) { count(6); return 0; }
    if (p->depth > 1) { p->depth--; return 0; }
    struct allocation_t a = {
        .bytes = p->bytes, .born_ns = bpf_ktime_get_ns(),
        .stack_id = p->stack_id, .tid = (u32)id
    };
    pending.delete(&id);
    u64 address = PT_REGS_RC(ctx);
    if (!address) return 0;
    if (live.lookup(&address)) count(7);
    if (live.update(&address, &a)) count(3);
    else count(9);
    return 0;
}

int free_enter(struct pt_regs *ctx, void *ptr) {
    u64 id = bpf_get_current_pid_tgid();
    if (!selected(id)) return 0;
    u64 address = (u64)ptr;
    if (!address) return 0;
    count(8);
    if (live.delete(&address)) count(1);
    return 0;
}
"""


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def mapped_allocator(pid):
    """Return the libc object actually mapped by the target (allocator identity)."""
    with open(f"/proc/{pid}/maps") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 6 and "libc.so" in parts[5]:
                return parts[5]
    raise RuntimeError("target does not map a libc.so; allocator not covered")


def tgid_of(pid):
    """Kernel TGID for the selected process (what bpf_get_current_pid_tgid reports)."""
    with open(f"/proc/{pid}/status") as f:
        for line in f:
            if line.startswith("Tgid:"):
                return int(line.split()[1])
    raise RuntimeError("cannot read Tgid")


class Collector:
    def __init__(self, pid, live_max=1_000_000):
        self.pid = pid
        self.tgid = tgid_of(pid)
        self.exe = os.readlink(f"/proc/{pid}/exe")
        self.libc = mapped_allocator(pid)
        self.identity = {
            "pid": pid, "tgid": self.tgid,
            "exe": self.exe, "exe_sha256": sha256(self.exe),
            "allocator": self.libc, "allocator_sha256": sha256(self.libc),
            "kernel": os.uname().release,
        }
        text = (BPF_TEXT.replace("TARGET_TGID", str(self.tgid))
                        .replace("LIVE_MAX", str(live_max)))
        self.b = BPF(text=text)
        # Attach in an order that limits split entry/return pairs: free first,
        # then return, then entry (a return without entry state is counted).
        self.b.attach_uprobe(name=self.libc, sym="free",
                             fn_name="free_enter", pid=self.tgid)
        self.b.attach_uretprobe(name=self.libc, sym="malloc",
                                fn_name="malloc_return", pid=self.tgid)
        self.b.attach_uprobe(name=self.libc, sym="malloc",
                             fn_name="malloc_enter", pid=self.tgid)
        self.attached_ns = time.monotonic_ns()

    def health(self):
        h = self.b["health"]
        return {name: int(h[h.Key(i)].value) for i, name in HEALTH.items()}

    def report(self, min_age_ms=0, max_records=100_000, max_frames=8):
        # bpf_ktime_get_ns() and time.monotonic_ns() both read CLOCK_MONOTONIC.
        now = time.monotonic_ns()
        live, stacks = self.b["live"], self.b["stacks"]
        groups, seen, truncated = {}, 0, False
        for k, v in live.items():                     # bounded traversal
            seen += 1
            if seen > max_records:
                truncated = True
                break
            if (now - v.born_ns) < min_age_ms * 1_000_000:
                continue
            g = groups.setdefault(int(v.stack_id),
                                  {"bytes": 0, "objects": 0, "sizes": []})
            g["bytes"] += int(v.bytes)
            g["objects"] += 1
            g["sizes"].append(int(v.bytes))
        out = []
        for sid, g in sorted(groups.items(), key=lambda kv: -kv[1]["bytes"]):
            frames = []
            if sid >= 0:                               # export stack before cleanup
                for addr in stacks.walk(sid):
                    frames.append(self.b.sym(addr, self.tgid, show_offset=True)
                                  .decode(errors="replace"))
                    if len(frames) >= max_frames:
                        break
            out.append({"stack_id": sid, **g, "frames": frames})
        return {"identity": self.identity, "min_age_ms": min_age_ms,
                "records_scanned": seen, "truncated": truncated,
                "groups": out, "health": self.health()}


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("-p", "--pid", type=int)
    g.add_argument("--spawn", help="command to start with a READY/DONE handshake")
    ap.add_argument("-o", "--min-age-ms", type=int, default=0)
    ap.add_argument("--interval", type=float, default=1.0,
                    help="seconds to observe when using -p")
    ap.add_argument("--json", help="write the report as JSON to this file")
    args = ap.parse_args()

    proc = None
    if args.spawn:
        proc = subprocess.Popen(shlex.split(args.spawn) + ["--handshake"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                text=True, bufsize=1)
        line = proc.stdout.readline().strip()
        if not line.startswith("READY"):
            sys.exit(f"setup failure: no READY from target ({line!r})")
        pid = proc.pid
    else:
        pid = args.pid

    try:
        col = Collector(pid)
    except Exception as e:                            # report the failed prerequisite
        if proc:
            proc.kill()
        sys.exit(f"setup failure: {e}")

    if proc:
        proc.stdin.write("go\n")                      # start controlled allocations
        proc.stdin.flush()
        line = proc.stdout.readline().strip()
        if line != "DONE":
            print(f"warning: unexpected target output {line!r}", file=sys.stderr)
        time.sleep(0.05)
    else:
        time.sleep(args.interval)

    rep = col.report(min_age_ms=args.min_age_ms)       # snapshot while target lives
    h = rep["health"]
    incomplete = any(h[k] for k in ("pending_update_fail", "live_update_fail",
                                    "missing_entry_state", "address_collision",
                                    "nested_calls")) or rep["truncated"]
    rep["status"] = "incomplete" if incomplete else "observations"

    if proc:
        proc.stdin.write("exit\n")
        proc.stdin.flush()
        proc.wait(timeout=10)

    if args.json:
        with open(args.json, "w") as f:
            json.dump(rep, f, indent=2)
    print(f"status: {rep['status']}")
    for grp in rep["groups"]:
        print(f"{grp['bytes']} bytes in {grp['objects']} allocations "
              f"(sizes {grp['sizes'][:8]}) from stack {grp['stack_id']}")
        for fr in grp["frames"]:
            print(f"    {fr}")
    print("health:", json.dumps(h))


if __name__ == "__main__":
    main()
