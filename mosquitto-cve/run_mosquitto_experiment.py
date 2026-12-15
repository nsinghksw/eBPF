#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Nishant Singh <nsinghksw@gmail.com>
#
# Reproduces CVE-2023-28366 in Eclipse Mosquitto 2.0.15 (vulnerable) and shows
# it fixed in 2.0.16, and compares what eBPF memleak (live) and LeakSanitizer
# (exit) report for the same defect. Writes raw logs to results/raw and a
# summary to results/mosquitto_summary.json. Every number in the summary is
# parsed from a raw log kept beside it.
import json, os, re, signal, socket, subprocess, sys, time, statistics

HERE = os.path.dirname(os.path.abspath(__file__))
RAW = os.path.join(HERE, "results", "raw")
PORT = 1899
CONF = "/tmp/exp.conf"
MEMLEAK = os.environ.get("MEMLEAK_BCC", "/usr/sbin/memleak-bpfcc")
PY = "/usr/bin/python3"
TRIGGER = os.path.join(HERE, "mqtt_dup_qos2.py")


def sh(c):
    return subprocess.run(c, shell=True, capture_output=True, text=True).stdout.strip()


def write_conf():
    open(CONF, "w").write(
        f"listener {PORT} 127.0.0.1\nallow_anonymous true\npersistence false\n"
        "log_dest none\nsys_interval 1\nmax_queued_messages 0\n"
        "max_inflight_messages 65535\n")


def port_free(timeout=25):
    t = time.time()
    while time.time() - t < timeout:
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", PORT)); s.close(); time.sleep(0.2)
        except OSError:
            return True
    return False


def port_up(timeout=25):
    t = time.time()
    while time.time() - t < timeout:
        s = socket.socket()
        try:
            s.connect(("127.0.0.1", PORT)); s.close(); return True
        except OSError:
            time.sleep(0.2)
    return False


def kill_all():
    subprocess.run("pkill -9 -f 'mq/.*/src/mosquitto' 2>/dev/null", shell=True)
    port_free()


def broker_bin(kind, ver):
    return os.path.join(HERE, f"{kind}{ver}", "src", "mosquitto")


def read_heap(secs=2.5, retries=4):
    for _ in range(retries):
        v = _read_heap_once(secs)
        if v is not None:
            return v
        time.sleep(0.5)
    return None


def _read_heap_once(secs=2.5):
    """Read $SYS/broker/heap/current from the broker over MQTT."""
    def rl(n):
        o = bytearray()
        while True:
            b = n & 0x7F; n >>= 7
            o.append(b | 0x80 if n else b)
            if not n: break
        return bytes(o)
    try:
        s = socket.create_connection(("127.0.0.1", PORT), timeout=5); s.settimeout(3)
    except OSError:
        return None
    cid = b"mon"
    p = (b"\x00\x04MQTT\x04\x02\x00\x3c" + rl(len(cid))[:0] + bytes([0, len(cid)]) + cid)
    s.sendall(b"\x10" + rl(len(p)) + p)
    try: s.recv(100)
    except OSError: return None
    top = b"$SYS/broker/heap/current"
    body = bytes([0, 1]) + bytes([len(top) >> 8, len(top) & 0xFF]) + top + b"\x00"
    s.sendall(b"\x82" + rl(len(body)) + body)
    try: s.recv(100)
    except OSError: pass
    last = None; t = time.time()
    while time.time() - t < secs:
        try: d = s.recv(4096)
        except OSError: break
        i = 0
        while i + 4 < len(d):
            if d[i] & 0xF0 == 0x30:
                rem = d[i + 1]; tl = (d[i + 2] << 8) | d[i + 3]
                payload = d[i + 4 + tl:i + 2 + rem]
                try: last = int(payload.decode())
                except ValueError: pass
                i += 2 + rem
            else:
                i += 1
    s.close()
    return last


def start_broker(kind, ver, env=None):
    kill_all()
    e = dict(os.environ)
    if env: e.update(env)
    p = subprocess.Popen([broker_bin(kind, ver), "-c", CONF],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=e)
    if not port_up():
        raise RuntimeError(f"broker {kind}{ver} did not come up")
    return p


def trigger(n, hold=0.0):
    return subprocess.Popen(
        [PY, TRIGGER, "--port", str(PORT), "--count", str(n), "--unique-mids"]
        + (["--hold", str(hold)] if hold else []),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)


# ---------------------------------------------------- E-HEAP: broker heap delta
def rss_kb(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        return None
    return None


def heap_case(ver, n, reps):
    """Resident-set growth of the broker while a client holds the attack open.
    RSS (not MQTT $SYS) is used so the method is identical for both versions."""
    deltas = []
    for r in range(reps):
        b = start_broker("plain", ver)
        time.sleep(1)
        before = rss_kb(b.pid)
        tp = trigger(n, hold=15)
        tp.stdout.readline()               # wait for "sent ..."
        time.sleep(3)
        during = rss_kb(b.pid)
        tp.kill(); tp.wait()
        b.kill(); b.wait()
        rec = {"before_kb": before, "during_kb": during,
               "delta_kb": (during - before) if (before and during) else None, "n": n}
        deltas.append(rec)
        open(os.path.join(RAW, f"heap_{ver}_{r}.json"), "w").write(json.dumps(rec))
        print("HEAP", ver, rec, flush=True)
    return deltas


# ---------------------------------------------------- E-MEMLEAK: live eBPF
def memleak_case(ver, n, reps):
    runs = []
    for r in range(reps):
        subprocess.run("mount -t tracefs none /sys/kernel/tracing 2>/dev/null; "
                       "mount -t debugfs none /sys/kernel/debug 2>/dev/null", shell=True)
        b = start_broker("plain", ver)
        time.sleep(1)
        env = dict(os.environ, PYTHONUNBUFFERED="1")
        # Attach first; then trigger; memleak prints COUNT reports then exits on its own.
        m = subprocess.Popen([PY, MEMLEAK, "-p", str(b.pid), "-T", "5", "4", "3"],
                             stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, bufsize=1, env=env)
        # wait for attach (first report header)
        t0 = time.time(); head = []
        while time.time() - t0 < 60:
            line = m.stdout.readline()
            if not line: break
            head.append(line)
            if re.search(r"\[\d+:\d+:\d+\]", line): break
        tp = trigger(n, hold=18)
        tp.stdout.readline()
        try:
            out, _ = m.communicate(timeout=40)   # memleak exits after its 3 reports
        except subprocess.TimeoutExpired:
            m.send_signal(signal.SIGINT)
            try: out, _ = m.communicate(timeout=15)
            except subprocess.TimeoutExpired:
                m.kill(); out, _ = m.communicate()
        tp.kill(); tp.wait(); b.kill(); b.wait()
        full = "".join(head) + out
        open(os.path.join(RAW, f"memleak_{ver}_{r}.txt"), "w").write(full)
        blocks = re.split(r"\[\d+:\d+:\d+\]", full)
        last = blocks[-1] if len(blocks) > 1 else ""
        pairs = [(int(b_), int(nn)) for b_, nn in
                 re.findall(r"(\d+) bytes in (\d+) allocations from stack", last)]
        total = sum(b_ for b_, _ in pairs)
        # top stack: capture the biggest allocation's first in-broker frame
        top_frame = None
        mm = re.search(r"\d+ bytes in \d+ allocations from stack\s*\n((?:\s+.*\n)+)", last)
        if mm:
            for fr in mm.group(1).splitlines():
                if "mosquitto" in fr and "libc" not in fr:
                    top_frame = fr.strip(); break
        rec = {"outstanding_bytes": total, "stack_groups": len(pairs),
               "top_frame": top_frame, "n": n}
        runs.append(rec)
        print("MEMLEAK", ver, rec, flush=True)
    return runs


# ---------------------------------------------------- E-LSAN: exit-time
def lsan_case(ver, n, reps):
    runs = []
    for r in range(reps):
        kill_all()
        env = dict(os.environ, LSAN_OPTIONS="report_objects=0")
        p = subprocess.Popen([broker_bin("lsan", ver), "-c", CONF],
                             stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                             text=True, env=env)
        if not port_up():
            raise RuntimeError("lsan broker did not come up")
        time.sleep(1)
        tp = trigger(n, hold=0)          # client disconnects before shutdown
        tp.wait()
        time.sleep(1)
        p.send_signal(signal.SIGTERM)    # clean shutdown -> LSan exit scan
        try:
            _, err = p.communicate(timeout=40)
        except subprocess.TimeoutExpired:
            p.kill(); _, err = p.communicate()
        open(os.path.join(RAW, f"lsan_{ver}_{r}.txt"), "w").write(err)
        direct = sum(int(x) for x in re.findall(r"Direct leak of (\d+) byte", err))
        indirect = sum(int(x) for x in re.findall(r"Indirect leak of (\d+) byte", err))
        m = re.search(r"SUMMARY: LeakSanitizer: (\d+) byte", err)
        rec = {"summary_bytes": int(m.group(1)) if m else 0,
               "direct": direct, "indirect": indirect, "n": n}
        runs.append(rec)
        print("LSAN", ver, rec, flush=True)
    return runs


def env_info():
    return {
        "kernel": os.uname().release, "machine": os.uname().machine,
        "cpus": os.cpu_count(),
        "cpu_model": sh("grep -m1 'model name' /proc/cpuinfo | cut -d: -f2").strip(),
        "gcc": sh("gcc --version | head -1"),
        "glibc": sh("ldd --version | head -1"),
        "bcc_package": sh("dpkg-query -W -f='${Version}' python3-bpfcc 2>/dev/null"),
        "mosquitto_vulnerable": "2.0.15", "mosquitto_fixed": "2.0.16",
        "cve": "CVE-2023-28366",
    }


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=30000)
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--only", default="heap,memleak,lsan")
    a = ap.parse_args()
    os.makedirs(RAW, exist_ok=True)
    subprocess.run("mount -t tracefs none /sys/kernel/tracing 2>/dev/null; mount -t debugfs none /sys/kernel/debug 2>/dev/null", shell=True)
    write_conf()
    only = set(a.only.split(","))
    out = {"environment": env_info(), "count": a.count, "reps": a.reps,
           "started": time.strftime("%Y-%m-%dT%H:%M:%S%z")}
    if "heap" in only:
        out["heap"] = {v: heap_case(v, a.count, a.reps) for v in ("2.0.15", "2.0.16")}
    if "memleak" in only:
        out["memleak"] = {v: memleak_case(v, a.count, a.reps) for v in ("2.0.15", "2.0.16")}
    if "lsan" in only:
        out["lsan"] = {v: lsan_case(v, a.count, a.reps) for v in ("2.0.15", "2.0.16")}
    out["finished"] = time.strftime("%Y-%m-%dT%H:%M:%S%z")
    path = os.path.join(HERE, "results", "mosquitto_summary.json")
    json.dump(out, open(path, "w"), indent=2)
    print("wrote", path)
    kill_all()


if __name__ == "__main__":
    main()
