# eBPF runtime memory-leak investigation: companion files

Companion source code, fixtures, and measurement data for the paper:

> N. Singh, R. Kumar, and S. Singh, "Investigating Memory Leaks at Runtime on Linux-Based IoT and Edge Systems with eBPF: A Tutorial and Evidence Comparison with LeakSanitizer (LSan)," preprint, 2026. DOI: [10.5281/zenodo.24718870](https://doi.org/10.5281/zenodo.24718870)

- **Paper (PDF):** [Using_eBPF_Runtime_Memory_Leak_Detection.pdf](https://zenodo.org/records/24718870/files/Using_eBPF_Runtime_Memory_Leak_Detection.pdf?download=1)
- **Zenodo record:** https://zenodo.org/records/24718870
- **Repository:** https://github.com/nsinghksw/eBPF

## Contents

- Root: the teaching collector, fixture, and controlled-allocation experiment (fixture study).
- [`mosquitto-cve/`](mosquitto-cve/): a real IoT service case study reproducing **CVE-2023-28366** in the Eclipse Mosquitto MQTT broker and comparing eBPF `memleak` with LeakSanitizer on it.

| File | What it is | Paper section |
|---|---|---|
| `heap_lifetime.py` | Teaching collector: three BPF handlers (malloc entry/return, free entry) plus a Python/BCC controller with health counters. Listing 1 is an excerpt of this file. | IV-B, IV-C, VI-E |
| `process_execs.bt` | Bounded bpftrace query that counts `sched_process_exec` events by filename. | VII, VI-E |
| `leak_fixture.c` | Controlled allocation fixture with modes `freed`, `direct`, `indirect`, `reachable`, `worker`, `abrupt`, `explicit`, `bench N`, and a `--handshake` readiness protocol. It is built once plain and once with LSan. | VI-D, VI-E |
| `run_experiments.py` | Driver that reproduces every measurement in Section VI-E. | VI-E |
| `results/summary.json` | Parsed results and the host environment. | VI-E |
| `results/raw/` | Unedited output of every tool run behind the summary. | VI-E |

## Build

```sh
gcc -O0 -g -fno-omit-frame-pointer -pthread leak_fixture.c -o leak_fixture
gcc -O0 -g -fno-omit-frame-pointer -pthread -fsanitize=leak leak_fixture.c -o leak_fixture_lsan
```

libbpf-tools `memleak` comes from BCC v0.35.0 (commit `c31a1ca`):

```sh
git clone --branch v0.35.0 https://github.com/iovisor/bcc.git
cd bcc && git submodule update --init libbpf-tools/bpftool src/cc/libbpf
cd libbpf-tools/bpftool && git submodule update --init libbpf && cd ..
make USE_BLAZESYM=0 memleak && cp memleak /path/to/this/repo/
```

## Run (as root; needs uprobes, BCC, bpftrace)

```sh
python3 heap_lifetime.py --spawn "./leak_fixture direct"   # one control
python3 run_experiments.py --reps 10 --bench-iters 200000  # everything in VI-E
bpftrace process_execs.bt 10                               # 10 s exec count
```

## Recorded environment and deviations

- Linux 6.18.44 in a Firecracker-based cloud VM: 2 vCPUs (Intel Xeon 2.30 GHz), 8 GB RAM. BPF JIT always on. `CONFIG_KPROBES` not set, so kprobe paths were not exercised.
- gcc 13.3.0, glibc 2.39, BCC 0.29.1 (Ubuntu package), bpftrace 0.20.2, libbpf-tools memleak from BCC v0.35.0.
- The kernel ships no headers, so BCC compiled against Ubuntu `linux-headers-6.8.0-155-generic`, linked at `/lib/modules/$(uname -r)/build`. The handlers used read only x86-64 registers.
- Absolute working-directory paths in `results/` were replaced with relative paths (`./`) before publication. Nothing else in the logs was changed.
- The memleak results in `summary.json` were re-parsed from the raw logs after a parser fix. libbpf-tools prints unpadded seconds (for example `[0:30:0]`), and the first parser merged adjacent reports. The raw logs were not changed.

## Citation

If you use these files, please cite the paper (DOI above).

## License

MIT License. Copyright (c) 2026 Nishant Singh <nsinghksw@gmail.com>. See [LICENSE](LICENSE).

## Scope

`heap_lifetime.py` is a teaching example. It handles one selected native x86-64 process and only malloc/free. It does not handle realloc, calloc, aligned allocation, mmap, or custom pools. The measurements come from one host and are not portable estimates.
