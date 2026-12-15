# Real IoT service case study: CVE-2023-28366 in Eclipse Mosquitto

This directory reproduces a real memory-leak vulnerability in the Eclipse
Mosquitto MQTT broker — the most widely deployed broker on Linux-based IoT
gateways — and compares what eBPF `memleak` (live) and LeakSanitizer (exit)
report for it. It is the experimental evidence for Section 8 of the paper.

CVE-2023-28366: a client that sends many QoS 2 `PUBLISH` packets and never
completes the handshake makes the broker retain one message-store entry per
packet. It affects Mosquitto 1.3.2–2.0.15 and is fixed in 2.0.16.

## Files

| File | Purpose |
|---|---|
| `build.sh` | Build Mosquitto 2.0.15 (vulnerable) and 2.0.16 (fixed), each plain and with `-fsanitize=leak`. |
| `mqtt_dup_qos2.py` | Raw-socket MQTT client that triggers the leak (no client library needed). |
| `run_mosquitto_experiment.py` | Runs the three measurements and writes `results/`. |
| `mosq.conf` | Broker configuration used for the runs. |
| `results/mosquitto_summary.json` | Parsed results and host environment. |
| `results/raw/` | Unedited broker RSS samples, `memleak` reports, and LSan output. |

## Reproduce

```sh
# 1. Build (needs the Mosquitto build dependencies: libssl-dev etc. are
#    disabled here; a C toolchain and make are enough for this minimal build).
git clone https://github.com/eclipse-mosquitto/mosquitto.git src
ROOT="$PWD" ./build.sh

# 2. Run all three measurements (as root; needs uprobes and BCC memleak):
sudo python3 run_mosquitto_experiment.py --count 30000 --reps 3
```

## What the three measurements show

- **Resident memory (RSS).** Under 30,000 trigger packets the vulnerable 2.0.15
  broker grows by about 8 MB while a single client is connected; the fixed
  2.0.16 broker stays flat (a few kB).
- **eBPF `memleak` (live).** On 2.0.15 it reports several megabytes of
  outstanding allocations, grouped by stack, with the top stacks inside
  `handle__publish` → `db__message_store` / `db__message_insert`. This localizes
  the defect to the exact functions the upstream fix changed, without restarting
  the broker. On 2.0.16 it reports only a small constant baseline.
- **LeakSanitizer (exit).** On a clean shutdown LSan reports no leak for 2.0.15,
  because the retained memory is still reachable from the broker's client table
  until the process exits. This is the paper's central distinction: the growth
  is *outstanding* (and a real denial-of-service risk) but not *unreachable*, so
  a live tracer flags it while an exit-time reachability scan does not.

## Notes and honesty

- The runs were performed on one x86-64 Linux 6.18 virtual machine, not on IoT
  hardware. The numbers are a realistic-workload study on a server-class host,
  not a field deployment.
- Absolute workspace paths in `results/raw/` were replaced with relative paths.
  Nothing else in the logs was changed.
- `memleak` captures allocations after it attaches, so its outstanding total is a
  lower bound on the broker's true growth; the RSS measurement is the whole-process
  figure.
