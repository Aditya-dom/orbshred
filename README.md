# orbshred

Connects to multiple Solana shred sources simultaneously, records nanosecond-precision arrival times per `(slot, index, shred_type)` tuple, and prints comparison tables showing which source is fastest, most complete, and cheapest in overhead.

All latency numbers are relative — measured against the earliest arrival across all running sources on the same machine. No clock sync required.

On Linux, UDP-based sources (Raw UDP, AF_PACKET pcap, Jito ShredStream UDP, DoubleZero multicast) read the per-packet kernel reception timestamp via `SO_TIMESTAMPNS` cmsg, batched through `recvmmsg`. This removes NIC-IRQ → softirq → scheduler-wakeup jitter from the measurement, so per-source numbers stay directly comparable. On other platforms, the tool falls back to `Instant::now()` taken after `recv()` returns.

---

## Sources

### Raw UDP

Binds a UDP port and receives raw Turbine shreds directly from the Solana gossip network — the same way a validator's TVU socket does. You need to be in the Turbine shred tree, either by running a validator or by having one forward shreds to your port.

**Measures:** how fast the public Turbine network delivers each shred to your IP. This is the baseline everything else is compared against.

---

### Raw Capture (AF_PACKET)

Opens a raw `AF_PACKET` socket (Linux only, requires `CAP_NET_RAW`) that captures UDP packets at the kernel level without binding to the port. This lets you observe shreds arriving on your validator's TVU port without conflicting with the validator process that already owns it.

The tool installs a classic BPF filter in the kernel so only packets on the configured port reach userspace.

```bash
sudo setcap cap_net_raw=eip ./target/release/orbshred
```

**IP filtering:** each pcap source can optionally filter by source IP. Use `source_ips` to only capture packets from specific IPs, or `exclude_ips` to ignore specific IPs. This lets you measure individual shred providers that deliver to the same TVU port. Multiple pcap sources on the same port and interface share a single socket — one `recv()` per packet, one timestamp, routed to all matching sources.

**Measures:** exactly what your running validator receives, timestamped the instant the packet exits the kernel receive path — the most direct possible view of Turbine delivery to your node.

---

### Jito ShredStream

Jito runs a shred relay network that receives Turbine shreds and re-distributes them. Supports two modes:

**Direct mode** — your machine authenticates with a Jito block engine, sends periodic heartbeats containing your public IP and port, and Jito delivers raw UDP shreds directly to you. No proxy process needed.

**Proxy mode** — you run `jito-shredstream-proxy` locally. It handles auth and heartbeats, then forwards shreds to a local UDP port you configure.

Both modes deliver identical raw shred data. The Jito source also supports a gRPC sub-connection (`proxy_grpc_addr`) that receives fully assembled entries — these appear as a separate row in the slot/entry latency table.

**Measures:** how much latency Jito's relay adds on top of direct Turbine. If Jito wins more shreds than Raw UDP, it means Jito's network has a better path to some leaders than the public gossip graph.

---

### DoubleZero

DoubleZero operates a private fiber network for Solana infrastructure. Shreds are distributed over a multicast group and arrive as raw UDP on a specific network interface. Requires an on-chain subscription and the `doublezerod` daemon running on your machine.

DoubleZero does not cover all validators — currently roughly 20% of stake. For leaders on that subset its path is often faster; for everyone else it has no data.

**Measures:** whether DoubleZero's private network reaches you faster than the public internet (Turbine) or Jito's relay, on a per-shred basis.

---

### Yellowstone gRPC

Yellowstone is a Geyser plugin running inside a Solana validator. It does not expose raw shreds — it exposes processed validator state. The tool uses it in two ways:

**Slot (FIRST_SHRED_RECEIVED)**
Subscribes to slot status updates. The `SLOT_FIRST_SHRED_RECEIVED` event fires the moment the validator's TVU first receives the opening shred of a new slot.

Measures: how long after the earliest shred across all your sources arrives does the connected validator see it. A small delta (2–10 ms) means your raw sources and the validator are on similar network paths. Shown in the *slot/entry latency* table.

**Account subscription** *(optional — set `account_pubkey` in config)*
Subscribes to account updates for a specific account at `PROCESSED` commitment, plus the entry stream.

Produces **two separate measurements**:

1. *Slot/entry latency table* — time from the earliest shred received for the slot (across all sources) → account update delivered. This is mostly shred assembly + block execution time (~200–300 ms for a typical slot), not gRPC overhead.

2. *gRPC overhead table* — time from Yellowstone delivering the entry event for the slot → Yellowstone delivering the account update for the transaction inside that entry. This is the pure Yellowstone gRPC delivery latency, with shred assembly and execution time removed. This is the number to watch if you want to evaluate or improve your Yellowstone connection.

---

## Output tables

**LATENCY RELATIVE TO FIRST ARRIVAL**
Per-shred latency delta vs the globally fastest source. If Raw UDP has p50 = 0 µs and DoubleZero has p50 = 18 µs, DoubleZero consistently lags by ~18 µs at the median. Sources with a lot of zero-deltas are frequently first.

**FIRST ARRIVAL WINS**
For each shred, which source delivered it first. Shows `Won First` (count), `Total Received` (how many shreds that source saw), and `Win Rate` (Won First / Total Received). A source with low total received but high win rate is fast when it has the data — it just doesn't cover all validators.

The `Valid Won` / `Valid Win Rate` columns repeat the race **counting only valid shreds** (see *Shred validity* below). If a source's raw win rate is high but its valid win rate collapses, it was "winning" with invalid/garbage shreds — exactly the failure mode where a relay sprays first-arriving junk. Comparing the two columns is the core diagnostic for "is this source's lead real?"

**COVERAGE & RELIABILITY**
What fraction of all observed shreds each source received. A source can be fast but still miss shreds — coverage shows reliability. The `Drops` column counts events the source produced but couldn't enqueue because the bounded aggregator channel was full — a non-zero value means the registry briefly fell behind under burst and that source's true production rate is undercounted in the other columns. The `Broken` column counts packets that failed to parse as a well-formed shred, and `Invalid %` is the share of a source's packets that were broken or (with signature verification on) carried an invalid leader signature.

**SHRED TYPE BREAKDOWN**
Data shreds carry actual block content. FEC (code) shreds are Reed-Solomon parity for erasure recovery. High FEC counts with low data counts may indicate the source is only sending recovery data, not primary shreds.

**SLOT / ENTRY LATENCY vs first shred arrival (any source)**
For Yellowstone and Jito gRPC entries: latency from the earliest shred received across all your running sources → the gRPC notification. Measured at slot granularity. Includes shred assembly time, so numbers in the hundreds of milliseconds are expected for account updates — this does not mean gRPC is slow.

**YELLOWSTONE gRPC OVERHEAD (entry processed → account update delivered)**
Only shown when `account_pubkey` is configured. Measures the pure latency Yellowstone adds after the validator finishes executing the entry containing your transaction. This isolates the gRPC pipeline from everything else. Typical values are 0.5–10 ms.

---

## Shred validity

A source can "win" the first-arrival race with packets that aren't actually usable shreds. Orbshred classifies every arrival so you can separate a genuine latency edge from junk that merely arrived first. Two tiers:

**Structural (default, always on, no extra dependencies).** Each packet must decode as a current-format (chained-Merkle) shred — the variant byte must be one of the four recognized values, the header must be long enough, and the slot must be non-zero. This is the first check a Solana validator's shred parser performs, so it catches malformed / truncated / wrong-format packets. Failures are counted per source as `Broken`.

**Signature (opt-in, `--features verify`).** Builds in agave's `solana-ledger` and additionally verifies each shred's Ed25519 signature against the **slot leader's identity key** (reconstructing the Merkle root the way a validator does). This is the definitive "is this genuinely the leader's shred, or relay garbage" check. It reuses the `leader_pubkey` you already configure for the slot filter — in a diagnostic run you filter to a single validator's leader slots, so every genuine shred must carry that validator's signature.

```bash
# structural validity only (default)
cargo build --release

# + cryptographic signature verification against the slot leader
cargo build --release --features verify
```

The `verify` feature pulls `solana-ledger`, which transitively builds `rocksdb`.
That needs a C/C++ toolchain and `libclang` (the same prerequisite shreds-hub
documents):
- Debian/Ubuntu: `sudo apt install -y llvm-dev libclang-dev clang`
- macOS: libclang ships with the Command Line Tools; if the build can't find it,
  set `LIBCLANG_PATH=/Library/Developer/CommandLineTools/usr/lib`.

With `verify` on and `leader_pubkey` set, the `Valid Win Rate` column reflects only shreds that cryptographically verify. **This is what answers "if you remove the invalid shreds, who actually wins the leader slot?"** — if a relay's raw win rate is high but its valid win rate is near zero, its lead was an artifact of counting invalid shreds, not a real path advantage.

> `solana-ledger` is a heavy dependency (it builds a large slice of the agave tree). The `verify` feature is therefore opt-in; the default build stays lean and is what you want for pure latency benchmarking. The verification logic is the same one used inside `shreds-hub`, so it can also be run there directly.

---

## Configuration

Copy `config.example.toml` to `config.toml`. All fields are optional except at least one source must be enabled. Multiple instances of any source type are supported.

```toml
# Fixed duration
duration_secs = 60

# Or slot range (run stops ~2s after a shred beyond end_slot arrives)
# start_slot = 350000000
# end_slot   = 350001000

# Only record shreds from a specific leader's slots (optional)
# leader_pubkey = "YourValidatorPubkey..."
# rpc_url = "http://127.0.0.1:8899"

[[sources.raw_udp]]
name = "Turbine"
bind_addr = "0.0.0.0:8001"

[[sources.pcap]]
name = "TVU Capture"
port      = 8001        # your validator's TVU port
interface = "eth0"      # optional — omit to capture all interfaces

# Multiple pcap sources on the same port share one socket.
# Use source_ips / exclude_ips to measure individual providers.
#[[sources.pcap]]
#name = "Provider A"
#port = 8001
#source_ips = ["1.1.1.1"]
#
#[[sources.pcap]]
#name = "Turbine (excl. Provider A)"
#port = 8001
#exclude_ips = ["1.1.1.1"]

[[sources.jito]]
name = "Jito Frankfurt"
block_engine_url  = "https://frankfurt.mainnet.block-engine.jito.wtf"
auth_keypair_path = "/path/to/keypair.json"
desired_regions   = ["frankfurt"]
public_ip         = "1.2.3.4"
udp_bind_addr     = "0.0.0.0:20000"

[[sources.doublezero]]
name = "DoubleZero"
multicast_group = "233.84.178.1"
port            = 7733
interface       = "doublezero1"

[[sources.yellowstone]]
name = "Yellowstone"
endpoint       = "http://127.0.0.1:10000"
account_pubkey = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"  # optional
account_name   = "Token Program"                                   # optional display name
```

---

## Usage

### Build prerequisites

- Rust toolchain (`rustup`, stable)
- `protoc` (Protocol Buffers compiler) — required by `tonic-build` at compile time
  - macOS: `brew install protobuf`
  - Debian/Ubuntu: `sudo apt-get install -y protobuf-compiler`
  - Or download from <https://github.com/protocolbuffers/protobuf/releases> and set `PROTOC=/path/to/protoc`

### Build & run

```bash
cargo build --release

# Run with default config.toml
./target/release/orbshred

# Override duration and log file
./target/release/orbshred --duration 120 --log-file run.log

# Slot range mode (duration ignored when start/end slot set)
./target/release/orbshred --config slot-range.toml
```

Raw packet capture requires the `cap_net_raw` capability on the binary:
```bash
sudo setcap cap_net_raw=eip ./target/release/orbshred
```

---

## Plots

Enable the log file in your config to record per-shred data:

```toml
[output]
log_file = "orbshred.log"
```

Then generate an interactive HTML report:

```bash
python3 -m venv venv
source venv/bin/activate
pip install plotly

python3 plot.py orbshred.log report.html
```

To view the report from a remote server:

```bash
python3 -m http.server 8080
```

Then open `http://<server-ip>:8080/report.html` in your browser.

The report includes:
- **Latency distribution** — histogram showing how many shreds arrived at each delay
- **Latency over time** — scatter plot revealing spikes and patterns over the run
- **CDF curves** — cumulative distribution comparing sources (the full version of the percentile table)
- **Per-slot stacked bar** — which source won each slot's shreds, showing leader correlation

---

## Tuning

- **Kernel timestamps**: enabled automatically on Linux for UDP / AF_PACKET sources. On a Linux validator host, expect single-digit-microsecond inter-source p50s on the same packet. If `setsockopt(SO_TIMESTAMPNS)` fails (rare), the source logs a warning and falls back to userland timestamps.
- **Bounded channels**: each source publishes through a bounded channel into the aggregator. If you see a non-zero `Drops` column under burst, the aggregator is the bottleneck (not the kernel). Either reduce the number of concurrent sources, or run on a faster host.
- **`pin_cpu`**: each UDP source's config can pin its listener thread to an isolated core (`isolcpus=N` at boot, then `pin_cpu = N` in the config). Most useful once kernel timestamps are in place and the residual jitter is wakeup-bound. Linux only.
- **Yellowstone gRPC sources** can't get kernel timestamps and are measured at userland delivery time — don't compare their numbers directly to kernel-stamped UDP sources.

---

## Measurement correctness, replay and benchmarking

**First-arrival attribution.** The registry keeps the minimum *receive timestamp* per shred, never the order the aggregator processed events in (sources run on separate threads, so an earlier-stamped packet can be processed later). Equal timestamps are ties, not wins; `first_source` breaks ties by the lowest source id so results do not depend on processing order.

**Clock domains.** Every arrival carries `(t_ns, clock)`: `kernel_realtime` (SO_TIMESTAMPNS software stamp — not NIC hardware), `user_monotonic` (userspace read after `recv`, or gRPC delivery), or `pcap_file` (replay). Paired latency compares only same-domain stamps; mixed kernel/user pairs are counted and excluded. A monitor samples realtime−monotonic every 100 ms; that offset only moves on a wall-clock step, leap second or suspend, so any change is recorded with its time window and arrivals inside it are excluded. Missing kernel stamps are counted per source (`ts_missing_cmsg`), never silently replaced.

```bash
orbshred clockcheck --secs 60 --json clock.json   # monitor + loopback bracket test + cross-CPU monotonic test
```

**Paired statistics.** For every source pair, on shreds both received: Δ = t_A − t_B (negative ⇒ A first), mean / median / p1…p99, win / loss / tie rates, a naive iid CI (for comparison only), a slot-cluster-robust CI, a slot-cluster bootstrap (10,000 reps) for mean, median and win rate, a slot-level sign-flip test, per-slot stability, and splits by shred type, congestion third and leader. Coverage is reported separately on the union of all observed shreds. On synthetic data with slot-level correlation the clustered intervals cover the true mean 93–94 % of the time (1,000 seeded runs); the naive interval covers it 35 %.

**Deterministic replay.**

```bash
orbshred synth -c bench/synth.toml -o out/            # pcaps with known delays + truth.json + replay.toml
orbshred replay -c out/replay.toml --report out/r     # out/r.json + out/r.md
orbshred replay -c out/replay.toml --order file --report out/r2   # same results_hash
```

Replay modes: `fast` (default, lossless), `realtime`, `scaled --speed N`, `burst --burst-size N`. With more than one input every input must declare `clock_group`; different clocks are never compared. The report records SHA-256 of every input file and of the effective configuration, plus `results_hash` over the deterministic part of the report.

**Burst bench (loopback).** `orbshred bench -c bench/matrix.toml -o out/` runs paced shred-sized UDP bursts into real receive sources and reconciles every packet: sent = received + socket drops (SO_RXQ_OVFL, cross-checked with /proc/net/udp) + unexplained; received = unparseable + channel drops + recorded. It reports per-thread CPU, context switches, peak RSS, queue depth, processing latency and (where perf is permitted) cache misses. Loopback measures processing capacity only, not Solana network latency.

**CI.** `.github/workflows/ci.yml` builds, tests (including the Linux-only kernel-timestamp and AF_PACKET code), runs clippy and smoke-runs clockcheck, synth→replay (results hash identical across three processing orders) and a short bench on every push and PR; a `v*` tag builds and attaches a Linux release tarball.

---

## Validation results

All figures below come from `cargo test --release` and from `orbshred synth` + `orbshred replay` with `bench/synth.toml` (seed 42: 300 slots, 38,404 shreds, three simulated delivery paths with known delays, slot-level correlation, loss, duplicates, reordering, malformed packets and µs timestamp rounding). They validate the measurement and statistics; they are not live network measurements.

### First-arrival attribution

| Check | Result |
|---|---|
| Regression tests (earlier stamp processed later, both directions; equal timestamps; duplicates; out-of-order delivery; missing sources; new minimum) | 7 / 7 pass |
| Replay of 113,978 arrivals in three processing orders (timestamp, file-sequential, round-robin) | identical `results_hash`, although 129 / 13,183 / 23,936 arrivals were processed after a later-stamped copy |
| Previous logic (first *processed* arrival wins) on the same data | wrong first source for 32 % of shreds (file order) and 69 % (reverse order); the fixed registry matches the timestamp answer on every shred |

### Paired latency recovers known delays

Δ = t_A − t_B, negative ⇒ A first. 95 % intervals.

| Pair | Injected mean Δ | Measured mean Δ | Naive iid CI | Slot-clustered CI | Slot-bootstrap CI | Design effect |
|---|---:|---:|---|---|---|---:|
| fast − relay | −61.5 µs | −61.5 µs | [−61.8, −61.2] | [−65.3, −57.7] | [−65.3, −57.8] | 136 |
| fast − lossy | −10.0 µs | −8.2 µs | [−8.5, −8.0] | [−10.6, −5.9] | [−10.5, −6.0] | 120 |
| relay − lossy | +51.5 µs | +53.2 µs | [+52.9, +53.5] | [+49.5, +56.9] | [+49.5, +56.9] | 127 |

The slot-clustered intervals cover the injected value for every pair; the naive interval misses it in two of three (the `lossy` path's µs rounding moves its pairs by ~0.5 µs). The injected 20 µs busy-slot penalty on `relay` shows in the congestion split (busiest-third median −65.9 µs vs quietest-third −49.6 µs for fast − relay), and none is reported where none was injected.

### Interval calibration (1,000 seeded experiments, nominal 95 %)

| Interval | Coverage of the true mean |
|---|---:|
| Naive iid (shreds treated as independent) | 35 % |
| Slot-clustered (CR1) | 94 % |
| Slot-cluster bootstrap | 93 % |

### Coverage and packet accounting

| Path | Coverage | Missing | Unparseable (measured / injected) | Duplicates injected |
|---|---:|---:|---:|---:|
| fast | 100.0 % | 0 | 0 / 0 | 0 |
| relay | 100.0 % | 0 | 0 / 0 | 0 |
| lossy | 94.9 % | 1,945 | 168 / 168 | 711 (1.9 % duplicate rate measured) |

### Status

| Item | Status |
|---|---|
| Unit + end-to-end tests | 75 / 75 pass (macOS); Linux-only paths (kernel timestamps, AF_PACKET, `sendmmsg`, perf counters) compile and run in CI |
| Determinism (same input + config ⇒ same `results_hash`) | verified across runs and processing orders |
| Clock-step / suspend detection | verified with an injected test clock; not exercised on a live host clock |
| Burst benchmark on Linux hardware (`bench/matrix.toml`) | not yet run; results will be added here |
| Replay of recorded production Solana captures | not yet run (needs a capture from a host receiving shreds) |

---

## Limitations

- All latency numbers are relative to the fastest source on the same machine — not absolute wall-clock latency from block production
- Cannot compare across machines (no clock sync)
- With only one source enabled, the latency table shows all zeros
- Yellowstone measurements are at slot/entry granularity and cannot be directly compared to per-shred numbers
- Raw packet capture and DoubleZero are Linux-only
- Kernel timestamping and `pin_cpu` are Linux-only; macOS/BSD fall back to userland `Instant::now()` after `recv()`
