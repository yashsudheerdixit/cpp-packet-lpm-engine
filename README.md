# cpp-packet-lpm-engine

[![CI](https://github.com/yashsudheerdixit/cpp-packet-lpm-engine/actions/workflows/ci.yml/badge.svg)](https://github.com/yashsudheerdixit/cpp-packet-lpm-engine/actions/workflows/ci.yml)
![C++20](https://img.shields.io/badge/C%2B%2B-20%20Zero--Deps-blue)
![ASan + UBSan](https://img.shields.io/badge/sanitizers-ASan%20%2B%20UBSan-green)

Zero-dependency C++20 network data-plane engine implementing **L2–L4 `.pcap` packet inspection**, **Longest Prefix Match (LPM)** IPv4 routing via a binary **Radix Trie**, sanitizer-verified memory safety, and a 50k-prefix / 1M-lookup micro-benchmark.

## Architecture Overview

```mermaid
flowchart TD
    PCAP[".pcap File / Synthetic Capture"] --> Parser["PcapParser (L2 Eth / L3 IPv4+Opts+Checksum / L4 TCP+UDP)"]
    CSV["FIB Routes CSV"] --> Trie["RadixTrie (Binary 32-bit IPv4 LPM)"]
    Parser -->|"ParsedPacket (dst_ip, proto, ports)"| Router["PacketRouter (FIB Forwarding Engine)"]
    Trie -->|"Best Covering RouteEntry / Drop"| Router
    Router --> Reports["reports/packet_report.{json,md}"]
```

### Data-Plane LPM Theory & Radix Trie Complexity
- **Binary Radix Trie:** Routes (`prefix/len`) are inserted bit-by-bit from MSB (bit `31`) to LSB (`32 - prefix_len`), with `best_match` updated whenever visiting a node with `has_route == true`.
- **Complexity:** Both `insert` and `lookup` run in bounded **`O(W)`** (`W = 32` for IPv4) independent of FIB size (`N` routes), with **zero heap allocations on `lookup()`** and automatic leaf-node pruning on `remove()`.
- **Strict-Aliasing & UBSan Safety:** `.pcap` and L2/L3/L4 header decoding uses span-checked byte shifts rather than packed struct pointer casts, eliminating alignment and strict-aliasing UB.

## Build, Test & Run

```bash
make sanitize   # Debug build with -fsanitize=address,undefined + CTest
make build      # Release (-O3) build
make test       # Release CTest suite
make demo       # Generate synthetic .pcap, route packets, export reports/packet_report.{md,json}
make bench      # Run 50,000-prefix / 1,000,000-lookup steady_clock benchmark
make clean      # Remove build/, reports/, data/
```

## Measured Results (WSL2 Ubuntu 24.04)

Verified on WSL2 `Ubuntu-24.04` (`g++ 13.3.0`, `cmake 3.28.3`, `gdb 15.1`):
- **`make sanitize` (`-fsanitize=address,undefined`, `ASAN_OPTIONS=detect_leaks=1`):** `100% tests passed, 0 tests failed out of 1` (`lpm_unit_tests` / 5 test suites, zero leaks, zero UB).
- **`make bench` (`-O3` Release, 50,000 synthetic IPv4 prefixes / 1,000,000 lookups):**

```text
=== LPM Radix Trie Micro-Benchmark ===
FIB Routes:          50000
Trie Nodes:          481224
Trie Memory:         34648128 bytes (33.04 MiB)
Lookups Executed:    1000000
Matched Lookups:     1000000 (checksum=40880)
Total Elapsed:       152.16 ms
Avg Latency:         152.16 ns/lookup
Throughput:          6.57 MLPS
```

- **`make demo` (`reports/packet_report.md`):**

```markdown
# Packet LPM Routing Report

- **PCAP Input:** `data/sample.pcap`
- **FIB Size:** `6` routes / `75` trie nodes (`5400` bytes)
- **Total Packets:** `8` | **Valid IPv4:** `6` | **Malformed/Bad Checksum:** `2`
- **Routed (`FORWARD`):** `5` | **Dropped (`NO_ROUTE`):** `1`
- **L4 Breakdown:** TCP=`3`, UDP=`2`, ICMP=`1`

| # | Status | Proto | Source | Destination | LPM Prefix | Next-Hop | Action |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 0 | `OK` | TCP | `192.168.1.10` | `10.20.30.40` | `10.20.30.40/32` | `10.255.3.1 (eth3)` | `FORWARD` |
| 1 | `OK` | UDP | `192.168.1.11` | `10.20.30.99` | `10.20.30.0/24` | `10.255.2.1 (eth2)` | `FORWARD` |
| 2 | `OK` | UDP | `192.168.1.12` | `10.20.5.12` | `10.20.0.0/16` | `10.255.1.1 (eth1)` | `FORWARD` |
| 3 | `OK` | TCP | `192.168.1.13` | `172.16.10.25` | `172.16.10.0/24` | `172.16.0.254 (eth4)` | `FORWARD` |
| 4 | `OK` | ICMP | `192.168.1.14` | `8.8.8.8` | `8.8.8.0/24` | `192.0.2.1 (eth5)` | `FORWARD` |
| 5 | `OK` | TCP | `192.168.1.15` | `192.168.99.99` | - | - | `DROP_NO_ROUTE` |
| 6 | `BAD_IPV4_CHECKSUM` | TCP | `192.168.1.16` | `10.20.30.40` | - | - | `DROP_PARSE_ERROR` |
| 7 | `TRUNCATED_L4` | TCP | `192.168.1.17` | `10.20.30.40` | - | - | `DROP_PARSE_ERROR` |
```

## Debugging LPM Bitmasks in `gdb`

Build the Debug binary (`make sanitize` leaves debug symbols in `build/asan/`) and step inside `lpm::RadixTrie::lookup`:

```bash
gdb --args ./build/asan/lpm_cli --pcap data/sample.pcap --routes samples/routes.csv
```

```text
(gdb) break lpm::RadixTrie::lookup
(gdb) run
(gdb) print/x ipv4
(gdb) display depth
(gdb) display/x mask
(gdb) display bit
(gdb) display node
(gdb) display best_match
(gdb) continue
```
