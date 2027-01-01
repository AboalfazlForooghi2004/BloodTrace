# BloodTrace

**Trace packet observations across your network — offline, in Blood.**

Experimental v0.4.0, built with Blood 0.0.30. Compare captures on successive interfaces of an underlay or overlay to find unmatched observations and changes to TTL/Hop Limit, VLAN, tunnels and MPLS labels. No capture permissions are required for analysis.

```sh
python3 tests/fixtures.py
./bloodtrace --tui fixtures/ipv6-source.pcap fixtures/ipv6-router.pcap fixtures/ipv6-destination.pcap
./bloodtrace --tui fixtures/source.pcap fixtures/mpls-push.pcap fixtures/mpls-swap.pcap
./bloodtrace --table fixtures/source.pcap fixtures/router.pcap fixtures/destination.pcap
./bloodtrace fixtures/source.pcap fixtures/geneve.pcap
```

In the TUI use `n/p` to change observation points, `d/u` to page through examples, and `q` to exit (press Enter). The terminal clears between views on a TTY. JSON is the default: an object for two captures, an array of adjacent comparisons for more. `--table` is noninteractive and displays the first page of each stage.

## Live capture (experimental)

Run `./cli/bloodtrace interfaces`, `sudo ./cli/bloodtrace live` (interactive) or `sudo ./cli/bloodtrace live eth0 eth1` after building. For a trusted packaged build use `sudo bash install.sh --system`. See [LIVE.md](LIVE.md) for Linux libpcap multi-interface rolling-window correlation, BPF, capture statistics, limits, and real lab instructions. Protocol decoding and matching remain in Blood; capture orchestration uses Python. The offline CLI is unchanged.

## Features and supported scope

| Feature | Supported |
|---|---|
| Capture | Classic PCAP v2.4, Ethernet, both byte orders, micro/nanosecond magic |
| IP | IPv4 without options/fragmentation; IPv6 UDP and TCP, bounded Hop-by-Hop/Destination Options (exact bytes), Hop Limit changes |
| VLAN | Single/double tag, innermost VLAN reported |
| MPLS | Ethernet unicast/multicast, native IP payload, max 16 labels, label-stack push/pop/swap, TTL and traffic-class changes; IPv4/IPv6 explicit-null at bottom |
| Overlay | One VXLAN or Geneve Ethernet decapsulation; inner IPv4/IPv6 |
| Correlation | Exact canonical keys, ambiguous duplicate handling, JSON, table and interactive TUI |

Canonical identity uses IP family, source/destination, next-header chain and transport bytes except transport checksum. IPv4 TTL, ID/checksum, IPv6 Hop Limit, Ethernet addresses, VLAN and MPLS metadata are excluded; MPLS and tunnel transitions are reported for matched observations. Keys use exact byte equality, not probabilistic hashes. Packet payloads are not printed.

## Reading the results

- `unique_matches`: identities appearing exactly once in both captures, not proof of physical packet identity.
- `left_only` / `right_only`: observations with absent identities on the other side, **not proof of a drop**.
- `ambiguous_keys`: keys repeated on either side and present on both. No arbitrary one-to-one matching.
- `*_skipped`: invalid, truncated or unsupported observations excluded from comparison.
- `ttl_changed`: IPv4 TTL or IPv6 Hop Limit changes; `mpls_changed`, `mpls_ttl_changed`, `mpls_tc_changed`: changes in corresponding arrays, including changes due to stack length.
- `change_examples`: maximum 32 examples; VLAN 4096 means untagged. VNI zero means absent only when tunnel is "none".

## Build and reproduce

Install [Blood 0.0.30](https://github.com/anomalyco/blood/releases/tag/v0.0.30) and Clang (tested 19.1.7). Linux x86-64 archive SHA256: `634709a5df3dcea0b6922ad6d48c426cfe92987f1457c4a13e678ab4915cf1ab`.

```sh
blood check
blood lint
BLOOD_NO_VERDICT_CACHE=1 blood test --engine native
BLOOD_NO_VERDICT_CACHE=1 blood test --engine vm
blood build --release -o bloodtrace
python3 tests/integration.py ./bloodtrace
```

The downloadable Linux x86-64 ELF was built on Debian 13, glibc 2.41; rebuild if incompatible. No other platform is certified.

The optional `sudo bash lab/run-underlay.sh ./bloodtrace` creates isolated Linux namespaces and intentionally drops one UDP packet on a router. Use a disposable VM with iproute2, iptables, tcpdump, sysctl and Python 3. The v0.1 lab was reported passing by the maintainer on their machine; v0.2 IPv6/MPLS acceptance tests use generated fixtures, not physical router captures. This execution environment cannot open network namespaces or raw packet sockets.

## Benchmark

See [BENCHMARK.md](BENCHMARK.md) for actual comparative results, limitations and reproduction steps.

## Limitations

Experimental, not production-ready. Up to 64 MiB, 250,000 records per input and 2–16 capture points. Reads files in full, not streaming. Adjacent comparisons are not a globally correlated timeline. Use same flow domain; unrelated tenants with identical inner addresses and content may falsely correlate. No PCAPNG, SLL, ICMP/ICMPv6, reassembly, NAT, timestamps for correlation, SRv6/Routing extension headers, IPv6 fragments/AH/ESP/jumbograms, MPLS entropy/other reserved labels or pseudowires, MPLS outside an outer UDP tunnel combination, nested tunnels, offload normalization, VRF/control-plane attribution, or capture-loss accounting. Do not treat this as proof of packet drop or root cause. No security audit.

Licensed under Apache-2.0.

## v0.5 experimental packet inspector

See [INSPECTOR.md](INSPECTOR.md) for live packet views, display filters, PCAP export and shell completions.
