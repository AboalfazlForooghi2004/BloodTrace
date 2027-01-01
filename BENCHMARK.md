# Comparative benchmark (v0.2.0)

## Method

Deterministic Ethernet IPv4/UDP with unique payloads and unique IP IDs, changed MAC addresses and TTL, aligned timestamps one millisecond apart; one missing and one extra observation per pair. No VLAN, IPv6, MPLS or encap performance is claimed. Ten warm-cache invocations per tool, rotated order, measured wall clock includes process startup and output handling. Shared Linux VM, Intel Xeon Platinum 8573C. No CPU isolation, memory measurements, saturation analysis, or independent replication. Both C++ modes and BloodTrace must report the correct matched/removed/added counts on every measured run. cohosh/pcapdiff only reports sent/dropped counts; its gate is the correct left-only count and sent total, not symmetric equality.

Competitors:
- [jgibbard/pcap_diff](https://github.com/jgibbard/pcap_diff), revision `b0a8f450f6762a3e11518f168258ecbef2557222`, built with its Makefile (g++ -O3); full and timestamp search. Byte range omits Ethernet, mask ignores mutable fields on the fixed IPv4/UDP layout. Timestamp mode benefits from aligned captures; BloodTrace has no timestamp matching.
- [cohosh/pcapdiff](https://github.com/cohosh/pcapdiff), revision `f05b787bf4e3b867e83c191b78f501b40f14d9a2`, Python 3.12 + Scapy 2.5.0. It matches addresses and IPv4 ID only; the scenario preserves unique IDs, so its simpler task is valid here. Not a general identity-equivalent benchmark.
- [isginf/pcap-diff](https://github.com/isginf/pcap-diff), revision `d4c129e98527f42fbd94362d50608d5286e3f57d`, failed the known-ground-truth left-only gate and is excluded from speed ranking; see evidence/competitor-parity-failure.txt.

## Reproduce

Build both native tools independently and obtain the pinned cohosh script. Install Scapy 2.5.0 into a dedicated virtual environment.

```sh
python3 tests/compare_benchmark.py ./bloodtrace /path/to/pcap_diff --packets 2000 --cohosh-diff /path/to/pcapdiff
python3 tests/compare_benchmark.py ./bloodtrace /path/to/pcap_diff --packets 10000
```

Raw JSON measurements (including individual samples, commands, binary hashes) are in evidence/. The v0.1 exploratory benchmark is archived separately in evidence/v0.1/ and is not directly comparable.

## Results (median wall time in milliseconds)

| Tool | 2,000 packets per input | 10,000 packets per input |
|---|---:|---:|
| BloodTrace (native Blood) | 5.85 | 25.37 |
| pcap_diff C++ full search | 5.62 | 43.40 |
| pcap_diff C++ timestamp | 3.50 | 5.74 |
| cohosh/pcapdiff Python/Scapy | 1253.97 | not measured |

BloodTrace was slightly slower than C++ full search at 2,000 observations but faster at 10,000. Timestamp mode was faster in both runs. Python's much longer wall time includes Scapy startup and packet decoding. The tasks and output detail differ; results do not establish general language speed, packet throughput, or production scalability.
