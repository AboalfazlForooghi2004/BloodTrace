# Live correlation (v0.3.0 experimental)

Linux only. A small Python 3 adapter opens each explicitly selected Ethernet interface through libpcap, uses non-promiscuous, read-only capture, installs the same optional classic BPF filter on each and maintains bounded in-memory rolling PCAP records. The exact existing packet decoder and matching algorithm remain in **Blood**, invoked against adjacent synchronized rolling snapshots on each refresh. This is near-real-time windowed analysis, not an incremental per-packet matching algorithm; there is no packet injection, transmission, host routing change, or persistent capture export.

Build the Blood executable as in README. Install the OS libpcap runtime (e.g. Ubuntu 24.04 `sudo apt install libpcap0.8t64 python3`). Run on interfaces you own or have authorization to monitor:

```sh
sudo ./live/bloodtrace-live --iface eth0 --iface eth1 --window 5 --refresh 1 --filter 'udp' --tui
sudo ./live/bloodtrace-live --iface eth0 --iface eth1 --window 5 --duration 10 --json
```

Use `--binary /absolute/path/to/bloodtrace` if the Blood binary is elsewhere. The offline `./bloodtrace ...` command is unchanged. Place interfaces in actual observation order. Do not substitute names from examples blindly. An interface must expose Ethernet DLT_EN10MB; Linux cooked, loopback, PCAPNG and other link types remain unsupported. Namespace interfaces must be accessible from the same network namespace; distributed capture is not implemented.

## Safety and semantics

- Defaults: 5s window, 1s refresh, 20,000 records and 4 MiB captured record bytes per interface; hard ceilings 8 interfaces, 50,000 records and 16 MiB record bytes per interface, 60s window. Runtime/object overhead, subprocess and copies are additional; not hard process RSS bounds. A cap eviction is tracked separately from normal time-window expiration.
- Each libpcap reader runs independently of the render/match subprocess. Snapshots are private temporary PCAP files owned by the analyzing user, removed on normal exit; abrupt kill may leave a private temporary directory. Do not run on sensitive traffic where temporary storage is unacceptable.
- When invoked via sudo, open capture handles first, then drop supplementary groups, gid and uid to the sudo caller before starting threads and matching. Direct root without a sudo caller requires explicit `--allow-root` for an isolated disposable lab. Prefer least privilege; never set capabilities on the Python interpreter. No persistent root service.
- `pcap_stats` raw cumulative Linux counters, sampled by each reader about every 250ms, are reported as received/kernel_dropped/interface_dropped. Unknown stats are null. Semantics depend on capture source; zero does not prove lossless capture, interface drops may be unreported, and 32-bit counters can wrap. Count/byte cap evictions are tracked separately. Snapshot is not a globally synchronized capture; arrival time is local monotonic, not packet timestamp. A packet can cross a window boundary or arrive out of order; all reports are provisional. No packet-drop or latency claim. Repeated identities remain ambiguous, as offline.
- BPF expressions match on capture link headers. Tunnel or MPLS traffic might not match a plain UDP/IP BPF across encapsulation changes. Use an appropriate filter or omit it; the same expression is applied to all handles.
- Refresh can overrun if the Blood snapshot cost exceeds the interval. Displayed packet rates are average window observations, not wire throughput. Capture error stops the session with nonzero status. Ctrl-C stops capture and prints a final report. TUI redraws automatically; JSON emits newline-delimited reports. No interactive key commands in live TUI.

## Implementation decision

Blood SDK 0.0.30's `blood guide ffi` documents `extern service`, named C imports and linking C sources/libraries. Native libpcap binding via FFI is feasible in principle but unvalidated in this MVP; the adapter uses Python ctypes to bind Linux libpcap (no third-party Python modules). AF_PACKET would require implementing kernel receive/statistics and BPF handling; libpcap avoids doing that here. No claim of a pure-Blood capture pipeline or incremental matching. Future work: move capture through validated Blood FFI, in-memory handoff, incremental expiry/correlation, multi-host capture, packet rate and memory profiling.

## Validation

```sh
python3 tests/live_windows.py ./bloodtrace
sudo bash lab/run-live-underlay.sh ./bloodtrace
```

The first test replays deterministic fixture records into rolling windows and invokes the native Blood executable, checking IPv4/IPv6, VLAN, MPLS, VXLAN/GENEVE, duplicate ambiguity, expiry and capacity. It prints a measured snapshot-to-JSON benchmark (not wire speed). The isolated lab uses network namespaces and veths, real IPv4/IPv6 forwarding, BPF exclusion, and router firewall counters for deliberate drops. It cannot run in restricted environments without network administration and capture privileges. CI runs the real lab; check the actual run and uploaded evidence. MPLS/VXLAN/GENEVE rolling-window tests are synthetic, not actual forwarding tests.
