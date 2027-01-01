# Live correlation (v0.4.0 experimental)

Linux only. A small Python 3 adapter opens each explicitly selected Ethernet interface through libpcap, uses non-promiscuous, read-only capture, installs the same optional classic BPF filter on each and maintains bounded in-memory rolling PCAP records. The exact existing packet decoder and matching algorithm remain in **Blood**, invoked against adjacent synchronized rolling snapshots on each refresh. This is near-real-time windowed analysis, not an incremental per-packet matching algorithm; there is no packet injection, transmission, host routing change, or persistent capture export.

Build the Blood executable as in README. Install the OS libpcap runtime (e.g. Ubuntu 24.04 `sudo apt install libpcap0.8t64 python3`). Run on interfaces you own or have authorization to monitor:

```sh
sudo ./live/bloodtrace-live --iface eth0 --iface eth1 --window 5 --refresh 1 --filter 'udp' --tui
sudo ./live/bloodtrace-live --iface eth0 --iface eth1 --window 5 --duration 10 --json
```

Use `--binary /absolute/path/to/bloodtrace` if the Blood binary is elsewhere. The offline `./bloodtrace ...` command is unchanged. Place interfaces in actual observation order. Do not substitute names from examples blindly. An interface must expose Ethernet DLT_EN10MB; Linux cooked, loopback, PCAPNG and other link types remain unsupported. Namespace interfaces must be accessible from the same network namespace; distributed capture is not implemented.

## Safety and semantics

- Adapter defaults: 5s window, 1s refresh, 20,000 records and 4 MiB captured record bytes per interface; hard ceilings 8 interfaces, 50,000 records and 16 MiB record bytes per interface, 60s window. Runtime/object overhead, subprocess and copies are additional; not hard process RSS bounds. A cap eviction is tracked separately from normal time-window expiration.
- Each libpcap reader runs independently of the render/match subprocess. Snapshots are private temporary PCAP files owned by the analyzing user, removed on normal exit; abrupt kill may leave a private temporary directory. Do not run on sensitive traffic where temporary storage is unacceptable.
- When invoked via sudo, open capture handles first, then drop supplementary groups, gid and uid to the sudo caller before starting threads and matching. Direct root without a sudo caller requires explicit `--allow-root` for an isolated disposable lab. Prefer least privilege; never set capabilities on the Python interpreter. No persistent root service.
- `pcap_stats` raw cumulative Linux counters, sampled by each reader about every 250ms, are reported as received/kernel_dropped/interface_dropped. Unknown stats are null. Semantics depend on capture source; zero does not prove lossless capture, interface drops may be unreported, and 32-bit counters can wrap. Count/byte cap evictions are tracked separately. Snapshot is not a globally synchronized capture; arrival time is local monotonic, not packet timestamp. A packet can cross a window boundary or arrive out of order; all reports are provisional. No packet-drop or latency claim. Repeated identities remain ambiguous, as offline.
- BPF expressions match on capture link headers. Tunnel or MPLS traffic might not match a plain UDP/IP BPF across encapsulation changes. Use an appropriate filter or omit it; the same expression is applied to all handles.
- Refresh can overrun if the Blood snapshot cost exceeds the interval. Displayed packet rates are average window observations, not wire throughput. Capture error stops the session with nonzero status. Ctrl-C stops capture and prints a final report. TUI redraws automatically; JSON emits newline-delimited reports. Dashboard keys: i overview, d details, n/b stage, p pause display (capture continues), q quit. In a non-TTY, rendering is plain text.

## Implementation decision

Blood SDK 0.0.30's `blood guide ffi` documents `extern service`, named C imports and linking C sources/libraries. Native libpcap binding via FFI is feasible in principle but unvalidated in this MVP; the adapter uses Python ctypes to bind Linux libpcap (no third-party Python modules). AF_PACKET would require implementing kernel receive/statistics and BPF handling; libpcap avoids doing that here. No claim of a pure-Blood capture pipeline or incremental matching. Future work: move capture through validated Blood FFI, in-memory handoff, incremental expiry/correlation, multi-host capture, packet rate and memory profiling.

## Validation

```sh
python3 tests/live_windows.py ./bloodtrace
sudo bash lab/run-live-underlay.sh ./bloodtrace
```

The first test replays deterministic fixture records into rolling windows and invokes the native Blood executable, checking IPv4/IPv6, VLAN, MPLS, VXLAN/GENEVE, duplicate ambiguity, expiry and capacity. It prints a measured snapshot-to-JSON benchmark (not wire speed). The isolated lab uses network namespaces and veths, real IPv4/IPv6 forwarding, BPF exclusion, and router firewall counters for deliberate drops. It cannot run in restricted environments without network administration and capture privileges. CI runs the real lab; check the actual run and uploaded evidence. MPLS/VXLAN/GENEVE rolling-window tests are synthetic, not actual forwarding tests.


## Short CLI and installation (v0.4)
The native `./bloodtrace` remains the Blood executable; the unified `./cli/bloodtrace` is a Python command adapter with no external Python dependencies.
```sh
./cli/bloodtrace interfaces
./cli/bloodtrace doctor
sudo ./cli/bloodtrace live               # interactive interface/filter selection
sudo ./cli/bloodtrace live eth0          # monitor a single Ethernet interface
sudo ./cli/bloodtrace live eth0 eth1 -f 'tcp or udp'
./cli/bloodtrace compare fixtures/source.pcap fixtures/router.pcap
./cli/bloodtrace profile save office eth0 eth1 -f 'udp'
sudo ./cli/bloodtrace live -p office
```
Use interfaces you control and inspect the exact path. The unified CLI defaults to a 10s window, 1s refresh. `--json` remains NDJSON; single-interface reports have an empty comparisons list. Profile creation is unprivileged and exclusive (no overwrite). Profile files contain only interfaces, BPF and timing; sudo reads caller-owned regular files without following final symlinks. No passwords or arbitrary commands in profiles.

For global installation of a trusted packaged release with native binary, run `sudo bash install.sh --system`. Or `bash install.sh` for unprivileged local installation; use the full path to local wrapper if sudo's PATH excludes it. If an older native executable already exists in the destination, the installer refuses to overwrite it. Move it aside yourself after checking it. Versioned installation does not change NIC state, set capabilities, or download dependencies.

The dashboard shows per-interface window PPS, cumulative counts, cumulative kernel-drop/received ratio when meaningful (Linux libpcap counters, not wire loss), capacity evictions and warning when capture loss occurs. Sparkline is relative to each interface's own recent peak. The detail page shows up to five sampled changes per selected pair. Ctrl-C or q stops; p pauses display only, capture/analysis continues. Filter/point changes require restarting capture; no automatic reconnection or address changes. The simple interactive wizard prompts for ordered interface numbers and BPF before capture.

Capture defaults changed to requested 8 MiB libpcap buffer per interface and buffered capture (50ms libpcap timeout) to reduce wakeups; `--buffer-mib 2 --immediate` reproduces previous mode. This is a requested buffer, actual kernel allocation may differ. Maximum 64 MiB per capture handle plus rolling data and process memory. The adapter remains Python; no proven native FFI, no incremental matcher. Investigate with `sudo bash lab/benchmark-live.sh ./bloodtrace`, four isolated IPv4 trials with measured sender PPS, live observed packets and kernel drop counters, total process + finished child CPU divided by elapsed, parent and max child RSS separately. This is not a physical-NIC benchmark and does not establish the cause of Wi-Fi drops.
