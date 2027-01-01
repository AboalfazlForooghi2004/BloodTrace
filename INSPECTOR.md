# Experimental v0.5 packet inspector

After installation:

```sh
bloodtrace interfaces
sudo bloodtrace inspect eth0
sudo bloodtrace inspect eth0 -f 'tcp or udp' --display 'udp port=53'
sudo bloodtrace flows eth0
sudo bloodtrace protocols eth0
sudo bloodtrace talkers eth0
sudo bloodtrace live r0 r1
sudo bloodtrace inspect eth0 --duration 10 --export capture.pcap
bloodtrace inspect --pcap capture.pcap
bloodtrace compare a.pcap b.pcap --table
```

No interface argument opens the existing interactive selector. On a single interface, the TUI defaults to packets; on multiple interfaces it defaults to path comparison. Keyboard: 1 packets, 2 flows, 3 protocols, 4 talkers, i path, j/k (or arrows) choose a packet, Enter select header, / edit display filter (Enter apply, Esc cancel), p pause display, q quit. Path detail d/n/b as before. Pause does not pause acquisition.

- Capture filter: libpcap BPF (before retention); display filter: case-insensitive protocol token and exact AND terms e.g. `udp port=53 src=192.0.2.1` or `ipv6 iface=eth0`. Keys: protocol, port, src, dst, iface, status, hint. Quote values with spaces. No arbitrary expressions, OR, regex or Wireshark filter syntax. Display filtering affects packet list only, not counters/aggregates or capture.
- Header decoder is Blood. Ethernet, VLAN (up to 4), MPLS (up to 16 labels), IPv4, IPv6 (up to 8 extension headers), ARP (Ethernet/IPv4), TCP, UDP, ICMP/ICMPv6, SCTP common header, one VXLAN/GENEVE inner Ethernet, UDP DNS/mDNS candidate fixed header. OSPF/GRE/AH/ESP/LLDP/IS-IS are identified, not fully dissected. Application names HTTP/TLS/QUIC/SSH/BGP/BFD/DHCP/etc. are explicitly port hints, not confirmed app identity. No TCP reconstruction, IP reassembly, TLS decryption or payload rendering. Unknown and invalid headers have explicit statuses. Ethernet classic PCAP only (not PCAPNG or Linux cooked capture).
- Latest 512 observations per interface per frame by default (1–2048 configurable), at most 8 interfaces. Stats/top talkers/flows reflect that bounded sample, not complete traffic; counts and wire PPS/Mbps represent entire retained rolling window, including repeated observations of the same packet on multiple interfaces. Directional flows, top 32 each. Capture losses and retention evictions reduce reliability. Native offline inspector limits: 64 MiB file and 4096 records; rejects larger input, unlike comparison mode.
- `--export FILE` saves the final retained single-interface rolling PCAP after capture stops, **not** the entire session or display-filtered view. File must not exist; mode 0600, no symlink following at leaf, after privilege drop. PCAP includes raw packets, potentially sensitive; capture only authorized interfaces.
- `--json` preserves prior report fields; analysis is opt-in via inspect/flows/protocols/talkers alias or `--analyze`. New wire rate fields additive. Offline inspect emits JSON; legacy offline comparison remains unchanged.

## TAB completion

Installation copies completion scripts into conventional directories. Reopen your shell; Zsh requires compinit and user-local site-functions may require adding to fpath. Manual activation:

```bash
source <(bloodtrace completion bash)
```
```zsh
autoload -Uz compinit; compinit
source <(bloodtrace completion zsh)
```
```fish
bloodtrace completion fish | source
```

TAB on commands, flags, interface names, saved profiles and PCAP/file paths. Completion works without sudo; completion after sudo depends on shell's sudo wrapper configuration.
