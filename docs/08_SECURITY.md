# 08 — Security & Threat Modeling

## 1. Threat Model & Asset Identification

### Assets to Protect:
1. **Host Integrity & Network Availability:** Preventing the monitoring host itself from being overloaded, crashed, or DoS-attacked by high-rate malicious ARP bursts.
2. **Audit Log & Forensic Evidence:** Ensuring integrity and persistence of security incident logs without arbitrary tampering or truncation during an attack.
3. **Passive Covertness:** Ensuring the monitoring tool does not disclose its presence on the network segment by generating probe traffic.

### Threat Vectors Mitigated by Argus:
- **T-1: Unsolicited Gateway Impersonation:** An attacker broadcasts rogue ARP responses claiming the gateway's IP address.
- **T-2: Bidirectional MITM Poisoning:** An attacker poisons both victim and gateway ARP caches simultaneously.
- **T-3: Gratuitous ARP Denial-of-Service:** Rapid bursts of fake ARP announcements forcing continuous cache thrashing.

---

## 2. The Non-Negotiable Passivity Guarantee

Argus enforces an architectural invariant: **the monitor shall never transmit a packet onto the network.**

### Automated Enforcement:
- `tests/test_passive_only.py` uses Abstract Syntax Tree (AST) analysis and regular expression scans across the codebase.
- The test asserts that neither Scapy's transmission routines (`send`, `sendp`, `sr`, `srp`, `sr1`, `srp1`) nor low-level raw socket write calls exist anywhere in production modules.
- Violations immediately fail automated CI/CD and pull request gates.

---

## 3. Privilege Minimization & Operational Boundaries

### Linux Least-Privilege Execution
Capturing raw Layer-2 packets does **not** require running the entire Python application as root:
```bash
# Grant packet capture capability to Python binary or virtual environment
sudo setcap cap_net_raw,cap_net_admin=eip .venv/bin/python3
```
Running with `CAP_NET_RAW` allows packet sniffing while preventing the process from modifying filesystem permissions, user accounts, or host system configurations.

### macOS & BSD
On macOS, packet capture accesses the Berkeley Packet Filter (`/dev/bpf*`). Ensure appropriate read permissions:
```bash
sudo chmod o+r /dev/bpf*
```

---

## 4. Input Validation & Resilience against DoS

### Malformed Packet Discard
Layer-2 Ethernet frames can contain malformed headers, invalid IP lengths, or unknown opcodes.
- `core/parser.py` parses fields defensively inside structured try/except blocks.
- Non-IPv4 protocols (e.g. ARP over AppleTalk, IPv6) and malformed octets are safely dropped.
- Dropped frames increment `malformed_packets` for diagnostic auditing without crashing the sniffer.

### Memory & Storage Bounding
- **Queue Overflow Protection:** The bounded queue (`EVENT_QUEUE_SIZE=2000`) uses non-blocking puts (`put_nowait`). In extreme flood events where ingestion exceeds worker processing, overflow increments `queue_drops` rather than consuming unconstrained heap memory.
- **Sliding-Window LRU Eviction:** If an attacker sends packets with randomized source MACs to exhaust RAM, the flood detector maintains an `OrderedDict` bounded to 1,000 MACs, evicting the oldest entries in FIFO order.
- **Database Retention Capping:** Automatic hourly retention purges aged logs and prunes records exceeding 50,000 rows.

---

## 5. Web Interface Security
- **Loopback Binding by Default:** The Flask daemon binds strictly to `127.0.0.1`.
- **Non-Loopback Warning:** If an administrator explicitly overrides `--host 0.0.0.0`, a security warning is logged alerting that unauthenticated dashboard telemetry is exposed to the local network.
- **No Cloud Telemetry / Phone-Home:** Argus operates entirely air-gapped; it does not import external CDN scripts, analytics, or remote web services.
