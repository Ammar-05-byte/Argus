# 02 — Software Requirements Specification (SRS)

## 1. Introduction & System Scope

This document specifies the functional and non-functional requirements for **Argus (Passive ARP Spoofing & MITM Detector)**, establishing strict traceability from high-level features down to modules, database schema, and test cases.

---

## 2. Functional Requirements (FR)

### FR-001: Passive ARP Sniffing
The system shall capture ARP frames on a user-selected network interface using Scapy with Layer-2 BPF filtering (`filter="arp"`) and `store=False` to prevent memory accumulation.

### FR-002: Non-Transmission Guarantee
The application source code shall never transmit, inject, modify, probe, or replay network packets. Prohibited functions include `send()`, `sendp()`, `sr()`, `srp()`, `sr1()`, and `srp1()`.

### FR-003: IP-MAC Binding State Table
The system shall maintain observed IPv4-to-MAC address mappings in SQLite (`ip_mac_bindings`), storing the latest observed MAC claim, observation count, and trust indicator.

### FR-004: State Timestamps
The system shall record standardized UTC timestamps (`first_seen`, `last_seen`, `updated_at`) for every binding and audit record in ISO-8601 format.

### FR-005: Binding Change History Audit Log
The system shall record an immutable historical log in SQLite (`change_history_log`) for all binding transitions, categorizing them as `NEW`, `UPDATE`, or `CONFLICT`.

### FR-006: IP-MAC Binding Conflict Detection (Rule A)
The system shall generate an alert when an established IPv4 address is claimed by a different hardware MAC address. Severity shall be elevated if the conflict involves the gateway IP or flaps within the conflict window.

### FR-007: Gratuitous ARP Flood Detection (Rule B)
The system shall monitor gratuitous ARP packets (`psrc == pdst` or broadcast target reply) using a per-source-MAC sliding window and generate a security alert when the packet count reaches or exceeds `ARP_FLOOD_THRESHOLD`.

### FR-008: Duplicate Gateway-IP Claim Detection (Rule C)
The system shall verify claims on the configured `GATEWAY_IP` against an authorized `GATEWAY_MACS` allowlist. Unrecognized or competing MAC claims shall immediately generate a CRITICAL alert.

### FR-009: Dual Visual Interfaces
The system shall provide both an interactive ANSI-colored terminal display and a local web dashboard accessible over HTTP loopback.

### FR-010: Near Real-Time Anomaly Display
The system shall propagate detected anomalies from the capture thread to the terminal and web dashboard within 1 second of receipt.

---

## 3. Non-Functional Requirements (NFR)

### NFR-001: Performance & Overhead
- The system shall process incoming ARP traffic through a decoupled bounded queue (`queue.Queue`).
- The capture callback shall perform minimal validation before enqueuing, never blocking packet reception.
- The pipeline shall sustain $\ge 400$ packets/second without dropping events under normal LAN conditions.

### NFR-002: Usability & Configuration
- The system shall be operable via a single discoverable CLI with `--help` and environment variable support.
- An `--offline` mode shall enable execution and testing without elevated privileges or active network connections.
- Clean terminal output shall indicate passive status and configuration on startup.

### NFR-003: Reliability & False-Positive Mitigation
- New observations shall establish a baseline (`NEW`) rather than raising false attack alerts.
- Inactive bindings shall respect `stale_binding_ttl_seconds`, recording aged transitions as legitimate updates.
- Deduplication shall collapse ongoing flood bursts to prevent database and UI alert fatigue.

### NFR-004: Portability
- The system shall run on commodity hardware across Linux and macOS using standard Python 3.11+.
- Storage shall rely exclusively on SQLite without external database daemons.

---

## 4. Security & Robustness Requirements (SEC)

### SEC-001: Privilege Management
- On Linux, packet capture shall require only `CAP_NET_RAW` / `CAP_NET_ADMIN` capabilities rather than full root execution.
- Web dashboard and REST API shall bind strictly to `127.0.0.1` by default.

### SEC-002: Bounded Resources
- Event queue capacity shall be bounded (`EVENT_QUEUE_SIZE=2000`).
- Sliding-window tracking structures shall be protected against unbounded MAC allocation via LRU eviction (`max_tracked_macs=1000`).
- Scheduled retention policies shall enforce maximum row limits (`MAX_LOG_ROWS=50000`).

### SEC-003: Input Validation & Crash Resilience
- IPv4 addresses and MAC formats shall be validated before evaluation.
- Malformed, truncated, or non-IPv4 ARP frames shall be safely discarded and increment diagnostic counters without crashing the daemon.
- All database queries shall use parameterized SQL.
