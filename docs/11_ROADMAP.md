# 11 — Project Roadmap & Delivery Sequencing

## 1. Academic Capstone Timeline (Weeks 1 – 8)

The project development was sequenced across eight structured milestone phases:

```mermaid
gantt
    title Argus Project Development Roadmap
    dateFormat  YYYY-MM-DD
    section Phase 1: Capture & Storage
    Passive Scapy Capture & Filter    :done, 2026-09-01, 7d
    SQLite Schema & Binding Table     :done, 2026-09-08, 7d
    section Phase 2: Detection Rules
    Rule A: Binding Conflict Engine  :done, 2026-09-15, 7d
    Rule B: Gratuitous Flood Detector :done, 2026-09-22, 7d
    Rule C: Gateway Verification      :done, 2026-09-29, 7d
    section Phase 3: Interfaces
    Terminal Live View & ANSI Colors  :done, 2026-10-06, 4d
    Flask REST API & Web Dashboard    :done, 2026-10-10, 7d
    section Phase 4: Verification
    Pytest Suite & Static Guard       :done, 2026-10-17, 4d
    Evaluation Benchmark & Docs       :done, 2026-10-21, 4d
```

---

## 2. Milestone Breakdown & Delivery Status

### Phase 1: Ingestion & Storage (Weeks 1 – 2) — [STATUS: COMPLETED]
- [x] Configure Scapy passive sniffer with Layer-2 BPF filter (`filter="arp"`).
- [x] Implement safe packet parsing discarding malformed frames and identifying gratuitous ARP.
- [x] Implement SQLite persistence with WAL mode, parameterized queries, and indexes.
- [x] Create core domain models (`ARPEvent`, `Binding`, `ChangeRecord`, `Alert`).

### Phase 2: Detection Rule Engine (Weeks 3 – 4) — [STATUS: COMPLETED]
- [x] Implement Rule A: IP-MAC Binding Conflict detector with configurable stale-entry TTL.
- [x] Implement Rule B: Gratuitous ARP Flood detector with sliding window and LRU memory bounds.
- [x] Implement Rule C: Duplicate Gateway-IP Claim detector with trusted MAC allowlists.
- [x] Add incident deduplication cooldown to prevent alert flooding.

### Phase 3: Dual Presentation Layer (Weeks 5 – 6) — [STATUS: COMPLETED]
- [x] Implement ANSI-formatted terminal live view with configuration summary and shutdown stats.
- [x] Implement Flask read-only REST API (`/api/v1/health`, `/bindings`, `/alerts`, `/history`, `/stats`).
- [x] Implement responsive dark security-operations dashboard with real-time polling every 2s.

### Phase 4: Testing & Evaluation (Weeks 7 – 8) — [STATUS: COMPLETED]
- [x] Build automated `pytest` test suite (31 tests across parser, rules, database, and API).
- [x] Implement static AST passivity guard verifying zero packet injection calls.
- [x] Build automated benchmarking harness (`scripts/evaluate.py`) measuring throughput and confusion matrix.
- [x] Generate comprehensive 16-document engineering documentation suite.

---

## 3. Future Scope & Version 2.0 Roadmap

The following enhancements are identified for future versions beyond the core MVP:

1. **IPv6 Neighbor Discovery Protocol (NDP) Spoofing:**
   - Extend passive monitoring to ICMPv6 Neighbor Solicitation (NS) and Neighbor Advertisement (NA) packets to detect rogue router advertisements (RA) and duplicate link-local address claims.
2. **SIEM / Webhook Integration:**
   - Provide configurable outbound HTTP webhooks (e.g. Slack, Microsoft Teams, Splunk HEC, Syslog RFC 5424) to stream critical gateway alerts into enterprise security hubs.
3. **Passive Vendor OUI Fingerprinting:**
   - Resolve MAC IEEE Organizationally Unique Identifiers (OUIs) locally to display hardware vendor names (e.g. Cisco, Apple, Intel) alongside hardware addresses for faster incident triage.
