# 13 — Architecture Decision Records (ADR)

## ADR-001: Selection of Scapy for Passive Layer-2 Capture
- **Status:** Accepted
- **Context:** The application requires cross-platform Layer-2 packet sniffing with Berkley Packet Filter (`filter="arp"`) support across Linux and macOS.
- **Alternatives Considered:** Raw C extensions (`libpcap` ctypes bindings), `pyshark` (requires external TShark binary).
- **Decision:** Use Scapy with `store=False` and a narrow BPF filter.
- **Consequences:** Scapy provides robust packet decoding and cross-platform socket handling with minimal native dependencies.

---

## ADR-002: Embedded SQLite 3 with WAL Mode for Persistence
- **Status:** Accepted
- **Context:** Need persistent storage for bindings, audit logs, and security alerts without requiring external database servers (e.g. PostgreSQL, MySQL).
- **Alternatives Considered:** Flat JSON files (poor indexing and concurrency), Redis (external daemon).
- **Decision:** Use embedded SQLite 3 with Write-Ahead Logging (`PRAGMA journal_mode = WAL;`) and a 5000ms busy timeout.
- **Consequences:** Fully zero-dependency, atomic transactions, thread-safe single-writer serialized writes, and concurrent read access for the web dashboard.

---

## ADR-003: Purely Passive, Zero-Probe Architecture
- **Status:** Accepted
- **Context:** Mitigating ARP spoofing can be attempted via active probing (sending ARP requests to verify IP ownership) or active blocking.
- **Alternatives Considered:** Active ARP verification (Arping), automatic switch port shutdown via SNMP.
- **Decision:** The monitor shall operate strictly in passive listening mode, never transmitting packets.
- **Consequences:** Eliminates network pollution, prevents alerting attackers, avoids accidental DoS on fragile embedded devices, and allows safe deployment in sensitive production environments.

---

## ADR-004: Decoupled Bounded Queue & Single Worker Concurrency
- **Status:** Accepted
- **Context:** Packet sniffing must not stall or drop frames due to disk I/O, SQLite transaction locks, or complex rule evaluations.
- **Alternatives Considered:** Direct inline evaluation inside packet callback (causes packet drops during disk writes), Multi-threaded multiprocessing (complex inter-process locks).
- **Decision:** Use an in-memory `queue.Queue(maxsize=2000)` connecting the capture callback to a dedicated background worker thread.
- **Consequences:** Ultra-fast non-blocking capture callback, predictable memory footprint, and serialized database writes without lock contention.

---

## ADR-005: Flask Local Dashboard with Vanilla CSS/JS
- **Status:** Accepted
- **Context:** Operators require a visual dashboard in addition to the terminal view.
- **Alternatives Considered:** Heavy React/Next.js SPA (requires Node.js, npm, build steps), Electron (bloated).
- **Decision:** Use a lightweight Flask server binding to `127.0.0.1` serving semantic HTML, bespoke CSS, and vanilla JS.
- **Consequences:** Zero external npm/Node.js dependencies, air-gapped operation without external CDNs, and instant launch time.

---

## ADR-006: Sliding Window Flood Detection with LRU Bounded Memory
- **Status:** Accepted
- **Context:** Detecting Gratuitous ARP floods requires tracking packet arrival rates per source MAC address.
- **Alternatives Considered:** Fixed interval counters (subject to boundary miss errors), Unbounded hash maps (vulnerable to memory exhaustion).
- **Decision:** Use per-MAC `collections.deque` timestamps inside an `OrderedDict` bounded to 1,000 unique MACs with FIFO/LRU eviction.
- **Consequences:** Exact sliding-window rate calculation with strictly bounded heap memory.

---

## ADR-007: Stale Binding TTL Policy for DHCP Disambiguation
- **Status:** Accepted
- **Context:** On LANs with dynamic DHCP, an IP address legitimately transitions to a new MAC when a lease expires.
- **Alternatives Considered:** Alerting on every IP change (causes severe alert fatigue), Ignoring non-gateway conflicts (misses victim attacks).
- **Decision:** Introduce `stale_binding_ttl_seconds` (default 24h). If an IP transitions after inactivity exceeding the TTL, log `UPDATE` instead of `CONFLICT`.
- **Consequences:** Drastically reduces false positives in dynamic office environments while preserving high sensitivity for rapid attack flapping.
