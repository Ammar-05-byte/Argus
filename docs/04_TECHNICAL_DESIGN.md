# 04 — Technical Design

## 1. Repository Layout & Module Breakdown

```text
Argus/
├── main.py                       # CLI entry point, argument parsing, signal management
├── requirements.txt              # Pinned/constrained dependencies
├── pyproject.toml                # Project metadata, pytest, and ruff settings
├── .env.example                  # Documented configuration template
├── .gitignore                    # Ignored artifacts (venv, SQLite DBs, caches)
├── Dockerfile                    # Container definition with CAP_NET_RAW notes
├── core/
│   ├── __init__.py               # Core package export
│   ├── config.py                 # Environment and CLI configuration validation
│   ├── models.py                 # Typed immutable events (ARPEvent) and domain entities
│   ├── parser.py                 # Safe frame validation, Gratuitous ARP flag detection
│   ├── sniffer.py                # Passive Scapy capture (filter="arp", store=False)
│   ├── rules.py                  # Anomaly detection detectors (Rules A, B, and C)
│   ├── engine.py                 # Decoupled bounded queue, worker thread, and orchestrator
│   ├── database.py               # SQLite schema, WAL mode, migrations, and queries
│   ├── metrics.py                # Thread-safe telemetry counters and high-water marks
│   └── retention.py              # Safe log retention and disk boundedness
├── ui/
│   ├── __init__.py               # UI exports
│   ├── terminal.py               # Live terminal output with ANSI colors and summary
│   ├── web.py                    # Flask application and versioned REST API (/api/v1)
│   ├── templates/
│   │   └── dashboard.html        # Responsive dark security-operations dashboard
│   └── static/
│       ├── css/dashboard.css     # Bespoke CSS tokens, glassmorphism, animations
│       └── js/dashboard.js       # Periodic polling, DOM updates, and XSS escaping
├── tests/
│   ├── conftest.py               # Pytest fixtures (temp databases, fake events)
│   ├── test_parser.py            # Unit tests for packet validation and parsing
│   ├── test_rules_conflict.py    # Unit tests for Rule A (Binding Conflict)
│   ├── test_rules_flood.py       # Unit tests for Rule B (Gratuitous Flood)
│   ├── test_rules_gateway.py     # Unit tests for Rule C (Duplicate Gateway Claim)
│   ├── test_database.py          # Unit tests for SQLite persistence & deduplication
│   ├── test_api.py               # Unit tests for Flask REST endpoints
│   ├── test_pipeline.py          # Integration test for end-to-end event flow
│   ├── test_passive_only.py      # Static AST guard enforcing zero packet injection
│   └── test_retention.py         # Unit tests for log purge and preservation rules
├── scripts/
│   ├── generate_test_events.py   # Offline synthetic ARP event generator / PCAP exporter
│   └── evaluate.py               # Repeatable benchmark and confusion matrix calculator
├── reports/
│   ├── EVALUATION_REPORT.md      # Ground-truth evaluation report with measured metrics
│   └── test-results/             # Machine-readable evaluation JSON output
└── docs/                         # Complete 16-document engineering specification
```

---

## 2. Detection Rule Algorithms

### Rule A: IP-MAC Binding Conflict (`ConflictDetector`)
- **Input:** Validated `ARPEvent`.
- **Logic:**
  1. Lookup current binding for `event.src_ip` in `ip_mac_bindings`.
  2. If not found: insert new row with `first_seen = event.utc_datetime`, log `NEW` in `change_history_log`. Return no alert.
  3. If found and `existing.mac_address == event.src_mac`: update `last_seen` and increment `observation_count`. Return no alert.
  4. If found and `existing.mac_address != event.src_mac`:
     - Check `time_since_last = event.timestamp - existing.last_seen.timestamp()`.
     - If `time_since_last > stale_binding_ttl_seconds`: treat as normal host replacement / DHCP reassignment; update binding, log `UPDATE` in history, return no alert.
     - Else: Conflict detected!
       - If `event.src_ip == config.gateway_ip`: assign `CRITICAL` severity.
       - Else if conflict occurred within `conflict_window_seconds` on the same IP: assign `HIGH` severity (rapid flapping).
       - Else: assign `MEDIUM` severity.
     - Log `CONFLICT` in `change_history_log`.
     - Upsert binding with latest observed claim.
     - Record alert in `alerts_log` with deduplication cooldown.

### Rule B: Gratuitous ARP Flood (`FloodDetector`)
- **Input:** Validated `ARPEvent`.
- **Gratuitous ARP Definition:**
  - $psrc == pdst$ (ARP announcement, RFC 5227) OR
  - Opcode is Reply ($op == 2$) and target MAC is broadcast ($ff:ff:ff:ff:ff:ff$) or all-zeroes.
- **Sliding Window Algorithm:**
  - Each source MAC maps to a `collections.deque` of epoch timestamps.
  - An `OrderedDict` provides LRU bounded memory: if unique MACs exceed 1,000, the oldest MAC entry is evicted to prevent memory DoS.
  - Append `event.timestamp` to the deque.
  - Evict timestamps older than $(now - flood\_window\_seconds)$.
  - If $len(deque) \ge flood\_threshold$:
    - Raise `FLOOD` alert.
    - Assign `CRITICAL` if $count \ge (threshold \times 3)$, else `HIGH`.
    - Apply alert cooldown deduplication: if an active alert exists within `alert_cooldown_seconds`, update `occurrence_count` and `last_seen` in place instead of creating duplicate database records.

### Rule C: Duplicate Gateway Claim (`GatewayDetector`)
- **Input:** Validated `ARPEvent`.
- **Logic:**
  1. If `config.gateway_ip` is not set: return `None` (detector disabled; no guessing).
  2. If `event.src_ip != config.gateway_ip`: return `None`.
  3. If `config.gateway_macs` allowlist is provided:
     - If `event.src_mac` is in allowlist: legitimate gateway frame; return `None`.
     - Else: immediate `CRITICAL` alert (`RULE-C-GATEWAY-UNTRUSTED`).
  4. If `config.gateway_macs` is empty:
     - Check existing observed binding for `gateway_ip`.
     - If existing MAC differs from `event.src_mac`: immediate `CRITICAL` alert (`RULE-C-GATEWAY-DUPLICATE`).
