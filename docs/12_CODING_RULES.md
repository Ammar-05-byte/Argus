# 12 — Coding Standards & Engineering Invariants

## 1. Non-Negotiable Invariants

All future modifications, refactorings, or automated pull requests must adhere to these five architectural invariants:

### Invariant 1: Zero Packet Transmission
- **Rule:** The codebase must remain 100% passive. It shall never send, inject, replay, probe, or modify network frames.
- **Prohibited Calls:** Never call `scapy.send()`, `scapy.sendp()`, `scapy.sr()`, `scapy.srp()`, `scapy.sr1()`, `scapy.srp1()`, or raw socket `send()` / `sendto()`.
- **Enforcement:** `tests/test_passive_only.py` scans the codebase via AST. Any injection call fails the build.

### Invariant 2: Ultra-Lightweight Capture Callbacks
- **Rule:** The packet sniffer callback (`_packet_callback`) must perform only minimal parsing and enqueue an immutable DTO.
- **Prohibited Actions:** Never perform disk I/O, SQLite database queries, heavy regex parsing, or network calls inside the sniffer callback.
- **Queue Policy:** Always use `queue.put_nowait()`. If the queue is full, increment the drop metric and return immediately. Never block packet capture.

### Invariant 3: Strictly Parameterized SQL Queries
- **Rule:** Every SQLite operation (`SELECT`, `INSERT`, `UPDATE`, `DELETE`) must use parameterized query placeholders (`?`).
- **Prohibited Pattern:** Never concatenate or format strings (`f"SELECT ... WHERE ip = '{ip}'"`) into SQL queries.

### Invariant 4: Bounded In-Memory Structures
- **Rule:** No memory collection (cache, sliding window, list, dict) may grow without an enforced upper bound.
- **Implementation:** Use `collections.deque(maxlen=...)` or `OrderedDict` with explicit FIFO/LRU pruning when keys exceed configured thresholds.

### Invariant 5: Strictly Measured Evaluation Metrics
- **Rule:** Never invent, extrapolate, or hardcode performance numbers, packet counts, or accuracy percentages.
- **Protocol:** Unexecuted live network checks must be explicitly marked `PENDING — requires isolated VM LAN`.

---

## 2. Python Code Standards

- **Target Version:** Python 3.11+.
- **Type Annotations:** Use Python type hints (`Optional`, `List`, `Dict`, `Tuple`, `dataclass`) across all interfaces.
- **Formatting & Linting:** Code must pass `ruff check .` with zero errors. Maximum line length is set to 100 characters.
- **Timezone Conventions:** All timestamps in models and database records must use UTC (`datetime.now(timezone.utc)`). Never use naive local timestamps.
- **Testing Standard:** Every new feature, detector rule, or API endpoint must include automated unit tests using dependency-injected temporary databases and fake clock functions.
