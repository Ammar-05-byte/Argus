# 09 — Verification, Testing & Quality Assurance

## 1. Test Architecture & Methodology

Argus features an automated, zero-privilege test suite built with `pytest`. Testing is strictly segregated into two categories:
1. **Automated Offline Verification:** Comprehensive unit, integration, and performance tests that execute in seconds on any commodity workstation without elevated root privileges or live network access.
2. **Authorized Live Testbed Scenarios:** Procedures for validating live detection inside an isolated VM LAN using attack tools such as `arpspoof` and `ettercap`.

---

## 2. Test Suite Traceability Matrix

| Test ID | Module | Description | Verified Criteria |
|---|---|---|---|
| **TEST-001** | `test_rules_conflict.py` | Rule A: IP-MAC Binding Conflicts | Baseline `NEW` binding, normal refresh, conflicting MAC alert, elevated gateway severity, stale TTL handling |
| **TEST-002** | `test_rules_flood.py` | Rule B: Gratuitous ARP Floods | Non-gratuitous filtering, sub-threshold silence, burst alert trigger, separate MAC windows, sliding expiration, LRU eviction |
| **TEST-003** | `test_rules_gateway.py` | Rule C: Duplicate Gateway Claims | Disabled status if unconfigured, trusted MAC allowlist matching, immediate CRITICAL rogue alert, VRRP/HSRP multi-MAC support |
| **TEST-004** | `test_database.py` | SQLite Persistence & Audit | Schema migration v1, cross-instance persistence, transaction safety, index presence, alert deduplication |
| **TEST-005** | `test_parser.py` | Parser & Input Robustness | IPv4 validation, MAC normalization, Gratuitous ARP criteria, malformed frame discarding |
| **TEST-006** | `test_api.py` | Web API & Dashboard | `/health`, `/bindings`, `/alerts`, `/history`, `/stats` schemas, pagination, search filtering, invalid parameter rejection |
| **TEST-007** | `test_passive_only.py` | Static AST Passivity Guard | Mathematical verification that zero packet transmission calls exist in application code |
| **TEST-008** | `test_pipeline.py` | End-to-End Integration | Full synthetic event flow through sniffer queue, worker thread, SQLite, and alert listeners |
| **TEST-009** | `test_retention.py` | Retention & Disk Bounds | Purging history older than retention threshold, preserving active/critical alerts |

---

## 3. Running the Test Suite

```bash
# Activate virtual environment
source .venv/bin/activate

# Execute all automated pytest unit & integration tests
pytest

# Execute with verbose output and coverage
pytest -v

# Run static linter and formatting checks
ruff check .
```

---

## 4. Running the Repeatable Performance Benchmark

To measure classification accuracy, confusion matrix terms, and pipeline throughput under high-volume stress:
```bash
python scripts/evaluate.py
```
This script executes 5,000 synthetic stress events and outputs results to `reports/test-results/evaluation_metrics.json`.

---

## 5. Isolated VM Testbed Procedure (Live Attack Validation)

> [!CAUTION]
> The attack simulation procedures below must ONLY be executed within an isolated, private virtual machine lab (e.g. VirtualBox or VMware Host-Only network) for which the operator has explicit academic or administrative authorization. Never run attack tools on campus, workplace, or public networks.

### Lab Topology Requirements:
- **Node 1 (Victim):** Linux or Windows VM (e.g., `192.168.56.10`, MAC `08:00:27:aa:bb:cc`).
- **Node 2 (Gateway):** Simulated gateway VM (e.g., `192.168.56.1`, MAC `08:00:27:00:11:22`).
- **Node 3 (Attacker):** Kali Linux VM (e.g., `192.168.56.99`, MAC `08:00:27:de:ad:be`).
- **Monitor Node (Argus):** Workstation running on the same host-only virtual switch (`vboxnet0`).

### Live Scenario 1: Gateway Poisoning with `arpspoof`
```bash
# On Attacker VM: Poison victim's cache to believe attacker is the gateway
sudo arpspoof -i eth0 -t 192.168.56.10 192.168.56.1
```
**Expected Argus Behavior:**
1. Argus observes ARP replies claiming `192.168.56.1` originates from `08:00:27:de:ad:be`.
2. Rule C fires immediately with `CRITICAL: Unauthorized MAC claiming configured Gateway IP`.
3. Terminal displays bold red alert; Web dashboard increments Critical KPI count.

### Live Scenario 2: Bidirectional MITM with `ettercap`
```bash
# On Attacker VM: Launch text-mode ARP poisoning
sudo ettercap -T -q -M arp:remote /192.168.56.10// /192.168.56.1//
```
**Expected Argus Behavior:**
1. Argus detects rapid gratuitous ARP and binding conflict transitions for both endpoints.
2. Rule A records `CONFLICT` in change history log.
3. Rule B detects gratuitous burst if poisoning frequency exceeds the flood threshold.
