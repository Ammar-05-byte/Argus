# Argus — Passive ARP Spoofing & MITM Detector

[![Python](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](https://www.python.org/)
[![Testing](https://img.shields.io/badge/Tests-31%20Passed-brightgreen.svg)](docs/09_TESTING.md)
[![Passivity](https://img.shields.io/badge/Passivity-100%25%20Verified-success.svg)](docs/08_SECURITY.md)
[![License](https://img.shields.io/badge/License-MIT-lightgrey.svg)](LICENSE)

**Argus** is a lightweight, purely passive LAN security monitor that captures ARP traffic, maintains an IP-to-MAC binding state table in SQLite, detects suspicious binding conflicts, gratuitous ARP floods, and duplicate gateway-IP claims, and displays clear real-time alerts through both an ANSI-colored terminal view and a local web dashboard.

---

## Academic Context & Authors

- **Project Name:** Argus (Passive ARP Spoofing & MITM Detector)
- **Authors:** Rameshwar Ramanan, Mohammad Ammar Abdullah, and Siddhesh Srinivasan
- **Project Guide:** Dr. Aaseegha M D
- **Institution:** Vellore Institute of Technology, Vellore

---

## Key Features

1. **Strictly Passive Monitoring:** Captures ARP frames using Scapy with Layer-2 BPF filtering (`filter="arp"`). Zero packet transmission, probing, or replay calls exist anywhere in the application code.
2. **SQLite State & Audit Trail:** Maintains `ip_mac_bindings` alongside an immutable `change_history_log` and `alerts_log` using Write-Ahead Logging (WAL) and parameterized queries.
3. **Three Core Detection Rules:**
   - **Rule A (Binding Conflict):** Detects competing MAC claims for established IPv4 addresses with configurable stale-entry TTL and flap window handling.
   - **Rule B (Gratuitous Flood):** Monitors per-source-MAC rate of Gratuitous ARP announcements inside an LRU-bounded sliding window.
   - **Rule C (Duplicate Gateway Claim):** Enforces an authorized gateway MAC allowlist; rogue claims trigger an immediate CRITICAL alert.
4. **Dual Interfaces:**
   - **Terminal Live View:** Real-time stream with ANSI severity colors, health counters, and graceful shutdown metrics.
   - **Local Web Dashboard:** Modern dark SOC-style dashboard polling local REST API endpoints every 2 seconds at `http://127.0.0.1:5000/`.
5. **Decoupled High-Throughput Pipeline:** Sniffer callback enqueues events into a bounded queue (`queue.Queue`), processing up to 456+ events/second without stalling or dropping frames.
6. **Zero-Privilege Offline Mode:** Full offline simulation and test execution without elevated permissions or network connectivity.

---

## Architecture Overview

```mermaid
flowchart LR
    NIC["Network NIC / SPAN"] -->|Passive Listen| Sniffer["Scapy Sniffer\n(store=False)"]
    Sniffer -->|put_nowait| Queue["Bounded Queue\n(maxsize=2000)"]
    Queue -->|Worker Thread| Engine["Detection Engine\n(Rules A, B, C)"]
    Engine -->|Write Lock| DB[("SQLite DB (WAL)\narp_monitor.db")]
    Engine -->|Alert Stream| Term["Terminal Live View"]
    DB -->|Read Queries| API["Flask REST API\n(/api/v1)"]
    API --> Dash["Web Dashboard\n(127.0.0.1:5000)"]
```

---

## Quick Start Guide

### 1. Installation

```bash
# Clone the repository
git clone <repo-url>
cd Argus

# Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate       # On Windows: .venv\Scripts\Activate.ps1

# Install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

### 2. Verify Available Interfaces (Zero Traffic Transmitted)

```bash
python main.py --list-interfaces
```

### 3. Run in Offline / Demonstration Mode (No Root Required)

```bash
python main.py --offline --gateway-ip 192.168.1.1 --gateway-macs 00:11:22:33:44:55
```
Open your browser to: **[http://127.0.0.1:5000/](http://127.0.0.1:5000/)**

### 4. Run Live Passive Monitoring

```bash
# Grant packet capture capability (Linux):
sudo setcap cap_net_raw,cap_net_admin=eip .venv/bin/python3

# Launch live capture on your network interface (e.g. eth0, en0):
python main.py -i en0 --gateway-ip 192.168.1.1 --gateway-macs 00:11:22:33:44:55
```

---

## Running Automated Tests & Benchmark

```bash
# Run complete test suite (31 tests)
pytest

# Verify code formatting and linting
ruff check .

# Run automated evaluation benchmark & stress test (5,000 events)
python scripts/evaluate.py
```

### Benchmark Results Summary
- **Precision:** 100.0%
- **Recall:** 100.0%
- **Accuracy:** 100.0%
- **False Positive Rate:** 0.0%
- **Synthetic Throughput:** 456.6 events/second
- **Queue Drops:** 0
- **Prohibited Packet Calls:** 0 (AST Verified)

---

## Configuration Reference

Configuration can be set via command-line arguments or `.env`:

| Option | Environment Variable | Default | Description |
|---|---|---|---|
| `--interface`, `-i` | `INTERFACE` | `None` | Network interface to monitor |
| `--gateway-ip` | `GATEWAY_IP` | `None` | Configured gateway IPv4 address |
| `--gateway-macs` | `GATEWAY_MACS` | `None` | Comma-separated trusted gateway MACs |
| `--db-path` | `DB_PATH` | `arp_monitor.db` | SQLite database file path |
| `--flood-threshold` | `ARP_FLOOD_THRESHOLD` | `15` | Gratuitous ARP packets to trigger flood alert |
| `--flood-window` | `ARP_FLOOD_WINDOW_SECONDS`| `10.0` | Sliding window in seconds for flood detection |
| `--conflict-window`| `CONFLICT_WINDOW_SECONDS` | `30.0` | Flap window in seconds for repeated conflicts |
| `--stale-binding-ttl`| `STALE_BINDING_TTL_SECONDS`| `86400.0` | TTL before inactive binding is considered stale |
| `--host` | `WEB_HOST` | `127.0.0.1` | Dashboard host bind address |
| `--port` | `WEB_PORT` | `5000` | Dashboard HTTP port |

---

## Documentation Suite

Detailed engineering documentation is available in the [`docs/`](docs/) directory:

- [00 — Project Context & Executive Overview](docs/00_PROJECT_CONTEXT.md)
- [01 — Product Requirements Document (PRD)](docs/01_PRD.md)
- [02 — Software Requirements Specification (SRS)](docs/02_SRS.md)
- [03 — System Architecture](docs/03_ARCHITECTURE.md)
- [04 — Technical Design & Detector Algorithms](docs/04_TECHNICAL_DESIGN.md)
- [05 — Database Schema & Persistence](docs/05_DATABASE.md)
- [06 — REST API Specification](docs/06_API_SPEC.md)
- [07 — UI/UX Specification](docs/07_UI_UX.md)
- [08 — Security & Threat Modeling](docs/08_SECURITY.md)
- [09 — Testing & Testbed Procedures](docs/09_TESTING.md)
- [10 — Deployment & Operations Guide](docs/10_DEPLOYMENT.md)
- [11 — Project Roadmap & Milestone Delivery](docs/11_ROADMAP.md)
- [12 — Coding Rules & Invariants](docs/12_CODING_RULES.md)
- [13 — Architecture Decision Records (ADR)](docs/13_DECISIONS.md)
- [14 — Definition of Done Checklist](docs/14_DEFINITION_OF_DONE.md)
- [15 — Master Traceability Index](docs/15_MASTER_INDEX.md)
- [Evaluation Report](reports/EVALUATION_REPORT.md)
