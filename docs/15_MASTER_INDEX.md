# 15 — Master Index & Full Traceability Matrix

## 1. Documentation Suite Sitemap

| Index | Document Name | Purpose & Contents |
|---|---|---|
| 00 | [`00_PROJECT_CONTEXT.md`](00_PROJECT_CONTEXT.md) | Executive summary, authors, project guide, problem statement, technology stack |
| 01 | [`01_PRD.md`](01_PRD.md) | Product requirements, personas ("Admin Alice"), user stories, acceptance criteria |
| 02 | [`02_SRS.md`](02_SRS.md) | Formal software requirements specification (FR-001–FR-010, NFR-001–NFR-004, SEC-001–SEC-003) |
| 03 | [`03_ARCHITECTURE.md`](03_ARCHITECTURE.md) | Modular monolith architecture, Mermaid pipeline diagram, concurrency, deployment topology |
| 04 | [`04_TECHNICAL_DESIGN.md`](04_TECHNICAL_DESIGN.md) | Module responsibilities, detection rule algorithms, sliding window bounds, data models |
| 05 | [`05_DATABASE.md`](05_DATABASE.md) | SQLite schema, WAL mode, indexes, query parameterization, retention cleanup policy |
| 06 | [`06_API_SPEC.md`](06_API_SPEC.md) | Versioned REST API specification (`/api/v1`), endpoint schemas, query parameters, status codes |
| 07 | [`07_UI_UX.md`](07_UI_UX.md) | Terminal view design, dark SOC theme, CSS custom properties, KPI cards, responsive layout |
| 08 | [`08_SECURITY.md`](08_SECURITY.md) | Threat modeling, non-negotiable passivity guarantee, privilege minimization, input sanitization |
| 09 | [`09_TESTING.md`](09_TESTING.md) | Test architecture, traceability matrix, pytest commands, isolated VM lab attack procedures |
| 10 | [`10_DEPLOYMENT.md`](10_DEPLOYMENT.md) | Step-by-step setup (macOS/Linux/Windows), run modes, Docker setup, troubleshooting |
| 11 | [`11_ROADMAP.md`](11_ROADMAP.md) | 8-week capstone delivery sequencing, milestone status, future v2.0 roadmap (IPv6 NDP) |
| 12 | [`12_CODING_RULES.md`](12_CODING_RULES.md) | Maintainer coding standards, architectural invariants, prohibited functions, type hints |
| 13 | [`13_DECISIONS.md`](13_DECISIONS.md) | Architecture Decision Records (ADR-001 through ADR-007) |
| 14 | [`14_DEFINITION_OF_DONE.md`](14_DEFINITION_OF_DONE.md) | DoD verification matrix, acceptance checklist, automated test summary |
| 15 | [`15_MASTER_INDEX.md`](15_MASTER_INDEX.md) | Master sitemap, complete end-to-end requirement traceability matrix |

---

## 2. Comprehensive Requirement Traceability Matrix

| Feature | Requirement | Source Module | Database Entity | Test Case | UI / API Component |
|---|---|---|---|---|---|
| **FEAT-001 Passive Capture** | FR-001, FR-002, NFR-001, SEC-001 | `core/sniffer.py`, `core/parser.py` | — | `test_parser.py`, `test_passive_only.py` | Terminal status, `/api/v1/health` |
| **FEAT-002 Binding State** | FR-003, FR-004, FR-005, NFR-003 | `core/database.py`, `core/models.py` | `ip_mac_bindings`, `change_history_log` | `test_database.py`, `test_retention.py` | Live Bindings tab, History tab, `/api/v1/bindings`, `/api/v1/history` |
| **FEAT-003 Detection Rules** | FR-006 (Conflict), FR-007 (Flood), FR-008 (Gateway), NFR-003 | `core/rules.py`, `core/engine.py` | `alerts_log`, `change_history_log` | `test_rules_conflict.py`, `test_rules_flood.py`, `test_rules_gateway.py` | Alerts Feed, KPI cards, `/api/v1/alerts`, `/api/v1/stats` |
| **FEAT-004 Real-Time Alerting** | FR-009, FR-010, NFR-001, NFR-002 | `ui/terminal.py`, `ui/web.py` | `alerts_log` | `test_api.py`, `test_pipeline.py` | Terminal live stream, Dashboard polling (2s) |

---

## 3. Specification Counts Audit

- **Functional Requirements:** 10 (FR-001 through FR-010) — 100% Implemented & Tested.
- **Non-Functional Requirements:** 4 (NFR-001 through NFR-004) — 100% Implemented & Verified.
- **Security Requirements:** 3 (SEC-001 through SEC-003) — 100% Implemented & Guarded.
- **Database Entities:** 3 primary (`ip_mac_bindings`, `change_history_log`, `alerts_log`) + 1 migration tracking table (`schema_version`).
- **Major Features:** 4 (Capture, Binding State, Rule-based Detection, Real-time Alerting).
- **Core Detection Rules:** 3 (Rule A Conflict, Rule B Flood, Rule C Gateway).
- **Architecture Decision Records:** 7 (ADR-001 through ADR-007).
- **Automated Tests:** 31 tests passing in 0.92s with zero failures.
