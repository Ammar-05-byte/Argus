# 05 — Database Schema & Persistence Design

## 1. Overview & Engine Configuration

Argus utilizes an embedded **SQLite 3** database (default path `arp_monitor.db`). SQLite provides zero-configuration local persistence, crash resilience, and ACID guarantees without introducing external database service dependencies.

To optimize concurrent performance between the capture worker (writer) and the Flask web server (readers), the connection enforces:
```sql
PRAGMA journal_mode = WAL;
PRAGMA busy_timeout = 5000;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;
```

---

## 2. Table Specifications

### 2.1 Table: `ip_mac_bindings`
Maintains the current observed state of IPv4-to-hardware MAC bindings on the network.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `ip_address` | TEXT | PRIMARY KEY | IPv4 sender protocol address (normalized) |
| `mac_address` | TEXT | NOT NULL | Latest observed MAC claim (normalized lowercase) |
| `last_seen` | TIMESTAMP | NOT NULL | UTC timestamp of the most recent packet observation |
| `first_seen` | TIMESTAMP | NOT NULL | UTC timestamp of initial observation establishing the binding |
| `observation_count` | INTEGER | NOT NULL DEFAULT 1 | Total number of valid packets observed matching this binding |
| `is_trusted` | INTEGER | NOT NULL DEFAULT 0 | 1 if IP/MAC matches authorized gateway configuration, else 0 |
| `updated_at` | TIMESTAMP | NOT NULL | UTC timestamp of latest state transition or observation |

### 2.2 Table: `change_history_log`
Immutable historical audit trail documenting every state transition.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | Unique sequence identifier |
| `ip_address` | TEXT | NOT NULL | Target IPv4 address undergoing state change |
| `old_mac_address` | TEXT | NULL | Previous MAC address (NULL on initial `NEW` binding) |
| `new_mac_address` | TEXT | NOT NULL | Newly observed MAC address claiming the IP |
| `timestamp` | TIMESTAMP | NOT NULL | UTC timestamp when the transition occurred |
| `change_type` | TEXT | NOT NULL | Transition category: `NEW`, `UPDATE`, or `CONFLICT` |
| `notes` | TEXT | NULL | Contextual explanation (e.g. conflict details or TTL trigger) |

### 2.3 Table: `alerts_log`
Persistent security alert feed recording all anomalies detected by the rule engine.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `id` | INTEGER | PRIMARY KEY AUTOINCREMENT | Unique alert identifier |
| `alert_type` | TEXT | NOT NULL | Category: `CONFLICT`, `FLOOD`, or `DUPLICATE_GATEWAY` |
| `severity` | TEXT | NOT NULL | Risk level: `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |
| `description` | TEXT | NOT NULL | Human-readable explanation of the anomaly |
| `ip_address` | TEXT | NULL | Primary IPv4 address involved in the event |
| `mac_address` | TEXT | NULL | Suspect hardware MAC address generating the claim |
| `evidence` | TEXT | NULL | Structured JSON text containing rule-specific diagnostics |
| `first_seen` | TIMESTAMP | NOT NULL | UTC timestamp of initial incident trigger |
| `last_seen` | TIMESTAMP | NOT NULL | UTC timestamp of most recent trigger (for deduplication) |
| `occurrence_count`| INTEGER | NOT NULL DEFAULT 1 | Count of deduplicated occurrences in this incident window |
| `status` | TEXT | NOT NULL DEFAULT 'ACTIVE'| Alert state: `ACTIVE` or `RESOLVED` |
| `timestamp` | TIMESTAMP | NOT NULL | Event creation timestamp |

### 2.4 Table: `schema_version`
Tracks database schema migrations.

| Column | Type | Constraints | Description |
|---|---|---|---|
| `version` | INTEGER | PRIMARY KEY | Schema migration version number |
| `applied_at` | TIMESTAMP | NOT NULL | UTC timestamp when migration was applied |

---

## 3. Database Indexes

To maintain sub-millisecond query latency across the REST API and live dashboard:
```sql
CREATE INDEX IF NOT EXISTS idx_bindings_last_seen ON ip_mac_bindings(last_seen);
CREATE INDEX IF NOT EXISTS idx_history_ip_time ON change_history_log(ip_address, timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_type_sev ON alerts_log(alert_type, severity);
CREATE INDEX IF NOT EXISTS idx_alerts_time ON alerts_log(timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_ip_mac ON alerts_log(ip_address, mac_address);
```

---

## 4. Retention Policy & Disk Boundedness

To prevent continuous LAN monitoring or flooding attacks from filling available disk space:
1. **Age Cutoff:** `change_history_log` entries older than `HISTORY_RETENTION_DAYS` (default 30 days) are purged.
2. **Row Cap:** If table row counts exceed `MAX_LOG_ROWS` (default 50,000), the oldest non-critical records are pruned in FIFO order.
3. **Critical Alert Preservation:** Security alerts marked `CRITICAL` or `ACTIVE` are strictly preserved to ensure forensic integrity during audits.
