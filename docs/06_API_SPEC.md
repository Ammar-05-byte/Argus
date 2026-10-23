# 06 — REST API Specification

## 1. Overview & Security Boundaries

The Argus REST API exposes read-only telemetry, binding inventory, and security alert feeds for the web dashboard and external monitoring tools.

- **Base URL:** `http://127.0.0.1:5000/api/v1`
- **Default Bind Address:** `127.0.0.1` (loopback only).
- **Access Control:** All endpoints are strictly read-only (`GET`). The API cannot be used to inject packets, reconfigure firewall rules, or alter routing tables.

---

## 2. API Endpoints

### 2.1 `GET /api/v1/health`
Retrieves daemon operational status, capture health, and queue metrics.

**Response Example (`200 OK`):**
```json
{
  "status": "RUNNING",
  "interface": "en0",
  "passive_only": true,
  "sniffer_error": null,
  "metrics": {
    "uptime_seconds": 124.5,
    "start_time_iso": "2026-10-24T00:15:00.000000+00:00",
    "packets_captured": 1250,
    "packets_parsed": 1248,
    "malformed_packets": 2,
    "queue_drops": 0,
    "queue_high_water_mark": 14,
    "current_queue_depth": 0,
    "alerts_by_type": {
      "CONFLICT": 2,
      "FLOOD": 1
    },
    "alerts_by_severity": {
      "CRITICAL": 1,
      "HIGH": 2
    },
    "last_packet_time_iso": "2026-10-24T00:17:04.123456+00:00"
  },
  "gateway_configured": true,
  "gateway_ip": "192.168.1.1",
  "trusted_gateway_macs": [
    "00:11:22:33:44:55"
  ],
  "offline_mode": false
}
```

---

### 2.2 `GET /api/v1/bindings`
Returns paginated IPv4-to-MAC observed bindings.

**Query Parameters:**
- `limit` (int, default `100`, max `1000`): Maximum rows to return.
- `offset` (int, default `0`): Pagination offset.
- `search` (str, optional): Substring search for IP or MAC.

**Response Example (`200 OK`):**
```json
{
  "items": [
    {
      "ip_address": "192.168.1.100",
      "mac_address": "00:50:56:c0:00:01",
      "last_seen": "2026-10-24T00:17:00.123456+00:00",
      "first_seen": "2026-10-24T00:15:10.000000+00:00",
      "observation_count": 42,
      "is_trusted": false,
      "updated_at": "2026-10-24T00:17:00.123456+00:00"
    }
  ],
  "total": 1,
  "limit": 100,
  "offset": 0
}
```

---

### 2.3 `GET /api/v1/alerts`
Returns recent security alerts with optional type and severity filtering.

**Query Parameters:**
- `limit` (int, default `100`, max `1000`)
- `offset` (int, default `0`)
- `type` (str, optional): `CONFLICT`, `FLOOD`, or `DUPLICATE_GATEWAY`.
- `severity` (str, optional): `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.

**Response Example (`200 OK`):**
```json
{
  "items": [
    {
      "id": 1,
      "alert_type": "DUPLICATE_GATEWAY",
      "severity": "CRITICAL",
      "description": "CRITICAL: Unauthorized MAC de:ad:be:ef:ca:fe claiming configured Gateway IP 192.168.1.1!",
      "timestamp": "2026-10-24T00:16:30.000000+00:00",
      "ip_address": "192.168.1.1",
      "mac_address": "de:ad:be:ef:ca:fe",
      "evidence": {
        "rule_id": "RULE-C-GATEWAY-UNTRUSTED",
        "gateway_ip": "192.168.1.1",
        "claimed_mac": "de:ad:be:ef:ca:fe",
        "trusted_macs": ["00:11:22:33:44:55"]
      },
      "first_seen": "2026-10-24T00:16:30.000000+00:00",
      "last_seen": "2026-10-24T00:16:30.000000+00:00",
      "occurrence_count": 1,
      "status": "ACTIVE"
    }
  ],
  "total": 1,
  "limit": 100,
  "offset": 0
}
```

---

### 2.4 `GET /api/v1/history`
Returns paginated state transitions from the audit log.

**Query Parameters:**
- `limit` (int, default `100`)
- `offset` (int, default `0`)
- `ip` (str, optional)
- `type` (str, optional): `NEW`, `UPDATE`, `CONFLICT`

**Response Example (`200 OK`):**
```json
{
  "items": [
    {
      "id": 12,
      "ip_address": "192.168.1.55",
      "old_mac_address": "08:00:27:12:34:56",
      "new_mac_address": "de:ad:be:ef:13:37",
      "timestamp": "2026-10-24T00:16:15.000000+00:00",
      "change_type": "CONFLICT",
      "notes": "IP-MAC binding conflict observed on 192.168.1.55: New claim differs from known."
    }
  ],
  "limit": 100,
  "offset": 0
}
```

---

### 2.5 `GET /api/v1/stats`
Returns aggregate statistics from SQLite and the metrics collector.

**Response Example (`200 OK`):**
```json
{
  "database": {
    "total_bindings": 45,
    "total_history_events": 52,
    "total_alerts": 3,
    "alerts_by_severity": {
      "CRITICAL": 1,
      "HIGH": 2
    },
    "alerts_by_type": {
      "CONFLICT": 2,
      "DUPLICATE_GATEWAY": 1
    }
  },
  "metrics": { ... },
  "uptime_seconds": 345.2
}
```
