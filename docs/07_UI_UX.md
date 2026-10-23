# 07 — UI/UX Specification & Design System

## 1. Design Aesthetics & Philosophy

Argus employs a **dark security-operations center (SOC)** aesthetic designed for high legibility, visual hierarchy, and immediate situational awareness.

### 1.1 Color Palette & Tokens

| Token Name | Hex Value | Semantic Usage |
|---|---|---|
| `--bg-base` | `#0b0f19` | Deep carbon canvas background |
| `--bg-surface` | `#111827` | Elevated surface for cards and tables |
| `--bg-surface-elevated` | `#1f293d` | Header, badges, and table headers |
| `--accent-cyan` | `#06b6d4` | Primary brand accent, hardware MAC addresses |
| `--accent-emerald` | `#10b981` | Passive mode indicator, healthy status, trusted badges |
| `--accent-amber` | `#f59e0b` | HIGH severity alerts, warning indicators |
| `--accent-rose` | `#f43f5e` | CRITICAL severity alerts, capture error notices |
| `--text-primary` | `#f3f4f6` | High-contrast body text and titles |
| `--text-muted` | `#6b7280` | Labels, timestamps, and secondary captions |

### 1.2 Typography
- **Interface Font:** `Inter` (Google Fonts) for readable headers and labels.
- **Monospace Font:** `JetBrains Mono` for IPv4 addresses, MAC hardware addresses, JSON payloads, and terminal output.

---

## 2. Interactive Terminal Live View

The terminal view (`ui/terminal.py`) provides headless operators with instant console visibility:
- **Startup Banner:** Displays project authors, monitored interface, SQLite database path, active gateway configuration, and flood thresholds.
- **ANSI Color Coding:**
  - `[CRITICAL]` in Bold Red (`\033[1;31m`)
  - `[ HIGH   ]` in Bold Yellow (`\033[1;33m`)
  - `[ MEDIUM ]` in Standard Yellow (`\033[33m`)
  - `[  LOW   ]` in Cyan (`\033[36m`)
- **TTY Auto-Detection:** Automatically strips escape codes when output is piped or redirected to log files.
- **Clean Shutdown Summary:** On Ctrl+C, displays total packets captured, parsed, discarded, queue drops, and uptime.

---

## 3. Web Dashboard Layout & Components

### 3.1 Global Header
- **Brand Radar:** Animated pulsating radial indicator symbolizing passive scanning.
- **Passive Mode Badge:** Prominent green pill badge explicitly reinforcing zero-injection safety.
- **Status Indicator:** Live daemon health (`RUNNING`, `ERROR`, `STOPPED`).
- **Telemetry Counter:** Active interface and running daemon uptime.
- **Live Clock:** Real-time UTC synchronized clock.

### 3.2 KPI Metric Cards
Four top-level metrics cards providing real-time operational health:
1. **Observed Bindings:** Total active IPv4-to-MAC associations.
2. **Security Alerts:** Total alert count with high-visibility badges for CRITICAL and HIGH severity.
3. **ARP Telemetry:** Parsed packet count, total captured frames, and malformed frame counters.
4. **Pipeline Health:** Current queue depth and cumulative drop counter.

### 3.3 Four Interactive Views
1. **🚨 Security Alerts Feed:** Newest incidents first, with severity pills, target IP, claimed MAC, detailed explanation, and occurrence counters.
2. **🌐 Live Bindings Table:** Real-time searchable inventory of active IP-MAC pairs with first/last seen timestamps and trust badges.
3. **📜 Change History Audit Log:** Full chronological timeline of state transitions (`NEW`, `UPDATE`, `CONFLICT`).
4. **⚙️ Detection Rules & Health Panel:** Inspection panel displaying active threshold parameters, gateway configuration, and deployment topology notices.

### 3.4 Empty, Loading, and Error States
- If no alerts exist: Displays an honest, friendly shield graphic indicating normal baseline monitoring.
- If no bindings exist: Displays an antenna graphic indicating active listening on the selected interface.
- If capture permissions fail: Displays an actionable system banner with exact OS capability guidance.
