# 07 — UI/UX Specification & Design System

## 1. Design Aesthetics & Philosophy

Argus employs a clean, bright, professional **enterprise monitoring dashboard** aesthetic. The design prioritizes exceptional legibility, high-contrast information hierarchy, and instant situational awareness for network security operators and academic evaluation.

### 1.1 Enterprise Light Color Palette & Tokens

| Token Name | Hex / Value | Semantic Usage |
|---|---|---|
| `--bg-page` | `#F8FAFC` | Light slate canvas background (warm off-white) |
| `--bg-surface` | `#FFFFFF` | Pure white elevated surface for cards, panels, and tables |
| `--bg-elevated` | `#F1F5F9` | Neutral slate accent background (table headers, filter bars) |
| `--border-subtle` | `#E2E8F0` | Default 1px card and divider border |
| `--border-strong` | `#CBD5E1` | Interactive borders (inputs, selected tabs, hover states) |
| `--text-primary` | `#0F172A` | Deep slate high-contrast titles and values |
| `--text-secondary` | `#475569` | Secondary labels and body explanations |
| `--text-muted` | `#64748B` | Timestamps, counters, and table headers |
| `--primary` | `#2563EB` | Active buttons, focused controls, active tab indicators |
| `--accent-passive` | `#0D9488` | Teal badge indicating 100% passive zero-injection safety |
| `--status-critical` | `#B91C1C` | Red for CRITICAL severity alerts and capture errors |
| `--status-high` | `#C2410C` | Deep orange for HIGH severity spoofing alerts |
| `--status-medium` | `#B45309` | Amber for MEDIUM severity anomaly warnings |
| `--status-low` | `#475569` | Slate for LOW severity baseline telemetry |
| `--status-healthy` | `#15803D` | Forest green for RUNNING state and trusted gateway badges |

> [!IMPORTANT]
> **Strict Palette Rule:** The design strictly avoids purple, violet, or indigo tints anywhere in the interface to maintain clean enterprise clarity and standard security semantics.

### 1.2 Offline Typography & Zero-Latency Performance
- **Body & Headings:** Native system UI stack (`-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif`). This eliminates external Google Fonts network calls, ensuring instant sub-25ms page rendering in air-gapped lab environments.
- **Monospace Elements:** System code font stack (`ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace`) used for IPv4 addresses, MAC hardware addresses, timestamps, and JSON payloads.

### 1.3 Professional Vector Icon Architecture
- All emojis and heavy raster graphics have been replaced with crisp, inline SVG icons following the Lucide/Feather icon design language (16×16px and 20×20px, 2px stroke, subtle secondary coloring).

---

## 2. Interactive Terminal Live View

The terminal view (`ui/terminal.py`) provides headless operators with instant console visibility:
- **Startup Banner:** Displays project authors, institutional affiliation (*Vellore Institute of Technology, Vellore*), monitored interface, SQLite database path, active gateway configuration, and flood thresholds.
- **ANSI Color Coding:**
  - `[CRITICAL]` in Bold Red (`\033[1;31m`)
  - `[ HIGH   ]` in Bold Yellow (`\033[1;33m`)
  - `[ MEDIUM ]` in Standard Yellow (`\033[33m`)
  - `[  LOW   ]` in Cyan (`\033[36m`)
- **TTY Auto-Detection:** Automatically strips escape codes when output is piped or redirected to log files.
- **Clean Shutdown Summary:** On Ctrl+C, displays live and persisted telemetry (total packets captured, parsed, discarded, queue drops, alerts raised, and uptime).

---

## 3. Web Dashboard Layout & Components

### 3.1 Global Header
- **Argus Brand Shield:** Inline SVG shield with passive scan waveform.
- **Branding Hierarchy:** "ARGUS" with subtitle "PASSIVE ARP & MITM DETECTOR".
- **Zero-Injection Assurance:** Teal badge explicitly confirming `PASSIVE ONLY (0 PKT INJECTED)`.
- **System Health Pill:** Live status dot with pulse animation (`DAEMON ACTIVE` / `DAEMON STOPPED`).
- **Telemetry Counter:** Active interface (`en0` / `eth0` / `lo0`) and uptime timer.
- **Live UTC Clock & Manual Refresh:** Real-time clock and instant sync button with smooth rotation feedback.

### 3.2 KPI Metric Cards
Four clean, white metric cards with subtle borders (`#E2E8F0`) and light slate badges:
1. **Observed Bindings:** Total active IPv4-to-MAC associations currently mapped.
2. **Security Alerts:** Total alerts raised, accompanied by CRITICAL and HIGH severity breakdowns.
3. **ARP Telemetry:** Total frames parsed vs. captured, plus malformed/dropped packet counters.
4. **Pipeline Health:** Real-time queue buffer depth and drop telemetry.

### 3.3 Four Interactive Views
1. **Security Alerts Feed & Recommended Actions:** Real-time incidents ordered chronologically, with clean severity pills, target IP, claimed MAC, detailed explanation, occurrence counter, timestamp, and dedicated **Guidance** action button.
2. **Live Bindings Table:** Searchable inventory of active IP-MAC pairs with first/last seen timestamps, vendor prefix resolution, and trusted gateway pills.
3. **Change History Audit Log:** Full chronological timeline of state transitions (`NEW`, `UPDATE`, `CONFLICT`). Includes state change dropdown filter.
4. **Detection Rules & Health Panel:** Inspection panel displaying active threshold parameters, gateway configuration, and deployment topology notices.

### 3.4 Context-Aware Recommended Actions & Advisory Guidance Drawer
Every alert in the Security Alerts feed features a dedicated **Guidance** affordance that opens an accessible slide-over advisory drawer (`#guidance-drawer`):
- **Operational Response Directive:** Severity-colored banner (`CRITICAL` Red, `HIGH` Orange, `MEDIUM` Amber) providing a concise, non-alarmist response directive (e.g., *"Urgent verification and escalation"* vs. *"Verify the binding"*).
- **Telemetry Comparison Card:** Side-by-side grid juxtaposing Target IP, Claimed MAC, Previous Known / Configured Gateway MAC, Timestamp (UTC), Occurrences, and Detection Rule ID.
- **Structured Decision-Support Sections:**
  1. **What This Alert Means:** Clear, plain-English explanation of Layer-2/Layer-3 anomalies.
  2. **Risk Assessment:** Proportional impact evaluation distinguishing anomalies from confirmed attacks.
  3. **Recommended Next Steps:** Ordered, practical, non-destructive administrative actions.
  4. **How to Verify Legitimate Behavior:** Practical checks (DHCP lease history, switch CAM tables, hypervisor vMotion, router failover) to rule out false positives.
  5. **Actions to Avoid (Safety Warning):** Explicit cautions against premature port shutdowns, blind MAC blocking, or ARP cache flushes that erase forensic evidence.
  6. **Escalation Criteria:** Clear thresholds for contacting security leads or network operations.
  7. **Cross-Alert Correlation:** Automatically detects and correlates related incidents in the active dataset sharing the same Target IP, Claimed MAC, or occurring within a 60-second temporal window.
  8. **Evidence to Preserve:** Forensic records (alert ID, timestamps, switch CAM dumps, DHCP logs).
  9. **Operational Caveats & Uncertainty:** Explains legitimate causes (e.g. NIC teaming, DHCP churn, VRRP failover).
  10. **Interactive Session Checklist:** In-browser temporary checkboxes enabling operators to track investigation progress without mutating server state.
  11. **Safety Reminder:** Explicit warning that Argus is strictly passive and never modifies network state.
- **Accessibility & Navigation:** Full keyboard navigation (`Escape` closes drawer, focus returns to invoking button), responsive layout on mobile (< 640px), and automatic synchronization with real-time telemetry polling.

### 3.5 Empty, Loading, and Error States
- If no alerts exist: Clean SVG shield card stating *"No security incidents detected — ARP mapping baseline is normal"*.
- If no bindings exist: Clean SVG network card indicating active passive listening on the selected network adapter.
- Search with no results: Helpful filter reset guidance.
- Filtered-out alert drawer state: Helpful notification if an open alert is filtered out or purged.
