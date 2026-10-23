# 01 — Product Requirements Document (PRD)

## 1. Product Overview & Vision

**Argus** is an explainable, purely passive Layer-2 security monitoring system. Its primary purpose is to safeguard local area networks against unauthorized Address Resolution Protocol (ARP) cache poisoning, Man-In-The-Middle (MITM) hijacking, and gratuitous flooding without modifying existing network hardware, injecting active probe traffic, or relying on external cloud infrastructure.

## 2. Target Audience & Persona

### Primary Persona: "Admin Alice"
- **Role:** Systems and Network Administrator in an academic, small enterprise, or laboratory environment.
- **Environment:** Mixed Windows, macOS, and Linux workstations connected via commodity unmanaged or smart-managed switches.
- **Pain Points:**
  - Lack of budget or hardware support for Dynamic ARP Inspection (DAI) on managed switches.
  - Active scanning tools (e.g. Nmap, Arping) trigger IDS alarms, consume bandwidth, and can be detected by attackers.
  - Alert fatigue caused by tools that treat every first-time device join or DHCP reassignment as a critical compromise.
- **Goals:**
  - Passive background daemon that flags malicious IP-MAC binding changes and gateway impersonation in real-time.
  - Honest, explainable alerts indicating the precise evidence and rule triggered.
  - Clear dual interface: terminal output for SSH sessions and a local web dashboard for SOC visibility.

## 3. Product Goals & Non-Goals

### Goals
- **G-1:** Passively observe Layer-2 broadcast and unicast ARP traffic without sending even a single frame.
- **G-2:** Maintain a persistent local SQLite database containing live bindings, transition history, and security alerts.
- **G-3:** Detect binding conflicts (Rule A), gratuitous floods (Rule B), and duplicate gateway claims (Rule C).
- **G-4:** Provide an ANSI-colored terminal view and a local REST-driven web dashboard.
- **G-5:** Support zero-privilege offline testing and repeatable synthetic benchmarks.

### Non-Goals
- Active traffic blocking, automated interface disabling, or TCP reset injection.
- Modifying host ARP tables or router ACLs.
- Automatic active network discovery or Nmap integration.
- IPv6 NDP spoofing detection (deferred to future roadmap).

## 4. User Stories & Acceptance Criteria

### US-01: Detecting Gateway Impersonation
- **As a** network administrator,
- **I want to** specify my LAN gateway IP and its trusted MAC addresses,
- **So that** if an unauthorized host claims the gateway IP, Argus immediately sounds a Critical alert.
- **Acceptance Criteria:**
  1. If an ARP frame has `psrc == GATEWAY_IP` and `hwsrc` is not in `GATEWAY_MACS`, raise a CRITICAL alert within 1 second.
  2. The alert displays in both the terminal and the web dashboard with full evidence.

### US-02: Binding Conflict & History Auditing
- **As a** security analyst,
- **I want to** inspect the history of MAC address transitions for any IP,
- **So that** I can differentiate between a suspicious IP hijack and a normal DHCP lease update.
- **Acceptance Criteria:**
  1. The first observation of an IP is marked `NEW` without an alert.
  2. If an IP changes MAC within the active TTL, a `CONFLICT` record and alert are logged.
  3. If an IP changes MAC after `stale_binding_ttl_seconds`, an `UPDATE` record is logged without an attack alert.

### US-03: Gratuitous ARP Flood Mitigation
- **As a** network operator,
- **I want to** be alerted when a host broadcasts an abnormal flood of Gratuitous ARP announcements,
- **So that** I can identify misconfigured clustering nodes or active ARP poisoning tools like Ettercap.
- **Acceptance Criteria:**
  1. If a MAC sends $\ge$ `flood_threshold` gratuitous ARP packets in `flood_window_seconds`, an alert is generated.
  2. Ongoing bursts are deduplicated into a single alert with incrementing occurrence counts.

## 5. Success Metrics
- **Zero Injected Frames:** Absolute 100% compliance verified by automated AST code guard.
- **High Throughput:** Able to process $>400$ packets/second without dropping events in the pipeline.
- **Low False Positive Rate:** Zero false alerts during normal device joins and legitimate baseline traffic.
