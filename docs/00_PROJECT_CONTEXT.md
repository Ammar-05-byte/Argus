# 00 — Project Context & Executive Overview

## 1. Project Identity

- **Project Name:** Argus — Passive ARP Spoofing & MITM Detector
- **Authors:** Rameshwar Ramanan, Mohammad Ammar Abdullah, and Siddhesh Srinivasan
- **Project Guide:** Dr. Aaseegha M D
- **Academic Context:** Defensive Computer Networks & Security Capstone Project
- **Repository:** `Argus`

## 2. One-Line Summary

A lightweight, purely passive LAN security monitor that captures ARP traffic using Scapy, maintains an IP-to-MAC binding state table in SQLite, detects ARP binding conflicts, gratuitous ARP floods, and duplicate gateway-IP claims, and presents real-time alerts through both a terminal interface and a local web dashboard.

## 3. Executive Problem Statement

The Address Resolution Protocol (ARP, RFC 826) is a foundational Layer-2 networking protocol designed without authentication. Any host on a local network segment can broadcast an unsolicited ARP message claiming ownership of an IP address. Other network nodes automatically update their local ARP cache tables based on these unauthenticated claims.

Malicious actors exploit this fundamental vulnerability through **ARP Spoofing / ARP Cache Poisoning** to:
1. Impersonate the default network gateway.
2. Silently intercept, inspect, or modify transit traffic (Man-In-The-Middle / MITM).
3. Hijack active user sessions or credential streams.
4. Cause Denial-of-Service (DoS) by blackholing LAN traffic.

Existing countermeasures suffer from major operational hurdles:
- **Active Probing Solutions:** Inject probe packets into the broadcast domain, creating noise, consuming bandwidth, and potentially alerting the adversary.
- **Protocol Modifications (Secure ARP):** Require universal firmware and OS changes across all connected devices, making them impractical for existing commodity networks.
- **Enterprise Hardware Solutions (Dynamic ARP Inspection / DAI):** Require expensive managed switches and 802.1X/DHCP snooping infrastructures not available on smaller or unmanaged LANs.

## 4. Proposed Solution: Argus

Argus introduces an independent, software-only defensive monitor that operates **strictly in passive listening mode**:
- **Zero Packet Injection:** Listens to incoming frames without transmitting, modifying, or probing network traffic.
- **SQLite Audit Trail:** Tracks observed IPv4-to-MAC associations, state changes (NEW, UPDATE, CONFLICT), and security alerts with microsecond timestamps.
- **Explainable Rule-Based Anomaly Detection:**
  - *Rule A (Binding Conflict):* Flags competing hardware claims for established IP addresses with configurable stale-entry TTL and flap windows.
  - *Rule B (Gratuitous Flood):* Uses an LRU-bounded sliding window to detect high-rate bursts of gratuitous announcements.
  - *Rule C (Duplicate Gateway Claim):* Enforces authorized gateway MAC allowlists to immediately catch gateway hijacking attempts.
- **Dual Visual Interfaces:** Features an ANSI-colored interactive terminal live view and a local Flask web dashboard with live telemetry polling.
- **Bounded Resource Architecture:** Decouples packet sniffing from analysis via bounded queues, WAL-mode database serialization, and scheduled retention policies.

## 5. Goals & Non-Goals

### Goals
- Fully passive monitoring without packet transmission.
- Live SQLite database tracking `ip_mac_bindings`, `change_history_log`, and `alerts_log`.
- Near real-time anomaly detection across the three primary attack vectors.
- Low CPU and memory overhead on commodity hardware.
- Reproducible offline testing and synthetic benchmarking harness.

### Non-Goals
- Modifying the underlying ARP protocol or requiring cryptographic extensions.
- Active verification, packet probing, or TCP/IP fingerprinting.
- Active traffic blocking, automated firewall reconfiguration, or ARP cache poisoning retaliation.
- IPv6 Neighbor Discovery Protocol (NDP) spoofing detection (reserved for future scope).
- Commercial cloud SIEM integration in the MVP.

## 6. Target Audience

- **Network Administrators:** Managing office, laboratory, or campus LAN segments without managed switch DAI capabilities.
- **Security Analysts & SOC Teams:** Investigating internal Layer-2 lateral movement and credential-sniffing incidents.
- **Academic Evaluators:** Verifying protocol anomaly detection against controlled ground-truth attack datasets.

## 7. Technology Stack

| Layer | Technology | Rationale |
|---|---|---|
| Language | Python 3.11+ (Python 3.12 verified) | Native socket support, clean concurrency primitives |
| Packet Sniffing | Scapy 2.5.0+ | Layer-2 BPF filtering (`filter="arp"`), `store=False` |
| Persistence | SQLite 3 (WAL Mode) | Zero-configuration, zero-dependency, ACID compliant |
| Web UI & REST API | Flask 3.0+ & Vanilla CSS/JS | Lightweight local dashboard without external CDNs |
| Testing & QA | pytest 8.0+, ruff 0.4+ | Automated unit tests, passivity guard, fast linting |

## 8. Authors & Project Guidance

- **Authors:**
  - Rameshwar Ramanan
  - Mohammad Ammar Abdullah
  - Siddhesh Srinivasan
- **Project Guide:** Dr. Aaseegha M D
- **Institution:** Vellore Institute of Technology, Vellore
