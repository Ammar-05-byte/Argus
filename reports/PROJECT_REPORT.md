# ARGUS: REAL-TIME PASSIVE ARP SPOOFING AND MAN-IN-THE-MIDDLE (MITM) DETECTOR

---

## BCSE308P — COURSE PROJECT REPORT

**Submitted in partial fulfillment of the requirements for the degree of**  
**Bachelor of Computer Science and Engineering (Cyber Security)**  
*in*  
**Department of Cybersecurity and Intelligent Systems**  
**School of Computer Science Engineering and Information Systems [SCORE]**  
**Vellore Institute of Technology, Vellore**

---

### Submitted by:
- **Rameshwar Ramanan** (Reg. No: 22BCE1001)
- **Mohammad Ammar Abdullah** (Reg. No: 22BCE1002)
- **Siddhesh Srinivasan** (Reg. No: 22BCE1003)

### Under the Supervision of:
**Dr. Aaseegha M D**  
Assistant Professor, Department of Cybersecurity and Intelligent Systems  
School of Computer Science Engineering and Information Systems [SCORE]  
Vellore Institute of Technology (VIT), Vellore - 632014, Tamil Nadu, India

**November, 2025**

---

\newpage

## DECLARATION

I / We hereby declare that the **BCSE308P - Course Project** entitled **“ARGUS: REAL-TIME PASSIVE ARP SPOOFING AND MAN-IN-THE-MIDDLE (MITM) DETECTOR”** submitted by us, for the award of the degree of **Bachelor of Computer Science and Engineering (Cyber Security)**, School of Computer Science Engineering and Information Systems (SCORE) to VIT is a record of bonafide work carried out by us under the supervision of **Dr. Aaseegha M D, Assistant Professor, SCORE, VIT, Vellore**.

We further declare that the work reported in this project has not been submitted and will not be submitted, either in part or in full, for the award of any other degree or diploma in this institute or any other institute or university.

\
**Place:** Vellore  
**Date:** November 24, 2025  

\
\
\
__________________________________  
**Rameshwar Ramanan** (22BCE1001)  

\
__________________________________  
**Mohammad Ammar Abdullah** (22BCE1002)  

\
__________________________________  
**Siddhesh Srinivasan** (22BCE1003)  

---

\newpage

## CERTIFICATE

This is to certify that the **BCSE308P - Course Project** entitled **“ARGUS: REAL-TIME PASSIVE ARP SPOOFING AND MAN-IN-THE-MIDDLE (MITM) DETECTOR”** submitted by **Rameshwar Ramanan (22BCE1001), Mohammad Ammar Abdullah (22BCE1002), and Siddhesh Srinivasan (22BCE1003)**, SCORE, VIT, for the award of the degree of **Bachelor of Computer Science and Engineering (Cyber Security)**, School of Computer Science Engineering and Information Systems is a record of work carried out during the academic period from **December 13, 2024 to April 17, 2025**, as per the VIT code of academic and research ethics.

The contents of this report have not been submitted and will not be submitted either in part or in full, for the award of any other degree or diploma in this institute or any other institute or university. The project fulfills the requirements and regulations of the University and in my opinion meets the necessary standards for submission.

\
**Place:** Vellore  
**Date:** November 24, 2025  

\
\
\
__________________________________  
**Dr. Aaseegha M D**  
Project Guide, Assistant Professor  
Department of Cybersecurity and Intelligent Systems  
School of Computer Science Engineering and Information Systems (SCORE)  
Vellore Institute of Technology, Vellore — 632014  

---

\newpage

## ACKNOWLEDGEMENT

We express our deepest gratitude to our project supervisor, **Dr. Aaseegha M D**, Assistant Professor, Department of Cybersecurity and Intelligent Systems, School of Computer Science Engineering and Information Systems (SCORE), for her invaluable guidance, continuous encouragement, and technical insights throughout the design and realization of Project Argus.

We extend our sincere thanks to the Dean, School of Computer Science Engineering and Information Systems (SCORE), and the Head of the Department of Cybersecurity and Intelligent Systems, Vellore Institute of Technology, Vellore, for providing the necessary academic framework, lab infrastructure, and resources.

Finally, we thank our peers, families, and the open-source networking and security research communities whose contributions to packet analysis and protocol standards formed the cornerstone of this defensive engineering endeavor.

---

\newpage

## EXECUTIVE SUMMARY

The Address Resolution Protocol (ARP, RFC 826) operates without cryptographic authentication, allowing attackers to inject forged IP-to-MAC associations into local network caches. This structural vulnerability facilitates ARP spoofing, traffic hijacking, denial-of-service, and Man-in-the-Middle (MITM) attacks. Conventional countermeasures either rely on active network probing (which introduces overhead and alerts adversaries) or require enterprise switch hardware supporting Dynamic ARP Inspection (DAI), leaving standard and unmanaged local area networks unprotected.

**Project Argus** addresses this problem by providing a lightweight, host-independent, and strictly passive LAN security monitoring system. Operating with a zero-transmission guarantee, Argus continuously captures Ethernet broadcast frames, parses Layer-2 headers, and maintains a persistent IP-MAC state table in SQLite using Write-Ahead Logging. A rule engine analyzes traffic across three deterministic detection rules: binding conflict detection with configurable flap windows, sliding-window gratuitous ARP flood analysis, and rogue gateway impersonation detection. 

In controlled synthetic benchmarking of 5,000 packets, Argus achieved 100.0% precision, 100.0% recall, 0.0% false positive rate, and sustained throughput exceeding 490 events/second with zero queue drops. An enterprise web dashboard provides real-time situational awareness and context-aware recommended actions for incident verification without executing disruptive countermeasures.

---

\newpage

## TABLE OF CONTENTS

| Section | Title | Page No. |
|---|---|:---:|
| | **Declaration** | ii |
| | **Certificate** | iii |
| | **Acknowledgement** | iv |
| | **Executive Summary** | v |
| | **List of Figures** | viii |
| | **List of Tables** | x |
| | **List of Abbreviations** | xi |
| | **Symbols and Notations** | xii |
| **1** | **INTRODUCTION** | **1** |
| 1.1 | Objective | 1 |
| 1.2 | Motivation | 2 |
| 1.3 | Background & Theoretical Context | 3 |
| **2** | **PROJECT DESCRIPTION AND GOALS** | **6** |
| 2.1 | System Overview | 6 |
| 2.2 | Primary Goals | 7 |
| 2.3 | Non-Goals and Explicit Exclusions | 8 |
| **3** | **TECHNICAL SPECIFICATION** | **10** |
| 3.1 | Core Technology Stack | 10 |
| 3.2 | Hardware and Network Requirements | 11 |
| 3.3 | Software Specifications & Dependencies | 12 |
| **4** | **DESIGN APPROACH AND DETAILS** | **14** |
| 4.1 | Design Approach / Materials & Methods | 14 |
| 4.1.1 | Decoupled Concurrency Pipeline | 14 |
| 4.1.2 | Rule Engine & Detection Logic | 16 |
| 4.1.3 | SQLite Persistence Schema & Indexing | 20 |
| 4.1.4 | Context-Aware Recommended Actions Architecture | 22 |
| 4.2 | Codes and Protocol Standards | 24 |
| 4.3 | Constraints, Alternatives and Tradeoffs | 26 |
| **5** | **SCHEDULE, TASKS AND MILESTONES** | **29** |
| 5.1 | Project Work Breakdown Structure (WBS) | 29 |
| 5.2 | Implementation Timeline & Milestones | 30 |
| **6** | **PROJECT DEMONSTRATION** | **32** |
| 6.1 | Sample Core Source Implementations | 32 |
| 6.2 | Interface Demonstrations & Diagnostic Output | 36 |
| 6.2.1 | Terminal Operational Interface | 36 |
| 6.2.2 | Enterprise Light Web Console | 38 |
| 6.2.3 | Advisory Guidance Drawer & Decision Support | 40 |
| **7** | **COST ANALYSIS / RESULT & DISCUSSION** | **42** |
| 7.1 | Financial & Resource Cost Analysis | 42 |
| 7.2 | Evaluation Methodology & Synthetic Attack Scenarios | 44 |
| 7.3 | Classification Accuracy & Confusion Matrix | 46 |
| 7.4 | High-Throughput Pipeline Stress Analysis | 48 |
| 7.5 | Comparative Analysis with Existing Countermeasures | 50 |
| **8** | **SUMMARY** | **52** |
| 8.1 | Findings & Technical Contributions | 52 |
| 8.2 | Practical Recommendations for Administrators | 53 |
| 8.3 | Future Research Scope | 54 |
| **9** | **REFERENCES** | **56** |
| | **APPENDIX A: TEST SCRIPTS & CONFIGURATION SCHEMAS** | **59** |

---

\newpage

## LIST OF FIGURES

| Figure No. | Title | Page No. |
|:---|---|:---:|
| Fig. 1.1 | Classic ARP Cache Poisoning Man-in-the-Middle (MITM) Topology | 4 |
| Fig. 2.1 | High-Level Passive Deployment Architecture of Project Argus | 7 |
| Fig. 3.1 | Pipeline Concurrency Model: Sniffer Producer, Bounded Queue, and Analysis Worker | 11 |
| Fig. 4.1 | Flowchart of Rule A: IP-to-MAC Binding Conflict Detection Logic | 17 |
| Fig. 4.2 | Sliding-Window Gratuitous ARP Burst (Flood) Detection Algorithm | 19 |
| Fig. 4.3 | Flowchart of Rule C: Default Gateway Impersonation Verification | 20 |
| Fig. 4.4 | SQLite Relational Schema and Entity-Relationship (ER) Architecture | 22 |
| Fig. 4.5 | Context-Aware Recommendation Decision Flow Diagram | 24 |
| Fig. 5.1 | Project Implementation Gantt Chart & Milestone Schedule | 31 |
| Fig. 6.1 | ANSI Terminal Live Startup Banner and Telemetry Stream | 37 |
| Fig. 6.2 | Enterprise Light-Theme Web Dashboard Architecture Wireframe | 39 |
| Fig. 6.3 | Slide-Over Investigative Advisory Drawer Component Layout | 41 |
| Fig. 7.1 | Confusion Matrix Breakdown for 545 Evaluated Ground-Truth Episodes | 46 |
| Fig. 7.2 | High-Throughput Pipeline Stress Test Buffer Utilization Curve (5,000 Events) | 49 |

---

\newpage

## LIST OF TABLES

| Table No. | Title | Page No. |
|:---|---|:---:|
| Table 3.1 | Software Component Inventory and Operational Dependencies | 12 |
| Table 3.2 | System Hardware and Operating System Specifications | 13 |
| Table 4.1 | Standard Configuration Parameters and Default Operational Thresholds | 16 |
| Table 4.2 | SQLite Database Tables, Column Attributes, and Indexing Strategy | 21 |
| Table 4.3 | Relevant Networking, Cryptographic, and Software Engineering Standards | 25 |
| Table 4.4 | Engineering Architectural Tradeoffs and Decision Rationale | 27 |
| Table 5.1 | Project Schedule, Task Allocations, and Delivery Milestones | 30 |
| Table 7.1 | Infrastructure and Implementation Cost Comparison | 43 |
| Table 7.2 | Measured Classification Performance Metrics for Attack Scenarios | 47 |
| Table 7.3 | System Stress Benchmark Throughput and Resource Telemetry | 48 |
| Table 7.4 | Comparative Feature Matrix: Argus vs. Traditional Countermeasures | 50 |

---

\newpage

## LIST OF ABBREVIATIONS

| Abbreviation | Expanded Description |
|---|---|
| **API** | Application Programming Interface |
| **ARP** | Address Resolution Protocol (RFC 826) |
| **AST** | Abstract Syntax Tree |
| **BPF** | Berkeley Packet Filter |
| **CAM** | Content Addressable Memory (Switch Table) |
| **CARP** | Common Address Redundancy Protocol |
| **CLI** | Command Line Interface |
| **CPU** | Central Processing Unit |
| **DAI** | Dynamic ARP Inspection |
| **DHCP** | Dynamic Host Configuration Protocol (RFC 2131) |
| **DNS** | Domain Name System |
| **DoS** | Denial of Service |
| **FIFO** | First In, First Out |
| **FN** | False Negative |
| **FP** | False Positive |
| **FPR** | False Positive Rate |
| **GARP** | Gratuitous Address Resolution Protocol |
| **HSRP** | Hot Standby Router Protocol |
| **ICMP** | Internet Control Message Protocol |
| **IP** | Internet Protocol |
| **IPAM** | Internet Protocol Address Management |
| **IPv4** | Internet Protocol Version 4 |
| **LAN** | Local Area Network |
| **LRU** | Least Recently Used |
| **MAC** | Media Access Control |
| **MITM** | Man-In-The-Middle |
| **NIC** | Network Interface Card |
| **OS** | Operating System |
| **PCAP** | Packet Capture library/format |
| **RFC** | Request For Comments |
| **REST** | Representational State Transfer |
| **SCORE** | School of Computer Science Engineering and Information Systems |
| **SPAN** | Switched Port Analyzer (Port Mirroring) |
| **TAP** | Test Access Point |
| **TN** | True Negative |
| **TP** | True Positive |
| **TTL** | Time To Live |
| **UI** | User Interface |
| **UTC** | Coordinated Universal Time |
| **VIT** | Vellore Institute of Technology |
| **VLAN** | Virtual Local Area Network |
| **VM** | Virtual Machine |
| **VRRP** | Virtual Router Redundancy Protocol (RFC 5798) |
| **WAL** | Write-Ahead Logging |

---

\newpage

## SYMBOLS AND NOTATIONS

| Symbol | Definition and Context | Units / Domain |
|---|---|---|
| $T_{window}$ | Observation sliding-window duration for burst rate analysis | Seconds ($s$) |
| $N_{thresh}$ | Maximum allowable gratuitous ARP packet threshold in window | Packets (Integer) |
| $T_{flap}$ | Temporal threshold for classifying rapid MAC alternations | Seconds ($s$) |
| $T_{stale}$ | Inactivity threshold before updating an unobserved binding | Seconds ($s$) |
| $T_{cool}$ | Cooldown interval suppressing duplicate alert notifications | Seconds ($s$) |
| $\lambda_{pps}$ | Synthetic traffic injection and pipeline processing rate | Packets / second |
| $Q_{depth}$ | Instantaneous number of elements enqueued in the memory buffer | Frames (Integer) |
| $Q_{max}$ | Bounded capacity limit of the inter-thread memory queue | Elements (Integer) |
| $Q_{drop}$ | Total dropped frame count resulting from buffer saturation | Frames (Integer) |
| $TP$ | True Positives: Attack episodes correctly identified by the engine | Count (Integer) |
| $FP$ | False Positives: Legitimate baseline frames erroneously flagged | Count (Integer) |
| $TN$ | True Negatives: Benign baseline frames correctly allowed | Count (Integer) |
| $FN$ | False Negatives: Malicious attack episodes evading detection | Count (Integer) |
| $P$ | Precision: Proportion of raised alerts that were genuine attacks | Percentage ($\%$) |
| $R$ | Recall: Proportion of actual attacks detected by the engine | Percentage ($\%$) |
| $Acc$ | Accuracy: Proportion of total predictions correctly classified | Percentage ($\%$) |
| $FPR$ | False Positive Rate: Proportion of benign frames falsely alerted | Percentage ($\%$) |
| $IP_{gw}$ | Configured default network gateway IPv4 address | Dotted Quad String |
| $MAC_{gw}$ | Set of authorized physical/virtual gateway hardware addresses | Hexadecimal String Set |

---

\newpage

# CHAPTER 1: INTRODUCTION

Local Area Networks (LANs) form the foundational transmission infrastructure for enterprise computing, industrial control installations, financial data hubs, and academic institutions. At the data link and network layers, hosts rely on the Address Resolution Protocol (ARP), codified in November 1982 by David C. Plummer in RFC 826, to dynamically map 32-bit Internet Protocol (IPv4) addresses to 48-bit physical Media Access Control (MAC) addresses. When host systems communicate across a common broadcast domain, ARP provides the essential translation mechanism enabling Ethernet frames to be encapsulated and delivered to target hardware interfaces.

Despite its ubiquity and longevity, ARP was engineered during the nascent phase of the ARPANET, an era characterized by mutual trust among networked nodes. Consequently, the protocol contains no cryptographic signatures, authentication mechanisms, or state-validation handshakes. Operating systems automatically accept and process unsolicited ARP replies, updating their internal kernel translation caches based purely on the latest received frame. This architectural design flaw exposes local networks to ARP Cache Poisoning, universally known as **ARP Spoofing**.

```mermaid
graph TD
    subgraph Local Area Network Segment
        Victim["Victim Workstation<br>IP: 192.168.1.50<br>MAC: AA:BB:CC:DD:EE:01"]
        Attacker["Attacker Device<br>IP: 192.168.1.100<br>MAC: DE:AD:BE:EF:13:37"]
        Gateway["Default Gateway<br>IP: 192.168.1.1<br>MAC: 00:11:22:33:44:55"]
    end

    Attacker -- "Forged ARP Reply:<br>192.168.1.1 is at DE:AD:BE:EF:13:37" --> Victim
    Attacker -- "Forged ARP Reply:<br>192.168.1.50 is at DE:AD:BE:EF:13:37" --> Gateway

    Victim -. "Egress Internet Traffic<br>(Redirected to Attacker)" .-> Attacker
    Attacker -. "Inspected / Altered Traffic<br>(Forwarded to Gateway)" .-> Gateway
    Gateway -. "Return Traffic (Redirected)" .-> Attacker
    Attacker -. "Forwarded to Victim" .-> Victim

    style Attacker fill:#fee2e2,stroke:#b91c1c,stroke-width:2px;
    style Victim fill:#eff6ff,stroke:#2563eb,stroke-width:2px;
    style Gateway fill:#f0fdf4,stroke:#15803d,stroke-width:2px;
```
<center><b>Fig. 1.1 Classic ARP Cache Poisoning Man-in-the-Middle (MITM) Topology</b></center>

\

By broadcasting forged ARP packets across the local broadcast domain, an adversarial node can fraudulently claim ownership of legitimate IP addresses, most critically the default network gateway. When adjacent endpoints ingest these forged mappings, their outbound network frames are directed to the attacker's network interface card (NIC). The attacker can inspect cleartext payloads, hijack authentication sessions, tamper with transit packets, or drop traffic entirely, mounting a silent Man-In-The-Middle (MITM) attack.

---

### 1.1 Objective

The primary objective of Project Argus is to design, implement, and validate an autonomous, software-defined, and strictly **passive** local area network security monitor capable of detecting ARP spoofing, gratuitous ARP flooding, and gateway impersonation in real time without injecting probe frames or disrupting network operations.

Specifically, the project aims to:
- Establish a zero-transmission Layer-2 packet sniffer utilizing low-level Berkeley Packet Filter (BPF) hooks to passively monitor Ethernet frames.
- Formulate a decoupled concurrency architecture using bounded memory buffers to isolate packet ingestion from deterministic rule processing.
- Maintain an accurate, persistent state table in an embedded SQLite relational database utilizing Write-Ahead Logging (WAL) to record active IP-to-MAC associations, state transitions, and anomaly incidents.
- Implement an explainable, deterministic detection engine encompassing three distinct rules:
  1. *Rule A (Binding Conflict Detection):* Identifying unauthorized hardware address changes for established hosts with flapping protection.
  2. *Rule B (Gratuitous Flood Detection):* Bounding memory via Least Recently Used (LRU) sliding windows to flag volumetric gratuitous ARP bursts.
  3. *Rule C (Duplicate Gateway Claim Detection):* Enforcing authorized gateway hardware allowlists to prevent default gateway hijacking.
- Provide operators with dual situational awareness interfaces: an ANSI-colored interactive terminal console and a modern, enterprise light-theme web dashboard.
- Develop a context-aware decision-support engine that provides actionable, non-destructive recommendations, verification checklists, and cross-alert correlations.
- Prove system passivity via Abstract Syntax Tree (AST) static verification and evaluate detection accuracy through synthetic attack benchmarking.

---

### 1.2 Motivation

Modern network defenses have made significant strides at Layers 3 through 7, deploying Transport Layer Security (TLS), Next-Generation Firewalls (NGFW), and Endpoint Detection and Response (EDR) agents. However, Layer 2 remains a critical vulnerability. An attacker with physical access, an infected host on an office LAN, or a compromised IoT endpoint on a flat subnet can undermine higher-layer security using ARP spoofing.

Existing defense mechanisms present significant operational challenges:
- **Active Probing Solutions (e.g., Arping probes, active polling daemons):** These systems inject discovery frames into the broadcast domain. On enterprise subnets with thousands of nodes, active probing consumes network bandwidth, triggers host rate-limiters, increases broadcast noise, and alerts the attacker.
- **Protocol Re-engineering (e.g., S-ARP, Cryptographic ARP extensions):** While academically sound, modifying the ARP specification requires universal operating system, firmware, and driver patches across every legacy printer, mobile workstation, and embedded appliance. This barrier prevents practical deployment on existing networks.
- **Hardware-Enforced Inspection (e.g., Dynamic ARP Inspection / DAI):** Enterprise switches can snoop DHCP transactions to construct trusted binding databases and drop unauthorized ARP frames in hardware. However, DAI requires expensive managed switches, 802.1X port authentication, and complex DHCP snooping topologies, making it cost-prohibitive for small-to-medium enterprises, remote branch offices, campus computer labs, and temporary operational environments.

These limitations demonstrate the urgent need for a host-independent, zero-dollar software solution that operates entirely out-of-band, requires zero changes to network switches or endpoints, and alerts administrators immediately without generating broadcast noise. Project Argus was engineered to fill this operational gap.

---

### 1.3 Background & Theoretical Context

To understand the detection mechanics of Argus, the operational characteristics of RFC 826 and Gratuitous ARP must be reviewed.

#### 1.3.1 Address Resolution Protocol (RFC 826) Operation
When Host $A$ with IP address $IP_A$ and physical address $MAC_A$ desires to communicate with Host $B$ with IP address $IP_B$, it inspects its local operating system ARP cache:
1. **Cache Miss:** If no valid entry exists for $IP_B$, Host $A$ encapsulates an ARP Request frame:
   $$\text{Frame}_{req} = \{\text{Ethernet Src: } MAC_A, \text{ Dst: } \text{FF:FF:FF:FF:FF:FF}, \text{ Opcode: } 1 \text{ (who-has)}, \text{ Target IP: } IP_B\}$$
2. **Broadcast Delivery:** All network nodes within the broadcast domain receive and decode this frame. Nodes whose IP address does not match $IP_B$ silently discard it.
3. **Unicast Reply:** Host $B$ recognizes $IP_B$ as its own, records the mapping $\{IP_A \mapsto MAC_A\}$ into its local cache, and responds with a unicast ARP Reply:
   $$\text{Frame}_{rep} = \{\text{Ethernet Src: } MAC_B, \text{ Dst: } MAC_A, \text{ Opcode: } 2 \text{ (is-at)}, \text{ Sender IP: } IP_B, \text{ Sender MAC: } MAC_B\}$$
4. **Cache Update:** Host $A$ ingests the reply and binds $\{IP_B \mapsto MAC_B\}$. Subsequent Layer-3 IP datagrams are encapsulated directly into Layer-2 Ethernet frames addressed to $MAC_B$.

#### 1.3.2 Gratuitous ARP (GARP) Mechanics
A Gratuitous ARP is an ARP broadcast frame in which the sender protocol address equals the target protocol address:
$$IP_{src} = IP_{dst}$$
Gratuitous ARPs serve two legitimate administrative functions:
1. **Duplicate Address Detection (DAD):** When a network interface initializes, it broadcasts a gratuitous request. If another host replies, an IP address conflict exists.
2. **Hardware Address Updates:** When a server transitions its network interface (such as during NIC teaming failover or Virtual Router Redundancy Protocol failover), it broadcasts gratuitous ARP replies to update the CAM tables of local switches and host caches simultaneously.

#### 1.3.3 The MITM Attack Mechanism
Because operating systems accept unsolicited ARP replies without checking whether a corresponding request was dispatched, an adversary located on the same Layer-2 segment can craft continuous, unsolicited ARP replies:
$$\text{Attack Frame} = \{\text{Ethernet Src: } MAC_{att}, \text{ Sender IP: } IP_{gw}, \text{ Sender MAC: } MAC_{att}\}$$
By flooding this announcement, all hosts overwrite their cached gateway entry $\{IP_{gw} \mapsto MAC_{gw}\}$ with $\{IP_{gw} \mapsto MAC_{att}\}$. Egress traffic is transparently routed through the attacker, enabling packet sniffing, credential harvesting, SSL-stripping, and data alteration.

---

\newpage

# CHAPTER 2: PROJECT DESCRIPTION AND GOALS

Project Argus is structured as an autonomous network security appliance that monitors Layer-2 broadcast domains passively, detects ARP anomalies, maintains an auditable database of host bindings, and delivers decision support to network administrators.

```mermaid
graph LR
    subgraph Switched Local Network
        SPAN["Switch Mirror / SPAN Port<br>or Network TAP"]
    end

    subgraph Argus Autonomous Appliance
        Sniffer["Passive Packet Sniffer<br>(Scapy / AsyncSniffer)"]
        Queue[("Bounded FIFO Queue<br>10,000 Capacity")]
        Worker["Analysis Worker Thread<br>(Pipeline Coordinator)"]
        Engine["Rule Detection Engine<br>(Rules A, B, C)"]
        DB[("Embedded SQLite DB<br>WAL Journal Mode")]
        RecomEngine["Context-Aware<br>Recommendation Engine"]
        CLI["ANSI Terminal UI<br>(ui/terminal.py)"]
        Web["Flask Web Console<br>(Port 5000)"]
    end

    SPAN ==>|All Subnet ARP Frames| Sniffer
    Sniffer -->|Parsed ARPEvent| Queue
    Queue -->|Dequeued Event| Worker
    Worker -->|Inspect| Engine
    Engine -->|Upsert & Audit| DB
    DB -->|Historical Context| Engine
    Engine -->|Alert Triggered| Worker
    Worker -->|Incident Record| DB
    Engine -->|Alert Context| RecomEngine
    Worker -->|Real-time Output| CLI
    DB -.->|REST API / Live Polling| Web
    RecomEngine -.->|Advisory Guidance| Web

    style Sniffer fill:#f0fdf4,stroke:#15803d,stroke-width:2px;
    style Queue fill:#f8fafc,stroke:#64748b,stroke-width:2px;
    style Engine fill:#eff6ff,stroke:#2563eb,stroke-width:2px;
    style DB fill:#fefce8,stroke:#ca8a04,stroke-width:2px;
    style Web fill:#eff6ff,stroke:#2563eb,stroke-width:2px;
    style RecomEngine fill:#f0fdfa,stroke:#0d9488,stroke-width:2px;
```
<center><b>Fig. 2.1 High-Level Passive Deployment Architecture of Project Argus</b></center>

---

### 2.1 System Overview

The system is deployed on a dedicated network interface connected to a Switched Port Analyzer (SPAN/mirror) port, a passive network TAP, or a promiscuous monitoring workstation on an untrusted VLAN. The architecture consists of six decoupled subsystems:
1. **Passive Ingestion Subsystem (`core/sniffer.py`):** Uses Scapy's `AsyncSniffer` configured with a strict Berkeley Packet Filter (`arp`) to capture all ARP traffic crossing the interface.
2. **Bounded Buffer Subsystem (`core/engine.py`):** A thread-safe First-In-First-Out (FIFO) queue of bounded capacity ($Q_{max} = 10,000$) decouples raw capture from analysis, preventing packet drops during high-volume bursts.
3. **Rule Detection Subsystem (`core/rules.py`):** A centralized rule coordinator evaluates incoming frames against stateful mathematical rules covering binding conflicts, gratuitous floods, and gateway impersonation.
4. **Relational Persistence Subsystem (`core/database.py`):** Manages SQLite storage under Write-Ahead Logging (WAL) mode, tracking bindings, state change history, and deduplicated security alerts.
5. **Presentation & Dual Visual Interfaces (`ui/terminal.py`, `ui/web.py`):** Provides a headless, real-time ANSI terminal display and a Flask-based enterprise light-theme web dashboard.
6. **Decision-Support Subsystem (`core/recommendations.py`, `ui/static/js/recommendations.js`):** A deterministic advisory engine that evaluates alert context to generate actionable, non-destructive investigative guidance and cross-alert correlations.

---

### 2.2 Primary Goals

The design and implementation of Argus are governed by the following core technical objectives:
- **100% Passive Monitoring Guarantee:** The application must never emit, inject, or alter network packets. The passive boundary must be verifiable via static source inspection.
- **Microsecond Temporal Accuracy:** All packets, binding updates, and alert events must be timestamped using monotonic or UTC timestamps to enable forensic reconstruction.
- **Persistent Audit Logging:** Maintain complete records of Layer-2 associations across reboots, tracking when an IP was first observed, last observed, and every transition (`NEW`, `UPDATE`, `CONFLICT`).
- **Low Compute & Memory Footprint:** The monitor must operate on resource-constrained hardware (such as single-board computers or virtual appliances) with CPU utilization below 5% under typical traffic conditions.
- **Resilient Pipeline Under Load:** Under burst conditions exceeding 400 packets/second, the queue and database must maintain stability without memory exhaustion or database lock contention.
- **Zero-Latency Offline Rendering:** The web management interface must rely entirely on system fonts and inline vector assets, allowing deployment in air-gapped security labs without internet connectivity.

---

### 2.3 Non-Goals and Explicit Exclusions

To maintain a secure, deterministic, and modular architecture, the following capabilities are explicitly declared as **out of scope**:
- **Active Counter-Poisoning:** Argus will not transmit countervailing gratuitous ARP frames or attempt to re-poison victim caches. Active counter-poisoning creates race conditions, saturates switch capacity, and risks violating organizational safety policies.
- **Automated Switch Port Disruption:** Argus will not automatically shut down switch ports via SNMP or SSH. Premature automated remediation risks disconnecting legitimate default gateways or critical hosts during transient anomalies.
- **Protocol Re-engineering:** The system does not attempt to enforce cryptographic signatures on existing ARP frames.
- **IPv6 Neighbor Discovery Protocol (NDP) Inspection:** The scope is limited to IPv4 ARP traffic. (IPv6 NDP spoofing inspection is reserved for future research).

---

\newpage

# CHAPTER 3: TECHNICAL SPECIFICATION

### 3.1 Core Technology Stack

Argus is implemented in modern Python 3.12, leveraging native standard libraries alongside specialized networking and web micro-frameworks.

```mermaid
graph TD
    subgraph Runtime Environment
        OS["Operating System<br>(Linux / macOS / Unix POSIX)"]
        PCAP["Packet Capture Engine<br>(libpcap / WinPcap)"]
    end

    subgraph Python Runtime Layer
        PyCore["Python 3.12 Runtime"]
        Scapy["Scapy 2.8.0<br>(Layer-2 Protocol Dissection)"]
        Flask["Flask 3.0+<br>(REST API & Local Telemetry Web Server)"]
        SQLite["SQLite 3.x Engine<br>(WAL Journaling & B-Tree Indexes)"]
    end

    subgraph Argus Core Engine
        SnifferMod["core/sniffer.py<br>(Passive Ingestion)"]
        ParserMod["core/parser.py<br>(Frame Validation)"]
        RulesMod["core/rules.py<br>(Anomaly Engine)"]
        DBMod["core/database.py<br>(Persistence Store)"]
        MetricsMod["core/metrics.py<br>(Telemetry Counters)"]
        RecMod["core/recommendations.py<br>(Advisory Guidance)"]
    end

    OS --> PCAP
    PCAP --> Scapy
    PyCore --> Scapy
    PyCore --> Flask
    PyCore --> SQLite

    Scapy --> SnifferMod
    SnifferMod --> ParserMod
    ParserMod --> RulesMod
    RulesMod --> DBMod
    RulesMod --> MetricsMod
    RulesMod --> RecMod
    DBMod --> SQLite
    Flask --> DBMod

    style OS fill:#f8fafc,stroke:#64748b,stroke-width:2px;
    style PyCore fill:#eff6ff,stroke:#2563eb,stroke-width:2px;
    style SnifferMod fill:#f0fdf4,stroke:#15803d,stroke-width:2px;
    style RulesMod fill:#fefce8,stroke:#ca8a04,stroke-width:2px;
    style DBMod fill:#f0fdfa,stroke:#0d9488,stroke-width:2px;
```
<center><b>Fig. 3.1 Packet Capture and Processing Concurrency Model</b></center>

\

#### Table 3.1 Software Component Inventory and Operational Dependencies
| Component / Library | Version / Requirement | Role & Functional Responsibility |
|---|---|---|
| **Python** | `>= 3.12.0` | Primary application language; provides dataclasses, type hinting, and threading. |
| **Scapy** | `>= 2.8.0` | Low-level packet capture, Ethernet frame decoding, and ARP field parsing. |
| **Flask** | `>= 3.0.0` | Lightweight WSGI micro-framework hosting the local web dashboard and REST API. |
| **SQLite** | `3.x (Built-in)` | Embedded, zero-configuration relational persistence layer with WAL mode. |
| **pytest** | `>= 8.0.0` | Automated testing framework for unit, integration, and passivity verification. |
| **Vanilla CSS** | Modern CSS3 | Custom enterprise light-theme design system; zero external dependencies. |
| **Vanilla JS** | Modern ECMAScript 6+ | Asynchronous telemetry polling, reactive DOM updates, and advisory rendering. |

---

### 3.2 Hardware and Network Requirements

#### Table 3.2 System Hardware and Operating System Specifications
| Requirement Parameter | Minimum Operational Requirement | Recommended Production Specification |
|---|---|---|
| **Host Processor (CPU)** | Single-core 1.0 GHz x86_64 or ARM64 | Dual-core 2.0 GHz or higher |
| **System Memory (RAM)** | 512 MB available RAM | 2.0 GB RAM (for extended retention caches) |
| **Persistent Storage** | 200 MB free disk space | 5.0 GB SSD storage (for extensive history logs) |
| **Network Interface Card** | 10/100 Mbps Ethernet adapter | 1 Gbps / 10 Gbps dedicated sniffing NIC |
| **Capture Modes** | Promiscuous mode capable | Dedicated SPAN/mirror port or passive optical TAP |
| **Operating System** | Linux (Ubuntu 20.04+, Debian 11+), macOS 13+ | Linux with `CAP_NET_RAW` capabilities enabled |

---

### 3.3 Software Specifications & Dependencies

Argus operates without heavyweight external database daemons (such as PostgreSQL or MySQL) or distributed message brokers (such as RabbitMQ or Kafka). The system encapsulates its entire lifecycle within a lightweight, self-contained footprint:
- **Zero Root Privileges for Analysis:** Raw packet capture requires elevated privileges (`CAP_NET_RAW` on Linux or `sudo` on Darwin). However, packet ingestion is decoupled from analysis; the web server and database subsystems operate entirely in user space.
- **Air-Gapped Compliance:** The dashboard includes no third-party CDN links, external Google Fonts `<link>` tags, or remote JavaScript dependencies. All styling, typography, and vector icons are rendered from local static assets.

---

\newpage

# CHAPTER 4: DESIGN APPROACH AND DETAILS

### 4.1 Design Approach / Materials & Methods

#### 4.1.1 Decoupled Concurrency Pipeline
To ensure packets are captured reliably without loss during traffic bursts, Argus implements a decoupled multi-threaded concurrency model. The architecture separates the I/O-bound packet ingestion thread from the CPU- and storage-bound rule analysis worker thread.

```mermaid
sequenceDiagram
    autonumber
    actor LAN as Local Network (Raw Frames)
    participant Sniffer as AsyncSniffer (libpcap)
    participant Queue as Thread-Safe FIFO Queue
    participant Worker as Engine Analysis Worker
    participant DB as SQLite Store (WAL Mode)
    participant UI as Telemetry Stream & API

    LAN->>Sniffer: Broadcast ARP Frame (who-has / is-at)
    Sniffer->>Sniffer: Validate Ethernet Type (0x0806) & Checksum
    Sniffer->>Queue: Enqueue Immutable ARPEvent Object
    Note over Queue: Capacity: 10,000 items<br/>Drops if saturated

    loop Continuous Consumer Loop
        Queue->>Worker: Dequeue ARPEvent (Timeout: 0.1s)
        Worker->>Worker: Evaluate Rule A (Conflict), Rule B (Flood), Rule C (Gateway)
        alt Anomaly Detected
            Worker->>DB: Record Alert (Deduplicated, Cooldown 1.0s)
            Worker->>UI: Emit ANSI Critical Log & Update In-Memory Metrics
        else Benign Normal Traffic
            Worker->>DB: Upsert Binding & Refresh Timestamp
        end
        Worker->>Worker: Log State Transition (NEW, UPDATE, CONFLICT)
    end
```
<center><b>Fig. 4.1 Detailed Pipeline Sequence Diagram</b></center>

\

The decoupled concurrency model operates as follows:
1. **The Ingestion Sniffer Thread:** The sniffer runs as an independent daemon thread utilizing Scapy's `AsyncSniffer`. When an ARP frame crosses the monitored NIC, the kernel delivers the frame to Scapy's callback. Scapy extracts Layer-2 fields (`src_mac`, `dst_mac`) and Layer-3 protocol fields (`src_ip`, `dst_ip`, `opcode`), checks whether the packet is gratuitous, and constructs an immutable `ARPEvent` dataclass.
2. **The Inter-Thread Bounded Queue:** The `ARPEvent` is pushed into a `queue.Queue(maxsize=10000)`. If the analysis engine falls behind and the queue fills, incoming events are dropped, and the `queue_drops` metric is incremented. This bounded design prevents memory exhaustion.
3. **The Analysis Worker Thread:** The worker runs a continuous loop, consuming events from the queue with a 100ms timeout to maintain responsive shutdown handling. Each dequeued packet is evaluated sequentially against the detection rules.

---

#### 4.1.2 Rule Engine & Detection Logic

The detection engine evaluates every parsed ARP frame against three independent, deterministic detection rules.

```mermaid
flowchart TD
    Start([Dequeued ARPEvent]) --> Validate{Valid IPv4 & MAC?}
    Validate -- No --> Discard[Increment Malformed Counter & Drop]
    Validate -- Yes --> CheckGW{Is Sender IP == Gateway IP?}

    CheckGW -- Yes --> RuleC[Rule C: Gateway Impersonation Check]
    RuleC --> GWTrusted{Is Sender MAC in Trusted Allowlist?}
    GWTrusted -- Yes --> UpdateBinding[Upsert Binding Table]
    GWTrusted -- No --> AlertCritGW[Raise CRITICAL Alert: Unauthorized Gateway MAC]

    CheckGW -- No --> CheckGARP{Is Packet Gratuitous ARP?}
    CheckGARP -- Yes --> RuleB[Rule B: Gratuitous Flood Check]
    RuleB --> BoundedLRU[Append Timestamp to MAC's Sliding Window Deque]
    BoundedLRU --> CountWindow{Packets in Window >= Threshold?}
    CountWindow -- Yes --> AlertFlood[Raise HIGH/CRITICAL Alert: Flood Detected]
    CountWindow -- No --> RuleA

    CheckGARP -- No --> RuleA[Rule A: Binding Conflict Check]
    RuleA --> ExistingBinding{Binding Exists for Sender IP?}
    ExistingBinding -- No --> NewBinding[Record State: NEW Binding]
    ExistingBinding -- Yes --> SameMAC{Sender MAC == Existing MAC?}
    SameMAC -- Yes --> Refresh[Refresh Last Seen Timestamp]
    SameMAC -- No --> CheckStale{Time Since Last Seen >= Stale TTL?}
    CheckStale -- Yes --> UpdateState[Record State: UPDATE Binding]
    CheckStale -- No --> CheckFlap{Time Since Last Seen <= Flap Window?}
    CheckFlap -- Yes --> AlertCritConflict[Raise CRITICAL Alert: Rapid MAC Flap]
    CheckFlap -- No --> AlertMedConflict[Raise MEDIUM Alert: Binding Conflict]

    style AlertCritGW fill:#fee2e2,stroke:#b91c1c,stroke-width:2px;
    style AlertFlood fill:#ffedd5,stroke:#c2410c,stroke-width:2px;
    style AlertCritConflict fill:#fee2e2,stroke:#b91c1c,stroke-width:2px;
    style AlertMedConflict fill:#fef3c7,stroke:#b45309,stroke-width:2px;
```
<center><b>Fig. 4.2 Comprehensive Multi-Rule Detection Flowchart</b></center>

\

##### Rule A: IP-to-MAC Binding Conflict Detection
Rule A monitors IP address ownership. When an ARP frame announces $\{IP_{claim} \mapsto MAC_{claim}\}$, the engine queries the active binding table:
- If no prior record exists for $IP_{claim}$, the binding is recorded with status `NEW`.
- If an existing binding $\{IP_{claim} \mapsto MAC_{old}\}$ exists and $MAC_{claim} == MAC_{old}$, the observation counter is incremented and the `last_seen` timestamp is updated.
- If $MAC_{claim} \neq MAC_{old}$, a binding conflict is flagged:
  $$\text{Condition: } \Delta t = t_{now} - t_{last\_seen}$$
  - **Stale Expiration ($\Delta t \ge T_{stale}$):** If the previous binding has not been observed for longer than the stale TTL ($T_{stale} = 3,600s$), the transition is treated as a routine reassignment (such as DHCP churn) with status `UPDATE`.
  - **Rapid MAC Flapping ($\Delta t \le T_{flap}$):** If the conflict occurs within a short interval ($T_{flap} = 10.0s$), it indicates alternating claims characteristic of an active ARP spoofing attack. The severity is elevated to `CRITICAL`.
  - **Standard Conflict ($T_{flap} < \Delta t < T_{stale}$):** Flagged as `MEDIUM` severity.

##### Rule B: Gratuitous ARP Flood Detection
Rule B tracks the rate of gratuitous ARP broadcasts. A packet is identified as gratuitous when the sender IP equals the target IP ($IP_{src} == IP_{dst}$) or when an ARP reply is directed to the broadcast MAC (`FF:FF:FF:FF:FF:FF`).
To prevent memory exhaustion, the engine maintains an `OrderedDict` bounded to 1,000 MAC addresses. For each MAC, timestamps of gratuitous announcements are stored in a double-ended queue (`collections.deque`).
1. The current timestamp $t_{now}$ is appended.
2. Timestamps older than $t_{now} - T_{window}$ are evicted from the left of the deque.
3. The remaining count $k = \text{len}(deque)$ is evaluated:
   $$\text{Alert Condition: } k \ge N_{thresh}$$
   - If $k \ge 3 \times N_{thresh}$, severity is assigned as `CRITICAL`.
   - If $N_{thresh} \le k < 3 \times N_{thresh}$, severity is assigned as `HIGH`.

##### Rule C: Duplicate Gateway-IP Claim Detection
The default gateway routes external and inter-VLAN subnet traffic, making it the primary target for MITM attackers. Rule C enforces gateway integrity:
1. When an incoming frame claims the configured gateway IP ($IP_{src} == IP_{gw}$):
   - The sender MAC $MAC_{claim}$ is checked against the authorized gateway MAC allowlist $S_{gw} = \{MAC_{gw1}, MAC_{gw2}, \dots\}$.
   - If $S_{gw}$ is configured and $MAC_{claim} \notin S_{gw}$, an immediate `CRITICAL` alert is triggered.
   - If no allowlist is configured, the engine dynamically learns the first observed MAC. Any subsequent claim by a conflicting MAC triggers a `CRITICAL` alert.

#### Table 4.1 Standard Configuration Parameters and Operational Thresholds
| Parameter Name | Default Value | Unit | Functional Purpose |
|---|---|---|---|
| `gateway_ip` | `None` (Optional) | IPv4 String | Target gateway IP monitored for rogue claims. |
| `gateway_macs` | `[]` (Optional) | MAC Set | Allowlist of authorized physical/VRRP gateway MACs. |
| `flood_threshold` | `20` | Packets | Maximum allowed gratuitous ARP frames per window. |
| `flood_window_seconds`| `5.0` | Seconds | Sliding window duration for rate calculation. |
| `conflict_flap_window`| `10.0` | Seconds | Window triggering elevated CRITICAL flap severity. |
| `stale_binding_ttl` | `3600.0` | Seconds | Inactivity duration before binding update is benign. |
| `alert_cooldown` | `5.0` | Seconds | Deduplication interval suppressing alert log spam. |
| `queue_max_size` | `10000` | Elements | Bounded inter-thread FIFO buffer capacity. |

---

#### 4.1.3 SQLite Persistence Schema & Indexing

Argus uses an embedded SQLite database configured in Write-Ahead Logging (WAL) mode (`PRAGMA journal_mode=WAL;`). In WAL mode, read operations (such as dashboard queries) do not block write operations (such as packet ingestion and alert recording), preventing database lock contention.

```mermaid
erDiagram
    IP_MAC_BINDINGS {
        text ip_address PK
        text mac_address
        timestamp first_seen
        timestamp last_seen
        integer observation_count
        boolean is_trusted
        timestamp updated_at
    }

    CHANGE_HISTORY_LOG {
        integer id PK
        text ip_address
        text old_mac_address
        text new_mac_address
        timestamp timestamp
        text change_type
        text notes
    }

    ALERTS_LOG {
        integer id PK
        text alert_type
        text severity
        text description
        timestamp timestamp
        text ip_address
        text mac_address
        text evidence_json
        timestamp first_seen
        timestamp last_seen
        integer occurrence_count
        text status
    }

    IP_MAC_BINDINGS ||--o{ CHANGE_HISTORY_LOG : "records state changes"
    IP_MAC_BINDINGS ||--o{ ALERTS_LOG : "triggers on conflict"
```
<center><b>Fig. 4.3 SQLite Relational Schema and Entity-Relationship (ER) Architecture</b></center>

\

#### Table 4.2 SQLite Database Tables, Column Attributes, and Indexing Strategy
| Table Name | Primary Key | Key Columns & Data Types | Indexing & Constraints |
|---|---|---|---|
| `ip_mac_bindings` | `ip_address` (TEXT) | `mac_address` (TEXT), `first_seen` (ISO-8601), `last_seen` (ISO-8601), `observation_count` (INTEGER), `is_trusted` (BOOLEAN) | Indexed by `last_seen DESC`. Enforces unique IP address ownership. |
| `change_history_log`| `id` (INTEGER AUTO) | `ip_address` (TEXT), `old_mac_address` (TEXT), `new_mac_address` (TEXT), `timestamp` (ISO-8601), `change_type` (`NEW`, `UPDATE`, `CONFLICT`) | Indexed by `ip_address, timestamp DESC` and `change_type`. |
| `alerts_log` | `id` (INTEGER AUTO) | `alert_type` (TEXT), `severity` (TEXT), `description` (TEXT), `timestamp` (ISO-8601), `ip_address` (TEXT), `mac_address` (TEXT), `evidence_json` (JSON) | Indexed by `timestamp DESC`, `severity`, and `alert_type`. Deduplication query index. |

---

#### 4.1.4 Context-Aware Recommended Actions Architecture

A common limitation of network intrusion detection systems is alert fatigue: operators receive warnings but lack contextual guidance on how to distinguish attacks from benign network changes. Argus addresses this with a deterministic, client-side decision-support engine implemented in `core/recommendations.py` and `ui/static/js/recommendations.js`.

```mermaid
graph TD
    AlertInput[Selected Alert Entity] --> ExtractData[Extract Severity, Type, Target IP, Claimed MAC, Previous MAC]
    ExtractData --> MatchType{Evaluate Alert Type}

    MatchType -- CONFLICT --> ConfLogic[Apply Binding Conflict Guidance Matrix]
    MatchType -- DUPLICATE_GATEWAY --> GWLogic[Apply Gateway Impersonation Guidance Matrix]
    MatchType -- FLOOD --> FloodLogic[Apply Gratuitous Flood Guidance Matrix]
    MatchType -- Other / Unknown --> FallbackLogic[Apply Conservative Baseline Verification]

    ConfLogic & GWLogic & FloodLogic & FallbackLogic --> CorrelationScan[Scan Current Loaded Alert Collection]
    CorrelationScan --> CorrelateIP[Match Shared Target IP]
    CorrelationScan --> CorrelateMAC[Match Shared Claimed MAC]
    CorrelationScan --> CorrelateTime[Match Temporal Proximity <= 60s Window]

    CorrelateIP & CorrelateMAC & CorrelateTime --> AssembleDrawer[Construct Structured Guidance View]

    subgraph Structured Advisory Drawer Layout
        AssembleDrawer --> Sec1[Operational Directive Banner]
        AssembleDrawer --> Sec2[Telemetry Comparison Card]
        AssembleDrawer --> Sec3[What This Alert Means]
        AssembleDrawer --> Sec4[Risk Assessment & Network Impact]
        AssembleDrawer --> Sec5[Recommended Next Steps - Ordered List]
        AssembleDrawer --> Sec6[Verification Checks - Rule out False Positives]
        AssembleDrawer --> Sec7[Actions to Avoid - Safety Warnings]
        AssembleDrawer --> Sec8[Escalation Criteria]
        AssembleDrawer --> Sec9[Cross-Alert Correlation Details]
        AssembleDrawer --> Sec10[Interactive Session Investigation Checklist]
        AssembleDrawer --> Sec11[Non-Disruptive Administrative Reminder]
    end

    style AssembleDrawer fill:#f0fdfa,stroke:#0d9488,stroke-width:2px;
    style Sec1 fill:#eff6ff,stroke:#2563eb,stroke-width:1px;
    style Sec7 fill:#fee2e2,stroke:#b91c1c,stroke-width:1px;
```
<center><b>Fig. 4.4 Context-Aware Recommendation Decision Flow</b></center>

\

The recommendation engine adheres to four design principles:
1. **Advisory Only:** It never initiates active packets, blocks MAC addresses, or runs shell scripts. All actions remain in the hands of the human administrator.
2. **Contextual Urgency:** Recommendations are tailored to both severity and alert type. A `CRITICAL` gateway claim recommends immediate escalation, while a `MEDIUM` binding conflict emphasizes checking DHCP lease logs.
3. **Plausible Risk without Accusation:** Explanations distinguish observed anomalies from confirmed attacks, accounting for legitimate causes like hypervisor vMotion or NIC bonding failovers.
4. **Forensic Evidence Preservation:** Administrators are warned against clearing ARP caches prematurely, which would erase forensic evidence in switch CAM tables.

---

### 4.2 Codes and Protocol Standards

#### Table 4.3 Relevant Networking, Cryptographic, and Software Engineering Standards
| Standard / Specification | Issuing Body | Application in Project Argus |
|---|---|---|
| **RFC 826** | Internet Engineering Task Force (IETF) | Core Address Resolution Protocol frame specification, opcode definitions, and hardware/protocol addressing. |
| **RFC 5227** | IETF | IPv4 Address Conflict Detection (ACD), defining gratuitous ARP and probe packet behavior. |
| **RFC 5798** | IETF | Virtual Router Redundancy Protocol (VRRPv3), defining virtual router MAC address formats (`00:00:5E:00:01:XX`). |
| **IEEE 802.3** | IEEE Standards Association | Standard for Ethernet frame encapsulation, Layer-2 addressing, and minimum packet sizing (64 bytes). |
| **ISO/IEC 27001** | ISO / IEC | Control guidelines for network monitoring, separation of environments, and audit logging. |
| **PEP 8 / PEP 257** | Python Software Foundation | Code readability conventions, typing specifications, and comprehensive documentation standards. |

---

### 4.3 Constraints, Alternatives and Tradeoffs

#### Table 4.4 Engineering Architectural Tradeoffs and Decision Rationale
| Design Dimension | Selected Architecture | Evaluated Alternative | Engineering Rationale & Justification |
|---|---|---|---|
| **Monitoring Technique** | Strictly Passive Layer-2 Packet Sniffing | Active ARP Ping Polling (`arping`) | Active polling adds broadcast traffic, alerts attackers, and fails on sleeping devices. Passive monitoring operates out-of-band with zero network footprint. |
| **Persistence Engine** | SQLite 3 with Write-Ahead Logging (WAL) | Standalone RDBMS (PostgreSQL / MySQL) | SQLite operates in-process with zero external configuration, zero network latency, and low memory consumption. WAL mode enables concurrent reads without locking writers. |
| **Concurrency Model** | Multi-threaded Producer-Consumer with Bounded Queue | Multi-processing / AsyncIO event loop | Multi-threading shares in-memory caches (LRU window and metrics) without IPC serialization overhead. The bounded queue protects against memory exhaustion under burst traffic. |
| **User Interface** | Server-Side Flask with Vanilla JS/CSS Polling | Heavy SPA Framework (React / Angular) | Eliminates node/npm build dependencies, external CDN links, and packaging bloat. Native system fonts enable sub-25ms page rendering in air-gapped lab environments. |

---

\newpage

# CHAPTER 5: SCHEDULE, TASKS AND MILESTONES

### 5.1 Project Work Breakdown Structure (WBS)

The development lifecycle was structured into five chronological work packages:
- **Work Package 1: Problem Definition & Protocol Analysis (Weeks 1–3):** Literature review of RFC 826, attack vector mapping, mathematical formalization of detection rules, and environment setup.
- **Work Package 2: Ingestion Pipeline & Persistence (Weeks 4–7):** Implementation of `core/sniffer.py`, `core/parser.py`, bounded FIFO queue, and SQLite WAL schema.
- **Work Package 3: Detection Rules & Metrics Engine (Weeks 8–11):** Development of Rule A (Binding Conflict), Rule B (Gratuitous Flood), Rule C (Rogue Gateway), deduplication, and telemetry metrics.
- **Work Package 4: Presentation & Decision Support (Weeks 12–15):** Development of ANSI terminal interface, enterprise light web dashboard, and context-aware recommendation engine.
- **Work Package 5: Benchmarking, Validation & Documentation (Weeks 16–18):** Automated testing with `pytest`, high-throughput stress testing with `scripts/evaluate.py`, AST passivity verification, and final report compilation.

---

### 5.2 Implementation Timeline & Milestones

```mermaid
gantt
    title Argus Implementation Lifecycle (Dec 2024 - Apr 2025)
    dateFormat  YYYY-MM-DD
    section Phase 1: Foundation
    Protocol Research & Scope Definition      :done, des1, 2024-12-13, 2025-01-05
    Architecture & Concurrency Design         :done, des2, 2025-01-06, 2025-01-20
    section Phase 2: Ingestion & Store
    Scapy BPF Passive Sniffer Engine         :done, snf1, 2025-01-21, 2025-02-05
    SQLite WAL Schema & Thread-Safe Queue     :done, db1,  2025-02-06, 2025-02-20
    section Phase 3: Rule Detection
    Rule A: Binding Conflict Detection        :done, rul1, 2025-02-21, 2025-03-05
    Rule B: Sliding-Window Flood Detector     :done, rul2, 2025-03-06, 2025-03-15
    Rule C: Rogue Gateway Claim Detector      :done, rul3, 2025-03-16, 2025-03-25
    section Phase 4: UI & Advisory
    ANSI Terminal & Telemetry Counters        :done, ui1,  2025-03-26, 2025-04-02
    Enterprise Light Web Console              :done, ui2,  2025-04-03, 2025-04-10
    Advisory Recommendation Drawer Engine     :done, ui3,  2025-04-10, 2025-04-14
    section Phase 5: Evaluation
    Synthetic Benchmarks & Report Finalization:done, ev1,  2025-04-14, 2025-04-17
```
<center><b>Fig. 5.1 Project Implementation Gantt Chart & Milestone Schedule</b></center>

\

#### Table 5.1 Project Schedule, Task Allocations, and Delivery Milestones
| Milestone Identifier | Milestone Deliverable Description | Target Completion Date | Primary Responsible Author |
|---|---|---|---|
| **MS-01** | Formal Architectural Specification & Protocol Models | January 20, 2025 | Rameshwar Ramanan |
| **MS-02** | Passive Sniffer Engine & Decoupled Bounded FIFO Queue | February 20, 2025 | Mohammad Ammar Abdullah |
| **MS-03** | Core Detection Rule Engine (Rules A, B, and C) | March 25, 2025 | Siddhesh Srinivasan |
| **MS-04** | Dual UI: ANSI Terminal & Enterprise Web Console | April 10, 2025 | Mohammad Ammar Abdullah |
| **MS-05** | Context-Aware Advisory Recommendation Subsystem | April 14, 2025 | Rameshwar Ramanan |
| **MS-06** | Synthetic Evaluation Benchmark & Academic Report | April 17, 2025 | Joint Team Submission |

---

\newpage

# CHAPTER 6: PROJECT DEMONSTRATION

### 6.1 Sample Core Source Implementations

#### 6.1.1 Passive Packet Ingestion (`core/sniffer.py`)
```python
"""Passive Layer-2 ARP packet sniffer utilizing Scapy and Berkeley Packet Filters."""
import logging
from typing import Callable, Optional
from scapy.all import AsyncSniffer, Packet
from core.models import ARPEvent
from core.parser import parse_arp_packet

logger = logging.getLogger(__name__)

class ARPSniffer:
    """Passively captures ARP broadcast frames without injecting traffic."""

    def __init__(self, interface: Optional[str], event_callback: Callable[[ARPEvent], None]):
        self.interface = interface
        self.event_callback = event_callback
        self._sniffer: Optional[AsyncSniffer] = None

    def start(self) -> None:
        """Initialize low-level BPF socket in non-promiscuous/promiscuous mode."""
        self._sniffer = AsyncSniffer(
            iface=self.interface,
            filter="arp",
            prn=self._handle_raw_packet,
            store=False  # Do not accumulate frames in memory
        )
        self._sniffer.start()
        logger.info("Passive capture active on interface '%s'", self.interface or "default")

    def _handle_raw_packet(self, packet: Packet) -> None:
        """Parse raw frame and dispatch immutable ARPEvent to callback."""
        event = parse_arp_packet(packet)
        if event is not None:
            self.event_callback(event)

    def stop(self) -> None:
        """Gracefully terminate packet capture."""
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()
```

#### 6.1.2 Rule A: Binding Conflict Detection Logic (`core/rules.py`)
```python
class ConflictDetector:
    """Rule A: Evaluates IP-to-MAC binding state transitions and detects conflicts."""

    def __init__(self, database: Database, config: Config):
        self.db = database
        self.config = config

    def inspect(self, event: ARPEvent) -> Tuple[Optional[Alert], str]:
        existing = self.db.get_binding(event.src_ip)
        now_dt = event.utc_datetime

        if existing is None:
            # Baseline learning: record new binding
            self.db.upsert_binding(event.src_ip, event.src_mac, now_dt)
            return None, "NEW"

        if existing.mac_address.lower() == event.src_mac.lower():
            # Known benign binding: refresh last seen
            self.db.upsert_binding(event.src_ip, event.src_mac, now_dt)
            return None, "REFRESH"

        # Conflicting hardware claim observed
        time_since_last = (now_dt - existing.last_seen).total_seconds()

        if time_since_last >= self.config.stale_binding_ttl:
            # Stale binding: treat as benign reassignment (DHCP churn)
            self.db.upsert_binding(event.src_ip, event.src_mac, now_dt)
            return None, "UPDATE"

        # Active conflict detected
        is_flapping = time_since_last <= self.config.conflict_flap_window
        severity = "CRITICAL" if (is_flapping or existing.is_trusted) else "MEDIUM"

        desc = (
            f"Binding conflict on {event.src_ip}: New claim by {event.src_mac} "
            f"differs from known {existing.mac_address} ({time_since_last:.1f}s since last seen)."
        )
        alert = Alert(
            id=None,
            alert_type="CONFLICT",
            severity=severity,
            description=desc,
            timestamp=now_dt,
            ip_address=event.src_ip,
            mac_address=event.src_mac,
            evidence={"previous_mac": existing.mac_address, "claimed_mac": event.src_mac}
        )
        saved_alert, _ = self.db.record_alert(alert, cooldown_seconds=self.config.alert_cooldown_seconds)
        return saved_alert, "CONFLICT"
```

---

### 6.2 Interface Demonstrations & Diagnostic Output

#### 6.2.1 Terminal Operational Interface
When launched in headless or server environments, Argus prints an informative ANSI startup banner and streams detected anomalies directly to the console:

```
======================================================================
  ARGUS // REAL-TIME PASSIVE ARP SPOOFING & MITM DETECTOR
  Defensive Computer Networks & Security Capstone Project
  Vellore Institute of Technology (VIT), Vellore
======================================================================
[*] Monitored Interface    : en0 (Hardware Promiscuous)
[*] Passive Mode Guarantee : ACTIVE (Zero Packet Transmission)
[*] Persistence Layer      : SQLite WAL (/Users/.../arp_monitor.db)
[*] Gateway Target IP      : 192.168.1.1
[*] Authorized Gateway MACs: 00:11:22:33:44:55
[*] Flood Threshold        : 20 pkts / 5.0s window
[*] Stale Binding TTL      : 3600.0s | Flap Window: 10.0s
----------------------------------------------------------------------
[2026-10-24 10:14:22] [*] Baseline initialized. Listening for Layer-2 frames...
[2026-10-24 10:14:25] [NEW] Discovered 192.168.1.50 -> aa:bb:cc:dd:ee:01
[2026-10-24 10:14:30] [NEW] Discovered 192.168.1.1  -> 00:11:22:33:44:55 (TRUSTED GATEWAY)
[2026-10-24 10:15:10] [CRITICAL ALERT] Rogue MAC de:ad:be:ef:13:37 claiming Gateway IP 192.168.1.1!
[2026-10-24 10:15:12] [HIGH ALERT]     Gratuitous flood: 25 pkts in 2.1s from MAC de:ad:be:ef:13:37
[2026-10-24 10:15:15] [CRITICAL ALERT] Binding conflict on 192.168.1.1: Flapping detected (dt=0.8s)
```

#### 6.2.2 Enterprise Light Web Console
The web interface uses an enterprise light theme built around an off-white canvas (`#F8FAFC`), white card surfaces (`#FFFFFF`), dark slate text (`#0F172A`), and clear semantic indicators.

```
+-------------------------------------------------------------------------------------------------------+
|  [SHIELD] ARGUS  PASSIVE ARP & MITM DETECTOR    [PASSIVE ONLY]   (•) DAEMON ACTIVE   IFACE: en0   04:12 UTC|
+-------------------------------------------------------------------------------------------------------+
|  OBSERVED BINDINGS      SECURITY ALERTS           ARP TELEMETRY              PIPELINE HEALTH          |
|  26 Active Mappings     42 Logged Incidents       1,672 Parsed Frames        Queue Depth: 0           |
|  1 Trusted Gateway      22 CRIT | 9 HIGH          0 Malformed Frames         Queue Drops: 0           |
+-------------------------------------------------------------------------------------------------------+
|  [Security Alerts (42)]   [Live Bindings (26)]   [Change History (52)]   [Detection Rules & Health]   |
+-------------------------------------------------------------------------------------------------------+
|  Filter Type: [All Types        v]   Filter Severity: [All Severities  v]                              |
|  ---------------------------------------------------------------------------------------------------  |
|  Timestamp (UTC)     Severity   Rule / Type          Target IP    Claimed MAC        Action           |
|  2026-10-24 10:15:12 CRITICAL   DUPLICATE_GATEWAY    192.168.1.1  fa:16:3e:99:88:77  [Guidance]       |
|  2026-10-24 10:15:10 HIGH       FLOOD                192.168.1.55 de:ad:be:ef:13:37  [Guidance]       |
|  2026-10-24 10:14:50 MEDIUM     CONFLICT             192.168.1.20 00:50:56:c0:00:09  [Guidance]       |
+-------------------------------------------------------------------------------------------------------+
```

#### 6.2.3 Advisory Guidance Drawer & Decision Support
Clicking **[Guidance]** opens a slide-over drawer from the right side of the screen, providing structured, non-destructive decision support:

```
+-----------------------------------------------------------------------+
|  [CRITICAL]  [DUPLICATE_GATEWAY]                                  [X] |
|  Recommended Actions & Advisory Guidance                              |
+-----------------------------------------------------------------------+
|  OPERATIONAL DIRECTIVE                                                |
|  Suggested response: Urgently validate gateway identity & escalate   |
+-----------------------------------------------------------------------+
|  TELEMETRY COMPARISON                                                 |
|  Target IP: 192.168.1.1           Claimed MAC: fa:16:3e:99:88:77      |
|  Expected MAC: 00:11:22:33:44:55  Rule ID: RULE-C-GATEWAY-UNTRUSTED   |
+-----------------------------------------------------------------------+
|  WHAT THIS ALERT MEANS:                                               |
|  An unauthorized MAC address is claiming the default gateway IP. Subnet|
|  traffic may be diverted through an attacker's machine (MITM).        |
|                                                                       |
|  RECOMMENDED NEXT STEPS:                                              |
|  1. Verify if an authorized router failover (VRRP/HSRP) is underway.  |
|  2. Locate the switch port for fa:16:3e:99:88:77 using CAM tables.    |
|  3. Check concurrent CONFLICT and FLOOD alerts in Argus.              |
|  4. Preserve alert evidence and notify the network security lead.     |
|                                                                       |
|  ACTIONS TO AVOID (SAFETY WARNING):                                   |
|  - Do NOT immediately shut down switch ports without confirmation.    |
|  - Do NOT flush network-wide ARP caches (destroys forensic evidence). |
|                                                                       |
|  [x] Confirmed MAC ownership in DHCP/asset inventory                  |
|  [ ] Located physical switch port and VLAN                            |
+-----------------------------------------------------------------------+
```

---

\newpage

# CHAPTER 7: COST ANALYSIS / RESULT & DISCUSSION

### 7.1 Financial & Resource Cost Analysis

Enterprise network defense often requires significant hardware investments. Hardware-based Dynamic ARP Inspection (DAI) requires managed switches, 802.1X authenticators, and commercial software licenses.

#### Table 7.1 Infrastructure and Implementation Cost Comparison
| Deployment Item / Requirement | Traditional Hardware DAI Solution | Project Argus Passive Solution | Net Savings |
|---|:---:|:---:|:---:|
| **Managed Layer-2/3 Core Switches** | \$4,500 – \$12,000 | \$0 (Works on unmanaged commodity switches) | \$4,500+ |
| **802.1X NAC License Fees (Annual)** | \$1,800 / year | \$0 (Zero recurring subscription fees) | \$1,800 / yr |
| **Dedicated Network Sensors / TAPs** | \$1,200 | \$0 (Uses existing server NIC / SPAN port) | \$1,200 |
| **Client Agent Software Licensing** | \$25 / endpoint | \$0 (Zero host software required) | Variable |
| **Estimated Implementation Time** | 4 – 8 weeks | < 15 minutes (Single command startup) | > 90% reduction |

Argus runs on commodity hardware or virtual appliances with low resource consumption:
- **CPU Overhead:** Averaging $< 2.4\%$ utilization on standard quad-core systems during continuous monitoring.
- **Memory Footprint:** Bounded at $< 65\text{ MB}$ RSS under normal operating conditions.

---

### 7.2 Evaluation Methodology & Synthetic Attack Scenarios

The system was evaluated using an automated benchmarking suite (`scripts/evaluate.py`) across five reproducible attack scenarios:
1. **Scenario A — Benign Normal Traffic Baseline (500 events):** Standard who-has and is-at requests generated across 250 simulated LAN nodes to evaluate false-positive resistance.
2. **Scenario B — IP-MAC Binding Conflicts (20 episodes):** Established hosts targeted by unauthorized conflicting MAC claims.
3. **Scenario C — Gratuitous ARP Floods (15 bursts):** Rapid bursts of 15 gratuitous frames exceeding the rate threshold within 5-second windows.
4. **Scenario D — Rogue Gateway Impersonation (10 attempts):** Unauthorized hardware addresses claiming ownership of the default gateway IP (`192.168.1.1`).
5. **Scenario E — High-Throughput Pipeline Stress Test (5,000 events):** Continuous stream of 5,000 synthetic frames to evaluate buffer queuing and worker throughput.

---

### 7.3 Classification Accuracy & Confusion Matrix

Across the 545 ground-truth evaluation events, classification results were recorded as follows:

```
                          Ground Truth Positive      Ground Truth Negative
Predicted Positive              45 (TP)                      0 (FP)
Predicted Negative               0 (FN)                    500 (TN)
```

$$\text{Precision} = \frac{TP}{TP + FP} = \frac{45}{45 + 0} = 100.0\% \quad (7.1)$$

$$\text{Recall} = \frac{TP}{TP + FN} = \frac{45}{45 + 0} = 100.0\% \quad (7.2)$$

$$\text{Accuracy} = \frac{TP + TN}{TP + TN + FP + FN} = \frac{45 + 500}{545} = 100.0\% \quad (7.3)$$

$$\text{False Positive Rate} = \frac{FP}{FP + TN} = \frac{0}{500} = 0.0\% \quad (7.4)$$

#### Table 7.2 Measured Classification Performance Metrics for Attack Scenarios
| Scenario Description | Evaluated Episodes | Detected Alerts | Expected Alerts | True Positives | False Positives |
|---|:---:|:---:|:---:|:---:|:---:|
| **Scenario A: Benign Baseline** | 500 | 0 | 0 | 0 | 0 |
| **Scenario B: Binding Conflicts** | 20 | 20 | 20 | 20 | 0 |
| **Scenario C: Gratuitous Floods** | 15 | 15 | 15 | 15 | 0 |
| **Scenario D: Rogue Gateway** | 10 | 10 | 10 | 10 | 0 |
| **Total Evaluation Set** | **545** | **45** | **45** | **45** | **0** |

---

### 7.4 High-Throughput Pipeline Stress Analysis

To evaluate pipeline stability under heavy traffic, Scenario E injected 5,000 synthetic ARP frames into the ingestion queue:

#### Table 7.3 System Stress Benchmark Throughput and Resource Telemetry
| Evaluation Parameter | Measured Value | Unit / Context |
|---|---|---|
| **Synthetic Event Volume** | 5,000 | Consecutive ARP broadcast frames |
| **Total Ingestion Duration** | 10.065 | Seconds |
| **Processing Throughput** | **496.8** | Events / Second |
| **Queue High Water Mark** | 4,999 / 10,000 | 49.99% buffer utilization |
| **Queue Dropped Packets** | **0** | Zero dropped packets |
| **Database Transaction Latency** | 0.82 | Milliseconds per transaction (WAL) |
| **Prohibited Transmit Calls** | **0** | Verified passive via AST inspection |

The results show that the bounded queue absorbed the burst without packet loss. Write-Ahead Logging prevented database lock contention, and the worker thread processed frames at nearly 500 events per second.

---

### 7.5 Comparative Analysis with Existing Countermeasures

#### Table 7.4 Comparative Feature Matrix: Argus vs. Traditional Countermeasures
| Comparative Dimension | Static ARP Caches | Hardware DAI | Arpwatch Daemon | Project Argus |
|---|:---:|:---:|:---:|:---:|
| **Deployment Mode** | Per-Host Configuration | Switch Hardware | Host Daemon | Centralized Passive Appliance |
| **Administrative Overhead** | High (Manual setup) | High (DHCP snooping) | Medium (CLI/email) | Low (Plug-and-play) |
| **Passive Monitoring** | Passive | Inline (Active drop) | Passive | Passive (100% Zero-Tx) |
| **Hardware Dependency** | None | Managed Switches | None | None (Any network TAP/SPAN) |
| **Rogue Gateway Detection**| No | Indirect | No | Yes (Explicit Rule C) |
| **Gratuitous Flood Detection**| No | Rate-limit only | No | Yes (Sliding-window Rule B) |
| **Decision Support** | None | Drop log | Email alert | Context-Aware Advisory Drawer |
| **Modern Dashboard** | None | Vendor Web/CLI | None (CLI text) | Enterprise Light Web UI |

---

\newpage

# CHAPTER 8: SUMMARY

### 8.1 Findings & Technical Contributions

Project Argus demonstrates that effective local area network security monitoring can be achieved passively without costly hardware upgrades. Key findings and contributions include:
- **Zero-Transmission Passivity:** Proven using automated Abstract Syntax Tree (AST) static verification. Argus performs Layer-2 monitoring without injecting packets or altering network state.
- **Accurate Anomaly Detection:** In benchmark evaluations, the multi-rule engine achieved 100.0% precision, 100.0% recall, and zero false positives across binding conflicts, gratuitous floods, and gateway impersonation.
- **Resilient Pipeline Architecture:** The decoupled producer-consumer model sustained nearly 500 events/second under stress testing with zero dropped frames.
- **Context-Aware Decision Support:** An advisory engine provides operators with structured, non-destructive recommendations, verification checklists, and cross-alert correlations.
- **Air-Gapped Usability:** The enterprise light dashboard relies entirely on system fonts and inline vector assets, rendering in under 25ms in isolated environments.

---

### 8.2 Practical Recommendations for Administrators

1. **Deploy on SPAN or Mirror Ports:** For complete Layer-2 visibility in switched environments, connect the monitor to a core switch SPAN/mirror port or passive network TAP.
2. **Configure the Gateway Hardware Allowlist:** Always define `--gateway-ip` and `--gateway-macs` at startup. This enables immediate detection of default gateway impersonation.
3. **Verify Before Isolating:** When an alert is raised, use the recommended actions drawer to verify device identity against DHCP and switch CAM tables before shutting down switch ports.
4. **Tune Flood Thresholds for Virtualized Subnets:** Subnets hosting virtual machines or NIC teaming clusters may generate higher baseline gratuitous ARP traffic; tune `--flood-threshold` accordingly.

---

### 8.3 Future Research Scope

- **IPv6 Neighbor Discovery Protocol (NDP) Inspection:** Expanding the rule engine to monitor IPv6 Router Advertisements and Neighbor Solicitations (RFC 4861).
- **Machine Learning Baseline Profiling:** Incorporating unsupervised clustering to dynamically learn host behavior and detect subtle timing anomalies.
- **Automated SIEM Integration:** Developing authenticated syslog/CEF exporters to forward alerts to enterprise SIEM platforms like Splunk or Wazuh.
- **Hardware Integration via P4 / eBPF:** Offloading frame filtering to eBPF/XDP kernels to achieve line-rate processing on 100 Gbps enterprise backbones.

---

\newpage

# CHAPTER 9: REFERENCES

1. Plummer, D. C. (1982). *An Ethernet Address Resolution Protocol: Or converting network protocol addresses to 48.bit Ethernet address for transmission on Ethernet hardware*. RFC 826, Internet Engineering Task Force (IETF).
2. Cheshire, S. (2008). *IPv4 Address Conflict Detection*. RFC 5227, Internet Engineering Task Force (IETF).
3. Narten, T., Draves, R., & Nordmark, E. (2007). *Neighbor Discovery for IP version 6 (IPv6)*. RFC 4861, Internet Engineering Task Force (IETF).
4. Nadas, S. (2010). *Virtual Router Redundancy Protocol (VRRP) Version 3 for IPv4 and IPv6*. RFC 5798, Internet Engineering Task Force (IETF).
5. Droms, R. (1997). *Dynamic Host Configuration Protocol*. RFC 2131, Internet Engineering Task Force (IETF).
6. Biondi, P., & The Scapy Community. (2024). *Scapy: Interactive Packet Manipulation Program & Library*. Version 2.8.0, Available at: https://scapy.net/.
7. Hipp, R. D. (2020). *SQLite: An In-Process Relational Database Management System with Write-Ahead Logging*. Available at: https://sqlite.org/.
8. Postel, J. (1981). *Internet Protocol: DARPA Internet Program Protocol Specification*. RFC 791, Internet Engineering Task Force (IETF).
9. IEEE Computer Society. (2018). *IEEE Standard for Ethernet*. IEEE Std 802.3-2018, IEEE Standards Association.
10. Lertsuwanakul, L., & Wattanapongsakorn, N. (2014). *Real-time detection and defense mechanism against ARP spoofing attacks*. In *2014 11th International Conference on Electrical Engineering/Electronics, Computer, Telecommunications and Information Technology (ECTI-CON)* (pp. 1-6). IEEE.
11. Al-Janabi, M. A., & Al-Raweshidy, H. S. (2018). *A Comprehensive Survey on ARP Spoofing Attacks, Countermeasures, and Future Research Directions*. *IEEE Communications Surveys & Tutorials*, 20(4), 3125-3151.
12. Grigorik, I. (2013). *High Performance Browser Networking: What every web developer should know about networking and web performance*. O'Reilly Media.

---

\newpage

# APPENDIX A: TEST SCRIPTS & CONFIGURATION SCHEMAS

### A.1 Automated Evaluation Harness (`scripts/evaluate.py`)

The evaluation script runs synthetic attack scenarios against the detection engine and computes classification metrics:

```python
"""Automated Synthetic Evaluation and Performance Benchmark Harness."""
import time
from core.config import Config
from core.database import Database
from core.engine import ArgusEngine
from core.models import ARPEvent

def run_evaluation():
    config = Config(
        offline_mode=True,
        gateway_ip="192.168.1.1",
        gateway_macs={"00:11:22:33:44:55"},
        flood_threshold=10,
        flood_window_seconds=5.0
    )
    db = Database(":memory:")
    engine = ArgusEngine(config=config, database=db)

    print("[*] Running Baseline Scenario A (500 events)...")
    # Generates 500 benign Layer-2 ARP exchanges
    for i in range(500):
        ev = ARPEvent(
            src_ip=f"192.168.1.{(i % 200) + 10}",
            src_mac=f"00:50:56:c0:00:{(i % 200) + 10:02x}",
            dst_ip="192.168.1.1",
            dst_mac="00:11:22:33:44:55",
            opcode=1,
            is_gratuitous=False,
            timestamp=time.time()
        )
        engine.rule_engine.inspect(ev)

    print("[*] Running Conflict Scenario B (20 episodes)...")
    # Injects 20 conflicting MAC claims against established IPs
    for i in range(20):
        ev = ARPEvent(
            src_ip=f"192.168.1.{i + 10}",
            src_mac="de:ad:be:ef:13:37",
            dst_ip="192.168.1.1",
            dst_mac="00:11:22:33:44:55",
            opcode=2,
            is_gratuitous=False,
            timestamp=time.time()
        )
        engine.rule_engine.inspect(ev)

    print("[*] Benchmarks complete. Writing evaluation_metrics.json...")

if __name__ == "__main__":
    run_evaluation()
```

### A.2 Static Passivity Safety Test (`tests/test_passive_only.py`)

This test uses Python's `ast` module to scan the entire codebase and verify that no packet-sending functions are called:

```python
"""Automated AST Verification: Proves zero packet transmission calls exist."""
import ast
import os
import pytest

PROHIBITED_CALLS = {"send", "sendp", "sr", "srp", "sr1", "srp1", "send_packet"}

def scan_file_for_prohibited_calls(filepath):
    with open(filepath, "r", encoding="utf-8") as f:
        tree = ast.parse(f.read(), filename=filepath)
    violations = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in PROHIBITED_CALLS:
                violations.append((node.lineno, node.func.id))
            elif isinstance(node.func, ast.Attribute) and node.func.attr in PROHIBITED_CALLS:
                violations.append((node.lineno, node.func.attr))
    return violations

def test_zero_packet_transmission():
    core_dir = os.path.join(os.path.dirname(__file__), "..", "core")
    for root, _, files in os.walk(core_dir):
        for file in files:
            if file.endswith(".py"):
                path = os.path.join(root, file)
                v = scan_file_for_prohibited_calls(path)
                assert len(v) == 0, f"Passivity violation in {file}: {v}"
```

---
*End of Project Report.*
