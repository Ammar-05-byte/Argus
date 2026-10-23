# 03 — System Architecture

## 1. Architectural Philosophy

Argus is designed as a **decoupled modular monolith**. To satisfy the strict non-negotiable safety rules and guarantee high packet throughput without packet drops, the application separates the lightweight Layer-2 packet reception path from the stateful rule evaluation and disk persistence layers.

---

## 2. Component Pipeline Architecture

```mermaid
flowchart TD
    subgraph Layer2_Network ["Network Environment"]
        NIC["Physical / Virtual NIC\n(Passive Mirror / Promiscuous)"]
    end

    subgraph Capture_Thread ["Passive Capture Thread (Scapy)"]
        Sniff["sniff(filter='arp', store=False)"]
        Parser["Lightweight Parser\n(Validation & Gratuitous Flag)"]
        DropCounter["Queue Drop Counter\n(Non-blocking Put)"]
    end

    subgraph Buffer ["Bounded Memory Queue"]
        Queue["queue.Queue(maxsize=2000)"]
    end

    subgraph Worker_Thread ["Background Processing Worker"]
        Engine["ArgusEngine Worker Loop"]
        
        subgraph Detectors ["Rule Engine"]
            RuleC["Rule C: Duplicate Gateway Claim"]
            RuleA["Rule A: IP-MAC Binding Conflict"]
            RuleB["Rule B: Gratuitous Flood Detector"]
        end
    end

    subgraph Storage ["Persistence Layer (SQLite - WAL Mode)"]
        DB[(arp_monitor.db)]
        T1["ip_mac_bindings"]
        T2["change_history_log"]
        T3["alerts_log"]
        DB --- T1
        DB --- T2
        DB --- T3
    end

    subgraph Presentation ["Presentation & UI Layer"]
        Terminal["Terminal Live View (ANSI)"]
        Flask["Flask REST API (/api/v1)"]
        Dashboard["Web UI (Vanilla HTML/CSS/JS)"]
    end

    NIC -->|Ethernet ARP frames| Sniff
    Sniff --> Parser
    Parser -->|put_nowait| Queue
    Parser -.->|queue full| DropCounter
    Queue -->|get timeout=0.2| Engine
    Engine --> RuleC
    Engine --> RuleA
    Engine --> RuleB
    Detectors -->|Serialized Writes with Lock| DB
    Engine -->|Alert Callbacks| Terminal
    DB -->|Read Queries| Flask
    Flask --> Dashboard
```

---

## 3. Concurrency & Data Flow Model

1. **Lightweight Sniffer Callback:**
   - Scapy invokes `_packet_callback` in the capture thread.
   - Minimal fields (`psrc`, `hwsrc`, `pdst`, `hwdst`, `op`, `time`) are parsed and validated.
   - An immutable `ARPEvent` dataclass is instantiated.
   - The event is enqueued via `queue.put_nowait()`.
   - If the queue is full, the drop metric is incremented and a warning logged; **the sniffer thread never blocks**.

2. **Single-Worker Evaluation:**
   - A dedicated worker thread (`ArgusWorkerThread`) consumes events from the bounded queue.
   - Events are evaluated sequentially through `RuleEngine`.
   - Since evaluation and SQLite writes occur sequentially on the worker thread, race conditions and database write locking conflicts are eliminated.

3. **Database Concurrency (Single Writer, Multi-Reader):**
   - SQLite is configured with **Write-Ahead Logging (WAL)** mode and a busy timeout of 5000ms.
   - Write transactions (`BEGIN IMMEDIATE`) are synchronized through a thread `Lock`.
   - The Flask web server creates independent short-lived read connections per HTTP request, allowing telemetry polling without stalling the worker.

4. **Clean Process Lifecycle:**
   - On `SIGINT` (Ctrl+C), the sniffer is stopped.
   - The bounded queue is drained up to a configured timeout.
   - Final retention cleanup executes and the SQLite connection closes cleanly.

---

## 4. Network Deployment Topology

In a modern switched Ethernet network, switches only forward unicast frames to the specific destination port. A passive sniffer running on an ordinary workstation will only observe:
- Broadcast ARP requests (`who-has`).
- Gratuitous ARP announcements sent to `ff:ff:ff:ff:ff:ff`.
- Unicast ARP replies addressed directly to the monitoring workstation.

### Recommended Deployment Topologies:
1. **Switch SPAN / Mirror Port:** Mirror all switch VLAN traffic to the Argus monitoring interface for complete visibility.
2. **Network TAP:** In-line hardware TAP positioned between the core switch and the LAN default gateway.
3. **Gateway Host Deployment:** Running Argus directly on the LAN router/firewall host where all gateway-directed ARP traffic converges.
