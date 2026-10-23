# 10 — Deployment, Operations & Troubleshooting

## 1. Prerequisites & Dependencies

- **Python Runtime:** Python 3.11 or higher (verified on Python 3.12).
- **Packet Capture Libraries:**
  - **Linux:** Standard kernel raw packet sockets (`AF_PACKET`) and `libpcap0.8`.
  - **macOS:** Standard Berkeley Packet Filter (`/dev/bpf*`).
  - **Windows:** Npcap (installed in "WinPcap API-compatible Mode").

---

## 2. Step-by-Step Installation

### 2.1 macOS / Linux Setup
```bash
# 1. Clone repository and navigate to root
cd Argus

# 2. Create isolated virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Upgrade pip and install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

### 2.2 Windows Setup (PowerShell)
```powershell
# 1. Create and activate venv
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install --upgrade pip
pip install -r requirements.txt
```

---

## 3. Configuration

Argus supports configuration via CLI arguments, environment variables, or a `.env` file. CLI arguments take highest precedence.

```bash
# Copy template configuration
cp .env.example .env

# Edit configuration values
nano .env
```

### Key Configuration Directives:
- `INTERFACE`: Physical or virtual network interface name (e.g. `eth0`, `en0`).
- `GATEWAY_IP`: Local network gateway IP (e.g. `192.168.1.1`).
- `GATEWAY_MACS`: Comma-separated trusted MAC addresses (e.g. `00:11:22:33:44:55`).
- `DB_PATH`: SQLite database path (default `arp_monitor.db`).
- `ARP_FLOOD_THRESHOLD`: Gratuitous ARP count triggering alert (default `15`).
- `ARP_FLOOD_WINDOW_SECONDS`: Sliding window duration (default `10.0`).
- `WEB_HOST`: Dashboard bind host (default `127.0.0.1` loopback).
- `WEB_PORT`: Dashboard HTTP port (default `5000`).

---

## 4. Operational Run Modes

### Mode 1: List Interfaces (Zero Traffic Transmitted)
```bash
python main.py --list-interfaces
```

### Mode 2: Zero-Privilege Offline / Demonstration Mode
```bash
# Runs without packet sniffing privileges using in-memory synthetic events
python main.py --offline --gateway-ip 192.168.1.1 --gateway-macs 00:11:22:33:44:55
```

### Mode 3: Terminal-Only Headless Daemon
```bash
python main.py -i eth0 --no-web --gateway-ip 192.168.1.1 --gateway-macs 00:11:22:33:44:55
```

### Mode 4: Full Live Monitoring (Terminal + Web Dashboard)
```bash
# On Linux (with granted CAP_NET_RAW capability):
python main.py -i eth0 --gateway-ip 192.168.1.1 --gateway-macs 00:11:22:33:44:55

# Web Dashboard: http://127.0.0.1:5000/
```

### Mode 5: Docker Container Deployment
```bash
# Build lightweight container image
docker build -t argus-detector .

# Run with host networking and least-privilege capability
docker run -d --name argus \
  --net=host \
  --cap-add=NET_RAW \
  --cap-add=NET_ADMIN \
  -v $(pwd)/data:/app/data \
  -e GATEWAY_IP=192.168.1.1 \
  -e GATEWAY_MACS=00:11:22:33:44:55 \
  argus-detector
```

---

## 5. Troubleshooting Common Issues

### Issue 1: `PermissionError: [Errno 1] Operation not permitted`
- **Cause:** Raw Layer-2 packet sniffing requires elevated socket capabilities.
- **Remedy (Linux):** Execute `sudo setcap cap_net_raw,cap_net_admin=eip .venv/bin/python3` or launch with `sudo`.
- **Remedy (macOS):** Ensure read access on BPF devices: `sudo chmod o+r /dev/bpf*`.

### Issue 2: No Packets Observed on Live Dashboard
- **Cause:** Switched LAN unicast filtering or incorrect interface selected.
- **Remedy:** Verify the interface using `python main.py --list-interfaces`. If deployed on an ordinary switched port, remember that unicast traffic between other hosts is filtered by the switch; mirror traffic using a SPAN port.

### Issue 3: `sqlite3.OperationalError: database is locked`
- **Cause:** Multiple concurrent writer processes or filesystem lacking POSIX lock support.
- **Remedy:** Ensure only a single Argus daemon runs against the database file. SQLite WAL mode and a 5000ms busy timeout are configured automatically.

---

## 6. Production Readiness Checklist

- [x] Static AST passivity guard passes (zero packet injection calls).
- [x] SQLite schema auto-initialization and WAL mode verified.
- [x] Web dashboard bound strictly to `127.0.0.1` loopback by default.
- [x] Bounded queue drop metrics and memory limits verified under stress.
- [x] Graceful shutdown tested on SIGINT with zero SQLite lock corruption.
