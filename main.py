#!/usr/bin/env python3
"""Argus: Passive ARP Spoofing & MITM Detector

Main entry point providing CLI argument parsing, configuration validation,
signal handling, engine orchestration, terminal interface, and local web dashboard.
"""

import argparse
import logging
import os
import signal
import sys
import threading
import time

from core.config import Config, normalize_mac
from core.database import Database
from core.engine import ArgusEngine
from core.sniffer import list_network_interfaces
from ui.terminal import TerminalUI
from ui.web import create_app

__version__ = "1.0.0"

# Setup basic logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stderr)],
)
logger = logging.getLogger("argus")
# Silence werkzeug HTTP access logging to prevent terminal flooding from dashboard polling
logging.getLogger("werkzeug").setLevel(logging.WARNING)


def parse_arguments() -> argparse.Namespace:
    """Parse command-line arguments."""
    parser = argparse.ArgumentParser(
        prog="argus",
        description="Argus: Real-Time Passive ARP Spoofing & MITM Anomaly Detector",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    parser.add_argument(
        "--interface", "-i",
        type=str,
        default=os.getenv("INTERFACE"),
        help="Network interface to monitor passively (e.g. eth0, en0)",
    )
    parser.add_argument(
        "--gateway-ip",
        type=str,
        default=os.getenv("GATEWAY_IP"),
        help="Configured IPv4 address of the default LAN gateway",
    )
    parser.add_argument(
        "--gateway-macs",
        type=str,
        default=os.getenv("GATEWAY_MACS"),
        help="Comma-separated trusted MAC addresses for the gateway",
    )
    parser.add_argument(
        "--db-path",
        type=str,
        default=os.getenv("DB_PATH", "arp_monitor.db"),
        help="Path to SQLite database file",
    )
    parser.add_argument(
        "--flood-threshold",
        type=int,
        default=int(os.getenv("ARP_FLOOD_THRESHOLD", "15")),
        help="Gratuitous ARP count threshold to trigger flood alert",
    )
    parser.add_argument(
        "--flood-window",
        type=float,
        default=float(os.getenv("ARP_FLOOD_WINDOW_SECONDS", "10.0")),
        help="Sliding window duration in seconds for flood detection",
    )
    parser.add_argument(
        "--conflict-window",
        type=float,
        default=float(os.getenv("CONFLICT_WINDOW_SECONDS", "30.0")),
        help="Window in seconds for repeated-conflict flap detection",
    )
    parser.add_argument(
        "--stale-binding-ttl",
        type=float,
        default=float(os.getenv("STALE_BINDING_TTL_SECONDS", "86400.0")),
        help="TTL in seconds before an inactive IP binding is considered stale (DHCP reassignment)",
    )
    parser.add_argument(
        "--alert-cooldown",
        type=float,
        default=float(os.getenv("ALERT_COOLDOWN_SECONDS", "10.0")),
        help="Cooldown window in seconds for deduplicating repeated alerts",
    )
    parser.add_argument(
        "--queue-size",
        type=int,
        default=int(os.getenv("EVENT_QUEUE_SIZE", "2000")),
        help="Maximum capacity of bounded event processing queue",
    )
    parser.add_argument(
        "--history-retention",
        type=int,
        default=int(os.getenv("HISTORY_RETENTION_DAYS", "30")),
        help="Audit log retention period in days",
    )
    parser.add_argument(
        "--web",
        dest="web_enabled",
        action="store_true",
        default=os.getenv("WEB_ENABLED", "true").lower() in ("true", "1", "yes"),
        help="Start the local Flask web dashboard and REST API",
    )
    parser.add_argument(
        "--no-web",
        dest="web_enabled",
        action="store_false",
        help="Disable the local web dashboard (terminal-only mode)",
    )
    parser.add_argument(
        "--host",
        type=str,
        default=os.getenv("WEB_HOST", "127.0.0.1"),
        help="Host address to bind the web dashboard (default 127.0.0.1 loopback)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.getenv("WEB_PORT", "5000")),
        help="Port for the local web dashboard",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Run in offline mode without attempting live packet capture",
    )
    parser.add_argument(
        "--list-interfaces",
        action="store_true",
        help="List available network interfaces and exit immediately",
    )
    parser.add_argument(
        "--version", "-v",
        action="version",
        version=f"Argus {__version__}",
    )

    return parser.parse_args()


def build_config(args: argparse.Namespace) -> Config:
    """Build and validate Config object from parsed CLI arguments."""
    gw_macs = set()
    if args.gateway_macs:
        for item in args.gateway_macs.split(","):
            item = item.strip()
            if item:
                try:
                    gw_macs.add(normalize_mac(item))
                except ValueError:
                    gw_macs.add(item.lower())

    config = Config(
        interface=args.interface,
        gateway_ip=args.gateway_ip,
        gateway_macs=gw_macs,
        db_path=args.db_path,
        flood_threshold=args.flood_threshold,
        flood_window_seconds=args.flood_window,
        conflict_window_seconds=args.conflict_window,
        stale_binding_ttl_seconds=args.stale_binding_ttl,
        alert_cooldown_seconds=args.alert_cooldown,
        event_queue_size=args.queue_size,
        history_retention_days=args.history_retention,
        web_enabled=args.web_enabled,
        web_host=args.host,
        web_port=args.port,
        offline_mode=args.offline,
    )

    validation_errors = config.validate()
    if validation_errors:
        print("[!] Configuration Validation Errors:", file=sys.stderr)
        for err in validation_errors:
            print(f"    - {err}", file=sys.stderr)
        sys.exit(1)

    return config


def main() -> None:
    """Main CLI execution flow."""
    args = parse_arguments()

    if args.list_interfaces:
        print("[*] Enumerating network interfaces (Passive, zero traffic transmitted):")
        ifaces = list_network_interfaces()
        if ifaces:
            for iface in ifaces:
                print(f"    - {iface}")
        else:
            print("    (No interfaces reported by Scapy)")
        sys.exit(0)

    config = build_config(args)
    database = Database(config.db_path)
    engine = ArgusEngine(config=config, database=database)
    terminal_ui = TerminalUI(config=config, metrics=engine.metrics)

    # Register terminal alert listener
    engine.register_alert_listener(terminal_ui.print_alert)

    # Display startup banner
    terminal_ui.banner()

    # Graceful shutdown handler
    stop_event = threading.Event()

    def signal_handler(sig, frame):
        logger.info("Shutdown signal received (signal %s)...", sig)
        stop_event.set()

    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)

    # Start Flask dashboard if enabled
    server_thread = None
    if config.web_enabled:
        app = create_app(engine)
        from werkzeug.serving import make_server

        try:
            server = make_server(config.web_host, config.web_port, app, threaded=True)
            server_thread = threading.Thread(
                target=server.serve_forever, name="ArgusWebServerThread", daemon=True
            )
            server_thread.start()
            logger.info("Web dashboard active at http://%s:%d/", config.web_host, config.web_port)
        except Exception as ws_err:
            logger.error("Failed to start web dashboard on %s:%d: %s", config.web_host, config.web_port, ws_err)

    # Start engine pipeline and sniffer
    engine.start()

    # Start offline simulated background traffic if in offline mode
    if config.offline_mode:
        from core.models import ARPEvent
        from scripts.generate_test_events import create_normal_baseline_events

        def _run_offline_traffic():
            logger.info("Running in OFFLINE mode: generating initial baseline ARP traffic...")
            t_curr = time.time()
            initial_events = create_normal_baseline_events(count=8, start_time=t_curr)
            for ev in initial_events:
                if stop_event.is_set():
                    break
                engine.feed_event(ev)
                time.sleep(0.05)

            host_idx = 1
            while not stop_event.is_set():
                stop_event.wait(3.0)
                if stop_event.is_set():
                    break
                t_now = time.time()
                host_ip = f"192.168.1.{20 + (host_idx % 15)}"
                host_mac = f"00:50:56:c0:00:{((host_idx % 15) + 1):02x}"
                engine.feed_event(
                    ARPEvent(
                        src_ip=host_ip,
                        src_mac=host_mac,
                        dst_ip=config.gateway_ip or "192.168.1.1",
                        dst_mac="00:00:00:00:00:00",
                        opcode=1,
                        is_gratuitous=False,
                        timestamp=t_now,
                        packet_size=42,
                    )
                )
                host_idx += 1

        sim_thread = threading.Thread(
            target=_run_offline_traffic, name="ArgusOfflineSimThread", daemon=True
        )
        sim_thread.start()

    # Main monitoring loop
    try:
        while not stop_event.is_set():
            time.sleep(0.5)
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop()
        if server_thread:
            try:
                server.shutdown()
            except Exception:
                pass
        terminal_ui.print_shutdown_summary(
            engine.sniffer.error_message, database=engine.database
        )


if __name__ == "__main__":
    main()
