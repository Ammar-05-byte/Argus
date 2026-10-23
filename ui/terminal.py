
"""Terminal live view for Argus.

Provides clean console output with ANSI color support, startup summary,
real-time alert streaming, health metrics, and shutdown reporting.
"""

import sys
from typing import Any, Optional

from core.config import Config
from core.metrics import Metrics
from core.models import Alert, AlertSeverity


class TerminalUI:
    """Terminal view for monitoring ARP activity and security alerts."""

    def __init__(self, config: Config, metrics: Metrics):
        self.config = config
        self.metrics = metrics
        self._is_tty = sys.stdout.isatty()
        self._alert_count = 0

    def _color(self, text: str, color_code: str) -> str:
        if not self._is_tty:
            return text
        return f"\033[{color_code}m{text}\033[0m"

    def banner(self) -> None:
        """Display startup banner and active configuration."""
        header = """
    ======================================================================
      ARGUS -- Passive ARP Spoofing & MITM Detector
      Authors: Rameshwar Ramanan, Mohammad Ammar Abdullah, Siddhesh Srinivasan
      Guide:   Dr. Aaseegha M D
    ======================================================================
        """
        print(self._color(header, "1;36"))  # Bold Cyan
        print(self._color("[*] Operational Mode: PURELY PASSIVE (Zero Packet Injection)", "1;32"))
        print(f"[*] Monitored Interface : {self.config.interface or 'Default OS Interface'}")
        print(f"[*] SQLite Database     : {self.config.db_path}")

        if self.config.gateway_ip:
            trusted_str = (
                ", ".join(self.config.gateway_macs)
                if self.config.gateway_macs
                else "None (Auto-learning baseline)"
            )
            print(f"[*] Gateway Target      : {self.config.gateway_ip} (Trusted: {trusted_str})")
        else:
            print("[*] Gateway Target      : Not configured (Duplicate-gateway detector disabled)")

        print(
            f"[*] Flood Rule Settings : Threshold={self.config.flood_threshold} pkts / "
            f"{self.config.flood_window_seconds}s window"
        )
        print(
            f"[*] Conflict Rule TTL   : Stale TTL={self.config.stale_binding_ttl_seconds}s, "
            f"Flap Window={self.config.conflict_window_seconds}s"
        )
        if self.config.web_enabled:
            print(
                f"[*] Web Dashboard       : http://{self.config.web_host}:{self.config.web_port}/"
            )
        print("----------------------------------------------------------------------")
        print(self._color("[*] Monitoring LAN passively. No anomalies detected.", "32"))
        print("----------------------------------------------------------------------\n")
        sys.stdout.flush()

    def print_alert(self, alert: Alert) -> None:
        """Render a formatted alert row in the terminal."""
        self._alert_count += 1
        ts_str = alert.timestamp.strftime("%Y-%m-%d %H:%M:%S")

        if alert.severity == AlertSeverity.CRITICAL.value:
            sev_tag = self._color("[CRITICAL]", "1;31")  # Bold Red
        elif alert.severity == AlertSeverity.HIGH.value:
            sev_tag = self._color("[ HIGH   ]", "1;33")  # Bold Yellow
        elif alert.severity == AlertSeverity.MEDIUM.value:
            sev_tag = self._color("[ MEDIUM ]", "33")  # Yellow
        else:
            sev_tag = self._color("[  LOW   ]", "36")  # Cyan

        count_info = f" (x{alert.occurrence_count})" if alert.occurrence_count > 1 else ""
        print(f"{ts_str} {sev_tag} {self._color(alert.alert_type, '1')}: {alert.description}{count_info}")
        sys.stdout.flush()

    def print_shutdown_summary(
        self,
        error_msg: Optional[str] = None,
        database: Optional[Any] = None,
    ) -> None:
        """Render clean shutdown summary incorporating runtime metrics and database state."""
        db_stats = database.get_stats() if database else {}
        total_bindings = db_stats.get("total_bindings", 0)
        total_history = db_stats.get("total_history_events", 0)
        total_db_alerts = db_stats.get("total_alerts", 0)

        # Reflect either live captured packets or persisted database events
        captured = self.metrics.packets_captured
        parsed = self.metrics.packets_parsed
        if captured == 0 and total_history > 0:
            captured = total_history
            parsed = total_history

        alerts_count = max(self._alert_count, total_db_alerts)

        print("\n----------------------------------------------------------------------")
        print(self._color("[*] Argus Shutdown Summary:", "1;36"))
        print(f"    - Total packets captured : {captured}")
        print(f"    - Total packets parsed   : {parsed}")
        print(f"    - Malformed/discarded    : {self.metrics.malformed_packets}")
        print(f"    - Queue dropped events   : {self.metrics.queue_drops}")
        if total_bindings > 0 or total_history > 0:
            print(f"    - Total observed bindings: {total_bindings}")
            print(f"    - Binding change history : {total_history}")
        print(f"    - Total alerts raised    : {alerts_count}")
        print(f"    - Total uptime (seconds) : {round(self.metrics.uptime_seconds, 1)}")
        if error_msg:
            print(self._color(f"    - Capture notice         : {error_msg}", "1;31"))
        print("----------------------------------------------------------------------")
        print("[*] Database safely synced and closed. Goodbye.\n")
        sys.stdout.flush()
