"""Configuration management and validation for Argus."""

import ipaddress
import os
import re
from dataclasses import dataclass, field
from typing import List, Optional, Set

MAC_REGEX = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def normalize_mac(mac: str) -> str:
    """Normalize MAC address string to lowercase with colon separators."""
    if not mac:
        return ""
    cleaned = mac.strip().lower().replace("-", ":")
    if MAC_REGEX.match(cleaned):
        return cleaned
    raise ValueError(f"Invalid MAC address format: {mac}")


def validate_ipv4(ip: str) -> str:
    """Validate that string is a valid IPv4 address."""
    if not ip:
        raise ValueError("IP address cannot be empty")
    obj = ipaddress.ip_address(ip.strip())
    if obj.version != 4:
        raise ValueError(f"Expected IPv4 address, got IPv6: {ip}")
    return str(obj)


@dataclass
class Config:
    """Runtime configuration container for Argus."""

    interface: Optional[str] = None
    gateway_ip: Optional[str] = None
    gateway_macs: Set[str] = field(default_factory=set)
    db_path: str = "arp_monitor.db"

    # Detection parameters
    flood_threshold: int = 15
    flood_window_seconds: float = 10.0
    conflict_window_seconds: float = 30.0
    stale_binding_ttl_seconds: float = 86400.0  # 24 hours
    alert_cooldown_seconds: float = 10.0

    # Engine & Concurrency
    event_queue_size: int = 2000

    # Retention limits
    history_retention_days: int = 30
    max_log_rows: int = 50000

    # Web Dashboard
    web_enabled: bool = True
    web_host: str = "127.0.0.1"
    web_port: int = 5000

    # Execution modes
    offline_mode: bool = False
    pcap_file: Optional[str] = None

    def validate(self) -> List[str]:
        """Validate configuration values and return a list of error messages."""
        errors = []

        if self.gateway_ip:
            try:
                validate_ipv4(self.gateway_ip)
            except ValueError as e:
                errors.append(f"Invalid GATEWAY_IP: {e}")

        for mac in self.gateway_macs:
            try:
                normalize_mac(mac)
            except ValueError as e:
                errors.append(f"Invalid GATEWAY_MAC ({mac}): {e}")

        if self.flood_threshold <= 0:
            errors.append("ARP_FLOOD_THRESHOLD must be greater than 0")

        if self.flood_window_seconds <= 0:
            errors.append("ARP_FLOOD_WINDOW_SECONDS must be greater than 0")

        if self.conflict_window_seconds < 0:
            errors.append("CONFLICT_WINDOW_SECONDS cannot be negative")

        if self.alert_cooldown_seconds < 0:
            errors.append("ALERT_COOLDOWN_SECONDS cannot be negative")

        if self.event_queue_size <= 0:
            errors.append("EVENT_QUEUE_SIZE must be greater than 0")

        if not (1 <= self.web_port <= 65535):
            errors.append(f"WEB_PORT must be between 1 and 65535, got {self.web_port}")

        return errors

    @classmethod
    def from_env(cls) -> "Config":
        """Load configuration from environment variables with safe defaults."""
        gw_ip = os.getenv("GATEWAY_IP")
        if gw_ip:
            gw_ip = gw_ip.strip()

        gw_macs_raw = os.getenv("GATEWAY_MACS", "")
        gw_macs = set()
        if gw_macs_raw:
            for item in gw_macs_raw.split(","):
                item = item.strip()
                if item:
                    try:
                        gw_macs.add(normalize_mac(item))
                    except ValueError:
                        gw_macs.add(item.lower())

        return cls(
            interface=os.getenv("INTERFACE") or None,
            gateway_ip=gw_ip or None,
            gateway_macs=gw_macs,
            db_path=os.getenv("DB_PATH", "arp_monitor.db"),
            flood_threshold=int(os.getenv("ARP_FLOOD_THRESHOLD", "15")),
            flood_window_seconds=float(os.getenv("ARP_FLOOD_WINDOW_SECONDS", "10")),
            conflict_window_seconds=float(os.getenv("CONFLICT_WINDOW_SECONDS", "30")),
            stale_binding_ttl_seconds=float(os.getenv("STALE_BINDING_TTL_SECONDS", "86400")),
            alert_cooldown_seconds=float(os.getenv("ALERT_COOLDOWN_SECONDS", "10")),
            event_queue_size=int(os.getenv("EVENT_QUEUE_SIZE", "2000")),
            history_retention_days=int(os.getenv("HISTORY_RETENTION_DAYS", "30")),
            max_log_rows=int(os.getenv("MAX_LOG_ROWS", "50000")),
            web_enabled=os.getenv("WEB_ENABLED", "true").lower() in ("true", "1", "yes"),
            web_host=os.getenv("WEB_HOST", "127.0.0.1"),
            web_port=int(os.getenv("WEB_PORT", "5000")),
        )
