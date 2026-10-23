"""Rule-based detection engine for ARP spoofing and MITM anomalies.

Detects:
  - Rule A: IP-MAC Binding Conflicts (competing claims, gateway elevation, stale TTL)
  - Rule B: Gratuitous ARP Floods (sliding window with bounded memory and burst deduplication)
  - Rule C: Duplicate Gateway-IP Claims (trusted gateway MAC verification)
"""

import logging
import time
from collections import OrderedDict, deque
from typing import Callable, Deque, Dict, List, Optional, Tuple

from core.config import Config
from core.database import Database
from core.models import Alert, AlertSeverity, AlertType, ARPEvent, ChangeType

logger = logging.getLogger(__name__)


class ConflictDetector:
    """Rule A: Detects IP-to-MAC binding changes and conflicts."""

    def __init__(
        self,
        database: Database,
        config: Config,
        time_fn: Optional[Callable[[], float]] = None,
    ):
        self.db = database
        self.config = config
        self.time_fn = time_fn or time.time
        # Track recent conflicts to detect rapid flapping / repeated conflicts
        self._recent_conflicts: Dict[str, float] = {}

    def inspect(self, event: ARPEvent) -> Tuple[Optional[Alert], Optional[str]]:
        """Evaluate event against binding state in SQLite.

        Returns (Alert, change_type) where change_type is NEW, UPDATE, or CONFLICT.
        """
        now_dt = event.utc_datetime
        now_ts = event.timestamp

        # Fetch existing binding
        existing = self.db.get_binding(event.src_ip)

        if existing is None:
            # First time seeing this IP: establish baseline
            is_trusted = (
                event.src_ip == self.config.gateway_ip
                and event.src_mac in self.config.gateway_macs
            )
            self.db.upsert_binding(
                ip_address=event.src_ip,
                mac_address=event.src_mac,
                seen_at=now_dt,
                is_trusted=is_trusted,
            )
            self.db.insert_change_record(
                ip_address=event.src_ip,
                old_mac=None,
                new_mac=event.src_mac,
                timestamp=now_dt,
                change_type=ChangeType.NEW.value,
                notes="Initial observation establishes baseline",
            )
            return None, ChangeType.NEW.value

        # Existing binding exists
        if existing.mac_address.lower() == event.src_mac.lower():
            # Normal observation: update last_seen and observation count
            self.db.upsert_binding(
                ip_address=event.src_ip,
                mac_address=event.src_mac,
                seen_at=now_dt,
                is_trusted=existing.is_trusted,
            )
            return None, None

        # Different MAC observed for known IP!
        old_mac = existing.mac_address
        new_mac = event.src_mac
        time_since_last = now_ts - existing.last_seen.timestamp()

        # Check stale binding policy (e.g. DHCP lease expiration after 24h)
        if (
            self.config.stale_binding_ttl_seconds > 0
            and time_since_last > self.config.stale_binding_ttl_seconds
        ):
            # Stale entry: record as normal UPDATE, not an attack
            self.db.upsert_binding(
                ip_address=event.src_ip,
                mac_address=new_mac,
                seen_at=now_dt,
                is_trusted=False,
            )
            self.db.insert_change_record(
                ip_address=event.src_ip,
                old_mac=old_mac,
                new_mac=new_mac,
                timestamp=now_dt,
                change_type=ChangeType.UPDATE.value,
                notes=f"Stale binding updated after {int(time_since_last)}s inactivity (possible DHCP reassignment)",
            )
            return None, ChangeType.UPDATE.value

        # Conflict detected!
        # Check if gateway IP is involved
        is_gw = (
            self.config.gateway_ip is not None
            and event.src_ip == self.config.gateway_ip
        )

        # Check if rapid conflict / flapping within conflict_window_seconds
        last_conflict_time = self._recent_conflicts.get(event.src_ip, 0.0)
        is_flapping = (now_ts - last_conflict_time) <= self.config.conflict_window_seconds
        self._recent_conflicts[event.src_ip] = now_ts

        # Determine severity
        if is_gw:
            severity = AlertSeverity.CRITICAL.value
            desc = (
                f"CRITICAL: Gateway IP {event.src_ip} binding conflict! "
                f"Claimed by {new_mac} (previously {old_mac})."
            )
        elif is_flapping:
            severity = AlertSeverity.HIGH.value
            desc = (
                f"Repeated binding conflict on IP {event.src_ip} within "
                f"{int(self.config.conflict_window_seconds)}s window! "
                f"Claimed by {new_mac} (previously {old_mac})."
            )
        else:
            severity = AlertSeverity.MEDIUM.value
            desc = (
                f"IP-MAC binding conflict observed on {event.src_ip}: "
                f"New claim by {new_mac} differs from known {old_mac}."
            )

        # Record in change_history_log
        self.db.insert_change_record(
            ip_address=event.src_ip,
            old_mac=old_mac,
            new_mac=new_mac,
            timestamp=now_dt,
            change_type=ChangeType.CONFLICT.value,
            notes=desc,
        )

        # Update binding table with latest observed claim
        self.db.upsert_binding(
            ip_address=event.src_ip,
            mac_address=new_mac,
            seen_at=now_dt,
            is_trusted=False,
        )

        evidence = {
            "rule_id": "RULE-A-CONFLICT",
            "ip_address": event.src_ip,
            "previous_mac": old_mac,
            "claimed_mac": new_mac,
            "seconds_since_previous": round(time_since_last, 2),
            "is_gateway": is_gw,
            "is_flapping": is_flapping,
            "opcode": event.opcode,
        }

        alert = Alert(
            id=None,
            alert_type=AlertType.CONFLICT.value,
            severity=severity,
            description=desc,
            timestamp=now_dt,
            ip_address=event.src_ip,
            mac_address=new_mac,
            evidence=evidence,
        )

        saved_alert, _ = self.db.record_alert(
            alert, cooldown_seconds=self.config.alert_cooldown_seconds
        )
        return saved_alert, ChangeType.CONFLICT.value


class FloodDetector:
    """Rule B: Detects Gratuitous ARP floods using a bounded sliding window."""

    def __init__(
        self,
        database: Database,
        config: Config,
        max_tracked_macs: int = 1000,
        time_fn: Optional[Callable[[], float]] = None,
    ):
        self.db = database
        self.config = config
        self.max_tracked_macs = max_tracked_macs
        self.time_fn = time_fn or time.time
        # OrderedDict mapping MAC -> Deque[float] (timestamps of gratuitous ARPs)
        self._history: OrderedDict[str, Deque[float]] = OrderedDict()

    def inspect(self, event: ARPEvent) -> Optional[Alert]:
        """Check if event constitutes a Gratuitous ARP flood."""
        if not event.is_gratuitous:
            return None

        now_ts = event.timestamp
        mac = event.src_mac.lower()
        window = self.config.flood_window_seconds
        threshold = self.config.flood_threshold

        # LRU maintenance for bounded memory
        if mac in self._history:
            self._history.move_to_end(mac)
            timestamps = self._history[mac]
        else:
            if len(self._history) >= self.max_tracked_macs:
                # Evict oldest tracked MAC
                self._history.popitem(last=False)
            timestamps = deque()
            self._history[mac] = timestamps

        # Add current timestamp
        timestamps.append(now_ts)

        # Evict timestamps outside the sliding window
        cutoff = now_ts - window
        while timestamps and timestamps[0] < cutoff:
            timestamps.popleft()

        count = len(timestamps)

        if count >= threshold:
            severity = (
                AlertSeverity.CRITICAL.value
                if count >= (threshold * 3)
                else AlertSeverity.HIGH.value
            )
            desc = (
                f"Gratuitous ARP flood detected from MAC {mac}: "
                f"{count} packets observed in {window}s window (threshold: {threshold})."
            )
            evidence = {
                "rule_id": "RULE-B-FLOOD",
                "source_mac": mac,
                "packet_count": count,
                "threshold": threshold,
                "window_seconds": window,
                "claimed_ip": event.src_ip,
            }

            alert = Alert(
                id=None,
                alert_type=AlertType.FLOOD.value,
                severity=severity,
                description=desc,
                timestamp=event.utc_datetime,
                ip_address=event.src_ip,
                mac_address=mac,
                evidence=evidence,
            )

            saved_alert, _ = self.db.record_alert(
                alert, cooldown_seconds=self.config.alert_cooldown_seconds
            )
            return saved_alert

        return None


class GatewayDetector:
    """Rule C: Detects duplicate or untrusted MAC claims for configured Gateway IP."""

    def __init__(
        self,
        database: Database,
        config: Config,
        time_fn: Optional[Callable[[], float]] = None,
    ):
        self.db = database
        self.config = config
        self.time_fn = time_fn or time.time

    @property
    def is_configured(self) -> bool:
        return bool(self.config.gateway_ip)

    def inspect(self, event: ARPEvent) -> Optional[Alert]:
        """Check if event makes an unauthorized claim on the configured gateway IP."""
        if not self.is_configured:
            return None

        # Only inspect claims where sender IP is the gateway IP
        if event.src_ip != self.config.gateway_ip:
            return None

        src_mac = event.src_mac.lower()
        trusted_macs = {m.lower() for m in self.config.gateway_macs}

        # Case 1: Trusted MAC allowlist is configured, and src_mac is NOT in it
        if trusted_macs:
            if src_mac not in trusted_macs:
                desc = (
                    f"CRITICAL: Unauthorized MAC {src_mac} claiming configured Gateway IP "
                    f"{self.config.gateway_ip}! Expected one of: {list(trusted_macs)}."
                )
                evidence = {
                    "rule_id": "RULE-C-GATEWAY-UNTRUSTED",
                    "gateway_ip": self.config.gateway_ip,
                    "claimed_mac": src_mac,
                    "trusted_macs": list(trusted_macs),
                    "opcode": event.opcode,
                }
                alert = Alert(
                    id=None,
                    alert_type=AlertType.DUPLICATE_GATEWAY.value,
                    severity=AlertSeverity.CRITICAL.value,
                    description=desc,
                    timestamp=event.utc_datetime,
                    ip_address=self.config.gateway_ip,
                    mac_address=src_mac,
                    evidence=evidence,
                )
                saved_alert, _ = self.db.record_alert(
                    alert, cooldown_seconds=self.config.alert_cooldown_seconds
                )
                return saved_alert
            return None

        # Case 2: Gateway IP configured, but trusted MACs list is empty.
        # Check against existing observed binding for the gateway IP
        existing_gw = self.db.get_binding(self.config.gateway_ip)
        if existing_gw and existing_gw.mac_address.lower() != src_mac:
            desc = (
                f"CRITICAL: Multiple MACs claiming Gateway IP {self.config.gateway_ip}! "
                f"New claim by {src_mac}, previously seen as {existing_gw.mac_address}."
            )
            evidence = {
                "rule_id": "RULE-C-GATEWAY-DUPLICATE",
                "gateway_ip": self.config.gateway_ip,
                "claimed_mac": src_mac,
                "previous_mac": existing_gw.mac_address,
                "opcode": event.opcode,
            }
            alert = Alert(
                id=None,
                alert_type=AlertType.DUPLICATE_GATEWAY.value,
                severity=AlertSeverity.CRITICAL.value,
                description=desc,
                timestamp=event.utc_datetime,
                ip_address=self.config.gateway_ip,
                mac_address=src_mac,
                evidence=evidence,
            )
            saved_alert, _ = self.db.record_alert(
                alert, cooldown_seconds=self.config.alert_cooldown_seconds
            )
            return saved_alert

        return None


class RuleEngine:
    """Unified detector coordinating Rules A, B, and C."""

    def __init__(
        self,
        database: Database,
        config: Config,
        time_fn: Optional[Callable[[], float]] = None,
    ):
        self.database = database
        self.config = config
        self.conflict_detector = ConflictDetector(database, config, time_fn)
        self.flood_detector = FloodDetector(database, config, time_fn=time_fn)
        self.gateway_detector = GatewayDetector(database, config, time_fn)

    def process_event(self, event: ARPEvent) -> List[Alert]:
        """Process an incoming ARPEvent through all detection rules.

        Returns list of newly generated or updated Alerts.
        """
        alerts: List[Alert] = []

        # 1. Gateway Rule C (highest priority)
        gw_alert = self.gateway_detector.inspect(event)
        if gw_alert:
            alerts.append(gw_alert)

        # 2. Binding Conflict Rule A
        conflict_alert, _ = self.conflict_detector.inspect(event)
        if conflict_alert:
            # If GatewayDetector already raised an alert for this same event, avoid duplicate alert entry
            if not any(
                a.alert_type == AlertType.DUPLICATE_GATEWAY.value
                and a.mac_address == conflict_alert.mac_address
                for a in alerts
            ):
                alerts.append(conflict_alert)

        # 3. Flood Rule B
        flood_alert = self.flood_detector.inspect(event)
        if flood_alert:
            alerts.append(flood_alert)

        return alerts
