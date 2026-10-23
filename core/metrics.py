"""Runtime performance and health metrics tracker for Argus."""

import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from threading import Lock
from typing import Any, Dict


@dataclass
class Metrics:
    """Thread-safe collector for runtime metrics."""

    _lock: Lock = field(default_factory=Lock)
    start_time: float = field(default_factory=time.time)
    packets_captured: int = 0
    packets_parsed: int = 0
    malformed_packets: int = 0
    queue_drops: int = 0
    queue_high_water_mark: int = 0
    current_queue_depth: int = 0
    alerts_by_type: Counter = field(default_factory=Counter)
    alerts_by_severity: Counter = field(default_factory=Counter)
    last_packet_time: float = 0.0

    def inc_captured(self) -> None:
        with self._lock:
            self.packets_captured += 1
            self.last_packet_time = time.time()

    def inc_parsed(self) -> None:
        with self._lock:
            self.packets_parsed += 1

    def inc_malformed(self) -> None:
        with self._lock:
            self.malformed_packets += 1

    def inc_queue_drop(self) -> None:
        with self._lock:
            self.queue_drops += 1

    def update_queue_depth(self, current_depth: int) -> None:
        with self._lock:
            self.current_queue_depth = current_depth
            if current_depth > self.queue_high_water_mark:
                self.queue_high_water_mark = current_depth

    def record_alert(self, alert_type: str, severity: str) -> None:
        with self._lock:
            self.alerts_by_type[alert_type] += 1
            self.alerts_by_severity[severity] += 1

    @property
    def uptime_seconds(self) -> float:
        return time.time() - self.start_time

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "uptime_seconds": round(self.uptime_seconds, 2),
                "start_time_iso": datetime.fromtimestamp(
                    self.start_time, tz=timezone.utc
                ).isoformat(),
                "packets_captured": self.packets_captured,
                "packets_parsed": self.packets_parsed,
                "malformed_packets": self.malformed_packets,
                "queue_drops": self.queue_drops,
                "queue_high_water_mark": self.queue_high_water_mark,
                "current_queue_depth": self.current_queue_depth,
                "alerts_by_type": dict(self.alerts_by_type),
                "alerts_by_severity": dict(self.alerts_by_severity),
                "last_packet_time_iso": (
                    datetime.fromtimestamp(self.last_packet_time, tz=timezone.utc).isoformat()
                    if self.last_packet_time > 0
                    else None
                ),
            }
