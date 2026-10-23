"""Typed data models and domain entities for Argus."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


class AlertType(str, Enum):
    CONFLICT = "CONFLICT"
    FLOOD = "FLOOD"
    DUPLICATE_GATEWAY = "DUPLICATE_GATEWAY"


class AlertSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ChangeType(str, Enum):
    NEW = "NEW"
    UPDATE = "UPDATE"
    CONFLICT = "CONFLICT"


@dataclass(frozen=True)
class ARPEvent:
    """Immutable parsed ARP packet event passed from sniffer to rule engine."""

    src_ip: str
    src_mac: str
    dst_ip: str
    dst_mac: str
    opcode: int  # 1 = who-has (request), 2 = is-at (reply)
    is_gratuitous: bool
    timestamp: float  # epoch seconds (UTC)
    packet_size: int = 0

    @property
    def utc_datetime(self) -> datetime:
        return datetime.fromtimestamp(self.timestamp, tz=timezone.utc)


@dataclass
class Binding:
    """Observed IP-to-MAC mapping."""

    ip_address: str
    mac_address: str
    last_seen: datetime
    first_seen: datetime
    observation_count: int = 1
    is_trusted: bool = False
    updated_at: Optional[datetime] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "last_seen": self.last_seen.isoformat(),
            "first_seen": self.first_seen.isoformat(),
            "observation_count": self.observation_count,
            "is_trusted": self.is_trusted,
            "updated_at": (self.updated_at or self.last_seen).isoformat(),
        }


@dataclass
class ChangeRecord:
    """Audit log entry for an IP-to-MAC binding state transition."""

    id: Optional[int]
    ip_address: str
    old_mac_address: Optional[str]
    new_mac_address: str
    timestamp: datetime
    change_type: str  # NEW, UPDATE, CONFLICT
    notes: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "old_mac_address": self.old_mac_address,
            "new_mac_address": self.new_mac_address,
            "timestamp": self.timestamp.isoformat(),
            "change_type": self.change_type,
            "notes": self.notes,
        }


@dataclass
class Alert:
    """Security alert raised by the rule detection engine."""

    id: Optional[int]
    alert_type: str  # CONFLICT, FLOOD, DUPLICATE_GATEWAY
    severity: str  # LOW, MEDIUM, HIGH, CRITICAL
    description: str
    timestamp: datetime
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    evidence: Dict[str, Any] = field(default_factory=dict)
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None
    occurrence_count: int = 1
    status: str = "ACTIVE"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "alert_type": self.alert_type,
            "severity": self.severity,
            "description": self.description,
            "timestamp": self.timestamp.isoformat(),
            "ip_address": self.ip_address,
            "mac_address": self.mac_address,
            "evidence": self.evidence,
            "first_seen": (self.first_seen or self.timestamp).isoformat(),
            "last_seen": (self.last_seen or self.timestamp).isoformat(),
            "occurrence_count": self.occurrence_count,
            "status": self.status,
        }
