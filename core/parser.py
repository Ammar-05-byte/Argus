"""Safe ARP packet parsing and validation."""

import ipaddress
import logging
import time
from typing import Any, Optional

from core.config import MAC_REGEX, normalize_mac
from core.models import ARPEvent

logger = logging.getLogger(__name__)


def is_valid_ipv4(ip_str: str) -> bool:
    """Check if string is a valid IPv4 address."""
    if not ip_str or not isinstance(ip_str, str):
        return False
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        return addr.version == 4
    except ValueError:
        return False


def is_valid_mac(mac_str: str) -> bool:
    """Check if string is a valid 6-octet MAC address."""
    if not mac_str or not isinstance(mac_str, str):
        return False
    cleaned = mac_str.strip().lower().replace("-", ":")
    return bool(MAC_REGEX.match(cleaned))


def is_gratuitous_arp(op: int, psrc: str, pdst: str, hwsrc: str, hwdst: str) -> bool:
    """Determine if ARP packet exhibits Gratuitous ARP characteristics.

    RFC 5227 & RFC 826 Gratuitous ARP criteria:
    1. psrc == pdst (ARP announcement or gratuitous reply)
    2. ARP Reply (op == 2) sent unsolicited (often broadcast hwdst or psrc == pdst)
    3. ARP Request (op == 1) where psrc == pdst
    """
    if psrc == pdst:
        return True

    # Broadcast or zero target MAC on an ARP reply often indicates gratuitous broadcast
    hwdst_norm = hwdst.lower().replace("-", ":") if hwdst else ""
    if op == 2 and hwdst_norm in ("ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00"):
        return True

    return False


def parse_arp_packet(packet: Any, arrival_time: Optional[float] = None) -> Optional[ARPEvent]:
    """Extract and validate fields from a Scapy packet or synthetic dictionary.

    Returns an immutable ARPEvent if valid, or None if malformed/unsupported.
    """
    if arrival_time is None:
        arrival_time = time.time()

    try:
        # Check if packet has ARP layer (Scapy packet)
        if hasattr(packet, "haslayer") and packet.haslayer("ARP"):
            arp = packet.getlayer("ARP")
            op = int(getattr(arp, "op", 0))
            psrc = str(getattr(arp, "psrc", "")).strip()
            hwsrc = str(getattr(arp, "hwsrc", "")).strip()
            pdst = str(getattr(arp, "pdst", "")).strip()
            hwdst = str(getattr(arp, "hwdst", "")).strip()
            pkt_time = float(getattr(packet, "time", arrival_time))
            pkt_size = len(packet) if hasattr(packet, "__len__") else 0
        elif isinstance(packet, dict):
            # Synthetic event dictionary for offline testing
            op = int(packet.get("op", packet.get("opcode", 0)))
            psrc = str(packet.get("psrc", packet.get("src_ip", ""))).strip()
            hwsrc = str(packet.get("hwsrc", packet.get("src_mac", ""))).strip()
            pdst = str(packet.get("pdst", packet.get("dst_ip", ""))).strip()
            hwdst = str(packet.get("hwdst", packet.get("dst_mac", ""))).strip()
            pkt_time = float(packet.get("timestamp", packet.get("time", arrival_time)))
            pkt_size = int(packet.get("packet_size", 42))
        else:
            return None

        # Opcode check: ARP Request (1) or ARP Reply (2)
        if op not in (1, 2):
            logger.debug("Discarding ARP packet with non-standard opcode: %s", op)
            return None

        # Validate IP addresses
        if not is_valid_ipv4(psrc):
            logger.debug("Discarding ARP packet with invalid psrc: %s", psrc)
            return None

        # Validate MAC addresses
        if not is_valid_mac(hwsrc):
            logger.debug("Discarding ARP packet with invalid hwsrc: %s", hwsrc)
            return None

        norm_hwsrc = normalize_mac(hwsrc)
        norm_hwdst = normalize_mac(hwdst) if is_valid_mac(hwdst) else (hwdst.lower() if hwdst else "")

        # Target IP check (pdst might be 0.0.0.0 or empty in some probes, but if present must be valid)
        if pdst and not is_valid_ipv4(pdst):
            # Allow empty or valid IPv4
            logger.debug("Invalid pdst format: %s", pdst)
            return None

        gratuitous = is_gratuitous_arp(op, psrc, pdst, norm_hwsrc, norm_hwdst)

        return ARPEvent(
            src_ip=psrc,
            src_mac=norm_hwsrc,
            dst_ip=pdst,
            dst_mac=norm_hwdst,
            opcode=op,
            is_gratuitous=gratuitous,
            timestamp=pkt_time,
            packet_size=pkt_size,
        )

    except Exception as exc:
        logger.debug("Exception parsing ARP frame: %s", exc)
        return None
