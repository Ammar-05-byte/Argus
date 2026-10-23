"""Passive ARP sniffer using Scapy.

NON-NEGOTIABLE SAFETY GUARANTEE:
This module operates exclusively in passive listening mode.
It never transmits, injects, modifies, or actively probes network packets.
Scapy transmission functions (send, sendp, sr, srp, sr1, srp1) are strictly forbidden.
"""

import logging
import queue
import threading
from typing import Callable, List, Optional

from core.metrics import Metrics
from core.models import ARPEvent
from core.parser import parse_arp_packet

logger = logging.getLogger(__name__)


def list_network_interfaces() -> List[str]:
    """List available network interfaces without sending any network traffic."""
    try:
        from scapy.all import get_if_list

        return get_if_list()
    except Exception as exc:
        logger.error("Failed to list interfaces via Scapy: %s", exc)
        return []


class PassiveARPSniffer:
    """Passive ARP packet sniffer that passes validated events to a bounded queue."""

    def __init__(
        self,
        interface: Optional[str],
        event_queue: queue.Queue,
        metrics: Metrics,
        on_packet_cb: Optional[Callable[[ARPEvent], None]] = None,
    ):
        self.interface = interface
        self.event_queue = event_queue
        self.metrics = metrics
        self.on_packet_cb = on_packet_cb
        self._stop_event = threading.Event()
        self._sniff_thread: Optional[threading.Thread] = None
        self.error_message: Optional[str] = None
        self.is_running = False

    def _packet_callback(self, packet) -> None:
        """Lightweight capture callback executed by Scapy for each captured frame."""
        self.metrics.inc_captured()

        event = parse_arp_packet(packet)
        if event is None:
            self.metrics.inc_malformed()
            return

        self.metrics.inc_parsed()

        # Non-blocking enqueue to avoid stalling the capture loop
        try:
            self.event_queue.put_nowait(event)
            self.metrics.update_queue_depth(self.event_queue.qsize())
        except queue.Full:
            self.metrics.inc_queue_drop()
            logger.warning("Event queue full (%d items); dropping ARP event", self.event_queue.maxsize)

        if self.on_packet_cb:
            try:
                self.on_packet_cb(event)
            except Exception as e:
                logger.debug("Error in on_packet_cb: %s", e)

    def _should_stop(self, packet) -> bool:
        """Stop filter evaluated by Scapy."""
        return self._stop_event.is_set()

    def start(self) -> None:
        """Start the passive packet sniffer in a background thread."""
        if self.is_running:
            return

        self._stop_event.clear()
        self.error_message = None
        self.is_running = True

        def _run_sniff():
            try:
                from scapy.all import sniff

                logger.info(
                    "Starting passive ARP sniffer on interface: %s (filter='arp', store=False)",
                    self.interface or "default",
                )

                # Strictly passive capture: store=False prevents packet buildup in memory
                kwargs = {
                    "filter": "arp",
                    "store": False,
                    "prn": self._packet_callback,
                    "stop_filter": self._should_stop,
                }
                if self.interface:
                    kwargs["iface"] = self.interface

                sniff(**kwargs)
            except PermissionError as pe:
                self.error_message = (
                    f"Insufficient privileges for raw packet capture: {pe}. "
                    "On Linux grant CAP_NET_RAW or run with appropriate permissions. "
                    "On macOS ensure BPF device access."
                )
                logger.error(self.error_message)
            except OSError as oe:
                self.error_message = (
                    f"Network capture error on interface '{self.interface}': {oe}. "
                    "Verify the interface name using --list-interfaces."
                )
                logger.error(self.error_message)
            except Exception as exc:
                self.error_message = f"Unexpected error during packet capture: {exc}"
                logger.error(self.error_message)
            finally:
                self.is_running = False
                logger.info("Passive ARP sniffer thread stopped.")

        self._sniff_thread = threading.Thread(
            target=_run_sniff, name="ARPSnifferThread", daemon=True
        )
        self._sniff_thread.start()

    def stop(self) -> None:
        """Signal the sniffer thread to stop and wait for completion."""
        self._stop_event.set()
        if self._sniff_thread and self._sniff_thread.is_alive():
            self._sniff_thread.join(timeout=2.0)
        self.is_running = False
