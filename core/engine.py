"""Central orchestration engine for Argus.

Connects the passive sniffer, bounded event queue, worker thread,
rule engine, database persistence, and listener callbacks.
"""

import logging
import queue
import threading
import time
from typing import Callable, List, Optional

from core.config import Config
from core.database import Database
from core.metrics import Metrics
from core.models import Alert, ARPEvent
from core.retention import purge_expired_records
from core.rules import RuleEngine
from core.sniffer import PassiveARPSniffer

logger = logging.getLogger(__name__)


class ArgusEngine:
    """Core processing pipeline coordinating capture, queues, rules, and UI updates."""

    def __init__(self, config: Config, database: Optional[Database] = None):
        self.config = config
        self.database = database or Database(config.db_path)
        self.metrics = Metrics()
        self.rule_engine = RuleEngine(self.database, self.config)

        # Bounded event queue to decouple capture from rule evaluation & disk I/O
        self.event_queue: queue.Queue = queue.Queue(maxsize=self.config.event_queue_size)

        self._stop_event = threading.Event()
        self._worker_thread: Optional[threading.Thread] = None

        # Passive sniffer
        self.sniffer = PassiveARPSniffer(
            interface=self.config.interface,
            event_queue=self.event_queue,
            metrics=self.metrics,
        )

        # Listeners for real-time alert dispatch (e.g. terminal view)
        self.alert_listeners: List[Callable[[Alert], None]] = []
        self.event_listeners: List[Callable[[ARPEvent], None]] = []

        self.is_running = False

    def register_alert_listener(self, callback: Callable[[Alert], None]) -> None:
        """Register a callback for newly raised or updated alerts."""
        self.alert_listeners.append(callback)

    def register_event_listener(self, callback: Callable[[ARPEvent], None]) -> None:
        """Register a callback for processed ARP events."""
        self.event_listeners.append(callback)

    def _worker_loop(self) -> None:
        """Background worker consuming events from the bounded queue."""
        logger.info("Argus worker thread started.")
        last_retention_check = time.time()

        while not self._stop_event.is_set() or not self.event_queue.empty():
            try:
                event: ARPEvent = self.event_queue.get(timeout=0.2)
            except queue.Empty:
                continue

            try:
                # Update current queue depth metric
                self.metrics.update_queue_depth(self.event_queue.qsize())

                # Run through detection rules
                alerts = self.rule_engine.process_event(event)

                for alert in alerts:
                    self.metrics.record_alert(alert.alert_type, alert.severity)
                    for listener in self.alert_listeners:
                        try:
                            listener(alert)
                        except Exception as cb_err:
                            logger.error("Error in alert listener: %s", cb_err)

                for listener in self.event_listeners:
                    try:
                        listener(event)
                    except Exception as ev_err:
                        logger.error("Error in event listener: %s", ev_err)

            except Exception as exc:
                logger.error("Exception during event processing: %s", exc)
            finally:
                self.event_queue.task_done()

            # Periodic retention check every hour
            now = time.time()
            if now - last_retention_check > 3600:
                last_retention_check = now
                try:
                    purge_expired_records(
                        self.database,
                        retention_days=self.config.history_retention_days,
                        max_log_rows=self.config.max_log_rows,
                    )
                except Exception as ret_err:
                    logger.error("Retention purge error: %s", ret_err)

        logger.info("Argus worker thread exited.")

    def feed_event(self, event: ARPEvent) -> bool:
        """Feed an event directly into the pipeline (used in offline / test mode)."""
        self.metrics.inc_captured()
        self.metrics.inc_parsed()
        try:
            self.event_queue.put(event, timeout=1.0)
            self.metrics.update_queue_depth(self.event_queue.qsize())
            return True
        except queue.Full:
            self.metrics.inc_queue_drop()
            logger.warning("Event queue full; dropped synthetic event.")
            return False

    def start(self) -> None:
        """Start the engine worker thread and sniffer (if not offline mode)."""
        if self.is_running:
            return

        self._stop_event.clear()
        self.is_running = True

        # Start worker thread
        self._worker_thread = threading.Thread(
            target=self._worker_loop, name="ArgusWorkerThread", daemon=True
        )
        self._worker_thread.start()

        # Start live passive sniffer if not in offline mode
        if not self.config.offline_mode:
            self.sniffer.start()

    def stop(self, timeout: float = 3.0) -> None:
        """Gracefully stop sniffer, drain queue, and stop worker thread."""
        if not self.is_running:
            return

        logger.info("Stopping Argus engine...")
        # 1. Stop sniffer first
        self.sniffer.stop()

        # 2. Signal worker to stop once queue is empty
        self._stop_event.set()

        # 3. Wait for worker thread to drain and exit
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=timeout)

        # 4. Final retention cleanup
        try:
            purge_expired_records(
                self.database,
                retention_days=self.config.history_retention_days,
                max_log_rows=self.config.max_log_rows,
            )
        except Exception as e:
            logger.debug("Final retention cleanup exception: %s", e)

        self.is_running = False
        logger.info("Argus engine stopped cleanly.")
