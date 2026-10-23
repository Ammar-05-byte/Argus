"""Shared pytest fixtures for Argus test suite."""

import os
import tempfile
import time
from typing import Generator

import pytest

from core.config import Config
from core.database import Database
from core.models import ARPEvent


@pytest.fixture
def temp_db_path() -> Generator[str, None, None]:
    """Provide a temporary database file path and clean up after test."""
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    yield path
    for ext in ("", "-wal", "-shm"):
        f = path + ext
        if os.path.exists(f):
            try:
                os.remove(f)
            except OSError:
                pass


@pytest.fixture
def test_db(temp_db_path: str) -> Database:
    """Create a temporary initialized Database instance."""
    return Database(db_path=temp_db_path)


@pytest.fixture
def test_config(temp_db_path: str) -> Config:
    """Provide a test Config with conservative defaults."""
    return Config(
        interface="lo0",
        gateway_ip="192.168.1.1",
        gateway_macs={"00:11:22:33:44:55"},
        db_path=temp_db_path,
        flood_threshold=5,  # lower threshold for fast testing
        flood_window_seconds=10.0,
        conflict_window_seconds=10.0,
        stale_binding_ttl_seconds=3600.0,
        alert_cooldown_seconds=5.0,
        event_queue_size=100,
        history_retention_days=7,
        web_enabled=False,
        offline_mode=True,
    )


@pytest.fixture
def make_event():
    """Factory fixture for creating ARPEvents."""
    def _make(
        src_ip: str = "192.168.1.100",
        src_mac: str = "aa:bb:cc:dd:ee:01",
        dst_ip: str = "192.168.1.1",
        dst_mac: str = "00:11:22:33:44:55",
        opcode: int = 1,
        is_gratuitous: bool = False,
        timestamp: float = None,
    ) -> ARPEvent:
        return ARPEvent(
            src_ip=src_ip,
            src_mac=src_mac,
            dst_ip=dst_ip,
            dst_mac=dst_mac,
            opcode=opcode,
            is_gratuitous=is_gratuitous,
            timestamp=timestamp if timestamp is not None else time.time(),
            packet_size=42,
        )
    return _make
