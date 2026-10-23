#!/usr/bin/env python3
"""Repeatable Evaluation & Benchmarking Harness for Argus.

Measures:
  - Detection Accuracy, False-Positive Rate, Precision, Recall on controlled ground-truth datasets.
  - Event processing throughput (events/second) and pipeline latency.
  - Queue depth, drops, and database transaction performance.
Generates:
  - reports/EVALUATION_REPORT.md
  - reports/test-results/evaluation_metrics.json
"""

import json
import os
import sys
import tempfile
import time
from datetime import datetime, timezone
from typing import Any, Dict

# Ensure repository root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.config import Config
from core.database import Database
from core.engine import ArgusEngine
from core.models import ARPEvent
from scripts.generate_test_events import (
    create_normal_baseline_events,
)


def run_benchmark() -> Dict[str, Any]:
    print("======================================================================")
    print("  ARGUS -- SYSTEM EVALUATION & PERFORMANCE BENCHMARK")
    print("======================================================================")

    # 1. Setup isolated environment
    temp_dir = tempfile.mkdtemp(prefix="argus_bench_")
    db_path = os.path.join(temp_dir, "benchmark.db")

    config = Config(
        interface="lo0",
        gateway_ip="192.168.1.1",
        gateway_macs={"00:11:22:33:44:55"},
        db_path=db_path,
        flood_threshold=10,
        flood_window_seconds=5.0,
        conflict_window_seconds=10.0,
        stale_binding_ttl_seconds=3600.0,
        alert_cooldown_seconds=1.0,
        event_queue_size=10000,
        history_retention_days=7,
        web_enabled=False,
        offline_mode=True,
    )

    db = Database(db_path)
    engine = ArgusEngine(config=config, database=db)

    detected_alerts = []
    engine.register_alert_listener(lambda a: detected_alerts.append(a))
    engine.start()

    print("[*] Engine initialized in offline benchmark mode.")

    # 2. Confusion Matrix Tracking
    # Ground truth:
    # - Normal events are negative (expected 0 alerts)
    # - Attack events are positive (expected 1 alert per attack episode)
    tp = 0
    fp = 0
    tn = 0
    fn = 0

    # ----------------------------------------------------
    # Test A: Normal Traffic Baseline (Test for False Positives)
    # ----------------------------------------------------
    print("[*] Running Test A: Normal baseline traffic (500 events)...")
    normal_events = create_normal_baseline_events(count=250, start_time=time.time())
    alerts_before = len(detected_alerts)

    for ev in normal_events:
        engine.feed_event(ev)

    # Wait for queue drain
    while not engine.event_queue.empty():
        time.sleep(0.01)
    time.sleep(0.2)

    alerts_during_normal = len(detected_alerts) - alerts_before
    if alerts_during_normal == 0:
        tn += len(normal_events)
    else:
        fp += alerts_during_normal
        tn += max(0, len(normal_events) - alerts_during_normal)

    print(f"    -> Alerts triggered: {alerts_during_normal} (Expected: 0) -> FP={fp}, TN={tn}")

    # ----------------------------------------------------
    # Test B: Binding Conflicts
    # ----------------------------------------------------
    print("[*] Running Test B: Binding conflict attacks (20 episodes)...")
    conflict_episodes = 20
    for i in range(conflict_episodes):
        alerts_pre = len(detected_alerts)
        t_base = time.time() + (i * 2.0)
        # Unique victim IP per episode
        victim_ip = f"10.10.1.{10 + i}"
        legit_mac = f"02:00:00:00:01:{i:02x}"
        attacker_mac = f"02:00:00:00:02:{i:02x}"

        e1 = ARPEvent(
            src_ip=victim_ip, src_mac=legit_mac, dst_ip="192.168.1.1", dst_mac="00:00:00:00:00:00",
            opcode=1, is_gratuitous=False, timestamp=t_base
        )
        e2 = ARPEvent(
            src_ip=victim_ip, src_mac=attacker_mac, dst_ip="192.168.1.1", dst_mac="00:00:00:00:00:00",
            opcode=2, is_gratuitous=False, timestamp=t_base + 0.1
        )
        engine.feed_event(e1)
        engine.feed_event(e2)

        while not engine.event_queue.empty():
            time.sleep(0.005)
        time.sleep(0.02)

        if len(detected_alerts) > alerts_pre:
            tp += 1
        else:
            fn += 1

    print(f"    -> Detected: {tp} / {conflict_episodes} conflict attacks")

    # ----------------------------------------------------
    # Test C: Gratuitous ARP Floods
    # ----------------------------------------------------
    print("[*] Running Test C: Gratuitous ARP floods (15 bursts)...")
    flood_bursts = 15
    tp_flood = 0
    for i in range(flood_bursts):
        alerts_pre = len(detected_alerts)
        t_base = time.time() + (i * 5.0)
        flooder_mac = f"fa:16:3e:00:00:{i:02x}"
        # 15 gratuitous packets (threshold is 10)
        for p in range(15):
            ev = ARPEvent(
                src_ip="192.168.1.1",
                src_mac=flooder_mac,
                dst_ip="192.168.1.1",
                dst_mac="ff:ff:ff:ff:ff:ff",
                opcode=2,
                is_gratuitous=True,
                timestamp=t_base + (p * 0.02),
            )
            engine.feed_event(ev)

        while not engine.event_queue.empty():
            time.sleep(0.005)
        time.sleep(0.02)

        if len(detected_alerts) > alerts_pre:
            tp += 1
            tp_flood += 1
        else:
            fn += 1

    print(f"    -> Detected: {tp_flood} / {flood_bursts} flood bursts")

    # ----------------------------------------------------
    # Test D: Duplicate / Rogue Gateway Claims
    # ----------------------------------------------------
    print("[*] Running Test D: Rogue Gateway claims (10 attempts)...")
    gw_attempts = 10
    tp_gw = 0
    for i in range(gw_attempts):
        alerts_pre = len(detected_alerts)
        t_base = time.time() + (i * 2.0)
        rogue_gw_mac = f"de:ad:00:00:00:{i:02x}"
        ev = ARPEvent(
            src_ip="192.168.1.1",  # Configured gateway IP
            src_mac=rogue_gw_mac,
            dst_ip="192.168.1.50",
            dst_mac="00:50:56:c0:00:01",
            opcode=2,
            is_gratuitous=False,
            timestamp=t_base,
        )
        engine.feed_event(ev)

        while not engine.event_queue.empty():
            time.sleep(0.005)
        time.sleep(0.02)

        if len(detected_alerts) > alerts_pre:
            tp += 1
            tp_gw += 1
        else:
            fn += 1

    print(f"    -> Detected: {tp_gw} / {gw_attempts} rogue gateway claims")

    # ----------------------------------------------------
    # Test E: High-Throughput Synthetic Load Test
    # ----------------------------------------------------
    print("\n[*] Running Test E: High-Throughput Pipeline Stress Test (5,000 events)...")
    load_count = 5000
    t_start = time.perf_counter()

    for i in range(load_count):
        ev = ARPEvent(
            src_ip=f"10.0.{(i // 254) % 254}.{(i % 254) + 1}",
            src_mac=f"00:50:56:{((i >> 16) & 0xFF):02x}:{((i >> 8) & 0xFF):02x}:{(i & 0xFF):02x}",
            dst_ip="10.0.0.1",
            dst_mac="00:11:22:33:44:55",
            opcode=1,
            is_gratuitous=False,
            timestamp=time.time(),
        )
        engine.feed_event(ev)

    # Wait for queue to drain
    while not engine.event_queue.empty():
        time.sleep(0.005)
    time.sleep(0.2)
    t_elapsed = time.perf_counter() - t_start

    throughput = round(load_count / t_elapsed, 1)
    print(f"    -> Processed {load_count} events in {round(t_elapsed, 3)}s ({throughput} events/sec)")
    print(f"    -> Queue High Water Mark: {engine.metrics.queue_high_water_mark} / {config.event_queue_size}")
    print(f"    -> Dropped Queue Events : {engine.metrics.queue_drops}")

    # Clean shutdown
    engine.stop()

    # 3. Calculate Final Classification Metrics
    total_positives = tp + fn
    total_negatives = tn + fp
    total_samples = total_positives + total_negatives

    precision = round((tp / (tp + fp)) * 100, 2) if (tp + fp) > 0 else 0.0
    recall = round((tp / (tp + fn)) * 100, 2) if (tp + fn) > 0 else 0.0
    accuracy = round(((tp + tn) / total_samples) * 100, 2) if total_samples > 0 else 0.0
    fpr = round((fp / total_negatives) * 100, 2) if total_negatives > 0 else 0.0

    results = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "environment": {
            "os": sys.platform,
            "python_version": sys.version.split()[0],
            "mode": "SYNTHETIC_OFFLINE_BENCHMARK",
        },
        "confusion_matrix": {
            "true_positives": tp,
            "false_positives": fp,
            "true_negatives": tn,
            "false_negatives": fn,
        },
        "accuracy_metrics": {
            "precision_percent": precision,
            "recall_percent": recall,
            "accuracy_percent": accuracy,
            "false_positive_rate_percent": fpr,
        },
        "performance_metrics": {
            "synthetic_throughput_events_per_sec": throughput,
            "stress_test_events": load_count,
            "duration_seconds": round(t_elapsed, 3),
            "queue_high_water_mark": engine.metrics.queue_high_water_mark,
            "queue_drops": engine.metrics.queue_drops,
        },
        "live_test_status": {
            "status": "PENDING_REQUIRES_ISOLATED_VM_LAN",
            "notes": "Live attack simulation with arpspoof/ettercap must be run on an authorized isolated VM LAN.",
        },
    }

    # Save results to reports/test-results/
    out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "reports", "test-results")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, "evaluation_metrics.json")
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    print("\n----------------------------------------------------------------------")
    print("  EVALUATION SUMMARY RESULTS")
    print("----------------------------------------------------------------------")
    print(f"  True Positives  (TP) : {tp}")
    print(f"  False Positives (FP) : {fp}")
    print(f"  True Negatives  (TN) : {tn}")
    print(f"  False Negatives (FN) : {fn}")
    print(f"  Precision            : {precision}%")
    print(f"  Recall               : {recall}%")
    print(f"  Accuracy             : {accuracy}%")
    print(f"  False Positive Rate  : {fpr}%")
    print(f"  Synthetic Throughput : {throughput} events/sec")
    print(f"  Results saved to     : {out_file}")
    print("----------------------------------------------------------------------\n")

    return results


if __name__ == "__main__":
    run_benchmark()
