"""
SecureVault Micro-Finance — Safe Local Network Attack & IDS Verification Simulator (Task 5).

Demonstrates both:
1. False-alarm suppression (1-4 stray events within 10s do NOT falsely block a host).
2. Active attack detection (5+ spoofed gateway ARP replies in 10s AND a 40-port scan
   trigger IDS alerts, auto-blocking, and audit log entries).
3. Live local OS ARP table inspection (`arp -a`).

Safe by design: operates exclusively against our own local IDSMonitor & SQLite database;
never transmits raw spoofed frames onto external or campus networks.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config
from db.database import add_network_alert, get_connection, init_db
from network_defense.ids_monitor import IDSMonitor
from security.audit import append_audit_log
from security.crypto_manager import CryptoManager


def run_simulation() -> None:
    print("=" * 72)
    print("SecureVault Network Defence — IDS Threshold & Attack Detection Demo")
    print("=" * 72)

    monitor = IDSMonitor(
        threshold=config.IDS_EVENT_THRESHOLD,
        window_seconds=config.IDS_WINDOW_SECONDS,
    )

    # Case 1: Benign stray ARP packets (below 5/10s threshold -> no false alarm)
    print("\n[1] False-Alarm Test: 3 stray ARP replies from 10.0.0.11 within 10s...")
    t0 = time.time()
    triggered = False
    for i in range(3):
        res = monitor.observe_arp_reply(
            sender_ip="10.0.0.11",
            claimed_ip=config.GATEWAY_IP,
            claimed_mac="aa:bb:cc:dd:ee:11",
            timestamp=t0 + i * 1.0,
        )
        print(f"    Frame #{i+1}: count={res['count_in_window']}/{res['threshold']} -> alert={bool(res['alert'])}")
        if res["alert"]:
            triggered = True
    assert not triggered, "False alarm raised below threshold!"
    print("    PASS: Below threshold (3 < 5); suppressed to avoid false alarms.")

    # Case 2: Active ARP Spoofing Attack (6 forged gateway replies in 3s -> Blocked!)
    print("\n[2] ARP Spoofing Attack: 10.0.0.12 sends 6 spoofed gateway replies in 3s...")
    arp_alert = None
    for i in range(6):
        res = monitor.observe_arp_reply(
            sender_ip="10.0.0.12",
            claimed_ip=config.GATEWAY_IP,
            claimed_mac="de:ad:be:ef:00:12",
            timestamp=t0 + i * 0.5,
        )
        status = "ALERT + BLOCKED" if res["alert"] else "tracking"
        print(f"    Frame #{i+1}: count={res['count_in_window']}/{res['threshold']} -> {status}")
        if res["alert"]:
            arp_alert = res["alert"]
    assert arp_alert is not None, "ARP spoofing was not detected!"
    print(f"    PASS: Detected & blocked -> {arp_alert['details']}")

    # Case 3: Rapid Port Scan (40 TCP ports in 2 seconds)
    print("\n[3] Port Scan Attack: 10.0.0.15 probes 40 TCP ports in 2 seconds...")
    scan_alert = None
    for idx, port in enumerate(range(20, 60)):
        res = monitor.observe_tcp_probe(
            source_ip="10.0.0.15", dst_port=port, timestamp=t0 + idx * 0.05
        )
        if res["alert"]:
            scan_alert = res["alert"]
    assert scan_alert is not None, "Port scan was not detected!"
    print(f"    PASS: Detected -> {scan_alert['event']} ({scan_alert['response']})")

    # Case 4: Real Local Host ARP Cache Check
    print("\n[4] Inspecting live OS ARP table (`arp -a`)...")
    arp_info = monitor.inspect_local_arp_table()
    if arp_info["available"]:
        print(
            f"    Scanned {arp_info['entry_count']} unicast entries; "
            f"duplicate MACs detected: {len(arp_info['duplicate_macs'])}"
        )
    else:
        print(f"    ARP inspection unavailable: {arp_info.get('error')}")

    # Persist simulated detection to SecureVault DB & audit log
    crypto = CryptoManager()
    init_db(crypto)
    conn = get_connection()
    try:
        add_network_alert(conn, **arp_alert)
        append_audit_log(
            conn,
            crypto,
            actor_name="IDS Monitor (CLI)",
            actor_email="ids@securevault.pk",
            actor_role="system",
            action="IDS ALERT",
            target="Simulated ARP spoof from 10.0.0.12 auto-blocked",
            result="denied",
        )
    finally:
        conn.close()

    print("\n[+] Simulation complete. Alert recorded in SecureVault database & audit chain.")


if __name__ == "__main__":
    run_simulation()
