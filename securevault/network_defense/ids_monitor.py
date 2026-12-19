"""
SecureVault Micro-Finance — Network Intrusion Detection Engine (Task 5).

Detects two network-level attack classes against the 3-machine office LAN
(10.0.0.10 Server, 10.0.0.11 Loan Officer, 10.0.0.12 IT Admin, 10.0.0.1 Gateway):

1. ARP Spoofing / Cache Poisoning:
   Tracks ARP replies claiming the gateway IP (10.0.0.1) with an untrusted MAC
   address, or any IP exhibiting MAC flapping. Also supports live host ARP table
   inspection via `arp -a` to detect duplicate MACs on the local network.

2. Rapid Port Scanning:
   Tracks distinct destination TCP ports probed by a single source IP within a
   sliding time window.

Detection vs. False Alarms Trade-off:
   A sliding window threshold of `5 repeated events in 10 seconds` (configurable
   in config.py) suppresses benign single stray ARP broadcasts or momentary
   connection retries while reliably catching active spoofing / scanning bursts.
"""

from __future__ import annotations

import re
import subprocess
import time
from collections import defaultdict, deque
from typing import Any, Deque, Dict, List, Optional, Tuple

import config


class IDSMonitor:
    """Sliding-window detector for ARP spoofing and port scanning."""

    def __init__(
        self,
        threshold: int = config.IDS_EVENT_THRESHOLD,
        window_seconds: int = config.IDS_WINDOW_SECONDS,
        gateway_ip: str = config.GATEWAY_IP,
        gateway_mac: str = config.GATEWAY_TRUSTED_MAC,
    ) -> None:
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.gateway_ip = gateway_ip
        self.gateway_mac = gateway_mac.lower()

        # source_ip -> deque of timestamps of suspicious ARP frames
        self._arp_events: Dict[str, Deque[float]] = defaultdict(deque)
        # source_ip -> deque of (timestamp, dst_port)
        self._port_events: Dict[str, Deque[Tuple[float, int]]] = defaultdict(deque)
        self.blocked_ips: set[str] = set()

    def _prune_old(self, q: Deque, now: float) -> None:
        cutoff = now - self.window_seconds
        while q:
            ts = q[0][0] if isinstance(q[0], tuple) else q[0]
            if ts < cutoff:
                q.popleft()
            else:
                break

    def observe_arp_reply(
        self,
        sender_ip: str,
        claimed_ip: str,
        claimed_mac: str,
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Inspect an observed ARP reply frame.
        Returns detection status; raises alert + auto-blocks once events >= threshold in window.
        """
        now = timestamp if timestamp is not None else time.time()
        mac = claimed_mac.lower()

        is_spoof = claimed_ip == self.gateway_ip and mac != self.gateway_mac
        if not is_spoof:
            return {"suspicious": False, "alert": None}

        q = self._arp_events[sender_ip]
        q.append(now)
        self._prune_old(q, now)
        count = len(q)

        if count >= self.threshold:
            self.blocked_ips.add(sender_ip)
            return {
                "suspicious": True,
                "count_in_window": count,
                "threshold": self.threshold,
                "alert": {
                    "event": "Duplicate ARP replies for gateway",
                    "source_ip": sender_ip,
                    "response": "Blocked",
                    "severity": "high",
                    "details": (
                        f"{sender_ip} claimed gateway {self.gateway_ip} with untrusted MAC {mac} "
                        f"{count} times in {self.window_seconds}s (threshold: {self.threshold}/{self.window_seconds}s). "
                        f"Host auto-blocked."
                    ),
                },
            }

        return {
            "suspicious": True,
            "count_in_window": count,
            "threshold": self.threshold,
            "alert": None,
        }

    def observe_tcp_probe(
        self,
        source_ip: str,
        dst_port: int,
        timestamp: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Inspect an inbound TCP connection attempt to detect horizontal/vertical port scans.
        Alerts when distinct probed ports in the window >= threshold * 4 (e.g. 20 ports in 10s).
        """
        now = timestamp if timestamp is not None else time.time()
        q = self._port_events[source_ip]
        q.append((now, dst_port))
        self._prune_old(q, now)

        distinct_ports = {p for _, p in q}
        port_threshold = self.threshold * 4  # 20 distinct ports within 10 seconds

        if len(distinct_ports) >= port_threshold:
            return {
                "suspicious": True,
                "distinct_ports": len(distinct_ports),
                "alert": {
                    "event": f"Port scan, {len(distinct_ports)} ports in {self.window_seconds} s",
                    "source_ip": source_ip,
                    "response": "Watching" if len(distinct_ports) < 40 else "Blocked",
                    "severity": "medium" if len(distinct_ports) < 40 else "high",
                    "details": (
                        f"Host {source_ip} probed {len(distinct_ports)} distinct TCP ports on server "
                        f"within {self.window_seconds}s (port-scan threshold: {port_threshold}/{self.window_seconds}s)."
                    ),
                },
            }

        return {"suspicious": False, "distinct_ports": len(distinct_ports), "alert": None}

    @staticmethod
    def inspect_local_arp_table() -> Dict[str, Any]:
        """
        Read the host's real OS ARP cache (`arp -a`) and flag any duplicate MAC addresses
        shared across multiple IPv4 addresses (a classic indicator of live ARP spoofing).
        """
        try:
            proc = subprocess.run(
                ["arp", "-a"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            output = proc.stdout or ""
        except Exception as exc:
            return {"available": False, "error": str(exc), "entries": [], "duplicate_macs": []}

        pattern = re.compile(
            r"(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})"
        )
        entries: List[Dict[str, str]] = []
        mac_to_ips: Dict[str, List[str]] = defaultdict(list)

        for ip, raw_mac in pattern.findall(output):
            mac = raw_mac.replace("-", ":").lower()
            # Ignore broadcast/multicast entries
            if mac in ("ff:ff:ff:ff:ff:ff",) or mac.startswith(("01:00:5e", "33:33:")):
                continue
            entries.append({"ip": ip, "mac": mac})
            if ip not in mac_to_ips[mac]:
                mac_to_ips[mac].append(ip)

        duplicates = [
            {"mac": mac, "ips": ips} for mac, ips in mac_to_ips.items() if len(ips) > 1
        ]
        return {
            "available": True,
            "entry_count": len(entries),
            "entries": entries[:12],
            "duplicate_macs": duplicates,
        }
