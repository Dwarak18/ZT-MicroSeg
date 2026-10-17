"""Replay a synthetic DHCP fingerprint and submit one anomaly event.

Run after ``docker compose up -d --build``. Requires the Python packages in
``fingerprint-agent/requirements.txt`` on the host.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from scapy.all import BOOTP, DHCP, Ether, IP, UDP, wrpcap


ROOT = Path(__file__).resolve().parents[1]
POLICY_URL = os.getenv("POLICY_ENGINE_URL", "http://localhost:8000").rstrip("/")
MAC = "02:00:00:" + ":".join(f"{byte:02x}" for byte in os.urandom(3))
IP_ADDRESS = "10.0.0.10"
WINDOWS_DHCP_OPTIONS = [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]


def request(path: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(
        POLICY_URL + path,
        data=data,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, timeout=20) as response:
        return json.load(response)


def main() -> None:
    packet = (
        Ether(src=MAC, dst="ff:ff:ff:ff:ff:ff")
        / IP(src=IP_ADDRESS, dst="10.0.0.1")
        / UDP(sport=68, dport=67)
        / BOOTP(ciaddr=IP_ADDRESS, chaddr=bytes.fromhex(MAC.replace(":", "")))
        / DHCP(options=[
            ("message-type", "request"),
            ("param_req_list", WINDOWS_DHCP_OPTIONS),
            ("hostname", "demo-windows-laptop"),
            "end",
        ])
    )

    with tempfile.TemporaryDirectory(prefix="zt-microseg-") as temporary_dir:
        capture = Path(temporary_dir) / "demo.pcap"
        wrpcap(str(capture), [packet])
        print(f"Replaying sample capture for {MAC}")
        subprocess.run(
            [sys.executable, str(ROOT / "fingerprint-agent" / "main.py"),
             "--pcap-file", str(capture)],
            check=True,
            env={
                **os.environ,
                "CLASSIFICATION_SERVICE_URL": os.getenv("CLASSIFICATION_SERVICE_URL", "http://localhost:8001"),
                "POLICY_ENGINE_URL": POLICY_URL,
            },
        )

    for _ in range(20):
        try:
            registered = request(f"/devices/{MAC}/state")
            break
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            time.sleep(0.25)
    else:
        raise RuntimeError("Device was not registered by the capture agent")

    if registered["device_type"] != "windows_laptop" or registered["segment_id"] != "employee_laptop":
        raise RuntimeError(f"Unexpected initial classification: {registered}")
    print(f"Registered: {registered['device_type']} in {registered['segment_id']}")
    if sys.stdin.isatty():
        input(f"Open http://localhost:3000, select {MAC}, then press Enter to send the anomaly...")

    result = request(f"/devices/{MAC}/events", {"event_type": "anomaly", "severity": 1.0})
    if result["segment_id"] != "quarantine":
        raise RuntimeError(f"Expected quarantine after anomaly, got: {result}")
    print(f"After anomaly: trust={result['trust_score']:.3f}, segment={result['segment_id']}")
    print(f"Open http://localhost:3000 to inspect {MAC} on the dashboard")


if __name__ == "__main__":
    main()
