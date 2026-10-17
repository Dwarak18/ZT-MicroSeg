"""Serve this Windows laptop's Wi-Fi neighbor table to the local dashboard.

Run on the same computer as the browser: python scripts/local_network_observer.py
This is a read-only view of the OS ARP cache, not a packet capture or scan.
"""

import json
import re
import subprocess
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


HOST = "127.0.0.1"
PORT = 8765
ALLOWED_ORIGINS = {"http://localhost:3000", "http://127.0.0.1:3000"}
IPV4 = r"(?:\d{1,3}\.){3}\d{1,3}"
ARP_ROW = re.compile(rf"^\s*({IPV4})\s+([0-9a-f]{{2}}(?:-[0-9a-f]{{2}}){{5}})\s+dynamic\s*$", re.I)
INTERFACE = re.compile(rf"^Interface:\s+({IPV4})\s+---", re.I)


def wifi_config(output):
    """Find the connected physical Wi-Fi IPv4 address and default gateway."""
    headings = list(re.finditer(r"^.+ adapter .+:$", output, re.I | re.M))
    for index, heading in enumerate(headings):
        if not re.match(r"Wireless LAN adapter (?!Local Area Connection\*)", heading.group(), re.I):
            continue
        block = output[heading.end():headings[index + 1].start() if index + 1 < len(headings) else None]
        address = re.search(rf"IPv4 Address[^:]*:\s*({IPV4})", block, re.I)
        gateway = re.search(rf"Default Gateway[^:]*:\s*({IPV4})", block, re.I)
        if address:
            return address.group(1), gateway.group(1) if gateway else None
    return None, None


def parse_arp(output, wifi_ip, gateway):
    current_interface = None
    devices = []
    for line in output.splitlines():
        interface = INTERFACE.match(line)
        if interface:
            current_interface = interface.group(1)
            continue
        if current_interface != wifi_ip:
            continue
        row = ARP_ROW.match(line)
        if row:
            ip, mac = row.groups()
            devices.append({
                "ip_address": ip,
                "mac_address": mac.replace("-", ":").upper(),
                "is_gateway": ip == gateway,
            })
    return sorted(devices, key=lambda item: tuple(map(int, item["ip_address"].split("."))))


def snapshot():
    kwargs = {"capture_output": True, "text": True, "timeout": 5, "errors": "replace"}
    config = subprocess.run(["ipconfig"], **kwargs)
    if config.returncode:
        raise RuntimeError("Could not read Wi-Fi configuration")
    wifi_ip, gateway = wifi_config(config.stdout)
    if not wifi_ip:
        raise RuntimeError("No connected Windows Wi-Fi IPv4 interface found")
    neighbors = subprocess.run(["arp", "-a"], **kwargs)
    if neighbors.returncode:
        raise RuntimeError("Could not read the local neighbor table")
    devices = parse_arp(neighbors.stdout, wifi_ip, gateway)
    return {
        "observed_at": datetime.now(timezone.utc).isoformat(),
        "source": "Windows ARP cache",
        "wifi_ip": wifi_ip,
        "gateway_ip": gateway,
        "devices": devices,
        "seen_address_count": len(devices),
        "approximate_total_including_this_laptop": len(devices) + 1,
    }


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != "/snapshot":
            self.send_error(404)
            return
        origin = self.headers.get("Origin")
        if origin not in ALLOWED_ORIGINS:
            self.send_error(403, "Dashboard origin required")
            return
        try:
            body = json.dumps(snapshot()).encode()
            status = 200
        except (OSError, subprocess.TimeoutExpired, RuntimeError) as exc:
            body = json.dumps({"error": str(exc)}).encode()
            status = 503
        self.send_response(status)
        self.send_header("Access-Control-Allow-Origin", origin)
        self.send_header("Vary", "Origin")
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"Local network observer ready on http://{HOST}:{PORT} (dashboard only)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
