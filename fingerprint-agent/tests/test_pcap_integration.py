"""Replay a real pcap through the agent against local HTTP test services."""

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


@unittest.skipUnless(importlib.util.find_spec("scapy"), "Scapy is needed for pcap replay")
class PcapIntegrationTests(unittest.TestCase):
    def test_packet_reaches_classifier_and_policy(self):
        from scapy.all import BOOTP, DHCP, Ether, IP, UDP, wrpcap

        root = Path(__file__).resolve().parents[2]
        sys.path.insert(0, str(root / "classification-service"))
        from classifier.rule_based import classify_rule_based

        seen = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                seen.append((self.path, data))
                if self.path == "/classify":
                    dhcp = data["dhcp"]
                    device_type, confidence = classify_rule_based(
                        dhcp["option_55"], dhcp["hostname"], dhcp["option_60"]
                    )
                    response = {"device_id": data["device_id"], "device_type": device_type,
                                "confidence": confidence, "method": "rule_based"}
                    status = 200
                else:
                    response = {"status": "registered"}
                    status = 201
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(response).encode())

            def log_message(self, _format, *_args):
                pass

        classifier = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        policy = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threads = [threading.Thread(target=server.serve_forever, daemon=True)
                   for server in (classifier, policy)]
        for thread in threads:
            thread.start()

        try:
            mac = "02:00:00:00:00:10"
            packet = (
                Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
                / IP(src="10.0.0.10", dst="10.0.0.1")
                / UDP(sport=68, dport=67)
                / BOOTP(ciaddr="10.0.0.10", chaddr=bytes.fromhex(mac.replace(":", "")))
                / DHCP(options=[("message-type", "request"),
                                ("param_req_list", [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252]),
                                ("hostname", "demo-windows-laptop"), "end"])
            )
            with tempfile.TemporaryDirectory() as directory:
                capture = Path(directory) / "sample.pcap"
                wrpcap(str(capture), [packet])
                result = subprocess.run(
                    [sys.executable, str(root / "fingerprint-agent" / "main.py"),
                     "--pcap-file", str(capture)],
                    env={**os.environ,
                         "CLASSIFICATION_SERVICE_URL": f"http://127.0.0.1:{classifier.server_port}",
                         "POLICY_ENGINE_URL": f"http://127.0.0.1:{policy.server_port}"},
                    capture_output=True, text=True, timeout=30,
                )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual([path for path, _ in seen], ["/classify", "/devices/classify"],
                             result.stdout + result.stderr + repr(seen))
            self.assertEqual(seen[0][1]["dhcp"]["option_55"],
                             [1, 3, 6, 15, 31, 33, 43, 44, 46, 47, 119, 121, 249, 252])
            self.assertEqual(seen[1][1]["device_type"], "windows_laptop")
            self.assertEqual(seen[1][1]["ip_address"], "10.0.0.10")
        finally:
            for server in (classifier, policy):
                server.shutdown()
                server.server_close()
            for thread in threads:
                thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
