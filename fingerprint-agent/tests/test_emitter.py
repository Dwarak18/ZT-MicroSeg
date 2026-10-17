"""The capture agent must register a classification exactly once per device."""

import asyncio
import unittest

import httpx

from fingerprinter import emitter


class EmitterTests(unittest.TestCase):
    def tearDown(self):
        asyncio.run(emitter.close())

    def test_classification_registers_device_and_accepts_repeat_observation(self):
        calls = []

        def respond(request):
            calls.append((request.url.path, request.read()))
            if request.url.path == "/classify":
                return httpx.Response(200, json={
                    "device_id": "02:00:00:00:00:01",
                    "device_type": "windows_laptop",
                    "confidence": 0.97,
                    "method": "rule_based",
                })
            self.assertEqual(request.url.path, "/devices/classify")
            return httpx.Response(201 if len(calls) == 2 else 409, json={})

        async def exercise():
            emitter._CLIENT = httpx.AsyncClient(transport=httpx.MockTransport(respond))
            features = {
                "src_mac": "02:00:00:00:00:01",
                "src_ip": "10.0.0.10",
                "behavioral": {"total_flows": 1},
            }
            first = await emitter.emit_features("02:00:00:00:00:01", features)
            second = await emitter.emit_features("02:00:00:00:00:01", features)
            self.assertEqual(first["registration_status"], "registered")
            self.assertEqual(second["registration_status"], "already_registered")

        asyncio.run(exercise())
        self.assertEqual([path for path, _ in calls], [
            "/classify", "/devices/classify", "/classify", "/devices/classify",
        ])
        import json
        registration = json.loads(calls[1][1])
        self.assertEqual(registration["ip_address"], "10.0.0.10")
        self.assertEqual(registration["classification_confidence"], 0.97)

    def test_no_registration_without_observed_ip(self):
        calls = []

        def respond(request):
            calls.append(request.url.path)
            return httpx.Response(200, json={
                "device_id": "02:00:00:00:00:01",
                "device_type": "windows_laptop",
                "confidence": 0.97,
                "method": "rule_based",
            })

        async def exercise():
            emitter._CLIENT = httpx.AsyncClient(transport=httpx.MockTransport(respond))
            result = await emitter.emit_features("02:00:00:00:00:01", {"src_mac": "02:00:00:00:00:01"})
            self.assertEqual(result["registration_status"], "skipped_missing_address")

        asyncio.run(exercise())
        self.assertEqual(calls, ["/classify"])


if __name__ == "__main__":
    unittest.main()
