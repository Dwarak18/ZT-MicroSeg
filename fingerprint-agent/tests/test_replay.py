"""Offline replay must let queued HTTP emissions finish before shutdown."""

import argparse
import asyncio
import unittest
from unittest.mock import patch

import main as agent_main


class ReplayTests(unittest.TestCase):
    def test_replay_drains_emissions(self):
        completed = []

        async def emit():
            await asyncio.sleep(0.01)
            completed.append("sent")

        def replay(_path):
            future = asyncio.run_coroutine_threadsafe(emit(), agent_main._emission_loop)
            agent_main._pending_emissions.add(future)
            future.add_done_callback(agent_main._pending_emissions.discard)

        async def close():
            self.assertEqual(completed, ["sent"])

        with patch.object(agent_main, "_pcap_replay", replay), patch.object(agent_main, "close_emitter", close):
            asyncio.run(agent_main._main_async(argparse.Namespace(pcap_file="demo.pcap")))

        self.assertEqual(completed, ["sent"])


if __name__ == "__main__":
    unittest.main()
