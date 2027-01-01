"""Verify the candidate workload without the historical pilot checkout."""
import hashlib
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock, call, patch

from hyproxy_fixtures_v1.cases import cases, controls
from hyproxy_fixtures_v1.loopback import LOOP, Origin, OriginServer, Pilot, policy
from hyproxy_fixtures_v1.performance import BODY, MODES


class FixtureTests(unittest.TestCase):
    def test_closing_the_origin_joins_the_keep_alive_worker(self):
        workers = []
        started = threading.Event()

        class Handler(Origin):
            def handle(self):
                workers.append(threading.current_thread())
                started.set()
                super().handle()

        with OriginServer((LOOP, 0), Handler) as server:
            server.timeout = 5
            with socket.create_connection(server.server_address, timeout=5):
                server.handle_request()
                self.assertTrue(started.wait(5))
                self.assertTrue(workers[0].is_alive())
                self.assertFalse(workers[0].daemon)
        self.assertFalse(workers[0].is_alive())

    def test_v1_inputs_match_the_original_workload(self):
        # Hash generated payloads, including body bytes, independently of checkout line endings.
        def digest(value):
            data = json.dumps(value, sort_keys=True, separators=(',', ':'), default=bytes.hex)
            return hashlib.sha256(data.encode()).hexdigest()

        self.assertEqual('d4f702c5e77a92ba39794e8aa4934f2771d3f7a37bf1e039b5380438460c9d4b', digest(policy()))
        self.assertEqual('0a41b028b838860ee5ed80e25f8fe06dbee744fcc76143a8d8abdc31f8923c9f',
                         digest([cases(), cases(True), controls()]))
        self.assertEqual('f83bd40de880a48be002e90d6ca2315437812cb1490f2be66a4bafe61448015e', digest([MODES, BODY]))

    def test_candidate_imports_in_either_order_without_changing_the_search_path(self):
        probe = """
import importlib
import sys

sys.modules.update(dict.fromkeys(('cases', 'loopback', 'performance')))
before = sys.path.copy()
for module in sys.argv[1:]:
    importlib.import_module(module)
    if sys.path != before:
        raise RuntimeError(f'{module} changed sys.path')
from hyproxy_fixtures_v1.loopback import policy
policy()
"""
        modules = ['comparison', 'rollout', 'capacity', 'measurement', 'endurance', 'startup', 'workloads', 'regression', 'recovery']
        with TemporaryDirectory() as folder:
            candidate = shutil.copytree(Path(__file__).resolve().parent, Path(folder) / 'candidate')
            for order in (modules, modules[::-1]):
                with self.subTest(first=order[0]):
                    subprocess.run([sys.executable, '-B', '-c', probe, *order], cwd=candidate, check=True, timeout=30)

    @patch('hyproxy_fixtures_v1.loopback.time.sleep')
    def test_report_waits_for_the_last_record_and_a_drained_queue(self, sleep):
        app = Mock(spec=Pilot)
        app.api.side_effect = [
            dict(requests=[], inProgress=0),
            dict(requests=[dict(id=12)], inProgress=1),
            dict(requests=[dict(id=12)], inProgress=0),
            dict(entries=[dict(detections=1)]),
        ]
        self.assertEqual(Pilot.completed_report(app, 12), [dict(detections=1)])
        self.assertEqual(app.api.call_args_list, [call('live?after=11')] * 3 + [call('waf/report')])
        self.assertEqual(sleep.call_count, 2)

    @patch('hyproxy_fixtures_v1.loopback.time.sleep')
    def test_extra_or_unfinished_requests_cannot_produce_a_report(self, _sleep):
        for number, pending, error in [(13, 0, RuntimeError), (12, 1, TimeoutError)]:
            with self.subTest(number=number):
                app = Mock(spec=Pilot)
                app.api.return_value = dict(requests=[dict(id=number)], inProgress=pending)
                with self.assertRaises(error):
                    Pilot.completed_report(app, 12)
                self.assertNotIn(call('waf/report'), app.api.call_args_list)
