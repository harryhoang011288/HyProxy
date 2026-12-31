"""Synthetic capacity measurements. No proxy or network traffic is needed."""
from collections import Counter
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import capacity

WARM = {
    'warmup': (4, 16, [capacity.POST, capacity.FILE], [201] * 64),
    'warmGetJson': (8, 24, [capacity.GET, capacity.POST], [200, 201] * 96),
    'warmMultipart': (8, 16, [capacity.FILE], [201] * 128),
}


def run_batch(name, failures=0, wrong_status=False):
    clients, rounds, requests, statuses = WARM[name]
    version = 'a' * 16
    successes = statuses[:len(statuses) - failures]
    if wrong_status:
        successes[0] = 201 if successes[0] == 200 else 200
    rows = [dict(site=capacity.SITE, result='forwarded', status=status) for status in successes]
    rows.extend(dict(site=capacity.SITE, result='blocked', status=503, denialReason='waf',
                     wafRule='inspectionError', wafVersion=version, wafFailureCategory='busy')
                for _ in range(failures))
    report = [dict(site=capacity.SITE, rule='inspectionError', detections=0, blocks=failures)] if failures else []
    app = SimpleNamespace(origin=SimpleNamespace(count=0), completed_report=lambda _: report,
                          api=lambda _: dict(version=version, requests=rows))

    def measure(*args):
        app.origin.count = len(successes)
        samples = [(('forwarded', status, ''), 0, 0.8) for status in successes]
        samples.extend([(capacity.INCOMPLETE, None, 1.3)] * failures)
        return samples, 1.0, 0.1, 190

    with patch.object(capacity, 'measure', measure):
        return capacity.batch(app, None, name, clients, rounds, requests, Counter(), dict(version=version))


class CapacityTests(unittest.TestCase):
    def test_each_standard_warm_batch_forwards_every_request(self):
        for name, (_, _, _, statuses) in WARM.items():
            with self.subTest(name=name):
                result = run_batch(name)
                self.assertEqual(len(statuses), result['backendCalls'])
                self.assertEqual(0, result['incomplete503'])

    def test_reconciled_inspection_failures_still_fail_the_batch(self):
        for name, (_, _, _, statuses) in WARM.items():
            for failures in (1, len(statuses) - 1):
                with self.subTest(name=name, failures=failures):
                    with self.assertRaisesRegex(RuntimeError, name):
                        run_batch(name, failures=failures)

    def test_correct_dispatch_count_with_wrong_status_mix_fails(self):
        for name in WARM:
            with self.subTest(name=name):
                with self.assertRaisesRegex(RuntimeError, name):
                    run_batch(name, wrong_status=True)
