"""Offline checks for the synthetic endurance fixture."""
from collections import Counter
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import capacity
from endurance import burst_inspection, check_sustained, check_trials


def inspection(completed, waits, total):
    return dict(completed=completed, preparation='succeeded', engine='ready', timeouts=0, engineErrors=0,
                queue=dict(permits=4, queueLimit=32, active=0, depth=0, peakDepth=2, full=0, expired=0,
                           cancelled=0, waits=waits, totalWaitMs=total, maxWaitMs=50))


def trial():
    batches = [('coldGet', 24), ('warmup', 64), ('warmGetJson', 192), ('warmMultipart', 128), ('reload', 192)]
    return dict(platform='fixture', runtime='10.0.16', logicalCpus=4, mode='Block', inspectionBytes=65536,
                jsonBytes=743, multipartBytes=65536, backendCalls=600, csvRows=600,
                batches=[dict(name=name, requests=n, backendCalls=n, incomplete503=0, reload503=0)
                         for name, n in batches])


class EnduranceTests(unittest.TestCase):
    def test_queue_waits_are_per_burst_but_the_maximum_is_cumulative(self):
        cold = inspection(24, 2, 90)
        warm = burst_inspection(cold, inspection(48, 4, 94))
        self.assertEqual((2, 4, 2), (warm['waits'], warm['totalWaitMs'], warm['meanWaitMs']))
        self.assertEqual(50, warm['queueSinceStart']['maxWaitMs'])
        self.assertIsNone(burst_inspection(cold, inspection(48, 2, 90))['meanWaitMs'])

    def test_evaluation_time_excludes_queue_waits_and_previous_bursts(self):
        start = inspection(0, 0, 0) | dict(totalEvaluationMs=0)
        cold = inspection(24, 2, 90) | dict(totalEvaluationMs=150)
        warm = inspection(48, 2, 90) | dict(totalEvaluationMs=151.5)
        for before, after, total in ((start, cold, 150), (cold, warm, 1.5)):
            result = burst_inspection(before, after)
            self.assertEqual(total, result['totalEvaluationMs'])
            self.assertEqual(total / 24, result['meanEvaluationMs'])

    def test_older_binaries_must_omit_evaluation_timing_consistently(self):
        start, cold = inspection(0, 0, 0), inspection(24, 2, 90)
        result = burst_inspection(start, cold)
        self.assertNotIn('totalEvaluationMs', result)
        self.assertNotIn('meanEvaluationMs', result)
        with self.assertRaisesRegex(RuntimeError, 'evaluation'):
            burst_inspection(start, cold | dict(totalEvaluationMs=150))
        with self.assertRaisesRegex(RuntimeError, 'evaluation'):
            burst_inspection(start | dict(totalEvaluationMs=0), cold)

    def test_burst_evaluation_requires_finite_increasing_visitor_time(self):
        start, cold, warm = inspection(0, 0, 0), inspection(24, 2, 90), inspection(48, 4, 94)
        with self.assertRaisesRegex(RuntimeError, 'evaluation'):
            burst_inspection(start | dict(totalEvaluationMs=1), cold | dict(totalEvaluationMs=150))
        for invalid in (None, True, '151', -1, 0, float('nan'), float('inf'), 10**400):
            with self.subTest(previous=invalid), self.assertRaisesRegex(RuntimeError, 'evaluation'):
                burst_inspection(cold | dict(totalEvaluationMs=invalid), warm | dict(totalEvaluationMs=151))
            with self.subTest(current=invalid), self.assertRaisesRegex(RuntimeError, 'evaluation'):
                burst_inspection(start | dict(totalEvaluationMs=0), cold | dict(totalEvaluationMs=invalid))
        for current in (149, 150):
            with self.subTest(current=current), self.assertRaisesRegex(RuntimeError, 'evaluation'):
                burst_inspection(cold | dict(totalEvaluationMs=150), warm | dict(totalEvaluationMs=current))

    def test_a_completed_burst_still_fails_with_missing_inspections_or_queue_errors(self):
        cold, warm = inspection(24, 2, 90), inspection(48, 4, 94)
        for field in ('completed', 'timeouts', 'engineErrors'):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                burst_inspection(cold, warm | {field: 1})
        for field in ('active', 'depth', 'expired', 'full', 'cancelled', 'waits', 'totalWaitMs',
                      'maxWaitMs', 'peakDepth', 'permits', 'queueLimit'):
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                burst_inspection(cold, warm | {'queue': warm['queue'] | {field: 1}})

    def test_warm_get_requires_the_same_24_client_single_round_as_the_cold_burst(self):
        def batch(clients, rounds, request):
            code = 200 if request == capacity.GET else 201
            rows = [dict(site=capacity.SITE, result='forwarded', status=code)] * 24
            live = dict(version='a' * 16, requests=rows)
            app = SimpleNamespace(origin=SimpleNamespace(count=24), api=lambda _: live, completed_report=lambda _: [])

            def measure(*args):
                app.origin.count += 24
                return [(('forwarded', code, ''), 0, i) for i in range(24)], 1, 0.1, 190

            with patch.object(capacity, 'measure', measure):
                return capacity.batch(app, None, 'warmGet', clients, rounds, [request],
                                      Counter({('forwarded', 200, ''): 24}), live)

        self.assertEqual(11.5, batch(24, 1, capacity.GET)['medianMs'])
        with self.assertRaisesRegex(RuntimeError, 'warmGet'):
            batch(8, 3, capacity.GET)
        with self.assertRaisesRegex(RuntimeError, 'warmGet'):
            batch(24, 1, capacity.POST)

    def test_every_cold_start_and_reload_must_pass_on_the_same_fixture(self):
        trials = [trial() for _ in range(5)]
        check_trials(trials)
        with self.assertRaises(RuntimeError):
            check_trials(trials[:-1])
        for index in range(5):
            for field in ('logicalCpus', 'runtime', 'csvRows', 'backendCalls'):
                bad = deepcopy(trials)
                bad[index][field] = 1
                with self.assertRaises(RuntimeError):
                    check_trials(bad)
            for batch in range(5):
                bad = deepcopy(trials)
                bad[index]['batches'][batch]['backendCalls'] -= 1
                with self.assertRaises(RuntimeError):
                    check_trials(bad)

    def test_sustained_coverage_dispatches_and_performance_have_separate_limits(self):
        clean = dict(seconds=60, edits=19, requests=1200, get=400, json=400, multipart=400,
                     csvRows=1200, backendCalls=1200, inspected=1200, reload503s=0, incomplete503s=0,
                     okRps=20, p95Ms=250, p99Ms=500,
                     sampledPeakMiB=1024)
        check_sustained(clean)
        for field, value in dict(seconds=59, edits=1, get=0, json=0, multipart=0, csvRows=1199,
                                 backendCalls=1201, inspected=1199, reload503s=1, incomplete503s=1,
                                 okRps=19.99, p95Ms=251, p99Ms=501,
                                 sampledPeakMiB=1025).items():
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                check_sustained(clean | {field: value})
