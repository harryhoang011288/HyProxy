"""Offline checks for the synthetic Windows endurance fixture."""
from copy import deepcopy
import unittest

from endurance import check_sustained, check_trials


def trial():
    batches = [('coldGet', 24), ('warmup', 64), ('warmGetJson', 192), ('warmMultipart', 128), ('reload', 192)]
    return dict(platform='fixture', runtime='10.0.16', logicalCpus=4, mode='Block', inspectionBytes=65536,
                jsonBytes=743, multipartBytes=65536, backendCalls=600, csvRows=600,
                batches=[dict(name=name, requests=n, backendCalls=n, incomplete503=0, reload503=0)
                         for name, n in batches])


class EnduranceTests(unittest.TestCase):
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
