"""Offline checks of workload isolation, counter deltas, order and repeatability."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from measurement import measure
from workloads import WORKLOADS, result, run


def counters(n, allocations, gen0):
    return dict(runtime='10.0.16', backendCalls=n, requests=n, inspected=n,
                totalAllocatedBytes=allocations, collections=[gen0, 3, 2])


class WorkloadTests(unittest.TestCase):
    def test_delta_excludes_warmup(self):
        before = counters(32, 20000, 3)
        after = counters(36, 21100, 4)
        data = result(before, after, [1, 2, 4, 8], 2, 1, 50, True)
        self.assertEqual((data['operationsPerSecond'], data['bytesPerOperation']), (2, 275))
        self.assertEqual(data['gcCollections'], [1, 0, 0])
        self.assertEqual(data['p95Ms'], 8)

    def test_delayed_accounting_does_not_extend_the_allocation_window(self):
        row = result(counters(0, 5, 0), counters(0, 55, 0), [1], 1, 1, 1, True, counters(1, 100, 1))
        self.assertEqual(row['bytesPerOperation'], 50)
        self.assertEqual(row['gcCollections'], [0, 0, 0])

    @patch('measurement.HTTPConnection')
    @patch('measurement.cpu', return_value=0)
    @patch('measurement.rss', return_value=5)
    def test_admin_worker_uses_no_public_socket(self, rss, cpu, connection):
        samples, *_ = measure(None, None, 1, lambda client, _: [client], public=False)
        self.assertEqual(samples, [None])
        connection.assert_not_called()

    def test_mismatched_counts_or_counters(self):
        before = counters(0, 100, 1)
        for field in ('backendCalls', 'requests', 'inspected', 'totalAllocatedBytes', 'collections'):
            after = counters(1, 200, 2)
            after[field] = [0, 3, 2] if field == 'collections' else 0
            with self.subTest(field), self.assertRaises(RuntimeError):
                result(before, after, [1], 1, 1, 1, True)
        with self.assertRaises(RuntimeError):
            result(before, counters(1, 200, 2), [1], 1, 1, 1, False)

    @patch("builtins.print")
    @patch('workloads.digest', side_effect=lambda path: str(path))
    @patch('workloads.trial')
    def test_order_and_same_binary_controls(self, trial, digest, output):
        values = iter([1, 2, 3, 4, 5, 9] * len(WORKLOADS))

        def fake(path, version, kind):
            return dict(platform='test', before=dict(runtime='10'), bytesPerOperation=next(values),
                        operationsPerSecond=1, p95Ms=1, sampledPeakMiB=1, proxyCpuSeconds=1, gcCollections=[1, 0, 0])

        trial.side_effect = fake
        data = run(SimpleNamespace(baseline='first', proxy='next', version='1.1.0'))
        self.assertEqual(set(data['summary']), {'get', 'json', 'multipart', 'poll', 'edit'})
        for kind, entry in data['summary'].items():
            self.assertEqual([args.args[0] for args in trial.call_args_list if args.args[2] == kind],
                             ['first', 'next', 'next', 'first', 'first', 'first'])
            self.assertEqual(entry['control']['gcCollections'][0]['median'], 1)
            self.assertEqual(entry['baseline']['bytesPerOperation']['maximum'], 4)
            self.assertEqual(entry['candidate']['bytesPerOperation']['minimum'], 2)
            self.assertEqual(entry['control']['bytesPerOperation'], dict(minimum=5, maximum=9, median=7))
