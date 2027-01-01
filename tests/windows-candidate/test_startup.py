"""Offline startup comparison tests. No executable, listener or live timing is needed."""
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import measurement
import startup
from hyproxy_fixtures_v1.loopback import Pilot


def trial(ready=2):
    def burst(name, median):
        return dict(name=name, clients=24, requests=24, backendCalls=24, inspected=24, incomplete503=0, reload503=0,
                    medianMs=median, p95Ms=median + 1, p99Ms=median + 2, waits=8, totalWaitMs=54,
                    queueSinceStart=dict(permits=4, queueLimit=32))
    return dict(platform=dict(os='Windows', version='1.1.0'), runtime='10.0.16', logicalCpus=4,
                mode='block', inspectionBytes=65536, backendCalls=48, csvRows=48, processReadySeconds=ready,
                fixtureReadySeconds=ready + 3, processToLastColdSeconds=ready + 1, beforeTrafficMiB=200,
                batches=[burst('coldGet', 180), burst('warmGet', 10)])


class StartupTests(unittest.TestCase):
    @patch('startup.matched_bursts')
    def test_alternating_runs_preserve_pairs_and_compare_differences_within_each_pair(self, bursts):
        # Per-pair startup changes are +1, +6, +3, -7. Median difference is +2, not 4 - 2.5.
        bursts.side_effect = [trial(t) for t in (1, 2, 8, 2, 3, 6, 1, 8)]
        with TemporaryDirectory() as folder:
            a, b = Path(folder) / 'old.dll', Path(folder) / 'new.dll'
            a.write_bytes(b'old')
            b.write_bytes(b'new')
            result = startup.run(SimpleNamespace(baseline=a, proxy=b, version='1.1.0'))
            self.assertEqual((startup.digest(a), startup.digest(b)),
                             (result['baselineSha256'], result['candidateSha256']))
        self.assertEqual([a, b, b, a] * 2, [call.args[0].proxy for call in bursts.call_args_list])
        self.assertTrue(all(call.kwargs['measure_startup'] for call in bursts.call_args_list))
        summary = result['summary']
        self.assertEqual(dict(min=-7, median=2, max=6), summary['processReadySeconds']['pairedDelta'])
        self.assertEqual(180, summary['coldMedianMs']['baseline']['median'])
        self.assertEqual(12, summary['warmP99Ms']['candidate']['max'])
        self.assertEqual(0, summary['coldTotalWaitMs']['pairedDelta']['median'])
        with self.assertRaises(RuntimeError):
            startup.summarize(result['pairs'][:-1], '1.1.0')

    @patch('startup.digest')
    @patch('startup.matched_bursts', side_effect=lambda *a, **kw: trial())
    def test_rejects_identical_or_changed_builds(self, bursts, digest):
        args = SimpleNamespace(baseline=Path('old.exe'), proxy=Path('new.exe'), version='1.1.0')
        digest.return_value = 'same'
        with self.assertRaisesRegex(RuntimeError, 'different'):
            startup.run(args)
        bursts.assert_not_called()
        digest.side_effect = ['old', 'new', 'old', 'changed']
        with self.assertRaisesRegex(RuntimeError, 'changed'):
            startup.run(args)

    def test_fixture_and_batch_mismatches_fail_the_comparison(self):
        for key, value in dict(platform=dict(version='1.1.1'), runtime='10.0.17', logicalCpus=8, mode='detect',
                               inspectionBytes=0, backendCalls=47, csvRows=47, processToLastColdSeconds=1).items():
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                startup.metrics(trial() | {key: value}, trial(), '1.1.0')
        for field in ('clients', 'requests', 'backendCalls', 'inspected', 'incomplete503', 'reload503', 'queueSinceStart'):
            bad = trial()
            bad['batches'][1][field] = dict(permits=8, queueLimit=32) if field == 'queueSinceStart' else 1
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                startup.metrics(bad, trial(), '1.1.0')

    @patch('hyproxy_fixtures_v1.loopback.time.sleep')
    @patch('hyproxy_fixtures_v1.loopback.time.perf_counter', return_value=11.25)
    def test_launch_to_hello_excludes_sign_in_and_requires_the_expected_version(self, clock, sleep):
        pilot = Mock(spec=Pilot, measure_startup=True, launched_at=10, expected_version='1.1.0')
        pilot.proc = Mock()
        pilot.proc.poll.return_value = None
        pilot.api.side_effect = [ConnectionRefusedError(), dict(passwordSet=True, version='1.1.0'),
                                 dict(passwordSet=True, version='1.1.1')]
        Pilot.wait_ready(pilot)
        self.assertEqual(1.25, pilot.process_ready_seconds)
        sleep.assert_called_once_with(.01)
        with self.assertRaisesRegex(RuntimeError, 'version'):
            Pilot.wait_ready(pilot)
        clock.return_value = 41
        with self.assertRaises(TimeoutError):
            Pilot.wait_ready(pilot)
        clock.side_effect = [39, 41]
        pilot.api.side_effect = [dict(passwordSet=True, version='1.1.0')]
        with self.assertRaises(TimeoutError):
            Pilot.wait_ready(pilot)

    @patch('hyproxy_fixtures_v1.loopback.HTTPConnection')
    def test_only_the_timed_hello_uses_a_bounded_connect_and_normal_reply_timeout(self, connection):
        client = connection.return_value
        client.getresponse.return_value.status = 200
        client.getresponse.return_value.read.return_value = b'{}'
        pilot = Pilot(Path(__file__), {})
        pilot.admin = 1
        pilot.api('hello')
        pilot.measure_startup = True
        pilot.api('config')
        client.connect.assert_not_called()
        pilot.api('hello')
        client.connect.assert_called_once()
        self.assertEqual(.025, client.timeout)
        client.sock.settimeout.assert_called_once_with(20)

    def test_burst_end_uses_the_last_client_timestamp(self):
        finished = []
        with patch('measurement.HTTPConnection'), patch('measurement.cpu', return_value=0), \
                patch('measurement.rss', return_value=1), patch('measurement.time.perf_counter', side_effect=[10, 12, 15]):
            _, elapsed, _, _ = measurement.measure(SimpleNamespace(port=1), None, 2, lambda *_: [], finished.append)
        self.assertEqual(5, elapsed)
        self.assertEqual([15], finished)
