"""Offline checks for the four-pair startup regression gate."""
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import regression
import startup
from test_startup import trial


# Each metric has two (baseline, candidate) examples exactly on one limit
# and strictly above the other, first the absolute limit, then the percentage.
BOUNDARIES = {
    'processReadySeconds': ((0.5, 0.65), (2, 2.3)),
    'processToLastColdSeconds': ((1, 1.2), (3, 3.45)),
    'coldMedianMs': ((40, 60), (120, 150)),
    'warmMedianMs': ((10, 16), (20, 27)),
    'beforeTrafficMiB': ((100, 116), (200, 220)),
}


def samples():
    return [dict(order=list(order), baseline=trial(), candidate=trial()) for order in startup.ORDERS]


def report(pairs):
    return dict(version='1.1.0', runtime='10.0.16', baselineSha256='a' * 64, candidateSha256='b' * 64,
                pairs=pairs, summary=startup.summarize(pairs, '1.1.0'))


def set_metric(run, name, value):
    if name in ('coldMedianMs', 'warmMedianMs'):
        batch = run['batches'][0 if name == 'coldMedianMs' else 1]
        batch.update(medianMs=value, p95Ms=value + 2, p99Ms=value + 4)
    else:
        if name == 'processToLastColdSeconds':
            run['processReadySeconds'] = 0.5
        run[name] = value


class RegressionTests(unittest.TestCase):
    def setUp(self):
        self.identity = dict(Version='1.1.0', ExecutableSha256='b' * 64,
                             StartupBaseline=dict(Version='1.1.0', ExecutableSha256='a' * 64))

    def test_each_pair_must_strictly_exceed_both_limits(self):
        for metric, boundaries in BOUNDARIES.items():
            for before, limit in boundaries:
                for offset, expected in ((-0.001, 0), (0, 0), (0.001, 4)):
                    with self.subTest(metric=metric, baseline=before, candidate=limit + offset):
                        pairs = samples()
                        for pair in pairs:
                            set_metric(pair['baseline'], metric, before)
                            set_metric(pair['candidate'], metric, limit + offset)
                        counts = regression.check(report(pairs), self.identity)
                        self.assertEqual(dict.fromkeys(BOUNDARIES, 0) | {metric: expected}, counts)
                        self.assertTrue(all(type(n) is int for n in counts.values()))

    def test_only_three_or_more_regressions_in_the_same_metric_fail(self):
        pairs = samples()
        # The candidate cold median improves overall despite three slower matched pairs.
        for i, (before, after) in enumerate(((40, 61), (120, 155), (60, 81), (180, 20))):
            set_metric(pairs[i]['baseline'], 'coldMedianMs', before)
            candidate = pairs[i]['candidate']
            set_metric(candidate, 'coldMedianMs', after)
            set_metric(candidate, 'warmMedianMs', 18 if i == 0 else 10)
            candidate.update(beforeTrafficMiB=230 if i < 2 else 200, processReadySeconds=2.5)
        counts = regression.check(report(pairs), self.identity)
        self.assertEqual(dict(processReadySeconds=4, processToLastColdSeconds=0, coldMedianMs=3,
                              warmMedianMs=1, beforeTrafficMiB=2), counts)
        self.assertCountEqual(['coldMedianMs', 'processReadySeconds'], regression.failures(counts))
        self.assertEqual([], regression.failures(dict.fromkeys(BOUNDARIES, 2)))

    def test_both_package_identities_and_runtime_must_match(self):
        good = report(samples())
        for key in ('baselineSha256', 'candidateSha256', 'runtime', 'version'):
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                regression.check(good | {key: 'c' * 64 if key.endswith('Sha256') else '10.0.17'}, self.identity)
        previous = self.identity['StartupBaseline'] | dict(Version='1.0.0')
        with self.assertRaises(RuntimeError):
            regression.check(good, self.identity | dict(StartupBaseline=previous))
        for digest in ('a' * 64, 'z' * 64, 'b' * 63):
            with self.subTest(digest=digest), self.assertRaises(RuntimeError):
                regression.check(good | dict(candidateSha256=digest), self.identity | dict(ExecutableSha256=digest))

    def test_a_forged_summary_cannot_replace_paired_evidence(self):
        data = report(samples())
        for value in (-100, False):
            data['summary']['coldMedianMs']['pairedDelta']['median'] = value
            with self.subTest(value=value), self.assertRaises(RuntimeError):
                regression.check(data, self.identity)

    def test_verify_original_report_bytes_before_reading_pairs(self):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            data = json.dumps(report(samples()), indent=2).replace('\n', '\r\n').encode()
            path = root / 'startup.json'
            path.write_bytes(data)
            hashes = {'startup.json': hashlib.sha256(data).hexdigest()}
            identity = self.identity | dict(Runtime='10.0.16', MeasurementsSha256=hashes)
            pin = root / 'identity.json'
            pin.write_text(json.dumps(identity), encoding='utf-8')
            self.assertEqual(dict.fromkeys(BOUNDARIES, 0), regression.evaluate(root))
            path.write_bytes(data.replace(b'\r\n', b'\n'))
            with self.assertRaisesRegex(RuntimeError, 'digest'):
                regression.evaluate(root)
            path.write_bytes(data)
            pin.write_text(json.dumps(identity | dict(Runtime='10.0.17')), encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError, 'runtime'):
                regression.evaluate(root)
            pin.write_text('{"Version":"0",' + json.dumps(identity)[1:], encoding='utf-8')
            with self.assertRaisesRegex(RuntimeError, 'Duplicate'):
                regression.evaluate(root)

    def test_invalid_samples_fail_even_with_a_recomputed_summary(self):
        for side in startup.SIDES:
            for value in (True, False, float('nan'), float('inf'), -1, 0):
                pairs = samples()
                pairs[2][side]['batches'][1]['medianMs'] = value
                data = report(pairs)
                with self.subTest(side=side, value=value), self.assertRaises(RuntimeError):
                    regression.check(data, self.identity)
        for field, value in (('p95Ms', 179), ('p99Ms', 180)):
            pairs = samples()
            pairs[1]['candidate']['batches'][0][field] = value
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                regression.check(report(pairs), self.identity)

    def test_missing_trials_incomplete_pairs_and_wrong_order_fail(self):
        for key in ('runtime', 'pairs', 'summary'):
            data = report(samples())
            del data[key]
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                regression.check(data, self.identity)
        for remove in ('baseline', 'candidate', 'order'):
            data = report(samples())
            del data['pairs'][1][remove]
            with self.subTest(remove=remove), self.assertRaises(RuntimeError):
                regression.check(data, self.identity)
        data = report(samples())
        data['pairs'].pop()
        with self.assertRaises(RuntimeError):
            regression.check(data, self.identity)
        data = report(samples())
        data['pairs'][1]['order'].reverse()
        with self.assertRaises(RuntimeError):
            regression.check(data, self.identity)
