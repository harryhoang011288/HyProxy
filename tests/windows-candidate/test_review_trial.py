"""Synthetic offline trial review checks."""
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

if __package__:
    from . import review_trial as tool
else:
    import review_trial as tool

EXAMPLE = Path(__file__).with_name('trial.example.json')


def ready(mode='detect'):
    case = json.loads(EXAMPLE.read_bytes())
    case['mode'] = mode
    case['review'] = dict(signedCandidate='confirmed', liveStaging='confirmed', rollbackTested='confirmed',
                          disjointLabels='confirmed', siteOwnerApprovalId=11, independentApprovalId=12)
    for name in ('calibration', 'holdout'):
        case[name].update(hours=24, legitimate=1000, controlRequests=1000, falsePositives=0,
                          limitEvents=0, errors=1, p95Ms=250, p99Ms=500, rps=20, peakMiB=1024)
    return case


class TrialTests(unittest.TestCase):
    def run_cli(self, *args):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = tool.main(list(map(str, args)))
        self.assertEqual('', stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual({'decision', 'approved', 'reasons'}, report.keys())
        self.assertIs(report['approved'], False)
        return code, report['decision'], report['reasons']

    def from_bytes(self, data):
        with TemporaryDirectory() as temporary:
            path = Path(temporary).resolve() / 'sensitive-trial-file.json'
            path.write_bytes(data)
            return self.run_cli(path)

    def test_example_holds_and_only_clean_windows_refer(self):
        self.assertEqual((1, 'hold'), self.run_cli(EXAMPLE)[:2])
        for mode, referral in [('detect', 'referLimitedBlock'), ('block', 'referExpansion')]:
            case = ready(mode)
            self.assertEqual((0, referral, []), self.from_bytes(json.dumps(case).encode()))
            case['calibration']['dispatchMismatches'] = 1
            self.assertEqual((1, 'hold' if mode == 'detect' else 'revert', ['calibration.dispatchMismatches']),
                             self.from_bytes(json.dumps(case).encode()))

    def test_all_review_evidence_is_required(self):
        for key, value in json.loads(EXAMPLE.read_bytes())['review'].items():
            with self.subTest(field=key):
                case = ready('block')
                case['review'][key] = value
                self.assertEqual({'decision': 'revert', 'approved': False, 'reasons': [key]}, tool.review_trial(case))

    def test_each_window_must_meet_every_limit_and_coverage_requirement(self):
        breaches = dict(hours=23, legitimate=999, controlRequests=999, uploads=0, api=0, preflight=0,
                        expectedBlocks=0, misses=1, falsePositives=1, limitEvents=1, incompleteInspections=1,
                        dispatchMismatches=1, controlDrift=1, errors=2, p95Ms=251, p99Ms=501, rps=19, peakMiB=1025)
        for window in ('calibration', 'holdout'):
            for key, value in breaches.items():
                with self.subTest(window=window, metric=key):
                    case = ready()
                    if key == 'legitimate':
                        case[window]['errors'] = 0
                    case[window][key] = value
                    self.assertEqual([window + '.' + key], tool.review_trial(case)['reasons'])

    def test_bursts_and_evidence_loss_cannot_be_averaged_away(self):
        for window in tool.WINDOWS:
            for mode, decision in [('detect', 'hold'), ('block', 'revert')]:
                for name in tool.WORKLOADS:
                    for breach in ('failures', 'tooFew', 'slow'):
                        with self.subTest(window=window, mode=mode, workload=name, breach=breach):
                            case = ready(mode)
                            sample = case[window]
                            sample.update(legitimate=2_000_000, controlRequests=2_000_000, errors=67)
                            result = sample['workloads'][name]
                            if breach == 'failures':
                                result['successful'] -= 67 if name == 'reload' else 1
                            elif breach == 'tooFew':
                                result['requests'] -= 1
                                result['successful'] -= 1
                            else:
                                result['p99Ms'] += 1000
                            self.assertEqual(dict(decision=decision, approved=False,
                                                  reasons=[f'{window}.workloads.{name}']), tool.review_trial(case))
                for key in ('overflow', 'missingOutcomes'):
                    case = ready(mode)
                    case[window][key] = 1
                    self.assertEqual([window + '.' + key], tool.review_trial(case)['reasons'])

    def test_workload_counts_require_complete_and_bounded_evidence(self):
        for window in tool.WINDOWS:
            for key, value in [('successful', True), ('successful', 25), ('requests', 1001), ('p99Ms', 0)]:
                case = ready()
                case[window]['workloads']['cold'][key] = value
                with self.assertRaises(ValueError):
                    tool.review_trial(case)
            for key in ('workloads', 'overflow', 'missingOutcomes'):
                case = ready()
                del case[window][key]
                with self.assertRaises(ValueError):
                    tool.review_trial(case)
            case = ready()
            del case[window]['workloads']['reload']
            with self.assertRaises(ValueError):
                tool.review_trial(case)
        case = ready()
        case['budget']['workloads']['cold']['minRequests'] = 0
        with self.assertRaises(ValueError):
            tool.review_trial(case)

    def test_critical_denials_override_allowances_for_both_kinds_of_match(self):
        for mode, decision in [('detect', 'hold'), ('block', 'revert')]:
            for metric in ('falsePositives', 'limitEvents'):
                case = ready(mode)
                case['budget'].update(maxFalsePositivesPer10000=10, maxLimitEventsPer10000=10)
                case['holdout'][metric] = 1
                self.assertEqual([], tool.review_trial(case)['reasons'])
                case['holdout']['criticalDenials'] = 1
                self.assertEqual({'decision': decision, 'approved': False, 'reasons': ['holdout.criticalDenials']},
                                 tool.review_trial(case))

    def test_no_rounding_or_pooling_across_windows(self):
        case = ready()
        case['budget']['minLegitimate'] = 999
        case['calibration']['legitimate'] = 5000
        case['holdout']['legitimate'] = 999
        self.assertEqual(['holdout.errors'], tool.review_trial(case)['reasons'])

    def test_invalid_identity_schema_and_counts(self):
        for path, value in [
            ('siteId', 2), ('controlId', True), ('mode', 'off'), ('candidateSha256', 'x' * 64),
            ('configSha256', '2' * 63), ('review.independentApprovalId', 11), ('review.liveStaging', True),
            ('calibration.sampleSha256', '4' * 64), ('budget.minHours', 0), ('budget.minControl', -1),
            ('budget.maxP99Ms', 249), ('budget.maxErrorsPer10000', 10000), ('holdout.p99Ms', 249),
            ('holdout.errors', 1001), ('holdout.misses', 6), ('holdout.controlDrift', 1001),
            ('holdout.incompleteInspections', 1006), ('holdout.dispatchMismatches', 1006),
            ('holdout.criticalDenials', 1), ('holdout.falsePositives', False), ('holdout.uploads', 1.0),
            ('holdout.api', 1001), ('holdout.hours', '24'), ('holdout.limitEvents', -1),
            ('body', 'private'), ('budget.headers', 'private'), ('review.owner', 'private'),
            ('holdout.path', 'private'), ('calibration', []), ('holdout', None),
        ]:
            with self.subTest(field=path):
                case = ready()
                group, _, key = path.rpartition('.')
                (case[group] if group else case)[key] = value
                with self.assertRaises(ValueError):
                    tool.review_trial(case)
        case = ready()
        del case['review']['rollbackTested']
        with self.assertRaises(ValueError):
            tool.review_trial(case)

    def test_bad_files_and_arguments_reveal_nothing(self):
        invalid = (2, 'invalid', ['invalidInput'])
        valid = json.dumps(ready()).encode()
        for payload in [valid.replace(b'"hours": 24', b'"hours": 24, "hours": 24'),
                        valid + b' ' * tool.MAX_BYTES, b'\xffprivate', b'{"private":', b'[' * 2000,
                        *[valid.replace(b'"hours": 24', b'"hours": ' + token)
                          for token in (b'NaN', b'Infinity', b'-Infinity', b'1e999')]]:
            self.assertEqual(invalid, self.from_bytes(payload))
        for args in [(), ('private', 'extra'), ('//private/folder',), (EXAMPLE.parent,)]:
            self.assertEqual(invalid, self.run_cli(*args))


if __name__ == '__main__':
    unittest.main()
