"""Check paired startup budgets against a verified Windows CI evidence directory."""
import argparse
from decimal import Decimal
import hashlib
import json
import math
from pathlib import Path
import re
import sys

import startup
from hyproxy_fixtures_v1.loopback import require

# Increase in percent and in the metric's own units. Require both in the same pair.
BUDGETS = {
    'processReadySeconds': (15, 0.15),
    'processToLastColdSeconds': (15, 0.20),
    'coldMedianMs': (25, 20),
    'warmMedianMs': (35, 6),
    'beforeTrafficMiB': (10, 16),
}


def sample(trial, reference, version):
    values = startup.metrics(trial, reference, version)
    for key, number in values.items():
        require(type(number) in (int, float) and math.isfinite(number)
                and (number >= 0 if key.endswith(('Waits', 'WaitMs')) else number > 0),
                f'Invalid startup measurement for {key}')
    for row in trial['batches']:
        require(row['medianMs'] <= row['p95Ms'] <= row['p99Ms'], 'Invalid latency percentiles')
        require(not row.get('failures') and type(row['waits']) is int and row['waits'] <= row['requests'],
                'Invalid startup batch')
    return values


def over_budget(before, after, percent, absolute):
    # Decimal boundaries are inclusive. Binary float subtraction can turn 0.15 into 0.15000000000000002.
    baseline = Decimal(str(before))
    change = Decimal(str(after)) - baseline
    return change > Decimal(str(absolute)) and change * 100 > baseline * percent


def check(report, identity):
    try:
        version = report['version']
        baseline = identity['StartupBaseline']
        require(baseline['Version'] == identity['Version'] == version and re.fullmatch(r'\d+\.\d+\.\d+', version),
                'Incompatible package versions')
        for side, package in [('baseline', baseline), ('candidate', identity)]:
            digest = report[side + 'Sha256']
            require(re.fullmatch(r'[a-fA-F0-9]{64}', digest) and digest.lower() == package['ExecutableSha256'].lower(),
                    f'Startup {side} executable digest mismatch')
        require(report['candidateSha256'].lower() != report['baselineSha256'].lower(), 'Identical executables')
        pairs = report['pairs']
        reference = pairs[0]['baseline']
        require(report['runtime'] == reference['runtime'], 'Inconsistent startup runtime')
        # Compare JSON types too. Python otherwise accepts false in place of a measured zero.
        computed = startup.summarize(pairs, version)
        require(json.dumps(computed, sort_keys=True, allow_nan=False) ==
                json.dumps(report['summary'], sort_keys=True, allow_nan=False), 'Inconsistent startup summary')
        counts = dict.fromkeys(BUDGETS, 0)
        for pair in pairs:
            before, after = (sample(pair[side], reference, version) for side in startup.SIDES)
            for metric, limits in BUDGETS.items():
                if over_budget(before[metric], after[metric], *limits):
                    counts[metric] += 1
        return counts
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, ArithmeticError) as error:
        raise RuntimeError('Malformed startup comparison') from error


def failures(counts):
    return [metric for metric in BUDGETS if counts[metric] >= 3]


def decode(data):
    def unique(fields):
        result = dict(fields)
        require(len(result) == len(fields), 'Duplicate evidence key')
        return result

    return json.loads(data, object_pairs_hook=unique)


def evaluate(folder):
    identity = decode((folder / 'identity.json').read_bytes())
    data = (folder / 'startup.json').read_bytes()
    require(hashlib.sha256(data).hexdigest() == identity['MeasurementsSha256']['startup.json'].lower(),
            'Startup report digest mismatch')
    report = decode(data)
    require(identity['Runtime'] == report['runtime'], 'Package runtime mismatch')
    return check(report, identity)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('evidence', type=Path)
    args = parser.parse_args()
    try:
        counts = evaluate(args.evidence)
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as error:
        sys.exit(f'Invalid startup evidence. {error}')

    print('### Startup regression checks')
    print('CI fails when the same metric exceeds both limits in at least three of four pairs.\n')
    print('| Metric | Relative limit | Absolute limit | Pairs over both |')
    print('| --- | ---: | ---: | ---: |')
    for metric, (percent, absolute) in BUDGETS.items():
        print(f'| {metric} | {percent}% | {absolute} | {counts[metric]}/4 |')
    if failed := failures(counts):
        sys.exit('Startup regression in ' + ', '.join(failed) + '. Review startup.json in the candidate artifact.')


if __name__ == '__main__':
    main()
