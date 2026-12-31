"""Review local aggregate trial evidence. Attestations require independent human verification."""
import json
import os
from pathlib import Path
import re
import stat
import sys

MAX_BYTES = 8192
WINDOWS = ('calibration', 'holdout')
ATTESTATIONS = ('signedCandidate', 'liveStaging', 'rollbackTested', 'disjointLabels')
APPROVERS = ('siteOwnerApprovalId', 'independentApprovalId')
MINIMUM = {'hours': 'minHours', 'legitimate': 'minLegitimate',
           'controlRequests': 'minControl', 'rps': 'minRps'}
MAXIMUM = {'p95Ms': 'maxP95Ms', 'p99Ms': 'maxP99Ms', 'peakMiB': 'maxPeakMiB'}
RATES = {'falsePositives': 'maxFalsePositivesPer10000',
         'limitEvents': 'maxLimitEventsPer10000', 'errors': 'maxErrorsPer10000'}
COVERAGE = ('uploads', 'api', 'preflight')
WORKLOADS = ('cold', 'peak', 'upload', 'reload')
ZERO = ('overflow', 'missingOutcomes', 'criticalDenials', 'misses', 'incompleteInspections', 'dispatchMismatches', 'controlDrift')


def require(valid):
    if not valid:
        raise ValueError('Invalid trial record')


def unique_object(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names))


def integer(value, minimum=0, maximum=2**63 - 1):
    require(type(value) is int and minimum <= value <= maximum)


def digest(value):
    require(type(value) is str and re.fullmatch('[0-9a-fA-F]{64}', value))
    return value.lower()


def load_trial(filename):
    # Read one small, regular file. Reject network paths, links and Windows reparse points.
    require(not filename.startswith(('//', '\\\\')))
    path = Path(filename).absolute()
    if os.name == 'nt':
        import ctypes
        require(re.fullmatch('[A-Za-z]:', path.drive) and ':' not in str(path)[2:])
        require(ctypes.windll.kernel32.GetDriveTypeW(path.anchor) == 3)  # Local fixed drive
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and
                not getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)
    require(stat.S_ISREG(info.st_mode) and info.st_size <= MAX_BYTES)
    with path.open('rb') as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES)
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique_object)


def check_window(sample, budget):
    fields(sample, ('sampleSha256', 'workloads', 'expectedBlocks', *COVERAGE, *ZERO, *MINIMUM, *MAXIMUM, *RATES))
    for key in sample.keys() - {'sampleSha256', 'workloads'}:
        integer(sample[key], minimum=1 if key in MAXIMUM else 0)
    legitimate = sample['legitimate']
    total = legitimate + sample['expectedBlocks']
    require(all(sample[k] <= legitimate for k in (*COVERAGE, 'errors', 'rps')))
    require(sample['criticalDenials'] <= sample['falsePositives'] + sample['limitEvents'] <= legitimate)
    require(sample['misses'] <= sample['expectedBlocks'] and sample['controlDrift'] <= sample['controlRequests'])
    require(sample['incompleteInspections'] <= total and sample['dispatchMismatches'] <= total)
    require(sample['p95Ms'] <= sample['p99Ms'])

    # Evaluate both windows separately. Never round a borderline breach into a pass.
    reasons = [k for k in (*COVERAGE, 'expectedBlocks') if not sample[k]]
    reasons.extend(k for k in ZERO if sample[k])
    reasons.extend(k for k, limit in MINIMUM.items() if sample[k] < budget[limit])
    reasons.extend(k for k, limit in MAXIMUM.items() if sample[k] > budget[limit])
    reasons.extend(k for k, limit in RATES.items() if sample[k] * 10000 > legitimate * budget[limit])
    # Success across the whole window can hide a failed burst. Require a complete result for each.
    workloads = sample['workloads']
    fields(workloads, WORKLOADS)
    for name in WORKLOADS:
        result = workloads[name]
        target = budget['workloads'][name]
        fields(result, ('requests', 'successful', 'p99Ms'))
        integer(result['requests'], maximum=legitimate)
        integer(result['successful'], maximum=result['requests'])
        integer(result['p99Ms'], 1)
        if (result['requests'] < target['minRequests'] or result['successful'] != result['requests']
                or result['p99Ms'] > target['maxP99Ms']):
            reasons.append('workloads.' + name)
    if workloads['upload']['requests'] > sample['uploads'] and 'uploads' not in reasons:
        reasons.append('uploads')
    return reasons


def review_trial(trial):
    fields(trial, ('candidateSha256', 'configSha256', 'siteId', 'controlId', 'mode', 'review', 'budget', *WINDOWS))
    require(trial['mode'] in ('detect', 'block'))
    integer(trial['siteId'], 1)
    integer(trial['controlId'], 1)
    require(trial['siteId'] != trial['controlId'])
    digests = [digest(trial['candidateSha256']), digest(trial['configSha256'])]

    review = trial['review']
    fields(review, (*ATTESTATIONS, *APPROVERS))
    for key in ATTESTATIONS:
        require(review[key] in ('pending', 'confirmed'))
    for key in APPROVERS:
        integer(review[key])
    require(not review['siteOwnerApprovalId'] or review['siteOwnerApprovalId'] != review['independentApprovalId'])
    reasons = [key for key in ATTESTATIONS if review[key] == 'pending']
    reasons.extend(key for key in APPROVERS if not review[key])

    budget = trial['budget']
    fields(budget, ('workloads', *MINIMUM.values(), *MAXIMUM.values(), *RATES.values()))
    fields(budget['workloads'], WORKLOADS)
    for target in budget['workloads'].values():
        fields(target, ('minRequests', 'maxP99Ms'))
        integer(target['minRequests'], 1)
        integer(target['maxP99Ms'], 1)
    for key in (*MINIMUM.values(), *MAXIMUM.values()):
        integer(budget[key], 1)
    for key in RATES.values():
        integer(budget[key], 0, 9999)
    require(budget['maxP95Ms'] <= budget['maxP99Ms'])

    for name in WINDOWS:
        sample = trial[name]
        reasons.extend(f'{name}.{key}' for key in check_window(sample, budget))
        digests.append(digest(sample['sampleSha256']))
    require(len(set(digests)) == len(digests))

    if trial['mode'] == 'detect':
        decision = 'hold' if reasons else 'referLimitedBlock'
    else:
        decision = 'revert' if reasons else 'referExpansion'
    return {'decision': decision, 'approved': False, 'reasons': reasons}


def main(args):
    try:
        require(len(args) == 1 and not args[0].startswith('-'))
        result = review_trial(load_trial(args[0]))
    except (ValueError, OSError, RecursionError, OverflowError):
        # No paths, keys, identifiers, submitted values or exception messages in reports.
        result = {'decision': 'invalid', 'approved': False, 'reasons': ['invalidInput']}
        code = 2
    else:
        code = 1 if result['reasons'] else 0
    print(json.dumps(result, separators=(',', ':')))
    return code


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
