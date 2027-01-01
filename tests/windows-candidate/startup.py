"""Compare two verified builds with alternating fresh-process pairs on this runner."""
import re
from statistics import median
from types import SimpleNamespace

from capacity import LIMIT
from endurance import matched_bursts
from measurement import arguments
from hyproxy_fixtures_v1.loopback import as_json, require
from recovery import digest

SIDES = ('baseline', 'candidate')
ORDERS = (SIDES, SIDES[::-1]) * 2


def metrics(trial, reference, version):
    require(all(trial[k] == reference[k] for k in ('platform', 'runtime', 'logicalCpus', 'mode', 'inspectionBytes'))
            and trial['platform']['version'] == version and re.fullmatch(r'10\.0\.[0-9]+', trial['runtime'])
            and trial['mode'] == 'block' and trial['inspectionBytes'] == LIMIT, 'Incompatible startup fixtures')
    require(trial['backendCalls'] == trial['csvRows'] == 48 and
            [row['name'] for row in trial['batches']] == ['coldGet', 'warmGet'], 'Incomplete burst pair')
    require(0 < trial['processReadySeconds'] <= trial['fixtureReadySeconds']
            and trial['processReadySeconds'] < trial['processToLastColdSeconds'], 'Invalid startup timing')
    result = {k: trial[k] for k in ('processReadySeconds', 'fixtureReadySeconds', 'processToLastColdSeconds',
                                    'beforeTrafficMiB')}
    limits = reference['batches'][0]['queueSinceStart']
    for prefix, row in zip(('cold', 'warm'), trial['batches']):
        queue = row['queueSinceStart']
        require(all(queue[k] == limits[k] for k in ('permits', 'queueLimit')), 'Inspection limits changed')
        require(row['clients'] == row['requests'] == row['backendCalls'] == row['inspected'] == 24
                and row['incomplete503'] == row['reload503'] == 0, 'Incomplete startup batch')
        for field in ('medianMs', 'p95Ms', 'p99Ms', 'waits', 'totalWaitMs'):
            result[prefix + field[0].upper() + field[1:]] = row[field]
    return result


def summarize(pairs, version):
    require(tuple(tuple(pair['order']) for pair in pairs) == ORDERS, 'Expected four alternating startup pairs')
    values = {side: [metrics(pair[side], pairs[0]['baseline'], version) for pair in pairs] for side in SIDES}

    def stats(samples):
        return dict(min=min(samples), median=median(samples), max=max(samples))

    # Keep observations paired. The median of differences can differ from the difference of medians.
    summary = {}
    for key in values['baseline'][0]:
        before, after = ([trial[key] for trial in values[side]] for side in SIDES)
        summary[key] = dict(baseline=stats(before), candidate=stats(after),
                            pairedDelta=stats([round(b - a, 6) for a, b in zip(before, after)]))
    return summary


def run(args):
    paths = dict(baseline=args.baseline, candidate=args.proxy)
    hashes = {side: digest(path) for side, path in paths.items()}
    require(hashes['baseline'] != hashes['candidate'], 'Expected different baseline and candidate binaries')
    require((args.baseline.suffix.lower() == '.dll') == (args.proxy.suffix.lower() == '.dll'),
            'Compare two DLLs or two executables')
    pairs = []
    for index, order in enumerate(ORDERS, 1):
        pair = dict(order=order)
        for side in order:
            print('Startup pair', index, side)
            build = SimpleNamespace(proxy=paths[side], version=args.version)
            pair[side] = matched_bursts(build, measure_startup=True)
        pairs.append(pair)
    require(all(digest(path) == hashes[side] for side, path in paths.items()), 'Startup binary changed')
    return dict(version=args.version, runtime=pairs[0]['baseline']['runtime'],
                baselineSha256=hashes['baseline'], candidateSha256=hashes['candidate'],
                pairs=pairs, summary=summarize(pairs, args.version))


def main():
    args = arguments(__doc__, paired=True)
    result = run(args)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(as_json(result))


if __name__ == '__main__':
    main()
