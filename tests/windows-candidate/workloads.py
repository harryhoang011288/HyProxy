"""Compare separate loopback workloads on this runner, including a same-binary control."""
from collections import Counter
import json
from statistics import median
import time

import psutil

import capacity
from hyproxy_fixtures_v1.loopback import Pilot, as_json, require
from hyproxy_fixtures_v1.performance import quantile, rss
from measurement import arguments, measure
from recovery import digest

PUBLIC = {'get': capacity.GET, 'json': capacity.POST, 'multipart': capacity.FILE}
WORKLOADS = (*PUBLIC, 'poll', 'edit')
# Each workload uses six fresh processes. Measure both orders, then repeat the baseline alone.
ORDERS = (('baseline', 'candidate'), ('candidate', 'baseline'), ('controlA', 'controlB'))
METRICS = ('bytesPerOperation', 'operationsPerSecond', 'p95Ms', 'sampledPeakMiB', 'proxyCpuSeconds')


def snapshot(app, proc):
    live = app.api('live?after=2147483647')
    return dict(workingSetMiB=rss(proc), version=live['version'], runtime=live['runtimeVersion'],
                requests=live['metrics']['day']['requests'], inspected=live['inspection']['completed'],
                backendCalls=app.origin.count, **live['memory'])


def result(before, after, samples, duration, cost, peak, public, settled=None):
    count = len(samples)
    require(count > 0 and duration > 0 and before['runtime'] == after['runtime'], 'Invalid measurement')
    expected = count if public else 0
    settled = settled or after
    for name in ('backendCalls', 'requests', 'inspected'):
        require(settled[name] - before[name] == expected, f'{name} count mismatch')
    allocated = after['totalAllocatedBytes'] - before['totalAllocatedBytes']
    gc = [a - b for a, b in zip(after['collections'], before['collections'], strict=True)]
    require(allocated >= 0 and len(gc) == 3 and min(gc) >= 0, 'Invalid GC counters')
    return dict(before=before, after=after, settled=settled, operations=count, seconds=duration,
                bytesPerOperation=allocated / count, operationsPerSecond=count / duration,
                p95Ms=quantile(samples, .95), sampledPeakMiB=peak, proxyCpuSeconds=cost, gcCollections=gc)


def trial(path, version, workload):
    policy = dict(mode='block', advanced=dict(coreRuleSet=True, inspectionBytes=capacity.LIMIT))
    require(workload in WORKLOADS, 'Unknown workload')
    public = workload in PUBLIC
    clients = 8 if public else 1
    with Pilot(path, {capacity.SITE: policy}, csv=True, expected_version=version) as app:
        proc = psutil.Process(app.proc.pid)
        config = app.api('config')
        site = config['config']['sites'][0]
        waf = site['waf']
        require(waf['mode'] == 'block' and waf['advanced']['coreRuleSet'] and
                waf['advanced']['inspectionBytes'] == capacity.LIMIT, 'Unexpected workload policy')
        edits = 0

        def operation(client):
            nonlocal edits
            if public:
                outcome, marker = capacity.visit(client, PUBLIC[workload])
                require(outcome[0] == 'forwarded' and marker == 0, 'Unexpected public response')
            elif workload == 'poll':
                live = app.api('live?after=0')
                require(live['version'] == config['version'] and not live['requests'], 'Unexpected poll result')
            else:
                edits += 1
                site['responseHeaders'] = {'X-Generation': '1'} if edits % 2 else {}
                saved = app.api('config', dict(config=config['config'], basedOn=config['version']), 'PUT')
                require(saved['version'] != config['version'], 'Edit did not change settings')
                config['version'] = saved['version']

        def run(rounds):
            def worker(client, index):
                timings = []
                for _ in range(rounds):
                    start = time.perf_counter()
                    operation(client)
                    timings.append((time.perf_counter() - start) * 1000)
                return timings
            return measure(app, proc, clients, worker, public=public)

        warm = len(run(4)[0])
        if public:
            require(not app.completed_report(warm), 'Unexpected warm-up finding')
        before = snapshot(app, proc)
        measured = run(128)
        # Capture the end counters before requesting reports or waiting for buffered CSV.
        after = snapshot(app, proc)
        total = warm + len(measured[0]) if public else 0
        if public:
            require(not app.completed_report(total), 'Unexpected inspection findings')
        # A response can reach the client before request accounting or publication completes.
        # Verify those counters separately without including polling in measured allocations.
        for _ in range(100):
            live = app.api('live?after=2147483647')
            routes = live['routes']
            if (routes['state'] == 'ready' and routes['committedRevision'] == routes['appliedRevision']
                    and live['version'] == config['version']):
                break
            time.sleep(.05)
        else:
            raise TimeoutError('Routes did not settle')
        health = live['inspection']
        require(not health['timeouts'] and not health['engineErrors'] and
                (not public or (health['preparation'] == 'succeeded' and health['engine'] == 'ready')),
                'Incomplete inspection')
        settled = snapshot(app, proc)
        row = result(before, after, *measured, public, settled)
        require(row['operations'] == clients * 128 and after['version'] == config['version'],
                'Operation or version mismatch')
        require(edits == (warm + row['operations'] if workload == 'edit' else 0), 'Edit mismatch')
        status = 200 if workload == 'get' else 201
        totals = Counter({('forwarded', status, ''): total}) if public else Counter()
        rows = capacity.check_csv(app, totals)
        return dict(platform=app.info(), clients=clients, warmupOperations=warm,
                    csvRowsIncludingWarmup=rows, editsIncludingWarmup=edits, **row)


def spread(values):
    return dict(median=median(values), minimum=min(values), maximum=max(values))


def summarize(trials):
    groups = {'baseline': ('baseline',), 'candidate': ('candidate',), 'control': ('controlA', 'controlB')}
    summary = {}
    for name, sides in groups.items():
        samples = [row for row in trials if row['side'] in sides]
        summary[name] = {metric: spread([row[metric] for row in samples]) for metric in METRICS}
        summary[name]['gcCollections'] = [spread([row['gcCollections'][g] for row in samples]) for g in range(3)]
    return summary


def run(args, record=lambda event: None):
    paths = dict(baseline=args.baseline, candidate=args.proxy, controlA=args.baseline, controlB=args.baseline)
    pins = {name: digest(path) for name, path in paths.items()}
    record(dict(version=args.version, sha256=pins, orders=ORDERS))
    reference = None
    samples, summary = {}, {}
    for workload in WORKLOADS:
        rows = []
        for pair, order in enumerate(ORDERS, 1):
            for side in order:
                print(workload, pair, side, flush=True)
                data = trial(paths[side], args.version, workload)
                conditions = (data['platform'], data['before']['runtime'])
                reference = reference or conditions
                require(reference == conditions, 'Platform or runtime changed')
                rows.append(dict(pair=pair, side=side, **data))
                record(dict(workload=workload, **rows[-1]))
        samples[workload] = rows
        summary[workload] = summarize(rows)
    require(all(digest(path) == pins[side] for side, path in paths.items()), 'Binary changed during measurement')
    return dict(version=args.version, sha256=pins, logicalCpus=psutil.cpu_count(), orders=ORDERS,
                inspectionBytes=capacity.LIMIT, samples=samples, summary=summary)


def main():
    args = arguments(__doc__, paired=True)
    # Keep completed trials if a later one fails. Never reuse an existing attempt.
    with args.output.with_suffix('.trials.jsonl').open('x', encoding='utf-8') as stream:
        def record(event):
            print(json.dumps(event, allow_nan=False), file=stream, flush=True)
        report = run(args, record)
    with args.output.open('x', encoding='utf-8') as output:
        output.write(as_json(report))


if __name__ == '__main__':
    main()
