"""Repeat the standard fixture and run matched GET bursts and sustained HTTP in separate fresh processes."""
from collections import Counter
import json
import sys
import time

import psutil

import capacity
from measurement import arguments, measure
from hyproxy_fixtures_v1.loopback import Pilot, as_json, require
from hyproxy_fixtures_v1.performance import quantile, rss

CLIENTS = 8
SECONDS = 60
IDLE_SECONDS = 5
# Synthetic CI guardrails. Each operator must choose independent limits for a site trial.
BUDGET = dict(minOkRps=20, maxP95Ms=250, maxP99Ms=500, maxPeakMiB=1024)
WORKLOAD = (capacity.GET, capacity.POST, capacity.FILE)


def check_trials(trials):
    require(len(trials) == 5, 'Expected five complete capacity trials')
    for trial in trials:
        require(all(trial[k] == trials[0][k] for k in
                    ('platform', 'runtime', 'logicalCpus', 'mode', 'inspectionBytes', 'jsonBytes', 'multipartBytes')),
                'Trial conditions changed')
        require(trial['csvRows'] == trial['backendCalls'] == 600 and
                [(r['name'], r['requests'], r['backendCalls']) for r in trial['batches']] ==
                [('coldGet', 24, 24), ('warmup', 64, 64), ('warmGetJson', 192, 192),
                 ('warmMultipart', 128, 128), ('reload', 192, 192)], 'Incomplete capacity trial')
        require(all(not b['incomplete503'] and not b['reload503'] for b in trial['batches']),
                'Unexpected capacity failure')


def check_sustained(run):
    require(run['seconds'] >= SECONDS and run['edits'] >= 10 and min(run['get'], run['json'], run['multipart']) > 0,
            'Incomplete sustained workload')
    require(run['requests'] == run['get'] + run['json'] + run['multipart'] == run['backendCalls']
            == run['csvRows'] == run['inspected'], 'Sustained dispatch or inspection count mismatch')
    require(run['reload503s'] == run['incomplete503s'] == 0, 'Unexpected sustained 503')
    require(run['okRps'] >= BUDGET['minOkRps'] and run['p95Ms'] <= BUDGET['maxP95Ms']
            and run['p99Ms'] <= BUDGET['maxP99Ms'] and run['sampledPeakMiB'] <= BUDGET['maxPeakMiB'],
            'Sustained performance outside the fixture budget')


def burst_inspection(before, after):
    inspected = after['completed'] - before['completed']
    require(inspected == 24 and after['preparation'] == 'succeeded' and after['engine'] == 'ready'
            and not after['timeouts'] and not after['engineErrors'], 'Incomplete burst inspection')
    start, end = before['queue'], after['queue']
    waits = end['waits'] - start['waits']
    total = end['totalWaitMs'] - start['totalWaitMs']
    require(end['active'] == end['depth'] == end['full'] == end['expired'] == end['cancelled'] == 0
            and start['permits'] == end['permits'] and start['queueLimit'] == end['queueLimit']
            and start['peakDepth'] <= end['peakDepth'] <= end['queueLimit']
            and start['maxWaitMs'] <= end['maxWaitMs'] and 0 <= waits <= inspected and total >= 0
            and (waits or total == 0), 'Unexpected burst queue counters')
    # Maximum wait and peak depth are process high-water marks. Only additive counters can be differenced.
    result = dict(inspected=inspected, waits=waits, totalWaitMs=total,
                  meanWaitMs=total / waits if waits else None, queueSinceStart=end)
    # Older startup baselines omit this counter. Preparation and queue waits are outside evaluation time.
    if 'totalEvaluationMs' in before or 'totalEvaluationMs' in after:
        previous, current = before.get('totalEvaluationMs'), after.get('totalEvaluationMs')
        require(all(type(v) in (int, float) and 0 <= v <= sys.float_info.max for v in (previous, current))
                and (previous == 0) == (before['completed'] == 0) and current > previous,
                'Invalid burst evaluation timing')
        elapsed = current - previous
        result.update(totalEvaluationMs=elapsed, meanEvaluationMs=elapsed / inspected)
    return result


def matched_bursts(args, *, measure_startup=False):
    policy = dict(mode='block', advanced=dict(coreRuleSet=True, inspectionBytes=capacity.LIMIT))
    started = time.perf_counter()
    with Pilot(args.proxy, {capacity.SITE: policy}, csv=True, expected_version=args.version,
               measure_startup=measure_startup) as app:
        config = app.api('config')
        ready = round(time.perf_counter() - started, 3)
        waf = config['config']['sites'][0]['waf']
        require(waf['mode'] == 'block' and waf['advanced']['coreRuleSet']
                and waf['advanced']['inspectionBytes'] == capacity.LIMIT, 'Unexpected burst policy')
        proc = psutil.Process(app.proc.pid)
        live = app.api('live?after=0')
        require(live['inspection']['completed'] == app.origin.count == 0 and not live['requests'],
                'Unexpected traffic before cold burst')
        result = dict(platform=app.info(), runtime=live['runtimeVersion'], fixtureReadySeconds=ready,
                      beforeTrafficMiB=rss(proc), batches=[])
        if measure_startup:
            result.update(processReadySeconds=round(app.process_ready_seconds, 6), logicalCpus=psutil.cpu_count(),
                          mode=waf['mode'], inspectionBytes=waf['advanced']['inspectionBytes'])

        def cold_finished(finished):
            # Last client socket closed, before the polling and CSV reconciliation below.
            result['processToLastColdSeconds'] = round(finished - app.launched_at, 6)

        totals = Counter()
        for name in ('coldGet', 'warmGet'):
            # Each batch opens fresh sockets and releases all 24 clients at the same barrier.
            previous = live['inspection']
            row = capacity.batch(app, proc, name, 24, 1, [capacity.GET], totals, config,
                                 cold_finished if measure_startup and name == 'coldGet' else None)
            live = app.api(f'live?after={totals.total()}')
            require(live['routes']['state'] == 'ready' and live['version'] == config['version']
                    and live['metrics']['day']['requests'] == totals.total(), 'Burst route or traffic mismatch')
            row.update(burst_inspection(previous, live['inspection']))
            result['batches'].append(row)
            print(name, 'median ms', row['medianMs'], 'p99 ms', row['p99Ms'], 'queue waits', row['waits'])
        result.update(csvRows=capacity.check_csv(app, totals), backendCalls=app.origin.count)
        require(result['csvRows'] == result['backendCalls'] == live['inspection']['completed'] == 48,
                'Burst dispatch, CSV or inspection count mismatch')
        return result


def sustained(args):
    policy = dict(mode='block', advanced=dict(coreRuleSet=True, inspectionBytes=capacity.LIMIT))
    with Pilot(args.proxy, {capacity.SITE: policy}, csv=True, expected_version=args.version) as app:
        proc = psutil.Process(app.proc.pid)
        config = app.api('config')
        site = config['config']['sites'][0]
        require(site['waf']['mode'] == 'block' and site['waf']['advanced']['coreRuleSet']
                and site['waf']['advanced']['inspectionBytes'] == capacity.LIMIT, 'Unexpected sustained policy')
        snapshots = []

        def snapshot():
            status = app.api('live?after=2147483647')
            snapshots.append(dict(workingSetMiB=rss(proc), **status['memory']))
            return status

        snapshot()
        edits = 0

        def run(client, index):
            nonlocal edits
            # Only the writer changes settings. Other clients keep their connections and continue forwarding.
            start = time.perf_counter()
            samples = []
            while time.perf_counter() - start < SECONDS:
                if index == 0 and time.perf_counter() - start >= (edits + 1) * 3:
                    snapshot()
                    edits += 1
                    site['responseHeaders'] = {'X-Generation': '1'} if edits % 2 else {}
                    saved = app.api('config', dict(config=config['config'], basedOn=config['version']), 'PUT')
                    require(saved['version'] != config['version'], 'No settings change')
                    config['version'] = saved['version']
                kind = (index + len(samples)) % len(WORKLOAD)
                before = time.perf_counter()
                result, marker = capacity.visit(client, WORKLOAD[kind])
                ms = (time.perf_counter() - before) * 1000
                require(result[0] != 'forwarded' or index != 0 or marker == edits % 2,
                        f'Stale response marker after edit {edits}, got generation {marker}')
                samples.append((result, kind, ms))
            return samples

        samples, duration, cost, peak = measure(app, proc, CLIENTS, run)
        findings = app.completed_report(len(samples))
        live = snapshot()
        require(live['routes']['state'] == 'ready' and live['version'] == config['version']
                and live['metrics']['day']['requests'] == len(samples), 'Route or traffic totals differ')
        health = live['inspection']
        outcomes = Counter(sample[0] for sample in samples)
        require(not findings and all(key[0] == 'forwarded' for key in outcomes),
                f'Sustained outcomes {dict(outcomes)}, timeouts {health["timeouts"]}, engine errors '
                f'{health["engineErrors"]}, queue {health["queue"]}, route state {live["routes"]["state"]}')
        require(health['preparation'] == 'succeeded' and health['engine'] == 'ready'
                and not health['timeouts'] and not health['engineErrors'], 'Incomplete CRS evaluation')
        kinds = Counter(sample[1] for sample in samples)
        timings = [sample[2] for sample in samples]
        rows = capacity.check_csv(app, outcomes)
        time.sleep(IDLE_SECONDS)
        snapshot()
        collections = [end - start for start, end in zip(snapshots[0]['collections'], snapshots[-1]['collections'])]
        result = dict(seconds=duration, clients=CLIENTS, requests=len(samples), edits=edits, get=kinds[0],
                      json=kinds[1], multipart=kinds[2], csvRows=rows, backendCalls=app.origin.count,
                      reload503s=outcomes[capacity.RELOAD], incomplete503s=outcomes[capacity.INCOMPLETE],
                      inspected=health['completed'], queue=health['queue'], proxyCpuSeconds=round(cost, 3),
                      okRps=len(samples) / duration, p95Ms=quantile(timings, .95), p99Ms=quantile(timings, .99),
                      sampledPeakMiB=peak, gcCollections=collections, idleSeconds=IDLE_SECONDS,
                      before=snapshots[0], afterLoad=snapshots[-2], afterIdle=snapshots[-1],
                      sampledPeakManagedBytes=max(row['managedBytes'] for row in snapshots))
        check_sustained(result)
        return result


def main():
    args = arguments(__doc__)
    # Invoke-Candidate has just created capacity.json for this exact executable in its private results folder.
    first = json.loads(args.output.with_name('capacity.json').read_bytes())
    repeats = [capacity.run(args) for _ in range(4)]
    check_trials([first, *repeats])
    bursts = matched_bursts(args)
    require(all(bursts[k] == first[k] for k in ('platform', 'runtime')), 'Burst fixture changed')
    run = sustained(args)
    print('Five full capacity trials. Sustained HTTP forwards', run['backendCalls'], 'edits', run['edits'])
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(as_json(dict(additionalTrials=repeats, matchedBursts=bursts, sustained=run, budget=BUDGET)))


if __name__ == '__main__':
    main()
