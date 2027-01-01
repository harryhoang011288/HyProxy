"""Short synthetic Block-mode measurements against a private loopback fixture only."""
from collections import Counter
import csv
import re
from statistics import median
import time

import psutil

from measurement import arguments, measure
from hyproxy_fixtures_v1.loopback import LOOP, Pilot, as_json, headers, require
from hyproxy_fixtures_v1.performance import BODY, quantile, rss

SITE = 'Capacity'
LIMIT = 65536
PREFIX = (b'--FixtureBoundary\r\nContent-Disposition: form-data; name="item"; filename="example.txt"\r\n'
          b'Content-Type: text/plain\r\n\r\n')
SUFFIX = b'\r\n--FixtureBoundary--\r\n'
UPLOAD = PREFIX + b'Z' * (LIMIT - len(PREFIX) - len(SUFFIX)) + SUFFIX
GET = ('GET', None, headers(SITE))
POST = ('POST', BODY, headers(SITE, 'application/json'))
FILE = ('POST', UPLOAD, headers(SITE, 'multipart/form-data; boundary=FixtureBoundary'))
INCOMPLETE = ('blocked', 503, 'waf')
RELOAD = ('reloading', 503, '')
WARM_OUTCOMES = {
    'warmup': {('forwarded', 201, ''): 64},
    'warmGetJson': {('forwarded', 200, ''): 96, ('forwarded', 201, ''): 96},
    'warmMultipart': {('forwarded', 201, ''): 128},
}


def visit(client, request):
    method, body, fields = request
    client.request(method, '/reports', body, fields)
    response = client.getresponse()
    data = response.read()
    origin = response.getheader('X-Test-Origin')
    if response.status == 503:
        require(not origin and response.getheader('Cache-Control') == 'no-store', 'Unexpected 503 source')
        if data == b'Site settings changed. Please try again.\n':
            return RELOAD, None
        require(data == b"Access blocked. The request was blocked by the website's security policy.\n",
                'Unexpected service unavailable response')
        return INCOMPLETE, None
    require(response.status == (201 if body else 200) and origin == 'fixture'
            and data == (body or b'{"reports":42}'), 'Unexpected response or altered upload')
    marker = response.getheader('X-Generation')
    require(marker in (None, '1'), 'Unexpected settings generation')
    return ('forwarded', response.status, ''), int(marker is not None)


def batch(app, proc, name, clients, rounds, requests, totals, config, on_finished=None):
    # At most 200 requests per batch so the live API can verify every decision.
    before = app.origin.count
    versions = [config['version']]

    def run(client, index):
        samples = []
        previous = 0
        for i in range(rounds):
            if name == 'reload' and index == 0 and i == rounds // 4:
                # One writer changes only the response marker while other clients continue.
                config['config']['sites'][0]['responseHeaders'] = {'X-Generation': '1'}
                updated = app.api('config', dict(config=config['config'], basedOn=versions[0]), 'PUT')
                versions.append(updated['version'])
            start = time.perf_counter()
            outcome, generation = visit(client, requests[(i + index) % len(requests)])
            samples.append((outcome, generation, (time.perf_counter() - start) * 1000))
            if name == 'reload' and generation is not None:
                # Only the writer knows precisely which requests preceded and followed the save.
                require(generation >= previous and (index != 0 or generation == int(i >= rounds // 4)),
                        f'Unexpected response generation {generation} for client {index}, request {i + 1}')
                previous = generation
        return samples

    samples, elapsed, cost, peak = measure(app, proc, clients, run, on_finished)
    counts = Counter(outcome for outcome, _, _ in samples)
    times = [ms for _, _, ms in samples]
    ok = [ms for _, generation, ms in samples if generation is not None]
    generations = Counter(g for _, g, _ in samples if g is not None)
    dispatched = app.origin.count - before
    require(all(re.fullmatch('[0-9a-f]{16}', v) for v in versions), 'Invalid settings version')
    if name != 'reload':
        require(len(times) == clients * rounds and ok and dispatched == len(ok),
                'Missing successes or backend count mismatch')
        require(set(generations) == {0} and not counts[RELOAD], 'Unexpected reload')

    prior = totals.total()
    totals.update(counts)
    report = app.completed_report(totals.total())
    require(sum(r['blocks'] for r in report) == totals[INCOMPLETE]
            and all(r['site'] == SITE and r['rule'] == 'inspectionError' and not r['detections'] for r in report),
            'Unexpected WAF decision')
    live = app.api(f'live?after={prior}')
    rows = live['requests']
    require(live['version'] == versions[-1] and
            Counter((r['result'], r['status'], r.get('denialReason') or '') for r in rows) == counts,
            'Traffic outcomes or active settings differ')
    failed = [r for r in rows if r.get('wafRule')]
    reasons = Counter(r.get('wafFailureCategory') for r in failed)
    require(len(failed) == counts[INCOMPLETE] and set(reasons) <= {'busy', 'timeout'}
            and all(r['wafVersion'] in versions and r['result'] == 'blocked' for r in failed),
            'Unexpected inspection failure or version')
    if name in ('coldGet', 'warmGet'):
        require(before == (0 if name == 'coldGet' else 24) and clients == 24 and rounds == 1
                and requests == [GET] and counts == {('forwarded', 200, ''): 24}
                and all(r['site'] == SITE for r in rows),
                f'{name} requires 24 forwards, got {len(ok)}, {counts[INCOMPLETE]} incomplete 503s '
                f'and {counts[RELOAD]} reload 503s, inspection failures {dict(reasons)}')
    elif name == 'reload':
        require(clients == 8 and rounds == 24 and dispatched == len(ok) == 192
                and counts == {('forwarded', 200, ''): 96, ('forwarded', 201, ''): 96}
                and len(set(versions)) == 2 and set(generations) == {0, 1}
                and all(r['site'] == SITE for r in rows),
                f'Reload requires 192 forwards across two generations, got {len(ok)} forwards, '
                f'{dispatched} backend calls, {counts[RELOAD]} reload 503s, {counts[INCOMPLETE]} incomplete 503s, '
                f'inspection failures {dict(reasons)}, {len(set(versions))} versions, generations {dict(generations)}')
    else:
        # Reconciled failures still fail the standard workload, even during warmup.
        require(name in WARM_OUTCOMES, 'Unknown capacity batch')
        expected = WARM_OUTCOMES[name]
        require(counts == expected and dispatched == sum(expected.values())
                and all(r['site'] == SITE for r in rows),
                f'{name} requires {sum(expected.values())} forwards in the expected status mix, '
                f'backend calls {dispatched}, incomplete 503s {counts[INCOMPLETE]}, '
                f'inspection failures {dict(reasons)}')
    return dict(name=name, clients=clients, requests=len(times), backendCalls=len(ok),
                incomplete503=counts[INCOMPLETE], reload503=counts[RELOAD], failures=reasons,
                versions=versions, generationCalls=[generations[i] for i in range(len(versions))],
                seconds=round(elapsed, 5), rps=round(len(times) / elapsed, 1), okRps=round(len(ok) / elapsed, 1),
                medianMs=round(median(times), 3), p95Ms=quantile(times, .95), p99Ms=quantile(times, .99),
                okP95Ms=quantile(ok, .95), okP99Ms=quantile(ok, .99),
                sampledPeakMiB=peak, proxyCpuSeconds=round(cost, 3))


def check_csv(app, totals):
    for _ in range(100):
        rows = []
        for path in app.work.rglob('traffic-*.csv'):
            with path.open(encoding='utf-8-sig', newline='') as stream:
                rows.extend(csv.DictReader(stream))
        if len(rows) >= totals.total() and all(r.get('denial_reason') is not None for r in rows):
            require(Counter((r['result'], int(r['status']), r['denial_reason']) for r in rows) == totals
                    and sum(r['detail'] == 'WAF block inspectionError' for r in rows) == totals[INCOMPLETE],
                    'Traffic CSV mismatch')
            return len(rows)
        time.sleep(.1)
    raise TimeoutError('Missing traffic CSV rows')


def run(args):
    policy = dict(mode='block', advanced=dict(coreRuleSet=True, inspectionBytes=LIMIT))
    started = time.perf_counter()
    with Pilot(args.proxy, {SITE: policy}, csv=True, expected_version=args.version) as app:
        config = app.api('config')
        ready = round(time.perf_counter() - started, 3)
        print('Fixture ready in', ready, 'seconds')
        site = config['config']['sites'][0]
        require(site['servers'][0]['address'].rstrip('/') == f'http://{LOOP}:{app.origin.server_port}'
                and site['waf']['mode'] == 'block' and site['waf']['advanced']['coreRuleSet']
                and site['waf']['advanced']['inspectionBytes'] == LIMIT, 'Unexpected fixture policy or origin')
        proc = psutil.Process(app.proc.pid)
        totals = Counter()
        runtime = app.api('live?after=0')['runtimeVersion']
        require(re.fullmatch(r'10\.0\.[0-9]+', runtime), 'Unexpected running .NET version')
        result = dict(platform=app.info(), runtime=runtime, logicalCpus=psutil.cpu_count(), fixtureReadySeconds=ready,
                      beforeTrafficMiB=rss(proc),
                      mode='loopback HTTP, CRS Block, CSV enabled', inspectionBytes=LIMIT,
                      jsonBytes=len(BODY), multipartBytes=len(UPLOAD), batches=[])
        for name, clients, rounds, requests in [('coldGet', 24, 1, [GET]), ('warmup', 4, 16, [POST, FILE]),
                                                ('warmGetJson', 8, 24, [GET, POST]),
                                                ('warmMultipart', 8, 16, [FILE]), ('reload', 8, 24, [GET, POST])]:
            row = batch(app, proc, name, clients, rounds, requests, totals, config)
            result['batches'].append(row)
            print(name, row['backendCalls'], '/', row['requests'], 'forwarded, p99 ms', row['p99Ms'])
        result.update(csvRows=check_csv(app, totals), backendCalls=app.origin.count)
    return result


def main():
    args = arguments(__doc__)
    result = run(args)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(as_json(result))


if __name__ == '__main__':
    main()
