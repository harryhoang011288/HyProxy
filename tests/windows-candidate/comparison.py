"""Compare four candidate policies on identical loopback workloads with CSV enabled."""
from collections import Counter
import csv
import re
import time

import psutil

from measurement import arguments, measure
from capacity import INCOMPLETE, LIMIT, UPLOAD, check_csv
from hyproxy_fixtures_v1.cases import cases, controls
from hyproxy_fixtures_v1.loopback import Pilot, as_json, headers, policy, require
from hyproxy_fixtures_v1.performance import MODES, quantile, rss

DENIED = ('blocked', 403, 'waf')


def visit(client, site, request):
    label, method, path, body, media = request
    client.request(method, path, body, headers(site, media))
    response = client.getresponse()
    data = response.read()
    origin = response.getheader('X-Test-Origin')
    if response.status in (403, 503):
        require(site in ('Basic', 'Block') and not origin and response.getheader('Cache-Control') == 'no-store'
                and data == b"Access blocked. The request was blocked by the website's security policy.\n",
                'Unexpected denial or reload response')
        if response.status == 503:
            return INCOMPLETE
        require(label == 'marker-method' or (site == 'Block' and label == 'marker-block'),
                'Unexpected denial of benign traffic')
        return DENIED
    require(response.status == (201 if body else 200) and origin == 'fixture'
            and data == (body or b'{"reports":42}'), 'Unexpected response or altered upload')
    return 'forwarded', response.status, ''


def batch(app, proc, site, name, clients, rounds, requests, totals, version):
    before = app.origin.count

    def run(client, index):
        samples = []
        for i in range(rounds):
            request = requests[(index + i) % len(requests)]
            sent = time.perf_counter()
            outcome = visit(client, site, request)
            samples.append((outcome, (time.perf_counter() - sent) * 1000))
        return samples

    samples, elapsed, cost, peak = measure(app, proc, clients, run)
    times = [ms for _, ms in samples]
    ok = [ms for outcome, ms in samples if outcome[0] == 'forwarded']
    counts = Counter(outcome for outcome, _ in samples)
    each = clients * rounds // 3 if name == 'markers' else 0
    intended = each * {'Basic': 1, 'Block': 2}.get(site, 0)
    expected = clients * rounds - intended - counts[INCOMPLETE]
    require(counts[DENIED] == intended and ok and len(ok) == expected == app.origin.count - before,
            'Unexpected policy denial or backend dispatch count')

    # Wait for post-forward inspection to finish. Every batch fits in one 200-row Traffic response.
    prior = totals.total()
    totals.update(counts)
    app.completed_report(totals.total())
    live = app.api(f'live?after={prior}')
    rows = live['requests']
    require(live['version'] == version and all(r['site'] == site for r in rows)
            and Counter((r['result'], r['status'], r.get('denialReason') or '') for r in rows) == counts,
            'Traffic outcomes or active settings differ')
    matches = [r for r in rows if r.get('wafRule')]
    failures = Counter(r.get('wafFailureCategory') for r in matches if r['wafRule'] == 'inspectionError')
    require(all(r['wafVersion'] == version and r['path'] == '/…' and r['method'] == '…'
                and r['host'] == r['detail'] == '' for r in matches)
            and set(failures) <= {'busy', 'timeout'}, 'Unexpected failure or unredacted finding')
    if each:
        findings = {} if site == 'Off' else {('method', None, 200 if site == 'Detect' else 403): each}
        if site in ('Detect', 'Block'):
            findings['custom.PilotQuery', 3, 200] = each
            findings['custom.PilotBody', 5, 403 if site == 'Block' else 201] = each
        require(Counter((r['wafRule'], r.get('wafScore'), r['status']) for r in matches) == findings,
                'Marker scores or decisions differ')
    else:
        require(len(matches) == failures.total() and (site == 'Detect' or len(matches) == counts[INCOMPLETE]),
                'Unexpected WAF finding in normal traffic')
    return dict(mode=site, name=name, clients=clients, requests=len(times),
                expectedBackendCalls=expected, backendCalls=len(ok), intentional403=intended,
                incomplete503=counts[INCOMPLETE], incompleteDetections=failures.total() - counts[INCOMPLETE],
                failures=failures, detections=len(matches) - intended - counts[INCOMPLETE],
                seconds=round(elapsed, 6), rps=round(len(times) / elapsed, 1), okRps=round(len(ok) / elapsed, 1),
                p50Ms=quantile(times, .5), p95Ms=quantile(times, .95), p99Ms=quantile(times, .99),
                okP95Ms=quantile(ok, .95), okP99Ms=quantile(ok, .99),
                sampledPeakMiB=peak, proxyCpuSeconds=round(cost, 3))


def main():
    args = arguments(__doc__)
    basic = dict(allowedMethods=['GET', 'POST'], maxUrlBytes=8192, maxHeaderBytes=32768, maxBodyBytes=1048576)
    advanced = policy()['advanced']
    policies = {'Off': None, 'Basic': dict(basic, mode='block'),
                'Detect': dict(basic, mode='detect', advanced=advanced),
                'Block': dict(basic, mode='block', advanced=advanced)}
    normal = [r for r in cases(held_out=True) if r[0] in ('search-1', 'filter-1', 'order-1', 'form-1')]
    uploads = [('upload', 'POST', '/reports/upload', UPLOAD, 'multipart/form-data; boundary=FixtureBoundary')]
    markers = [r for r in controls() if r[0].startswith('marker-')]
    markers.append(('marker-method', 'PUT', '/reports', None, None))
    require(len(normal) == 4 and len(markers) == 3 and advanced['inspectionBytes'] == len(UPLOAD) == LIMIT
            and advanced['coreRuleSet'] and advanced['threshold'] == 5, 'Unexpected comparison fixtures')
    workloads = [('normal', 1, 128, normal), ('peak', 8, 16, normal),
                 ('uploads', 4, 12, uploads), ('markers', 2, 12, markers)]
    with Pilot(args.proxy, policies, csv=True, expected_version=args.version) as app:
        proc = psutil.Process(app.proc.pid)
        totals = Counter()
        version = app.api('config')['version']
        require(re.fullmatch('[0-9a-f]{16}', version), 'Invalid settings version')
        result = dict(platform=app.info(), settingsVersion=version, logicalCpus=psutil.cpu_count(),
                      csvEnabled=True, inspectionBytes=LIMIT, multipartBytes=len(UPLOAD), threshold=5,
                      beforeWarmupMiB=rss(proc), warmup=[], batches=[])
        for site in MODES:
            result['warmup'].append(batch(app, proc, site, 'warmup', 1, 15, normal + uploads, totals, version))
        # Rotate the starting mode. All policies share the same process and its working set.
        for i, (name, clients, rounds, requests) in enumerate(workloads):
            for site in MODES[i:] + MODES[:i]:
                row = batch(app, proc, site, name, clients, rounds, requests, totals, version)
                result['batches'].append(row)
                print(site, name, row['rps'], 'rps, p95 ms', row['p95Ms'], '503s', row['incomplete503'])
        report = app.completed_report(totals.total())
        all_rows = result['warmup'] + result['batches']
        for site in MODES:
            groups = [r for r in report if r['site'] == site]
            batches = [r for r in all_rows if r['mode'] == site]
            require(sum(g['detections'] for g in groups) == sum(r['detections'] for r in batches)
                    and sum(g['blocks'] for g in groups) == sum(r['intentional403'] + r['incomplete503'] for r in batches),
                    'Security counters differ')
        result.update(backendCallsIncludingWarmup=app.origin.count, csvRows=check_csv(app, totals))
        for key in ('requests', 'expectedBackendCalls', 'backendCalls', 'intentional403', 'incomplete503',
                    'incompleteDetections'):
            result[key] = sum(r[key] for r in result['batches'])
        methods = Counter()
        for path in app.work.rglob('traffic-*.csv'):
            with path.open(encoding='utf-8-sig', newline='') as stream:
                methods.update((r['site'], r['detail']) for r in csv.DictReader(stream) if r['detail'].endswith(' method'))
        require(methods == {('Basic', 'WAF block method'): 8, ('Detect', 'WAF detect method'): 8,
                            ('Block', 'WAF block method'): 8}, 'Method policy CSV mismatch')
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(as_json(result))


if __name__ == '__main__':
    main()
