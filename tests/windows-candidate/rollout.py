"""Rehearse a synthetic two-site WAF rollout and rollback on loopback only."""
from collections import Counter, defaultdict
from contextlib import closing
from copy import deepcopy
from http.client import HTTPConnection
import re
import time

from measurement import arguments
from hyproxy_fixtures_v1.cases import cases, controls
from hyproxy_fixtures_v1.loopback import LOOP, Pilot, as_json, headers, policy, require

SITES = ('Trial', 'Control')
BASE, TUNED = 65536, 98304
# First rule, score and denial in Block mode. The low score must still dispatch.
CHECKS = {
    'marker-below': ('custom.PilotQuery', 3, None),
    'marker-block': ('custom.PilotBody', 5, 403),
    'invalid-json': ('invalidBody', None, 400),
    'unsupported-media': ('unsupportedBody', None, 415),
    'over-budget': ('inspectionLimit', None, 413),
    'inherited-path': ('path', None, 403),
}


def ready(app, site, version):
    # Only a verified routing reload can be retried. Never retry a measured request.
    for retries in range(100):
        before = app.origin.count
        with closing(HTTPConnection(LOOP, app.port, timeout=60)) as client:
            client.request('GET', '/ready', headers=headers(site))
            response = client.getresponse()
            data = response.read()
        app.completed_report(app.rows + 1)
        live = app.api(f'live?after={app.rows}')
        row, = live['requests']
        app.rows += 1
        require(live['version'] == version and row['status'] == response.status and not row.get('wafRule'),
                'Unexpected probe policy or decision')
        if response.status == 200:
            require(row['result'] == 'forwarded' and row['site'] == site and app.origin.count == before + 1
                    and response.getheader('X-Test-Origin') == 'fixture' and data == b'{"reports":42}',
                    'Unexpected readiness dispatch')
            return retries
        require(response.status == 503 and data == b'Site settings changed. Please try again.\n'
                and row['result'] == 'reloading' and app.origin.count == before, 'Unexpected readiness failure')
        time.sleep(.05)
    raise TimeoutError('Routing did not settle')


def sample(app, site, split, batch, version, limit, blocking, tuning, legacy):
    counts = Counter()
    flagged = []
    for label, method, path, body, media in batch:
        if split == 'checks':
            rule, score, denial = CHECKS[label]
        elif len(body or b'') > limit:
            rule, score, denial = CHECKS['over-budget']
        else:
            rule, score, denial = None, None, None
        row = app.send(site, method, path, body, media)
        require(row['rule'] != 'inspectionError', f'Incomplete inspection for {site} {split} {label}')
        blocked = blocking and denial is not None
        status = denial if blocked else (201 if method == 'POST' else 200)
        require((row['rule'], row['score'], row['blocked'], row['status']) == (rule, score, blocked, status),
                f'Unexpected decision for {site} {split} {label}')
        counts['backendCalls'] += row['backendCalls']
        if rule is None:
            continue
        flagged.append(label)
        threshold = 5 if score is not None else None
        below = score is not None and score < threshold
        decision = 'blocks' if blocked else 'belowThreshold' if below else 'wouldBlock'
        tuning[version, site, rule, threshold, None][decision] += 1
        legacy[site, rule]['blocks' if blocked else 'detections'] += 1
        counts[decision] += 1
        counts['limits'] += rule == 'inspectionLimit'
        counts['formatErrors'] += rule in ('invalidBody', 'unsupportedBody')
        counts['atOrAboveThreshold'] += score is not None and not below
        counts['signatureMatches'] += rule.startswith('crs.')
    return dict(site=site, split=split, inspectionBytes=limit, mode='block' if blocking else 'detect',
                requests=len(batch), flagged=flagged, backendCalls=counts['backendCalls'], blocks=counts['blocks'],
                belowThreshold=counts['belowThreshold'], atOrAboveThreshold=counts['atOrAboveThreshold'],
                wouldBlock=counts['wouldBlock'], inspectionLimits=counts['limits'],
                formatErrors=counts['formatErrors'], signatureMatches=counts['signatureMatches'])


def reconcile(app, tuning, legacy):
    report = app.completed_report(app.rows)
    require(len(report) == len(legacy) and {
        (r['site'], r['rule']): Counter(detections=r['detections'], blocks=r['blocks']) for r in report
    } == legacy, 'Cumulative security report mismatch')
    local = app.api('waf/tuning')
    require(local['overflow'] == 0 and len(local['entries']) == len(tuning) and {
        (r['version'], r['site'], r['rule'], r['threshold'], r['failureCategory']):
        Counter(belowThreshold=r['belowThreshold'], wouldBlock=r['wouldBlock'], blocks=r['blocks'])
        for r in local['entries']
    } == tuning, 'Versioned tuning report mismatch')


def rollout(app):
    calibration, holdout = cases(False), cases(True)
    checks = controls() + [('inherited-path', 'GET', '/policy-check', None, None)]
    require(all(len(batch) == len({r[0] for r in batch}) == 38 for batch in (calibration, holdout))
            and {r[1:] for r in calibration}.isdisjoint(r[1:] for r in holdout)
            and len(checks) == len(CHECKS) and {r[0] for r in checks} == CHECKS.keys(), 'Unexpected synthetic case set')
    current = app.api('config')
    current['config']['waf'] = dict(policy(), blockedPaths=['/policy-check'])
    baseline = app.api('config', dict(config=current['config'], basedOn=current['version']), 'PUT')
    inherited = baseline['config']['waf']
    require(inherited['mode'] == 'detect' and inherited['advanced']['inspectionBytes'] == BASE
            and inherited['advanced']['coreRuleSet'] and inherited['advanced']['threshold'] == 5
            and all('waf' not in s for s in baseline['config']['sites']), 'Expected global Detect policy')
    current = baseline
    phases = []
    tuning, legacy = defaultdict(Counter), defaultdict(Counter)
    for phase in ('baseline', 'tuned', 'simulation', 'restored'):
        desired = deepcopy(baseline['config'])
        if phase in ('tuned', 'simulation'):
            # Site settings replace the global policy. Retain every inherited check.
            trial = desired['sites'][0]['waf'] = deepcopy(inherited)
            trial['advanced']['inspectionBytes'] = TUNED
            if phase == 'simulation':
                trial['mode'] = 'block'
        if phase != 'baseline':
            current = app.api('config', dict(config=desired, basedOn=current['version']), 'PUT')
        version = current['version']
        require(current['config'] == desired and re.fullmatch('[0-9a-f]{16}', version), 'Unexpected policy change')
        retries = sum(ready(app, site, version) for site in SITES)
        rows = []
        for site in SITES:
            limit = TUNED if site == 'Trial' and phase in ('tuned', 'simulation') else BASE
            blocking = site == 'Trial' and phase == 'simulation'
            groups = [('holdout', holdout), ('checks', checks)]
            if phase in ('baseline', 'tuned'):
                groups.insert(0, ('calibration', calibration))
            for split, batch in groups:
                rows.append(sample(app, site, split, batch, version, limit, blocking, tuning, legacy))
        reconcile(app, tuning, legacy)
        phases.append(dict(phase=phase, version=version, reload503=retries, groups=rows))
    require(len({p['version'] for p in phases[:3]}) == 3 and app.api('config') == baseline, 'Rollback mismatch')
    groups = [g for p in phases for g in p['groups']]
    measured = sum(g['requests'] for g in groups)
    calls = sum(g['backendCalls'] for g in groups)
    probes = len(phases) * len(SITES)
    require(app.rows == measured + probes + sum(p['reload503'] for p in phases)
            and app.origin.count == calls + probes, 'Dispatch reconciliation failed')
    # An incomplete measurement fails the run before any report can be emitted.
    return dict(platform=app.info(), mode='synthetic loopback HTTP', approval=False, inspectionErrors=0,
                phases=phases, measuredRequests=measured,
                measuredBackendCalls=calls, readinessCalls=probes, tuningRows=len(tuning), restored=True)


def main():
    args = arguments(__doc__)
    with Pilot(args.proxy, dict.fromkeys(SITES), csv=True, expected_version=args.version) as app:
        result = rollout(app)
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(as_json(result))
    print('Synthetic rollout and rollback verified:', result['measuredRequests'], 'requests,',
          result['measuredBackendCalls'], 'backend calls')


if __name__ == '__main__':
    main()
