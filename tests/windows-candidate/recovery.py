"""Rehearse a foreground binary and data rollback on isolated loopback ports."""
import argparse
from contextlib import ExitStack
import hashlib
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'windows-pilot'))
from loopback import LOOP, Origin, Pilot, as_json, require


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def inventory(data):
    # Includes accounts, history and audit files. Keep this manifest private.
    return {p.relative_to(data): digest(p) for p in data.rglob('*') if p.is_file()}


def stage(source, folder):
    folder.mkdir()
    if source.suffix.lower() == '.dll':
        # Framework-dependent development builds need their sibling assemblies.
        for path in [*source.parent.glob('*.dll'), source.with_suffix('.deps.json'),
                     source.with_suffix('.runtimeconfig.json')]:
            shutil.copyfile(path, folder / path.name)
    else:
        shutil.copyfile(source, folder / source.name)
    return folder / source.name


class RecoveryOrigin(Origin):
    # Finish each origin connection before deliberately stopping the foreground proxy on Windows.
    def end_headers(self):
        self.send_header('Connection', 'close')
        super().end_headers()


def exercise(app, blocked):
    result = app.send('Trial', 'GET', '/preview')
    require((result['rule'], result['blocked'], result['status']) == ('path', blocked, 403 if blocked else 200),
            'Incorrect trial decision')
    for site, path in [('Trial', '/reports'), ('Control', '/preview')]:
        require(app.send(site, 'GET', path)['rule'] is None, 'Unexpected WAF match')
    require(app.completed_report(app.rows) == [
        dict(site='Trial', rule='path', detections=1, blocks=int(blocked))
    ], 'Unexpected security report')


def command(binary):
    return (['dotnet'] if binary.suffix.lower() == '.dll' else []) + [str(binary)]


def country_pin(phase, previous, current, local):
    if local:
        return 'Local update', current
    return 'Bundled', current if phase == 'candidate' else previous


def check_country(info, pin):
    require((info['source'], info['sha256']) == pin and info['updated'] and not info['problem'],
            'Unexpected country database')


def run(app, binary, expected, version, pin, password, listen, env, phase):
    require(digest(binary) == expected, 'Staged binary mismatch')
    cmd = command(binary)
    data = ['--data', str(app.work)]

    def cli(action, stdin=None):
        args = cmd + [action] + ([] if action == 'version' else data)
        result = subprocess.run(args, input=stdin, capture_output=True, cwd=app.work, env=env, timeout=45)
        require(result.returncode == 0, 'CLI failed during ' + action)
        return result.stdout.decode('utf-8-sig').strip()

    require(cli('version') == version, 'CLI version mismatch')
    cli('check')
    require(json.loads(cli('show'))['listen'] == listen, 'CLI listener mismatch')
    database = json.loads(cli('country-db'))
    check_country(database, pin)
    if phase == 'previous' and pin[0] == 'Bundled':
        cli('set-password', (password + '\n').encode())

    app.key, app.rows = None, 0
    prior = app.origin.count
    app.proc = subprocess.Popen(cmd + data, cwd=app.work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(300):
            require(app.proc.poll() is None, 'Foreground process stopped')
            try:
                hello = app.api('hello')
                break
            except OSError:
                time.sleep(.1)
        else:
            raise TimeoutError('Admin page unavailable')
        require(hello['passwordSet'] and hello['version'] == version, 'Unexpected active build')
        app.key = app.api('sign-in', dict(name='admin', password=password))['key']
        cfg = app.api('config')
        active = app.api('countries')['version']
        require(all(active[k] == database[k] for k in ('source', 'sha256', 'updated', 'problem')),
                'Running country database differs from CLI')
        ports = app.api('live')['ports']
        require(cfg['config']['listen'] == listen and all(p['wanted'] == p['open'] and not p['problem'] for p in ports)
                and {p['name']: p['open'] for p in ports} == {'HTTP': app.port, 'HTTPS': None, 'Admin page': app.admin},
                'Runtime listener mismatch')
        exercise(app, False)
        if phase == 'candidate' and pin[0] == 'Bundled':
            cfg['config']['sites'][0]['waf']['mode'] = 'block'
            updated = app.api('config', dict(config=cfg['config'], basedOn=cfg['version']), 'PUT')
            require(updated['version'] != cfg['version'], 'Settings did not change')
            exercise(app, True)
            app.key = app.api('password', dict(current=password, new=secrets.token_urlsafe(36)))['key']
        app.api('sign-out', {})
    finally:
        app.stop()
        app.proc = None
    require(digest(binary) == expected, 'Staged binary changed')
    return dict(phase=phase, version=version, binarySha256=expected, configSha256=digest(app.work / 'config.json'),
                countrySource=active['source'], countrySha256=active['sha256'],
                requests=app.rows, backendCalls=app.origin.count - prior)


def rehearse(args, root):
    previous, current = digest(args.previous), digest(args.proxy)
    require(previous != current, 'Distinct recovery and candidate builds required')
    database = Path(__file__).resolve().parents[2] / 'src/ReverseProxy/Access/user-country.mmdb'
    country = digest(database)
    require(re.fullmatch('[0-9a-fA-F]{64}', args.previous_country_sha256), 'Invalid previous country digest')
    prior_country = args.previous_country_sha256.lower()
    password = secrets.token_urlsafe(36)
    data, backup = root / 'data', root / 'backup'
    data.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith('HYPROXY_')}
    env.update(TEMP=str(root), TMP=str(root), TMPDIR=str(root), ASPNETCORE_TEMP=str(root), NO_PROXY='*',
               DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(root), DOTNET_CLI_HOME=str(root), DOTNET_CLI_TELEMETRY_OPTOUT='1')
    policies = {'Trial': dict(mode='detect', blockedPaths=['/preview']), 'Control': None}
    app = Pilot(args.previous, policies)
    app.work = data
    with ExitStack() as stack:
        # Keep the same origin and listener settings for each process lifetime.
        app.origin = stack.enter_context(ThreadingHTTPServer((LOOP, 0), RecoveryOrigin))
        app.origin.count, app.origin.capture, app.origin.guard = 0, True, threading.Lock()
        worker = threading.Thread(target=app.origin.serve_forever, daemon=True)
        worker.start()
        stack.callback(worker.join, 3)
        stack.callback(app.origin.shutdown)
        with socket.socket() as http, socket.socket() as admin:
            http.bind((LOOP, 0))
            admin.bind((LOOP, 0))
            app.port, app.admin = http.getsockname()[1], admin.getsockname()[1]
            listen = dict(address=LOOP, httpPort=app.port, httpsPort=None, adminPort=app.admin)
            sites = [dict(name=name, hosts=[name.lower() + '.example'], healthCheck=dict(enabled=False),
                          servers=[dict(address=f'http://{LOOP}:{app.origin.server_port}')]) for name in policies]
            sites[0]['waf'] = policies['Trial']
            config = dict(listen=listen, allowedClients=[LOOP], sites=sites, log=dict(enabled=False))
            (data / 'config.json').write_text(as_json(config), encoding='utf-8')
            # Windows can deny a rename of the image directory even after the process has exited.
            # Keep the builds immutable and switch the executable used to open the same data.
            original = stage(args.previous, root / 'previous')
            upgraded = stage(args.proxy, root / 'candidate')

        def launch(binary, identity, version, phase, local=False):
            pin = country_pin(phase, prior_country, country, local)
            return run(app, binary, identity, version, pin, password, listen, env, phase)

        first = launch(original, previous, args.previous_version, 'previous')
        files = inventory(data)
        shutil.copytree(data, backup)
        require(files == inventory(backup), 'Incomplete backup')
        candidate = launch(upgraded, current, args.version, 'candidate')
        require(first['configSha256'] != candidate['configSha256'] and
                digest(data / 'admin-password.json') != digest(backup / 'admin-password.json'),
                'Candidate did not persist both changes')
        # Restore only the inventoried backup into a fresh data directory. Keep the changed tree isolated.
        app.work = root / 'restored'
        shutil.copytree(backup, app.work)
        require(files == inventory(app.work), 'Recovery data mismatch')
        restored = launch(original, previous, args.previous_version, 'restored')
        require(first['configSha256'] == restored['configSha256'] and
                digest(app.work / 'admin-password.json') == digest(backup / 'admin-password.json'),
                'Original settings or admin identity changed on restart')
        require(app.origin.count == 11, 'Unexpected total backend calls')
        # Use a separate copy so a local update cannot mask an incorrect bundled database.
        app.work = root / 'override'
        shutil.copytree(backup, app.work)
        require(files == inventory(app.work) and digest(upgraded) == current, 'Override fixture mismatch')
        install = command(upgraded) + ['country-db', '--file', str(database), '--sha256', country, '--data', str(app.work)]
        result = subprocess.run(install, capture_output=True, cwd=app.work, env=env, timeout=45)
        require(result.returncode == 0, 'Local country installation failed')
        override = app.work / 'country-db.bin'
        installed = digest(override)
        phases = []
        for binary, identity, version, phase in [(original, previous, args.previous_version, 'previous'),
                                                (upgraded, current, args.version, 'candidate'),
                                                (original, previous, args.previous_version, 'restored')]:
            phases.append(launch(binary, identity, version, phase, local=True))
            require(digest(override) == installed, 'Local country database changed across builds')
        require(app.origin.count == 20, 'Unexpected local override backend calls')
        return dict(mode='foreground loopback HTTP', phases=[first, candidate, restored], restoredFiles=len(files),
                    bundledCountrySha256=country, previousBundledCountrySha256=prior_country,
                    localOverride=dict(countrySha256=country, phases=phases, unchanged=True),
                    adminRestored=True, listenersVerified=True, dataRestored=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('proxy', 'previous', 'output'):
        parser.add_argument('--' + flag, required=True, type=Path)
    parser.add_argument('--version', required=True)
    parser.add_argument('--previous-version', required=True)
    parser.add_argument('--previous-country-sha256', required=True)
    args = parser.parse_args()
    require(all(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', v) for v in (args.version, args.previous_version)),
            'Expected three-part CLI versions')
    require(all(p.is_absolute() and p.is_file() and p.suffix.lower() in ('.exe', '.dll')
                for p in (args.proxy, args.previous)), 'Expected absolute paths to verified builds')
    require(args.output.suffix.lower() == '.json' and not args.output.exists(), 'Use a new JSON output')
    private = Path(os.environ.get('HYPROXY_PILOT_TEMP', ''))
    require(private.is_absolute() and private.is_dir(), 'Set HYPROXY_PILOT_TEMP to a private local directory')
    with tempfile.TemporaryDirectory(prefix='recovery-', dir=private) as folder:
        result = rehearse(args, Path(folder))
    with args.output.open('x', encoding='utf-8') as stream:
        stream.write(as_json(result))
    print('Verified foreground upgrade, policy change and previous binary and data recovery.')


if __name__ == '__main__':
    main()
