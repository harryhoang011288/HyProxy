"""Isolated HyProxy fixture. Local test domains and ephemeral loopback listeners only."""
import argparse
import contextlib
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import platform
import secrets
import socket
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parent
LOOP = '127.0.0.1'

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def as_json(obj):
    return json.dumps(obj, indent=2, allow_nan=False) + '\n'

def save(path, value):
    path.write_text(as_json(value), encoding='utf-8')
    require(json.loads(path.read_bytes()) == value, 'JSON round trip failed')
    print('Saved', path.name)

def options(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--proxy', required=True, type=Path, help='Trusted ReverseProxy.exe or ReverseProxy.dll')
    parser.add_argument('--output', type=Path, required=True, help='A new directory for results')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    return args

def policy():
    return json.loads((ROOT / 'pilot-site.json').read_text(encoding='utf-8'))['waf']

def headers(site, media=None):
    result = {'Host':site.lower()+'.example', 'User-Agent':'HyProxyStaging/1.0', 'Accept':'application/json'}
    if media:
        result['Content-Type'] = media
    return result

class Origin(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    disable_nagle_algorithm = True
    def handle_visitor(self):
        body = self.rfile.read(int(self.headers.get('Content-Length',0)))
        with self.server.guard:
            self.server.count += 1
            if self.server.capture:
                self.server.last = (self.headers['Host'], self.command, self.path, body)
        result = body if self.server.capture and body else b'{"reports":42}'
        self.send_response(201 if self.command == 'POST' else 200)
        self.send_header('Content-Type','application/json')
        self.send_header('X-Test-Origin','fixture')
        self.send_header('Content-Length',str(len(result)))
        self.end_headers()
        self.wfile.write(result)
    do_GET = do_POST = do_PUT = do_PATCH = do_OPTIONS = handle_visitor
    def log_message(self, *args): pass

class Pilot:
    def __init__(self, binary, policies, capture=True, csv=False, expected_version='1.1.0', *, measure_startup=False):
        self.binary = binary.resolve(strict=True)
        self.expected_version = expected_version
        self.measure_startup = measure_startup
        self.policies = policies
        self.capture, self.csv, self.key = capture, csv, None
        self.rows = 0

    def __enter__(self):
        with contextlib.ExitStack() as stack:
            self.work = Path(stack.enter_context(tempfile.TemporaryDirectory(
                prefix='hyproxy-pilot-', dir=os.environ.get('HYPROXY_PILOT_TEMP'))))
            self.origin = stack.enter_context(ThreadingHTTPServer((LOOP,0),Origin))
            self.origin.count = 0
            self.origin.last = None
            self.origin.capture = self.capture
            self.origin.guard = threading.Lock()
            thread = threading.Thread(target=self.origin.serve_forever,daemon=True)
            thread.start()
            stack.callback(thread.join,3)
            stack.callback(self.origin.shutdown)
            # Keep the ephemeral ports reserved while validating settings and creating the account.
            reservations = stack.enter_context(contextlib.ExitStack())
            a = reservations.enter_context(socket.socket())
            b = reservations.enter_context(socket.socket())
            a.bind((LOOP,0))
            b.bind((LOOP,0))
            self.admin, self.port = a.getsockname()[1], b.getsockname()[1]
            config = dict(listen=dict(address=LOOP,httpPort=self.port,httpsPort=None,adminPort=self.admin),
                    allowedClients=[LOOP],log=dict(enabled=self.csv,queryStrings=self.csv),sites=[])
            for name, waf in self.policies.items():
                site = dict(name=name,hosts=[name.lower()+'.example'],healthCheck=dict(enabled=False),
                            servers=[dict(address='http://127.0.0.1:'+str(self.origin.server_port))])
                if waf is not None:
                    site['waf'] = waf
                config['sites'].append(site)
            (self.work / 'config.json').write_text(as_json(config),encoding='utf-8')
            env = {k:v for k,v in os.environ.items() if not k.upper().startswith('HYPROXY_')}
            env.update(TMP=str(self.work),TEMP=str(self.work),TMPDIR=str(self.work),ASPNETCORE_TEMP=str(self.work),
                       DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(self.work),
                       DOTNET_CLI_HOME=str(self.work),DOTNET_NOLOGO='1',DOTNET_CLI_TELEMETRY_OPTOUT='1',
                       NO_PROXY='*',no_proxy='*')
            cmd = (['dotnet'] if self.binary.suffix.lower()=='.dll' else []) + [str(self.binary)]
            data = ['--data',str(self.work)]
            def cli(args,stdin=None):
                return subprocess.run(cmd+args,cwd=self.work,input=stdin,capture_output=True,check=True,env=env,timeout=45).stdout
            self.version = cli(['version']).decode('utf-8-sig').strip()
            require(self.version == self.expected_version,'Unexpected HyProxy version')
            cli(['check']+data)
            pw = secrets.token_urlsafe(30)
            cli(['set-password']+data,(pw+'\n').encode())
            reservations.close()
            if self.measure_startup:
                self.launched_at = time.perf_counter()
            self.proc = subprocess.Popen(cmd+data,cwd=self.work,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            stack.callback(self.stop)
            self.wait_ready()
            self.key = self.api('sign-in',dict(name='admin',password=pw))['key']
            supplied = self.api('config')['config']
            require(supplied['listen']['address']==LOOP and 'waf' not in supplied,'Fixture settings changed')
            require([s['name'] for s in supplied['sites']]==list(self.policies),'Unexpected sites')
            self.stack = stack.pop_all()
        return self

    def wait_ready(self):
        # Only the paired comparison samples startup. Keep the historical pilot's polling cadence.
        for _ in range(3000 if self.measure_startup else 300):
            require(self.proc.poll() is None, 'Proxy closed during startup')
            if self.measure_startup and time.perf_counter() - self.launched_at >= 30:
                break
            try:
                hello = self.api('hello')
                if hello['passwordSet']:
                    if self.measure_startup:
                        self.process_ready_seconds = time.perf_counter() - self.launched_at
                        if self.process_ready_seconds >= 30:
                            break
                        require(hello['version'] == self.expected_version, 'Unexpected active version')
                    return
            except OSError:
                time.sleep(.01 if self.measure_startup else .1)
        raise TimeoutError('Proxy did not become ready')

    def __exit__(self,*exc):
        try:
            if self.key and self.proc.poll() is None:
                self.api('sign-out',{})
        finally:
            self.stack.close()

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try: self.proc.wait(8)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()

    def api(self,route,data=None,verb=None):
        h = {'Content-Type':'application/json'}
        if self.key: h['Authorization'] = 'Bearer '+self.key
        with contextlib.closing(HTTPConnection(LOOP,self.admin,timeout=20)) as client:
            if self.measure_startup and route == 'hello':
                # Windows can spend seconds retrying a refused loopback connection.
                # Once connected, allow the usual time for the first admin response.
                client.timeout = .025
                client.connect()
                client.sock.settimeout(20)
            client.request(verb or ('GET' if data is None else 'POST'),'/api/'+route,
                           None if data is None else json.dumps(data).encode(),h)
            reply = client.getresponse()
            raw = reply.read()
            require(reply.status in (200,204), 'Admin '+route+' returned '+str(reply.status))
            return json.loads(raw) if raw else None

    def completed_report(self, expected):
        # A client can finish reading the response before Traffic records the finding.
        for _ in range(200):
            live = self.api(f'live?after={expected - 1}')
            if live['requests'] and live['inProgress'] == 0:
                require(live['requests'][-1]['id'] == expected, 'Unexpected visitor request count')
                return self.api('waf/report')['entries']
            time.sleep(.05)
        raise TimeoutError('Outstanding visitor requests')

    def send(self,site,method,path,body=None,media=None):
        h = headers(site,media)
        prior = self.origin.count
        with contextlib.closing(HTTPConnection(LOOP,self.port,timeout=60)) as client:
            client.request(method,path,body,h)
            reply = client.getresponse()
            data = reply.read()
        for _ in range(200):
            rows = self.api('live?after='+str(self.rows))['requests']
            if rows: break
            time.sleep(.05)
        require(len(rows)==1,'Missing or duplicate traffic rows')
        row=rows[0]
        self.rows = row['id']
        denied = row.get('denialReason')=='waf'
        require(row['site']==site and row['status']==reply.status,'Incorrect site or status')
        require(self.origin.count-prior == (0 if denied else 1),'Unexpected backend call count')
        if denied:
            require(row['result']=='blocked' and reply.status>=400,'Incorrect block status')
        else:
            require(row['result']=='forwarded' and not row.get('denialReason'),'Unexpected outcome')
            require(reply.status==(201 if method=='POST' else 200) and reply.headers['X-Test-Origin']=='fixture','Response changed')
            require(self.origin.last == (h['Host'],method,path,body or b''),'Request bytes changed')
            require(data == (body or b'{"reports":42}'),'Response bytes changed')
        if row.get('wafRule'):
            require(row['method']=='…' and row['path']=='/…' and row['host']==row['detail']=='','Missing redaction')
        return dict(site=site,status=reply.status,rule=row.get('wafRule'),score=row.get('wafScore'),
                    blocked=denied,backendCalls=self.origin.count-prior)

    def info(self):
        return dict(os=platform.system(),kernel=platform.release(),architecture=platform.machine(),
                    host='dotnet' if self.binary.suffix.lower()=='.dll' else 'self-contained',version=self.version)
