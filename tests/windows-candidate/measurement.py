"""Shared arguments and timing for verified candidate measurements on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from http.client import HTTPConnection
import os
from pathlib import Path
import re
import threading
import time

from hyproxy_fixtures_v1.loopback import LOOP, require
from hyproxy_fixtures_v1.performance import cpu, rss


def arguments(description, *, paired=False):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--proxy', type=Path, required=True)
    if paired:
        parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    for path in ([args.proxy, args.baseline] if paired else [args.proxy]):
        native = paired and os.name == 'posix' and not path.suffix and os.access(path, os.X_OK)
        require(path.is_absolute() and path.is_file() and (native or path.suffix.lower() in ('.dll', '.exe')),
                'Expected an absolute executable or DLL path')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.version), 'Expected numeric CLI version')
    require(args.output.suffix.lower() == '.json' and not args.output.exists(), 'Expected a new JSON file')
    return args


def measure(app, proc, clients, run, on_finished=None, *, public=True):
    """Start all connections together and measure until the final client finishes."""
    def begin():
        # Timestamp before releasing any client, after all sockets are connected.
        nonlocal start, peak, used
        peak, used = rss(proc), cpu(proc)
        start = time.perf_counter()

    start = peak = used = 0
    gate = threading.Barrier(clients + 1, action=begin, timeout=60)

    def worker(index):
        # Admin-only trials must not open idle visitor connections.
        with (closing(HTTPConnection(LOOP, app.port, timeout=60)) if public else nullcontext()) as client:
            if public:
                client.connect()
            gate.wait()
            samples = run(client, index)
        return samples, time.perf_counter()

    with ThreadPoolExecutor(max_workers=clients) as pool:
        jobs = [pool.submit(worker, i) for i in range(clients)]
        gate.wait()
        while not all(job.done() for job in jobs):
            peak = max(peak, rss(proc))
            time.sleep(.01)
        peak = max(peak, rss(proc))
        finished = max(job.result()[1] for job in jobs)
        elapsed = finished - start
        if on_finished is not None:
            on_finished(finished)
        cost = cpu(proc) - used
        samples = [s for job in jobs for s in job.result()[0]]
    return samples, elapsed, cost, peak
