"""Shared arguments and timing for verified candidate measurements on loopback."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
from pathlib import Path
import re
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'windows-pilot'))
from loopback import LOOP, require
from performance import cpu, rss


def arguments(description):
    parser = argparse.ArgumentParser(description=description)
    parser.add_argument('--proxy', type=Path, required=True)
    parser.add_argument('--version', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    require(args.proxy.is_absolute() and args.proxy.suffix.lower() in ('.dll', '.exe')
            and args.proxy.is_file(), 'Expected an absolute candidate executable or DLL path')
    require(re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', args.version), 'Expected numeric CLI version')
    require(args.output.suffix.lower() == '.json' and not args.output.exists(), 'Expected a new JSON file')
    return args


def measure(app, proc, clients, run):
    """Start all connections together and measure until the final client finishes."""
    def begin():
        # Timestamp before releasing any client, after all sockets are connected.
        nonlocal start, peak, used
        peak, used = rss(proc), cpu(proc)
        start = time.perf_counter()

    start = peak = used = 0
    gate = threading.Barrier(clients + 1, action=begin, timeout=60)

    def worker(index):
        with closing(HTTPConnection(LOOP, app.port, timeout=60)) as client:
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
        elapsed = max(job.result()[1] for job in jobs) - start
        cost = cpu(proc) - used
        samples = [s for job in jobs for s in job.result()[0]]
    return samples, elapsed, cost, peak
