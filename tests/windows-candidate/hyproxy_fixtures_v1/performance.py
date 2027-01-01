"""Inputs and metric definitions for candidate measurements."""
import json
import math

MODES = ['Off', 'Basic', 'Detect', 'Block']
BODY = json.dumps({'status': 'published', 'page': 15, 'note': 'Quarterly revenue by region. ' * 24}).encode()


def quantile(values, p):
    return round(sorted(values)[math.ceil(p * len(values)) - 1], 3)


def rss(proc):
    return round(proc.memory_info().rss / 1048576, 1)


def cpu(proc):
    times = proc.cpu_times()
    return times.user + times.system
