"""Validate one isolated pilot run and render its six result sets as Markdown."""
import argparse
from collections import Counter
import json
import math
from pathlib import Path
import re
from statistics import median


def check(condition, label):
    if not condition:
        raise ValueError(label)


def read(root, name):
    path = root / (name + ".json")
    check(0 < path.stat().st_size <= 2_000_000, f"Unexpected size of {name}")
    return json.loads(path.read_text(encoding="utf-8"))


def index(rows, *keys):
    result = {tuple(r[k] for k in keys): r for r in rows}
    check(len(result) == len(rows), f"Duplicate rows for {keys}")
    return result


def outcome(row, status, rule=None, score=None):
    denied = status >= 400
    check(row["status"] == status and row["rule"] == rule and row["score"] == score
          and row["blocked"] is denied and row["backendCalls"] == int(not denied),
          f"Unexpected outcome in {row['site']} / {row.get('id', row.get('step', 'boundary'))}")


def reconcile(report, rows):
    counts = Counter((r["site"], r["rule"], r["blocked"]) for r in rows if r["rule"])
    groups = index(report, "site", "rule")
    check(groups.keys() == {key[:2] for key in counts}, "Security report groups differ")
    for key, row in groups.items():
        check(row["detections"] == counts[key + (False,)] and row["blocks"] == counts[key + (True,)],
              f"Security counters differ for {key}")


def staging(stage):
    rows = index(stage["requests"], "site", "step")
    check(stage["mode"] == "isolated loopback HTTP" and len(rows) == stage["csvRows"] == 12
          and stage["backendCalls"] == 11 and stage["eventCount"] == 5
          and stage["originalPolicyRestored"] is True and stage["redactionPassed"] is True,
          "Staging counts, rollback or marker redaction failed")
    for site in ("Pilot", "Control"):
        outcome(rows[site, "clean query"], 200)
        outcome(rows[site, "clean JSON"], 201)
    for step in ("marked query", "below threshold"):
        outcome(rows["Pilot", step], 200, "custom.PilotQuery", 3)
    for step in ("marked JSON", "after rollback"):
        outcome(rows["Pilot", step], 201, "custom.PilotBody", 5)
    outcome(rows["Pilot", "threshold block"], 403, "custom.PilotBody", 5)
    outcome(rows["Control", "marked query"], 200)
    outcome(rows["Control", "marked JSON"], 201)
    outcome(rows["Control", "control during block"], 201)
    reconcile(stage["securityReport"], stage["requests"])


def tuning(root, summary):
    base = index(read(root, "baseline/baseline"), "id")
    observations = read(root, "tuning/benign")
    controls = read(root, "tuning/controls")
    detail = index(observations, "split", "site", "id")
    tests = index(controls, "site", "id")
    totals = index(summary["results"], "split", "site")
    check((len(base), len(detail), len(tests), len(totals)) == (38, 456, 30, 12),
          "Incomplete calibration, holdout or control results")
    probes = {
        "marker-below": (200, "custom.PilotQuery", 3), "marker-block": (403, "custom.PilotBody", 5),
        "invalid-json": (400, "invalidBody", None), "unsupported-media": (415, "unsupportedBody", None),
        "over-budget": (413, "inspectionLimit", None),
    }
    for site in ("BaseDetect", "BaseBlock", "TestDetect", "TestBlock", "CleanDetect", "CleanBlock"):
        blocking = site.endswith("Block")
        for split in ("calibration", "holdout"):
            count = 0
            for (label,), original in base.items():
                row = detail[split, site, label]
                size = row["bodyBytes"]
                check(0 <= size <= 98304 and size == detail[split, "BaseDetect", label]["bodyBytes"],
                      "Benign input sizes differ")
                normal = 201 if size else 200
                if split == "calibration":
                    check(original["site"] == "Pilot" and size == original["bodyBytes"], "Baseline mismatch")
                    outcome(original, normal, "inspectionLimit" if size > 65536 else None)
                flagged = site.startswith("Base") and size > 65536
                count += flagged
                outcome(row, 413 if flagged and blocking else normal, "inspectionLimit" if flagged else None)
            t = totals[split, site]
            blocked = count if blocking else 0
            check(count == (2 if site.startswith("Base") else 0) and t["requests"] == 38
                  and t["flagged"] == t["budgetFindings"] == count and t["signatureMatches"] == 0
                  and t["blocked"] == blocked and t["backendCalls"] == 38 - blocked,
                  f"Tuning totals differ for {split} / {site}")
        for label, (status, rule, score) in probes.items():
            if site.startswith("Clean") and label.startswith("marker"):
                rule = score = None
            expected = status if blocking and rule else (200 if label == "marker-below" else 201)
            outcome(tests[site, label], expected, rule, score)
    reconcile(summary["report"], observations + controls)
    candidate = read(root, "tuning/candidate-site")
    check(candidate == {"waf": {"mode": "detect", "advanced": {
        "coreRuleSet": True, "threshold": 5, "inspectionBytes": 98304, "rules": []}}},
        "Unexpected candidate policy")
    tuned = read(root, "tuning/tuned-pilot-site")
    markers = tuned["waf"]["advanced"].pop("rules")
    tuned["waf"]["advanced"]["rules"] = []
    check(tuned == candidate and [(m["id"], m["score"]) for m in markers] ==
          [("PilotQuery", 3), ("PilotBody", 5)], "Unexpected tuning profile")


def boundaries(result):
    rows = index(result["checks"], "site", "bodyBytes")
    check(len(rows) == 6, "Incomplete multipart boundary checks")
    for site in ("CandidateDetect", "CandidateBlock"):
        outcome(rows[site, 98303], 201)
        outcome(rows[site, 98304], 201)
        outcome(rows[site, 98305], 413 if site == "CandidateBlock" else 201, "inspectionLimit")


def positive(number):
    return type(number) in (int, float) and math.isfinite(number) and number > 0


def measure(root, name, result, modes, clients, repeats):
    trials = index(read(root, name + "/trials"), "mode", "clients", "trial")
    paired = name == "paired"
    rows = index(result["comparison"], "site") if paired else index(result["comparison"], "mode", "clients")
    check(len(rows) == len(modes) * len(clients) and len(trials) == len(rows) * repeats,
          f"Incomplete {name} trials")
    table = []
    for n in clients:
        for mode in modes:
            group = [trials[mode, n, i + 1] for i in range(repeats)]
            for t in group:
                check(t["requests"] == len(t["latencyMs"]) == 640 and all(map(positive, t["latencyMs"]))
                      and positive(t["seconds"]) and t["rps"] == round(640 / t["seconds"], 1),
                      f"Invalid trial for {mode}")
            times = sorted(x for t in group for x in t["latencyMs"])
            rps = round(len(times) / sum(t["seconds"] for t in group), 1)
            row = rows[mode,] if paired else rows[mode, n]
            check(row["requests"] == len(times) and row["rps"] == rps, f"Rate mismatch for {mode}")
            for p in (50, 95, 99):
                check(row[f"p{p}Ms"] == round(times[math.ceil(len(times) * p / 100) - 1], 3),
                      f"Latency mismatch for {mode}")
            table.append(f"| {name} | {mode} | {n} | {len(times):,} | {rps:,.1f} | {row['p95Ms']:.3f} |")
    if paired:
        ratios = [trials["RevisedLimit", 4, i]["rps"] / trials["OriginalLimit", 4, i]["rps"]
                  for i in range(1, repeats + 1)]
        check(result["clients"] == 4 and result["revisedVsOriginalPercentByPair"] ==
              [round(100 * (r - 1), 1) for r in ratios]
              and result["medianPairedChangePercent"] == round(100 * (median(ratios) - 1), 1),
              "Paired rates differ")
    return table


def summarize(root):
    stage = read(root, "staging/stage")
    performance = read(root, "performance/performance")
    tuned = read(root, "tuning/tuning-summary")
    candidate = read(root, "confirmation/candidate-check")
    paired = read(root, "paired/paired")
    env = stage["platform"]
    check(env["version"] == "1.1.0" and all(re.fullmatch(r"[A-Za-z0-9._+ -]{1,80}", s) for s in env.values())
          and all(r["platform"] == env for r in (performance, tuned, candidate, paired)),
          "Different platforms or unexpected proxy version")
    staging(stage)
    tuning(root, tuned)
    boundaries(candidate)
    check(performance["successfulMeasuredRequests"] == 20480
          and performance["totalBackendCallsIncludingWarmups"] == 21905
          and performance["wafEventsIncludingWarmups"] == [] and positive(performance["firstCrsGetMs"])
          and all(performance["policies"][mode]["advanced"]["inspectionBytes"] == 65536
                  for mode in ("Detect", "Block")), "Performance dispatch, policy or event mismatch")
    measured = sum(row["requests"] for run in (performance, candidate, paired) for row in run["comparison"])
    rows = measure(root, "performance", performance, ("Off", "Basic", "Detect", "Block"), (1, 4), 4)
    rows += measure(root, "confirmation", candidate, ("CandidateDetect", "CandidateBlock"), (4,), 4)
    rows += measure(root, "paired", paired, ("OriginalLimit", "RevisedLimit"), (4,), 8)
    table = "\n".join(rows)
    return f"""# HyProxy {env['version']} WAF pilot

{env['os']} {env['kernel']} · {env['architecture']} · {env['host']} · isolated loopback HTTP

## Integrity checks passed

- Staging recorded 12 requests, 12 CSV rows, 11 backend calls, 4 detections and 1 block (403). All 5 events reconciled. Marker redaction, control-site isolation and policy rollback passed.
- The 64 KiB baseline flagged 2 of 38 benign inputs at the inspection limit. Six profiles replayed 38 calibration and 38 holdout inputs for 456 observations. The 96 KiB candidate flagged 0 of 38 holdout inputs in each mode. All 30 control checks and security counters agreed.
- Six multipart checks passed. Both modes forwarded 98,303 and 98,304 bytes. At 98,305 bytes Detect forwarded and Block returned 413 without a backend call.

## Accepted traffic

The three benchmarks measured {measured:,} requests excluding warmups. The initial performance run recorded 21,905 backend calls including warmups and no WAF findings. Its first CRS GET took {performance['firstCrsGetMs']:,.2f} ms.

| Run | Policy | Clients | Requests | Requests/s | p95 ms |
| --- | --- | ---: | ---: | ---: | ---: |
{table}

Performance used 64 KiB for advanced modes. Confirmation used the 96 KiB candidate. The paired Detect runs changed only the budget from 64 to 96 KiB. Median throughput change across eight pairs was {paired['medianPairedChangePercent']:+.1f}%. Rates use total measured time and p95 pools individual requests.

These synthetic GET and small JSON POST timings exclude denied requests and large uploads. They cannot establish production capacity or a real-world false-positive rate.

**Live integrations not verified by this pilot.** IIS bindings, service accounts, public DNS, production TLS, firewall policy and upstream applications require separate evidence.
"""


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    directory = parser.parse_args().directory
    try:
        output = summarize(directory)
        (directory / "summary.md").write_text(output, encoding="utf-8")
    except (OSError, ValueError, KeyError, TypeError, ArithmeticError, AttributeError) as exc:
        raise SystemExit(f"Pilot summary failed: {exc}") from None
