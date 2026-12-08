#!/usr/bin/env python3
"""Unit tests for head_to_head's pure logic (no servers, no anpu binary).

Run from the repo root with either:
    python tests/bench/test_head_to_head.py
or:
    python -m unittest tests.bench.test_head_to_head
"""

import json
import sys
import tempfile
import unittest
from pathlib import Path

# Make the harness importable when run as a plain script path, from the
# repo root, or as a dotted unittest module.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import head_to_head as hh


def make_record(profile, duration, total, confirmed, unconfirmed,
                signals, unmatched=None):
    """One bench JSON record in the real `anpu bench --format json` shape."""
    return {
        "profile": profile,
        "duration_seconds": duration,
        "result": {
            "profile": profile,
            "total_findings": total,
            "by_category": {},
            "confirmed": confirmed,
            "unconfirmed": unconfirmed,
            "signals": signals,
            "unmatched": unmatched or [],
        },
    }


def signal(sid, expected, outcome, matched=None):
    verdict = "ok"
    if outcome == "HIT" and expected == "hit":
        verdict = "ok"
    elif outcome == "MISS" and expected == "miss-expected":
        verdict = "ok"
    elif outcome == "HIT":
        verdict = "surprise-hit"
    else:
        verdict = "MISS"
    return {
        "signal_id": sid,
        "description": f"{sid} description",
        "expected": expected,
        "outcome": outcome,
        "verdict": verdict,
        "gated": True,
        "matched": matched or [],
    }


def safe_records():
    """Five safe runs: weak-headers always HIT; exposed-env HIT once."""
    records = []
    for i in range(5):
        outcome = "HIT" if i == 0 else "MISS"
        records.append(make_record(
            "safe", 3.0 + i, 12 + i, 9, 3,
            [
                signal("weak-headers", "hit", "HIT",
                       [{"id": "f1", "title": "Security headers posture"}]),
                signal("exposed-env", "miss-expected", outcome),
            ],
            unmatched=[{"id": "u1", "title": "Something unmatched"}],
        ))
    return records


class TestMedianVerdicts(unittest.TestCase):
    def test_majority_3_of_5_is_stable_median(self):
        records = []
        for outcome in ("HIT", "HIT", "MISS", "HIT", "MISS"):
            records.append(make_record("safe", 1.0, 1, 1, 0,
                                       [signal("weak-headers", "hit", outcome)]))
        median = hh.summarize_signal_runs(records)["weak-headers"]
        self.assertEqual(median["median_outcome"], "HIT")
        self.assertEqual(median["median_verdict"], "ok")
        self.assertTrue(median["stable"])
        self.assertEqual(median["hits"], 3)
        self.assertEqual(median["runs"], 5)

    def test_majority_miss_lists_genuine_miss(self):
        records = []
        for outcome in ("MISS", "MISS", "HIT", "MISS", "MISS"):
            records.append(make_record("safe", 1.0, 0, 0, 0,
                                       [signal("weak-headers", "hit", outcome)]))
        median = hh.summarize_signal_runs(records)
        self.assertEqual(median["weak-headers"]["median_verdict"], "MISS")
        self.assertEqual(hh.genuine_misses(median), ["weak-headers"])

    def test_expected_miss_is_not_genuine_miss(self):
        median = hh.summarize_signal_runs(safe_records())
        self.assertEqual(median["exposed-env"]["median_outcome"], "MISS")
        self.assertEqual(median["exposed-env"]["median_verdict"], "ok")
        self.assertEqual(hh.genuine_misses(median), [])

    def test_tie_is_not_stable(self):
        records = [
            make_record("safe", 1.0, 0, 0, 0, [signal("s", "hit", "HIT")]),
            make_record("safe", 1.0, 0, 0, 0, [signal("s", "hit", "MISS")]),
        ]
        median = hh.summarize_signal_runs(records)["s"]
        self.assertEqual(median["median_outcome"], "tie")
        self.assertFalse(median["stable"])

    def test_surprise_hit_majority_is_not_genuine_miss(self):
        # Expected-miss signal HIT in 3/5 runs: median verdict is
        # surprise-hit, which genuine_misses must not report as a MISS.
        records = []
        for outcome in ("HIT", "HIT", "MISS", "HIT", "MISS"):
            records.append(make_record(
                "safe", 1.0, 1, 0, 1,
                [signal("exposed-env", "miss-expected", outcome)]))
        median = hh.summarize_signal_runs(records)
        self.assertEqual(median["exposed-env"]["median_outcome"], "HIT")
        self.assertEqual(median["exposed-env"]["median_verdict"], "surprise-hit")
        self.assertTrue(median["exposed-env"]["stable"])
        self.assertEqual(hh.genuine_misses(median), [])

    def test_tie_no_majority_not_stable_and_not_genuine_miss(self):
        # 2 HIT / 2 MISS: no majority (>n/2) exists, so the median is a
        # tie, stable is False, and the signal is not counted as a
        # genuine miss (genuine_misses only follows median_verdict MISS).
        records = []
        for outcome in ("HIT", "MISS", "HIT", "MISS"):
            records.append(make_record(
                "safe", 1.0, 0, 0, 0,
                [signal("weak-headers", "hit", outcome)]))
        median = hh.summarize_signal_runs(records)
        self.assertEqual(median["weak-headers"]["median_outcome"], "tie")
        self.assertEqual(median["weak-headers"]["median_verdict"], "tie")
        self.assertFalse(median["weak-headers"]["stable"])
        self.assertEqual(median["weak-headers"]["hits"], 2)
        self.assertEqual(hh.genuine_misses(median), [])

    def test_single_run_majority_is_that_run(self):
        records = [make_record("advanced", 5.0, 0, 0, 0,
                               [signal("s", "hit", "MISS")])]
        median = hh.summarize_signal_runs(records)["s"]
        self.assertEqual(median["median_outcome"], "MISS")
        self.assertEqual(median["median_verdict"], "MISS")


class TestSummarizeBenchReport(unittest.TestCase):
    def test_findings_totals_and_median_duration(self):
        report = {"target": "http://127.0.0.1:8901", "runs": 5,
                  "records": safe_records()}
        summary = hh.summarize_bench_report(report)
        self.assertEqual(summary["records_count"], 5)
        self.assertEqual(summary["median_duration_seconds"], 5)
        findings = summary["findings"]
        self.assertEqual([r["total_findings"] for r in findings["per_run"]],
                         [12, 13, 14, 15, 16])
        self.assertEqual(findings["median_total"], 14)
        self.assertEqual(findings["median_confirmed"], 9)
        self.assertEqual(findings["median_unmatched"], 1)
        # weak-headers hit carries a matched finding title in every run.
        self.assertIn("Security headers posture",
                      findings["per_run"][0]["reported_finding_titles"])
        self.assertIn("Something unmatched",
                      findings["per_run"][0]["reported_finding_titles"])

    def test_empty_records_rejected(self):
        with self.assertRaises(ValueError):
            hh.summarize_bench_report({"records": []})

    def test_tier_labels(self):
        self.assertEqual(hh.tier_label("fixture_safe", 5), "claim-grade")
        self.assertIn("not claim-grade", hh.tier_label("fixture_safe", 1))
        self.assertIn("false-positive probe", hh.tier_label("control_safe", 1))
        self.assertIn("never claim-grade", hh.tier_label("fixture_advanced", 1))

    def test_fixture_digest(self):
        self.assertEqual(
            hh.sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")


class TestAccessLogLogic(unittest.TestCase):
    LINES = [
        '{"ts": 1.0, "method": "GET", "path": "/"}',
        '{"ts": 2.0, "method": "GET", "path": "/.env"}',
        "",
        "not json",
        '{"ts": 3.0, "method": "POST", "path": "/comment"}',
        '{"ts": 4.0, "method": "GET", "path": "/"}',
    ]

    def test_parse_skips_blank_and_malformed(self):
        entries = hh.parse_access_log_lines(self.LINES)
        self.assertEqual(len(entries), 4)
        summary = hh.summarize_access_entries(entries)
        self.assertEqual(summary["total"], 4)
        self.assertEqual(summary["by_method"], {"GET": 3, "POST": 1})
        self.assertEqual(summary["by_path"]["/"], 2)

    def test_phase_deltas_from_access_log_counts(self):
        entries = hh.parse_access_log_lines(self.LINES)
        snapshots = [0, 2, 4]  # entries counted before each phase boundary
        deltas = [hh.request_delta(snapshots[i], snapshots[i + 1])
                  for i in range(len(snapshots) - 1)]
        self.assertEqual(deltas, [2, 2])
        self.assertEqual(sum(deltas), len(entries))
        # A shrinking/unreadable count never yields a negative delta.
        self.assertEqual(hh.request_delta(4, 1), 0)

    def test_count_access_log_lines_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "access.jsonl"
            path.write_text("\n".join(self.LINES) + "\n", encoding="utf-8")
            self.assertEqual(hh.count_access_log_lines(path), 5)
            self.assertEqual(hh.count_access_log_lines(Path(tmp) / "missing"), 0)

    def test_access_lines_round_trip_json(self):
        entries = hh.parse_access_log_lines(self.LINES)
        encoded = [json.dumps(e) for e in entries]
        self.assertEqual(hh.parse_access_log_lines(encoded), entries)


class TestExternalAndSummaryShaping(unittest.TestCase):
    def test_format_external_command(self):
        out = hh.format_external_command(
            "tool -u {target} -o {out} --again {target}", "http://x", "/tmp/o.txt")
        self.assertEqual(out, "tool -u http://x -o /tmp/o.txt --again http://x")

    def test_build_summary_and_render_markdown(self):
        report = {"target": "http://127.0.0.1:8901", "runs": 5,
                  "records": safe_records()}
        bench = hh.summarize_bench_report(report)
        phase = {
            "status": "completed",
            "tier": hh.tier_label("fixture_safe", 5),
            "target": "http://127.0.0.1:8901",
            "profile": "safe",
            "runs": 5,
            "wall_seconds": 42.5,
            "request_total": 123,
            "request_count_source": "fixture access log line delta",
            "bench_report_file": "anpu-fixture-safe.json",
            "median_duration_seconds": bench["median_duration_seconds"],
            "findings": bench["findings"],
            "median_verdicts": bench["median_verdicts"],
            "misses": bench["misses"],
        }
        control_phase = {
            "status": "completed",
            "tier": hh.tier_label("control_safe", 1),
            "target": "http://127.0.0.1:8902",
            "profile": "safe",
            "runs": 1,
            "wall_seconds": 3.25,
            "request_total": 17,
            "request_count_source": "control in-memory counter delta",
            "bench_report_file": "anpu-control-safe.json",
            "median_duration_seconds": 3.0,
            "findings": {
                "per_run": [{
                    "total_findings": 1, "confirmed": 0, "unconfirmed": 1,
                    "unmatched_count": 1, "unmatched": [],
                    "reported_finding_titles": ["Odd control finding"],
                }],
                "median_total": 1, "median_confirmed": 0,
                "median_unconfirmed": 1, "median_unmatched": 1,
            },
            "median_verdicts": {},
            "misses": [],
            "signal_interpretation": "False-positive probe.",
        }
        external = {"status": "not run", "detail": hh.EXTERNAL_NOT_CONFIGURED,
                    "results": []}
        summary = hh.build_summary(
            versions={"anpu": "anpu 0.5.11-test", "python": "3.13.0",
                      "platform": "Windows-TEST", "os": "Windows",
                      "arch": "AMD64"},
            digest={"sha256": "a" * 64, "sha256_short12": "a" * 12},
            phases={"fixture_safe": phase, "control_safe": control_phase,
                    "fixture_advanced": {"status": "skipped",
                                         "reason": "--skip-advanced"}},
            external=external,
            access_logs={"fixture_file": "fixture-access.jsonl",
                         "control_file": "control-access.jsonl",
                         "fixture_total_lines": 140, "control_total_entries": 17},
            generated_at="2026-12-08T00:00:00+00:00",
        )
        self.assertEqual(summary["fixture_digest"]["sha256_short12"], "a" * 12)
        markdown = hh.render_summary_markdown(summary)
        self.assertIn("claim-grade", markdown)
        self.assertIn("weak-headers", markdown)
        self.assertIn("Misses (median verdict MISS): none.", markdown)
        self.assertIn("Odd control finding", markdown)
        self.assertIn("Control findings count (verbatim): 1", markdown)
        self.assertIn(hh.EXTERNAL_NOT_CONFIGURED, markdown)
        self.assertIn("Skipped: --skip-advanced", markdown)
        self.assertIn("Loopback stdlib fixture", markdown)
        # summary must be JSON-serializable as written to summary.json
        json.dumps(summary)


if __name__ == "__main__":
    unittest.main()
