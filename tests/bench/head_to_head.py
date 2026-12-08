#!/usr/bin/env python3
"""Fair head-to-head harness (tester-run spike, protocol P2-4 / section 3.4).

This harness is deliberately NOT wired into CI. It measures ANPU against
the planted fixture (``tests/bench``) and against a hardened negative
control, counting requests at the fixture (access log) rather than
trusting any client's self-report, and writes raw artifacts plus a
summary for a human to publish.

Protocol (docs/research/competitive-benchmarks.md section 3.4):
  * same host / same fixture, one bench at a time;
  * ANPU fixture ``safe`` at ``--runs 5`` (claim-grade tier, majority
    >= 3/5 verdicts), fixture ``advanced`` at 1 run (indicative only),
    negative-control ``safe`` at 1 run (false-positive probe);
  * pinned versions + fixture digest recorded in summary.json;
  * misses published per tier; unmatched findings are never
    auto-labelled false positives.

External competitor slot: set ``HEAD_TO_HEAD_TOOL_CMD`` to a shell
command template containing ``{target}`` and ``{out}`` placeholders to
run an external tool once per target. HEAD_TO_HEAD_TOOL_CMD is executed via the shell — only ever set it to a command you trust. It is never set by CI.
Unset (the spike default), the slot is recorded as not run --
competitor scope equivalence (e.g. nuclei default templates vs ANPU
advanced) must be declared before any external run. This harness never
installs competitors.

Precondition: Ports 8901 and 8902 must be free before running.

Usage:
    go build -o anpu ./cmd/anpu
    python tests/bench/head_to_head.py --anpu ./anpu --out-dir <dir>
    python tests/bench/head_to_head.py --anpu ./anpu --out-dir <dir> --skip-advanced

Stdlib only. Importing this module has no side effects (main() is guarded).
"""

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

FIXTURE_HOST = "127.0.0.1"
FIXTURE_PORT = 8901
CONTROL_HOST = "127.0.0.1"
CONTROL_PORT = 8902
FIXTURE_URL = f"http://{FIXTURE_HOST}:{FIXTURE_PORT}"
CONTROL_URL = f"http://{CONTROL_HOST}:{CONTROL_PORT}"

READY_TIMEOUT_SECONDS = 30
VERSION_TIMEOUT_SECONDS = 30
FIXTURE_SAFE_TIMEOUT_SECONDS = 600
CONTROL_SAFE_TIMEOUT_SECONDS = 300
ADVANCED_TIMEOUT_SECONDS = 900
EXTERNAL_TIMEOUT_SECONDS = 900

EXTERNAL_NOT_CONFIGURED = (
    "not run (no command configured; nuclei scope equivalence must be "
    "declared before any run per protocol \u00a73.4.1)"
)

# Adapted from docs/research/competitive-benchmarks.md section 3.5.
LIMITS = [
    "Loopback stdlib fixture != internet target: no TLS diversity, no "
    "WAF/CDN, no auth, no JS execution, no rate-limiting, no real "
    "passive-source behaviour (subfinder/CT-log sources need network).",
    "Signal-level matching flatters multi-engine tools (any engine's HIT "
    "counts) and hides dead rules -- ANPU's own notes prove this matters.",
    "Findings counts wobble with discovery timing (safe totals observed "
    "8-12 across runs); verdicts are stabler than counts.",
    "Request counts are only comparable if both sides count at the "
    "fixture; client-side counters (including ANPU's ledger) can drift "
    "from wire reality when a stage is bypassed.",
    "Wall time on loopback mostly measures the scanner's own scheduling, "
    "not target behaviour; advanced ~5min in CI is dominated by "
    "active-probe timeouts, which a faster network would change.",
    "Install-time comparisons are environment-sensitive (module proxy "
    "caches, Docker Hub availability, template downloads) and expire "
    "with each upstream release cadence; install times were not "
    "measured here.",
    "A 5-signal fixture cannot support precision/recall claims beyond "
    "those signals; ANPU reports recall-per-signal and refuses "
    "auto-labelled false positives.",
    "Competitor scope equivalence (e.g. nuclei default templates vs "
    "ANPU advanced) was not declared or run in this spike; see the "
    "external-tool slot status.",
]


# ---------------------------------------------------------------------------
# Pure logic (unit-tested in test_head_to_head.py; no servers/binaries)
# ---------------------------------------------------------------------------

def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def fixture_digest(path):
    """sha256 of a file, as {sha256: full, sha256_short12: first 12}."""
    digest = sha256_hex(Path(path).read_bytes())
    return {"sha256": digest, "sha256_short12": digest[:12]}


def tier_label(phase_key, runs):
    """Human tier label for a phase; only fixture-safe >=5 is claim-grade."""
    if phase_key == "fixture_safe":
        return "claim-grade" if runs >= 5 else "indicative (runs<5; not claim-grade)"
    if phase_key == "control_safe":
        return "false-positive probe (not claim-grade)"
    if phase_key == "fixture_advanced":
        return "indicative only (single-run; never claim-grade)"
    return "indicative"


def _median_number(values):
    if not values:
        return None
    med = statistics.median(values)
    if isinstance(med, float) and med.is_integer():
        return int(med)
    return med


def majority_value(values):
    """Return (majority_value_or_None, count). Majority means > n/2."""
    if not values:
        return None, 0
    counts = {}
    order = []
    for value in values:
        if value not in counts:
            order.append(value)
        counts[value] = counts.get(value, 0) + 1
    best = max(order, key=lambda v: counts[v])
    if counts[best] > len(values) / 2:
        return best, counts[best]
    return None, counts[best]


def summarize_signal_runs(records):
    """Median/majority verdict per ground-truth signal across runs.

    ``records`` is a bench Report's Records list (each record:
    {profile, duration_seconds, result: {signals: [...]}}). A signal's
    median outcome/verdict is its majority value across runs
    (>= 3 of 5 in the claim-grade tier); ``stable`` is False on a tie.
    """
    order = []
    collected = {}
    for record in records or []:
        result = (record or {}).get("result") or {}
        for signal in result.get("signals") or []:
            sid = signal.get("signal_id")
            if sid is None:
                continue
            if sid not in collected:
                order.append(sid)
                collected[sid] = {
                    "description": signal.get("description", ""),
                    "expected": signal.get("expected", ""),
                    "outcomes": [],
                    "verdicts": [],
                }
            entry = collected[sid]
            entry["outcomes"].append(signal.get("outcome"))
            entry["verdicts"].append(signal.get("verdict"))

    out = {}
    for sid in order:
        entry = collected[sid]
        outcomes = entry["outcomes"]
        verdicts = entry["verdicts"]
        median_outcome, outcome_count = majority_value(outcomes)
        median_verdict, verdict_count = majority_value(verdicts)
        hits = sum(1 for o in outcomes if o == "HIT")
        out[sid] = {
            "description": entry["description"],
            "expected": entry["expected"],
            "runs": len(outcomes),
            "outcomes": outcomes,
            "verdicts": verdicts,
            "hits": hits,
            "median_outcome": median_outcome if median_outcome is not None else "tie",
            "median_verdict": median_verdict if median_verdict is not None else "tie",
            "stable": median_outcome is not None and median_verdict is not None,
            "majority_outcome_count": outcome_count,
            "majority_verdict_count": verdict_count,
        }
    return out


def genuine_misses(median_verdicts):
    """Signal ids whose median verdict is MISS (expected hit, got none)."""
    return [sid for sid, info in median_verdicts.items()
            if info.get("median_verdict") == "MISS"]


def summarize_bench_report(report):
    """Shape one bench --format json Report dict into summary data."""
    if not isinstance(report, dict):
        raise ValueError("bench report is not a JSON object")
    records = report.get("records")
    if not records:
        raise ValueError("bench report has no records")

    per_run = []
    durations = []
    for record in records:
        result = (record or {}).get("result") or {}
        duration = record.get("duration_seconds", record.get("duration", 0.0))
        try:
            duration = float(duration)
        except (TypeError, ValueError):
            duration = 0.0
        durations.append(duration)

        total = result.get("total_findings", result.get("total", 0))
        unmatched = [
            {"id": u.get("id"), "title": u.get("title")}
            for u in (result.get("unmatched") or [])
        ]
        # Titles recoverable from the report: matched (per signal) plus
        # unmatched. Deduped by finding id, order preserved.
        seen_ids = set()
        reported_titles = []
        for signal in result.get("signals") or []:
            for matched in signal.get("matched") or []:
                fid = matched.get("id")
                if fid not in seen_ids:
                    seen_ids.add(fid)
                    if matched.get("title"):
                        reported_titles.append(matched["title"])
        for finding in unmatched:
            if finding["id"] not in seen_ids:
                seen_ids.add(finding["id"])
                if finding.get("title"):
                    reported_titles.append(finding["title"])

        per_run.append({
            "profile": record.get("profile", result.get("profile", "")),
            "duration_seconds": duration,
            "total_findings": total,
            "confirmed": result.get("confirmed", 0),
            "unconfirmed": result.get("unconfirmed", 0),
            "unmatched_count": len(unmatched),
            "unmatched": unmatched,
            "reported_finding_titles": reported_titles,
            "by_category": result.get("by_category") or {},
        })

    median_verdicts = summarize_signal_runs(records)
    return {
        "target": report.get("target", ""),
        "runs_reported": report.get("runs", len(records)),
        "records_count": len(records),
        "profile": per_run[0]["profile"] if per_run else "",
        "durations_seconds": durations,
        "median_duration_seconds": _median_number(durations),
        "findings": {
            "per_run": per_run,
            "median_total": _median_number([r["total_findings"] for r in per_run]),
            "median_confirmed": _median_number([r["confirmed"] for r in per_run]),
            "median_unconfirmed": _median_number([r["unconfirmed"] for r in per_run]),
            "median_unmatched": _median_number([r["unmatched_count"] for r in per_run]),
        },
        "median_verdicts": median_verdicts,
        "misses": genuine_misses(median_verdicts),
    }


def parse_access_log_lines(lines):
    """Parse JSONL access-log lines into dicts; blank/bad lines skipped."""
    entries = []
    for line in lines:
        line = (line or "").strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict):
            entries.append(entry)
    return entries


def summarize_access_entries(entries):
    """Totals by method and by path for a list of access-log entries."""
    by_method = {}
    by_path = {}
    for entry in entries or []:
        method = entry.get("method", "?")
        path = entry.get("path", "?")
        by_method[method] = by_method.get(method, 0) + 1
        by_path[path] = by_path.get(path, 0) + 1
    return {
        "total": len(entries or []),
        "by_method": dict(sorted(by_method.items())),
        "by_path": dict(sorted(by_path.items())),
    }


def count_access_log_lines(path):
    """Number of non-empty lines in an access-log file (0 if absent)."""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return sum(1 for line in fh if line.strip())
    except OSError:
        return 0


def request_delta(before, after):
    """Requests issued during a phase = after - before (never negative)."""
    return max(0, int(after) - int(before))


def format_external_command(template, target, out):
    """Substitute {target}/{out} placeholders in an external command."""
    return template.replace("{target}", str(target)).replace("{out}", str(out))


def build_summary(versions, digest, phases, external, access_logs, generated_at=None, error=None):
    """Assemble the summary.json dict from already-collected pieces."""
    summary = {
        "generated_at": generated_at or datetime.now(timezone.utc).isoformat(),
        "versions": versions,
        "fixture_digest": digest,
        "targets": {"fixture": FIXTURE_URL, "control": CONTROL_URL},
        "phases": phases,
        "external": external,
        "access_logs": access_logs,
        "limits": list(LIMITS),
    }
    if error:
        summary["error"] = str(error)
    return summary


def _md_cell(text):
    return str(text if text is not None else "").replace("|", "\\|").replace("\n", " ").strip()


def _render_phase_md(lines, title, phase_key, phase):
    lines.append(f"## {title}")
    lines.append("")
    if not phase:
        lines.append("Not run.")
        lines.append("")
        return
    if phase.get("status") == "skipped":
        lines.append(f"Skipped: {_md_cell(phase.get('reason', ''))}")
        lines.append("")
        return
    if phase.get("status") == "failed":
        lines.append(f"FAILED: {_md_cell(phase.get('error', ''))}")
        lines.append("")
        return

    tier = phase.get("tier", "")
    runs = phase.get("runs", "")
    lines.append(f"- Tier: {_md_cell(tier)}")
    lines.append(f"- Target: {_md_cell(phase.get('target', ''))} "
                 f"(profile {_md_cell(phase.get('profile', ''))}, runs {_md_cell(runs)})")
    lines.append(f"- Wall seconds (harness): {phase.get('wall_seconds')}")
    lines.append(f"- Median duration seconds (bench records): {phase.get('median_duration_seconds')}")
    lines.append(f"- Requests (fixture/control counted): {phase.get('request_total')}"
                 f" [{_md_cell(phase.get('request_count_source', ''))}]")
    lines.append(f"- Bench report file: {_md_cell(phase.get('bench_report_file', ''))}")
    if phase.get("signal_interpretation"):
        lines.append(f"- {_md_cell(phase['signal_interpretation'])}")
    lines.append("")

    median_verdicts = phase.get("median_verdicts") or {}
    if median_verdicts:
        lines.append("| Signal | Expected | Median outcome | Median verdict | Hits | Stable |")
        lines.append("| --- | --- | --- | --- | --- | --- |")
        for sid, info in median_verdicts.items():
            hits = f"{info.get('hits')}/{info.get('runs')}"
            lines.append(
                f"| `{_md_cell(sid)}` | {_md_cell(info.get('expected'))} "
                f"| {_md_cell(info.get('median_outcome'))} "
                f"| {_md_cell(info.get('median_verdict'))} "
                f"| {hits} | {info.get('stable')} |"
            )
        lines.append("")

    misses = phase.get("misses") or []
    if phase_key == "control_safe":
        lines.append("Ground-truth signals are not expected on the control; "
                     "the findings count below is the result.")
    elif misses:
        lines.append("Misses (median verdict MISS): " +
                     ", ".join(f"`{m}`" for m in misses) + ".")
    else:
        lines.append("Misses (median verdict MISS): none.")
    lines.append("")

    findings = phase.get("findings") or {}
    if findings:
        lines.append(
            f"Findings: median total {findings.get('median_total')} "
            f"({findings.get('median_confirmed')} confirmed / "
            f"{findings.get('median_unconfirmed')} unconfirmed), "
            f"median unmatched {findings.get('median_unmatched')}."
        )
        per_run = findings.get("per_run") or []
        if per_run:
            lines.append("Per-run findings totals: " + ", ".join(
                str(r.get("total_findings")) for r in per_run) + ".")
        if phase_key == "control_safe":
            titles = []
            for run in per_run:
                titles.extend(run.get("reported_finding_titles") or [])
            lines.append(f"Control findings count (verbatim): {len(titles)}"
                         " title(s) in the bench report:")
            if titles:
                for title in titles:
                    lines.append(f"- {_md_cell(title)}")
            else:
                lines.append("- (none)")
    lines.append("")


def render_summary_markdown(summary):
    lines = [
        "# Head-to-head spike summary",
        "",
        f"Generated: {summary.get('generated_at', '')}",
        "",
        "Tester-run harness output (protocol section 3.4; not CI). "
        "Raw bench JSON, access logs, and this summary's JSON twin are "
        "written alongside it in the harness --out-dir.",
        "",
        "## Versions and provenance",
        "",
    ]
    versions = summary.get("versions") or {}
    for key in ("anpu", "python", "platform", "os", "arch"):
        if key in versions:
            lines.append(f"- {key}: {_md_cell(versions[key])}")
    digest = summary.get("fixture_digest") or {}
    if digest:
        lines.append(f"- Fixture digest (ground-truth.yml sha256): "
                     f"`{_md_cell(digest.get('sha256_short12', ''))}` "
                     f"(full: `{_md_cell(digest.get('sha256', ''))}`)")
    lines.append("")

    phases = summary.get("phases") or {}
    _render_phase_md(lines, "Fixture safe", "fixture_safe", phases.get("fixture_safe"))
    _render_phase_md(lines, "Control safe (negative control)", "control_safe",
                     phases.get("control_safe"))
    _render_phase_md(lines, "Fixture advanced", "fixture_advanced",
                     phases.get("fixture_advanced"))

    lines.append("## External tools")
    lines.append("")
    external = summary.get("external") or {}
    lines.append(f"Status: {_md_cell(external.get('status', ''))}")
    if external.get("detail"):
        lines.append(f"Detail: {_md_cell(external['detail'])}")
    for result in external.get("results") or []:
        lines.append(
            f"- {_md_cell(result.get('target'))}: "
            f"{_md_cell(result.get('status'))}, "
            f"wall {result.get('wall_seconds')}s, "
            f"requests {result.get('request_total')}, "
            f"out {_md_cell(result.get('out_file', ''))} "
            f"(exists={result.get('output_exists')}, "
            f"bytes={result.get('output_bytes')})"
        )
    lines.append("")

    access_logs = summary.get("access_logs") or {}
    if access_logs:
        lines.append("## Access logs")
        lines.append("")
        lines.append(f"- Fixture: {_md_cell(access_logs.get('fixture_file', ''))} "
                     f"({access_logs.get('fixture_total_lines')} lines total)")
        lines.append(f"- Control: {_md_cell(access_logs.get('control_file', ''))} "
                     f"({access_logs.get('control_total_entries')} entries total)")
        lines.append("")

    lines.append("## Limits")
    lines.append("")
    for limit in summary.get("limits") or LIMITS:
        lines.append(f"- {limit}")
    lines.append("")

    if summary.get("error"):
        lines.append("## Harness error")
        lines.append("")
        lines.append(_md_cell(summary["error"]))
        lines.append("")
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Negative-control target (in-process, thread)
# ---------------------------------------------------------------------------

CONTROL_INDEX = (
    b"<!doctype html>\n<html><head><title>Control</title></head><body>"
    b"<h1>Control</h1><p>Benign fixed page. No planted signals.</p>"
    b"</body></html>\n"
)

CONTROL_SECURITY_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; base-uri 'self'; frame-ancestors 'self'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
]


class ControlHandler(BaseHTTPRequestHandler):
    server_version = "HardenedControl/1.0"

    def log_message(self, *args):  # keep harness output clean
        pass

    def _record(self):
        entries = getattr(self.server, "access_entries", None)
        lock = getattr(self.server, "access_lock", None)
        if entries is None:
            return
        entry = {"ts": time.time(), "method": self.command, "path": self.path}
        if lock is not None:
            with lock:
                entries.append(entry)
        else:
            entries.append(entry)

    def _send(self, code, body, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        for name, value in CONTROL_SECURITY_HEADERS:
            self.send_header(name, value)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _drain_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            self.rfile.read(min(length, 65536))

    def do_GET(self):
        self._record()
        if self.path == "/" or self.path.startswith("/?"):
            self._send(200, CONTROL_INDEX)
        else:
            self._send(404, b"not found", "text/plain; charset=utf-8")

    do_HEAD = do_GET

    def _reject(self):
        self._record()
        self._drain_body()
        self._send(404, b"not found", "text/plain; charset=utf-8")

    do_POST = _reject
    do_PUT = _reject
    do_DELETE = _reject
    do_PATCH = _reject
    do_OPTIONS = _reject
    do_TRACE = _reject
    do_DEBUG = _reject
    do_TRACK = _reject
    do_TEST = _reject
    # CONNECT is deliberately left unhandled: its request target is
    # authority-form (host:port), not a path this control serves, so it
    # falls through to the default 501 like any unimplemented method.


class _ControlServer(ThreadingHTTPServer):
    request_queue_size = 128


def start_control_server():
    server = _ControlServer((CONTROL_HOST, CONTROL_PORT), ControlHandler)
    server.access_entries = []
    server.access_lock = threading.Lock()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def control_entry_count(server):
    with server.access_lock:
        return len(server.access_entries)


def write_control_access_log(server, path):
    with server.access_lock:
        entries = list(server.access_entries)
    with open(path, "w", encoding="utf-8") as fh:
        for entry in entries:
            fh.write(json.dumps(entry) + "\n")
    return entries


# ---------------------------------------------------------------------------
# Harness plumbing (subprocesses / readiness / phases)
# ---------------------------------------------------------------------------

def repo_root():
    return Path(__file__).resolve().parents[2]


def wait_for_http(url, timeout=READY_TIMEOUT_SECONDS, proc=None):
    deadline = time.monotonic() + timeout
    last_error = None
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            raise RuntimeError(
                f"fixture server exited early (rc={proc.poll()}) waiting for {url}")
        ready = False
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                ready = 200 <= response.status < 400
        except Exception as exc:  # connection refused while booting, etc.
            last_error = exc
        if ready:
            # Re-check the child after readiness: if it already exited, a
            # stale server owns the port and answered instead of ours.
            if proc is not None and proc.poll() is not None:
                raise RuntimeError(
                    f"fixture server exited early (rc={proc.poll()}) after "
                    f"{url} became ready — a stale server may own port "
                    f"{FIXTURE_PORT}; ports 8901 and 8902 must be free "
                    f"before running")
            return
        time.sleep(0.25)
    raise RuntimeError(f"target at {url} never became ready: {last_error}")


def capture_anpu_version(anpu_abs):
    completed = subprocess.run(
        [str(anpu_abs), "--version"],
        capture_output=True, text=True, timeout=VERSION_TIMEOUT_SECONDS,
        check=False,
    )
    output = (completed.stdout or completed.stderr or "").strip()
    if completed.returncode != 0 or not output:
        raise RuntimeError(
            f"`anpu --version` failed (rc={completed.returncode}): {output[-500:]}")
    return output.splitlines()[0].strip()


def start_fixture_server(root, out_dir):
    access_path = (out_dir / "fixture-access.jsonl").resolve()
    if access_path.exists():
        access_path.unlink()
    env = dict(os.environ)
    env["BENCH_ACCESS_LOG"] = str(access_path)
    env["BENCH_HOST"] = FIXTURE_HOST
    env["BENCH_PORT"] = str(FIXTURE_PORT)
    server_py = root / "tests" / "bench" / "server.py"
    log_path = out_dir / "fixture-server.log"
    with open(log_path, "ab") as log_fh:
        proc = subprocess.Popen(
            [sys.executable, str(server_py)],
            env=env, stdout=log_fh, stderr=subprocess.STDOUT, cwd=str(root),
        )
    return proc, access_path


def terminate_process(proc):
    if proc is None or proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass


def run_bench_phase(anpu_abs, root, ground_truth, out_dir, phase_key, target,
                    profile, runs, out_name, timeout_seconds, count_requests,
                    request_count_source, extra=None):
    tier = tier_label(phase_key, runs)
    out_path = out_dir / out_name
    before = count_requests()
    started = time.monotonic()
    try:
        completed = subprocess.run(
            [
                str(anpu_abs), "bench",
                "--target", target,
                "--profiles", profile,
                "--runs", str(runs),
                "--format", "json",
                "--ground-truth", str(ground_truth),
                "--out", str(out_path),
            ],
            capture_output=True, text=True, timeout=timeout_seconds,
            cwd=str(root), check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"bench phase {phase_key} timed out after {timeout_seconds}s") from exc
    wall = round(time.monotonic() - started, 3)
    after = count_requests()
    if completed.returncode != 0:
        tail = ((completed.stderr or "") + (completed.stdout or ""))[-2000:]
        raise RuntimeError(
            f"bench phase {phase_key} failed (rc={completed.returncode}): {tail}")
    try:
        report = json.loads(out_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RuntimeError(f"cannot parse bench report {out_path}: {exc}") from exc

    summary = summarize_bench_report(report)
    phase = {
        "status": "completed",
        "tier": tier,
        "target": target,
        "profile": profile,
        "runs": runs,
        "wall_seconds": wall,
        "request_total": request_delta(before, after),
        "request_count_source": request_count_source,
        "bench_report_file": out_name,
        "median_duration_seconds": summary["median_duration_seconds"],
        "durations_seconds": summary["durations_seconds"],
        "findings": summary["findings"],
        "median_verdicts": summary["median_verdicts"],
        "misses": summary["misses"],
    }
    if extra:
        phase.update(extra)
    return phase


def run_external_phase(template, out_dir, count_fixture, count_control, external=None):
    """Run the external tool once per target; returns the external slot dict.

    ``external`` is mutated in place when supplied so partial results
    survive a failure raise into the caller's summary.
    """
    if external is None:
        external = {"status": "running", "detail": "", "results": []}
    plan = [
        (FIXTURE_URL, "external-fixture.out", count_fixture, "fixture access log"),
        (CONTROL_URL, "external-control.out", count_control, "control counter"),
    ]
    for label, (target, out_name, counter, source) in zip(
            ("fixture", "control"), plan):
        out_path = out_dir / out_name
        if out_path.exists():
            out_path.unlink()
        command = format_external_command(template, target, out_path)
        before = counter()
        started = time.monotonic()
        try:
            completed = subprocess.run(
                command, shell=True, capture_output=True, text=True,
                timeout=EXTERNAL_TIMEOUT_SECONDS, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            wall = round(time.monotonic() - started, 3)
            result = {
                "target": target, "status": "failed", "wall_seconds": wall,
                "request_total": request_delta(before, counter()),
                "request_count_source": source, "out_file": out_name,
                "output_exists": out_path.exists(),
                "output_bytes": out_path.stat().st_size if out_path.exists() else 0,
                "error": f"timed out after {EXTERNAL_TIMEOUT_SECONDS}s",
            }
            external["results"].append(result)
            external["status"] = "failed"
            external["detail"] = f"external tool failed on {label} target: timeout"
            raise RuntimeError(external["detail"]) from exc
        wall = round(time.monotonic() - started, 3)
        exists = out_path.exists()
        result = {
            "target": target,
            "status": "completed" if completed.returncode == 0 else "failed",
            "wall_seconds": wall,
            "request_total": request_delta(before, counter()),
            "request_count_source": source,
            "out_file": out_name,
            "output_exists": exists,
            "output_bytes": out_path.stat().st_size if exists else 0,
            "returncode": completed.returncode,
        }
        external["results"].append(result)
        if completed.returncode != 0:
            external["status"] = "failed"
            tail = ((completed.stderr or "") + (completed.stdout or ""))[-1000:]
            external["detail"] = f"external tool failed on {label} target (rc={completed.returncode}): {tail}"
            raise RuntimeError(external["detail"])
    external["status"] = "completed"
    external["detail"] = "ran once per target via HEAD_TO_HEAD_TOOL_CMD"
    return external


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Head-to-head harness spike (tester-run, not CI).")
    parser.add_argument("--anpu", required=True,
                        help="path to a built anpu binary (harness does not build)")
    parser.add_argument("--out-dir", required=True,
                        help="directory for raw JSON, access logs, summary.json/md")
    parser.add_argument("--runs-safe", type=int, default=5,
                        help="fixture safe runs (default 5 = claim-grade tier)")
    parser.add_argument("--skip-advanced", action="store_true",
                        help="skip the single-run advanced phase (quick smoke)")
    parser.add_argument("--keep-servers-on-failure", action="store_true",
                        help="leave fixture/control running if the harness fails")
    args = parser.parse_args(argv)
    if args.runs_safe < 1:
        parser.error("--runs-safe must be >= 1")

    anpu_abs = Path(args.anpu).expanduser()
    if not anpu_abs.is_file():
        print(f"head-to-head: anpu binary not found: {args.anpu}", file=sys.stderr)
        return 2
    anpu_abs = anpu_abs.resolve()

    out_dir = Path(args.out_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_dir = out_dir.resolve()
    root = repo_root()
    ground_truth = (root / "tests" / "bench" / "ground-truth.yml").resolve()

    versions = {}
    digest = {}
    phases = {}
    external = {"status": "not run", "detail": EXTERNAL_NOT_CONFIGURED, "results": []}
    access_logs = {
        "fixture_file": "fixture-access.jsonl",
        "control_file": "control-access.jsonl",
        "fixture_total_lines": 0,
        "control_total_entries": 0,
        "fixture_by_method": {},
        "control_by_method": {},
    }
    fixture_proc = None
    control_server = None
    control_thread = None
    access_path = out_dir / "fixture-access.jsonl"
    error = None
    summary_written = False

    def write_outputs():
        nonlocal summary_written
        if control_server is not None:
            try:
                entries = write_control_access_log(
                    control_server, out_dir / "control-access.jsonl")
                access_logs["control_total_entries"] = len(entries)
                access_logs["control_by_method"] = summarize_access_entries(entries)["by_method"]
            except OSError as exc:
                print(f"head-to-head: cannot write control access log: {exc}",
                      file=sys.stderr)
        else:
            # Control never started (early failure): truncate any stale
            # log from a reused out-dir so counts match this run.
            (out_dir / "control-access.jsonl").write_text("", encoding="utf-8")
        fixture_lines = count_access_log_lines(access_path)
        access_logs["fixture_total_lines"] = fixture_lines
        try:
            with open(access_path, "r", encoding="utf-8", errors="replace") as fh:
                entries = parse_access_log_lines(fh)
            access_logs["fixture_by_method"] = summarize_access_entries(entries)["by_method"]
        except OSError:
            pass
        summary = build_summary(versions, digest, phases, external, access_logs, error=error)
        (out_dir / "summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        (out_dir / "summary.md").write_text(
            render_summary_markdown(summary), encoding="utf-8")
        summary_written = True

    try:
        versions = {
            "anpu": capture_anpu_version(anpu_abs),
            "anpu_binary": str(anpu_abs),
            "python": platform.python_version(),
            "platform": platform.platform(),
            "os": platform.system(),
            "arch": platform.machine(),
        }
        digest = fixture_digest(ground_truth)

        def count_fixture():
            return count_access_log_lines(access_path)

        def count_control():
            return control_entry_count(control_server) if control_server else 0

        fixture_proc, access_path = start_fixture_server(root, out_dir)
        wait_for_http(FIXTURE_URL + "/", proc=fixture_proc)

        control_server, control_thread = start_control_server()
        wait_for_http(CONTROL_URL + "/")

        def do_phase(key, **kwargs):
            try:
                phases[key] = run_bench_phase(
                    anpu_abs, root, ground_truth, out_dir, key, **kwargs)
            except Exception as exc:
                phases[key] = {
                    "status": "failed",
                    "tier": tier_label(key, kwargs.get("runs", 1)),
                    "target": kwargs.get("target", ""),
                    "profile": kwargs.get("profile", ""),
                    "runs": kwargs.get("runs", 1),
                    "error": str(exc),
                }
                raise

        do_phase(
            "fixture_safe",
            target=FIXTURE_URL, profile="safe", runs=args.runs_safe,
            out_name="anpu-fixture-safe.json",
            timeout_seconds=FIXTURE_SAFE_TIMEOUT_SECONDS,
            count_requests=count_fixture,
            request_count_source="fixture access log line delta",
        )
        do_phase(
            "control_safe",
            target=CONTROL_URL, profile="safe", runs=1,
            out_name="anpu-control-safe.json",
            timeout_seconds=CONTROL_SAFE_TIMEOUT_SECONDS,
            count_requests=count_control,
            request_count_source="control in-memory counter delta",
            extra={
                "signal_interpretation": (
                    "False-positive probe: ground-truth fixture signals are "
                    "not planted here, so findings on this target are the "
                    "result; signal verdicts vs ground-truth.yml are not "
                    "fixture recall."
                ),
            },
        )
        if args.skip_advanced:
            phases["fixture_advanced"] = {
                "status": "skipped",
                "tier": tier_label("fixture_advanced", 1),
                "reason": "--skip-advanced",
            }
        else:
            do_phase(
                "fixture_advanced",
                target=FIXTURE_URL, profile="advanced", runs=1,
                out_name="anpu-fixture-advanced.json",
                timeout_seconds=ADVANCED_TIMEOUT_SECONDS,
                count_requests=count_fixture,
                request_count_source="fixture access log line delta",
            )

        template = os.environ.get("HEAD_TO_HEAD_TOOL_CMD")
        if template:
            external = run_external_phase(
                template, out_dir, count_fixture, count_control, external)
    except Exception as exc:  # harness/infra failure -> nonzero, artifacts still written
        error = exc
        print(f"head-to-head: {exc}", file=sys.stderr)
    finally:
        if not summary_written:
            try:
                write_outputs()
            except Exception as write_exc:  # never mask the original error
                print(f"head-to-head: cannot write summary: {write_exc}",
                      file=sys.stderr)
                if error is None:
                    error = write_exc
        keep = bool(error) and args.keep_servers_on_failure
        if keep:
            print("head-to-head: --keep-servers-on-failure set; "
                  "leaving servers running on "
                  f"{FIXTURE_URL} and {CONTROL_URL}", file=sys.stderr)
        else:
            terminate_process(fixture_proc)
            if control_server is not None:
                control_server.shutdown()
                control_server.server_close()
                if control_thread is not None:
                    control_thread.join(timeout=5)

    return 1 if error else 0


if __name__ == "__main__":
    sys.exit(main())
