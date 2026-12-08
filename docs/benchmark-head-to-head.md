# ANPU head-to-head harness (tester-run spike)

Implements the fair head-to-head method defined in
[`docs/research/competitive-benchmarks.md`](research/competitive-benchmarks.md)
section 3.4 (plan P2-4), with the limits from section 3.5. This harness
is **tester-run, not CI**: the gated honesty bench in
[`docs/benchmark.md`](benchmark.md) is unchanged and remains the only
freshness-gated measurement. Numbers below are ANPU-only spike results
quoted exactly from the harness `summary.json` described in
[Spike results](#spike-results); no competitor numbers exist in this
document because no competitor was run (see
[External tools](#external-tools)).

## Protocol summary

Per section 3.4, a fair comparison means:

- **Same host, same fixture/target, same profile-equivalent intent**, one
  bench at a time. Competitor equivalents must be declared per tool
  (e.g. nuclei default templates vs ANPU advanced is *not* equivalent
  scope — say so in the table, or don't run it).
- **Pinned versions recorded in the artifact**: ANPU version, Python
  version, OS/arch, fixture digest (sha256 of `tests/bench/ground-truth.yml`).
  No `@latest` anywhere for a tool under comparison.
- **Median of repeats**: `>=5` runs per tool/profile for ANPU
  (`--runs 5`); a verdict counts only if it holds in `>=3/5` (majority,
  mirroring the variance policy in `docs/benchmark.md`).
- **Requests counted at the fixture**, not from a client's self-report:
  the fixture access log (below), and the control's in-memory counter.
- **Misses published per tool** in the same table format as ANPU's own
  bench, with unmatched findings counted but never auto-labelled false
  positives. Install time is measured separately and was not measured here.

Tiers used by this harness, in decreasing strength of claim:

| Tier | Phase | Runs | Meaning |
| --- | --- | --- | --- |
| claim-grade | fixture `safe` | 5 (`--runs-safe 5`, the default) | Majority (`>=3/5`) median verdicts may support a claim. |
| false-positive probe | control `safe` | 1 | Single-run probe of findings on a hardened page with no planted signals; never claim-grade. |
| indicative only | fixture `advanced` | 1 | Single run shown for context; **never claim-grade**. |

Fixture request counting is opt-in in the fixture itself:
`tests/bench/server.py` appends one JSON line `{ts, method, path}` per
request to `BENCH_ACCESS_LOG` **only when that environment variable is
set** (append mode, flushed per request, thread-safe). Unset — the
`docker-compose.yml` / `bench.yml` default — responses are identical
and no file is touched, so the existing bench gate is unaffected.

## How to run

```sh
go build -o anpu ./cmd/anpu
python tests/bench/head_to_head.py --anpu ./anpu --out-dir <dir>
```

Quick smoke (skips the ~10-minute advanced run; `safe` tier labelling
downgrades automatically if `--runs-safe` is below 5):

```sh
python tests/bench/head_to_head.py --anpu ./anpu --out-dir <dir> --skip-advanced
```

Pure-logic unit tests (synthetic inputs; no servers, no anpu binary):

```sh
python tests/bench/test_head_to_head.py
```

Precondition: Ports 8901 and 8902 must be free before running.

The harness starts the fixture on `http://127.0.0.1:8901` (subprocess,
`sys.executable`, with `BENCH_ACCESS_LOG` pointed at the output
directory) and the negative control on `http://127.0.0.1:8902`
(in-process thread: fixed benign page, explicit security headers —
Content-Security-Policy, X-Content-Type-Options, X-Frame-Options,
Strict-Transport-Security, Referrer-Policy, Permissions-Policy — no
planted `.env`/`backup.zip`/reflection/redirect endpoints, every other
path a short 404). It then runs, one at a time and with generous
timeouts (advanced capped at 900s by the harness):

1. fixture `safe`, `--runs 5 --format json` -> `anpu-fixture-safe.json`
2. control `safe`, `--runs 1` -> `anpu-control-safe.json`
3. fixture `advanced`, `--runs 1` -> `anpu-fixture-advanced.json`
   (skipped with `--skip-advanced`)

Request totals per phase are access-log/counter **deltas** between
snapshots taken around each phase, so harness readiness probes are not
attributed to any phase. Outputs in `--out-dir`: the three raw bench
JSON files above, `fixture-access.jsonl`, `control-access.jsonl`
(written from the control's in-memory entries), `summary.json`, and
`summary.md`. Misses are data, not harness failure: the harness exits 0
when measurement succeeded, and nonzero only on harness/infrastructure
errors (fixture never ready, bench command failure, parse errors).
Child servers are terminated in a `finally` block after the run — on
success and on failure alike — except when a failure occurred and
`--keep-servers-on-failure` was passed, in which case they are left
running for inspection.

### External-tool slot

Set `HEAD_TO_HEAD_TOOL_CMD` to a shell command template containing
`{target}` and `{out}` to run an external tool once per target (15-minute
timeout each; requests counted from the same fixture/control deltas;
output collected at `{out}`). HEAD_TO_HEAD_TOOL_CMD is executed via the shell — only ever set it to a command you trust. It is never set by CI. The harness never installs tools. Unset, the slot records exactly:

> not run (no command configured; nuclei scope equivalence must be declared before any run per protocol §3.4.1)

## Spike results

These numbers are quoted exactly from the `summary.json`/`summary.md`
generated by the spike run described here (precision as recorded there;
harness wall times are rounded by the harness to 3 decimals). The raw
spike artifacts were generated in a temporary out-directory outside the
repository and are not committed; re-running the command above
regenerates them.

Provenance (from `summary.json`):

- Generated: `2026-12-08T22:05:37.862412+00:00`
- ANPU: `anpu version 0.5.11`
- Python: `3.14.8`
- Platform: `Windows-11-10.0.26300-SP0`; OS `Windows`; arch `AMD64`
- Fixture digest: `defa4f74bd08` (full sha256
  `defa4f74bd087461b41caf29b1305f34c72c1e01387131b5def8d19f51f46f3b`
  of `tests/bench/ground-truth.yml`)

### Fixture safe — claim-grade tier (5 runs)

| Signal | Expected | Median outcome | Median verdict | Hits | Stable |
| --- | --- | --- | --- | --- | --- |
| `weak-headers` | hit | HIT | ok | 5/5 | True |
| `exposed-env` | miss-expected | MISS | ok | 0/5 | True |
| `backup-zip` | miss-expected | MISS | ok | 0/5 | True |
| `reflected-xss` | miss-expected | MISS | ok | 0/5 | True |
| `open-redirect` | miss-expected | MISS | ok | 0/5 | True |

Misses (median verdict MISS): none. The four `MISS` outcomes above are
expected misses (`safe` is passive; those engines are out of scope by
design), not detection gaps.

- Findings: median total 12 (9 confirmed / 3 unconfirmed), median
  unmatched 11. Per-run findings totals: 12, 12, 12, 12, 12.
- Wall seconds (harness): 17.805. Median duration seconds (bench
  records): 2.9450385.
- Requests: 290 (fixture access-log line delta for this phase).

### Control safe — false-positive probe (1 run, not claim-grade)

- Findings count (verbatim): 7 — 4 confirmed / 3 unconfirmed in the
  bench result, 6 unmatched, by category: cookies 1,
  information-exposure 1, security-headers 3, tls 2. The bench report
  lists these finding titles, in order:

  1. `Security headers posture — 3 of 8 recommended headers absent`
  2. `Plain HTTP is not redirected to HTTPS`
  3. `DNS resolution`
  4. `No cookies observed on initial response`
  5. `Server header discloses version information`
  6. `CSP does not set object-src 'none'`
  7. `HTTPS not available on standard port`

  These are quoted verbatim as the probe result. They are not
  auto-adjudicated false positives: the bench JSON does not name which
  3 of the 8 recommended headers the scanner counted absent on the
  control (which served the six explicit headers listed under
  [How to run](#how-to-run)), and several titles describe plain-HTTP
  loopback facts about any HTTP control target. The control was not
  tuned after this measurement.
- Wall seconds (harness): 2.667. Median duration seconds (bench
  records): 2.5867486.
- Requests: 42 (control in-memory counter delta for this phase).

Ground-truth signal verdicts computed against the control are not
fixture recall (no planted signals exist there) and are not reported
as misses.

### Fixture advanced — indicative only (single run, never claim-grade)

| Signal | Expected | Median outcome | Median verdict | Hits | Stable |
| --- | --- | --- | --- | --- | --- |
| `weak-headers` | hit | HIT | ok | 1/1 | True |
| `exposed-env` | hit | HIT | ok | 1/1 | True |
| `backup-zip` | hit | HIT | ok | 1/1 | True |
| `reflected-xss` | hit | HIT | ok | 1/1 | True |
| `open-redirect` | hit | HIT | ok | 1/1 | True |

Misses (median verdict MISS): none in this single run. For a 1-run
phase, "stable" only restates that one run's majority-of-one; it carries
no claim-grade weight.

- Findings: 28 total (15 confirmed / 13 unconfirmed), 22 unmatched.
  Single-run counts are indicative context, not gated values.
- Wall seconds (harness): 600.812. Median duration seconds (bench
  records): 600.6772754.
- Requests: 959 (fixture access-log line delta for this phase).

### Request-total reconciliation

- Fixture access log: 1250 lines total in `fixture-access.jsonl`
  (= 290 safe-phase + 959 advanced-phase + 1 readiness probe).
  By method overall: DEBUG 1, GET 1188, HEAD 26, OPTIONS 2, POST 29,
  TEST 1, TRACE 2, TRACK 1.
- Control access log: 43 entries total in `control-access.jsonl`
  (= 42 control-phase + 1 readiness probe).
  By method overall: GET 38, HEAD 1, POST 4.

Both servers were terminated at the end of the run (ports 8901/8902
free afterwards).

## External tools

Competitor tools were **not run** in this spike, and no competitor
numbers are published here (none exist). External slot status from
`summary.json`: not run (no command configured; nuclei scope
equivalence must be declared before any run per protocol §3.4.1).
No tool was installed by this work.

## Limits

Adapted from section 3.5 of
[`docs/research/competitive-benchmarks.md`](research/competitive-benchmarks.md);
every one applies to the spike numbers above:

- Loopback stdlib fixture != internet target: no TLS diversity, no
  WAF/CDN, no auth, no JS execution, no rate-limiting, no real
  passive-source behaviour (subfinder/CT-log sources need network).
- Signal-level matching flatters multi-engine tools (any engine's HIT
  counts) and hides dead rules — ANPU's own notes prove this matters.
- Findings counts wobble with discovery timing (safe totals observed
  8-12 across runs — a calibration figure from `docs/benchmark.md` /
  section 3.5, not derived from this spike); verdicts are stabler than
  counts.
- Request counts are only comparable if both sides count at the
  fixture; client-side counters (including ANPU's ledger) can drift
  from wire reality when a stage is bypassed.
- Wall time on loopback mostly measures the scanner's own scheduling,
  not target behaviour; advanced ~5min in CI (a calibration/CI-comment
  figure from `docs/benchmark.md` / section 3.5, not derived from this
  spike — cf. the measured advanced wall time in
  [Spike results](#spike-results)) is dominated by active-probe
  timeouts, which a faster network would change.
- Install-time comparisons are environment-sensitive (module proxy
  caches, Docker Hub availability, template downloads) and expire
  with each upstream release cadence; install times were not
  measured here.
- A 5-signal fixture cannot support precision/recall claims beyond
  those signals; ANPU reports recall-per-signal and refuses
  auto-labelled false positives.
- Competitor scope equivalence (e.g. nuclei default templates vs
  ANPU advanced) was not declared or run in this spike; see the
  external-tool slot status above.

Intentionally unmeasured here (follow-ups, not results): any
competitor run under a declared scope equivalence, a claim-grade
(`>=5` runs) advanced tier, install-to-first-result times for any
tool, and adjudication of unmatched/control findings beyond quoting
them verbatim.
