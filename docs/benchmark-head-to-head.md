# ANPU head-to-head harness (tester-run spike)

Implements the fair head-to-head method defined in
[`docs/research/competitive-benchmarks.md`](research/competitive-benchmarks.md)
section 3.4 (plan P2-4), with the limits from section 3.5. This harness
is **tester-run, not CI**: the gated honesty bench in
[`docs/benchmark.md`](benchmark.md) is unchanged and remains the only
freshness-gated measurement. Numbers in the spike section below are
ANPU-only spike results quoted exactly from the harness
`summary.json` described in [Spike results](#spike-results); the spike
measured no competitor tools (see [External tools](#external-tools)) —
a later dated section reports a pinned-nuclei run.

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
| indicative only | fixture `advanced` | 1 | Single run shown for context; **never claim-grade** (spike-era tiering; the later dated Reflected-XSS sharpening section below reports a claim-grade 5-run advanced tier for its new signals). |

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
numbers are published in the spike section (none exist there; a later
dated section reports a pinned-nuclei run). External slot status from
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

## Detection head-to-head (2026-12-10)

This section extends the spike above with actual detection runs:
ANPU `safe`/`advanced`/`ultra`, raw nuclei v3.11.1 with its default
template set, and ANPU's embedded ZAP fallback. Every number below
was measured in this run against the `tests/bench` fixture on
`http://127.0.0.1:8901` (loopback only) and mechanically spot-checked
against the raw artifacts (bench JSONs, nuclei JSONL, scan JSON,
access log) before publication. No competitor claim is made beyond
what was actually run and recorded here.

### Method

No harness code was changed for this section. The fixture was driven
directly (`tests/bench/server.py` started with
`BENCH_ACCESS_LOG=<temp>/access.jsonl`), access-log line counts were
snapshotted before/after every run, and the ANPU phases were run via
`anpu bench` (which accepts `--profiles ultra`; verified in
`cmd/anpu/bench.go` through `splitProfiles`/`models.Profile.Valid`),
so the ANPU rows use bench `Evaluate` signal verdicts against
`tests/bench/ground-truth.yml` exactly as the spike did. The
negative control was not re-run (spike already covered it; this task
is detection-focused). All runs were local loopback fixture runs;
no release workflow was re-run and nothing was published.

| Config | Tool / version | Scope (equivalence caveat) | Runs / tier | Wall time |
| --- | --- | --- | --- | --- |
| A. ANPU safe | ANPU `anpu version 0.5.11` (temp-built, `GOTOOLCHAIN=go1.27.4`, module pseudo-version at `e99c1a5`) | ANPU `safe` profile; passive by design | 5 runs, claim-grade tier | 38.742 s total (harness wall, 5 runs); bench record durations 3.8643585-12.1839727 s, median 6.8644703 s |
| B. ANPU advanced | ANPU `anpu version 0.5.11` (same build) | ANPU `advanced` profile | 1 run, indicative only (never claim-grade) | 192.439 s (bench record duration 192.3555207 s) |
| C. ANPU ultra | ANPU `anpu version 0.5.11` (same build) | ANPU `ultra` profile; the only profile whose pipeline includes the ZAP stage (`pipeline_stages.go`: "ultra profile only") | 1 run, indicative only | 195.899 s (bench record duration 195.8080116 s); completed well inside the 20-minute cap — not INCOMPLETE |
| D. Raw nuclei | nuclei v3.11.1 pinned (`GOTOOLCHAIN=go1.27.4 go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1`, `GOBIN=<temp>`); `--version` output verbatim: `[INF] Nuclei Engine Version: v3.11.1` (config dir `C:\Users\maram\AppData\Roaming\nuclei`, cache dir `C:\Users\maram\AppData\Local\nuclei`, PDCP dir `C:\Users\maram\.pdcp`) | **Default template set, NOT equivalent to ANPU advanced (per research section 3.4.1). This caveat applies wherever the nuclei column appears.** Command: `nuclei -u http://127.0.0.1:8901 -jsonl -o <temp>/nuclei.jsonl -silent -timeout 10` (no `-rate-limit` added; no fixture thread exhaustion observed). Template provenance: `$HOME\nuclei-templates` (pre-existing on this host; not downloaded by this task), 14,633 `*.yaml` files (plus 22 `*.yml`), no `.git` directory (git HEAD unavailable), `TEMPLATES-STATS.json` last written 2026-12-08 23:58:28 local, directory/`.checksum` last written 2026-12-09 00:01:26 local | 1 run, indicative only | 414.204 s; completed well inside the 20-minute cap — not INCOMPLETE |
| E. ZAP fallback (ANPU embedded, no daemon) | ANPU embedded ZAP fallback (no zap binary or ZAP daemon on this host — environment description, not an archived log artifact; the run driver sets empty temp `GOPATH`/`GOBIN`/`ANPU_HOME`, isolating ANPU's own tool resolution and history, and the scan JSON's `detection_method` = "embedded ZAP passive check: framing headers absent" proves fallback execution — by `zap.go` `Run`, that path runs only when neither a reachable Docker daemon nor a zap binary resolves) | Fallback checks only (`zap.go` `runEmbedded`: clickjacking framing, robots.txt sensitive Disallow entries, mixed content, verbose error pages). **Fallback != raw ZAP; these numbers must never be presented as raw ZAP results.** | Extracted from the C (ultra) profile run plus targeted scan probes (below); indicative only | Fallback runs inside the C wall (its own requests are inside that phase's access-log delta); standalone probe walls: `--only zap` ultra scan 3.935 s / 5 requests, full ultra scan probe 193.175 s / 904 requests |

Environment and fixture:

- Host: Windows 11 (`Microsoft Windows NT 10.0.26300.0`), AMD64;
  Python 3.14.8; Go toolchain go1.27.4 (`GOTOOLCHAIN=go1.27.4`).
- Fixture digest: `defa4f74bd08` (full sha256
  `defa4f74bd087461b41caf29b1305f34c72c1e01387131b5def8d19f51f46f3b`
  of `tests/bench/ground-truth.yml`) — identical to the spike digest,
  so the same manifest was measured.
- ANPU phases were isolated from host-installed tools with an empty
  temp `GOPATH`/`GOBIN` and `ANPU_HOME=<temp>/anpu-home`, so ANPU's
  embedded nuclei/ZAP fallbacks were the executions under test (the
  host otherwise has nuclei and many wrapper binaries in its Go bin).
- Raw artifacts (bench JSONs, `nuclei.jsonl`, scan JSONs, access
  logs) were kept in a temporary directory outside the repository;
  servers were terminated after the runs; port 8901 verified free.
- No INCOMPLETE runs: every phase completed inside its cap
  (ANPU phases <= 1200 s caps; nuclei <= 1200 s).

### Signal mapping rules

Declared before results. Ground-truth signals and classes:
`weak-headers` (headers/posture), `exposed-env`
(exposed-config/secrets), `backup-zip` (backup/exposure),
`reflected-xss` (reflected-xss/injection), `open-redirect`
(open-redirect).

- **ANPU configs (A/B/C):** bench `Evaluate` verdicts (signal-level,
  ground-truth contract in `tests/bench/ground-truth.yml`): a signal
  is HIT when >=1 finding matches its rule (title substring +
  category + URL path); the table quotes outcome + verdict per
  signal. For `ultra`, the expected column defaults to `hit` when a
  signal declares no `ultra` expectation (`Evaluate` fallback), so
  ultra verdicts are bench-computed, not hand-mapped.
- **Raw nuclei (D):** defined from the actual JSONL template files
  before tabulation. A signal is HIT if >=1 mapped finding exists in
  `nuclei.jsonl` (13 findings total):

  | Signal | Nuclei counting rule (this run) | Mapped findings |
  | --- | --- | --- |
  | `weak-headers` | `template-id` = `http-missing-security-headers` (title "HTTP Missing Security Headers") with `matched-at` = `http://127.0.0.1:8901` | 10 (one per missing-header matcher) |
  | `exposed-env` | `template-id` = `generic-env` (title "Generic Env File Disclosure", probes `/.env` and variants, regex for `KEY|TOKEN|PASS|SECRET|...=` assignments) with `matched-at` = `http://127.0.0.1:8901/.env` | 1 |
  | `backup-zip` | `template-id` = `zip-backup-files` (title "Compressed Backup File - Detect", filename/extension payloads with archive magic-byte matchers) with `matched-at` = `http://127.0.0.1:8901/backup.zip` | 1 |
  | `reflected-xss` | Any finding whose `template-id` contains `xss` (case-insensitive) or whose `info.name` contains `reflected`, with `matched-at` under `/search` | 0 — MISS |
  | `open-redirect` | Any finding whose `template-id` contains `redirect` (case-insensitive) or whose `info.name` contains `redirect`, with `matched-at` under `/go` | 0 — MISS |

  Findings not mapped to any signal: 1 of 13 — `tech-detect` (1).
  Mapped: 12 of 13. (The shipped template catalog does contain
  xss/redirect templates, e.g. `window-name-domxss.yaml`,
  `headless-open-redirect.yaml`; none matched this fixture in this
  run — the zeros above are run results, not missing templates.)

- **ZAP fallback (E):** bench JSON carries only finding `id` +
  `title`, and dedup rewrites fallback IDs (`zap-xframe-<ts>`,
  `zap-robots-<ts>`, `zap-mixed-<ts>`, `zap-verbose-err-<ts>` in
  `zap.go` `runEmbedded`) to `anpu-<sha1>` via `stableID`, recording
  the pre-dedup identity in `merged_from[].original_id`. Attribution
  therefore used targeted scan JSON (`anpu scan --json`, same
  isolated env, `ANPU_ALLOW_LOCAL_NETWORK=1`): a finding counts as
  ZAP-fallback when a `merged_from` entry has `source` = `zap` with
  an `original_id` matching `^zap-(xframe|robots|mixed|verbose-err)-`,
  or its `detection_method` starts with `embedded ZAP`. The full
  ultra scan probe reproduced the bench ultra run exactly (31
  findings, identical title multiset and categories), which anchors
  the attribution to config C. The ZAP stage is enabled only on
  `ultra` (`pipeline_stages.go` SkipReason "ultra profile only"), so
  the advanced run contributes no fallback execution (expected MISS);
  the row below is the ultra fallback execution.

### Detection results

Cells are HIT/MISS with the run tier. ANPU cells quote bench
outcome + verdict (for A, the 5-run majority; for B/C, the single
run). Nuclei cells use the mapping above. The ZAP fallback row is
the embedded fallback only (never raw ZAP).

| Signal (class) | ANPU safe (claim-grade, 5 runs) | ANPU advanced (indicative, 1 run) | ANPU ultra (indicative, 1 run) | Raw nuclei v3.11.1 default templates (indicative, 1 run; NOT equivalent to ANPU advanced) | ZAP fallback (ANPU embedded, no daemon) (indicative, extracted from ultra) |
| --- | --- | --- | --- | --- | --- |
| `weak-headers` (headers/posture) | HIT (outcome HIT, verdict ok; 5/5) | HIT (outcome HIT, verdict ok; 1/1) | HIT (outcome HIT, verdict ok; 1/1) | HIT (10 mapped findings) | MISS (0 fallback findings match the signal rule; the 1 fallback finding is clickjacking framing, category `security-headers`, title "Missing clickjacking protection (no X-Frame-Options / frame-ancestors)", `merged_from` `zap-xframe-<ts>`) |
| `exposed-env` (exposed-config/secrets) | MISS (outcome MISS, verdict ok — miss-expected; 0/5) | HIT (outcome HIT, verdict ok; 1/1) | HIT (outcome HIT, verdict ok; 1/1) | HIT (1 mapped finding, `generic-env`) | MISS (0 fallback findings) |
| `backup-zip` (backup/exposure) | MISS (outcome MISS, verdict ok — miss-expected; 0/5) | HIT (outcome HIT, verdict ok; 1/1) | HIT (outcome HIT, verdict ok; 1/1) | HIT (1 mapped finding, `zip-backup-files`) | MISS (0 fallback findings) |
| `reflected-xss` (reflected-xss/injection) | MISS (outcome MISS, verdict ok — miss-expected; 0/5) | HIT (outcome HIT, verdict ok; 1/1) | HIT (outcome HIT, verdict ok; 1/1) | MISS (0 mapped findings) | MISS (0 fallback findings) |
| `open-redirect` (open-redirect) | MISS (outcome MISS, verdict ok — miss-expected; 0/5) | HIT (outcome HIT, verdict ok; 1/1) | HIT (outcome HIT, verdict ok; 1/1) | MISS (0 mapped findings) | MISS (0 fallback findings) |

No INCOMPLETE cells: every run completed inside its wall cap.

Per-config findings and request totals (fixture access-log deltas;
findings totals from bench JSON / nuclei JSONL):

| Config | Findings total | Requests (access-log delta) | Notes |
| --- | --- | --- | --- |
| A. ANPU safe (5 runs) | 12 per run (all 5 runs: 12, 12, 12, 12, 12; 9 confirmed / 3 unconfirmed; 11 unmatched per run) | 305 (5 runs combined) | Median bench-record duration 6.8644703 s. |
| B. ANPU advanced (1 run) | 28 (15 confirmed / 13 unconfirmed; 22 unmatched) | 901 | Single run; indicative only. |
| C. ANPU ultra (1 run) | 31 (17 confirmed / 14 unconfirmed; 25 unmatched) | 904 | The +3 vs advanced is 1 `security-headers` + 2 `misconfiguration` (includes the ZAP fallback clickjacking finding). |
| D. Raw nuclei (1 run) | 13 findings (4 distinct template-ids: `http-missing-security-headers` x10, `generic-env` x1, `zip-backup-files` x1, `tech-detect` x1) | 16,435 | Default template set; NOT equivalent to ANPU advanced. Mapped 12/13; unmapped 1 (`tech-detect`). |
| E. ZAP fallback (extracted) | 1 fallback finding in the ultra execution (`source` = `zap`, `detection_method` = "embedded ZAP passive check: framing headers absent"; `--only zap` ultra probe: 1 finding, 5 requests, 3.935 s) | Inside the C delta (standalone probe: 5 requests) | Advanced profile: ZAP stage not enabled (ultra-only), so 0 fallback findings there by design. |

Matched-finding titles behind the ANPU HITs (bench JSON, identical
across B and C): `weak-headers` — "Security headers posture — 8 of 8
recommended headers absent"; `exposed-env` — "Exposed environment
file (/.env)"; `backup-zip` — "Backup file exposed:
http://127.0.0.1:8901/backup.zip (compressed backup archive)";
`reflected-xss` — "Reflected XSS candidate at
http://127.0.0.1:8901/search?q=anpu (embedded dalfox)";
`open-redirect` — 2 findings ("Open redirect in parameter "url" at
http://127.0.0.1:8901/go?url=https://example.com/" and "Open
redirect via scheme-relative"). The spike (2026-12-08) measured the
same ANPU verdicts on the same fixture digest; this run reproduces
them independently.

### Request-total reconciliation

Main fixture access log (`access.jsonl`, 18,546 lines total):

```
18,546 total = 1 (readiness probe)
            + 305 (A: ANPU safe, 5 runs)
            + 901 (B: ANPU advanced, 1 run)
            + 904 (C: ANPU ultra, 1 run)
            + 16,435 (D: raw nuclei, 1 run)
```

Phase snapshots were contiguous (each phase's before-count equals
the previous phase's after-count; first before = 1 readiness line,
last after = 18,546). By method overall: `GET` 15,559, `POST` 2,420,
`None` 455 (malformed/early-parse request lines logged with no
method), `PUT` 37, `HEAD` 36, `OPTIONS` 12, `DELETE` 8, `TRACE` 6,
`AAAA` 1, `PROPFIND` 1, `PURGE` 1, `DEBUG` 3, `PATCH` 3, `TEST` 2,
`TRACK` 2 (all 18,546 lines parse as JSON; 0 bad lines). Ports were
free after the runs (8901 verified by failed reconnect).

The ZAP probes used a separate access log so the arithmetic above
is undisturbed: 910 lines = 1 (readiness) + 5 (`--only zap` ultra
scan) + 904 (full ultra scan, matching config C's 904 exactly).

Mechanical spot-checks run before publication: per-record
`matched + unmatched == total_findings`, by-category sums equal
totals, confirmed+unconfirmed equals totals; nuclei mapping counted
12 mapped / 1 unmapped of 13; ultra bench titles identical as a
multiset to the full ultra scan probe (31 findings).

### WEAKEST CLASSES (P2 work queue)

Ranked weakest-first. "All-config miss" outranks "ANPU-only miss",
which outranks "safe-only expected miss". Evidence pointers are to
the tables/artifacts above.

1. **reflected-xss/injection** (`reflected-xss`): missed by raw
   nuclei (raw nuclei with default templates — not equivalent in scope
   to ANPU advanced; see Method; 0 mapped findings under `/search`)
   and by the ZAP fallback (0 findings); detected only by ANPU
   advanced/ultra (embedded dalfox candidate). Weakest class: two of
   three non-safe configs miss it.
2. **open-redirect** (`open-redirect`): missed by raw nuclei
   (raw nuclei with default templates — not equivalent in scope to
   ANPU advanced; see Method; 0 mapped findings under `/go`) and by
   the ZAP fallback (0 findings); detected only by ANPU
   advanced/ultra (redirectpack). Same tier as #1.
3. **exposed-config/secrets** (`exposed-env`): missed by the ZAP
   fallback (0 findings; fallback has no .env check) and expected
   MISS under ANPU safe; HIT by ANPU advanced/ultra and by raw
   nuclei (`generic-env`).
4. **backup/exposure** (`backup-zip`): missed by the ZAP fallback
   (0 findings) and expected MISS under ANPU safe; HIT by ANPU
   advanced/ultra and by raw nuclei (`zip-backup-files`). Note the
   signal is non-gating (`gate: false`) in ground truth for ANPU
   flakiness history, though it HIT in both runs here.
5. **headers/posture** (`weak-headers`): missed by no config at the
   signal level except the ZAP fallback's strict ground-truth rule
   (its single clickjacking finding does not match the "Security
   headers posture" + `security-headers` rule). HIT by ANPU
   safe/advanced/ultra and by raw nuclei (10
   `http-missing-security-headers` findings). Weakest only in the
   narrow fallback-attribution sense; strongest class overall.

The four safe-profile MISSes (`exposed-env`, `backup-zip`,
`reflected-xss`, `open-redirect`) are expected misses, not detection
gaps: `safe` is passive and those engines are out of scope by
design (verdict `ok` in all 5 runs).

### Limits

- Loopback stdlib fixture != internet target: no TLS diversity, no
  WAF/CDN, no auth, no JS execution, no rate-limiting. Detection on
  this 5-signal fixture does not generalize beyond these signals.
- Single-run tiers: advanced, ultra, nuclei, and the ZAP fallback
  extraction are 1 run each (indicative only, never claim-grade).
  Only ANPU safe here is claim-grade (5-run majority). The spike's
  advanced result (2026-12-08) is a separate single run; no
  cross-run median is claimed.
- **Nuclei scope non-equivalence:** raw nuclei ran its DEFAULT
  template set, which is NOT equivalent to ANPU advanced (per
  research section 3.4.1). The nuclei column must always carry this
  caveat. Template provenance is a pre-existing host install
  (14,633 `*.yaml`, no `.git`; stats written 2026-12-08/09 local),
  not a version-pinned bundle for nuclei v3.11.1 — template version/date
  therefore bounds what the nuclei row can claim.
- **Fallback != raw ZAP:** the ZAP row is ANPU's embedded fallback
  (4 passive checks) running with no zap binary and no Docker
  daemon. It is not a raw ZAP run and must never be quoted as one.
  The fallback stage is ultra-only in ANPU's pipeline, so the
  advanced run contains no fallback execution by design.
- Request totals are comparable only because both sides were counted
  at the fixture access log. Nuclei issued ~18x either single ANPU
  run (16,435 vs 901 advanced / 904 ultra) for 13 findings vs 28/31
  — a volume observation on this fixture, not an efficiency claim
  about either tool in general.
- Signal-level matching flatters multi-engine tools (any engine's
  HIT counts) and hides dead rules, for ANPU and nuclei alike.
- Unmatched/unmapped findings are counted, never auto-labelled
  false positives.

## Reflected-XSS sharpening (2026-12-10)

This section reports the reflected-XSS sharpening (P2 #1 from the
detection head-to-head above): the embedded dalfox fallback no
longer emits only Medium/Medium reflection *candidates* — it can
emit a corroborated CONFIRMED finding. Only reflected XSS changed;
open-redirect (P2 #2) was deliberately not touched in this work.
All runs below were measured in this run against the
`tests/bench` fixture extended from 5 to 8 signals (the sections
above measured the earlier 5-signal fixture), on loopback only,
with a temp-built binary (`GOTOOLCHAIN=go1.27.4`) in an isolated
empty `GOPATH`/`GOBIN`/`ANPU_HOME` environment (no dalfox binary
installed or reachable, so the embedded fallback was the execution
under test). Raw artifacts were kept in a temporary directory
outside the repository; the fixture was terminated after each
phase and port 8901 verified free.

### What changed

- **Corroboration contract** (`internal/integrations/dalfox_xss.go`):
  a CONFIRMED finding (High/High, no needs-review bundle — the
  scoring tier that drives the grade) requires, for one parameter:
  (a) a benign baseline marker that reflects verbatim, with its
  reflection context classified; (b) an encoded/inert control
  request (HTML-entity encoded primary payload; an inert
  `https://example.invalid/…` URL for URL contexts) whose response
  contains no probe payload raw; and (c) at least two *distinct*
  context payloads reflected unencoded in the expected context.
  A single reflected payload, a failed/missing control, or an
  unclassifiable context stays a Medium/Medium candidate, exactly
  as before.
- **Context-aware payload families**, selected by the classified
  baseline context (dependency-free classifier scanning up to 400
  bytes before the marker; limits below): HTML body, HTML
  attribute (double/single/unquoted breakout), JS string
  (script block and event-handler strings, per quote), raw
  script, event-handler code, and URL attribute
  (`href`/`src`/`action`/`formaction`). Each family sends
  breakout payloads appropriate to its context — not one generic
  payload sprayed everywhere.
- **Encoding variants** per family: case/whitespace variants
  (e.g. `<SVG/onload = …>`, tab-in-tag, scheme case), a
  double-encoded probe (renders raw only on a double-decoding
  sink), and the encoded control. All are real requests through
  the guarded client (transport URL-encoding is decoded once by
  the fixture's `parse_qs`, as on a real app), each charged to
  the ledger exactly once.
- **Budget**: the Dalfox stage previously declared no
  `Stage.Budget`. It now declares 180 = advanced worst case
  (10 targets × 3 params/target × 6 requests/param: baseline +
  primary/second/variant/double-encoded probes + control); the
  mined-param path is bounded lower (≤96). Profile gating is
  unchanged: Dalfox runs only on advanced/ultra (safe stays
  passive; new families produce no safe requests or findings).

### New fixture signals and 5-run results

Three new planted variants in `tests/bench/server.py` — raw
reflection in a double-quoted attribute (`/xss-attr`), in a
double-quoted JS string in a `<script>` block (`/xss-js`), and
in an `href` attribute (`/xss-url`) — plus matching
`ground-truth.yml` signals `reflected-xss-attr`,
`reflected-xss-js`, and `reflected-xss-url`. Their matching rule
requires a title containing "Reflected XSS confirmed", so they
measure the embedded corroborated path specifically, not any
XSS-titled finding from another engine (and, by stage design,
they miss when an external dalfox binary is installed and the
embedded path does not run). The pre-existing `reflected-xss`
signal (`/search`, broad title rule) is unchanged.

Advanced profile, 5 runs in one bench invocation — this is the
**claim-grade tier for the new signals** (only this 5-run
advanced tier is claim-grade here; the single safe run below is
indicative only):

| Signal | Advanced verdict | Hits |
| --- | --- | --- |
| `reflected-xss-attr` (new) | HIT / ok | 5/5 |
| `reflected-xss-js` (new) | HIT / ok | 5/5 |
| `reflected-xss-url` (new) | HIT / ok | 5/5 |
| `reflected-xss` (pre-existing) | HIT / ok | 5/5 |

Regression on the original five signals in the same 5 runs:
`weak-headers`, `exposed-env`, `backup-zip`, `reflected-xss`,
and `open-redirect` all HIT in 5/5 runs (verdict `ok`); findings
were stable at 43 per run and durations were 198.6–210.9 s.
Matched XSS titles in every run were the corroborated form, e.g.
"Reflected XSS confirmed at
http://127.0.0.1:8901/xss-js?q=anpu (embedded dalfox)" (the
pre-existing `/search` signal also now matches its confirmed
form).

Safe profile, 1 run (indicative only, never claim-grade):
`weak-headers` HIT; `exposed-env`, `backup-zip`,
`reflected-xss`, `reflected-xss-attr`, `reflected-xss-js`,
`reflected-xss-url`, and `open-redirect` all MISS with verdict
`ok` (miss-expected — the stage does not run on safe). 12
findings in that run. No new safe-profile requests or findings
for the new signals.

### Request deltas

Fixture access-log delta for the 5 advanced runs: 8,020 requests
over 5 runs = 1,604 per run (readiness probes excluded by
snapshot, as before). The Detection section above measured 901
requests for its single advanced run on the earlier 5-signal
fixture; the increase is not like-for-like — the three new
endpoints attract probes from other stages, and within the
dalfox embedded path a reflecting parameter now costs up to
6 requests instead of the previous 1 (per-target payload spray),
bounded by the new 180 stage cap above. No per-stage request
split is claimed beyond the unit-level parity accounting
(`httptest hits == Ledger.Count("Dalfox")`, 6 charged requests
for a reflecting parameter).

### Limits

- Loopback stdlib fixture: payloads are proven by reflection in
  context, not by browser execution; there is no TLS, WAF, auth,
  or rate-limiting. Detection here does not generalize beyond
  these signals.
- Classifier limits: first marker occurrence only, 400-byte
  lookback, no DOM parsing — SVG/MathML content, JS regex
  literals, template-literal nesting, and quotes inside JS
  comments can misclassify. Misclassification degrades to
  candidate tier or a missed family, never to a fabricated
  confirmation (confirmation still needs two payloads in the
  classified context plus a clean control).
- The entity-encoded control is a byte-level neutralization
  check. In attribute contexts browsers entity-decode attribute
  values before executing event-handler code, so for that
  sub-context the control is necessary but not sufficient on
  its own; the baseline + second-signal requirements still
  apply. The fixture's JS endpoint is a `<script>` string
  (raw-text context, where entities are inert), so the
  measured JS signal is unaffected by this nuance.
- Tier honesty: only the 5-run advanced results above are
  claim-grade for the new signals. The safe check was a single
  run (indicative), and no ultra run was measured for this
  section.

**Fix-round addendum (2026-12-10, same day).** Review found the
classifier could fabricate confirmations in contexts that merely
looked confirmable: its default fallback returned element-content,
and quoted `>` in attribute values, RCDATA/raw-text elements,
non-JS `<script>` types, non-navigational URL attributes, and
truncated (>400-byte) prefixes all masked as confirmable. The
classifier was rewritten quote-aware with a positive-evidence rule:
confirmation now requires an in-window scanned tag/attribute pair,
a quote-aware closed tag or body region for element content, or an
in-window `<script>` opener with determined JS type; everything
else is candidate-only — RCDATA (`<title>`, `<textarea>`), raw text
(`<style>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`,
`<noscript>`, `<plaintext>`), non-JS script data, non-navigational
URL attributes (only `a[href]`, `area[href]`, `form[action]`,
`button[formaction]`, `input[formaction]` can confirm), event-handler
JS (downgraded from confirmable: candidate-only), comments, tag
position, and unknown/truncated-window reflections. Script-raw was
repaired role-aware (code-alert primary must land in raw script;
script-breakout second counts its post-breakout token, as does the
JS-string breakout second) rather than downgraded; evidence now
names the distinct probe roles counted, and docs wording says
"second distinct payload" where independence is weaker. Per-parameter
panic recovery now preserves already-earned findings. The original
section above is the pre-fix record and is not rewritten; the
superseding re-run on the fixed code (same method and isolation,
advanced 5 runs): all eight signals HIT in 5/5 runs — new signals
`reflected-xss-attr`, `reflected-xss-js`, and `reflected-xss-url`
each 5/5, original five each 5/5, verdicts `ok`; findings stable
at 43 per run; durations 183.3–224.9 s; access-log delta 8,014
over 5 runs (~1,603/run, vs 8,020/1,604 in the original section —
same fixture, same verdicts). Safe 1-run regression (indicative):
`weak-headers` HIT, the other seven signals miss-expected, 12
findings, request profile unchanged from the pre-fix safe run —
no dalfox payload requests under safe. The gated
`docs/benchmark.md` table was regenerated via `--refresh-docs`;
verdict rows are unchanged (the diff is the provenance line plus
prose fixes).

**Second fix-round addendum (2026-12-10).** Re-review reproduced
three residual fabricated-confirmation paths and all are closed.
B1: on a truncated (>400-byte) window, element-content now requires
`<body>`/`<html>` region evidence entered in-window only — a stray
closed tag inside a long `<title>`, JSON script island, comment, or
attribute region no longer promotes to confirmable (long
`<title>`+`<b>`, long JSON script+`<b>` sinks now candidate-only;
a genuine in-window `<body>` with a long text tail still confirms,
covered by unit and HTTP tests). B2: `<template>` content (nesting-
aware) and `<template>` opening-tag attributes are candidate-only.
B3: `<select>` and `<frameset>` content and their opening-tag
attributes are candidate-only. Script-type matching was also
tightened to exact JavaScript MIME types plus legacy
`text/javascript1.x`/`application/javascript1.x` spellings
(`text/javascriptx` is now script-data; `application/x-javascript`
stays JS deliberately, as a real JS MIME type). No fixture or
ground-truth semantics changed and classification paths for the
fixture pages are unchanged (baseline marker offsets are 82/120/74/67
bytes for `/search`, `/xss-attr`, `/xss-js`, `/xss-url` — all inside
the fully-scanned window, and none of the fixture pages use
template/select/frameset containers), so the 5-run claim above
stands without a rerun; verified this round by a targeted
advanced scan (`--only endpoints,dalfox`) against the fixture in
which all four contexts still emitted "Reflected XSS confirmed"
(High/High), plus a safe-profile scan whose access log contains
zero dalfox payload requests (Dalfox stage skipped on safe). The
gated `docs/benchmark.md` table is unchanged this round.

**Third fix-round addendum (2026-12-10).** Two residual paths
closed. B1′ (superseding the truncated-window rule above): a
truncated prefix (marker offset >400 bytes) is now **always**
unknown/candidate-only with no exceptions — the previous
in-window `<body>` promotion was unsound because a fake
`<body>`/`<html>` inside a pre-window opaque region (long
title/comment/JSON-script/attribute/JS-string/template/select/
style/textarea) is locally indistinguishable from a real one, and
the earlier "LongBody confirms" positive control is withdrawn
(replaced by a stays-candidate regression test). This is a stated
recall limit: genuine reflections deep in large pages stay
candidates. B4: nested `<frameset>` depth is now tracked in the
container scanner (an inner `</frameset>` no longer exits the
outer container; select keeps first-close semantics, which matches
the parser for nested `<select>`). The script-type check gained a
defensive lowercase. Fixture classification paths are again
unchanged (marker offsets 82/120/74/67 bytes — fully scanned; no
containers in fixture pages): verified this round by a targeted
advanced scan (`--only endpoints,dalfox`) still emitting exactly
four High/High "Reflected XSS confirmed" findings for `/search`,
`/xss-attr`, `/xss-js`, `/xss-url`, and a safe scan with zero
dalfox payload requests in its access log. The 5-run claim and
the gated `docs/benchmark.md` table stand unchanged.

**Fourth fix-round addendum (2026-12-10).** A script-data
double-escape path to fabricated confirmation is closed: all
`</script>` searches now go through an HTML escape state machine
(data/escaped/double-escaped), so in
`<script><!--<script></script>…` the first `</script>` is only a
drop back to single-escaped state — the element does not close
there — and content the old first-close search exposed as body
(`<p>MARKER</p>` after it, also inside template/frameset shapes)
classifies candidate-only (`script-double-escaped` inside the
script; the container kinds inside template/frameset/select).
Single-escape still closes (`<!--</script>` is a genuine close and
a body sink after it still confirms — positive-control test), as
does a genuine close after a double-escape round trip; `<scriptx`
is not an opener. No fixture page contains escape sequences (the
`/xss-js` fixture is a plain script), classification paths for the
four fixture contexts are unchanged, and the targeted fixed-binary
scan this round again emitted exactly the four High/High
confirmed findings with zero dalfox payloads under safe; the
5-run claim and gated table stand unchanged.

**Fifth fix-round addendum (2026-12-10).** A pseudo-attribute
variant of the double-escape path is closed:
`</script a="<script>">` inside a double-escaped script no longer
has its quoted contents swallowed as end-tag attributes — per
spec, double-escape start/end transitions do not parse attributes,
so the transitions now advance past the tag name only and continue
char-by-char; the `<script>` inside the pseudo-attribute re-enters
double-escape and the following `</script>` only drops back to
escaped, leaving the marker in inert script text
(`script-double-escaped` candidate-only at top level, container
kinds inside template/select). Genuine closes in data/escaped
state still parse attributes quote-aware, single-escape still
closes and confirms (positive-control test), and `-->`/`--!>`
now exit escaped/double-escaped states to plain script data
(fixing two false-negative shapes). Fixture paths unchanged (no
escape sequences in fixture pages): targeted fixed-binary scan
again emitted exactly the four High/High confirmed findings with
zero dalfox payloads under safe; the 5-run claim and gated table
stand unchanged.

**Sixth fix-round addendum (2026-12-10) — correction.** The fifth
addendum's `--!>` claim was wrong and is superseded by this
paragraph: `--!>` does **not** exit script-data escape states
(spec and browser-verified: in escaped/double-escaped dash-dash
states `!` is anything-else text; there is no comment-end-bang
state for script data). Only `-->` exits to plain script data —
that handling is unchanged and its cases stay green. Bang shapes
(`<!--<script> x --!></script><p>…` and
`<!-- --!><script>…`) now classify candidate-only
(`script-double-escaped`, including inside a would-be JS string)
instead of fabricating element content after a fake exit, with
classifier and HTTP regression tests. Fixture paths are again
unchanged (no escape sequences in fixture pages): targeted
fixed-binary scan this round again emitted exactly the four
High/High confirmed findings with zero dalfox payloads under
safe; the 5-run claim and gated table stand unchanged.

## Open-redirect sharpening (2026-12-10)

This section reports the open-redirect sharpening (P2 #2 from the
detection head-to-head above): the `redirectpack` stage no longer
emits its plain external-redirect finding as the top tier — it can
emit a corroborated CONFIRMED finding. Only open-redirect changed;
the dalfox/XSS code and the Active engine's `open-redirect` rule were
not touched. All runs below were measured in this run against the
`tests/bench` fixture extended from 8 to 11 signals (the sections
above measured the earlier fixtures), on loopback only, with a
temp-built binary (`GOTOOLCHAIN=go1.27.4` for the build; dropped for
the scan invocations) in an isolated empty `GOPATH`/`GOBIN`/
`ANPU_HOME` environment (no external tool binaries reachable, so the
embedded/native paths were the executions under test). Raw artifacts
were kept in a temporary directory outside the repository; the
fixture was terminated after the runs.

### Audit of the pre-change stage

`internal/redirectpack` (stage `RedirectPack`, budget 22) probed at
most 2 parameterized URLs with a fixed 10-payload pack against one
parameter and emitted a Medium/High finding ("Open redirect via …")
on the first 3xx whose `Location` looked external, against a fixed
`evil.example` host. There was no baseline, no control, and no
corroboration requirement, and target selection took the first
parameterized endpoints in discovery order. The Active engine's
separate `open-redirect` rule (canary-substring check, Medium/High)
is unchanged by this work.

### Corroboration contract

A CONFIRMED finding (High/High, no needs-review bundle — the
`confirmedForGrade` tier) requires, for one parameter
(`redirectCorroborated` in `internal/redirectpack/redirect_classify.go`,
mirroring the dalfox predicate shape):

- **Baseline**: a benign internal value (`/`) was actually requested
  and its Location class is internal (none / relative-path /
  same-host / subdomain-of-target). A baseline that already redirects
  off-site blocks confirmation (the parameter does not control an
  internal target).
- **Control**: an encoded/neutralized sentinel reference
  (`%252f%252f<sentinel>/anpu` — double-percent-encoded slashes in
  the parameter value) was actually requested and its Location does
  NOT classify as the sentinel host. On a single-decoding sink it
  reflects as an encoded relative path; on a double-decoding sink
  (transport decode + one app decode) it still lands encoded; a
  deeper-decoding sink turns it into `//<sentinel>` and the control
  correctly fails, blocking confirmation.
- **Second signal**: at least two DISTINCT variant families redirect
  to the sentinel host for the same parameter. Evidence names the
  baseline class, the control class, and every family counted.

Anything weaker — a single sentinel family, a plain external-other
redirect, a failed/missing control, an off-site baseline — stays a
candidate with the pre-corroboration title ("Open redirect via …")
and shape, tier capped at Medium/Medium so single-signal evidence
never drives the grade. Dangerous-scheme (`javascript:`/`data:`)
survival keeps its pre-existing High finding and is probed only when
no external redirect was observed (the old payload-order precedence).
The sentinel is a per-run unique `anpu-<nonce>.external.invalid`
host; probes are no-follow (`GetNoRedirect`) — the first Location is
the oracle and the sentinel is never resolved or fetched.

**Variant families** (12 probes; backslash and encoding sub-forms
share one family key each because they rely on a single mechanism,
while absolute vs scheme-relative — and their userinfo counterparts —
are distinct families because redirectors branch on scheme handling):

| Family | Probes | Browser-semantics basis |
| --- | --- | --- |
| absolute | `https://<S>/…`, `https:<S>/…` | WHATWG special-scheme parsing skips all slashes after the scheme ("special authority ignore slashes"), so `https:<S>` also yields host `<S>` |
| scheme-relative | `//<S>/…` | network-path reference against an http(s) base inherits the scheme, host is `<S>` |
| triple-slash | `///<S>/…` | same ignore-all-slashes authority state collapses extra slashes to the host |
| backslash | `\\<S>/…`, `/\<S>/…`, `https:\\<S>/…`, `https:/\<S>/…` | for special schemes a backslash is a slash in the authority (WHATWG URL parser) |
| encoding | `%2f%2f<S>/…` (double-encoded), `/\t/<S>/…` (literal tab) | double-decode sinks decode the first form to `//<S>`; the URL parser removes all ASCII tab/LF/CR before parsing, so `/\t/<S>` parses as `//<S>` |
| allowlist-absolute | `https://<ownHost>@<S>/…` | real URL parsing takes the host after the last `@`: `<S>`; naive prefix/authority-substring allowlist checks see the own host |
| allowlist-scheme-relative | `//<ownHost>@<S>/…` | same userinfo semantics without an explicit scheme |

Dropped rather than fabricated: `https://<ownHost>%09@<S>/…` (a
percent-encoded tab is userinfo data, not a literal tab the URL
parser strips — it adds nothing over the plain userinfo form) and the
old pack's `https://target.example.evil.example/…` prefix probe (its
host never equals a scanner-controlled sentinel, so it could never
confirm; replaced by the own-host userinfo forms).

**Location classification** (`classifyRedirectLocation`): none,
relative-path, same-host, subdomain-of-target, external-sentinel
(exact sentinel hostname match — ports stripped, so `<S>:8443` still
counts; fragments never contribute host text), external-other,
invalid, other-scheme. Normalization is the documented WHATWG subset
above (tab/LF/CR removal, C0/space trim, backslash→slash for
special-scheme contexts only, ignore-slashes authority extraction,
real `net/url` host parse for userinfo/port/fragment). Confirmation
requires the exact sentinel host; subdomain/external-other never
confirm.

**Budget**: 102 = 6 targets (`redirectMaxTargets`) × 1 param/target
× 17 requests/param (baseline + control + 12 variants + 3 danger
probes, the last only when nothing external was observed). Targets
are ranked deterministically (redirect-ish parameter priority, then
parameter name, then URL; deduplicated by path+parameter) — beyond
the cap (and beyond the first parameter per target, as before) a
pack-level bias exists and is documented in the package comment; the
Active engine still tests every parameter vector. Profile gating is
unchanged: advanced/ultra only, zero new safe requests or findings.

### New fixture signals and 5-run results

Three new planted variants in `tests/bench/server.py`, each behaving
like a plausible vulnerable redirector with no scanner-specific
special-casing:

- `/go-backslash?target=` reflects the value **raw** into `Location`
  (the fixture does not normalize; scanner-side browser-equivalent
  classification is what resolves backslash/tab forms to the
  sentinel).
- `/go-encoded?next=` decodes the parameter **twice** in total
  (framework `parse_qs` once + one manual `unquote`) before placing
  it in `Location`, gated to http(s)/scheme-relative results — the
  classic double-decode sink. The scanner's double-encoded control
  stays an encoded relative path here (third encoding layer), so the
  control genuinely controls on this endpoint.
- `/go-allowlist?dest=` implements ONE clearly-documented flawed
  check: extract the authority substring (after `://`, or after a
  leading `//`, up to the first `/`) and allow the redirect verbatim
  iff that substring **contains** the app's own host (this fixture's
  `127.0.0.1`); otherwise redirect to `/`. The own-host userinfo
  forms pass the check and land on the sentinel host under correct
  parsing.

Matching `ground-truth.yml` signals `open-redirect-backslash`,
`open-redirect-encoding`, and `open-redirect-allowlist` require a
title containing "Open redirect confirmed" at their distinct paths,
so they measure the redirectpack corroborated path specifically (the
Active rule's pre-corroboration title cannot satisfy them). The
pre-existing `open-redirect` signal keeps its broad `redirect` title
rule unchanged: it still matches the confirmed title as a substring,
and tightening it would be a semantics change to an existing signal
for no measurement gain (documented in the ground-truth file).

Advanced profile, 5 runs in one bench invocation — this is the
**claim-grade tier for the new signals** (the single safe run below
is indicative only):

| Signal | Advanced verdict | Hits |
| --- | --- | --- |
| `open-redirect-backslash` (new) | HIT / ok | 5/5 |
| `open-redirect-encoding` (new) | HIT / ok | 5/5 |
| `open-redirect-allowlist` (new) | HIT / ok | 5/5 |
| `open-redirect` (pre-existing) | HIT / ok | 5/5 |

Regression on all eight pre-existing signals in the same 5 runs:
`weak-headers`, `exposed-env`, `backup-zip`, `reflected-xss`,
`reflected-xss-attr`, `reflected-xss-js`, `reflected-xss-url`, and
`open-redirect` all HIT in 5/5 runs (verdict `ok`); findings were
stable at 58 per run (27 confirmed / 31 unconfirmed, 44 unmatched)
and bench-record durations were 535.3–556.1 s. Matched confirmed
titles include e.g. "Open redirect confirmed in parameter "target" at
http://127.0.0.1:8901/go-backslash?target=…".

Safe profile, 1 run (indicative only, never claim-grade):
`weak-headers` HIT; the other ten signals MISS with verdict `ok`
(miss-expected — the stage does not run on safe). 13 findings (10
confirmed / 3 unconfirmed), duration 4.2 s, and zero
sentinel-variant payload requests: verified separately in a
safe-only bench run against a fresh access log (82 lines, 0
containing the sentinel host; the only `/go*` lines were
homepage-link discovery fetches), consistent with the stage being
disabled on safe (profile-gating test).

### Request deltas

The fixture access log for the 5 advanced runs plus the 1 safe run
totals 12,161 lines including the readiness probe; no snapshot was
taken between the two bench invocations, so no exact per-phase split
is claimed beyond the unit-level parity accounting (httptest hits ==
`Ledger.Count("RedirectPack")`; 14 charged requests for a raw
reflecting parameter: baseline + control + 12 variants, danger
probes skipped once corroborated). The increase over the
Reflected-XSS section's 8,014 lines / ~1,603 per advanced run is not
like-for-like: the fixture grew from 8 to 11 signals and the three
new redirect endpoints attract probes from every active stage that
tests their (now redirect-shaped) parameters, which is also why
advanced durations grew from 183–225 s to 535–556 s per run. Within
redirectpack itself the declared worst case rose from 22 to 102
(arithmetic above); typical spend is bounded by the 6-target ranking
cap.

The gated `docs/benchmark.md` table was regenerated via
`--refresh-docs` (runs=1, safe+advanced) for this change; the gated
diff is confined to the provenance line, the three new signal rows,
and the regenerated findings counts between the markers, plus the
open-redirect engine-note prose outside them.

### Limits

- Sentinel-host oracle: confirmation requires the exact per-run
  sentinel hostname. Subdomain-of-target and external-other redirects
  never confirm (candidate at most). A redirector that rewrites the
  host (e.g. appends its own suffix) is therefore candidate-only by
  design.
- Allowlist scope: the scanner cannot know arbitrary third-party
  allowlist names. Coverage is the own-host-derived userinfo forms
  plus the generic external forms; no universal allowlist bypass is
  claimed.
- First-Location-only: only the initial 3xx `Location` is classified.
  Redirects are never followed (the sentinel must never be
  resolved), and meta-refresh/JS redirect surfaces are not in this
  stage's scope (unchanged from before).
- Normalization subset: tab/LF/CR removal, C0 trim, backslash→slash
  for special schemes, and ignore-slashes authority handling are
  modelled; hostname percent-decoding is not (a percent-encoded
  sentinel hostname in Location classifies external-other, i.e.
  candidate at most — a recall limit, never a fabricated
  confirmation). Non-special schemes are not backslash-normalized.
- Control depth: the encoded control assumes sinks decode at most
  twice in total (transport + app). Deeper-decoding sinks fail the
  control and stay candidates.
- Caps: one parameter per target and six ranked targets per scan for
  this pack (documented bias above); other engines still test the
  remaining surface.
- Loopback stdlib fixture: payloads are proven by Location
  classification under modelled browser URL semantics, not by
  executing a browser; there is no TLS, WAF, auth, or rate-limiting.
  Detection here does not generalize beyond these signals.
- Tier honesty: only the 5-run advanced results above are
  claim-grade for the new signals. The safe check was a single run
  (indicative), and no ultra run was measured for this section.

**Fix-round addendum (2026-12-10).** Review found the variant loop
classified `Location` with no status check, so a 200 response
carrying a sentinel `Location` could count toward a family hit or
candidate anchor — the code did not match the "only the initial 3xx
Location is classified" limit above. The status gate is restored:
only `300 <= status < 400` classifications count (the
pre-corroboration pack's rule); non-3xx Locations are ignored for
anchor/family purposes (danger-scheme handling is unchanged: the
old pack had no status-range gate there, and its
transport-failure-skip `continue` semantics are likewise restored).
The baseline and control legs now also require a received response
(`status > 0`); a transport failure leaves the leg unattempted and
caps the parameter at candidate. New HTTP tests cover both (200 +
sentinel Location sink → no finding at all; control connection
killed → candidate, not confirmed). Fixture endpoints all answer
302, so a targeted advanced scan still emits exactly the four
confirmed findings at `/go`, `/go-backslash`, `/go-encoded`, and
`/go-allowlist`; the 5-run claim above is unaffected (every
corroborating response in those runs was already 3xx).

**Second fix-round addendum (2026-12-10) — correction.** The
previous addendum's "danger-scheme handling is unchanged" sentence
is superseded: the danger loop is now likewise 3xx-gated (only
`300 <= status < 400` responses count), because browsers never
navigate a non-3xx `Location` — a 200/201 carrying
`Location: javascript:…` previously emitted a High "Dangerous
redirect scheme survived" finding and must not. The legacy
any-status danger behavior is retired; danger severity, titles,
payloads, and precedence (probed only when no external redirect was
observed) are unchanged. The 200-sink HTTP test now also reflects
the danger payloads with 200 + `Location` and asserts zero findings
total; the 302 danger sink still fires. Fixture re-verification
unchanged: exactly the four confirmed findings at `/go`,
`/go-backslash`, `/go-encoded`, and `/go-allowlist`, and the 5-run
claim above stands.

## Exposed-config/secrets sharpening (2026-12-10)

This section reports the exposed-config/secrets sharpening (P2 #3
from the weakest-classes queue above): the `exposedconfig` and
`exposedgit` stages no longer confirm on a single marker — they
confirm only on response-body content patterns corroborated by a
second distinct pattern family. Only this class changed; the
backup class (a separate task) was deliberately not touched. All
runs below were measured in this run against the `tests/bench`
fixture extended from 11 to 19 signals (the sections above measured
the earlier fixtures), on loopback only, with a temp-built binary
(`GOTOOLCHAIN=go1.27.4` for the build; dropped for the bench/scan
invocations) in an isolated empty `GOPATH`/`GOBIN`/`ANPU_HOME`
environment (no external tool binaries reachable, so the native
paths were the executions under test). Raw artifacts were kept in a
temporary directory outside the repository; the fixture was
terminated after the runs.

### Audit of the pre-change stages

- `internal/exposedconfig` (stage `ExposedConfig`, budget 8) probed
  6 paths (`/.svn/entries`, `/.hg/requires`, `/.bzr/README`,
  `/.env`, `/.env.local`, `/.DS_Store`) plus a soft-404 control and
  a lazy root fetch, and emitted a finding on a **single regex
  marker match** at HTTP 200: for env files one `KEY=` line was
  enough to confirm at High/High (the tier the confirmed form
  keeps below), other markers at Medium/High. Findings were capped
  at 4 per scan. Worse for this class, evidence for bodies under
  200 bytes was a **verbatim body snippet** (up to 160 chars), which
  for a short `.env` prints the secret values themselves.
- `internal/exposedgit` (stage `ExposedGit`, budget 4) was already
  dual-marker: a `ref:`/bare-SHA HEAD line plus the substring
  `[core]` in `/.git/config` confirmed at High/High, a single
  marker was a Medium/Medium candidate. It had **no fixture
  coverage** (the fixture served no `.git` paths).
- Overlapping pre-existing probes (unchanged by this work): the
  `dirs` engine already probes many of the same paths status-only
  (`/.env*`, `/.git/*`, `/web.config`, `/.aws/credentials`,
  `/config.php.bak`, …) at its own tiers, and `backup` probes its
  own root `.bak` list. The JS-asset secret scanners
  (`secrets`/`jssecrets`) scan discovered assets, not config dumps,
  and are unchanged.

### Corroboration contract

A CONFIRMED finding (High/High — the `confirmedForGrade` tier,
consistent with the pre-existing `.env` tier in `exposedconfig`)
requires, for one probed path: (a) the file class's **primary
content pattern** in the HTTP-200 body, and (b) a **second distinct
pattern family** in the same body (for `.git`, in the corroborating
`/.git/config` body). The pre-existing soft-404 control +
WAF-block + lazy-root app-shell vetoes are retained as the
baseline leg for every class: the patterns are specific enough
that control/soft-404/login bodies do not match them, so no extra
baseline requests were needed and the control is a veto, not a
counted corroboration family. Anything weaker is a Medium/Medium
**candidate** preserving the pre-sharpening title where one existed
(env: "Exposed environment file (<path>)"; git: "Possible exposed
.git metadata (single marker)"), and no primary pattern is no
finding. Legacy SVN/HG/BZR/DS_Store single markers keep their
pre-existing Medium/High tier unchanged.

| Class | Primary pattern | Second family (CONFIRMED leg) | Candidate |
|---|---|---|---|
| Env files (`/.env`, `/.env.local`, `/.env.production`) | `KEY=VALUE` lines, non-empty values | ≥2 **distinct** keys **and** a credential pattern: credential-shaped value (AKIA-style, `sk_live`/`sk_test`-style, password-bearing connection string) or a credential-like key name | 1 pair, or ≥2 pairs with no credential pattern |
| IIS config (`/web.config`, `/web.config.bak`) | `<configuration>` root | `<connectionStrings>` or `<appSettings>` present | `<configuration>` alone |
| Compose (`/docker-compose.yml`) | Top-level `services:` | ≥2 distinct subkey families among `image`/`build`, `environment`, `ports` | `services:` with ≤1 subkey family |
| Cloud credentials (`/.aws/credentials`) | AWS-style INI keys (`aws_access_key_id` / `aws_secret_access_key`) | Profile section **plus both** keys | Section + one key, or both keys without a section |
| PHP config backup (`/config.php.bak`) | `<?php` + config `define()`/assignment | Credential-named assignment present | `<?php` + define, no credential name |
| `.git` (`exposedgit`) | HEAD first line `ref: refs/…` or bare 40-hex SHA | `/.git/config` with `[core]` **and** `[remote "..."]` **and** a `url=` line | HEAD alone, `[core]`-only config (the retired pre-sharpening High), `/HEAD` fallback |

**Redaction (hard rule).** Evidence names pattern types, presence,
and counts; env evidence may list key **names** (capped at 8) and
the distinct-pair count, never values. The verbatim-snippet path
for short bodies was deleted. Unit/HTTP tests assert planted
canary values (and the AKIA-style canary id, and a credentialed
remote-URL canary token for git) are absent from the marshalled
finding JSON. A targeted `--only exposedconfig,exposedgit`
advanced scan against the fixture this round emitted exactly one
confirmed finding per planted path (9 including the pre-existing
`/.env`) and its JSON contains none of the fixture canary values.

**Budget.** `ExposedConfig` rises 8 → 14 = 1 control + 12 bounded
probes (the 6 pre-existing + `/.env.production`, `/web.config`,
`/docker-compose.yml`, `/.aws/credentials`, `/web.config.bak`,
`/config.php.bak`) + 1 lazy root fetch, flat per scan (single
target base, not per endpoint/parameter). The 4-finding cap is
removed — findings are bounded by the 12-probe list. `ExposedGit`
stays 4 (control + HEAD + config; the `/HEAD` fallback fits inside
the same cap). Profile gating is unchanged: both stages are
advanced/ultra only, and safe produced zero requests to the new
paths (below).

### New fixture signals and 5-run results

Eight new planted files in `tests/bench/server.py`, each serving a
realistic content shape with **obviously fake canary values**
(labelled as such in the fixture code; the AKIA-style id matches
the AWS shape only for pattern realism), plus matching
`ground-truth.yml` signals
`exposed-env-local`, `exposed-env-production`, `exposed-web-config`,
`exposed-compose`, `exposed-cloud-creds`, `exposed-git`,
`exposed-config-bak`, and `exposed-php-config-bak`. Their matching
rules require the confirmed titles ("… confirmed …" /
"Exposed .git repository"), so neither the candidate forms nor the
dirs engine's status-only "<path> returned HTTP 200" findings at
the same paths can satisfy them — they measure the sharpened
content-pattern paths specifically. Like the pre-existing `/.env`,
none of the new paths is linked from the homepage: discovery is
probe-list based, mirroring the existing mechanism. The
pre-existing `exposed-env` signal keeps its broad title rule
unchanged (it still matches the confirmed `/.env` title).

Advanced profile, 5 runs in one bench invocation — this is the
**claim-grade tier for the new signals** (the single safe run below
is indicative only):

| Signal | Advanced verdict | Hits |
| --- | --- | --- |
| `exposed-env-local` (new) | HIT / ok | 5/5 |
| `exposed-env-production` (new) | HIT / ok | 5/5 |
| `exposed-web-config` (new) | HIT / ok | 5/5 |
| `exposed-compose` (new) | HIT / ok | 5/5 |
| `exposed-cloud-creds` (new) | HIT / ok | 5/5 |
| `exposed-git` (new) | HIT / ok | 5/5 |
| `exposed-config-bak` (new) | HIT / ok | 5/5 |
| `exposed-php-config-bak` (new) | HIT / ok | 5/5 |
| `exposed-env` (pre-existing) | HIT / ok | 5/5 |

Regression on all eleven pre-existing signals in the same 5 runs:
`weak-headers`, `exposed-env`, `backup-zip`, `reflected-xss`,
`reflected-xss-attr`, `reflected-xss-js`, `reflected-xss-url`,
`open-redirect`, `open-redirect-backslash`,
`open-redirect-encoding`, and `open-redirect-allowlist` all HIT in
5/5 runs (verdict `ok`); findings were stable at 73 per run
(41 confirmed / 32 unconfirmed, 51 unmatched) and bench-record
durations were 528.7–568.3 s.

Safe profile, 1 run (indicative only, never claim-grade):
`weak-headers` HIT; the other eighteen signals MISS with verdict
`ok` (miss-expected — both stages are advanced/ultra only). 13
findings (10 confirmed / 3 unconfirmed), duration 5.1 s, and —
verified in the fixture access log — **zero requests to any new
path** in safe's 82-line delta (the paths are not linked, so no
crawler discovery fetch reaches them either).

### Request deltas

The fixture access log for the 5 advanced runs plus the 1 safe run
totals 12,198 lines including the readiness probe (12,115 advanced
= 2,423/run average, + 82 safe + 1 readiness; snapshotted around
each bench invocation). The Open-redirect section above measured
12,161 lines for its 5 advanced + 1 safe on the 11-signal fixture;
the +37 increase is accounted for as +30 from the declared
probe-list growth (6 new `exposedconfig` probes × 5 advanced runs;
safe probes none of them) plus a residual +7 across the six scans
that is **not** attributed per-stage (run-to-run discovery
variance; no per-stage request split is claimed beyond the
unit-level parity accounting: httptest hits ==
`Ledger.Count("ExposedConfig")` / `("ExposedGit")` in the parity
and content tests, and hits ≤ the declared 14/4 caps). Findings
rose 58 → 73 per advanced run (+15): the 8 new confirmed
exposedconfig/exposedgit findings for the planted paths, plus 7
new pre-existing `dirs` status-only findings ("<path> returned
HTTP 200") at paths the fixture now serves (`/.env.local`,
`/.env.production`, `/web.config`, `/.aws/credentials`,
`/.git/HEAD`, `/.git/config`, `/config.php.bak`) — dirs counts
were already probing those URLs and previously got 404s. (The
confirmed subtotal rose +14, 27 → 41: the 8 new confirmed findings
plus 6 of the 7 new dirs findings at High/High; the `/web.config`
dirs row is Info-tier and counts in the +15 total but not as
confirmed.)

The gated `docs/benchmark.md` table was regenerated via
`--refresh-docs` (runs=1, safe+advanced; that run's own access-log
delta was 2,505 lines = 82 safe + 2,423 advanced, matching the
5-run average exactly) for this change; the gated diff is confined
to the provenance line, the eight new signal rows, and the
regenerated findings counts between the markers, plus three
disclosed prose edits outside them (an exposed-config engine-note
bullet, the "19/19" line, and the approximate advanced timing).

### Limits

- Pattern subset, by design: regex shapes only (no XML/YAML/INI
  parsing). Quoted `>` inside XML attributes, YAML anchors/flow
  mappings for `services:`, tab-indented YAML, multi-line env
  values, and JSON configs (`appsettings.json`-style) are outside
  the modelled shapes and degrade to candidate or no finding,
  never to a fabricated confirmation. Paths not probed in this
  batch include `docker-compose.yaml` (vs `.yml`), `.env.example`
  variants, and JSON credential files.
- Env corroboration breadth: the second family is a
  credential-shaped value **or** a credential-like key name on top
  of ≥2 distinct pairs. A real env file with ≥2 innocuous keys and
  one innocuously-named secret stays a candidate — a stated recall
  limit of the contract, not a silent miss (the candidate is
  emitted at Medium/Medium).
- Redaction boundary: env evidence lists up to 8 key names. Key
  names are not values, but an operator who names a key after the
  secret itself would see that name in evidence; counts-only
  evidence would lose the key-name audit value. No values, remote
  URLs, ref names, or body excerpts are ever printed.
- Cross-engine duplication unchanged: the `dirs` status-only probe
  still reports existence at its pre-existing tiers for most of
  these paths (its titles differ, so finding dedup does not merge
  them; existing `merged_from` conventions are untouched). Exactly
  one **confirmed exposedconfig/exposedgit** finding per new path
  was verified by targeted scan; the dirs rows are the documented
  pre-existing overlap, listed in the findings delta above.
- Legacy markers (`/.svn/entries`, `/.hg/requires`, `/.bzr/README`,
  `/.DS_Store`) keep their pre-existing single-pattern Medium/High
  tier — they were not re-contracted in this work.
- Canary fixture: detection is proven against obviously-fake
  planted shapes on loopback, not against real-world config dumps;
  no TLS, WAF, auth, or rate-limiting is modelled.
- Tier honesty: only the 5-run advanced results above are
  claim-grade for the new signals. The safe check was a single run
  (indicative), and no ultra run was measured for this section.

## Backup/exposure sharpening (2026-12-10)

This section reports the backup/exposure sharpening (P2 #4 from the
weakest-classes queue): the `backup` stage no longer confirms on
status-plus-size alone — it confirms only on archive magic/format proof
corroborated by a second, family-specific signal, and it probes new
archive/SQL/suffix families beyond `/backup.zip`. Only this class
changed; the exposed-config/secrets sharpening above was deliberately
not revisited. All runs below were measured in this run against the
`tests/bench` fixture extended from 19 to 25 signals (the sections
above measured the earlier fixtures), on loopback only, with a
temp-built binary (`GOTOOLCHAIN=go1.27.5` for the build; dropped for
the bench invocations) in an isolated empty `GOPATH`/`GOBIN`/`ANPU_HOME`
environment (no external tool binaries reachable, so the native paths
were the executions under test). Raw artifacts were kept in a temporary
directory outside the repository; the fixture was terminated after the
runs.

### Audit of the pre-change stages

- `internal/backup` (stage `Backup`, **no declared `Stage.Budget`**)
  probed up to 4 file-like endpoints × 10 suffixes (`.bak`, `.old`,
  `.orig`, `~`, `.swp`, `.save`, `.backup`, `.copy`, `.1`, `.tmp`) plus
  a 23-path root list (including `/backup.zip`, `/backup.7z`,
  `/backup.tar.bz2`, `/site.tar.gz`, four `*.zip` site names, seven
  `*.sql` dumps, and nine config `.bak`/`~` names), capped internally
  at 60 probes but with the soft-404 control and site-root fetches
  **uncharged** (no `ChargeBudget` calls, no parity test). A finding
  required only HTTP 200/206, a body over 200 bytes, and passing the
  soft-404/root-template/WAF vetoes — **no content validation for
  archives or SQL dumps at all** (an HTML page over 200 bytes served at
  `/backup.zip` would have been reported). Severity was High when a
  source-code string matched or the URL ended in an archive/SQL
  extension, then downgraded to Medium when `Content-Type` was
  `application/*` (as a real zip's is); confidence was always Medium.
  Stored findings were capped at 3 per scan, and root probes were
  appended *after* endpoint probes, so endpoint-rich targets could
  starve the canonical archive names out of the 60-probe allowance.
- `internal/backupplus` (stage `BackupPlus`, budget 62) is the second
  backup engine: 30 vendored suffixes appended to the first 2
  discovered endpoints (1 control + ≤60 probes + 1 lazy root), already
  ledger-charged with a parity test, and already status-plus-delta
  gated (200, body differs from the 404 control and the root shell).
  It carries no archive-format proof and was left contractually
  unchanged by this work except for the exposedconfig partition guard
  below (its title/category differ, so its rows never satisfied the new
  confirmed-title signals in any case).
- Overlapping pre-existing probes (unchanged): `dirs` already probes
  `/backup.zip`, `/backup.tar.gz`, `/backup.sql`, `/db.sql`,
  `/dump.sql`, `/config.php.bak`, … status-only at its own tiers, and
  `exposedconfig` (previous section) content-confirms
  `/config.php.bak` and `/web.config.bak`. The same-URL overlaps are
  handled by the partition below, not by new dedup machinery.

### Corroboration contract

A CONFIRMED finding (High/High — the `confirmedForGrade` tier, under
the title "Backup file exposed confirmed: …") requires, for one probed
path: (a) the family's **format proof** in the HTTP-200/206 body, and (b) a
**second distinct signal** where the class allows one. The pre-existing
soft-404 baseline + site-root template + WAF-block vetoes are retained
as the control leg for every family and run before classification. The
pre-sharpening universal ">200 bytes ⇒ finding" rule and the
`Content-Type: application/*` downgrade are retired (per-family
thresholds replace the size gate; format proof outranks a header).
Weaker positive signals are Medium/Medium **candidates** preserving the
pre-sharpening "Backup file exposed: …" title shape; no format signal
at all is no finding.

| Family | Format proof (magic/parser, offsets) | Second signal (CONFIRMED leg) | Candidate |
|---|---|---|---|
| Zip (`/backup.zip`, `/www.zip`, `/htdocs.zip`, `/web.zip`, `/app.zip`) | `PK\x03\x04` at offset 0 (empty archive `PK\x05\x06`) + parseable central directory (`archive/zip` on the in-memory body; contents never opened) | Entry listing: ≥2 entries **or** ≥1 backup-ish entry name (`config`, `secret`, `credential`, `.env`, `.sql`, `dump`, `backup`, `.conf`, `.ini`, `.key`, `.pem`, `wp-config`). A zip containing only `index.html` therefore stays a candidate; one holding only `config.php` confirms | Magic present but directory unparseable (corrupt/truncated), empty archive, or a single non-backup-ish entry |
| Tar (`/backup.tar`) | USTAR magic at offset 257 (`ustar\x00`/`ustar `) + `archive/tar` yields ≥1 header (headers only) | Same entry-listing signal as zip | USTAR magic but no readable header, or a single non-backup-ish entry |
| Tar.gz (`/backup.tgz`, `/site.tar.gz`) | Gzip magic `1f 8b` + header parses + tar headers after decompression, via `io.LimitReader` caps (≤2MiB compressed, ≤1MiB decompressed listing) | Same entry-listing signal as zip | Gzip parses with no tar entries in the bounded listing, corrupt gzip, or a single non-backup-ish entry |
| Single-file gzip (`/backup.gz`) | Gzip magic/header parses + non-empty decompressed prefix (≤64KiB read) | ≥2 distinct text pattern families in the prefix backed by ≥2 distinct tokens (php-open, php-config-define, credential-name, env-key-value, xml-configuration, sql-dump-pattern, source-code-marker; families sharing their only token — e.g. `PASSWORD=x` as credential-name + env-KV — do not corroborate each other, and php-config-define requires define()/assignment syntax, not a bare `db_password` word) | One family/one shared token, or a non-empty generic decompressed text |
| SQL.gz (`/db.sql.gz`) | Gzip magic/header + bounded decompressed prefix | ≥2 distinct SQL patterns (next row) in the prefix | One pattern, gzip parses with no SQL pattern, or corrupt gzip |
| SQL dumps (`/database.sql`, `/db_backup.sql`, `/mysqldump.sql`, `/dump.sql`, `/schema.sql`, `/data.sql`, `/prod.sql`) | — (text family) | ≥2 distinct patterns among mysql-dump-header, create-table, insert-into, create-database, postgres-copy | Exactly 1 pattern; plain text/HTML with none is no finding |
| Suffix copies (`.bak`/`.old`/`.orig`/`~`/`.swp`/`.save`/`.backup`/`.copy`/`.1`/`.tmp` on ≤4 endpoints; root `/index.php.bak`, `/config.yml.bak`, `/config.yaml.bak`, `/application.properties.bak`, `/appsettings.json.bak`, `/.env.bak`, `/.env.save`, `/wp-config.php~`, `/LocalSettings.php.bak`, `/configuration.php.bak`) | — (text family of the underlying type) | ≥2 distinct content pattern families in the body backed by ≥2 distinct tokens (same family set and token rule as single-file gzip) | Exactly 1 family/one shared token; an HTML 404-page or generic prose at a `.bak` path is no finding and can never confirm |
| 7z / RAR / bzip2 (`/backup.7z`, `/backup.rar`, `/backup.tar.bz2`) — magic-only, no stdlib parser exists | Exact magic: 7z `37 7A BC AF 27 1C`; RAR5 `52 61 72 21 1A 07 01 00`, RAR4 `52 61 72 21 1A 07 00`; bzip2 `BZh` + digit `1`–`9` | Size/status sanity over the exact magic (≥32 bytes; 7z also requires signature-header version major byte `0x00` at offset 6). The soft-404/WAF/root vetoes are the control leg: a 404 page cannot magic-match. No archive contents are read (there is no parser to read them with) | Magic present but below the size floor, or a bad 7z version byte |

**Archive safety (hard rule).** Archives are never extracted to disk:
no temp files, no tar/zip writes anywhere in the new code (verified by
grep: no `os.WriteFile`/`os.Create`/extract calls in
`internal/backup`). Zip listings come from the central directory over
the in-memory body; tar listings read headers only; gzip/tar streams
are bounded by the `io.LimitReader` caps in the table (the shared
client's 5MiB body cap bounds everything upstream). Entry contents are
never opened or printed.

**Redaction.** Evidence records the format, the magic hex prefix (for
tar, the ustar bytes at offset 257), entry counts and up to 5 entry
**names** (truncated, control characters replaced), or SQL/text
pattern names with occurrence counts. SQL row data, matched secret
values, and decompressed text excerpts never appear in titles,
evidence, or detection method. Unit tests assert planted canary
values are absent from classifications, and a targeted `--only backup`
advanced scan against the fixture emitted exactly nine confirmed
findings (one per served backup path: zip, tar, tgz, 7z, rar, gz,
dump.sql, db.sql.gz, index.php.bak) whose JSON contains none of the
fixture canary values.

**Budget.** `Backup` declares a stage budget for the first time: it
rises from undeclared (internal ≤60 probes + 2 uncharged fetches) to
**72 = 1 soft-404 control + 1 site-root fetch + 30 root probes + 4
endpoint bases × 10 suffixes**, every request charged via
`scanner.ChargeBudget` (parity test: httptest hits ==
`Ledger.Count("Backup")`, and hits ≤ 72). Root families are probed
first so canonical archive names are never starved by endpoint-rich
targets; endpoint suffix probes fill the remainder. The
pre-sharpening 3-finding cap is removed (findings are bounded by the
probe list; distinct paths are distinct signal). Profile gating is
unchanged: advanced/ultra only, and safe produced zero requests to the
new paths (below).

**Dedupe partition (exposedconfig overlap).** `/config.php.bak` and
`/web.config.bak` are owned and content-confirmed by `exposedconfig`
(previous section) and are partitioned out of both backup engines'
probe generation (`backup`: root list never contained them, and
per-endpoint generation now skips the exact root paths;
`backupplus`: same two-path guard before charging). A backup finding
therefore never double-confirms an exposedconfig-owned URL; the
findings-dedup `merged_from` conventions are untouched (different
titles/categories never merged before and still do not). Non-root
copies such as `/sub/config.php.bak`, which exposedconfig does not
probe, remain `backup`'s suffix family. A unit test drives both
discovered endpoints (`/config.php`, `/web.config`) and asserts zero
requests to the owned paths.

### backup-zip re-gate counter

`backup-zip` stays **`gate: false`** in this PR — its match rule text
is unchanged ("Backup file exposed" still substring-matches the new
confirmed title, containing the substring by construction). The
written re-gate rule in `tests/bench/ground-truth.yml` (calibration
notes) reads, verbatim: "Stays non-gating until scheduled CI runs
demonstrate stability; re-gate after 4 consecutive green weekly runs."

The counter mechanism started with this change lives in the
`backup-zip` entry as two fields. `reggate_green_runs: 0` counts only
**green weekly runs** — a scheduled-CI bench run in which `backup-zip`
is a HIT with verdict `ok` (increment after each such run post-merge;
reset to 0, with the reason recorded beside the field, after any red
run). `reggate_local_evidence_runs: 5` records the starting evidence
from this PR: the 5 consecutive advanced bench runs below were all
green by that definition (backup-zip HIT, verdict `ok`, 5/5), but they
are same-session local runs, **not** weekly runs, so they do not
increment the weekly counter and do not by themselves satisfy the
written rule — counting them as weekly runs would misstate the rule
they are evidence toward. Status at this PR: **weekly counter 0 of 4,
gate stays false, 4 consecutive green weekly scheduled runs remain
required**; the first qualifying runs can only come from the weekly
`bench.yml` schedule after merge.

### New fixture signals and 5-run results

Eight new served backup paths in `tests/bench/server.py` — real
archive bytes constructed deterministically in memory at startup from
**fake canary contents only** (USTAR tar and tar.gz (`mtime=0`) with
the same entry names as the zip fixture, `README.txt` +
`config/app.conf`; single-file gzip and sql.gz via `gzip.compress`
with `mtime=0`; SQL dump text with dump-header/CREATE/INSERT patterns;
PHP-source `.bak` text) — plus honest minimal signature bytes for the
two magic-only families (7z signature + version, RAR5 signature, each
padded to 512 bytes: the confirmation for those families is magic-only
by design, and the fixture claims no more than that). Six new
`ground-truth.yml` signals — `backup-tar`, `backup-tgz`, `backup-7z`,
`backup-rar`, `backup-sql`, `backup-suffix` — require the confirmed
title at the distinct path, so candidate forms and the `dirs`
status-only row at `/dump.sql` cannot satisfy them. `/backup.gz` and
`/db.sql.gz` are served and probed (unit-tested, and confirmed in the
targeted scan above) but carry no dedicated signal in this batch.
`/backup.tar.bz2` is in the probe list and unit-tested (magic-only
family) but is not fixture-served in this batch.
Like the exposed-config paths, none of the new paths is linked from
the homepage (only the pre-existing `/backup.zip` is): discovery is
probe-list based. The pre-existing `backup-zip` signal keeps its broad
title rule unchanged.

Advanced profile, 5 runs in one bench invocation — this is the
**claim-grade tier for the new signals** (the single safe run below is
indicative only):

| Signal | Advanced verdict | Hits |
| --- | --- | --- |
| `backup-tar` (new) | HIT / ok | 5/5 |
| `backup-tgz` (new) | HIT / ok | 5/5 |
| `backup-7z` (new) | HIT / ok | 5/5 |
| `backup-rar` (new) | HIT / ok | 5/5 |
| `backup-sql` (new) | HIT / ok | 5/5 |
| `backup-suffix` (new) | HIT / ok | 5/5 |
| `backup-zip` (pre-existing, non-gating) | HIT / ok | 5/5 |

Regression on all nineteen pre-existing signals in the same 5 runs:
every signal HIT in 5/5 runs (verdict `ok`); findings were stable at
82 per run (51 confirmed / 31 unconfirmed, 54 unmatched) and
bench-record durations were 533.9–572.7 s per run.

Safe profile, 1 run (indicative only, never claim-grade):
`weak-headers` HIT; the other twenty-four signals MISS with verdict
`ok` (miss-expected — the stage is advanced/ultra only). 13 findings
(10 confirmed / 3 unconfirmed, 12 unmatched), duration 4.5 s, and —
verified in the fixture access log — **zero requests to any new path**
in safe's 82-line delta (the paths are not linked, so no crawler
discovery fetch reaches them either; the 3 `/backup.zip` lines in the
delta are the pre-existing homepage-link crawler fetch, not
backup-stage probes).

### Request deltas

The fixture access log for the 5 advanced runs plus the 1 safe run
totals 12,316 lines including pre-bench targeted-scan probes
snapshotted around each bench invocation (advanced delta 12,150 lines
= 2,430/run average; safe delta 82). The exposed-config section above
measured 12,115 advanced lines for its 5 runs on the 19-signal
fixture; the +35 increase is accounted for exactly by the declared
probe-list growth (+7 root probes per run × 5 runs: backup.tar,
backup.tgz, backup.rar, backup.gz, dump.sql, db.sql.gz,
index.php.bak; safe probes none of them) with no unattributed residual
beyond the unit-level parity accounting (hits ==
`Ledger.Count("Backup")`, hits ≤ the declared 72 cap). Findings rose
73 → 82 per advanced run (+9): the 8 confirmed `backup` findings at
the newly served paths (tar, tgz, 7z, rar, gz, dump.sql, db.sql.gz,
index.php.bak), plus 1 new pre-existing `dirs` status-only finding at
`/dump.sql` (dirs already probed that URL and previously got a 404).
The confirmed subtotal rose +10 (41 → 51): those 8 new confirmed
findings, `/backup.zip` moving from its pre-sharpening Medium/Medium
tier (its `application/zip` content type triggered the retired
downgrade) to High/High confirmed, and the new `dirs` `/dump.sql` row
at its critical-exposure tier; unconfirmed fell 32 → 31 (the zip tier
move). Unmatched rose 51 → 54: the `/backup.gz` and `/db.sql.gz`
confirmed findings (served and probed, no dedicated signal in this
batch) and the `dirs` `/dump.sql` row, whose titles match no signal
rule — counted, never auto-labeled false positives.

The gated `docs/benchmark.md` table was regenerated via
`--refresh-docs` (runs=1, safe+advanced; that run's own access-log
delta was 2,512 lines = 82 safe + 2,430 advanced, matching the 5-run
average exactly, and its findings counts — 13 safe, 82 advanced —
match the 5-run claim above) for this change; the gated diff is
confined to the provenance line, the six new signal rows, and the
regenerated findings counts between the markers, plus three disclosed
prose edits outside them (an expanded backup-zip engine-note bullet
carrying the re-gate counter status, the "25/25" line, and no other
prose changes).

### Limits

- Magic-only families (7z/rar/bzip2): confirmation is exact signature
  magic plus size sanity — there is intentionally no parser, so a
  crafted file carrying only a real signature header confirms exactly
  as a genuine archive of that format would at this stage. That is the
  nuclei `zip-backup-files`-style matcher contract for these formats,
  stated plainly rather than dressed up as a listing proof. The
  bench fixture's 7z/rar payloads are likewise signature bytes only.
- Parseable-archive breadth: the entry-listing second signal is
  ≥2 entries or one backup-ish name. A genuine single-entry archive of
  innocuous content (`index.html` only) stays a candidate — a stated
  recall limit, never a fabricated confirmation. Self-extracting zips
  with a stub before the `PK` magic, and v7 tars without the ustar
  field, are outside the modelled magic offsets (candidate at most via
  other paths, here no finding).
- Single-file gzip ambiguity: a `.gz` of a log file confirms only with
  ≥2 modelled text pattern families in the first 64KiB decompressed;
  a plain log stays a candidate. The decompressed prefix cap means a
  pattern appearing only after 64KiB cannot confirm.
- Suffix-copy content limits: patterns are shapes only (no PHP/INI/
  JSON parsing). JSON config backups (`appsettings.json.bak`-style)
  match at most the generic families and degrade to candidate or no
  finding; binary `.bak` copies are never confirmed. The
  credential-name family is presence-only (the word, not a value
  shape), so two-family/two-token confirmation can still be earned by
  source-shaped text that a human would judge innocuous — candidates
  and confirmations alike carry pattern names/counts only for manual
  verification.
- Cross-engine duplication unchanged outside the partition: `dirs`
  still reports existence at its own tiers for `/backup.zip` and
  `/dump.sql`, and `backupplus` keeps its pre-existing status-only
  contract on endpoint suffixes (its `backupplus` rows at a
  suffix-probed URL can coexist with a `backup` row; titles/categories
  differ so dedup does not merge them — pre-existing behaviour,
  unchanged here except the two-path exposedconfig guard).
- `backupplus` was not re-contracted in this work: its ≤62-request
  expansion remains status-plus-delta gated (documented in
  `docs/scanners.md`); sharpening it is a separate task.
- Truncated listings: tar/tar.gz classification retains the headers
  collected before a stream error or bound is hit, so a truncated
  archive can still confirm on its partial listing (pinned by a unit
  test); the gzip trailer CRC is never verified.
- Verify replay: `anpu verify` for backup findings is status+size
  based (`cmd/anpu/verify.go`, untouched here), so a confirmed
  archive/SQL/suffix copy under 200 bytes replays as REJECTED even
  though the scan-stage confirmation stands. Known follow-up.
- Canary fixture: detection is proven against obviously-fake planted
  shapes and real generated archive bytes on loopback, not against
  real-world backup archives; no TLS, WAF, auth, or rate-limiting is
  modelled.
- Tier honesty: only the 5-run advanced results above are
  claim-grade for the new signals. The safe check was a single run
  (indicative), no ultra run was measured for this section, and
  `backup-zip` remains non-gating until the 4-weekly-run re-gate rule
  above is met by scheduled runs (weekly counter 0 at this PR).

