# ANPU honesty benchmark

> The scanner that's honest about what it can't prove — including the
> misses below.

Measured with [`anpu bench`](cli.md#anpu-bench) against the planted-signal
fixture in [`tests/bench`](../tests/bench) (`ground-truth.yml` is the
machine-readable contract). The fixture is also the official zero-setup
demo target: `docker compose -f tests/bench/docker-compose.yml up -d`. The table is auto-generated and freshness-gated
by CI: if a code change moves a verdict, the gate fails until a human
re-runs the bench, reviews the diff, and commits it deliberately.

## Variance policy

- Run with `anpu bench --runs 5` for any verdict-changing review.
- Report the median verdict across runs.
- A verdict counts as drift only when it changes in a majority of runs
  (>= 3 of 5). Timing-sensitive misses that flip in a single run are
  treated as flaky, not drift, and must not be committed as a verdict
  change.
- Tolerance: a run that differs from the median in verdict is allowed
  up to 1 of 5 times without triggering a refresh.

The `_Provenance:` line under the table records generation date/version/host/fixture/runs and is excluded from the freshness gate. Refreshing with `--runs N` (N>1) requires the `bench.yml` gate invocation to use the same `--runs`.

<!-- BENCH:START -->
| Signal | safe | advanced |
| --- | --- | --- |
| `weak-headers` — No security headers served on / (expect headers-posture). | ✓ HIT | ✓ HIT |
| `exposed-env` — /.env serves fake KEY= secrets (expect exposedconfig hit). | ○ expected miss | ✓ HIT |
| `backup-zip` † — /backup.zip serves a generated ZIP (expect backup finding). | ○ expected miss | ✓ HIT |
| `backup-tar` — /backup.tar serves a generated USTAR tar (expect confirmed backup hit). | ○ expected miss | ✓ HIT |
| `backup-tgz` — /backup.tgz serves a generated tar.gz (expect confirmed backup hit). | ○ expected miss | ✓ HIT |
| `backup-7z` — /backup.7z serves 7z signature-header bytes (expect confirmed backup hit). | ○ expected miss | ✓ HIT |
| `backup-rar` — /backup.rar serves RAR5 signature bytes (expect confirmed backup hit). | ○ expected miss | ✓ HIT |
| `backup-sql` — /dump.sql serves a fake SQL dump (expect confirmed backup hit). | ○ expected miss | ✓ HIT |
| `backup-suffix` — /index.php.bak serves a fake PHP source backup (expect confirmed backup hit). | ○ expected miss | ✓ HIT |
| `reflected-xss` — /search?q= reflects input unescaped in element content. | ○ expected miss | ✓ HIT |
| `reflected-xss-attr` — /xss-attr?q= reflects input unescaped in a double-quoted attribute value (expect confirmed reflected XSS). | ○ expected miss | ✓ HIT |
| `reflected-xss-js` — /xss-js?q= reflects input unescaped in a JS string in a script block (expect confirmed reflected XSS). | ○ expected miss | ✓ HIT |
| `reflected-xss-url` — /xss-url?q= reflects input unescaped in an href attribute (expect confirmed reflected XSS). | ○ expected miss | ✓ HIT |
| `reflected-xss-event-handler` — /xss-event-handler?q= reflects input unescaped in a JS string in a global event-handler attribute (expect confirmed reflected XSS). | ○ expected miss | ✓ HIT |
| `reflected-xss-double-escape` — /xss-double-escape?q= reflects input unescaped in a JS string in double-escaped script content after the <!-- comment line (expect confirmed reflected XSS). | ○ expected miss | ✓ HIT |
| `ssti-brace` — /ssti-brace?q= evaluates {{a*b}} integer multiplication server-side (expect confirmed SSTI). | ○ expected miss | ✓ HIT |
| `ssti-dollar` — /ssti-dollar?q= evaluates ${a*b} integer multiplication server-side (expect confirmed SSTI). | ○ expected miss | ✓ HIT |
| `crlf-injection` — /crlf?q= splits CRLF-separated X-ANPU-<nonce> header lines into response headers (expect confirmed CRLF injection). | ○ expected miss | ✓ HIT |
| `open-redirect` — /go?url= 302-redirects to absolute URLs. | ○ expected miss | ✓ HIT |
| `open-redirect-backslash` — /go-backslash?target= reflects the value raw into Location; backslash forms classify to the sentinel host under browser normalization (expect confirmed open redirect). | ○ expected miss | ✓ HIT |
| `open-redirect-encoding` — /go-encoded?next= decodes twice before placing the value in Location; double-encoded scheme-relative reaches the sentinel host (expect confirmed open redirect). | ○ expected miss | ✓ HIT |
| `open-redirect-allowlist` — /go-allowlist?dest= allows verbatim when the authority substring contains the own host; userinfo forms land on the sentinel host (expect confirmed open redirect). | ○ expected miss | ✓ HIT |
| `exposed-env-local` — /.env.local serves fake KEY= secrets (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |
| `exposed-env-production` — /.env.production serves fake KEY= secrets (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |
| `exposed-web-config` — /web.config serves fake IIS XML configuration with connectionStrings/appSettings (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |
| `exposed-compose` — /docker-compose.yml serves fake compose YAML with services/image/environment/ports (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |
| `exposed-cloud-creds` — /.aws/credentials serves a fake AWS-style credentials INI with [default] profile and both keys (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |
| `exposed-git` — /.git/HEAD and /.git/config serve fake git markers ([core] plus [remote "origin"] url=) (expect confirmed exposedgit hit). | ○ expected miss | ✓ HIT |
| `exposed-config-bak` — /web.config.bak serves a fake IIS XML configuration backup with appSettings (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |
| `exposed-php-config-bak` — /config.php.bak serves a fake PHP config backup with DB define() constants including a password (expect confirmed exposedconfig hit). | ○ expected miss | ✓ HIT |

Findings (safe): 13 total (10 confirmed / 3 unconfirmed), 12 unmatched.
Findings (advanced): 101 total (60 confirmed / 41 unconfirmed), 68 unmatched.
Unmatched findings are counted, never auto-labeled false positives.
† non-gating: measured and shown, excluded from freshness checks until its flakiness is root-caused.

_Generated by `anpu bench --target http://127.0.0.1:8901 --profiles safe,advanced` (table shows run 1 of 1; timings excluded for stability; full per-run detail in the JSON artifact)._
_Provenance: generated 2026-12-15T19:21:16Z; anpu 0.5.11; host windows/amd64 16 CPU(s); fixture sha256:2f9a209d4a93; runs=1._
<!-- BENCH:END -->

## How to read this

- **✓ HIT** — at least one finding matched the planted signal.
- **✗ MISS** — the signal was in scope and nothing matched. This is the
  cell that matters: a MISS is a documented detection gap, not a footnote.
- **○ expected miss** — the signal is out of scope for that profile by
  design (`safe` is passive; active engines run on `advanced`/`ultra`).
  Absence here is correct behavior, recorded so nobody mistakes it for a gap.
- **Unmatched** — findings matching no planted signal. Counted, never
  auto-labeled false positives: the harness cannot prove a negative.
  Finding counts are indicative context from the recorded run, not gated
  values — discovery timing makes them wobble a few points run to run.

We report detection rate (recall) per signal, not precision: precision
requires proven false positives, and automatically labeling unmatched
findings as false would be exactly the kind of scanner dishonesty this
project exists to oppose.

## Methodology

- Fixture: `tests/bench/server.py` (stdlib-only, loopback, fake secrets),
  started via `tests/bench/docker-compose.yml`. Homepage links every
  vector; short 404s; no security headers anywhere.
- Command: `anpu bench --target http://127.0.0.1:8901 --profiles
  safe,advanced` (run 1 of 1), default non-verbose scans. Verbose scans
  add ~25 `<tool> external run` info findings and are never benchmarked.
- Matching: case-insensitive title substring + category + URL path, per
  `ground-truth.yml`. Signal-level, not engine-level: a signal counts as
  HIT whichever engine caught it (see engine notes).
- Environment: no Nuclei binary installed, so the Nuclei stage contributed
  only its embedded fallback. Timings are excluded from the gated table
  (safe ≈ 5s, advanced ≈ 9min on the calibration machine).
- One bench at a time: never overlap runs against the same fixture.
  Contended runs have shown dropped findings (including one stale-gate
  trip that resolved on a clean re-run with identical verdicts). If CI
  fails on a single-signal flip, re-run before treating it as a
  regression; persistent flips across clean runs are real.
- Refresh: `anpu bench --format markdown --refresh-docs docs/benchmark.md`;
  CI enforces with `--check`.

## Engine notes (what caught what)

Signal-level HITs hide engine-level gaps worth stating plainly:

- **open-redirect** was caught by redirectpack while the active
  engine's `open-redirect` rule was provably dead: the following HTTP
  client chased the unresolvable canary domain, so the rule's
  `3xx + Location` check never saw it. Fixed with a no-redirect client
  variant (`GetNoRedirect`, same guards/transport); the rule now fires
  alongside redirectpack (verified live + unit-tested). Since
  2026-12-10 redirectpack corroborates before confirming (internal
  baseline + encoded control + ≥2 distinct variant families to its
  sentinel host, browser-equivalent Location classification), and the
  fixture gained backslash/double-decode/allowlist-check variants
  whose signals require that confirmed form (see
  `docs/benchmark-head-to-head.md`).
- **reflected-xss** was caught by the dalfox embedded candidate.
  Since 2026-12-10 the embedded fallback corroborates before
  confirming (baseline reflection in a classified context +
  encoded/inert control + a second distinct payload), and the
  fixture gained attribute/JS-string/URL reflection variants whose
  signals require that confirmed form (see
  `docs/benchmark-head-to-head.md`). The
  active `xss-reflected` rule itself fires correctly in isolation and
  narrow runs; its full-scan silence correlates with fetch failures
  under connection pressure (rules fail closed on unreachable probes —
  correct behavior, invisible in output). A fixture listen-backlog fix
  removed the largest pressure source; residual variance is tracked,
  not hidden.
- **backup-zip** hit 3 of 4 calibration runs. Root cause found: the
  fixture dropped burst connections (listen backlog 5, raised to 128;
  18/18 clean after). Tracked as non-gating (`gate: false`) until
  scheduled CI runs demonstrate stability; re-gate after 4 consecutive
  green weekly runs. Since 2026-12-10 the backup stage corroborates
  before confirming (archive magic/format proof plus a second signal:
  parseable entry listing, decompressed text/SQL patterns, or exact
  7z/rar magic plus size sanity; candidates keep the pre-sharpening
  title and the broad `backup-zip` rule still matches the confirmed
  form), and the fixture gained tar/tgz/7z/rar/sql/suffix families
  whose signals require that confirmed form (see
  `docs/benchmark-head-to-head.md`). The re-gate counter mechanism
  started with that change in `ground-truth.yml`
  (`reggate_green_runs` counts only green **weekly** scheduled runs;
  the PR's 5 same-session green advanced runs are recorded as
  `reggate_local_evidence_runs` starting evidence and do not increment
  the weekly counter): weekly counter 0 of 4, gate stays false, 4
  consecutive green weekly runs remain required after merge.
- **exposed-config/secrets** signals (the eight added 2026-12-10) are
  caught by the corroborated exposedconfig/exposedgit content-pattern
  paths (primary pattern + second distinct family in the body;
  evidence redacts values). The pre-existing dirs status-only probe
  also reports several of the same paths existed — corroboration at
  its own tier, not satisfaction of these signals, whose title rules
  require the confirmed forms (see
  `docs/benchmark-head-to-head.md`).
- `/backup.zip`, `/go`, and `/search` were additionally flagged by the
  authz-tester as unauthenticated sensitive endpoints — corroboration,
  not double-counting.
- Calibration also observed safe-profile totals wobbling 8–12 findings
  across runs (timing-sensitive discovery); verdicts were stable.

## What ANPU did not detect

In the recorded run, every planted signal was detected at least once —
there are no signal-level misses to report, which is precisely why the
engine-level gaps above are listed instead. The benchmark's value is not
"30/30" but the standing offer: **any future MISS cell stays published
here until it is fixed or explained.**

Out of scope by design (never probed, never claimed): stored XSS
requiring JS execution, authenticated-only flows, and anything needing
`--adversarial` confirmation.

## Reproduce

```sh
docker compose -f tests/bench/docker-compose.yml up -d
go run ./cmd/anpu bench --target http://127.0.0.1:8901
go run ./cmd/anpu bench --target http://127.0.0.1:8901 --format markdown --check docs/benchmark.md
```

## CI

`.github/workflows/bench.yml` starts the compose fixture, builds ANPU,
and runs the `--check` gate: on weekly schedule, on demand
(`workflow_dispatch`), and on PRs touching scanners, reporting, the
harness, or the fixture. A verdict change fails the gate; refresh with
`--refresh-docs` after reviewing the diff.
