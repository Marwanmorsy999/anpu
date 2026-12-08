# ANPU competitive and benchmark research

Access date for all web sources: 2026-12-08. ANPU baseline: v0.5.11
(`pkg/version/version.go:15`, `CHANGELOG.md` 0.5.11 entry), branch
`docs/competitive-benchmark-research` from `origin/main` (head at research
start: `983cec7`). This report is read-only on product code; it was not
accompanied by any new benchmark run (see Section 3.4).

Citable v0.5.11 GHCR index digests (only these values, per
`docs/releases.md` Section 5 and `.github/ghcr-baseline.txt`):

- `:latest` / `:v0.5.11`:
  `sha256:ccd14967cab57af86db2f91bfffda6b3c250768ccef306c12e9cb59b5e5cd2b2`
- `:nuclei` / `:v0.5.11-nuclei`:
  `sha256:17efd6d8ec474f46a0fc0bb480cb9425549c8277443adf31947eec3dd11f7fd7`

## 1. Executive summary

### Positioning

ANPU is best positioned not as another scanning primitive, but as an
opinionated, supply-chain-transparent scan pipeline: one local-first CLI
(safe profile by default, zero external dependencies) that runs native
analyzers plus optional external engines (Nuclei, ZAP, httpx, subfinder,
dalfox, 84 wrapper binaries), deduplicates everything into one
evidence-backed finding model with sources preserved, scores it
deterministically with per-finding explanations, and ships signed,
attested, checksum-verified releases whose published misses are gated in
CI. The README already states this honestly ("ANPU complements Nuclei
and ZAP — it does not replace them", `README.md:56-66`; "not a
from-scratch replacement for every security scanner", `README.md:118`),
and `docs/comparison.md` repeats it per primitive. The research below
supports keeping that positioning and tightening it: compete on
orchestration, evidence discipline, budget accounting, and release
transparency, not on probe speed, passive-source breadth, or template
count, where ProjectDiscovery's primitives move faster than a solo
project can follow.

### Top 3 strengths

1. **First-fold clarity and install visibility.** Tagline, badges
   (build, Scorecard, coverage, Go, license, SARIF, Docker), one-liner
   installs for Linux/macOS, Windows, and Docker, and an unusually
   honest "What the installer verifies" box all appear before the first
   scroll (`README.md:5-48`). A trimmed real terminal transcript
   (`README.md:83-112`), report screenshots, and an asciinema cast
   (`README.md:333-346`) show output without running anything.
2. **Evidence and budget discipline as a product surface.** Only
   confirmed findings move the grade; unverifiable checks render as
   "unavailable" (`README.md:52-54`); 41 budgeted stages charge a shared
   ledger (`docs/budget-coverage.md`, `cmd/anpu/pipeline_stages.go`);
   the honesty benchmark publishes misses (`docs/benchmark.md`).
   Competitors fetched for this report do not publish an equivalent
   miss table in their primary READMEs/release notes.
3. **Release trust that is verifiable, not asserted.** GoReleaser
   archives plus CycloneDX SBOMs, keyless cosign over `checksums.txt`,
   SLSA attestations, and a post-publish re-verification that "eats its
   own cooking" (`.github/workflows/release.yml:37-125`); installers
   refuse non-official `ANPU_BASE_URL` without cosign; CI runs tamper,
   base-URL-guard, download-failure, and cosign-version matrices;
   `docs/trust.md` publishes a so-so Scorecard 6.2 including zeroes
   (branch protection, code review, fuzzing) instead of hiding them.

### Top 3 gaps

1. **Docs drift at exactly the trust/accuracy seams the brand depends
   on.** Stale action pin (`@v0.5.2`), a `v0.3.1` pin example in
   `docs/releases.md` that the current installer rejects (floor is
   v0.4.0), scanner request counts that disagree with declared budgets,
   a 23-command list that omits `update`, and an `AUDIT.md` that still
   claims `version`/`doctor` do not exist (Section 2.3). Each is small;
   together they undercut "honest about what it can't prove".
2. **No fair head-to-head numbers, and the existing bench is a
   single-run snapshot.** The committed table is "run 1 of 1" with
   timings excluded (`docs/benchmark.md:38`); the release train copies
   that table into an issue without re-running it
   (`.github/workflows/release-train.yml:74-77`). Any competitor claim
   beyond "we measured ourselves, this way, on this fixture" would
   currently be fabrication. Section 3.3 defines the method to fix
   that; no numbers in this report were measured under it.
3. **Orchestration competitors offer a managed surface ANPU lacks.**
   Osmedeus (YAML flows, REST API, distributed workers, web UI),
   reNgine-ng (database-backed engines, continuous monitoring, UI), and
   ScopeSentry (multi-node server, asset graph, plugin market) all sell
   the "run many tools, keep the data" layer with a UI. ANPU's answer
   today is a local SQLite history plus a read-only localhost `serve`
   dashboard (`docs/cli.md` `anpu serve`) — credible for a CLI, but not
   equivalent for teams. This is a scope decision, not a defect; the
   report ranks only the grounded, small steps (Section 5).

## 2. Repo audit

### 2.1 "The look": first fold, demo, trust-before-download

| Check | Evidence | Verdict |
|---|---|---|
| Value prop in first fold | `README.md:7` tagline; `:50-66` Why ANPU + Nuclei/ZAP table | Strong: differentiator (evidence, dedup, published misses) stated before features |
| Install visibility | `README.md:13-28` Linux/macOS, Windows, Docker commands; `:151-204` full section | Strong: three one-liners in first screen; other methods collapsed in `<details>` (`:30-37`) |
| Demo/screenshot presence | Terminal transcript `:83-112`; screenshots `docs/screenshots/report-hero.png`, `report-full.png` (exist, ~66 KB / ~930 KB); cast `docs/demo/scan.cast` + `record.sh`; zero-setup fixture demo `:208-215` | Strong for a CLI repo |
| Trust surface before download | "What the installer verifies" `:39-48` (SHA-256 = transit only, cosign/`gh attestation` = authenticity); Trust link in quick links `:77`; full guide signs/attests in `docs/releases.md:130-209` | Strong but split: README states the limit honestly, the verify commands live two clicks away |
| Badges | Build, Scorecard, Codecov, Go 1.27.4+, Apache-2.0, SARIF, Docker (`README.md:11`) | Scorecard badge links live API (`docs/trust.md:14-21`) |

Weakness in the fold: the terminal transcript is "trimmed (`···`) from
a real run" and the screenshots are a demo fixture scan
(`README.md:112,339`) — accurately labelled, but a first-time visitor
cannot tell from the fold alone which grade/findings are representative.
The cast is the strongest demo artifact because `docs/demo/record.sh`
is the exact recipe.

### 2.2 Install matrix and release surface (Phase 1)

- **Archives/packages:** `.goreleaser.yaml` builds linux/darwin/windows
  x amd64/arm64, versioned plus stable version-less aliases, Windows as
  zip (`:25-54`); nFPM publishes `.deb`, `.rpm`, `.apk`, `.pkg.tar.zst`
  (`:59-81`); CycloneDX SBOM per archive via syft (`:89-93`);
  `checksums.txt` (`:83-84`). CI snapshot job asserts 8 tar.gz + 4 zip +
  >=12 SBOMs + checksums (`ci.yml` `goreleaser-snapshot`).
- **Docker:** multi-stage, digest-pinned Go 1.27.4 and debian bases,
  non-root `anpu` (uid 10001), default nuclei-free image plus
  `anpu-nuclei` target (`Dockerfile:9-55`). GHCR `:latest`/`:v<version>`
  and `:nuclei`/`:v<version>-nuclei`, idempotent per-variant pushes
  with live digest reporting (`release.yml:126-253`).
- **Installers:** `install.sh` / `install.ps1` resolve latest or pinned
  release, require SHA-256, run cosign >= v2.5.0 verification when
  present (mandatory-fail on a new-enough cosign; warn-and-skip when
  missing/old on the official path), refuse custom `ANPU_BASE_URL`
  without cosign unless `ANPU_ALLOW_CUSTOM_BASE_URL=1`, support
  uninstall/purge (`install.sh:1-80` header and body). CI matrix:
  ubuntu/debian/fedora/alpine-curl/alpine-busybox-wget/archlinux/kali
  containers, macos-latest, windows PS 5.1 + pwsh; tamper (both OSes),
  base-URL guard (both), download-failure (curl, wget-only, busybox),
  missing-dir, cosign v2.4.1/v2.6.1, uninstall (`ci.yml` installer jobs,
  all pinned `ANPU_VERSION=v0.5.11` at audit time).
- **From source:** `go build -o anpu ./cmd/anpu`; module
  `github.com/Marwanmorsy999/anpu`, `go 1.26.0`, `toolchain go1.27.4`
  (`go.mod:1-12`) — the lower `go` directive is deliberate for toolchain
  breadth while CI pins 1.27.4 for govulncheck (`go.mod:5-11` comment).

### 2.3 Product surface: commands, profiles, outputs, stages

**Command map** (from `cmd/anpu/root.go:70-91` AddCommand registrations
and subcommand files): `scan`, `safe`, `advanced`, `ultra`, `search`,
`history`, `show`, `diff`, `verify`, `watch`, `tools` (+`install`,
`verify`), `query`, `import`, `feeds` (+`update`, `check`), `wordlists`
(+`update`), `drift`, `bench`, `serve`, `plugin` (+`init`, `run`,
`list`), `version`, `doctor`, `update`, plus cobra `completion`/`help`.
`anpu <target>` rewrites to `anpu scan <target>`
(`cmd/anpu/main.go:28-47`). `--version` and `anpu version` render the
same line via `pkg/version.Full()` (`pkg/version/version.go:35-47`;
GoReleaser injects `-X ...Version/Commit/Date`, `.goreleaser.yaml:23`).

**Profiles:** canonical `safe` (default), `advanced`, `ultra`; aliases
`standard`->`advanced`, `deep`->`ultra` (`docs/cli.md:9-10`).
`adversarial` and `ghost` are flag combinations on authorized ultra
(`--adversarial --confirm-authorized`, `--ghost --proxy-pool ...`),
presented as profile rows in `README.md:287-288` but not canonical
profile names in `docs/cli.md` — a discoverability wrinkle, not a bug.

**Outputs:** HTML (default), JSON, SARIF 2.1.0 core; CSV/MD/JUnit via
scan flags and `show --export --format` (`docs/cli.md:268,386`);
`--jsonl` streaming; terminal panel with grade, phases, slowest
stages. Reports carry evidence and score explanations
(`README.md:325-331`).

**The 41 budgeted stages** (`docs/budget-coverage.md`, cross-checked
against `Stage.Budget` in `cmd/anpu/pipeline_stages.go`; 25/41 have
fixture parity tests, 16 do not). Grouped by function:

- Foundation corpus (4): ArchiveURLs 3, CommentMiner 2, BrokenLink 22,
  OriginIP 3.
- Exposure/config discovery (7): ExposedGit 4, ExposedConfig 8,
  Actuator 14, DebugPages 10, DebugMethods 8, BackupPlus 62,
  FaviconPlus 9.
- Auth/API/protocol surface (8): OAuthAnalyzer 6, SAMLMetadata 5,
  Oauthpack 17, Soap 10, APIVersion 11, APIConsole 12, GraphQLFP 8,
  GraphQLSchema 3.
- Active differentials and packs (22): HiddenParams 64, VerbTamper 21,
  CacheDeception 8, ForbiddenBypass 24, VHost 13, PostMessage 6,
  JSSecrets 9, Jsluice 9, SSTIExpand 24, NoSQLExpand 18, H2Smuggle 5,
  RedirectPack 22, LFIPack 20, CVEPack 3, CORSPlus 12, EncodePoly 13,
  DiffOracle 8, Wafdetect 5, Ppollute 6, Swscope 6, Timeoracle 11,
  Jwtconfirm 7.

Uncovered by parity tests (per `docs/budget-coverage.md:51`):
ArchiveURLs, CommentMiner, OriginIP, ExposedGit, PostMessage,
JSSecrets, Jsluice, APIVersion, GraphQLSchema, H2Smuggle, CVEPack,
DiffOracle, Wafdetect, Ppollute, Timeoracle, Jwtconfirm. OriginIP is
called out in `CHANGELOG.md` 0.5.11 as not fixture-driveable until the
DNS seam (added for subdomains, #113) is extended.

**Extensibility:** YAML config (`anpu.yaml`, module toggles, `external:`
map); plugins — declarative YAML checks and Go plugins run standalone
via `anpu plugin run` through guarded fetching, explicitly *not* wired
into `anpu scan` profiles, findings skip scoring/dedup/history
(`docs/plugins.md`); Nuclei templates are consumed from an installed
nuclei binary with profile-scoped tags (`--nuclei-tags` override),
never downloaded by ANPU itself (`docs/scanners.md` Nuclei section,
`docs/ci-cd.md:136-138`); 84 wrapper binaries via one data-driven
runner with embedded fallbacks (`docs/scanners.md` Wave 2);
keyless feeds (KEV/EPSS opt-in/URLhaus/ThreatFox/OSV) refresh only via
explicit commands (`docs/scanners.md` Wave 3); `watch` cron/interval
with webhook/Discord/Telegram fan-out; GitHub Action
(`action/README.md`).

### 2.4 Docs drift list (spot-checked docs vs code)

| # | Drift | Evidence |
|---|---|---|
| D1 | `AUDIT.md` (2026-10-17) says `anpu version` and `anpu doctor` are NOT registered | Code registers both (`cmd/anpu/version.go`, `doctor.go`, `root.go:89-90`); added in 0.4.0 cycle (`CHANGELOG.md` 0.4.0). The audit is a dated snapshot, but nothing in the file marks its command findings superseded |
| D2 | `docs/cli.md:3-6` "23 commands" list omits `update` (its own section exists at `:41-48`); `tools verify` is a subcommand of `tools`, and its absence from the documented `tools` section (`docs/cli.md` documents `tools install`, not `verify`) is the substantive point, rather than a missing top-level command; duplicate `--proxy` rows at `:93` and `:100`; DB path written as `~/.anpu/anpu.db` (`:38`) while 0.4.0 moved data dir to `os.UserConfigDir()` with `--data-dir`/`ANPU_HOME` (`CHANGELOG.md` 0.4.0) | `cmd/anpu/root.go`, `update.go`, `tools.go` |
| D3 | README architecture line lists only 10 commands (`README.md:249`) | `root.go` exposes 24 top-level commands (22 `AddCommand` calls plus cobra `completion`/`help`; incl. safe/advanced/ultra shorthands) |
| D4 | `docs/comparison.md:32` says nuclei integration is "in ultra profile" | `docs/scanners.md` Nuclei row and `README.md:285` say advanced/ultra when available |
| D5 | `docs/scanners.md` request counts disagree with declared budgets in `docs/budget-coverage.md` / `pipeline_stages.go`: BackupPlus <=61 vs 62, Actuator <=12 vs 14, DebugPages <=9 vs 10, ExposedConfig <=7 vs 8, APIConsole <=11 vs 12, Soap <=9 vs 10 | `pipeline_stages.go` Budget values are the enforced caps; scanners.md numbers appear to be pre-consolidation counts |
| D6 | `CHANGELOG.md` duplicate `0.5.1` heading (`:219-220`); "Unreleased — engine quality series" sits between 0.5.1 and 0.4.0 (`:243`); `0.3.1 (Unreleased)` mid-file (`:261`) | File order vs its own 0.5.9 note "strict reverse-chronological order" (`:43`) |
| D7 | Action pinned `@v0.5.2` in `README.md:314` and `docs/ci-cd.md:56` while current release is v0.5.11; `action-ref-check` only proves the tag exists, not currency | `ci.yml` action-ref-check job |
| D8 | `docs/releases.md:27-33` pin examples use `ANPU_VERSION=v0.3.1`; installer floor is v0.4.0 and CI asserts v0.3.1 fails with "supports v0.4.0 and newer" | `ci.yml` installer-windows "Pre-v0.4.0 pin prints a clear error" |
| D9 | Dockerfile nuclei stage installs `@latest` (`Dockerfile:24`) — unpinned, while `docs/trust.md` claims hash-pinned actions/bases (true for bases/actions, not this go install) | `Dockerfile:23-24` vs `docs/trust.md:73` |
| D10 | Committed bench table is run 1 of 1 (`docs/benchmark.md:38`) while its variance policy prescribes `--runs 5` median for verdict-changing reviews (`:15-22`) | `docs/benchmark.md` |
| D11 | GHCR watchdog report text still says baseline is recorded in the workflow file, though baseline moved to `.github/ghcr-baseline.txt` (de23902, PR #122) | `ghcr-drift-watchdog.yml` drift.md header vs `docs/trust.md`/baseline file comments |
| D12 | `cmd/anpu/version.go:21-22` help text says source builds show commit/date "unknown"; `pkg/version.Full()` hides unknown sentinels (`version.go:24-47`) | `docs/cli.md:33-35` has the correct behaviour |
| D13 | `docs/trust.md:125-126` roadmap "First signed release (v1.0 train)" vs its own table (Signed-Releases 8, "5 of last 5") and Section "Release artifacts (v0.5.8+)" (`:83-96`) | `docs/trust.md` internal inconsistency |
| D14 | `docs/releases.md:293-294` first-release example says "5-target matrix (linux/darwin/windows × amd64/arm64)" — that product is 6 targets, not 5 | `docs/releases.md:60-64` table lists 3 OSes × 2 architectures = 6 targets; `.goreleaser.yaml` builds the same 3 goos × 2 goarch |

None of D1-D14 changes runtime behaviour; all are docs/help-text
accuracy items. They matter because ANPU's positioning *is* accuracy
about claims.

### 2.5 Repo health

- **CI:** `build-test` (gofmt/build/vet/race+coverage/golangci-lint
  v2.15.0/govulncheck with single ID-scoped GO-2026-5932 waiver),
  cross-OS `portability` + live `verify` matrices (ubuntu/macos/
  windows), markdown link check, Docker both variants,
  goreleaser snapshot, shellcheck, LF-only gate, and the installer
  matrices in 2.2 (`ci.yml`). CodeQL `security-extended` weekly
  (`codeql.yml`), Scorecard weekly with `publish_results`
  (`scorecard.yml`), dependency-review, Dependabot (gomod+actions).
- **Templates:** bug report, false-positive intake, feature request,
  release checklist (`.github/ISSUE_TEMPLATE/`), PR template,
  CODEOWNERS (`docs/trust.md:76-77`).
- **Cadence:** tags v0.4.0-v0.5.11 in git history (patch cadence
  recently, driven by budget-parity tiers); monthly release train
  (`release-train.yml`, 1st of month 09:00 UTC, human-owned tagging);
  weekly honesty bench (Section 3); daily GHCR drift watchdog.
- **Open issues (GitHub API search, accessed 2026-12-08):** exactly 3
  open issues — #119 (GHCR tags stay unsigned, decision record with
  reopen triggers), #115 (Release train v0.6.0, 2026-12), #88 (Release
  train v0.6.0, 2026-11). No user bug/feature queue is open, so "open
  issue themes" reduce to release-train accumulation (Section 5) and
  the signing decision. `gh` CLI was not available in this environment;
  the GitHub REST API was used instead and is recorded as a primary
  source in the appendix.

### 2.6 CLI discoverability

`--help`/`help` (cobra), `--version` == `version`, `doctor`
(build info, DB path, nuclei presence/version, report-dir writability;
exits 0, reports-not-gates — `cmd/anpu/doctor.go`), `tools` doctor for
optional binaries, `safe` default profile, bare-target shorthand,
`--plain`/`--silent`/`--no-banner` output controls. This is genuinely
good for a security CLI. The friction is docs-side (D2/D3) and the
`adversarial`/`ghost` naming (flag combos presented as profiles).

## 3. Benchmark audit

### 3.1 What `docs/benchmark.md` claims

Auto-generated table between `BENCH:START`/`BENCH:END` markers: five
planted signals against `tests/bench` fixture (`ground-truth.yml` is
the contract) — `weak-headers` HIT in safe+advanced; `exposed-env`,
`backup-zip` (non-gating dagger), `reflected-xss`, `open-redirect`
expected-miss in safe, HIT in advanced. Findings counts: safe 12
(9 confirmed/3 unconfirmed), 11 unmatched; advanced 30 (17/13), 24
unmatched — explicitly "indicative context, not gated values".
Engine notes admit signal-level HITs hide engine gaps (dead
open-redirect rule caught by redirectpack; xss-reflected full-scan
silence under connection pressure; backup-zip flakiness root-caused
to fixture listen backlog). Out of scope by design: stored XSS
needing JS, authenticated flows, `--adversarial` confirmation.

### 3.2 Exact method and how CI runs it

Method (`docs/benchmark.md` Methodology): stdlib-only python fixture
via `tests/bench/docker-compose.yml` on loopback port 8901, homepage
links every vector; command
`anpu bench --target http://127.0.0.1:8901 --profiles safe,advanced`,
run 1 of 1, default non-verbose scans; matching by case-insensitive
title substring + category + URL path; signal-level not engine-level;
no nuclei binary installed (embedded fallback only); timings excluded
from the gated table (safe ~3s, advanced ~5min on the calibration
machine); one bench at a time; refresh via
`anpu bench --format markdown --refresh-docs docs/benchmark.md`, CI
enforces `--check`.

CI (`.github/workflows/bench.yml`): weekly Mondays 05:00 UTC,
`workflow_dispatch`, and PRs touching scanner/reporting/harness/
fixture paths. Job starts the compose fixture, builds ANPU, runs
`./anpu bench --target http://127.0.0.1:8901 --format markdown --check docs/benchmark.md`
(no `--runs` flag, so a single run), 30-minute timeout. The separate
`bench-go-smoke` job runs `go test -bench=. -benchtime=1x ./...` —
compile/no-panic only, numbers never gated. Go benchmarks in tree:
7 functions in 6 files (`BenchmarkStripVolatile`, `BenchmarkAggregateScore`,
`BenchmarkScoreAll`, `BenchmarkCmdPayloads`, `BenchmarkMdCell`,
`BenchmarkPostureRows`, `BenchmarkCompare`); `CHANGELOG.md` 0.5.8 says
"six `Benchmark*`" — it counted files, a minor counting drift in the
same family as D5.

### 3.3 When snapshotted; reproducibility gaps

- Last committed change to `docs/benchmark.md`: 2026-11-19 (`c6e5ba9`,
  git log). The table therefore predates v0.5.10/v0.5.11 budget fixes —
  consistent, because those fixes *restore* declared budgets, but a
  reader cannot tell from the file which ANPU version produced it
  (no version/host/run-metadata stamp in the table footer).
- Release train snapshots by *copying* the committed table:
  `release-train.yml:74-77` extracts the `BENCH:START..END` block with
  sed into the tracking issue; it does not re-run the bench. Issue
  #88 (2026-11-01) snapshot shows advanced 33 findings; #115
  (2026-12-02) and the current file show 30 — the table moved between
  snapshots via ordinary commits, not via the train.
- Gaps: (a) committed verdict is 1 run, below the file's own
  `--runs 5` prescription for verdict-changing reviews; (b) timings
  excluded, so no wall-time claim is reproducible from the table;
  (c) environment pinned only loosely (no nuclei binary; fixture
  digest pinned in compose per 0.5.8 changelog, but ANPU version,
  Go version, host, and fixture commit are not recorded in the
  artifact footer); (d) unmatched findings are counted but, by design,
  never adjudicated, so precision cannot be computed from this bench;
  (e) `backup-zip` is non-gating until 4 consecutive green weekly runs
  — the gate's stability claim rests on scheduler history outside the
  repo.

### 3.4 Fair head-to-head method (definition; not executed here)

**No new competitor benchmark numbers were measured for this report.**
The researcher did not install or run nuclei, httpx, subfinder,
Osmedeus, reNgine-ng, or ScopeSentry against any target. Anything
below is a protocol for a future tester, plus ANPU's existing
self-measurement (3.1-3.2). Publishing competitor numbers without
running this protocol would violate ANPU's own claim standard
(`docs/comparison.md:48-53`).

Protocol requirements:

1. Same host, same fixture/target, same profile-equivalent intent:
   ANPU `safe` and `advanced` against `tests/bench` ground truth,
   plus a hardened negative-control target (no planted signals) for
   false positives. Competitor equivalents must be declared per tool
   (e.g. nuclei default templates vs ANPU advanced is *not*
   equivalent scope — say so in the table, or don't run it).
2. Pinned versions recorded in the artifact: ANPU version+commit,
   nuclei/httpx/subfinder versions, template bundle version/date,
   Osmedeus/reNgine-ng/ScopeSentry versions, Go version, OS/arch,
   fixture digest/commit. No `@latest` anywhere (cf. D9).
3. Median of repeats: >=5 runs per tool/profile (`--runs 5` for ANPU),
   report median verdict + spread; a verdict counts only if it holds
   in >=3/5 (mirroring `docs/benchmark.md` variance policy). One bench
   at a time per fixture.
4. Metrics per run: wall time (median), requests issued — ANPU via
   ChargeBudget ledger counts (`Ledger.Count(stage)`, parity-tested
   `httptest hits == Ledger.Count`), competitors via fixture access
   log counts (count at the server, not the client's self-report);
   findings by severity after dedup to ground-truth signals;
   false positives = findings on the negative-control target +
   adjudicated unmatched on the planted fixture (human-labelled,
   recorded); install time measured separately (clean VM/container,
   documented install command, time-to-first-result including
   template/wordlist downloads).
5. Publish misses per tool in the same table format ANPU uses for
   itself, with engine-level notes where a signal-level HIT hides a
   dead engine. Release the raw JSON artifacts alongside.

### 3.5 Limits of lab-target numbers (every one applies)

- Loopback stdlib fixture != internet target: no TLS diversity, no
  WAF/CDN, no auth, no JS execution, no rate-limiting, no real
  passive-source behaviour (subfinder/CT-log sources need network).
- Signal-level matching flatters multi-engine tools (any engine's HIT
  counts) and hides dead rules — ANPU's own notes prove this matters.
- Findings counts wobble with discovery timing (safe totals observed
  8-12 across runs); verdicts are stabler than counts.
- Request counts are only comparable if both sides count at the
  fixture; client-side counters (including ANPU's ledger) can drift
  from wire reality when a stage is bypassed (the double-charging
  incidents #91/#102/#110/#112 are exactly this failure class).
- Wall time on loopback mostly measures the scanner's own scheduling,
  not target behaviour; advanced ~5min in CI is dominated by
  active-probe timeouts, which a faster network would change.
- Install-time comparisons are environment-sensitive (module proxy
  caches, Docker Hub availability, template downloads) and expire
  with each upstream release cadence (Section 4).
- A 5-signal fixture cannot support precision/recall claims beyond
  those signals; ANPU correctly reports recall-per-signal and refuses
  auto-labelled false positives (`docs/benchmark.md:54-57`).

## 4. Competitive matrix (primary sources only)

Versions/dates below are from upstream GitHub releases/README fetched
live 2026-12-08 (URLs in appendix). "Not verified" means the fetched
primary sources did not state it; such cells are hypotheses, not
claims (Section 6.3).

| Axis | ANPU v0.5.11 | ProjectDiscovery nuclei | PD httpx | PD subfinder | Osmedeus | reNgine-ng | ScopeSentry |
|---|---|---|---|---|---|---|---|
| What it is | Local-first web security analysis CLI: native analyzers + optional engines, dedup, deterministic scoring | Template-based vulnerability scanner (YAML templates, many protocols) | Fast multi-purpose HTTP prober toolkit | Passive subdomain enumeration only | Declarative YAML security orchestration engine (modules/flows) | Automated recon framework: configurable Engines, DB-backed correlation, continuous monitoring, UI | Asset-mapping platform: subdomain/port/dir/vuln scanning, multi-node, plugin system |
| Current version (accessed 2026-12-08) | v0.5.11 (frozen) | v3.11.1, 2026-08-08 | v1.13.1, 2026-12-07 | v2.17.0, 2026-10-08 | v5.1.4, 2026-11-21 | v2.2.1, 2025-08-31 (no release assets) | v1.9.4, 2026-08-23 |
| Install model | One-liner installers (checksum mandatory, cosign when present), native packages, Docker, from-source | `go install ...@latest` (go >=1.24.2), release zips + checksums asset | `go install ...@latest` (go >=1.26.10), Docker Hub image | `go install ...@latest` (go1.26), release zips | `curl .../install.sh \| bash`, npm prebuilt (linux/macOS x64/arm64), Docker `j3ssie/osmedeus:latest` | Repo-shipped `install.sh`/docker assets; detailed steps in upstream wiki (linked from README, not fetched in full) | `git clone` + `docker-compose -f single-host-deployment.yml up -d` (MongoDB, Redis, server, scan node) |
| Install-to-first-result | One curl/irm command, `safe` needs nothing else; first scan = `anpu scan <target>` | Binary + template bundle download/update check stands between install and scan | Single binary, probe immediately | Single binary; many sources need API keys for full value | Binary, then preset/module install for workflows (`osmedeus install base --preset`) | Heaviest: multi-container stack + DB before first scan (inferred from architecture; timing not measured) | Heaviest: 4-container compose + node config before first scan |
| Methodology defaults | Opinionated profiles: `safe` passive default -> `advanced` corroborated active -> `ultra` confirmations; per-stage request budgets; adversarial gated | Run all (non-excluded) templates by default; severity/tag/protocol filters; automatic-scan mode maps wappalyzer tech to tags | Probeset with explicit per-probe defaults (title/status/TLS on; screenshot/ports/paths off); HTTPS->HTTP fallback | Curated passive sources by default; `-all` = all sources (slow); resolution/wildcard elimination | User-authored YAML flows/modules; nothing opinionated runs unless a workflow says so | User-configured Engines define the recon pipeline; continuous monitoring on top | Tasks/nodes run plugin modules; user selects scope and modules in UI |
| Template/workflow extensibility | YAML+Go plugins (standalone, not in scan profiles); config module toggles; consumes nuclei templates via external binary; 84-tool wrapper registry | YAML templates are the product; template signing enforced for `javascript:` (v3.11.0) and code templates; workflows compose templates | Flags/DSL matchers/filters, custom fingerprint file, config file; library API | Sources are code; config/provider-config yaml; Go library | YAML workflows with hooks/branching, 80+ functions, TS/Python scripting, LLM agent steps, distributed workers | Engines (YAML-ish pipeline config in UI/DB), gf/nuclei pattern uploads (upstream reNgine feature; -ng status unverified, see below) | Plugin system/market ("add any tool through extension"), POC import, custom web fingerprints |
| Reporting/triage | HTML/JSON/SARIF/CSV/MD/JUnit, deterministic score+grade with explanations, dedup w/ sources preserved, verify/diff/drift/history, `--fail-on` gate, localhost `serve` | JSONL/JSON/SARIF/Markdown/PDF export, reporting integrations (Jira/Splunk/GitHub/Elastic/GitLab per README), cloud dashboard (Pro) | JSONL/CSV/Markdown, optional DB writers (Mongo/Postgres/MySQL), dashboard upload | Plain/JSONL/IP output; no triage layer | DB-backed runs/vulns/steps, REST API + embedded web UI, SARIF parsing in, query CLI | DB-backed recon data, web UI, PDF reports, notifications (upstream lineage) | Web UI asset graph, tasks/nodes, webhook; project aggregation views |
| Nuclei interface | Optional external binary, profile-scoped tags, JSONL normalized into findings, embedded fallback + warning when absent; evidence-unavailable results capped Medium/Medium | Is nuclei. ANPU consumes it; template signing/advisories move fast upstream (v3.10/v3.11 security fixes) | Prober nuclei uses internally (`-nh` disables httpx probing; probe concurrency flag) | Feeds nuclei-style pipelines as recon input; ANPU wraps it optionally | Not verified as built-in in fetched README (orchestrates arbitrary bash steps; a nuclei step is a workflow author's choice) | Not verified in fetched -ng README/release; upstream reNgine v2.2.0 notes mention bulk nuclei-pattern upload — fork divergence unverified | Not verified in fetched README (vuln scanning + POC import + plugins; nuclei-as-engine unverified) |
| Operational trust (signing/cosign/SLSA/digest) | checksums.txt SHA-256 mandatory; keyless cosign bundle over checksums; SLSA attestations per file; SBOMs covered by same signature; GHCR index digests recorded + daily drift watchdog; GHCR/git tags unsigned by decision #119 (digest pinning instead) | Release ships `checksums.txt` asset (observed); template signing for JS/code templates (observed in release notes); release-artifact cosign/SLSA **not verified** from fetched pages | Release ships checksums asset (observed); cosign/SLSA **not verified** | Release ships checksums asset (observed); Docker publishing via GoReleaser (release notes); cosign/SLSA **not verified** | Release ships `checksums.txt` (observed); install script served over http in README example; cosign/SLSA **not verified** | No release assets on v2.2.1 (source-only tag); signing **not verified** | Release ships `ScopeSentry_<ver>_checksums.txt` + amd64 zips (observed); cosign/SLSA **not verified** |
| Platform coverage | linux/darwin/windows x amd64/arm64 binaries + deb/rpm/apk/arch; Docker multi-arch | linux (386/amd64/arm/arm64), macOS, windows zips (11 assets) | linux/macOS/windows x 386/amd64/arm/arm64 zips + Docker | linux/macOS/windows x 386/amd64/arm/arm64 zips (12 assets) | linux/darwin amd64/arm64 tarballs (observed on v5.1.4); npm linux/macOS | Docker/server deployment (python/Django stack per repo layout) | linux/darwin/windows amd64 zips from release; server via Docker |
| Maintenance cadence | Monthly release train (human tagging) + weekly bench/watchdogs; recent releases patch-driven (budget parity tiers) | Frequent minors (v3.8-v3.11 within ~4 months of releases fetched) | Very frequent (v1.13.0 Dec 2 -> v1.13.1 Dec 7) | Regular minors (v2.14->v2.17 across 2026) | Active (v5.1.4 Nov 2026, "first published release of v5.1.3's changes") | Slower: last release Aug 2025 at access date; repo pushes continue | Regular minors (v1.9.4 Aug 2026; repo pushed Oct 2026) |

### 4.1 Per-competitor notes (what source settles, what it does not)

- **nuclei (v3.11.1, 2026-08-08).** "Modern, high-performance
  vulnerability scanner that leverages simple YAML-based templates"
  with zero-false-positive *design intent* (upstream claim, quoted as
  theirs). v3.11.0 made signed templates mandatory for the
  `javascript:` protocol; v3.10.0 shipped multiple template-security
  fixes. ANPU's relationship is consumption + normalization, with an
  honesty cap: nuclei/ZAP matches without captured evidence are
  capped at Medium/Medium (`docs/scanners.md` capability matrix).
- **httpx (v1.13.1, 2026-12-07).** A prober, not a vuln scanner:
  default-on probes (URL/title/status/TLS/CSP/lengths/server/websocket/
  response-time/body+header hash) vs opt-in (screenshot/ports/paths/
  vhost/favicon/JARM/ASN). ANPU comparison doc already concedes the
  standalone-prober niche (`docs/comparison.md` httpx section) and
  optionally wraps httpx for corroboration.
- **subfinder (v2.17.0, 2026-10-08).** "Built for doing one thing
  only - passive subdomain enumeration." Curated sources, several
  API-key-gated; `-recursive`/`-all` change the methodology. ANPU's
  native passive set is smaller (`docs/comparison.md` subfinder/amass
  section) and it optionally wraps subfinder feeding takeover checks.
- **Osmedeus (v5.1.4, 2026-11-21).** The closest philosophical
  neighbour and the sharpest contrast: a *general* orchestration
  engine (host/Docker/SSH runners, Redis queue, cloud provisioning,
  LLM agent steps) where the user authors the methodology in YAML.
  ANPU is the opposite bet: fixed opinionated pipeline, user authors
  only toggles/plugins. Osmedeus executes arbitrary workflow code by
  design (its own SECURITY warning) — ANPU's guarded-fetch plugin
  contract (`docs/plugins.md`) is a deliberate trust differentiator.
- **reNgine-ng (v2.2.1, 2025-08-31).** Detached fork of yogeshojha/
  rengine (upstream v2.2.0, 2024-09-07 — fetched only to establish
  lineage). The fork's own pitch: highly configurable Engines,
  correlation/organisation, continuous monitoring, database-backed,
  UI. Oldest release cadence of the set at access date.
- **ScopeSentry (v1.9.4, 2026-08-23).** Chinese-origin asset-mapping
  platform (FastAPI server + Go scanner + Vue UI), distributed nodes
  over MongoDB/Redis, plugin market. Broadest always-on monitoring
  surface of the set; heaviest install. Its README states AGPL-3.0
  plus commercial-use terms, while the GitHub API metadata returned
  `license: null` for the main repo — recorded as a metadata
  discrepancy, not adjudicated here.

### 4.2 Hypothesis tests

**H1 — "Do not compete on scanning primitives." SUPPORTED.**
ProjectDiscovery ships httpx patch releases five days apart and
nuclei minors with template-security rewrites; subfinder adds passive
sources continuously (two new sources in v2.17.0 alone). ANPU cannot
win source-count, probe-throughput, or template-count races as a
solo project, and its own docs already concede each niche
(`docs/comparison.md`). The defensible layer is everything PD
primitives deliberately do not do: cross-engine dedup with source
preservation, evidence-gated severity caps, deterministic explained
scoring, per-stage budget accounting, published misses, and a
verified release pipeline. Caveat: ANPU *does* maintain many native
packs (41 budgeted stages) — H1 should be read as "don't chase
primitive breadth/speed", not "write no natives"; the natives earn
their place when they feed the dedup/scoring layer or serve as
embedded fallbacks (Wave 2).

**H2 — "'Opinionated, supply-chain-transparent scan pipeline'
positioning." SUPPORTED FOR RELEASE ARTIFACTS, QUALIFIED FOR
CONTAINER/NUCLEI SUPPLY CHAIN.** Verified against `docs/trust.md`
and `release.yml` reality: GoReleaser -> attest every file in
checksums.txt (SLSA) -> keyless cosign over checksums.txt -> publish
-> download and re-verify checksum+bundle+attestation before the
workflow completes (`release.yml:37-125`). Installer behaviour
matches docs (mandatory SHA-256, cosign-gated custom base URL,
tamper matrices green by construction). Scorecard 6.2 is published
with its zeroes and named levers (branch protection = human). Daily
GHCR drift watchdog pins all four v0.5.11 index digests (the two
citable values at the head of this report). Qualifications:
(a) GHCR and git tags are unsigned *by decision* (#119) — integrity
rests on digest pinning + bundle/attestation, which is sound but
must be described exactly that way, never as "signed images";
(b) the Docker nuclei stage floats `@latest` (D9), so the
supply-chain-transparent claim currently stops at the ANPU binary
and does not cover the bundled nuclei in `:nuclei` images;
(c) `docs/trust.md` roadmap text (D13) understates the signed-release
state that already shipped. With those three scoped honestly, H2 is
ANPU's strongest differentiator against every competitor above,
none of whose fetched primary sources evidenced an equivalent
cosign+SLSA+re-verify loop (stated as "not verified", not "absent").

## 5. Ranked future plans

Authority order per brief: CHANGELOG direction, open issues
(API search 2026-12-08: #88, #115, #119 only), release-train
cadence, CI-integrity roadmap (Tier 2: extract watchdog logic to a
committed script; release.yml opens a baseline-update PR; Tier 3
signing deferred per #119), then Phase 3 gaps. Effort: S/M/L.
Nothing is ranked P1 without a file/issue pointer.

### P1 — Funnel (first impression / correctness of claims)

| # | Item | Evidence | Effort | Risk |
|---|---|---|---|---|
| P1-1 | Docs-drift fix bundle: D1 (mark AUDIT.md command findings superseded), D2 (cli command list, duplicate `--proxy`, DB path), D3 (README architecture list), D4 (comparison.md nuclei profile scope), D5 (reconcile scanners.md counts to pipeline budgets), D6 (CHANGELOG heading/order tidiness), D7/D8 (action pin + releases.md pin examples), D12 (version help text), D13 (trust roadmap line), D14 (releases.md target-matrix count) | Section 2.4 table, file:line each | S | Low: docs-only; scanners.md numbers must be re-derived from `pipeline_stages.go`, not hand-edited guesses |
| P1-2 | Make `action-ref-check` also fail/warn on stale action pins (docs ref older than latest tag) | D7; `ci.yml` job proves existence only | S | Low: warning-first to avoid breaking docs PRs during release week |
| P1-3 | Stamp bench artifacts: ANPU version/commit, fixture digest, host class, `--runs` count in the table footer; refresh committed table with a `--runs 5` median run at next release train | D10; `docs/benchmark.md:38,15-22`; `release-train.yml:74-77` copies without re-running | M | Medium: touching the gated table can fail `bench.yml`; refresh only via reviewed `--refresh-docs` diff per existing policy |

### P2 — Moat (trust + evidence differentiation)

| # | Item | Evidence | Effort | Risk |
|---|---|---|---|---|
| P2-1 | CI-integrity Tier 2a: extract GHCR watchdog logic from inline workflow `run:` blocks into a committed, tested script (workflow becomes a thin caller) | `ghcr-drift-watchdog.yml` inline resolve/report logic (~150 lines); baseline already externalised to `.github/ghcr-baseline.txt` (PR #122) | M | Medium: watchdog semantics (cannot-verify != drift, no issue on pre-report failure) must be preserved byte-for-byte; needs a dry-run/dispatch test |
| P2-2 | CI-integrity Tier 2b: `release.yml` opens a baseline-update PR (`.github/ghcr-baseline.txt` + `docs/releases.md` digest table) from the step-summary digests, human-merged | Watchdog header maintenance note ("Update once per release… dispatch once"); `docs/releases.md:319-378` quoting rule | M | Medium: PR automation + `pull-requests: write` scope; must never touch frozen v0.5.11 values, only propose next-release ones |
| P2-3 | Pin the Docker nuclei stage: exact nuclei version (ideally digest/checksum-verified) instead of `@latest`; record version in image labels | D9; `Dockerfile:24`; H2 qualification (b) | S-M | Medium: a pinned version can age out / break on Go toolchain bumps; pair with the watchdog's doctor-version grep already in `ci.yml` docker job |
| P2-4 | Implement the Section 3.4 head-to-head harness as a tester-run protocol (not CI), publish raw artifacts with misses per tool | `docs/comparison.md:48-53` claim standard; 3.5 limits | L | High if rushed: scope mismatch (nuclei-full vs ANPU-advanced) makes naive tables misleading; fixture access-log counting is new infrastructure |
| P2-5 | Parity coverage for the remaining 16 budgeted stages, incl. OriginIP via extending the subdomains DNS seam (httptest stub) | `docs/budget-coverage.md:51`; `CHANGELOG.md` 0.5.11 OriginIP note; #113 seam | M-L | Medium: DNS-stub seam touches shared resolution paths; double-charge class bugs are the failure mode (0.5.8-0.5.11 history) |

### P3 — Toward 1.0 (structure, not features)

| # | Item | Evidence | Effort | Risk |
|---|---|---|---|---|
| P3-1 | Human checklist: enable branch protection on `main` (PR + review + status checks), recruit/second reviewer | `docs/trust.md:105-119` human checklist; Scorecard Branch-Protection 0, Code-Review 0 (`:32-33`) | S (human) | Low technically; solo-maintainer process risk only |
| P3-2 | Fix release-train issue accumulation: one open train at a time (close/supersede prior unshipped train when opening the next) | Open issues #88 + #115 both "Release train v0.6.0"; `release-train.yml:54-65` only closes trains whose release shipped | S | Low: workflow edit; keep idempotency for same-month reruns |
| P3-3 | Fuzzer integration for parsers (the `Fuzzing 0` Scorecard row), starting with import/HAR/SARIF parsers | `docs/trust.md:47,131-132` roadmap | M | Medium: fuzz corpus handling for a security tool needs the same guarded-input discipline as plugins |

### P4 — Optional SBOM/signing (only on trigger)

| # | Item | Evidence | Effort | Risk |
|---|---|---|---|---|
| P4-1 | Tier-3 signing (git tag / image-tag signatures): implement ONLY if a #119 reopen trigger fires (consumer requires tag-ref verification; air-gapped offline bundles; compliance requires tag-object signatures) | Issue #119 decision + acceptance criteria (behind `exists != 'true'` gate, runbook, end-to-end verify) | M-L | High: key management is the stated reason for deferral; premature signing adds failure surface to every release |
| P4-2 | Standalone SBOM signing/attestation split from checksums bundle | Currently SBOMs are covered transitively by the checksums.txt cosign bundle (`docs/releases.md:253-258`, `.goreleaser.yaml:86-93`) — a separate SBOM signature adds value only for consumers who verify SBOMs without checksums.txt | M | Medium: duplicated provenance surfaces to keep consistent; no internal consumer today (HYPOTHESIS: external demand unverified) |

Explicitly *not* ranked: competing with Osmedeus/reNgine-ng/
ScopeSentry on hosted UI, distributed workers, or plugin marketplaces
(Phase 3 gaps, Section 4). The grounded evidence supports the CLI +
localhost-dashboard scope; reversing it would need user demand
evidence that does not exist in the open-issue queue (3 issues, all
release-process) at access date.

## 6. Appendix

### 6.1 Primary sources used (all accessed 2026-12-08)

Competitors (upstream GitHub repos / releases / raw READMEs only):

- nuclei README: https://raw.githubusercontent.com/projectdiscovery/nuclei/main/README.md
- nuclei latest release v3.11.1 (2026-08-08):
  https://github.com/projectdiscovery/nuclei/releases/tag/v3.11.1 and
  https://api.github.com/repos/projectdiscovery/nuclei/releases/latest
- httpx README: https://raw.githubusercontent.com/projectdiscovery/httpx/main/README.md
- httpx latest release v1.13.1 (2026-12-07):
  https://github.com/projectdiscovery/httpx/releases/tag/v1.13.1 and
  https://api.github.com/repos/projectdiscovery/httpx/releases/latest
- subfinder README: https://raw.githubusercontent.com/projectdiscovery/subfinder/main/README.md
- subfinder latest release v2.17.0 (2026-10-08):
  https://github.com/projectdiscovery/subfinder/releases/tag/v2.17.0 and
  https://api.github.com/repos/projectdiscovery/subfinder/releases/latest
- Osmedeus README: https://raw.githubusercontent.com/j3ssie/osmedeus/main/README.md
- Osmedeus latest release v5.1.4 (2026-11-21):
  https://api.github.com/repos/j3ssie/osmedeus/releases/latest
  (`https://github.com/Osmedeus/Osmedeus` returned 404; the upstream
  repo is `j3ssie/osmedeus`, confirmed by its own README links)
- reNgine-ng README/repo: https://github.com/Security-Tools-Alliance/rengine-ng
- reNgine-ng latest release v2.2.1 (2025-08-31):
  https://api.github.com/repos/Security-Tools-Alliance/rengine-ng/releases/latest
- Upstream reNgine (lineage only) latest release v2.2.0 (2024-09-07):
  https://api.github.com/repos/yogeshojha/rengine/releases/latest
- ScopeSentry README: https://raw.githubusercontent.com/Autumn-27/ScopeSentry/main/README.md
- ScopeSentry latest release v1.9.4 (2026-08-23):
  https://api.github.com/repos/Autumn-27/ScopeSentry/releases/latest
- ScopeSentry-Scan README (checked for nuclei claims; minimal):
  https://raw.githubusercontent.com/Autumn-27/ScopeSentry-Scan/main/README.md
- Repository discovery (identifying upstream owners only, no product
  claims taken from search listings):
  https://api.github.com/search/repositories?q=ScopeSentry and
  https://api.github.com/search/repositories?q=rengine-ng

ANPU's own primary sources (local repo at `983cec7` on
`docs/competitive-benchmark-research`, plus GitHub API):

- https://github.com/Marwanmorsy999/anpu/issues/119 (decision record,
  reopen triggers, frozen digests)
- https://github.com/Marwanmorsy999/anpu/issues/115 and /88
  (release-train snapshots)
- https://api.github.com/search/issues?q=repo%3AMarwanmorsy999%2Fanpu+is%3Aissue+is%3Aopen
  (open-issue census: 3 issues)

Web search was attempted and unavailable in this environment (HTTP
402 on all queries); no search-result snippet was used as evidence
for any competitor claim.

### 6.2 Commands and files inspected

Local: `README.md`, `CHANGELOG.md`, `docs/releases.md`,
`docs/benchmark.md`, `docs/budget-coverage.md`, `docs/comparison.md`,
`docs/AUDIT.md`, `docs/trust.md`, `docs/cli.md`, `docs/scanners.md`,
`docs/ci-cd.md`, `docs/plugins.md`, `.goreleaser.yaml`, `go.mod`,
`pkg/version/version.go`, `Dockerfile`, `install.sh`/`install.ps1`
(headers + guard logic), `cmd/anpu/{main,root,version,doctor}.go`
(command registrations via grep over `cmd/anpu`), `pipeline_stages.go`
Budget values, `.github/workflows/{ci,bench,release,release-train,codeql,scorecard,ghcr-drift-watchdog}.yml`,
`.github/ghcr-baseline.txt`, `.github/ISSUE_TEMPLATE/`,
`docs/screenshots/`, `docs/demo/` (existence/sizes),
`git log` for `docs/benchmark.md` history and release cadence,
`git tag` list. A `go run ./cmd/anpu --help` spot-check was attempted;
the local Go toolchain in this environment failed to resolve the
standard library from its cached toolchain and produced no help
output, so no claim above relies on it (command surface was verified
from source registrations instead).

### 6.3 Unverified hypotheses and claims that could NOT be verified

1. **HYPOTHESIS — Osmedeus nuclei integration.** Fetched README
   evidences generic bash/workflow orchestration and a
   `db list --search "nuclei"` example, not a built-in nuclei
   template engine. Any "Osmedeus runs nuclei templates natively"
   claim is unverified.
2. **HYPOTHESIS — reNgine-ng nuclei pattern support.** Upstream
   reNgine v2.2.0 release notes mention bulk nuclei-pattern upload;
   the -ng fork's fetched README/release do not confirm the feature
   survived the fork. Unverified for -ng specifically.
3. **HYPOTHESIS — ScopeSentry nuclei-as-engine.** Fetched README
   evidences vulnerability scanning, POC import, and a plugin system
   that can "add any tool"; it does not name nuclei. Unverified.
4. **NOT VERIFIED — competitor release signing.** For nuclei, httpx,
   subfinder, Osmedeus, reNgine-ng, and ScopeSentry, fetched release
   pages evidenced checksums assets (except reNgine-ng: no assets;
   Osmedeus: checksums.txt present) but no cosign/SLSA verification
   loop was confirmed or ruled out. Matrix cells say "not verified"
   deliberately; absence must not be quoted as a gap without checking
   each project's `.github/workflows/release*` or cosign/SLSA docs.
5. **NOT MEASURED — install-to-first-result times, scan wall times,
   request counts, detection quality for every competitor.** Section
   3.4 is a protocol, not results. PD release-asset counts and CD
   workflows were observed; performance was not run.
6. **HYPOTHESIS — demand for standalone SBOM signing (P4-2)** and
   for a hosted UI (Section 5 endnote): no evidence in fetched
   sources or the open-issue queue; ranked last/omitted accordingly.
7. **ScopeSentry licence metadata discrepancy** (README AGPL text vs
   API `license: null` on the main repo) recorded in 4.1, not resolved.

### 6.4 Frozen-release guardrails respected

v0.5.11 was not re-run, re-pushed, or edited in any way. Only the two
index digests at the head of this report are quoted for v0.5.11 tags;
no other digest from any release or incident is cited. The stale local
branch `ci/idempotent-docker-push` was not used or pushed; work is on
`docs/competitive-benchmark-research` from `origin/main`, and this
file is the only file changed.
