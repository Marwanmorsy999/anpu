# Changelog

## 0.6.0 — engine quality + reliability (2026-12)

- **EmailAuth DKIM lookup failures (PR #159)**: selector TXT lookups that fail with
  SERVFAIL/timeout/transport errors no longer emit the informational
  `emailauth-dkim-unconfirmed` finding. Unknown DKIM state is reported as
  a warning naming the failed selectors; NXDOMAIN/NODATA/empty answers
  still emit the absence finding unchanged.
- **Phase 0 safety net**: hermetic unit tests + fixtures (soft-404 shells, WAF block, Burp/ZAP/HAR/Nuclei samples) for DedupKey, scoring, diff/drift, import parsers, RiskGrade/CSV/MD, soft404 Jaccard, and wrapper host/parser helpers — `go test ./...` is no longer vacuous.
- **Phases 1–2 finding credibility + FP hardening**: corroboration contract (High needs baseline + control + second signal; single-technique capped + needs-review); XSS baseline/control/context, cmdi baseline-subtract + echo-guard (never Critical), smuggling/timing caps, Nuclei/ZAP evidence-unavailable caps, dedup `disputed-sources` path; shared `fpmatch` package, fixed soft404 core, root-shell + WAF vetoes across exposure engines, expanded CDN matching, archiveurls/originip dead-logic fixes.
- **Phase 3 ultra confirmations**: XSS second tag family → High confidence, cmdi second metachar family clears review, blind-timing delay scaling → High/High (smuggling deliberately uncapped); soft404 baselines probe random paths even for query-bearing targets.
- **Phase 4 wrapper honesty**: `anpu tools` reports all 84 tools with real states/prereqs/costs/hints; public-suffix host handling; ANSI-tolerant parsers with loud JSON-drift warnings; fail-open yield/API gates; `ANPU_TOOL_BUDGET_SEC` cumulative cap.
- **Phase 5 operator UX**: `scan --csv/--md`, `query --dir`, `history --target/--json`, `show --severity/--limit/--long` + phase timings, shared target normalization, documented diff/drift/watch identity models, dead terminal banner removed, worst-first HTML.
- **Phase 6 decomposition**: `scan.go` 1818 → ~740 lines (`runtime.go`, `client.go`, `reports.go`, `pipeline_stages.go`, `modules.go`, `targets.go`); checkpoints versioned (legacy/future files restart fresh with a warning). Pre/post binaries verified byte-identical findings on advanced + ultra fixture scans.
- **Confirmed-tier detection (since v0.5.11)**: reflected-XSS baseline/control/second-signal corroboration with an element/event/context classifier; open-redirect two-family corroboration; SSTI math-differential stage; CRLF header-injection stage; backup archive magic-proof confirmation; exposed-config corroborated secret patterns; placeholder value-awareness; shared corroboration primitives extracted to `internal/evidence`.
- **Reliability and failure surfacing (PR #158)**: external-tool failures (nonzero exit, signal, tool timeout, scan time-limit expiry, start failure; the warning distinguishes a tool's own timeout from the overall scan time limit) attach a stage warning with the failure kind plus a bounded stderr tail, including when usable stdout was still parsed; stage error paths keep partial findings and warnings but are never checkpointed as completed; DNSIntel distinguishes genuine NXDOMAIN/NODATA from unknown lookup failures (SERVFAIL/timeout/transport) and warns instead of emitting false missing-SPF/DMARC findings; ghost-sharded Active checkpoints mark the stage incomplete with the failed shard's endpoints and `--resume` retries only those shards while keeping successful shard results.
- **Budgets and intel**: hard per-stage `--budget` deadlines, metadata dial bound, bounded retries and session cache for historical external sources, complete third-party intel egress inventory in `docs/scanners.md`.
- **Testing, harness and CI**: head-to-head detection harness and numbers, import-parser fuzz targets, fixture-level budget parity for all 41 budgeted stages, adversarial fabrication-farm tests, GHCR baseline proposal and drift watchdog, release-train deduplication, action-pin check.
- **Toolchain and docs**: Go 1.27.5 (`toolchain go1.27.5`) for govulncheck stdlib advisories; Dockerfile base digest, README badge and install/development/release docs aligned; trust page refreshed from the 2026-12-24 Scorecard result on `6856d87` and a fresh govulncheck reconciliation.

## 0.5.11

- **Behavior fix — double-charging (#110, #112)**: swscope, soap,
  cachedeception, oauth, saml, faviconplus, debugpages, debugmethods (#110)
  and VHost (#112) were calling `ChargeBudget` both in their payload loop
  and inside their fetch closure, billing every probe twice and effectively
  running on half the declared budget. Removed the redundant loop-level
  `ChargeBudget` calls so each probe now charges exactly once inside its
  fetch closure; on exhaustion no HTTP is issued; detection coverage
  improves (full declared budget available).
- **Tier-3 fixture-level parity matrix (#112)**: nine new fixture tests
  (swscope, soap, cachedeception, oauth, saml, faviconplus, debugpages,
  debugmethods, graphqlfp); vhost/brokenlink fixtures extended to drive
  both charging paths. OriginIP remains uncovered — not fixture-driveable
  until an httptest DNS stub/injection seam is extended (DNS seam added
  for subdomains only).
- **DNS testability seam in subdomains (#113)**: stubable `dnsLookup`
  package var (test-only; no production behavior change).
- **docs/budget-coverage.md (#114)**: 41-stage cap/parity coverage map.
- **Merged remote-branch cleanup (#114)**: deleted seven fully-merged
  remote branches after verifying each is an ancestor of `origin/main`.

## 0.5.10

- **Tier-2 fixture-level budget parity (#105)**: parity tests for
  NoSQLExpand, Actuator, VHost, EncodePoly, APIConsole, CORSPlus.
- **Trust refresh (#106)**: Scorecard 6.2 + advisory reconciliation.
- **Hygiene (#107)**: release-train closure step, releases.md refresh.
- **License & pins (#108)**: Apache-2.0 metadata consistency, full
  actions SHA-pinning.
- **Behavior fix — double-charging (#102, #105)**: CORSPlus, EncodePoly,
  NoSQLExpand (and earlier LFIPack, exposedconfig, apiconsole, backupplus,
  graphqlfp, originip) were calling `ChargeBudget` both in their payload
  loop and inside their fetch closure, billing every probe twice and
  effectively running on half the declared budget. Removed the redundant
  loop charges so each stage receives its full declared budget; on
  exhaustion no HTTP request is issued.

## 0.5.9

- **Changelog ordering fix (#99)**: restored strict reverse-chronological order.
- **CT-log override (#100)**: subdomains CT-log base URL configurable via
  `ScanConfig.CTLogBaseURL` and `ANPU_CTLOG_BASE_URL` env (default
  `https://crt.sh`), validated as well-formed http(s) URL.
- **Fixture-level budget parity matrix (#102)**: parity tests for the
  top-8 cap stages (HiddenParams, BackupPlus, ForbiddenBypass,
  SSTIExpand, RedirectPack, BrokenLink, VerbTamper, LFIPack) asserting
  `httptest hits == Ledger.Count(stage)`.
- **Trust docs refresh (#101)**: `docs/trust.md` updated to v0.5.8 reality.
- **Behavior fix — LFIPack double-charging (#102)**: `internal/lfipack`
  was calling `ChargeBudget` both in its payload loop and inside its
  `get()` closure, billing every LFI probe twice and effectively running
  on half of its 20-request budget. Removed the redundant loop charge so
  LFIPack now receives its full 20-request budget; LFI probe detection
  coverage improves.

## 0.5.8

- **Request-budget central enforcement (#90)**: every HTTP-issuing scanner
  stage routes through the shared `anpuhttp.Ledger` with per-stage caps;
  ad-hoc `made`/`maxRequests` counters removed from all 41 scanners.
- **Bench double-charging fix (#91)**: removed redundant `ChargeBudget`/
  `Ledger.Record` calls in exposedconfig, apiconsole, backupplus,
  graphqlfp, originip that caused premature budget exhaustion (exposed-env
  MISS in the honesty bench); added budget parity tests.
- **Guarded-client consolidation + in-process tar.gz + update hardening
  (#92)**: subdomains, redirectpack and oauthpack now use the guarded
  `anpuhttp.Client`; `extractTarGz` no longer shells out to `tar`
  (path-traversal/symlink/device refusal); `downloadFile` gains a 10m
  timeout and 512 MB body cap.
- **Go benchmarks + fixture digest pinning + benchmark smoke CI (#93)**:
  six `Benchmark*` (sstiexpand, scoring, headers, reporting, diff, active);
  pinned `python:3.13-slim` digest; new `bench-go-smoke` job.
- **Packaging (#94)**: committed man pages (`man/anpu.1`), `docs/install.md`
  channel matrix, winget/homebrew/nix manifests, `GOVERNANCE.md`, and a
  `packaging-validate` CI job.
- **Adoption docs (#95)**: `docs/comparison.md` (honest vs subfinder/httpx/
  nuclei/subzy), README zero-setup demo using the bench fixture.

## 0.5.7 (retroactive)

Entry reconstructed from the v0.5.7 release notes and git history; it was
not recorded when the release shipped.

- **CI**: toolchain bumped to Go 1.27.4 (GO-2026-6859); Arch Linux
  partial-upgrade guard fixed.
- **Tools**: install recipes pinned to versions and fail closed on binary
  drift; gosec annotations added for the new tool-install code.
- **Takeover**: subdomain fetches routed through the shared guarded client.
- **SSTIExpand**: baseline subtraction made unconditional, mirroring sqli.
- **Update**: `fmt.Sprintf` PowerShell unzip replaced with in-process zip
  extraction; gosec annotations added for the update code.
- **Post-release**: installer matrix pinned to v0.5.6.

## 0.5.6

- **Security: `ANPU_BASE_URL` hardening (both installers)**. `install.sh`
  and `install.ps1` could be pointed at a hostile download source with
  `ANPU_BASE_URL`; that source also serves `checksums.txt`, so a fake
  archive with a matching checksum passed the SHA-256 check, the
  installer printed `OK`, noted that cosign was missing and installed
  the fake. Now:
  - a base URL that is not under `https://github.com/Marwanmorsy999/anpu/`
    prints a prominent warning explaining that the published checksums
    come from the same source and therefore do not prove authenticity;
  - without a usable cosign (>= 2.5.0) both installers **refuse** to
    install from a non-official base URL and exit non-zero without
    installing anything, unless `ANPU_ALLOW_CUSTOM_BASE_URL=1` is set
    (which means accepting a download that cannot be
    signature-verified);
  - with a usable cosign the release signature verification stays
    **mandatory**: a verification failure aborts the install.
  The default (official) download path is unchanged and prints no
  warning.
- **CI**: new `installer-base-url-guard` (Linux) and
  `installer-base-url-guard-windows` (Windows PowerShell 5.1 and pwsh)
  jobs assert the guard: a custom base URL without the allow variable
  exits non-zero and installs nothing, the same base URL with the allow
  variable prints the warning, and the default base URL is unchanged and
  prints no warning. The jobs that use `ANPU_BASE_URL` (the tamper tests
  and the download-failure tests) now set both variables.
- **Docs**: README, `docs/install.md` and `docs/releases.md` now state
  that the SHA-256 check catches corruption and modification in transit
  but does not prove authenticity, and point at cosign and
  `gh attestation verify` for that.

## 0.5.5

- **Windows installer**: `install.ps1` gains an `ANPU_BASE_URL` knob,
  mirroring the one `install.sh` has had since v0.4.x, so the Windows
  installer can be pointed at another download base (the CI tamper test
  serves tampered fixtures from a local HTTP server). SHA-256
  verification stays mandatory whatever the base URL is, and the
  signature check is unchanged.
- **CI**: new `installer-tamper-windows` job gives the Windows installer
  the same tamper coverage the POSIX installer has - a clean install as
  positive control, a tampered archive and a tampered `checksums.txt`,
  each of which must abort non-zero and install nothing - run under
  Windows PowerShell 5.1 and pwsh with `install.ps1` invoked via
  `-File`. Every tamper case prints the hash before and after the
  mutation and fails when they are equal, and a deliberately wrong
  control (pristine fixtures where an abort is expected) must be
  concluded as a failure by the harness, which proves the abort
  detection is not vacuous.
- **CI**: the Linux tamper job's `checksums.txt` mutation now captures
  the published hash before and after, asserts inside the script that
  the two differ, prints both, and additionally asserts that the
  mutated published hash no longer matches the archive.

## 0.5.4

- **Installer: no more silent download failures**: `install.sh` used to
  download with `wget -q`, so on a wget-only system a failed download
  exited 8 (HTTP) or 5 (TLS) with no message at all. Every download
  failure now prints the URL, the reason (`HTTP error` / `TLS error` /
  `network error`) and the exit code of the tool that was used, then
  exits non-zero. The installer also logs which tool it picked
  ("using curl to download releases" / "curl not found, using wget to
  download releases"), and curl and wget failures are worded and
  classified identically. A plain 404 is reported as an HTTP error even
  on BusyBox wget, whose "TLS certificate validation not implemented"
  note previously masked it as a TLS failure.
- **Local-network guard message fix**: the IP-target refusal
  ("resolves to a loopback/private/link-local address") now names the
  mechanism that actually works, `ANPU_ALLOW_LOCAL_NETWORK=1`, like the
  hostname refusal already did. There is no `--allow-local-network`
  flag and none is mentioned. The guard stays off by default, and a
  regression test now proves in a child process that the named
  environment variable really lifts the guard for both refusals.
- **Toolchain**: the build/CI toolchain moves from Go 1.27.2 to Go
  1.27.3, which fixes the reachable stdlib advisory GO-2026-6809
  (`crypto/x509`, "distrust compromised intermediate certificates").
  `govulncheck` again reports only the pre-existing, ID-scoped
  GO-2026-5932 waiver; no waiver was widened and no gate was disabled.
- **CI**: the installer matrix now covers ubuntu, debian, fedora,
  alpine with curl, alpine with BusyBox wget only, archlinux and
  kalilinux/kali-rolling, macos-latest, and windows-latest with
  `install.ps1` under both PowerShell 5.1 and pwsh (`-File`). New
  download-failure jobs assert that a bad version and an unreachable
  host name the URL and exit non-zero with curl and with curl hidden
  from PATH, each with a clean-install positive control in the same
  wget-only environment.

## 0.5.3

- **Local-network guard message fix**: the refusal message now names the
  mechanism that actually works, `ANPU_ALLOW_LOCAL_NETWORK=1`, instead of the
  nonexistent `--allow-local-network` flag. The guard itself is unchanged and
  stays off by default; a regression test asserts the message names the env
  var and that the override allows localhost/loopback.
- **Installer fix**: a missing `ANPU_INSTALL_DIR` is now created with
  `mkdir -p` (sudo fallback) instead of being misreported as "is not
  writable". The "does not exist" message is only produced when creation
  fails; an existing-but-unwritable directory still reports "is not
  writable". Covered by a new `installer-missing-dir` CI job.

## 0.5.2

- **Validation depth**: committed pre-scan ground truth for Juice Shop, DVWA,
  hardened, and TLS-broken fixtures (from fixture config, not from scan output),
  plus per-analyzer TP/FP/FN precision/recall across safe/advanced/ultra.
- **SSTI false-positive fix**: the `49` math-eval signal now subtracts static
  page chrome and long random hex tokens (CSRF/session nonces) before
  comparison, so a lucky `49` inside a token or DOCTYPE string no longer
  flips the verdict. Covered by a regression test; DVWA advanced/ultra
  re-scans confirm the FP is gone with no new FPs and byte-stable determinism.
- **Release plumbing**: `install.sh` / `install.ps1` gate cosign signature
  verification on `cosign >= v2.5.0` (sigstore bundle v0.3 needs it); older
  or missing cosign warns and skips, a real failure on new-enough cosign
  aborts. SHA-256 verification stays mandatory in every case.
  PowerShell 5.1 latest-release resolution made more robust (API-first, then
  redirect chain, then HTML).
- **CI**: added `action-ref-check` (docs action refs must resolve to real
  tags), Windows installer matrix (pwsh + powershell), installer uninstall
  check, and a cosign version matrix.

## 0.5.1

- **Validation depth**: ground-truth YAML, per-analyzer precision/recall, docker-compose targets, metrics script.
- **CI**: validation job green with 0 skipped.


## 0.5.0

- **Validation harness**: local fixture validation with guard-off-by-default assertion, true-positive checks, and deterministic score.
- **ZAP runtime validation**: scheduled workflow runs ultra with ZAP against the local fixture.
- **Lifecycle commands**: `anpu update` (checksum/cosign, atomic replace, `--check`) and installer `--uninstall`.
- **Docs/trust**: docs/validation.md, docs/install.md, install FAQ.


## 0.4.1

- **Nuclei version detection**: `anpu doctor` now reports the installed Nuclei version. Nuclei prints its version to stderr, so version detection reads combined output, strips ANSI, and selects the first line containing a semantic version. The version probe timeout returns to 5s.
- **One-command installers**: `install.sh` (POSIX sh) and `install.ps1` (Windows) resolve the latest release, verify SHA-256 checksums, optionally verify the cosign signature, and install with no prerequisites beyond the OS.
- **Stable asset names**: release archives are published under version-less names (`anpu_linux_amd64.tar.gz`, etc.) in addition to the versioned names, so `releases/latest/download/...` URLs stay stable.
- **Container images**: multi-arch images are published to `ghcr.io/marwanmorsy999/anpu` (`:latest`, `:<version>`, and the `:nuclei` variant).
- **Native packages**: `.deb`, `.rpm`, `.apk`, and Arch (`.pkg.tar.zst`) packages for amd64 and arm64.


## 0.4.0

- **Dependency and toolchain security fixes**: `golang.org/x/net` v0.58.0 → **v0.60.0** (fixes GO-2026-6599/6600/6610/6611/6612/6617) and the build toolchain pinned to **Go 1.27.2** (fixes the reachable `net/http`, `net/http/internal/http2`, `crypto/tls` and `mime/multipart` stdlib advisories). `govulncheck` now reports only the single pre-existing, ID-scoped `GO-2026-5932` waiver; no waiver was widened and no gate was disabled. The `go` directive stays `1.26.0`, so the module keeps its broad toolchain range while CI, the Dockerfile and the `toolchain` line all use 1.27.2.
- **Cross-OS portability**: CGO-free pure-Go SQLite builds verified for all five release targets (linux/darwin/windows × amd64/arm64); scan history and caches now live under `os.UserConfigDir()` with `--data-dir` and `ANPU_HOME` overrides; Windows virtual-terminal processing is enabled so ANSI colour renders correctly, falling back to plain ASCII on pipes, `NO_COLOR`, and `TERM=dumb`; report writers create their output directory themselves.
- **Version and environment commands**: `anpu --version` and `anpu version` now render byte-identical output (`anpu version X (commit Y, built Z)`) from a single formatter, GoReleaser injects version/commit/date, and the new `anpu doctor` reports Go build info, the resolved database path, Nuclei presence/version, and report-directory writability. Tests pin the two version forms together.
- **CI**: added a cross-platform portability matrix (ubuntu/macos/windows: gofmt, build, vet, test), a live verification job per OS (safe-profile scan against a loopback fixture proving HTML/JSON/SARIF output, history storage, `diff`, and the `--fail-on` exit gate), a markdown link check, and a `goreleaser check` + snapshot job that asserts the six archives, `checksums.txt` and the CycloneDX SBOMs. golangci-lint moved to v2.15.0 and gosec is rebuilt against a Go 1.27.2-compatible `x/tools` so security analysis no longer silently skips SSA.
- **Docker**: multi-stage image with a non-root user, CGO disabled and digest-pinned bases, plus an optional `anpu:nuclei` variant (`docker build --target anpu-nuclei`) so the `advanced`/`ultra` profiles get real Nuclei template coverage in-container; both variants are built and smoke-tested in CI.
- **Release signing and verification docs**: `docs/releases.md` now matches the pipeline exactly — SHA-256 checksums, keyless cosign signature bundle over `checksums.txt`, and GitHub build-provenance attestations — with corrected archive naming (Windows ships `.zip`, not `.tar.gz`) and a concrete first-release tagging and verification walkthrough.

## 0.3.1

- **Wrapper vectors go live (verified against owned targets)**: `openredirex` runs stdin URLs at `-c 10` with a `[FOUND]`-chain parser (Medium, redirectpack bar); `dotdotpwn` runs the http-module read-only confirm (`-f /etc/hosts`, depth 4, adversarial-gated) with a `VULNERABLE!` parser (High, lfipack bar) — `-k localhost` per upstream EXAMPLES, since the verdict is pattern-gated and `/etc/hosts` never contains `root:`. Both stages show `[ok]` with zero warnings on clean targets.
- **Jsluice native port (upstream archived, technique ported not wrapped)**: greedy quoted-string URL harvest with browser-style joinery (rooted, protocol-relative, asset-relative) plus a 14-pattern secret pack over already-fetched asset bodies (≤9 requests, dedup-aligned titles). Fixture-verified; bare relative refs must contain a path separator so minified-bundle fragments (`.split(`, `Math.trunc(`) never become endpoints — vondera.app diff holds at endpoints ±0.
- **Slowest-stage ledger**: top-5 slowest stages persisted into terminal (`Slowest:`), HTML, and JSON (`slowest_stages`) next to the phase ledger; wrapper verbose receipts now log yield-vs-time. Amass yield gate observed firing twice on rich native yield (121/118 hosts, 0s burned) — demotion deferred, the gate is working as designed.
- **CI hardening**: lint gate migrated to golangci-lint v2 (v1 binaries refuse go1.25+ targets; v7 action required), 21 lint + 82 gosec findings cleared (real fixes plus justified `// #nosec` on by-design sites), `x/text` bumped past GO-2026-5970, and GO-2026-5932 (x/crypto openpgp, fix N/A, init-only via opt-in OOB) carried as a documented, ID-scoped waiver that still fails on any other advisory.
- **Upgrade pass**: Go 1.26 toolchain pinned to go1.26.8 (`toolchain` directive — closes ~25 stdlib advisories found by govulncheck against the CI-installed 1.26.0), direct deps (`cobra` 1.10.2, `x/term` 0.46.0, `sqlite` 1.58.0) plus `x/net`/`miekg/dns` security floats, Actions refreshed to v7 majors (checkout/setup-go/upload-artifact; lint action v7 + linter v2.13.2), and Dependabot (gomod + actions, weekly) so pins stop rotting.

- **Wrapper correctness pass (verified live against owned targets)**: fixed wrong-flag specs (`shuffledns` gains `-mode bruteforce`, `dnsgen` takes a targets file, `hakrawler` runs `-d 2 -subs` over stdin, `cariddi` takes a positional target), wired four dormant binaries (`unfurl -u keys` with a new key-set parser, `csprecon -u -silent`, `metabigor cert`, `socialhunter` via a new `{urlsfile}` corpus template), and made `xsstrike` non-interactive (`--skip --skip-dom`). Parsers: takeover lines exclude help text (`potentially vulnerable`, `--hide_fails`), secret scans accept whole-document JSON arrays, empty tool output reports as quiet notes instead of errors, and stdin corpora lead with parameterized URLs.
- **Install recipes tell the truth**: corrected `gitleaks` (org move) and `gitjacker` (subpath) go paths, `ghauri`/`oralyzer` install from git (not on PyPI), script-only tools (`sstimap`, `graphqlmap`, `paramspider`, `corsy`, `linkfinder`, `openredirex`, dead `tplmap`/`nomore403`) and `jsluice` (unbuildable) point at manual clones, `semgrep`/`searchsploit` install for real (GitLab exploitdb home), and docker pulls verify via image inspect. Binary resolution now also checks the pipx user bin.
- **Interactive menu wizard**: after the level pick, the menu asks run mode (Standard/Ghost/Adversarial with explicit YES) and tool scope (all vs `--only` subset); `safe`/`advanced`/`ultra` shortcuts accept `--only/--enable/--disable`.
- **Report credibility fixes**: local-code findings (SAST/dependency/secret scans of operator-supplied code or APKs) are partitioned into an unscored appendix — they never enter target counts, diffs, history, or the risk score. Differential-only injection claims need corroboration (second probe or backend marker) or drop to Low/Medium-needs-review; single-technique SQLi boolean differentials no longer carry High. Same-site redirects (subdomains, `/_next/image` same-origin echoes) are not open redirects. External-tool run receipts are verbose-only instead of default Info findings.
- **Speed, intelligence, sequencing**: default `--parallel` is now 8 (audited snapshot-safe natives plus the wrapper pool overlap — wrappers only read finalized discovery data, smuggler stays sequential for timing). Runtime gates skip quietly with reasons instead of burning time: stack gates (`wpscan`/`droopescan`/`joomscan`/`cmseek` run only when the fingerprinted stack matches, fail-open on unknown), amass skips on rich native subdomain yield (timeout also cut 600s→180s), and parameter-less reflection tools skip when no parameterized URLs exist. Identical active differentials across sibling URLs merge into one finding. Classified parameter names test first. The pipeline now runs explicit phases (Foundation → Discovery → Targeted → Active) with headers, per-phase wall-time ledger in terminal and HTML, and deterministic in-order merging. External crawlers (gospider/hakrawler/cariddi/subjs) stay sequential: parallel unpaced crawls get WAF-throttled into empty results.

- **Wave 1 native engines (50, all built-in)**: passive recon pack (ArchiveURLs, CertSAN, EmailHarv, DNSAudit, EmailAuth, CSPRecon, SocialHijack, CommentMiner, BrokenLink, OriginIP — safe-profile eligible), exposure pack (ExposedGit detection-only, ExposedConfig, Actuator with headers-only heapdump, DebugPages, OAuthAnalyzer, SAMLMetadata, CSWSH with zero frames sent, PostMessage, JSSecrets with masked values, HiddenParams with dual baseline), technique pack (VerbTamper, CacheDeception, ForbiddenBypass, TakeoverPlus with 30 dnsReaper-family sigs, APIVersion, APIConsole, VHost), and vuln-expansion pack (GraphQLFP/Schema, JWTPlus decode-only, SSTIExpand 10 engines benign-math, NoSQLExpand differentials, H2Smuggle adversarial-gated safe-subset, RedirectPack no-follow, LFIPack marker+differential, CVEPack version-sigs + inert probe, CORSPlus credentialed matrix, AXFRPlus, BackupPlus 30 vendored suffixes, FaviconPlus, DebugMethods empty-body probes, EncodePoly canaries, DiffOracle repeat-stable, GFClassify offline). Every probe: explicit request budget, baseline-subtract, echo-guard, warn-and-skip.
- **Wave 2 wrappers (84 free binaries)**: one data-driven runner (`internal/integrations/generic.go`) with real read-only CLI vectors, timeout + 2MB caps, structured parsing (ffuf/gobuster/nikto/nmap/semgrep/trivy/osv/grype/wpscan/searchsploit), URL/host mining, and repro-carrying summary findings. Absent binaries warn-and-skip; adversarial tools (sqlmap, commix, git-dumper, …) need `--adversarial --confirm-authorized`; fuzzers need `ANPU_WORDLIST`, code tools `ANPU_CODE_DIR`. Toggles via `--only/--enable/--disable` and the `external:` YAML map; install recipes via `anpu tools install`.
- **Wave 3 feeds (keyless only)**: CISA KEV cache + scoring flag (`anpu feeds update`), FIRST EPSS opt-in (`ANPU_EPSS=1`), GitHub Advisory notes, URLhaus + ThreatFox reputation (`anpu feeds check`, surfaced as warnings), OSV Rust/RubyGems via Cargo.lock/Gemfile.lock harvest, vendored `wordlists/` subsets with opt-in refresh. PhishTank excluded (API needs a key).
- **Wave 4 workflow**: `anpu query` (finding filter), `anpu import` (Burp XML / ZAP JSON / HAR, import-only), notify fan-out (`watch --webhook/--discord/--telegram`), CSV/Markdown export (`show --format csv|md`), `--scope-file` allowlist hard-stop, per-tool budget ledger wired into the pipeline, and `anpu drift` baseline comparison with parser pins.
- **Operator-controlled safety (`--unsafe`)**: one master switch implying `--adversarial --confirm-authorized`, lifting safe-purity embedded filters, and running wrappers at fuller strength (sqlmap level/risk 2, nikto full-minus-DoS). Defaults, the authorization warning, and the hard exclusions (no brute-force, no exploit frameworks, no DoS, no destruction) are unchanged; single installs and `--auto-install` plans confirm before downloading (use `--yes` in scripts).
- **Next-wave natives (8, all built-in)**: Soap (WSDL/op harvest, no envelope POSTs), Nsecwalk (NSEC chain walk + NSEC3 detect, honors `ANPU_DNS_RESOLVER`), Wafdetect (canary block matrix + vendor ID), Oauthpack (redirect_uri confusion, Location never followed), Ppollute (merge-sink static analysis), Swscope (worker scope + foreign imports), Timeoracle (median-gated sleep differential), Jwtconfirm (alg:none acceptance differential, adversarial-gated). Every probe: explicit request budget, baseline + random control, echo-guard, warn-and-skip.
- **Schema-driven active rules + SBOM**: OpenAPI query examples are seeded into endpoint URLs (fixes bare-template gating for every schema rule) and vectors carry Schema/Required; three new Active rules (type-confusion, required-omission, content-confusion with garbage-type control). Deps emits CycloneDX 1.4 SBOMs into the output dir (also fixed: Deps now runs after Endpoints, so manifest harvest actually sees crawler URLs).
- **Codesecrets native**: offline tfstate/env/docker/k8s secret + misconfig review over `ANPU_CODE_DIR` (safe-eligible, 300 files, values masked); also wired as embedded fallback for the code-scope wrappers.
- **Parallel pipeline + resume**: `--parallel N` runs grep-audited snapshot-safe stages concurrently with in-order merging (proven identical output); `--checkpoint`/`--resume` persist per-stage results for interrupted scans.
- **Workflow depth**: `--risk-accept` YAML suppression with reason/expiry (expired entries re-arm), `--zap-ajax` for Docker ZAP runs, `drift --from-history` against stored scans.
- **smoke.ps1**: hermetic live verification (build → fixtures → 28 checks, exit code = failures) with zero test files — running code checking running code.

- **Release targets**: GoReleaser now produces native archives for Linux amd64/arm64, Windows amd64/arm64, and macOS amd64/arm64.
- **Release smoke test**: the release workflow downloads the published Linux amd64 archive and verifies `anpu --version` and `anpu --help` before the workflow completes.
- **CI self-test**: security scanning now runs only against a pinned local OWASP Juice Shop fixture and uploads generated reports as workflow artifacts instead of GitHub Code Scanning.
- **SARIF validation**: CI verifies SARIF 2.1.0 structure, ANPU tool identity, and non-empty results before archiving reports.
- **CI reliability**: workflow uses the Go version declared in `go.mod`, adds concurrency/timeout controls, and removes the floating Nuclei installation from the security workflow.
- **Build/supply-chain**: pure-Go SQLite via `modernc.org/sqlite`, reproducible Docker build settings, and automated vulnerability checking remain enabled.
- **Scanner engines**: added subdomain enumeration, port scanning, directory discovery, secret detection, CORS checks, and HTTP-method auditing with profile gating and accuracy safeguards.

## 0.3.0

- **Repo cleanup**: removed the entire vendored `third_party/` tree (~106 files of upstream cobra/pflag/yaml.v3/mousetrap sources and their replace directives). Dependencies now resolve normally from the Go module proxy, pinned by `go.sum`.
- **New engines (all built-in, zero external dependencies)**: subdomain enumeration via Certificate Transparency logs with optional DNS brute-forcing, a TCP connect port scanner for common service ports, sensitive-path content discovery with soft-404 baseline detection, JS/asset secrets hunting (AWS/GCP/GitHub/Slack keys, JWTs, private-key blocks), CORS origin-reflection auditing, and HTTP-method/XST verification.
- **Profile ladder**: `safe` is fully passive; `standard` adds the active-but-polite engines; `deep` enables DNS brute-force and the port scan. Every engine can be toggled individually via the `modules:` config section.
- **False-positive hardening for content discovery** (validated against live sites): dual soft-404 baselines with Jaccard similarity catch catch-all routers (SPAs, parked hosting); app-shell detection filters HTTP 200 copies of the site's own root page; WAF rejections (406) and intentional removals (410) are no longer reported as exposures.
- **Port-scan sanity probe**: when sanity-check ports 1/9 accept connections (transparent proxy answering for all ports), results are suppressed with a warning instead of reported.
- Added `anpu tools` doctor command listing built-in engines, optional integrations, and profile contents.
- Port-scan results now carry a CDN caveat when Cloudflare/CloudFront/Vercel/Fastly are fingerprinted, since scanned addresses may be the CDN edge rather than the origin.
- Sensitive-path findings distinguish readable exposure from 401/403 "present but protected" responses.
- New shared `DoWithHeaders` client method keeps custom probes (CORS/methods) behind the same SSRF guards as core requests.
- Added live-site integration test (`ANPU_LIVE_TESTS=1 go test -run TestLiveScanExample ./cmd/anpu`) that runs the full pipeline against example.com and validates the JSON report end-to-end.
- **Breaking Change**: Added a connectivity pre-check. Scans now immediately abort with a non-zero exit code if the target is completely unreachable (e.g., DNS failure, connection refused). Use `--skip-pre-check` to bypass this behavior.
- Switched the SQLite driver from `mattn/go-sqlite3` (cgo) to `modernc.org/sqlite` (pure Go). ANPU no longer requires a C compiler at build time and produces valid executables on all platforms out of the box; the old vendored `third_party/go-sqlite3` copy was removed.
- SARIF reports now serialize empty `rules`/`results` as `[]` instead of `null`, complying with the SARIF 2.1.0 schema.
- Fixed a bug where error messages were printed twice in the terminal.
- Added path to output filenames (`target-path-date.html`) to prevent collisions on same-host scans.
- Support config fallback for target URL when not passed via command line.
- Fixed `show --export` silencing output on successful writes.
- Upgraded `--verbose` output to show the true number of deduplicated findings each stage contributed.
- Clarified scoring documentation to explicitly mention Category Weight over Exposure.

## 0.2.1

- Clarified the status of OWASP ZAP integration (currently planned / interface defined) in documentation.
- Added comprehensive CI/CD documentation and example GitHub Actions workflow (`docs/ci-cd.md`).
- Added documentation for the transparent risk scoring algorithm (`docs/scoring.md`).
- Improved error messaging for local-network scanning attempts.
- Updated security policy with a vulnerability response timeline.

## 0.2.0

- Added `anpu diff <older> <newer>` for historical scan comparison.
- Added attack-surface diffing for endpoints and technologies, including technology version changes.
- Added finding added/removed/changed detection with risk-score deltas.
- Added `--fail-on none|low|medium|high|critical` for CI security gates.
- Reports and scan history are still written before a failed security gate returns non-zero.
- Added a compact risk grade to HTML reports.
- Centralized the release version as `pkg/version`.
- Updated README documentation and examples.
