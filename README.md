<p align="center">
  <img src="anpu-og.png" alt="ANPU Logo" width="180">
</p>

# ANPU

**Guard what you build.** *Authorized web security analysis and attack-surface intelligence CLI.*

[Install](#3-installation) · [Documentation](docs/cli.md) · [Releases](https://github.com/Marwanmorsy999/anpu/releases)

[![Build Status](https://img.shields.io/github/actions/workflow/status/Marwanmorsy999/anpu/ci.yml?branch=main&style=flat-square)](https://github.com/Marwanmorsy999/anpu/actions) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Marwanmorsy999/anpu/badge)](https://scorecard.dev/viewer/?uri=github.com/Marwanmorsy999/anpu) [![Coverage](https://codecov.io/github.com/Marwanmorsy999/anpu/graph/badge.svg)](https://codecov.io/github.com/Marwanmorsy999/anpu) [![Go Version](https://img.shields.io/badge/Go-1.27.5+00ADD8?style=flat-square&logo=go)](https://go.dev/) [![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](https://github.com/Marwanmorsy999/anpu/blob/main/LICENSE) [![SARIF](https://img.shields.io/badge/SARIF-Supported-success?style=flat-square)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html) [![Docker](https://img.shields.io/badge/Docker-Supported-2496ED?style=flat-square&logo=Docker)](https://docs.docker.com/)

## Install

Linux/macOS:
```sh
curl -fsSL https://raw.githubusercontent.com/Marwanmorsy999/anpu/main/install.sh | sh
```

Windows:
```powershell
irm https://raw.githubusercontent.com/Marwanmorsy999/anpu/main/install.ps1 | iex
```

Docker:
```sh
docker run --rm ghcr.io/marwanmorsy999/anpu scan https://example.com
```

<details>
<summary>Other methods</summary>

Packages, Docker nuclei variant, manual download with checksum (required)
and cosign verification (needs cosign >= v2.5.0), and build from source:
see [docs/releases.md](docs/releases.md).

</details>

### What the installer verifies

The installers check the archive against the release's published SHA-256
checksum. That catches corruption and modification **in transit** - it
does not prove authenticity: the published `checksums.txt` comes from the
same place as the archive, so a hostile source can serve a fake archive
with a matching checksum. For authenticity use cosign or
`gh attestation verify` - see
[docs/install.md](docs/install.md#what-the-installer-verifies) for the
exact commands.

## Why ANPU

- **Evidence-backed findings only.** No finding without observed evidence — unverifiable checks render as "unavailable", and [miss rates are published](docs/benchmark.md), not buried.
- **One row per issue, whatever the engine.** Native analyzers, Nuclei, and ZAP deduplicate into a single finding with every source preserved, plus a Nuclei-overlap report.
- **Deterministic scoring with explanations.** A 0–10 score and grade every run, with the math shown per finding; only confirmed findings move the grade.

ANPU complements Nuclei and ZAP — it does not replace them:

| Capability | Raw Nuclei | Raw ZAP | ANPU |
|---|---|---|---|
| Finding evidence | Template match output | Alert with request/response | Observed evidence required; unverifiable checks marked, never fabricated |
| Multi-engine overlap | Single engine | Single engine | Dedupes native + Nuclei + ZAP into one row, sources preserved (`nuclei_correlation` overlap report) |
| Risk grade | Per-template severity | Per-alert risk level | Deterministic 0–10 score + grade with per-finding explanation; only confirmed findings drive the grade |
| Miss reporting | No output on no-match | No alert on no-match | Publishes detection *and* miss rates ([honesty benchmark](docs/benchmark.md)) |
| Local-first run | Needs templates download | Needs daemon or Docker | Zero-dependency `safe` profile; optional tools degrade gracefully with a warning |

`advanced`/`ultra` profiles run Nuclei/ZAP when installed and correlate their results — the table above is why the combination beats any single engine.

### Quick links

- [Release & Installation Guide](docs/releases.md)
- [CLI Reference](docs/cli.md)
- [Configuration Reference](docs/configuration.md)
- [Scanner and Engine Reference](docs/scanners.md)
- [Development and Testing](docs/development.md)
- [Risk Scoring Deep Dive](docs/scoring.md)
- [Honesty Benchmark](docs/benchmark.md)
- [Trust & Supply Chain](docs/trust.md)
- [CI/CD Integration](docs/ci-cd.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

```text
$ anpu scan https://example.com --profile advanced --only headers,archiveurls,dirs,active

                        #####+ ###+   ##+######+ ##+   ##+
                       ##+--##+####+  ##|##+--##+##|   ##|
                       #######|##+##+ ##|######++##|   ##|
                       ##+--##|##|+##+##|##+---+ ##|   ##|
                       ##|  ##|##| +####|##|     +######++
                       +-+  +-++-+  +---++-+      +-----+
              G U A R D I A N  │  Web Security Intelligence Engine

                        Target: https://example.com/

── Phase 1 · Foundation — passive intel
[!!] ArchiveURLs      +1
[!!] Headers          +7
[--] Recon            not selected (--only headers,archiveurls,dirs,active)
   ···
── Phase 4 · Active — differentials and confirmations
[!!] Active           +8
   ···

  GRADE D  (7.9/10)  CRITICAL 0  HIGH 5  MEDIUM 4  LOW 3  Info 5
  Top: /.env returned HTTP 200 [HIGH 6.5]
  Report: ./reports/example.com-2026-09-11-103208.html
  Phases: foundation 0s/2  ·  discovery 0s/1  ·  active 33s/1
  Slowest: Active 33.4s  ·  Dirs 0.0s  ·  ArchiveURLs 0.0s  ·  Headers 0.0s
```

Trimmed (`···`) from a real run: skipped stages print their reason, findings bump stage counters (`+N`), and the panel shows grade, top finding, report path, and phase timing.

## 1. What ANPU is

ANPU is a local-first security analysis CLI. It combines its own passive and low-impact analyzers with optional external scanners, normalizes their results into one evidence-backed finding model, deduplicates overlapping findings, scores them deterministically, and produces machine-readable and human-readable reports.

ANPU is **not** a from-scratch replacement for every security scanner. Its value is the orchestration and intelligence layer that turns multiple security signals into one understandable assessment.

Scope notes: the scan grade is driven only by target findings — local-code results (`ANPU_CODE_DIR`/`ANPU_APK`) render as an unscored appendix and never move the grade. Permanently out of scope by policy: brute-forcers, exploit frameworks, DoS tunings, keyed APIs, and REPL-driven consoles; file-read/dump tools that need operator-owned inputs stay adversarial-gated natives-or-wrappers instead.

Data egress: passive intel stages query public third-party sources (certificate-transparency logs, web archives, RDAP/BGP databases, threat feeds, package-vulnerability indexes) with the target hostname, resolved IP, or — for reputation checks — the full target URL. The exact per-source inventory (endpoint, data sent, when it fires) is in [docs/scanners.md](docs/scanners.md) ("Third-party intel egress"); `anpu doctor` prints a short summary.

## 2. What it does

- **Recon**: DNS resolution, robots.txt/sitemap.xml parsing, redirect-chain observation, and source-map exposure detection.
- **HTTP / security headers**: one posture finding with a per-header checklist (CSP, framing, HSTS, XCTO, COOP/COEP/CORP, Referrer/Permissions-Policy) instead of a row per header, plus present-but-weak quality rows and Server/X-Powered-By disclosure.
- **Cookies**: Secure, HttpOnly, SameSite, with context-aware severity.
- **TLS**: certificate validity, expiration, hostname match, protocol version, and HTTP→HTTPS redirect behavior.
- **Technology fingerprinting**: web servers, frameworks, CMSs, CDNs, JS libraries — using observed signals without inventing versions. Body-text mentions (e.g. "WooCommerce" in comparison copy) report as mentions, not detections.
- **Endpoint discovery**: links, forms, and JavaScript references, normalized and categorized. Same-site redirects (apex → www) auto-expand scope so discovery never starves.
- **Subdomains / ports / paths**: profile-gated discovery engines with safety and false-positive safeguards. Backup-file search is request-budgeted.
- **Secret detection**: scans discovered content for supported credential/token patterns without treating target-controlled data as executable.
- **CORS / HTTP methods**: targeted configuration and method checks behind the same SSRF protections as core requests.
- **Nuclei integration**: optional execution of a real Nuclei binary, with profile-aware template scope and graceful degradation when Nuclei is unavailable.
- **Deduplication**: merges overlapping findings (same root cause across stages becomes one row) while preserving source evidence.
- **Transparent scoring**: deterministic per-finding and aggregate scoring with explanations stored in results. Only confirmed findings drive the grade; unconfirmed differentials add a small posture penalty.
- **Verification**: `anpu verify --finding <id>` replays a finding's probes with fresh controls (CONFIRMED / REJECTED / INCONCLUSIVE).

### Engine honesty (short version)

| Signal | Proves | Without it |
|---|---|---|
| Boolean differential + random control + stable baseline | SQLi class issue (High) | Low + unconfirmed label |
| Backend error marker (MongoError, BSON, …) | NoSQL backend reach (Medium) | Low + unconfirmed label |
| Benign math evaluated server-side | SSTI (Critical) | No finding at all |
| Marker file contents (`root:x:0:0`) | Path traversal (High) | No finding at all |
| Clean re-request still poisoned | Cache poisoning (High) | Medium candidate at most |
| OOB callback with probe nonce | Blind SSRF / XXE / Log4Shell (Critical) | Reflection-only, capped |

Full matrix: [Scanner and Engine Reference](docs/scanners.md#engine-capability-matrix-what-each-check-can-and-cannot-prove).

## 3. Installation

### Quick install (one-liner)

Linux / macOS:

```sh
curl -sSL https://raw.githubusercontent.com/Marwanmorsy999/anpu/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Marwanmorsy999/anpu/main/install.ps1 | iex
```

Both resolve the latest release and verify the SHA-256 checksum. See **[docs/releases.md](docs/releases.md)** for version pins, verification details, and Docker.

### Pre-built binaries

The Releases page contains published release artifacts. The `main` branch may be ahead of the latest published release; check the release notes when choosing a version for production use.

Published native archives target Linux, Windows, and macOS on amd64 and arm64 where supported by the release matrix.

See **[docs/releases.md](docs/releases.md)** for release verification, checksums, Docker installation, source builds, first-scan examples, and the maintainer release checklist.

### Build from source

```sh
git clone https://github.com/Marwanmorsy999/anpu
cd anpu
go build -o anpu ./cmd/anpu
./anpu --help
```

Dependencies are defined in `go.mod` and pinned through `go.sum`. A first build normally needs access to the configured Go module proxy (or an already-populated local module cache). Subsequent builds can reuse the cached modules.

### Docker

The image uses pure-Go SQLite, so no C compiler is required inside the build stage.

```sh
docker build -t anpu .
docker run --rm -v "$(pwd)/reports:/reports" anpu scan https://example.com --output /reports
```

The default `anpu` image is nuclei-free (the Nuclei stage uses its embedded
fallback). For full Nuclei template coverage on `advanced`/`ultra`
(`standard`/`deep`) profiles, build the `anpu:nuclei` variant:

```sh
docker build --target anpu-nuclei -t anpu:nuclei .
docker run --rm -v "$(pwd)/reports:/reports" anpu:nuclei scan https://example.com --profile advanced --output /reports
```

## 4. Quick start

### Zero-setup demo (bench fixture)

```sh
docker compose -f tests/bench/docker-compose.yml up -d
./anpu bench --target http://127.0.0.1:8901
./anpu scan http://127.0.0.1:8901 --profile advanced
docker compose -f tests/bench/docker-compose.yml down
```

The fixture is a deliberately vulnerable local app; see
[docs/benchmark.md](docs/benchmark.md) and [tests/bench](tests/bench).

```sh
# Safe (default) profile
./anpu scan https://example.com

# Advanced profile with machine-readable output
./anpu scan https://example.com --profile advanced --json --sarif

# View past scans
./anpu history

# Re-view a specific scan
./anpu show scan-1234567890-1

# Compare two historical scans
./anpu diff scan-old scan-new

# Version (--version and the version subcommand print the same line)
./anpu --version
./anpu version

# Environment check: build info, DB path, Nuclei, report dir
./anpu doctor
```

`safe` is the default and is designed for passive/low-impact analysis (API/AuthZ anonymous probing as designed). `advanced` and `ultra` enable more active checks (aliases: `standard`→`advanced`, `deep`→`ultra`). Only use ANPU against systems you own or are explicitly authorized to test.

## 5. Architecture

```text
cmd/anpu/              CLI entry point (24 commands: scan, safe, advanced, ultra, search, history, show, diff, verify, watch, tools, query, import, feeds, wordlists, drift, bench, serve, plugin, version, doctor, update, completion, help)
```

The scan pipeline has 113 packages under `internal/`: 91 stage packages wired in `cmd/anpu/pipeline_stages.go` (101 literal stages, plus appended wrapper stages) and 22 support packages. Stages run phase by phase — Foundation → Discovery → Targeted → Active — so every stage's inputs exist before its consumers run:

- **Passive recon & intel + HTTP/TLS & header posture** — the `safe`-profile foundation: DNS/IP/registry/BGP/certificate/archive/email-auth intel, favicon/DoH/bucket probes, plus headers/cookies, TLS, technology fingerprinting, SRI, and passive header/JWT/H2 checks.
- **Discovery & enumeration** — endpoint crawling and parameter classification, subdomain/zone enumeration and takeover checks, sensitive-path (`dirs`), vhost, and port discovery; these stages populate the attack surface the targeted stages consume.
- **API, auth & browser surface** — schema discovery (OpenAPI/GraphQL), AuthZ comparison and IDOR/BOLA, OAuth/SAML/SOAP surface, GraphQL fingerprinting/introspection, CORS/methods/CSRF, and WebSocket/postMessage/service-worker checks.
- **Exposure & misconfiguration probes** — bounded read-only probes: backup files, exposed `.git`/config, Actuator/debug surfaces, favicon sweep, WAF detection, and CVE version signatures.
- **Active injection & differentials** — the `active` engine (run last among built-ins) plus SSTI/NoSQL/LFI/redirect packs, cache-deception and forbidden-bypass matrices, and smuggling/timing oracles; each differential is baseline-subtracted and capped unless corroborated.
- **Secrets, dependencies & local code** — token/secret pattern packs over fetched assets and JS, dependency advisories (OSV), and `codesecrets`, whose local-code findings render as an unscored appendix and never move the grade.
- **External integrations** — `internal/integrations` runs the named Httpx/Katana/Subfinder/DNSx/Naabu/Dalfox/Nuclei/ZAP/MobSF stages and appends the Wave-2 wrapper stages for its 81 staged wrapper tools (84 registered; 3 have no Wave-2 stage) (free binaries when installed, embedded native fallbacks otherwise, warn-and-skip when absent); all results normalize into the same finding model and deduplicate.
- **Support layers (22 packages, never stages)** — `internal/scanner` (scanner interface, orchestrator, phases, shared budget ledger), `internal/http` (shared client, SSRF/redirect guards, per-tool request-budget ledger, rate limiting, proxy/ghost transport), `internal/scope` (allowlist hard stop), `internal/fpmatch`/`adaptive`/`route` (false-positive matching, surface gating, endpoint sampling), `internal/findings` + `scoring` + `reporting` (deduplication, transparent scoring where only grade-confirmed findings drive the numerator, HTML/JSON/SARIF/CSV/Markdown/JUnit exports), plus `storage`/`config` and the `bench`/`importx`/`diff`/`drift`/`feeds`/`notify`/`schedule`/`auth`/`crawler` workflow backends.

**Profile gating:** `safe` (default) runs only the passive foundation set above. `advanced` (`standard` alias) adds the targeted probes, active differentials, secrets/deps, and most integrations. `ultra` (`deep` alias) adds `portscan`, ZAP, Naabu, and the ultra-only wrappers. Hazardous probes additionally require `--adversarial --confirm-authorized` on authorized targets. Per-package category, profiles, default on/off, evidence tier (confirmed vs capped), wiring, and stage budget for all 113 packages: see the **[module matrix](docs/modules.md)**.

**Design principle:** `internal/scanner` defines the scanner boundary and pipeline orchestration. Concrete analyzer packages are wired together in `cmd/anpu/pipeline_stages.go` (toggles in `cmd/anpu/modules.go` and `pkg/models`); the orchestrator works with scanner interfaces rather than hard-coding analyzer internals.

## 6. Scan profiles

| Profile | Passive analysis | Active engines | Nuclei | Purpose |
|---|:---:|:---:|:---:|---|
| `safe` (default) | ✅ | Limited (API/AuthZ anonymous probing as designed) | ❌ by default | Low-impact baseline |
| `advanced` (`standard` alias) | ✅ | ✅ corroborated differentials (High needs baseline + control + second signal) | ✅ when available | Broader security assessment |
| `ultra` (`deep` alias) | ✅ | ✅ advanced + exclusive confirmations (XSS second tag family → High confidence; cmdi second metachar family clears review; blind-timing delay scaling → High/High) + wider discovery (ports; ZAP via Docker zap-full-scan or local zap.sh/zap.bat on ultra; extra wrappers) | ✅ when available | Deepest high-signal assessment |
| `adversarial` (`--adversarial --confirm-authorized` on authorized ultra) | ✅ | ✅ hazardous stateful (header/body/WS, JWT/mass-assign/race/smuggling/proto-pollute, sqli boolean differential + bundle, alias flood) | ✅ when available | Max + volume → Grade F 9.0, Benign/LowImpact only, no data destruction |
| `ghost` (`--ghost --proxy-pool pool.txt --oob-host <private> --rate-limit 2` with ultra + adversarial) | ✅ | ✅ low-visibility for contracted tests (Chrome 131 JA3, Pareto jitter, no-anpu canary, proxy rotation, 40-UA pool) | ✅ when available | Max power + volume → Grade F 9.0, authorized targets only |

Module toggles in `anpu.yaml` can further enable or disable individual engines. `--no-nuclei` and `--no-zap` override integration settings for the current run.

See [docs/configuration.md](docs/configuration.md) for profile/module precedence and the complete YAML shape.

## 7. Scan comparison and CI gates

```sh
# Human-readable comparison
./anpu diff scan-old scan-new

# Machine-readable comparison
./anpu diff scan-old scan-new --json --output ./reports/diff.json

# Fail CI when a scan contains high or critical findings
./anpu scan https://example.com --profile advanced --sarif --fail-on high
```

`--fail-on` exits non-zero after reports and scan history have been written. Supported thresholds are `low`, `medium`, `high`, and `critical`; the default is `none`.

See [docs/ci-cd.md](docs/ci-cd.md) for a complete GitHub Actions example and [docs/cli.md](docs/cli.md) for all command and flag details.

### GitHub Action

```yaml
- uses: Marwanmorsy999/anpu/action@v0.5.11
  with:
    target: https://staging.example.com
    profile: advanced
    fail-on: high
```

Grade, risk score, and report paths come back as step outputs; a PR comment with the top findings is one `comment: "true"` away. Full inputs in [`action/README.md`](action/README.md).

## 8. Output formats

ANPU can write:

- **HTML** for people and security review.
- **JSON** for automation and downstream processing.
- **SARIF 2.1.0** for SARIF-compatible security tooling.

Reports include observed evidence and score explanations. ANPU does not manufacture evidence when a check could not be verified.

### Sample HTML report

![ANPU HTML report: risk grade, severity summary, attack surface, and findings](docs/screenshots/report-hero.png)

![Full ANPU HTML report, findings detail](docs/screenshots/report-full.png)

Screenshots show a demo scan against a local fixture (`safe` intel plus planted XSS / open-redirect / exposed-file signals), rendered with headless Chromium at 1440px.

### Terminal recording

A real `advanced` scan against the benchmark fixture (grade E, planted signals detected), recorded with asciinema — idle gaps compressed, every byte of output authentic:

- [`docs/demo/scan.cast`](docs/demo/scan.cast) — play with `asciinema play docs/demo/scan.cast`
- [`docs/demo/record.sh`](docs/demo/record.sh) — the exact container recipe to reproduce the recording

## 9. Integrations

### Nuclei

Nuclei is optional. If a `nuclei` executable is available on `PATH`, ANPU can invoke it using a profile-scoped template set and normalize its JSONL results into ANPU findings. If Nuclei is unavailable, ANPU warns and continues with its built-in analysis.

### OWASP ZAP

ZAP is implemented and runs on the `ultra` profile. Two modes: Docker
(`docker run ghcr.io/zaproxy/zaproxy zap-full-scan.py`, active) or a local
`zap.sh`/`zap.bat`/`zaproxy` binary. ZAP is an active DAST scanner, so the
authorization warning applies and the local-network guard is enforced — only
scan targets you own or are explicitly authorized to test. When ZAP is
unavailable, ANPU uses an embedded passive fallback (clickjacking, robots,
mixed content, error pages). Check `anpu tools` for status.

## 10. Development

```sh
gofmt -l $(find . -name '*.go')
go build ./...
go vet ./...
go test -v -race ./...
docker build -t anpu .
```

For the complete contributor workflow, scanner extension guidance, and CI/security integration checks, see [docs/development.md](docs/development.md). For release automation, see [docs/releases.md](docs/releases.md) and `.github/workflows/release.yml`.

## 11. Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md) and read [SECURITY.md](SECURITY.md) first.

Good starter work is tracked with the [`good first issue`](https://github.com/Marwanmorsy999/anpu/labels/good%20first%20issue) label.

## 12. Responsible use

ANPU performs network requests and, depending on the profile, may perform active discovery. **Only scan targets you own or are explicitly authorized to test.** Built-in guardrails reduce accidental harm but do not establish authorization.

## 13. Zero-dependency first scan

The default `safe` profile needs no external tools. Nuclei, ZAP, and the ~80 wrapper binaries are optional and degrade gracefully with a warning:

```sh
anpu tools              # show built-in engines vs optional binaries
anpu scan https://example.com   # safe profile, zero external dependencies
```

Install recipes for optional tools: `anpu tools install --help`.

## 14. Known limitations / Roadmap

Recent engine-quality work (see CHANGELOG "0.6.0 — engine quality + reliability"): hermetic test safety net; corroboration contract for active findings; shared FP matching (soft-404/WAF/CDN/app-shell); ultra-only confirmations; honest `anpu tools` doctor + wrapper budgets; CSV/MD exports and history/show/query filtering; decomposed CLI with versioned checkpoints.

- **Module import path:** `go.mod` declares `github.com/Marwanmorsy999/anpu`, matching the repository URL. Fresh `git clone https://github.com/Marwanmorsy999/anpu` + `go build ./...` works with zero replace directives.
- **External tools:** many wrappers require manual setup or `--adversarial --confirm-authorized`. See `anpu tools` and `docs/scanners.md` for the minimal set per profile.
- **Web frontend:** the companion site is demo-data only; the CLI remains fully local.
- **Wordlists/rules:** vendored subsets only; refresh policy is opt-in (see `docs/scanners.md`).

## License

Apache-2.0 — see [LICENSE](LICENSE).
## FAQ

- **SmartScreen / Gatekeeper:** manually downloaded `.exe` files can trigger SmartScreen on Windows (and Gatekeeper on macOS). The `irm ... | iex` and `curl ... | sh` installers above usually avoid it because they install a signed release binary into a normal bin directory.
