# Trust & supply-chain posture

ANPU's brand is honesty, and that applies to its own supply chain: this
page records what the [OpenSSF Scorecard](https://scorecard.dev/) says
about the repo, what is already hardened, and what is still pending.
Nothing here is aspirational -- a check is listed as passing only when it
is verifiable in this repo or in the workflow runs.

## Scorecard runs

- Workflow: [`.github/workflows/scorecard.yml`](../.github/workflows/scorecard.yml)
  -- weekly (Mondays 09:20 UTC), on pushes to `main`, and on branch
  protection changes.
- Results: repo **Security -- Code scanning**, downloadable SARIF per run
  (`scorecard-results-*` artifacts, 30-day retention), and the public
  REST record at `https://api.scorecard.dev/projects/github.com/Marwanmorsy999/anpu`
  (enabled by `publish_results: true`).
- After the first green run on `main`, add the badge to README next to
  the build badge:
  `[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/Marwanmorsy999/anpu/badge)](https://scorecard.dev/viewer/?uri=github.com/Marwanmorsy999/anpu)`
  (done -- see README).

## Current score: 7.9/10 (as of 2026-12-23T23:13:50Z, Scorecard v5.5.0, commit 5c0b7db)

Source: `https://api.scorecard.dev/projects/github.com/Marwanmorsy999/anpu`
(fetched 2026-12-23 UTC; latest result on the commit shown). Refresh
this table when the score moves. Scores we disagree with say so -- a
scoreboard you cannot argue with is marketing, not measurement.

| Check | Score | Notes |
| ----- | ----- | ----- |
| Overall | 7.9 | up from 6.2; remaining levers: branch protection (human), signed-release provenance detection, pinning coverage |
| Maintained | 10 | 30 commits and 8 issue activities in the last 90 days |
| Code-Review | 0 | 0/8 approved changesets -- structural for a solo dev; needs a second reviewer |
| Branch-Protection | 3 | PRs required on `main`, force pushes and deletion disabled; approvals, code-owner review, stale-review dismissal, last-push approval, admin enforcement and up-to-date requirement are still not enabled |
| Token-Permissions | 9 | least privilege at job level; two workflows lack a top-level `permissions:` block (`ghcr-baseline-check.yml`, `ghcr-drift-watchdog.yml`) |
| Pinned-Dependencies | 9 | all action, go-command and container dependencies pinned; Scorecard flags two `downloadThenRun` installs (`ci.yml`, `release.yml`) and one `pipCommand` (`ci.yml`) |
| Security-Policy | 10 | real links to the advisory flow |
| License | 9 | license file present; Scorecard warns it does not contain an FSF/OSI license text |
| SAST | 10 | CodeQL on all commits |
| Signed-Releases | 8 | 5 of last 5 releases signed; Scorecard reports "provenance not detected" even though `gh attestation verify` passes on the published artifacts (SLSA provenance is present but not auto-detected by Scorecard) |
| SBOM | informational | CycloneDX per archive |
| Binary-Artifacts | 10 | no binaries tracked |
| Dangerous-Workflow | 10 | no untrusted-code patterns |
| Dependency-Update-Tool | 10 | Dependabot gomod + actions |
| Packaging | 10 | release workflow detected |
| CI-Tests | 10 | 8/8 merged PRs checked by CI |
| Vulnerabilities | 8 | 2 advisories reported for project dependencies: GO-2026-5320 (goldmark, unreachable) and GO-2026-5932 (x/crypto/openpgp, init-only via opt-in OOB, waived in CI). `govulncheck ./...` in CI reports only GO-2026-5932 as reachable; the CI gate fails on any other affecting advisory. |
| Fuzzing | 10 | Go built-in fuzz targets in `internal/importx/fuzz_test.go` |
| CII-Best-Practices | 0 | no OpenSSF best-practices badge effort |
| Contributors | 0 | solo project -- structural |

## Advisory reconciliation (govulncheck v1.8.0, 2026-12-23)

| Advisory | Module | Found in | Fixed in | Reachable in anpu? | Why CI gate passes |
| -------- | ------ | -------- | -------- | ------------------ | ------------------ |
| GO-2026-5932 | golang.org/x/crypto/openpgp | v0.1.0-deprecated | N/A | Yes (init-only, via internal/oob/interactsh.go; opt-in OOB) | ID-scoped waiver in ci.yml; Fixed in N/A |
| GO-2026-5320 | github.com/yuin/goldmark | v1.7.13 | v1.7.17 | No (package imported, symbol not called) | govulncheck reports "not called" |

Source: `govulncheck -show verbose ./...` on 2026-12-23 with govulncheck
v1.8.0 and the pinned `go1.27.5` toolchain; module versions from `go.mod`.
The earlier GO-2026-6860 / GO-2026-6866 entries are gone: `golang.org/x/net`
is v0.64.0 in `go.mod`. The CI gate still waives only GO-2026-5932 and
fails on any other reachable advisory.

## Accepted exceptions (flagged by Scorecard, consciously kept)

The two `syft` installer pipes (`curl ... | sh`, version-pinned `v1.40.0`)
in `ci.yml` line 368 and `release.yml` line 36 (`downloadThenRun`), and
the `pip install --quiet pyyaml` validation command in `ci.yml` line 1198
(`pipCommand`). Hash-pinning a pipe is not meaningful; the installer and
Python dependency are pinned for reproducibility.

## Already hardened (verifiable in-repo)

| Hardening | Evidence |
| --------- | -------- |
| Least-privilege tokens | `permissions:` at top level or job level; writes scoped only to the jobs that need them (`release`, `docker`, and `ghcr-drift-watchdog` issues). Two workflows (`ghcr-baseline-check.yml`, `ghcr-drift-watchdog.yml`) set permissions only at job level, which Scorecard still flags. |
| Hash-pinned actions | every `uses:` pinned by commit SHA with `# tag` comments (Dependabot-kept); go-installs version-pinned; Docker bases digest-pinned |
| Weekly dependency PRs | `.github/dependabot.yml` (gomod + github-actions, Mondays) |
| Private vuln reporting | `SECURITY.md` -- Security -- Advisories flow with real links, 2-day ack target |
| Review routing | `.github/CODEOWNERS` (`@Marwanmorsy999`), PR template with security checklist |
| False-positive intake | `.github/ISSUE_TEMPLATE/false_positive.yml` |
| No tracked binaries | `.gitignore` covers `*.exe`, `/dist/`, reports/; verified via `git ls-files` |
| Coverage ratchet | `codecov.yml` (project `auto`, patch 80%) + CI floor gate |
| Signed releases + SBOM | cosign bundle + SLSA attestations + CycloneDX per archive on every `v*` tag (score lifts on first signed release) |
| SAST + dependency review | CodeQL `security-extended` on push/PR/weekly; dependency-review on PRs |

## Release artifacts (v0.5.8+)

Every `v*` release publishes these artifacts, and the release workflow
verifies the published checksum, cosign bundle, and SLSA attestation
before finishing:

- `checksums.txt` (SHA-256 for every archive/package) plus
  `checksums.txt.sigstore.json` (cosign keyless bundle over checksums.txt).
- Per-archive CycloneDX SBOMs (`*.sbom.cyclonedx.json`).
- SLSA build-provenance attestations (`gh attestation verify`).
- Stable, version-less archive aliases (`anpu_<os>_<arch>.tar.gz` /
  `.zip`) that are byte-identical to their versioned counterparts.
- Native packages: `.deb`, `.rpm`, `.apk`, `.pkg.tar.zst` (amd64/arm64).

Verification commands: [docs/install.md](install.md).

## Packaging drift guard

The `packaging-validate` CI job parses `manifests/winget/...yaml`,
`Formula/anpu.rb` and `flake.nix`, extracts each manifest's version, and
asserts all three equal `git describe --tags --abbrev=0`. CI fails on
drift, so a release cannot ship with stale store manifests.

## Human checklist (GitHub UI, cannot be set from files)

Branch protection for `main` (**Settings -- Branches -- Add rule**),
required for a maximal Branch-Protection score:

- [ ] Require a pull request before merging (required approvals -- 1)
- [ ] Dismiss stale pull request approvals when new commits are pushed
- [ ] Require review from Code Owners
- [ ] Require status checks to pass (select `build-test` and the CodeQL check)
- [ ] Require branches to be up to date before merging
- [ ] Do not allow bypassing the above settings (include administrators)
- [ ] Restrict who can push (no direct pushes); block force pushes and deletions

Also confirm: **Settings -- Code security --** Dependabot alerts + security
updates enabled (Dependabot PRs already configured in-repo).

## Roadmap (lifts what is left)

- **Branch protection (human, biggest lever)** -- checklist below;
  flips Branch-Protection 0 -- ~10 and helps Code-Review.
- **Signed-release provenance detection** -- already shipped: every
  `v*` release since v0.5.8 carries cosign + SLSA provenance and
  Signed-Releases scores 8 (5 of last 5 signed); the remaining lever
  is Scorecard detecting the provenance automatically.
- **Second reviewer (human, structural)** -- the only fix for
  Code-Review on a solo project.
- **Dependabot cadence** -- owns the Vulnerabilities tail; the
  `govulncheck` gate guarantees nothing reachable ships meanwhile.
- **CII badge / fuzzing (optional, future)** -- CII Best Practices
  effort and fuzzer integration; tracked, not claimed.