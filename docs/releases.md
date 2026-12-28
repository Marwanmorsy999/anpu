# Releases and installation

This guide covers the supported ways to obtain ANPU, verify a release, build from source, and prepare a GitHub release.

## 1. Choose an installation method

### Quick install (recommended)

Linux / macOS:

```sh
curl -sSL https://raw.githubusercontent.com/Marwanmorsy999/anpu/main/install.sh | sh
```

Windows (PowerShell):

```powershell
irm https://raw.githubusercontent.com/Marwanmorsy999/anpu/main/install.ps1 | iex
```

Both scripts resolve the latest release, verify the SHA-256 checksum
against `checksums.txt`, verify the cosign signature over
`checksums.txt` when `cosign` is installed, and install the binary.
Useful overrides:

```sh
ANPU_VERSION=v0.5.11 install.sh            # pin a version
ANPU_INSTALL_DIR=$HOME/.local/bin install.sh  # unprivileged install
```

```powershell
$env:ANPU_VERSION = "v0.5.11"
$env:ANPU_INSTALL_DIR = "C:\tools\anpu"
```

### Native Linux packages

Each release also publishes `.deb`, `.rpm`, `.apk`, and Arch Linux
(`.pkg.tar.zst`) packages for amd64 and arm64 (see
`.goreleaser.yaml` → `nfpms` for the authoritative list):

```sh
sudo apt install ./anpu_<version>_linux_amd64.deb
sudo dnf install ./anpu_<version>_linux_amd64.rpm
sudo apk add --allow-untrusted ./anpu_<version>_linux_amd64.apk
sudo pacman -U ./anpu_<version>_linux_amd64.pkg.tar.zst
```

### Pre-built GitHub Release

The preferred path for most users is the repository's **Releases** page. Release archives are produced by GoReleaser and are published when a `v*` tag is pushed. The release workflow also smoke-tests the published Linux amd64 artifact before the workflow completes. See `.github/workflows/release.yml` for the authoritative automation.

Each release contains a platform archive, `checksums.txt`, and the
cosign signature bundle `checksums.txt.sigstore.json`. Every published
archive and package is additionally covered by SLSA build provenance
(GitHub artifact attestations, Sigstore-signed).

Current release targets are:

| OS | Architectures |
|---|---|
| Linux | amd64, arm64 |
| Windows | amd64, arm64 |
| macOS (darwin) | amd64, arm64 |

The archive name follows (versioned names are published for every release; stable, version-less names are also published so `releases/latest/download/...` URLs stay valid):

```text
anpu_<version>_<os>_<arch>.tar.gz   # linux, darwin (versioned)
anpu_<version>_windows_<arch>.zip   # windows (versioned)
anpu_<os>_<arch>.tar.gz             # linux, darwin (stable)
anpu_windows_<arch>.zip             # windows (stable)
```

Windows archives contain the `anpu.exe` binary; Linux/macOS archives
contain the `anpu` binary.

### Build from source

Use this when you want the current `main` branch or need to inspect the exact source being built.

```sh
git clone https://github.com/Marwanmorsy999/anpu.git
cd anpu
go build -o anpu ./cmd/anpu
./anpu --version
./anpu --help
```

ANPU's module declares `go 1.26.0` in `go.mod` and builds with the Go 1.27.5
toolchain (`toolchain go1.27.5`); earlier toolchains carry reachable stdlib
advisories that the `govulncheck` CI gate flags. Dependencies are declared in
`go.mod` and locked by `go.sum`.

### Docker

Build the image locally:

```sh
docker build -t anpu .
```

Run a scan while keeping generated reports on the host:

```sh
docker run --rm \
  -v "$(pwd)/reports:/reports" \
  anpu scan https://example.com \
  --output /reports
```

The default `anpu` image is nuclei-free (the Nuclei stage uses its embedded
fallback). For full Nuclei template coverage on `advanced`/`ultra`
(`standard`/`deep`) profiles, build the `anpu:nuclei` variant:

```sh
docker build --target anpu-nuclei -t anpu:nuclei .
docker run --rm -v "$(pwd)/reports:/reports" anpu:nuclei scan https://example.com --profile advanced --output /reports
```

Published images are available from GHCR (multi-arch, amd64 + arm64):

```sh
docker run --rm ghcr.io/marwanmorsy999/anpu:latest scan https://example.com
docker run --rm ghcr.io/marwanmorsy999/anpu:nuclei scan https://example.com --profile advanced
```

Only scan systems you own or are explicitly authorized to test.

## 2. Verify a downloaded release

Three independent layers, strongest last. All three are produced by
`.github/workflows/release.yml` on every `v*` tag, and the workflow
re-verifies all three against the published files before finishing.

### 2a. SHA-256 checksum (required)

GoReleaser publishes `checksums.txt` alongside the release archives. Use it to verify the downloaded file before execution.

On Linux/macOS:

```sh
sha256sum anpu_<version>_linux_amd64.tar.gz
```

Or verify every artifact in one step (recommended):

```sh
sha256sum -c checksums.txt
```

Compare the resulting SHA-256 digest with the corresponding entry in `checksums.txt`.

On PowerShell:

```powershell
Get-FileHash .\anpu_<version>_windows_amd64.zip -Algorithm SHA256
```

The reported digest must match the release checksum.

SHA-256 verification is mandatory: both installers abort on a missing
entry or a digest mismatch.

**What it does and does not prove.** The SHA-256 check catches
corruption and modification *in transit* - a truncated download, a proxy
that rewrote bytes, a mirror serving something else. It does **not**
prove authenticity: `checksums.txt` is fetched from the same place as the
archive, so a hostile source can serve a fake archive together with a
matching checksum file and the check still passes. Use 2b (cosign) or 2c
(attestation) for authenticity.

### 2b. Cosign signature (recommended, needs `cosign >= v2.5.0`)

`checksums.txt` is signed keyless via Sigstore (Fulcio + Rekor) under
the release workflow's identity, and the bundle is published as
`checksums.txt.sigstore.json`. This proves the checksums — and
transitively every artifact — were produced by ANPU's release workflow,
not just by someone holding a file with matching hashes.

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/Marwanmorsy999/anpu/\.github/workflows/release\.yml@refs/tags/.*$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
```

Install cosign v2.5.0 or newer from https://docs.sigstore.dev/ (the
release bundles are sigstore bundle v0.3, which cosign only learned to
read in v2.5.0). The `install.sh` / `install.ps1` scripts run this check
automatically when `cosign` is on `PATH`: missing or older cosign prints
a one-line warning naming the required version and skips signature
verification (SHA-256 verification still runs and still aborts on
mismatch); a new-enough cosign that reports a verification failure
aborts the install.

### 2c. SLSA build provenance (strongest, needs `gh`)

Every file in `checksums.txt` carries a Sigstore-signed SLSA provenance
attestation (GitHub artifact attestations) recording exactly which
repository, workflow, and commit built it:

```sh
gh attestation verify anpu_<version>_linux_amd64.tar.gz --repo Marwanmorsy999/anpu
```

A passing verification means: this exact byte sequence was built from
commit `<sha>` of `Marwanmorsy999/anpu` by `.github/workflows/release.yml`.

## 3. Run the first scan

After extracting the archive:

```sh
./anpu --version
./anpu version          # identical output to --version
./anpu doctor           # build info, DB path, Nuclei, report dir
./anpu scan https://example.com
```

Release builds report version, commit, and build date injected by
GoReleaser; source builds report the version only.

The default profile is `safe`. For a broader authorized assessment:

```sh
./anpu scan https://example.com --profile advanced --json --sarif
```

For CI gating:

```sh
./anpu scan https://staging.example.com \
  --profile advanced \
  --sarif \
  --fail-on high \
  --output ./reports
```

See [cli.md](cli.md) for the complete command reference and [configuration.md](configuration.md) for YAML configuration.

## 4. Understand the release contents

The release archive includes the executable plus these project files:

- `README.md`
- `LICENSE`
- `anpu.example.yaml`
- `man/anpu.1`

The GoReleaser configuration also publishes `checksums.txt`. Release version and commit metadata are injected into the binary at build time.

Each archive also ships a CycloneDX SBOM,
`<archive>.sbom.cyclonedx.json`, generated with syft at release time.
It lists every component in that archive — inspect it with any
CycloneDX tooling, e.g. `grype sbom:<file>` for a vulnerability pass.
SBOM files are listed in `checksums.txt`, so they are covered by the
release signature and provenance checks in section 2.

Releases also publish stable, version-less archive aliases
(`anpu_linux_amd64.tar.gz`, `anpu_windows_arm64.zip`, …) holding the same
bytes as the versioned archives, so `releases/latest/download/...` URLs
stay valid. They roughly double the per-release binary payload (each
binary ships twice, once versioned and once aliased) — a deliberate
bandwidth tradeoff for stable URLs.

## 5. Release process for maintainers

ANPU's release automation is tag-driven. The release owner and an independent verifier must be recorded on the release-train issue **before implementation PRs begin**.

- The **release owner** is the repository owner recorded by the release-train workflow and is accountable for the train and the tag.
- The **independent verifier** must be an eligible repository collaborator who did not implement the reviewed changes. No self-approval, fabricated reviewer, automatic `ACCEPT`, or inferred verdict is permitted.
- The train issue records the exact source SHA to review. Update it to the exact final merged source commit after implementation PRs merge. Record a candidate SHA only when documentation-only closeout changes follow; verify with `git diff --stat <source>..<candidate>` that the candidate delta is docs-only.
- The verifier must post an explicit `ACCEPT` or `REQUEST CHANGES` verdict in that issue for the exact source SHA (and candidate SHA if set). Without an explicit `ACCEPT`, the release is blocked.

A maintainer should:

1. At train kickoff, confirm the issue records the release owner, assigns an independent verifier before implementation PRs begin, and includes the exact source SHA field (plus candidate SHA only if docs-only closeout changes follow). If the scheduled issue has no reviewer, follow the recovery steps under "Monthly cadence" before starting implementation PRs.
2. Make sure `main` is green in CI.
3. Review `CHANGELOG.md` and update it for the release.
4. Decide the semantic version and create a tag such as `v0.2.0`.
5. Push the tag to GitHub:

```sh
git tag v0.2.0
git push origin v0.2.0
```

6. GitHub Actions starts `.github/workflows/release.yml`.
7. GoReleaser builds the configured OS/architecture matrix, creates archives, generates `checksums.txt`, and publishes the GitHub Release.
8. The workflow then attests every file in `checksums.txt` (SLSA provenance), signs `checksums.txt` with keyless cosign, and uploads `checksums.txt.sigstore.json` to the release.
9. The release workflow downloads the published Linux amd64 archive and runs `anpu --version` and `anpu --help` as a post-publish smoke test, then re-verifies the checksum, the cosign bundle, and the SLSA attestation against the published files.

**First-release example (v0.1.0):**

```sh
# 1. Confirm main is green in CI, then tag and push.
git tag v0.1.0
git push origin v0.1.0

# 2. Wait for .github/workflows/release.yml to finish: it builds the
#    6-target matrix (linux/darwin/windows × amd64/arm64), publishes
#    checksums.txt, attests SLSA provenance, signs with cosign, and runs
#    a post-publish smoke test.

# 3. Verify the published artifacts against checksums.txt.
gh release download v0.1.0 --pattern "anpu_*_linux_amd64.tar.gz" --dir /tmp/anpu-rel
sha256sum -c <(grep "  anpu_0.1.0_linux_amd64.tar.gz$" /tmp/anpu-rel/checksums.txt)

# 4. Verify the cosign signature bundle (keyless, Sigstore Fulcio/Rekor).
cosign verify-blob --bundle /tmp/anpu-rel/checksums.txt.sigstore.json \
  --certificate-identity-regexp "^https://github.com/Marwanmorsy999/anpu/.github/workflows/release.yml@refs/tags/.*$" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  /tmp/anpu-rel/checksums.txt

# 5. Verify SLSA build provenance.
gh attestation verify /tmp/anpu-rel/anpu_0.1.0_linux_amd64.tar.gz --repo Marwanmorsy999/anpu

# 6. Smoke-test the published binary.
tar -xzf /tmp/anpu-rel/anpu_0.1.0_linux_amd64.tar.gz -C /tmp/anpu-bin
/tmp/anpu-bin/anpu --version
/tmp/anpu-bin/anpu --help >/dev/null
```

Do not publish a release from a failing or unreviewed `main` branch.

### Container image digests and safe reruns

The `docker` job publishes two multi-arch images to GHCR: the default
image (`:latest` and `:<version>`) and the Nuclei variant (`:nuclei` and
`:<version>-nuclei`). Its final **Report GHCR image digests** step
re-queries the registry live for all four tags and appends a
`| Tag | Index digest |` table to `$GITHUB_STEP_SUMMARY`.

**Quoting rule.** Only the index digests printed in `$GITHUB_STEP_SUMMARY`
of the single successful workflow attempt are authoritative. Digests
found in the logs of superseded attempts (failed runs, later reruns, or
manually retried jobs) are not: a subsequent attempt may have replaced a
tag after that log line was written. A re-pushed tag invalidates every
digest previously quoted for it — re-query the registry and quote the
fresh value rather than reusing an older one.

**Reruns are safe.** Before each build, a read-only manifest HEAD checks
the version-specific tag. If it already exists, that variant's
build/push is skipped and its index digest stays stable across reruns.
The two variants are gated independently: after a partial failure, a
rerun resumes per variant, rebuilding only the one whose version tag is
still missing. The version-less aliases (`:latest`, `:nuclei`) are
refreshed only when a variant is actually built.

**Anonymous verification (no credentials needed).** Anyone can resolve
the current index digest of a tag with the registry token endpoint and
a manifest HEAD:

```sh
tag="v0.5.11"   # also: latest, v0.5.11-nuclei, nuclei
token="$(curl -fsSL "https://ghcr.io/token?scope=repository:marwanmorsy999/anpu:pull" | jq -r .token)"
curl -fsSI \
  -H "Authorization: Bearer $token" \
  -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
  "https://ghcr.io/v2/marwanmorsy999/anpu/manifests/${tag}" \
  | tr -d '\r' \
  | awk -F': ' 'tolower($1)=="docker-content-digest" {print $2}'
```

The returned `docker-content-digest` header value is the index digest.
For individual platform manifests use
`docker buildx imagetools inspect ghcr.io/marwanmorsy999/anpu:${tag}`.

**Authoritative index digests for v0.6.0** (from release workflow run `52365043368`, `docker` job, "Report GHCR image digests" step):

| Tag | Index digest |
|---|---|
| `:v0.6.0`, `:latest` | `sha256:cdf79eec3118328f957ffba754ead68bf3002b6f0b3d147d534883445699beec` |
| `:v0.6.0-nuclei`, `:nuclei` | `sha256:edfe1fcab793a12bed43ca86a28062324717c3314a6384f1224fa947e7140b5f` |

**Authoritative index digests for v0.5.11** (re-verified anonymously
against GHCR on 2026-12-05; release workflow run `47365335283`, the
single successful `docker` attempt):

| Tag | Index digest |
|---|---|
| `:v0.5.11`, `:latest` | `sha256:ccd14967cab57af86db2f91bfffda6b3c250768ccef306c12e9cb59b5e5cd2b2` |
| `:v0.5.11-nuclei`, `:nuclei` | `sha256:17efd6d8ec474f46a0fc0bb480cb9425549c8277443adf31947eec3dd11f7fd7` |

Child manifests of those indexes:

| Variant / arch | Child digest |
|---|---|
| default / amd64 | `sha256:bad632011eb4d9e3e3689dee0b3e67f3037dec24c7123baafcc295c0bf2d6b8d` |
| default / arm64 | `sha256:2b1aed3819afbca8b409472fd91d0875bcf1d0b3a42fc946ab71d85d2d0fec0c` |
| nuclei / amd64 | `sha256:193e82b7e0f715ac795380cc91747fb80a6b07e6d1f560c0130270ab5724ae8f` |
| nuclei / arm64 | `sha256:a128962dede3fe3319272bf24d84cbde92ad157fc82ce0864a94fd59f2bc200c` |

### Monthly cadence

`.github/workflows/release-train.yml` runs on the 1st of each month
(and on demand): it computes the next minor version, snapshots the
benchmark table, records the release owner and independent-verifier
fields, and opens a release-tracking issue with the checklist above
pre-filled. Tagging stays human-owned — automation prepares the release,
never publishes it and never auto-assigns or auto-approves a reviewer.

**Early reviewer assignment is mandatory.** The independent verifier must
be assigned before implementation PRs begin, and must not be a person who
implemented the reviewed changes. The verifier must post an explicit
`ACCEPT` or `REQUEST CHANGES` verdict for the exact source SHA (plus the
candidate SHA if docs-only closeout changes followed).

Scheduled runs cannot receive a reviewer input. They create the issue
with the verifier marked **UNASSIGNED — release blocked until assigned**;
the workflow never guesses or auto-selects a reviewer. A manual dispatch
accepts an optional `reviewer` input:

```sh
gh workflow run release-train.yml --ref main -f reviewer=<github-login>
```

Manual runs must use the default branch. The workflow rejects a manual run
from any other ref before any issue or assignee change. Workflow
concurrency serializes executions (`group: release-train`,
`cancel-in-progress: false`) so concurrent runs cannot create duplicate
monthly release-train issues.

Before any issue or assignee change, the workflow validates that the
supplied account is an eligible assignable repository collaborator. A
valid reviewer is assigned to the new issue. An invalid or non-collaborator
login fails with no issue side effects. A same-month rerun is idempotent:
it creates no duplicate and does not replace an existing reviewer. When the
existing issue is unassigned, a supplied valid reviewer fills the empty
slot. Conflicting reviewer input fails closed with a conflict error rather
than silently replacing the existing assignee.

When opening a new monthly train, the workflow creates the replacement
issue first, verifies its title and open state, and only then closes earlier
open train issues. If creation or verification fails, the previous issue
stays open. On a same-month rerun, with or without reviewer input, the
workflow verifies both reviewer fields (the verifier field and the
pre-implementation checklist). Each field must match its complete expected
line exactly; extra trailing text fails closed. An unassigned issue must
contain both exact `UNASSIGNED` placeholders. One assignee must match both
fields. Known placeholders are repaired only when a matching reviewer input
is supplied; a missing, wrong, inconsistent, or multiple-assignee state
fails closed with no issue changes.

The same-month rerun also reconciles leftover cleanup. After validating the
current monthly issue, it closes any older open train issues. If a close
fails, the run fails and reports the incomplete cleanup explicitly; the
next run retries the cleanup.

**Recovery when the scheduled issue starts without a reviewer:**

1. Do not start implementation PRs. The release remains blocked while the
   verifier field is **UNASSIGNED — release blocked until assigned**.
2. Choose an eligible repository collaborator who did not implement the
   reviewed changes. If needed, ask the repository owner to add that
   collaborator with issue-assignment access first.
3. Run `gh workflow run release-train.yml --ref main -f reviewer=<github-login>`.
   The same-month rerun from the default branch finds the open train issue
   and fills the empty reviewer slot only after validation succeeds. If
   validation fails, fix the eligibility problem and retry; a failed
   validation changes no issue.
4. If the issue already has a different assignee, the workflow fails
   closed. Do not silently replace that reviewer. The release owner must
   resolve the conflict explicitly and record the agreed verifier change in
   the issue before implementation PRs begin.
5. Confirm the issue names the release owner, the independent verifier, the
   exact source SHA, and (only if docs-only closeout changes follow) the
   candidate SHA.

## 6. Release checklist

Before creating the tag:

- [ ] `gofmt -l $(find . -name '*.go')` is empty (use the pinned Go 1.27.5 toolchain).
- [ ] `go build ./...` passes.
- [ ] `go vet ./...` passes.
- [ ] `go test -race ./...` passes.
- [ ] `golangci-lint` passes with the CI-pinned version (`v2.15.0`).
- [ ] `govulncheck` (CI policy, `v1.8.0`) reports only the waived `GO-2026-5932`.
- [ ] `anpu bench --target http://127.0.0.1:8901 --format markdown --check docs/benchmark.md` passes against the controlled fixture (no real network).
- [ ] Docker build passes (default image and the `anpu-nuclei` target).
- [ ] Installer matrix and tamper checks pass in CI.
- [ ] The ANPU security integration scan passes.
- [ ] Release owner and independent verifier were recorded on the release-train issue before implementation PRs began.
- [ ] The independent verifier is not the person who implemented the reviewed changes (never self-review or self-approval).
- [ ] The exact source SHA is named; candidate SHA is set only for a docs-only closeout delta.
- [ ] The exact source SHA has an independent verifier's explicit `ACCEPT` (never self-review).
- [ ] `README.md` matches the current CLI behavior.
- [ ] `docs/cli.md`, `docs/configuration.md`, and `docs/scanners.md` match the current implementation.
- [ ] `CHANGELOG.md` contains the release notes.
- [ ] Version/tag choice is intentional.

After publishing:

- [ ] Release is visible on GitHub.
- [ ] Expected archives are present.
- [ ] `checksums.txt` is present.
- [ ] `checksums.txt.sigstore.json` (cosign bundle) is present.
- [ ] Downloaded artifact checksum matches.
- [ ] `cosign verify-blob` passes (section 2b).
- [ ] `gh attestation verify` passes (section 2c).
- [ ] The published binary reports the expected version.
- [ ] The release notes clearly identify new features, fixes, limitations, and any breaking changes.

## 7. Version metadata

The version information is injected by GoReleaser into `pkg/version`. A release build therefore reports its release version and commit metadata through the CLI version command.

For source builds, the version can differ from published release artifacts depending on how the binary is built.

## 8. Support and security

For vulnerabilities or security-sensitive reports, follow [SECURITY.md](../SECURITY.md) rather than opening a public issue with exploit details.

For contribution and development guidance, see [CONTRIBUTING.md](../CONTRIBUTING.md) and [development.md](development.md).
