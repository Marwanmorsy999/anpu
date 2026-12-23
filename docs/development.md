# Development and Testing

This guide covers the local checks that should be run before contributing to ANPU or preparing a release.

## Requirements

- Go 1.27.5 or newer to build (see the toolchain note below).
- Git.
- Docker for container/integration validation.
- Nuclei is optional for built-in development; the test suite uses controlled fixtures and fake binaries where appropriate.

The module declares `go 1.26.0` in `go.mod` and a `toolchain go1.27.5`
directive. Go 1.27.5 is the minimum build toolchain because earlier
releases carry reachable stdlib advisories in `net/http`,
`net/http/internal/http2`, `crypto/tls`, `mime/multipart` and
`crypto/x509` that the `govulncheck` CI gate reports (Go 1.27.4 itself
still carries GO-2026-7038/7049/7051/7052 in `encoding/json`,
`net/http` and `http2`, fixed in 1.27.5). With Go 1.21+ installed the
`toolchain` directive fetches the right version automatically, so
`go build ./...` just works; CI and the Dockerfile pin 1.27.5 explicitly.

## Clone and build

```sh
git clone https://github.com/Marwanmorsy999/anpu
cd anpu
go build ./...
```

Build the CLI directly with:

```sh
go build -o anpu ./cmd/anpu
./anpu --help
```

## Formatting

CI rejects unformatted Go source. Check locally with:

```sh
gofmt -l $(find . -name '*.go')
```

An empty result means no Go files were reported as unformatted.

To format changed files:

```sh
gofmt -w path/to/file.go
```

## Static checks

Run:

```sh
go vet ./...
```

## Unit and integration tests

The normal test suite is:

```sh
go test ./...
```

The repository CI runs the stronger race-enabled form with coverage:

```sh
go test -race -coverprofile=coverage.out -covermode=atomic ./...
go tool cover -func=coverage.out | tail -5
```

Coverage is uploaded to Codecov on every CI run (badge in README). Two
gates protect it: `codecov.yml` fails PRs that drop the project baseline
or land under-covered diffs (patch target 80%), and CI enforces a total
statement-coverage floor (currently 10% against an ~11% baseline — raise
it as coverage grows, never lower it).

The suite covers command behavior, target validation, SSRF protections, analyzers, integrations, reporting, storage, scoring, and the scanner pipeline.

Some live-site coverage is intentionally opt-in. The live example test is skipped unless `ANPU_LIVE_TESTS=1` is explicitly provided.

## Security integration test

The repository also has a GitHub Actions security workflow that:

1. starts controlled Juice Shop containers;
2. builds ANPU;
3. runs an ANPU scan against the authorized test target;
4. validates the generated SARIF;
5. uploads reports; and
6. cleans up the containers.

This gives the project a real end-to-end path in addition to unit tests.

For local development, prefer controlled fixtures and local test servers instead of scanning third-party systems.

## Docker

The Docker build is part of CI. Validate it locally with:

```sh
docker build -t anpu .
```

The image can then be used for an authorized target with a mounted reports directory:

```sh
docker run --rm \
  -v "$(pwd)/reports:/reports" \
  anpu scan https://staging.example.com \
  --profile advanced \
  --sarif \
  --output /reports
```

## Full pre-release check

Run the same core checks used by CI:

```sh
gofmt -l $(find . -name '*.go')
go build ./...
go vet ./...
go test -race -coverprofile=coverage.out -covermode=atomic ./...
docker build -t anpu .
```

Then run the controlled end-to-end security workflow in GitHub Actions before publishing a release.

## Adding a scanner

A new scanner should implement the existing scanner/stage interfaces rather than coupling itself directly to the pipeline. The concrete wiring belongs in `cmd/anpu/pipeline_stages.go` (stage table + `nativeStage` registry); runtime knobs live in `cmd/anpu/runtime.go`.

A typical workflow is:

1. create the analyzer under `internal/<name>/`;
2. implement the scanner interface;
3. add focused tests using local fixtures;
4. add the stage to the pipeline wiring;
5. document the engine in [`scanners.md`](scanners.md);
6. expose configuration/profile behavior where appropriate; and
7. run the full race-enabled suite.

Keep evidence grounded in actual observations. Do not fabricate versions, findings, or response details when the target could not be verified.

## Adding or changing a finding

Stable finding IDs are used by deduplication, scan comparison, and downstream reporting. When changing a finding, review its ID, title, severity, confidence, evidence, references, and score behavior together.

Update tests whenever detection conditions or severity logic change.

## External integrations

Nuclei is deliberately optional. Tests should cover both the available and unavailable paths without requiring a live Nuclei installation.

ZAP is implemented via Docker (`zap-baseline.py` / `zap-full-scan.py`) or a local `zap.sh`/`zap.bat` binary, with an embedded passive fallback (clickjacking, robots, mixed content, error pages) when neither is present. See `internal/integrations/zap.go` and its end-to-end coverage in `zap_test.go`.

## Responsible development

ANPU is a security testing tool. Use only targets and environments for which you have explicit authorization. Local test fixtures, intentionally vulnerable applications, and isolated containers are the preferred development environments.
