# CLI Reference

ANPU exposes 24 commands: `scan`, `safe`, `advanced`, `ultra`, `watch`,
`bench`, `diff`, `drift`, `history`, `import`, `query`, `serve`, `show`,
`verify`, `completion`, `doctor`, `feeds`, `help`, `plugin`, `search`,
`tools`, `update`, `version`, and `wordlists`.

Shorthand: `anpu <target> [flags]` rewrites to `anpu scan <target> [flags]`,
so the most common invocation needs no subcommand. Canonical profiles are
`safe`, `advanced`, `ultra` (aliases: `standard`→`advanced`, `deep`→`ultra`).

Global flags are available on every command.

## Global options

| Flag | Default | Purpose |
|---|---|---|
| `--config <path>` | `anpu.yaml` if present | Use a specific YAML configuration file. |
| `--data-dir <dir>` | `os.UserConfigDir()/anpu` | Data directory for the scan-history DB and caches; overrides `ANPU_HOME` and the fallback paths listed below. |
| `--verbose` | `false` | Show per-stage finding and warning counts. |
| `--version` | — | Print the ANPU version. Identical output to `anpu version`. |
| `--help` | — | Show command help. |

## `anpu version`

Print the version and build metadata. `anpu --version` and `anpu version`
print exactly the same line:

```sh
anpu version 0.4.1                          # source build
anpu version 0.3.1 (commit 1a2b3c4, built 2026-10-18T09:00:00Z)   # release build
```

The version, commit, and build date are injected by GoReleaser at release
time (`-ldflags -X`, see `.goreleaser.yaml`); source builds report the
version only. `anpu doctor` prints the same build metadata alongside the
DB path, an egress summary (third-party intel sources; full inventory in
[docs/scanners.md](scanners.md), "Third-party intel egress"), Nuclei
status, and report-directory writability.

ANPU stores scan history locally in an `anpu.db` file under its data directory, created automatically when a command needs it. The data directory resolves in this order: the `--data-dir` flag, then the `ANPU_HOME` environment variable, then `os.UserConfigDir()/anpu` (for example `$XDG_CONFIG_HOME/anpu` on Linux, `%AppData%\anpu` on Windows, and `~/Library/Application Support/anpu` on macOS), then `~/.anpu`, then a relative `.anpu` fallback.


## `anpu update`

Check for and apply the latest ANPU release:

```sh
anpu update --check
anpu update
```



## `anpu scan`

Run the scan pipeline against a target URL.

```sh
anpu scan https://example.com
```

The target may also come from `target.url` in `anpu.yaml`:

```sh
anpu scan
```

### Scan options

| Flag | Default | Purpose |
|---|---|---|
| `--profile <profile>` | `safe` | Select `safe`, `advanced`, or `ultra` (aliases: `standard`, `deep`). |
| `--html` | `true` | Write an HTML report. |
| `--json` | `false` | Write a JSON report. |
| `--sarif` | `false` | Write a SARIF 2.1.0 report. |
| `--csv` | `false` | Write a CSV finding export (one row per finding). |
| `--md` | `false` | Write a Markdown finding summary. |
| `--junit` | `false` | Write a JUnit XML export for CI parsing. |
| `--output <dir>` | `./reports` | Directory for generated reports. |
| `--no-nuclei` | `false` | Disable Nuclei for this scan. |
| `--no-katana` | `false` | Disable the katana crawl integration for this scan. |
| `--no-httpx` | `false` | Disable the httpx probe integration for this scan. |
| `--no-subfinder` | `false` | Disable the subfinder integration for this scan. |
| `--no-dalfox` | `false` | Disable the dalfox XSS confirmation integration for this scan. |
| `--no-zap` | `false` | Disable ZAP (implemented via Docker/zap.sh with embedded fallback). |
| `--no-api` | `false` | Disable API schema discovery and testing. |
| `--no-authz` | `false` | Disable authorization testing. |
| `--oob-interactsh` | `false` | Use public interactsh fleet to CONFIRM blind SSRF/XXE/Log4Shell. |
| `--oob-host` | empty | Custom OOB callback host for blind injection detection. |
| `--adversarial` | `false` | Enable hazardous adversarial probes (stateful multi-step, header/body/WS, JWT/mass-assign/race/smuggling/proto-pollute, sqli boolean differential with bundle) — requires `--confirm-authorized` on authorized ultra/adversarial targets only; Benign/LowImpact only, no `SafetyDestructive` (no data destruction). |
| `--confirm-authorized` | `false` | Confirm you are authorized to run adversarial probes (required with `--adversarial`). |
| `--ghost` | `false` | Low-visibility mode for contracted red-team engagements: Chrome 131 JA3, h2, GREASE, stable Chrome-ordered header set, Pareto 800-3500ms jitter, no `anpu` canary substring, proxy rotation, adaptive rate, payload polymorphism (combine with `--proxy-pool` and `--adversarial` for max power). |
| `--ghost-canary-prefix` | `""` when `--ghost`, `anpu` otherwise | Custom ghost canary prefix (default `""` when `--ghost`, no `anpu` substring; set to `anpu` to keep allowlist mode). |
| `--ghost-workers` | `4` | Parallel ghost workers for sharded active scanning (0 = sequential). |
| `--proxy-pool` | empty | Path to file with proxy URLs (one per line, `http/https/socks5`) for RoundRobin per-request rotation with healthcheck. |
| `--rate-limit` | `0` | Max requests per second across all stages (0 = unlimited); ghost defaults to adaptive 2 rps when unset. |
| `--delay` | `0` | Fixed inter-request delay (stacks with `--rate-limit`); ghost uses Pareto 800-3500ms lognormal when unset. |
| `--proxy` | empty | Route all HTTP traffic through an `http/https/socks5` proxy (e.g. Burp at `http://127.0.0.1:8080`; SOCKS5 via the `x/net/proxy` dialer); `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` env are honored when unset. |
| `--fail-on <severity>` | `none` | Return non-zero when findings meet or exceed `low`, `medium`, `high`, or `critical`. |
| `--skip-pre-check` | `false` | Skip the initial connectivity check. |
| `--quiet` | `false` | Suppress info-severity findings from terminal output (reports unchanged). |
| `--silent` | `false` | Suppress banner, stage lines, and summary for clean piped output (reports still written). |
| `--plain` | `false` | ASCII markers (`[ok]/[!!]/[--]`) and `#` banner instead of unicode blocks. |
| `--no-banner` | `false` | Suppress the banner (target line still shown unless `--silent`). |
| `--stdin` | `false` | Read targets (one URL per line) from stdin: `cat targets.txt \| anpu scan --stdin`. |
| `--list, -l <file>` | empty | Read targets (one URL per line) from a file. |
| `--jsonl` | `false` | Stream findings as JSON lines to stdout for piping (implies `--silent`). |
| `--scope-file <path>` | empty | Allowlist file (one host per line, `#` comments, `*.example.com` wildcards); off-scope targets abort before any request (hard stop). |
| `--auto-install` | `false` | Self-provision missing external tools mid-scan (go/pipx/docker; apt/choco best-effort) instead of skipping them. Also `scan.auto_install` in YAML and `ANPU_WITH_TOOLS=1` in the OS installers for pre-installing. Mass-DNS resolvers default to public DNS when `ANPU_RESOLVERS` is unset. |
| `--unsafe` | `false` | Operator master override: implies `--adversarial --confirm-authorized`, lifts safe-purity embedded filters, runs wrappers at fuller strength (sqlmap level/risk 2, nikto full-minus-DoS). Defaults, the authorization warning, and the hard exclusions (no brute-force, no exploit frameworks, no DoS, no destruction) are unchanged. Also `scan.unsafe` in YAML. |
| `--only <a,b>` | empty | Run only these modules (e.g. `--only headers,tls`); disables all others. |
| `--enable <a,b>` | empty | Enable modules (e.g. `--enable archiveurls,certsan`). |
| `--disable <a,b>` | empty | Disable modules (e.g. `--disable brokenlink,originip`). |
| `--parallel N` | `8` | Run snapshot-safe stages concurrently with N workers (max 32); merging stays in stage order so output is deterministic. |
| `--budget <dur>` | `0` | Cap total scan wall time, e.g. `15m` (hard deadline: an in-flight stage is cancelled at the deadline and keeps its partial results with a warning; an external tool stopped by this limit warns that the scan time limit expired, not that the tool reached its own timeout; queued stages stop with per-phase coverage in warnings; `0` = uncapped). Makes capped scans viable in CI. |
| `--checkpoint <path>` | empty | Write per-stage checkpoint snapshots here as the scan runs. |
| `--resume <path>` | empty | Resume an interrupted scan from a checkpoint file (completed stages merge without re-running). |
| `--risk-accept <path>` | empty | Suppress finding IDs listed in a YAML accept file (`accept: [{id, reason, expires}]`); expired entries re-arm with a warning. |
| `--nuclei-tags <tags>` | empty | Override nuclei template tags (comma-separated); widens the scan considerably. |
| `--zap-ajax` | `false` | Enable the ZAP Ajax spider for JS-heavy routes (Docker runs only; longer scan). |
| `ANPU_CODE_DIR` | empty | Local code checkout for the Codesecrets stage (tfstate/env/docker/k8s secrets + misconfigs, offline). |

Example:

```sh
anpu scan https://staging.example.com \
  --profile advanced \
  --json \
  --sarif \
  --output ./reports \
  --fail-on high
```

`--fail-on` is evaluated after the scan, reports, and scan history have been written. Informational findings are not thresholds for this gate.

Per-stage and external-tool failures (nonzero exit, tool timeout, scan time limit expiry, start failure, failed DNS lookup) do not abort the scan: they appear as warnings (terminal summary and the `warnings` field in JSON reports) naming the failure kind — exit code, tool timeout, or scan time limit expiry — with a bounded stderr tail. When the overall scan time limit (`--budget`) stops an external tool, the warning says the scan time limit expired and does not claim the tool reached its own timeout. Process exit status remains governed by `--fail-on` and scan-level errors only.

**Stage failure and partial-result contract:**

- A stage that returns findings/warnings alongside an error keeps those partial results; the pipeline adds the error as a warning plus a note that the stage is incomplete. The stage is **not** written to the checkpoint as completed, so `--resume` re-runs it.
- Ghost-sharded `Active` runs (multiple workers) keep the successful shards' findings when another shard fails. The checkpoint records the stage as incomplete with only the failed shard's endpoints, and `--resume` retries **only those shards** while keeping the partial results from the successful shards. A shard that fails again stays pending; the stage is never marked complete.
- Progress events distinguish four states: clean completion (`Done=true`, `Incomplete=false`), partial/incomplete execution (`Incomplete=true`, `Done=false`, with partial finding and warning counts preserved), failed stages (`Err` set), and skipped stages (`Skipped=true`). Terminal output shows an amber `[~]` for incomplete stages instead of the green success check. A `--resume` run whose pending shards all succeed transitions that stage to clean completion (`Done=true`, `Incomplete=false`).
- The scan summary `status` is `completed` when the run reached the end of the pipeline; stage failures are visible in `warnings`, not hidden. The process exit code policy is unchanged (scan-level errors and `--fail-on` only).

### Report filenames

Generated report names use the target host/path plus a timestamp, for example:

```text
reports/example.com-2026-01-01-120000.html
reports/example.com-2026-01-01-120000.json
reports/example.com-2026-01-01-120000.sarif
```

The exact filename is generated at runtime, so CI workflows should discover `*.sarif` or `*.json` rather than hard-code a timestamp.

## `anpu history`

List previous local scans (SQLite history database — the same source
`show` and `diff` read).

```sh
anpu history
anpu history --limit 50
anpu history --target example.com
anpu history --json
```

| Flag | Default | Purpose |
|---|---|---|
| `--limit <n>` | `20` | Maximum number of scans to list. |
| `--target <substr>` | empty | Only list scans whose target contains this substring (case-insensitive). |
| `--json` | `false` | Print rows as JSON with full IDs and targets (no truncation). |

The table includes scan ID, target, profile, status, risk score, and finding count.

## `anpu show`

Display a previous scan from local history (same record `diff` compares),
including pipeline phase timings.

```sh
anpu show scan-1234567890-1
anpu show scan-1234567890-1 --severity high --limit 20 --long
```

| Flag | Default | Purpose |
|---|---|---|
| `--export <path>` | empty | Re-render the stored scan to a file instead of printing the summary. |
| `--format <format>` | `html` | Export format: `html`, `json`, `sarif`, `csv`, `md`, or `junit`. |
| `--severity <floor>` | empty | Only print findings at/above `low`, `medium`, `high`, or `critical`. |
| `--limit <n>` | `50` | Max findings to print (`0` = all). |
| `--long` | `false` | Print full finding IDs (for `--risk-accept` files), URLs, and evidence excerpts. |

Examples:

```sh
anpu show scan-1234567890-1 --export ./reports/scan.html
anpu show scan-1234567890-1 --export ./reports/scan.json --format json
anpu show scan-1234567890-1 --export ./reports/scan.sarif --format sarif
```

## `anpu diff`

Compare two scans — history IDs or `--json` report files (weekly
rescan workflow: `anpu diff old.json new.json`).

```sh
anpu diff <older-scan-id|older.json> <newer-scan-id|newer.json>
```

Identity model: findings match by DedupKey (category + normalized URL +
title + parameter + CWE); severity/confidence/score/evidence/remediation
changes report as "changed". Endpoints match by normalized URL,
technologies by name + category (version bumps report as "changed").
Targets must be equivalent after normalization (scheme/host case,
default ports, trailing slashes ignored) — otherwise the comparison is
rejected. For pin-guarded baseline checks see `drift` (stable-ID
identity); for live monitoring see `watch` (diff identity, added-only
alerts).

| Flag | Default | Purpose |
|---|---|---|
| `--json` | `false` | Print the comparison as JSON. |
| `--output <path>` | empty | Write the JSON comparison to a file. |

Examples:

```sh
anpu diff scan-old scan-new
anpu diff scan-old scan-new --json
anpu diff scan-old scan-new --output ./reports/diff.json
anpu diff ./reports/old.json ./reports/new.json
```

HTML/CSV/MD reports are lossy renders and cannot be diffed — pass the
`--json` siblings (same filename stem).

## `anpu verify`

Re-check one stored finding with fresh probes: `CONFIRMED`, `REJECTED`,
or `INCONCLUSIVE` (no verifier for that detector — manual review).

```sh
anpu verify --finding backup-file-exposed-123
anpu verify --finding headers-posture --scan scan-1700000000-1 --json
```

Supported today: backup-file exposure (re-fetch the exact URL),
headers posture (re-evaluate the checklist), NoSQL differentials
(re-run the probe set). `--finding` accepts a full ID or unique prefix
(`anpu show <scan-id> --long` prints full IDs).

## `anpu tools`

Show which built-in engines are available and whether optional external integrations are installed.

```sh
anpu tools
```

Built-in engines require no installation. Free external binaries (amass, ffuf, nmap, …) run as pipeline stages when installed and warn-and-skip otherwise; state-touching ones additionally need `--adversarial --confirm-authorized`. Fuzzers need `ANPU_WORDLIST`, code tools need `ANPU_CODE_DIR`, mass-DNS tools need `ANPU_RESOLVERS`. `anpu tools` shows every registry tool with its real status (external/embedded/missing + install hint), the operator environment, and worst-case staged time per profile.

`ANPU_TOOL_BUDGET_SEC=N` caps cumulative external-tool seconds per scan (0/unset = uncapped); exhausted tools skip with an explicit reason instead of burning time silently.

### `anpu tools install`

Managed installation for the free-only Wave 2 registry: ANPU runs the install itself (go → pipx → apt/choco → docker pull) and verifies the binary resolves. `--dry-run` only prints the recipe. `--all` bulk-installs every installable recipe for a level (requires `--yes`, continues past failures with a summary). Absent tools always warn-and-skip in scans; state-touching tools are marked `[adversarial-gated]` (the gate applies at run time, not at install).

```sh
anpu tools install --list
anpu tools install amass            # asks once before downloading (use --yes in scripts)
anpu tools install sqlmap --dry-run
anpu tools install --all --level advanced --yes
```

Single installs print the recipe and ask for confirmation first (default No; `--yes` skips the prompt; piped stdin without `--yes` refuses so nothing installs silently). `--all` always requires `--yes` and lists the plan. `scan --auto-install` likewise announces every tool it may fetch and confirms once, unless `--yes` is given (with `--stdin` targets it proceeds with a notice, since the prompt would eat a target line).

Fuzzers additionally need `ANPU_WORDLIST`, code tools `ANPU_CODE_DIR`, mass-DNS tools `ANPU_RESOLVERS` before their stages will run.

### `anpu tools verify`

Audit installed registry binaries against the SHA-256 recorded when `anpu tools install` put them on disk: every installed binary is re-hashed and compared with its install-time record. Any binary that changed since install is reported as drift, and ANPU refuses to execute drifted binaries at run time until the host is audited and the tool is reinstalled to re-baseline (`anpu tools install <tool> --force`). The command exits non-zero when any binary has drifted.

```sh
anpu tools verify
```

`--csv` / `--md` / `--junit` write finding exports alongside the scan (same filename stem as the other reports); `show <id> --export --format csv|md|junit` re-renders them later from history. JUnit marks medium-and-above findings as failures (one testsuite per scan) for CI parsers.

## `anpu query`

Filter findings across saved JSON reports (`--json` scans).

```sh
anpu query --severity high
anpu query --dir ./my-reports --text xss
```

```sh
anpu query --severity high
anpu query --input ./reports/scan.json --text xss --json
anpu query --category vulnerability --confidence confirmed --limit 20
```

## `anpu import`

Normalize Burp XML, ZAP JSON, or HAR captures into ANPU findings (import-only, no traffic sent).

```sh
anpu import burp.xml --json
anpu import zap.json --output imported.json
anpu import session.har --target https://example.com/
```

## `anpu feeds` / `anpu wordlists`

Keyless threat-intel and wordlist maintenance (explicit commands only — scans never auto-download except the fail-silent KEV/reputation lookups).

```sh
anpu feeds update          # refresh local CISA KEV cache
anpu feeds check https://example.com/   # URLhaus + ThreatFox reputation
anpu wordlists update      # refresh vendored subsets from SecLists (opt-in)
```

Live EPSS scoring is opt-in via `ANPU_EPSS=1`. The KEV cache auto-refreshes when older than a week (fail-silent, 20s cap); `anpu feeds update` forces it. PhishTank is excluded (its API needs a key).

`watch` accepts the same `--scope-file`, `--auto-install`, and `--yes` flags, passed through to every iteration scan. `scan` also takes `--nuclei-tags` (comma-separated template tags overriding the profile set — widens the scan considerably).

Mobile scope: set `ANPU_APK` to your APK/IPA plus `ANPU_MOBSF_URL`/`ANPU_MOBSF_KEY` for your operator-run MobSF server to enable the ultra-profile MobSF static stage (dynamic analysis is never run).

## `anpu watch`

Rescan on an interval (or cron) and report attack-surface changes:
added/removed/changed findings, added/removed endpoints, and added,
removed, or version-changed technologies. Each iteration diffs against
the previous completed scan (rolling comparison); the first run only
establishes the baseline.

```sh
anpu watch https://staging.example.com --interval 1h
anpu watch https://staging.example.com --cron "0 * * * *" --fail-on high --json
```

Exit non-zero when a *new* finding meets `--fail-on` (removed findings
never trip the gate). `--webhook`, `--discord`, and `--telegram` fan
out the same diff (`--webhook-on always|change|finding`, default
`change`). For a pinned baseline that fails CI on drift, use
[`anpu drift`](#anpu-drift) instead.

## `anpu serve`

Browse scan history in a local read-only dashboard: scan list, per-scan
findings with evidence, and scan diffs (`/`, `/scan?id=`,
`/finding?scan=&finding=`, `/diff?from=&to=`).

```sh
anpu serve                                  # http://127.0.0.1:8080
anpu serve --addr 127.0.0.1:9000 --limit 20
```

Localhost-only by design: non-loopback `--addr` is refused (use an SSH
tunnel for remote access), and only GET routes exist, so history can
never be modified over HTTP.

## `anpu plugin`

Run user-supplied detections (YAML checks or Go plugins) through ANPU's
guarded fetching. See [`plugins.md`](plugins.md) for the SDK contract.

```sh
anpu plugin init --dir mycheck
anpu plugin list
anpu plugin run --plugin mycheck/mycheck.yaml https://target.example
anpu plugin run --name example-generator-meta https://target.example --format json
```

## `anpu drift`

Compare a current report against an authorized baseline with parser-pin verification (exit 1 on new findings or pin drift).

```sh
anpu drift --write-pins --pins pins.json
anpu drift base.json now.json --pins pins.json --json
```

## `anpu bench`

Measure detection against the planted-signal fixture (`tests/bench`):
per-profile hits, misses, and unmatched counts — including what ANPU
did NOT detect. The benchmark measures (exit 0 on completion);
`--check` enforces freshness of `docs/benchmark.md` for CI.

```sh
docker compose -f tests/bench/docker-compose.yml up -d
anpu bench --target http://127.0.0.1:8901
anpu bench --profiles safe,advanced --format markdown --out /tmp/bench.md
anpu bench --format markdown --check docs/benchmark.md
```

Only loopback targets get automatic `ANPU_ALLOW_LOCAL_NETWORK=1` for
the child scans; anything else inherits your environment. See
[`benchmark.md`](benchmark.md) for results and methodology.

## `anpu show` export formats

`--format` accepts `html`, `json`, `sarif`, `csv`, `md`, and `junit`.

## Authorization and safety

ANPU is intended only for systems you own or are explicitly authorized to test. `safe` is the default profile and is designed for passive/low-impact analysis (API/AuthZ anonymous probing as designed behavior); `advanced` and `ultra` enable additional active checks.
