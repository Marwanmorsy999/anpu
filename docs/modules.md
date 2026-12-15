# Module matrix — all 113 `internal/` packages

Audit of the `internal/` tree originally at base commit `80db2ab44ccc082368e41e944ed6ae863d2f551a` (`origin/main`, 2026-12-10); counts and caps re-verified 2026-12-13 at `b7c37be159b810aeaf85226858372bd593ff7c48` (post-#146) — package/stage/budget counts unchanged (110 / 99 / 89 / 43) at that audit; `internal/evidence` has since been added (111 packages total, stages/budgets unchanged); `internal/ssti` has since been added (112 packages total; stage entries 100, stage-wired packages 90, declared budgets 44); `internal/crlf` has since been added (113 packages total; stage entries 101, stage-wired packages 91, declared budgets 45). One row per package that contains `.go` files (113 of 113 directories; there are no nested or empty package directories under `internal/`). This is the companion to the [Scanner and Engine Reference](scanners.md), the [request-budget coverage map](budget-coverage.md), and the [CLI reference](cli.md).

## Method and definitions

Sources of truth, in order: `cmd/anpu/pipeline_stages.go` (`buildPipeline`, the `Stages` literal, `nativePhase`, and the wrapper-stage loop), `cmd/anpu/modules.go` (toggle registry) plus `pkg/models/modules_byname.go` (wrapper reflection), `pkg/models/scan.go` (`ModuleConfig` and `DefaultModuleConfig`), `pkg/models/finding.go` (confidence vocabulary), `internal/scoring/scoring.go` (what counts as grade-confirmed), `internal/scanner/budget_helper.go` (budget ledger), and `docs/scanners.md` / `docs/budget-coverage.md` for engine claims. Wiring was verified with `go list -deps ./cmd/anpu` (it lists all 113 internal packages) and a non-test-Go import scan of every `.go` file in the repository.

- **Category** — functional grouping defined once in the [legend](#category-legend) below; a package appears in exactly one category.
- **Profiles / Default** — derived only from `DefaultModuleConfig` in `pkg/models/scan.go:395-528`: the base set at lines 397-441 is on for `safe` (the default profile) and carries into `advanced`/`ultra`, the additions at lines 453-514 are `advanced`+`ultra`, and lines 523-525 are `ultra` only. Aliases normalize first (`standard`→`advanced`, `deep`→`ultra`, `pkg/models/scan.go:37-47`). Wrapper toggles follow `pkg/models/modules_byname.go:88-110` (safe: only `searchsploit` on, line 18; ultra-only list at lines 22-30). `Default` means "enabled under the default `safe` profile's default config"; `--enable`/`--only`/YAML can override. Abbreviations: `safe+` = safe, advanced, ultra; `advanced+` = advanced, ultra. Support packages are always compiled in, so they read `all (support)` / `n/a (support)`.
- **Evidence** — uses the codebase's own vocabulary. `confirmed` means the package can emit at least one non-Info finding at `ConfidenceHigh`/`ConfidenceConfirmed` (`pkg/models/finding.go:60-65`) with no mandatory needs-review flag, so `confirmedForGrade` in `internal/scoring/scoring.go:106-114` lets it feed the aggregate grade numerator on its own. `capped` means its grade-relevant findings top out at Medium/Low confidence, are Info-only, are single-technique/needs-review, or are local-code appendix findings — alone they add at most the capped posture penalty (0.1 per finding, at most 1.0 total, `internal/scoring/scoring.go:132-144`; Info findings are skipped entirely, lines 129-131). `confirmed*` is the mixed case: the package also emits capped or Info findings, but its highest grade-relevant tier is confirmed; read the engine's proven-vs-cap row in `docs/scanners.md:344` for the exact gate. Support packages are `n/a (support)`.
- **Wired via** — `stage` = referenced by a `scanner.Stage` in `buildPipeline` (`cmd/anpu/pipeline_stages.go:129-300`, plus the appended wrapper stages at lines 317-328); `module` = has a toggle in `cmd/anpu/modules.go` `applyModuleToggles` (lines 22-248; Wave-2 wrappers resolve through the `SetModuleByName` reflection fallback at lines 224-228). A package that is both reads `stage + module`. `indirect` = not a stage, but imported by wired code in `cmd/anpu` or by a stage package. `DEAD` = zero non-test importers outside its own tests (see the shortlist — there are none).
- **Cap** — the declared `Stage.Budget` request cap in `pipeline_stages.go` (45 stages carry one; see `docs/budget-coverage.md`). `—` means the stage declares no pipeline budget; several such stages still enforce smaller internal per-rule request budgets in their own scanner code, which this column does not show. Requests are charged against the shared ledger via `scanner.ChargeBudget` (`internal/scanner/budget_helper.go:16-21`).

Mixed packages resolved from code: `headers` is one package behind two stages (`Headers` + `Cookies`, both safe+ and confirmed-tier — the `Cookies` analyzer lives in the same package); `authz` is `AuthZ` (safe+, capped) plus `IDOR` (advanced+, capped), so the row reads mixed profiles with `capped`; `integrations` backs the named Httpx/Katana/Subfinder/DNSx/Naabu/Dalfox/Nuclei/ZAP/Mobsf stages plus the 84 Wave-2 wrapper toggles, so its profiles are per-tool (safe: `searchsploit` wrapper only, plus embedded safe fallbacks; most tools advanced+; fuzzers/port scanners/ZAP/MobSF ultra) and its evidence is `confirmed*` (several tools emit High, while Nuclei/ZAP findings without captured evidence are capped at Medium/Medium — `internal/integrations/nuclei.go:216-222`, `internal/integrations/zap.go:692`); `jsluice`'s native stage reuses the wrapper-tagged `ModuleConfig.Jsluice` field (`pkg/models/scan.go:359`), so its profiles come from the wrapper defaults (advanced+).

## Category legend

**Passive recon & intel** collects foundation-stage intelligence that needs little or no target-generated traffic (DNS/IP/registry/BGP/certificate/archive/email-auth signals, favicon/DoH/bucket probes, homepage comment and social-link mining); **HTTP/TLS & header posture** covers observed-response checks of headers, cookies, TLS, technology signals, and related passive header/JWT/H2 fingerprints; **Discovery & enumeration** builds the attack surface later stages consume (endpoint crawling and param classification, subdomain/zone enumeration and takeover checks, sensitive-path, vhost, and port discovery); **API, auth & browser surface** probes schema-, auth-, session-, CORS/method-, and browser-facing surface (OpenAPI/GraphQL, OAuth/SAML/SOAP, AuthZ/IDOR, CSRF/WebSocket/postMessage/service-worker checks); **Exposure & misconfiguration probes** are bounded read-only probes for exposed files, consoles, debug surfaces, and version/CVE signatures; **Active injection & differentials** runs payload/differential/timing/smuggling confirmations against discovered parameters and endpoints; **Secrets, dependencies & local code** scans fetched/local material for secrets and vulnerable dependencies (including the unscored local-code appendix); **External integrations** is the single package that runs named external binaries and the Wave-2 wrapper registry with embedded native fallbacks; **Platform support & workflow** collects the non-stage libraries and command backends — orchestration, transport/budget/scope guards, dedup/scoring/reporting/storage/config, and the bench/import/diff/drift/feeds/notify utilities.

## Summary counts

Total packages: **113**. Stage entries in the `buildPipeline` literal: **101**, mapping to **91** distinct packages (`headers` and `authz` back two stages each; `integrations` backs nine named stages, and also the appended wrapper stages). Every other package is support.

| Axis | Count |
|---|---:|
| Stage-wired packages (`stage + module`) | 91 |
| Indirectly wired support packages | 22 |
| DEAD / unwired packages | 0 |
| Support (`n/a (support)` evidence) | 22 |
| Evidence: confirmed | 17 |
| Evidence: confirmed* (mixed; highest tier confirmed) | 26 |
| Evidence: capped | 48 |
| Stages with a declared pipeline budget (Cap column) | 45 |

### By category

| Category | Packages |
|---|---:|
| Passive recon & intel | 19 |
| HTTP/TLS & header posture | 9 |
| Discovery & enumeration | 14 |
| API, auth & browser surface | 18 |
| Exposure & misconfiguration probes | 10 |
| Active injection & differentials | 15 |
| Secrets, dependencies & local code | 5 |
| External integrations | 1 |
| Platform support & workflow | 22 |
| **Total** | **113** |

### By profile (package-level defaults)

| Profiles | Packages |
|---|---:|
| safe, advanced, ultra | 35 |
| advanced, ultra | 51 |
| advanced, ultra + adversarial gate | 2 |
| ultra | 1 |
| safe+ (AuthZ); advanced+ (IDOR) | 1 |
| mixed (per-tool) | 1 |
| all (support) | 22 |

## Matrix

### Passive recon & intel (19)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/archiveurls` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | 3 |
| `internal/bgp` | Passive recon & intel | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/bucket` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/certhistory` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/certsan` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/commentminer` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | 2 |
| `internal/csprecon` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/dnsaudit` | Passive recon & intel | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/dnsintel` | Passive recon & intel | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/doh` | Passive recon & intel | safe, advanced, ultra | on | confirmed | stage + module | — |
| `internal/emailauth` | Passive recon & intel | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/emailharv` | Passive recon & intel | safe, advanced, ultra | on | confirmed | stage + module | — |
| `internal/favicon` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/ipintel` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/leak` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/originip` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | 3 |
| `internal/rdap` | Passive recon & intel | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/recon` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/socialhijack` | Passive recon & intel | safe, advanced, ultra | on | capped | stage + module | — |

### HTTP/TLS & header posture (9)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/clickjack` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed | stage + module | — |
| `internal/cookieprefix` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed | stage + module | — |
| `internal/h2fp` | HTTP/TLS & header posture | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/headers` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/jwtplus` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/policyheaders` | HTTP/TLS & header posture | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/sri` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed | stage + module | — |
| `internal/technology` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed | stage + module | — |
| `internal/tls` | HTTP/TLS & header posture | safe, advanced, ultra | on | confirmed* | stage + module | — |

### Discovery & enumeration (14)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/axfrplus` | Discovery & enumeration | advanced, ultra | off | confirmed | stage + module | — |
| `internal/brokenlink` | Discovery & enumeration | safe, advanced, ultra | on | confirmed | stage + module | 22 |
| `internal/dirs` | Discovery & enumeration | advanced, ultra | off | confirmed* | stage + module | — |
| `internal/endpoints` | Discovery & enumeration | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/gfclassify` | Discovery & enumeration | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/hiddenparams` | Discovery & enumeration | advanced, ultra | off | capped | stage + module | 64 |
| `internal/nsecwalk` | Discovery & enumeration | advanced, ultra | off | capped | stage + module | — |
| `internal/params` | Discovery & enumeration | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/portscan` | Discovery & enumeration | ultra | off | confirmed* | stage + module | — |
| `internal/subdomains` | Discovery & enumeration | advanced, ultra | off | confirmed | stage + module | — |
| `internal/subpermute` | Discovery & enumeration | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/takeover` | Discovery & enumeration | advanced, ultra | off | confirmed* | stage + module | — |
| `internal/takeoverplus` | Discovery & enumeration | advanced, ultra | off | confirmed | stage + module | — |
| `internal/vhost` | Discovery & enumeration | advanced, ultra | off | capped | stage + module | 13 |

### API, auth & browser surface (18)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/api` | API, auth & browser surface | safe, advanced, ultra | on | confirmed* | stage + module | — |
| `internal/apiconsole` | API, auth & browser surface | advanced, ultra | off | confirmed* | stage + module | 12 |
| `internal/apiversion` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | 11 |
| `internal/authz` | API, auth & browser surface | safe+ (AuthZ); advanced+ (IDOR) | on* | capped | stage + module | — |
| `internal/cors` | API, auth & browser surface | advanced, ultra | off | confirmed | stage + module | — |
| `internal/corsplus` | API, auth & browser surface | advanced, ultra | off | confirmed | stage + module | 12 |
| `internal/csrf` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | — |
| `internal/cswsh` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | — |
| `internal/graphqlfp` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | 8 |
| `internal/graphqlschema` | API, auth & browser surface | advanced, ultra | off | confirmed | stage + module | 3 |
| `internal/jwtconfirm` | API, auth & browser surface | advanced, ultra + adversarial gate | off | capped | stage + module | 7 |
| `internal/methods` | API, auth & browser surface | advanced, ultra | off | confirmed* | stage + module | — |
| `internal/oauth` | API, auth & browser surface | advanced, ultra | off | confirmed* | stage + module | 6 |
| `internal/oauthpack` | API, auth & browser surface | advanced, ultra | off | confirmed | stage + module | 17 |
| `internal/postmessage` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | 6 |
| `internal/saml` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | 5 |
| `internal/soap` | API, auth & browser surface | advanced, ultra | off | confirmed | stage + module | 10 |
| `internal/swscope` | API, auth & browser surface | advanced, ultra | off | capped | stage + module | 6 |

### Exposure & misconfiguration probes (10)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/actuator` | Exposure & misconfiguration probes | advanced, ultra | off | confirmed* | stage + module | 14 |
| `internal/backup` | Exposure & misconfiguration probes | advanced, ultra | off | confirmed* | stage + module | 72 |
| `internal/backupplus` | Exposure & misconfiguration probes | advanced, ultra | off | capped | stage + module | 62 |
| `internal/cvepack` | Exposure & misconfiguration probes | advanced, ultra | off | capped | stage + module | 3 |
| `internal/debugmethods` | Exposure & misconfiguration probes | advanced, ultra | off | confirmed | stage + module | 8 |
| `internal/debugpages` | Exposure & misconfiguration probes | advanced, ultra | off | confirmed | stage + module | 10 |
| `internal/exposedconfig` | Exposure & misconfiguration probes | advanced, ultra | off | confirmed* | stage + module | 14 |
| `internal/exposedgit` | Exposure & misconfiguration probes | advanced, ultra | off | confirmed* | stage + module | 4 |
| `internal/faviconplus` | Exposure & misconfiguration probes | advanced, ultra | off | capped | stage + module | 9 |
| `internal/wafdetect` | Exposure & misconfiguration probes | advanced, ultra | off | capped | stage + module | 5 |

### Active injection & differentials (15)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/active` | Active injection & differentials | advanced, ultra | off | confirmed* | stage + module | — |
| `internal/cachedeception` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 8 |
| `internal/crlf` | Active injection & differentials | advanced, ultra | off | confirmed* | stage + module | 24 |
| `internal/difforacle` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 8 |
| `internal/encodepoly` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 13 |
| `internal/forbiddenbypass` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 24 |
| `internal/h2smuggle` | Active injection & differentials | advanced, ultra + adversarial gate | off | capped | stage + module | 5 |
| `internal/lfipack` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 20 |
| `internal/nosqlexpand` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 18 |
| `internal/ppollute` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 6 |
| `internal/redirectpack` | Active injection & differentials | advanced, ultra | off | confirmed* | stage + module | 102 |
| `internal/ssti` | Active injection & differentials | advanced, ultra | off | confirmed* | stage + module | 48 |
| `internal/sstiexpand` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 24 |
| `internal/timeoracle` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 11 |
| `internal/verbtamper` | Active injection & differentials | advanced, ultra | off | capped | stage + module | 21 |

### Secrets, dependencies & local code (5)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/codesecrets` | Secrets, dependencies & local code | safe, advanced, ultra | on | capped | stage + module | — |
| `internal/deps` | Secrets, dependencies & local code | advanced, ultra | off | confirmed* | stage + module | — |
| `internal/jsluice` | Secrets, dependencies & local code | advanced, ultra | off | capped | stage + module | 9 |
| `internal/jssecrets` | Secrets, dependencies & local code | advanced, ultra | off | capped | stage + module | 9 |
| `internal/secrets` | Secrets, dependencies & local code | advanced, ultra | off | confirmed* | stage + module | — |

### External integrations (1)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/integrations` | External integrations | mixed (per-tool) | off* | confirmed* | stage + module | 180 (Dalfox only) |

### Platform support & workflow (22)

| Package | Category | Profiles | Default | Evidence | Wired via | Cap |
|---|---|---|---|---|---|---:|
| `internal/adaptive` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/auth` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/bench` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/config` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/crawler` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/diff` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/drift` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/evidence` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/feeds` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/findings` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/fpmatch` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/http` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/importx` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/notify` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/oob` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/reporting` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/route` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/scanner` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/schedule` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/scope` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/scoring` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |
| `internal/storage` | Platform support & workflow | all (support) | n/a (support) | n/a (support) | indirect | — |

## DEAD / unwired shortlist

**None — 0 packages.** Every one of the 113 packages has at least one non-test importer, and `go list -deps ./cmd/anpu` lists all 113 internal packages as dependencies of the binary: 91 are referenced directly by `buildPipeline` stages in `cmd/anpu/pipeline_stages.go`, and the remaining 22 (the support packages below) are imported by `cmd/anpu` command code or by stage packages. There is no package whose only references are its own tests.

## Support / infrastructure shortlist

These 22 packages are not stages; they exist to run, guard, score, store, or report the pipeline (and the non-`scan` commands). Listed one line each, with their principal non-test importer as wiring evidence:

| Package | Why it exists | Imported by (non-test) |
|---|---|---|
| `adaptive` | Classifies the discovered surface after Discovery so injection/backup stages can skip static-marketing targets that cannot pay off (fail-open otherwise). | `internal/active/scanner.go`, `internal/backup/scanner.go` |
| `auth` | Loads and validates opt-in operator credentials (flags/YAML) and applies them to requests; anonymous is the default. | `cmd/anpu/scan.go` |
| `bench` | Honesty benchmark harness (`anpu bench`): measures hits/misses against the planted-signal fixture and reports what was NOT detected. | `cmd/anpu/bench.go` |
| `config` | Loads and merges `anpu.yaml` with CLI flags (flags win). | `cmd/anpu/scan.go`, `cmd/anpu/targets.go` |
| `crawler` | Bounded same-host GET-only crawler library used by endpoint discovery (and the Katana integration) to build the endpoint list. | `internal/endpoints/discovery.go`, `internal/integrations/katana.go` |
| `diff` | Compares two completed scans (history IDs or JSON reports) into added/removed/changed findings, endpoints, and technologies. | `cmd/anpu/diff.go`, `cmd/anpu/serve.go` |
| `drift` | Baseline drift monitor: diffs a current report against an authorized baseline and verifies parser pins (`anpu drift`). | `cmd/anpu/drift.go` |
| `evidence` | Shared corroboration primitives for sentinel/differential engines: ledger-charged fetching through the guarded client, nonce/sentinel generation, distinct-family counting, and the pure confirmation predicate. | `internal/integrations/dalfox.go`, `internal/redirectpack/scanner.go`, `internal/ssti/scanner.go`, `internal/crlf/scanner.go` |
| `feeds` | Keyless threat-intel lookups (CISA KEV cache, EPSS, GitHub Advisories, URLhaus/ThreatFox reputation) that annotate findings (`anpu feeds`). | `cmd/anpu/doctor.go`, `cmd/anpu/feeds.go` |
| `findings` | Finding normalization and deduplication: merges same-issue results from native/Nuclei/ZAP engines while preserving every source reference. | `cmd/anpu/scan.go`, `cmd/anpu/watch.go` |
| `fpmatch` | Shared false-positive matching primitives (soft-404/app-shell baselines, WAF block-page vetoes, body similarity) used by exposure and active stages. | `internal/active/soft404.go`, `internal/actuator/scanner.go` |
| `http` | Shared HTTP client and guards: SSRF/local-network refusal, redirect limits, per-tool request-budget ledger, rate limiting, proxy pool, and ghost transport. | `cmd/anpu/client.go`, `cmd/anpu/level.go` |
| `importx` | Parsers that normalize Burp XML / ZAP JSON / HAR captures into ANPU findings for `anpu import` (import-only, no traffic). | `cmd/anpu/import.go` |
| `notify` | Watch-mode notification fan-out (generic/Slack webhooks, Discord, Telegram) for scan-diff alerts. | `cmd/anpu/watch.go` |
| `oob` | Opt-in interactsh out-of-band callback session that turns blind SSRF/XXE/Log4Shell probes into confirmed callbacks. | `cmd/anpu/scan.go` |
| `reporting` | Report rendering: HTML, JSON, SARIF, CSV, Markdown, and JUnit exports plus the terminal summary UI. | `cmd/anpu/reports.go`, `cmd/anpu/root.go` |
| `route` | Route-shape classifier that samples 3–5 endpoints per normalized shape so the Active engine bounds request volume on large surfaces. | `internal/active/scanner.go` |
| `schedule` | Minimal 5-field cron parser for `anpu watch --cron`. | `cmd/anpu/watch.go` |
| `scanner` | Scanner boundary and pipeline orchestrator: `Scanner` interface, stage/phase types, target validation, and the shared budget-ledger helper (`ChargeBudget`). | `cmd/anpu/client.go`, `cmd/anpu/pipeline_stages.go` |
| `scope` | Operator target allowlist (`--scope-file`): hard-stops the scan before any request when the target is off-scope. | `cmd/anpu/scan.go` |
| `scoring` | Deterministic risk scoring: per-finding severity × confidence scores with explanations, and the aggregate grade (only grade-confirmed findings drive the numerator). | `cmd/anpu/scan.go` |
| `storage` | SQLite persistence for scan history (`anpu history`/`show`/`diff`/`serve` read from it). | `cmd/anpu/diff.go`, `cmd/anpu/drift.go` |

## Classification notes

- **Info-only "High" findings are `capped`, not `confirmed`.** Packages such as `archiveurls`, `certsan`, `csprecon`, `favicon`, `faviconplus`, `gfclassify`, `graphqlfp`, `h2fp`, `ipintel`, `nsecwalk`, `params`, `policyheaders`, and `saml` emit their High-confidence findings at Info severity (e.g. `internal/policyheaders/scanner.go:102-104`); `AggregateScore` skips Info findings (`internal/scoring/scoring.go:129-131`), so they never move the grade on their own. `originip` and `recon` are capped for the same reason: their only non-Info findings are Low/Medium (`internal/originip/scanner.go:155-156`, `internal/recon/recon.go:114-115`).
- **Severity/confidence pairs vs `docs/scanners.md`.** The engine matrix in `docs/scanners.md` writes claims as severity/confidence. Since the 2026-12-10 backup sharpening, `backup` confirms at High/High on format proof plus a second signal and otherwise emits Medium/Medium candidates — the mixed case, read as `confirmed*` here (its pre-sharpening status-only High/Medium tier is retired); the Critical/High SSTI claim in that doc is the `active` engine's `ssti-math-probe` rule, while the separate `sstiexpand` pack tops out at Medium confidence (`internal/sstiexpand/scanner.go:122`); the newer `ssti` math-differential corroboration stage confirms at High/High (≥3 distinct evaluated probes + product-free reflected baseline + clean control) and otherwise emits Medium/Medium candidates, so it reads `confirmed*` here like `redirectpack`; the newer `crlf` header-injection corroboration stage confirms at High/High (2 distinct exact header splits + probe-header-free reflected baseline + clean attempted control) and otherwise emits Medium/Medium candidates on partial splits (body-only echo emits nothing), so it also reads `confirmed*`.
- **`codesecrets` is `capped` by scope, not by confidence alone:** its findings are stamped `ScopeLocalCode` (`internal/codesecrets/scanner.go:173`) and are partitioned into the unscored appendix, never into `risk_score` (`pkg/models/finding.go:103-118`, `pkg/models/scan.go:549-554`). It is enabled on all profiles but only emits when `ANPU_CODE_DIR` points at a local checkout.
- **Adversarial runtime gates** sit on top of profile defaults for `h2smuggle` and `jwtconfirm` (both skip unless `Modules.Adversarial` is set — `internal/h2smuggle/scanner.go:68`, `internal/jwtconfirm/scanner.go:53`); inside `active`, only the hazardous rule subset is adversarial-gated (`internal/active/scanner.go:145-146`).
- **`dnsintel` is `confirmed*` on one path:** its AXFR probe emits Critical/Confirmed on success (`internal/dnsintel/dnsintel.go:219-220`); most of its other findings are Info intel. `portscan` is `confirmed*` via its per-port severity map (`internal/portscan/portscan.go:73-81`) with Info findings for plain 80/443.

See also [Scanner and Engine Reference](scanners.md), [Request-budget coverage](budget-coverage.md), [Risk scoring](scoring.md), and the [CLI reference](cli.md).
