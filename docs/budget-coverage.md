# Request-budget coverage map (as of v0.5.11)

Generated offline; generator script not committed. Re-verified 2026-12-13 against `cmd/anpu/pipeline_stages.go` at `b7c37be` (post-#146): all 43 declared caps unchanged. PR-F (2026-12-14, SSTI): one new declared cap (`SSTI` 48, below) — 44 declared caps total, all pre-existing caps unchanged. CRLF adoption (2026-12-15): one new declared cap (`CRLF` 24, below) — 45 declared caps total, all pre-existing caps unchanged.

**Method**: stages from `cmd/anpu/pipeline_stages.go` `Stage.Budget`; parity status from `*_parity_test.go` files next to each scanner (httptest + Ledger.Count == hits invariant).

| Stage | Declared cap | Parity-covered |
| ----- | ------------ | -------------- |
| `ArchiveURLs` (archiveurls) | 3 | yes |
| `CommentMiner` (commentminer) | 2 | yes |
| `BrokenLink` (brokenlink) | 22 | yes |
| `OriginIP` (originip) | 3 | yes |
| `Backup` (backup) | 72 | yes |
| `ExposedGit` (exposedgit) | 4 | yes |
| `ExposedConfig` (exposedconfig) | 14 | yes |
| `Actuator` (actuator) | 14 | yes |
| `DebugPages` (debugpages) | 10 | yes |
| `OAuthAnalyzer` (oauth) | 6 | yes |
| `SAMLMetadata` (saml) | 5 | yes |
| `PostMessage` (postmessage) | 6 | yes |
| `JSSecrets` (jssecrets) | 9 | yes |
| `Jsluice` (jsluice) | 9 | yes |
| `HiddenParams` (hiddenparams) | 64 | yes |
| `VerbTamper` (verbtamper) | 21 | yes |
| `CacheDeception` (cachedeception) | 8 | yes |
| `ForbiddenBypass` (forbiddenbypass) | 24 | yes |
| `APIVersion` (apiversion) | 11 | yes |
| `APIConsole` (apiconsole) | 12 | yes |
| `VHost` (vhost) | 13 | yes |
| `GraphQLFP` (graphqlfp) | 8 | yes |
| `GraphQLSchema` (graphqlschema) | 3 | yes |
| `SSTIExpand` (sstiexpand) | 24 | yes |
| `SSTI` (ssti) | 48 | yes |
| `CRLF` (crlf) | 24 | yes |
| `NoSQLExpand` (nosqlexpand) | 18 | yes |
| `H2Smuggle` (h2smuggle) | 5 | yes |
| `RedirectPack` (redirectpack) | 102 | yes |
| `LFIPack` (lfipack) | 20 | yes |
| `CVEPack` (cvepack) | 3 | yes |
| `CORSPlus` (corsplus) | 12 | yes |
| `BackupPlus` (backupplus) | 62 | yes |
| `FaviconPlus` (faviconplus) | 9 | yes |
| `DebugMethods` (debugmethods) | 8 | yes |
| `EncodePoly` (encodepoly) | 13 | yes |
| `DiffOracle` (difforacle) | 8 | yes |
| `Soap` (soap) | 10 | yes |
| `Wafdetect` (wafdetect) | 5 | yes |
| `Oauthpack` (oauthpack) | 17 | yes |
| `Ppollute` (ppollute) | 6 | yes |
| `Swscope` (swscope) | 6 | yes |
| `Timeoracle` (timeoracle) | 11 | yes |
| `Jwtconfirm` (jwtconfirm) | 7 | yes |
| `Dalfox` (dalfox, embedded fallback) | 180 | yes |

**Summary:** 45/45 stages have fixture-level parity tests.

Dalfox note (2026-12-10): the stage previously declared no `Stage.Budget` (surface-scaling, like Active). The cap is now the embedded corroboration worst case on advanced — 10 targets (`dalfoxMaxTargets`) × 3 params/target (`dalfoxMaxParamsPerTarget`) × 6 requests/param (baseline + primary/second/variant/double-encoded probes + encoded control) = 180. The mined-param path is bounded lower (6 spray + 6 pages × 3 params × 5 probes ≤ 96). External-binary dalfox requests are issued by the binary itself and are not ledger-counted; only embedded-fallback client requests are charged. Two bounds to know: (a) the 3-param cap takes the alphabetically first parameter names (sorted), so on URLs with more than three parameters the embedded fallback does not test later names (the Active engine still tests every parameter vector individually); (b) ultra targets up to 25 URLs (`dalfoxMaxTargets` ultra/deep; the `deep` alias normalizes to ultra) but the same flat 180 cap binds first on multi-parameter surfaces — single-parameter targets fit (25 × 6 = 150), heavier surfaces stop at the cap with a budget warning (warn-and-skip, completed findings preserved).

ExposedConfig note (2026-12-10): the cap rises 8 → 14 for the exposed-config/secrets probe list — 1 soft-404 control + 12 bounded probes (`/.svn/entries`, `/.hg/requires`, `/.bzr/README`, `/.env`, `/.env.local`, `/.env.production`, `/.DS_Store`, `/web.config`, `/docker-compose.yml`, `/.aws/credentials`, `/web.config.bak`, `/config.php.bak`) + 1 lazy site-root fetch (only on the first marker match, for app-shell suppression) = 14. Probes run against the single target base (not per endpoint/parameter), so the worst case is flat per scan. Previously the list was 6 probes (1 + 6 + 1 lazy root = 8). ExposedGit is unchanged at 4 (control + `/.git/HEAD` + `/.git/config`, with the `/HEAD` fallback inside the same cap).

RedirectPack note (2026-12-10): the cap rises 22 → 102 for the corroboration worst case — 6 targets (`redirectMaxTargets`, ranked by redirect-ish parameter priority then URL, deduplicated by path+parameter) × 1 param/target × 17 requests/param (1 baseline + 1 encoded control + 12 sentinel variants + 3 danger-scheme probes, the last only when no external redirect was observed). Previously the cap was 2 targets × a 10-payload pack (+ slack) = 22 with no baseline/control legs. Typical per-parameter spend is lower: danger probes are skipped once an external redirect is observed, and the allowlist-userinfo variants are omitted when the target host is unknown (10 variants then). Exhaustion warns and skips; a confirmation already earned (clean control + ≥2 families) is preserved, a confirmation without the control leg is never emitted.

SSTI note (2026-12-14, PR-F): the new `SSTI` stage declares 48 = corroboration worst case — 6 targets (`sstiMaxTargets`, ranked by template-rendered parameter priority then URL, deduplicated by path+parameter) × 1 param/target × 8 requests/param (1 random-marker baseline + 3 `{{a*b}}` probes + 3 `${a*b}` probes + 1 distinct-operand `{{a*b}}` control). Three probes per family (not one mixed set of three) because a real engine implements a single syntax family and must be able to reach the ≥3-distinct-evaluated confirmation threshold on its own family. A parameter whose baseline marker does not reflect costs only the baseline (1) and emits nothing. Exhaustion warns and skips; evaluation evidence already collected degrades to the candidate tier (a confirmation without a clean attempted control is never emitted). Parity: httptest hits == `Ledger.Count("SSTI")` (`internal/ssti/ssti_parity_test.go`).

CRLF note (2026-12-15): the new `CRLF` stage declares 24 = corroboration worst case — 6 targets (`crlfMaxTargets`, ranked by reflected-parameter priority then URL, deduplicated by path+parameter) × 1 param/target × 4 requests/param (1 random-marker baseline + 2 distinct CRLF `X-ANPU-<nonce>: <nonce>` probes + 1 third-nonce control). A parameter whose baseline marker does not reflect costs only the baseline (1) and emits nothing; body-only echo of a probe header line (no response header) emits nothing by design. Exhaustion warns and skips; split evidence already collected degrades to the candidate tier (a confirmation without a clean attempted control is never emitted). Parity: httptest hits == `Ledger.Count("CRLF")` (`internal/crlf/crlf_parity_test.go`).

Backup note (2026-12-10): the stage previously declared no `Stage.Budget` (an internal ≤60-probe cap plus 2 uncharged baseline/root fetches; no ledger charging and no parity test). The cap is now the declared worst case — 1 soft-404 control + 1 site-root fetch + 30 root probes (zip/tar/tar.gz/gzip/bzip2/7z/rar/sql/sql.gz/suffix families) + 4 endpoint bases × 10 suffixes = 72 — and every request is charged via `scanner.ChargeBudget` (parity: httptest hits == `Ledger.Count("Backup")`). Root families are probed first, then endpoint suffixes fill the remaining probe allowance, so canonical archive names never starve on endpoint-rich targets. Exhaustion warns and skips (completed probes' findings are preserved). The two exposedconfig-owned root paths (`/config.php.bak`, `/web.config.bak`) are partitioned out and never charged here.
