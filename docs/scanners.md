# Scanner and Engine Reference

ANPU combines built-in analyzers with an optional Nuclei integration. The scanner pipeline normalizes results into the shared finding model, deduplicates overlapping findings, scores them deterministically, and writes reports.

## Engine matrix

| Engine | What it checks | Profile scope | Activity | External dependency |
|---|---|---|---|---|
| Recon | DNS, robots.txt, sitemap.xml, security.txt, redirects, source maps | All | Passive | No |
| Technology | Server/framework/CMS/CDN/library signals (119 fingerprint entries), WordPress version/users/xmlrpc | All | Passive + ≤3 WP GETs | No |
| TLS | Certificate validity, expiry, hostname, protocols, HTTPS behavior | All | Passive | No |
| Headers | One posture finding with per-header checklist (CSP, framing, HSTS, XCTO, COOP/COEP/CORP, Referrer/Permissions-Policy) + present-but-weak quality rows + disclosure headers | All | Passive | No |
| Cookies | Secure, HttpOnly, SameSite attributes | All | Passive | No |
| Endpoints / Crawler | Same-host pages, links, forms, scripts, API/path references | All | Bounded GETs | No |
| SRI | Subresource Integrity for cross-origin scripts/styles | All | Passive | No |
| DNSIntel | Passive DNS enumeration (MX/NS/TXT/SPF/DMARC; SPF/DMARC/MX lookup failures warn — unknown state, never read as absence, SPF-unknown only when MX/IP present; missing-SPF/DMARC fire only on NXDOMAIN/NODATA or answered records) | All | Passive | No |
| IPIntel | Reverse PTR, cloud provider, ASN + IP RDAP | All | Passive | No |
| RDAP | Domain registration (registrar, creation/expiry) via RDAP | All | Passive | No |
| Leak | Private IP / internal host leak in headers/body | All | Passive | No |
| Favicon | Favicon mmh3 hash pivot | All | Passive | No |
| DoH | DNS-over-HTTPS endpoint exposure | All | Passive | No |
| Bucket | Cloud bucket existence probe (S3/Azure/GCS) | All | Passive | No |
| BGP | BGP prefix + RPKI hint via BGPView | All | Passive | No |
| Subdomains | CT logs + Common Crawl, urlscan, CertSpotter, hackertarget, Anubis-DB; permutations (advanced+); DNS brute-force (ultra) | Advanced/Ultra | Passive + bounded DNS | No |
| Takeover | 21 provider fingerprints + dangling-CNAME (NXDOMAIN) catch-all | Advanced/Ultra | Bounded GETs | No |
| API | Auto-discovers openapi.json/swagger and GraphQL introspection at well-known paths; explicit --openapi/--graphql supported | All | Bounded GETs | No |
| AuthZ | Two-identity comparison when creds given; anonymous forced-browsing of sensitive endpoints otherwise (safe-profile anonymous probing as designed) | All | Bounded GETs | No |
| PortScan | TCP connect scan of common service ports | Ultra | Active | No |
| Naabu | Fast port scan (embedded, external optional) | Ultra when available | Active | Naabu binary (optional) |
| DNSx | DNS toolkit (embedded, external optional) | Advanced/Ultra when available | Passive | dnsx binary (optional) |
| Dirs | Sensitive-path probing with soft-404 baseline | Advanced/Ultra | Active | No |
| Secrets | API-key/token/private-key patterns + chunk + fetched-sourcemap scan, JS route mining, email harvest | Advanced/Ultra | Active | No |
| CSRF | Missing CSRF tokens in forms | Advanced/Ultra | Active | No |
| Backup | Backup/archive file probing per endpoint + root archive/SQL/suffix families, magic-byte content confirmed | Advanced/Ultra | ≤72 GETs | No |
| Deps | Built-in advisory table + live OSV.dev lookup for npm/PyPI/Maven/Go package@version (Master: 150 cap, sorted before cap) | Advanced/Ultra | 1 batched POST | No (keyless) |
| Active | Safe active tests: XSS/SQLi/SSRF/path-traversal/bypass-403/blind + cache oracle + Master 8 injection families (LDAP, XPath, SSI, HPP, RFI, Code, Buffer, Formula) + rate-limit API4 | Advanced/Ultra | Active | No |
| CORS | Wildcard, reflection, and credential behavior | Advanced/Ultra | Active | No |
| Methods | `OPTIONS`/`Allow` behavior and live TRACE verification | Advanced/Ultra | Active | No |
| Nuclei | Profile-scoped external vulnerability templates | Advanced/Ultra when available | Active | Nuclei binary |
| Katana | External crawl (JS-heavy routes the built-in crawler misses) | Advanced/Ultra when available | Active | Katana binary |
| Httpx | External probe corroborating technology fingerprinting | Advanced/Ultra when available | Bounded GETs | httpx binary |
| Subfinder | Passive subdomain enumeration feeding Takeover | Advanced/Ultra when available | Passive | subfinder binary |
| Dalfox | XSS confirmation on discovered parameterized URLs; embedded fallback corroborates only in confirmable contexts (baseline + encoded/inert control — JS-escaped for the handler-string family — + second distinct payload; RCDATA/raw-text/script-data/non-navigational-URL/retained-event-handler/template/select/frameset reflections are candidate-only — JS strings in quoted, first-occurrence, known-handler attributes on start tags (global handlers confirm on ordinary elements as before; the element-scoped SVG animation handlers `onbegin`/`onend`/`onrepeat` confirm only on animate/animatemotion/animatetransform/set inside an `<svg>` ancestor, `onzoom` stays candidate on every element (no current dispatch evidence), and a scoped handler on any other element — or an animation handler without `<svg>` ancestry — stays a candidate; P0-1 fixed in PR-C under the prefix-scan svg-depth approximation (see the XSS section below)), and JS positions in double-escaped script content past the comment line and outside any JS comment, do confirm) and mines params when none exist | Advanced/Ultra | Active | dalfox binary (optional; embedded fallback otherwise) |
| Params | Query-parameter classification (sqli/xss/ssrf/idor/redirect/lfi/rce/ssti) | All | Passive | No |
| ZAP | Full scan via Docker/zap.sh when present; embedded passive checks (clickjacking, robots, mixed content, error pages) otherwise | Ultra when available | Active | Docker or ZAP (optional) |
| ArchiveURLs | Live-page URL + param corpus (homepage/robots/JS) | All | ≤3 GETs | No |
| CertSAN | TLS certificate SAN subdomain signal | All | 0 HTTP (TLS handshake) | No |
| EmailHarv | Homepage email harvest, placeholders filtered | All | 1 GET | No |
| DNSAudit | DNSSEC/CAA/DANE posture | All | DNS-only | No |
| EmailAuth | SPF/DMARC/DKIM (3 selectors)/BIMI/TLS-RPT + MTA-STS | All | DNS + ≤1 GET | No |
| CSPRecon | CSP host-source subdomain extraction | All | 1 GET | No |
| SocialHijack | Dangling social profile links (HEAD verify, max 5) | All | 1 GET + ≤5 HEAD | No |
| CommentMiner | Interesting HTML comments, control-subtracted | All | ≤2 GETs | No |
| BrokenLink | Same-host broken links, soft-404 baseline | All | ≤22 reqs (10 links) | No |
| OriginIP | Origin-IP signals (CNAME/DNS/direct-IP title) | All | ≤3 GETs | No |
| ExposedGit | Exposed .git, content-pattern corroborated (HEAD pattern + config `[core]`/`[remote]`/`url=`), detection-only (never fetches objects) | Advanced/Ultra | ≤4 GETs | No |
| ExposedConfig | Exposed SVN/HG/BZR/ENV/DS_Store + config dumps (`web.config`, compose, cloud credentials, `.bak`), content-pattern confirmed | Advanced/Ultra | ≤14 GETs | No |
| Actuator | Spring Actuator pack (heapdump HEAD-only, never downloaded) | Advanced/Ultra | ≤14 reqs | No |
| DebugPages | Laravel/Telescope/phpinfo/server-status/trace/elmah/pprof-index | Advanced/Ultra | ≤10 GETs | No |
| OAuthAnalyzer | OIDC discovery + implicit-flow check, endpoints harvested | Advanced/Ultra | ≤6 GETs | No |
| SAMLMetadata | SAML EntityDescriptor + SSO endpoint harvest | Advanced/Ultra | ≤5 GETs | No |
| CSWSH | WebSocket handshake with foreign Origin (0 frames sent) | Advanced/Ultra | ≤4 raw dials | No |
| PostMessage | postMessage listener/sink static analysis | Advanced/Ultra | ≤6 GETs | No |
| JSSecrets | JS secret 40+ regex pack, values masked, never validated | Advanced/Ultra | ≤9 GETs | No |
| Jsluice | Native jsluice port: greedy quoted-string URL harvest + browser-style joinery, 14-pattern secret pack (upstream archived, technique ported not wrapped) | Advanced/Ultra | ≤9 GETs | No |
| HiddenParams | Hidden-param miner, 30-name wordlist, dual baseline | Advanced/Ultra | ≤64 GETs | No |
| VerbTamper | Method-tampering bypass on denied endpoints, denial baseline | Advanced/Ultra | ≤21 reqs | No |
| CacheDeception | Deceptive-suffix matrix + cache HIT check | Advanced/Ultra | ≤8 GETs | No |
| ForbiddenBypass | Header/path 403-bypass matrix, dual baseline | Advanced/Ultra | ≤24 GETs | No |
| TakeoverPlus | 30 dnsReaper-family sigs, CNAME + body required | Advanced/Ultra | ≤20 hosts | No |
| Clickjack | X-Frame-Options + CSP frame-ancestors analysis | All | ≤3 GETs | No |
| PolicyHeaders | HSTS preload readiness when HSTS is present (presence gaps live in the Headers posture finding) | All | 1 GET | No |
| CookiePrefix | __Host-/__Secure- attribute rule audit | All | ≤3 GETs | No |
| APIVersion | Sibling API version fuzz + endpoint harvest | Advanced/Ultra | ≤11 reqs | No |
| APIConsole | GraphiQL/Altair/RapiDoc/Redoc walk + schema harvest | Advanced/Ultra | ≤12 GETs | No |
| VHost | Bounded vhost discovery via Host override, 12 names | Advanced/Ultra | ≤13 GETs | No |
| GraphQLFP | Typename probe + engine identify, endpoints harvested | Advanced/Ultra | ≤8 reqs | No |
| GraphQLSchema | Introspection disclosure test, read-only | Advanced/Ultra | ≤3 reqs | No |
| JWTPlus | Observed-JWT decode (none/kid/jku/exp), never replayed | All | 1 GET | No |
| SSTIExpand | 10-engine benign-math differential | Advanced/Ultra | ≤24 GETs | No |
| SSTI | Math-differential corroboration over `internal/evidence`: random-marker baseline reflected raw + 3×`{{a*b}}` + 3×`${a*b}` probes (random 5-digit operands) + distinct-operand control; ≥3 distinct evaluated products with clean baseline/control confirm (see SSTI confirmation below) | Advanced/Ultra | ≤48 GETs | No |
| CRLF | Header-injection corroboration over `internal/evidence`: random-marker baseline reflected raw in body and free of probe headers + 2 distinct CRLF probes (`marker\r\nX-ANPU-<nonce>: <nonce>`, crypto-random nonces) + third-nonce control; both probes splitting into their exact response header with clean baseline/control confirm (see CRLF confirmation below) | Advanced/Ultra | ≤24 GETs | No |
| NoSQLExpand | Operator differential, no extraction | Advanced/Ultra | ≤18 GETs | No |
| H2Smuggle | H2 desync safe-subset timing, adversarial-gated | Advanced/Ultra + adversarial | ≤5 reqs | No |
| H2FP | H2 ALPN + H3 Alt-Svc fingerprint | All | ≤1 req | No |
| RedirectPack | Corroboration pack (baseline + encoded control + 12 sentinel variants incl. backslash/encoding/allowlist-userinfo), no-follow browser-equivalent Location classification | Advanced/Ultra | ≤102 GETs | No |
| LFIPack | Traversal/wrapper pack, marker + differential | Advanced/Ultra | ≤20 GETs | No |
| CVEPack | Version-signature mapping + inert Spring differential | Advanced/Ultra | ≤3 GETs | No |
| CORSPlus | Null/evil/subdomain credentialed matrix | Advanced/Ultra | ≤12 GETs | No |
| CertHistory | crt.sh age + subdomain harvest (target untouched) | All | 1 logical archive req (bounded retries; session-cached) | No |
| AXFRPlus | Zone-transfer sweep across all NS (names only) | Advanced/Ultra | DNS-only | No |
| SubPermute | Offline permutation + DNS confirm | All | ≤50 DNS | No |
| BackupPlus | 30-suffix vendored expansion | Advanced/Ultra | ≤62 GETs | No |
| FaviconPlus | 8-path icon sweep + hash groups | Advanced/Ultra | ≤9 GETs | No |
| DebugMethods | DEBUG/TRACE/TEST live probes, empty bodies | Advanced/Ultra | ≤8 reqs | No |
| EncodePoly | Encoding canary matrix, no exploit payloads | Advanced/Ultra | ≤13 GETs | No |
| DiffOracle | Boolean oracle differential, repeat-stable | Advanced/Ultra | ≤8 GETs | No |
| GFClassify | GF-pattern classifier, fully offline | All | 0 reqs | No |
| Soap | SOAP/WSDL discovery + op harvest, no envelope POSTs | Advanced/Ultra | ≤10 GETs | No |
| Nsecwalk | NSEC chain walk (40 hops), NSEC3 detect | Advanced/Ultra | DNS-only | No |
| Wafdetect | Canary block-behavior matrix + vendor ID | Advanced/Ultra | ≤5 GETs | No |
| Oauthpack | redirect_uri confusion pack, Location inspected never followed | Advanced/Ultra | ≤17 reqs | No |
| Ppollute | Deep-merge sink + URL/message source static match | Advanced/Ultra | ≤6 GETs | No |
| Swscope | Root-scope and foreign importScripts review | Advanced/Ultra | ≤6 GETs | No |
| Timeoracle | Median-gated sleep differential, repeat-stable | Advanced/Ultra | ≤11 GETs | No |
| Jwtconfirm | Unsigned-token acceptance differential (adversarial) | Advanced/Ultra + adversarial | ≤7 reqs | No |
| Schematype | Schema type-confusion probes (query + JSON body) | Advanced/Ultra (Active) | ≤5/vector | No |
| Schemarequired | Required-param omission differential | Advanced/Ultra (Active) | ≤3/vector | No |
| Schemacontent | Content-Type confusion with garbage-type control | Advanced/Ultra (Active) | ≤4/vector | No |
| Codesecrets | Local tfstate/env/docker/k8s secrets + misconfigs | All (needs ANPU_CODE_DIR) | 0 reqs, ≤300 files | No |
| SBOM | CycloneDX 1.4 inventory from resolved deps (Deps artifact) | Whenever Deps resolves | 0 extra reqs | No |

Exact module enablement can also be controlled through `anpu.yaml`. See [configuration.md](configuration.md).

NSEC walking honors `ANPU_DNS_RESOLVER` (host or `host:port`, default `8.8.8.8`) so labs can point it at an internal resolver; nameserver hostnames are resolved through it before dialing.

Wave 0 infra: `internal/integrations/registry.go` holds install recipes for 80+ free external binaries (`anpu tools install <name>`); `internal/http/budget.go` is the global per-tool request budget ledger consulted before payload-pack expansion; `internal/scope/scope.go` enforces `--scope-file` with a hard stop before any request. Every new probe follows house style: explicit request budget, baseline-subtract, echo-guard, warn-and-skip (never fatal).

## Wave 2 — external wrappers

All 84 free binaries run through one data-driven runner (`internal/integrations/generic.go` + `specs.go`): real CLI vectors with read-only/bounded flags, timeout + 2MB output caps, structured parsing where output shapes are stable (ffuf/gobuster/wfuzz/dirsearch hits, nikto lines, nmap/masscan/rustscan ports, wpscan/semgrep/trivy/osv/grype/searchsploit JSON, openredirex `[FOUND]` chains → Medium, dotdotpwn `VULNERABLE!` verdicts → High), plus URL/host mining and a summary finding carrying the exact repro command. openredirex runs stdin URLs at `-c 10`; dotdotpwn runs the http-module read-only confirm (`-f /etc/hosts` + `-k localhost` per upstream EXAMPLES, depth 4, adversarial-gated) and keeps its own run report in its Reports directory. **Zero installs needed:** when a binary is absent (or `--auto-install` fails), the stage runs its embedded native fallbacks (`specs.go: embeddedFallbacks`) — e.g. ffuf → Dirs+BackupPlus, subzy → Takeover+TakeoverPlus, jsluice → the native Jsluice port + secrets pack — and names them in an `*-embedded` finding. Fallbacks already enabled as native stages are filtered out at pipeline build, so nothing probes twice; a fully covered stage disables with an install pointer. Missing prerequisites (`ANPU_CODE_DIR`, parameterized URL) warn-and-skip; mass-DNS resolvers default to public DNS; adversarial tools need `--adversarial --confirm-authorized`. The 9 remaining manual-recipe tools (ssrfmap, nosqlmap, graphqlmap, jwt_tool, hakoriginfinder, jsluice, anew, massdns, mobsf) run as embedded-only stages — ANPU never guesses their CLI flags. Per-tool request budgets are enforced globally via the ledger (`hiddenparams` 64, `backupplus` 62, `apiversion` 11, `apiconsole` 12). Toggles live in `ModuleConfig` `wrapper` tags (`--only ffuf`, `external:` YAML map). `anpu tools install <name>` (or `--all --yes`, or `--auto-install` mid-scan) adds full binary depth, verified on PATH/Go-bin including `go env`-based detection when `GOPATH` is unset. Genuinely non-embeddable: screenshots (need headless Chrome), MobSF (needs your APK + operator server), anpu's own `anew`/massdns utils.

## Wave 3 — keyless feeds

`internal/feeds`: CISA KEV cache (`anpu feeds update`, exploited-in-wild → Confirmed + CISA ref in scoring), FIRST EPSS (opt-in `ANPU_EPSS=1`), GitHub Advisory notes, URLhaus + ThreatFox reputation (`anpu feeds check`, surfaced as warnings), OSV Rust/RubyGems via Cargo.lock/Gemfile.lock harvest, vendored `wordlists/` subsets (`anpu wordlists update` refreshes from SecLists, opt-in). PhishTank is excluded — its API requires a key.

## Wave 4 — workflow

`anpu query` (finding filter over saved JSON), `anpu import` (Burp XML / ZAP JSON / HAR → findings, import-only), notify fan-out (`watch --webhook/--discord/--telegram`), CSV/Markdown export (`show --format csv|md`), scope hard-stop (`--scope-file`), budget ledger wired into `ScanContext` (hiddenparams capped at 64), drift monitor with parser pins (`anpu drift`).

## Pipeline phases and runtime gates

Stages run phase by phase — Foundation (passive intel) → Discovery (crawlers, enumerators) → Targeted (probes of discovered surface) → Active (differentials, confirmations, timing-sensitive work) — so every stage's inputs exist before its consumers run. Within a phase, snapshot-safe stages run concurrently (`--parallel 8` default, deterministic in-order merge). Reports carry a per-phase wall-time ledger plus the top-5 slowest stages (terminal `Phases:`/`Slowest:` lines, HTML phase section, `phase_timings`/`slowest_stages` in JSON) so the next speed pass is data-driven.

`--budget <dur>` caps total scan wall time (0 = uncapped). It is a hard deadline, not only a between-stages check: each stage runs under a context expiring at the budget end (remaining time), so a stage still in flight at the deadline is cancelled there — its in-flight request/tool aborts, the tool failure warning (when a wrapper tool is killed) says the scan time limit expired rather than claiming the tool reached its own timeout, results gathered so far are kept with a "deadline reached during stage" warning, ledger charges already made stay made (a cancelled-after-charge request counts charged, same as any transport failure), and corroboration legs that never completed simply stay incomplete (candidate/no-finding per each check's contract — nothing is fabricated from truncated evidence). Queued stages after the deadline skip with an over-budget reason and per-phase coverage in the warnings. Stages honor the deadline through their context (guarded-client requests, `evidence.Fetcher` adopters, integrations `CommandContext` runners); a stage that ignores its context can still overshoot until its own internal timeouts. With `--budget` unset there is no behavior change. (`--budget` wall time is distinct from per-stage request caps and from `ANPU_TOOL_BUDGET_SEC`, the cumulative external-binary seconds cap.)

Runtime gates skip quietly with a reason (`[--]`, never a warning or finding) when a stage has nothing useful to do: stack gates (`wpscan`/`droopescan`/`joomscan`/`cmseek` run only when the fingerprinted stack matches, fail-open on unknown), the amass yield gate (skips slow enumeration once natives already delivered ≥10 subdomains; verbose run receipts log yield-vs-time for every wrapper), the parameter-corpus gate (reflection testers need a parameterized URL), the adversarial gate (state-touching tools need `--adversarial --confirm-authorized`), and the safe-purity filter (active native fallbacks never run implicitly on `safe`).

## Third-party intel egress — what leaves this machine

Beyond traffic to the target itself, passive/intel stages query public third-party sources. Every in-process call site is inventoried below (verified against the code): endpoint host, exactly what target-derived data is sent, and when it fires. All intel queries are keyless — ANPU attaches no API keys or scan credentials to them. If `HTTP_PROXY`/`HTTPS_PROXY` is set, the shared client routes this traffic through your proxy like any other request. Traffic to target-controlled names (the target host, `mta-sts.<host>`, discovered subdomains, candidate origin IPs) is the scan's own probing, not intel egress, and is not listed. Operator-invoked maintenance downloads are also excluded: they carry no target data and no scan/operator credentials — `anpu wordlists update` GETs fixed SecLists paths (`cmd/anpu/feeds.go:77-78`) with `User-Agent: anpu-wordlists/1.0` (`feeds.go:104`); `anpu update` GETs only GitHub release files for the latest tag — the asset named for the local OS/architecture plus `checksums.txt` (`cmd/anpu/update.go:70-82,91-97`), sending no current-version or target data; and opt-in `--auto-install` (only under the operator's explicit opt-in) downloads only the missing tool's package reference through the system installer (`internal/integrations/generic.go:199-205`; `internal/integrations/install.go:39-52`), sending no target data. In each case the server unavoidably sees the request itself — its path, the client's standard `User-Agent`/headers, and the operator's source IP.

| Source (stage) | Endpoint host | Data sent | When it fires |
|---|---|---|---|
| Recon history — Wayback CDX | `web.archive.org` | Target hostname (`url=<host>/*`) | Recon stage, every profile (hostname targets only; IP/localhost skipped) |
| Recon history — Common Crawl | `index.commoncrawl.org` | Target hostname (domain match; index list fetched from `/collinfo.json`) | Recon stage, every profile |
| Subdomains — CT logs | `crt.sh` (overridable via `CTLogBaseURL` config / `ANPU_CTLOG_BASE_URL`) | Target hostname (`?q=%.<host>`) | Subdomains stage, advanced+ |
| Subdomains — passive fan-out | `index.commoncrawl.org`, `urlscan.io`, `api.certspotter.com`, `api.hackertarget.com`, `anubisdb.com` (fallback `jldc.me`) | Target hostname (query parameter or path per source) | Subdomains stage, advanced+ |
| CertHistory | `crt.sh` | Target hostname (`?q=%.<host>`) | CertHistory stage, every profile |
| RDAP | `rdap.org` | Target hostname (`/domain/<host>`) | RDAP stage, every profile |
| IPIntel (RDAP half) | `rdap.org` | Resolved target IP (`/ip/<ip>`) | IPIntel stage, every profile |
| IPIntel (ASN half) | `origin.asn.cymru.com` via the system resolver (DNS TXT) | Reversed target-IP octets in the query name | IPIntel stage, every profile |
| BGP | `api.bgpview.io` | Resolved target IP (`/ip/<ip>`) | BGP stage, every profile |
| Bucket | `<candidate>.s3.amazonaws.com`, `<candidate>.blob.core.windows.net`, `storage.googleapis.com/<candidate>` | Up to 5 candidate names derived from the target hostname's labels (≤15 probes) | Bucket stage, every profile |
| Deps (OSV) | `api.osv.dev` | Package name + ecosystem + version harvested from the target's manifests (≤20, or ≤150 on ultra paths) — no hostname | Deps stage, advanced+ |
| Feeds KEV cache | `www.cisa.gov` | Nothing (bulk catalog download) | Every scan, only when the local KEV cache is over a week stale; also `anpu feeds update` |
| Feeds EPSS | `api.first.org` | CVE IDs appearing in findings | Only with `ANPU_EPSS=1` |
| Feeds reputation | `urlhaus-api.abuse.ch`, `threatfox-api.abuse.ch` | Full target URL (URLhaus POST body), target host (ThreatFox POST body) | Every successful scan (post-pipeline warnings) |
| Direct DNS resolvers | `8.8.8.8:53` (Google Public DNS); Nsecwalk honors `ANPU_DNS_RESOLVER`; mass-DNS wrappers default to `8.8.8.8`, `1.1.1.1`, `9.9.9.9` unless `ANPU_RESOLVERS` points at an operator-supplied resolver file | Target hostnames / zone names in DNS query names (CAA/DNSKEY/TLSA, NS, NSEC); wrapper brute-force candidate names under the target host | DNSAudit every profile; AXFRPlus + Nsecwalk advanced+; `shuffledns`/`puredns` wrappers advanced+ (resolvers passed via `-r`; default trio written to a temp file) |
| System resolver (many stages) | Operator's OS-configured recursive resolver | Queried hostnames, reverse-IP names, `_dmarc`/DKIM selector names | DNSIntel, IPIntel, EmailAuth, Takeover, subdomain resolution, etc. |
| External-tool wrappers | Whatever sources the installed binary queries itself | Target host/URLs passed on argv/stdin; binary-internal passive sources are the tool's own behavior; mass-DNS wrappers (`shuffledns`/`puredns`) also query their `-r` resolvers — default public trio `8.8.8.8`, `1.1.1.1`, `9.9.9.9` unless `ANPU_RESOLVERS` is set (see Direct DNS resolvers row) | Wrapper stages per profile — see `anpu tools` |
| MobSF static analysis (Mobsf) | Operator-configured MobSF server (`ANPU_MOBSF_URL`): `POST /api/v1/upload`, `POST /api/v1/scan`, `GET /api/v1/report_json` | Operator's APK file contents (multipart field `file`, from `ANPU_APK`) and the `ANPU_MOBSF_KEY` API key in the `Authorization` header (plus fixed `User-Agent: anpu-mobsf/1.0`); scan/report calls send the upload-returned file `hash` (`scan_type=apk`) | Ultra profile only, with `ANPU_APK` set and `ANPU_MOBSF_URL` + `ANPU_MOBSF_KEY` configured (otherwise skipped) |
| OOB confirmation (opt-in) | Public interactsh fleet (`oast.pro` et al.) | Session registration; callback URLs embed a nonce only (the target server's outbound fetch reveals its own IP to the fleet) | Only with `--oob-interactsh` |
| Notify fan-out (opt-in) | Operator-configured webhook / Discord / Telegram endpoints | Scan-diff summary text | Only when notification targets are configured (`watch`) |

Notes: the GitHub Advisory helper in `internal/feeds` is not wired into scans and sends nothing. `anpu doctor` prints a short egress summary; this table is the authoritative inventory.

## Recon

Recon establishes the initial attack-surface picture. It observes DNS results and web metadata such as `robots.txt`, `sitemap.xml`, `security.txt` (RFC 9116 contact), redirect chains, and source-map references.

The output is used by later stages rather than being treated as a vulnerability by itself.

## Technology

Technology detection uses observed signals from headers, cookies, HTML, and JavaScript to identify likely servers, frameworks, CMSs, CDNs, and libraries (119 fingerprint entries). Version information is only reported when supported by observed evidence.

When WordPress is detected, a bounded mini-pack runs: exact version via `readme.html`, user enumeration via `wp-json/wp/v2/users`, and `xmlrpc.php` surface check (max 3 extra GETs, read-only).

## TLS

TLS analysis checks certificate validity and expiration, hostname matching, supported protocol versions, and HTTP-to-HTTPS behavior where applicable.

## Headers and cookies

The headers analyzer checks security-related HTTP response headers and server disclosure. The cookie analyzer evaluates `Secure`, `HttpOnly`, and `SameSite` attributes with context-aware findings.

These checks are low-impact because they inspect HTTP behavior rather than attempting exploitation.

## Endpoint discovery and bounded crawling

Endpoint discovery now uses a bounded same-host crawler. The crawler starts at the target URL, records normalized links/forms/scripts/API references, and follows only same-host HTTP(S) document URLs. Obvious static assets are recorded as endpoints but are not recursively crawled.

Safe profile includes API/AuthZ anonymous probing as designed behavior (GET-only, no credentials required).

The crawl remains bounded by profile:

- `safe`: target page only (`1` page, depth `0`)
- `advanced`: up to `25` pages, depth `2`
- `ultra`: up to `100` pages, depth `4`

The crawler performs GET requests only; it never submits forms, attempts authentication, or brute-forces paths. All requests go through ANPU's shared HTTP client, preserving redirect and local-network protections.

A page-limit warning is emitted when the configured bound is reached. This makes scan scope visible rather than silently truncating discovery.

## Subdomains

Subdomain discovery fans out to keyless passive indexes (Certificate Transparency via crt.sh and CertSpotter, Common Crawl, urlscan.io, hackertarget, Anubis-DB) with a ≤60s per-stage deadline. Advanced and above add dnsgen-style name permutations; ultra adds DNS brute-force candidates.

ANPU validates and resolves candidates through its shared network-safety controls before performing active requests.

## Takeover

Takeover checks every discovered subdomain against 21 provider fingerprints (CNAME suffix + unclaimed-resource body string, both required) plus a generic dangling-CNAME check: any CNAME whose target is NXDOMAIN in public DNS is flagged for verification, catching providers the table has never heard of.

## Port scanning

The port scanner uses TCP connect probes against a curated set of common service ports. ANPU includes sanity/false-positive safeguards so environments that accept unexpected connections do not blindly turn every port into a finding.

Port scanning is enabled for `ultra` discovery and is not part of the default safe profile. When a CDN/edge provider is fingerprinted (broad name matching, not just four vendors), every open-port finding and the summary carry an edge caveat: verify against the origin before acting.

## Sensitive paths

The directory/path engine probes a controlled set of sensitive paths and establishes a soft-404 baseline. This helps distinguish genuinely exposed resources from applications that return the same generic page for arbitrary paths. WAF/vendor block pages served as 200 are vetoed via shared block markers (`internal/fpmatch`), and 401/403/406 responses are classified as WAF noise vs present-but-protected candidates — the latter surface as warnings, never as exposure findings. Backup/exposed-config/actuator/debug/SOAP engines apply the same shared template matching (catch-all baseline + lazy site-root shell check) so SPA catch-alls produce no false exposures.

## Exposed config / secrets confirmation

`exposedconfig` and `exposedgit` (advanced/ultra only; safe stays passive with zero requests to these paths from these stages) confirm on **response-body content patterns, never on status/existence alone**. A CONFIRMED finding is High/High (the grade-driving `confirmedForGrade` tier, consistent with the pre-existing `.env` tier) and requires the file class's primary pattern **plus a second distinct pattern family** in the same body, on top of the soft-404 control / WAF / app-shell vetoes. Weaker evidence is a Medium/Medium **candidate** (env candidates keep the pre-sharpening "Exposed environment file (<path>)" title; other candidates use "Possible exposed …" titles), and no primary pattern (HTML error/login pages, generic text, JSON that is not the modelled config shape) is no finding at all.

| Class (paths) | Primary pattern | Second family (confirmation leg) | Candidate when |
|---|---|---|---|
| Env files (`/.env`, `/.env.local`, `/.env.production`) | `KEY=VALUE` lines with non-empty values | ≥2 **distinct** keys **and** a credential pattern: credential-shaped value (AKIA-style, `sk_live`/`sk_test`-style, or a password-bearing connection string) **or** a credential-like key name (`*SECRET*`, `*TOKEN*`, `*PASSWORD*`, `*API_KEY*`, …; `DATABASE_URL` alone is not one — it confirms only via a password-bearing connection-string value). A pair whose whole value is an obvious placeholder (`changeme`, `example`, `test`, `your-*-here`, `XXXX`/`****` runs, `${VAR}`/`$VAR` references, `<angle-bracket>` templates) earns neither credential leg — it still counts as a pair, but a sensitive key name over a placeholder value is not a credential signal (whole-value only: a shaped value merely containing such a word, e.g. `sk_test_…`, still confirms) | Exactly 1 pair, or ≥2 pairs with no credential pattern (including placeholder-only credential pairs) |
| IIS config (`/web.config`, `/web.config.bak`) | `<configuration>` root element | `<connectionStrings>` or `<appSettings>` present | `<configuration>` alone |
| Compose (`/docker-compose.yml`) | Top-level `services:` key | ≥2 distinct subkey families among `image`/`build`, `environment`, `ports` | `services:` with ≤1 subkey family |
| Cloud credentials (`/.aws/credentials`) | AWS-style INI with `aws_access_key_id` / `aws_secret_access_key` keys | Profile section **plus both** keys with non-placeholder values. Values are captured and tested with the same whole-value placeholder predicate as env files (`#144`, resolved): if either value is an obvious placeholder (`changeme`, `your-*-here`, `XXXX` runs, `${VAR}`/`$VAR` references, `<angle-bracket>` templates), the family degrades CONFIRMED→candidate (still emitted, never none). Non-placeholder values confirm exactly as before — the presence legs are unchanged and no AKIA-shape requirement is added | Section + one key, both keys without a section, or section + both keys with a placeholder value |
| PHP config backup (`/config.php.bak`) | `<?php` plus a config `define()`/assignment | Credential-named assignment (`DB_PASSWORD`/`password`/`secret`/`api-key` style) whose quoted value is non-placeholder. Credential-named `define()` second arguments and `$var` assignment values are captured (`#144`, resolved): a placeholder quoted value earns no credential leg (the pair still counts structurally, mirroring env files), so placeholder-only backups degrade CONFIRMED→candidate, never to none. A credential-named pair whose value is not an extractable quoted literal (constant, function call, `$var` RHS) keeps the name-only leg, unchanged. Known residual: a placeholder phrase containing an escaped quote (e.g. `define('DB_PASSWORD','your-password-\'-here')`) truncates value capture at the escaped quote and can still confirm (documented, low severity) | `<?php` + config define without a (non-placeholder) credential name |
| `.git` (`/.git/HEAD` + `/.git/config`, `exposedgit`) | HEAD first line `ref: refs/…` or bare 40-hex SHA | `.git/config` (separate corroborating body) with `[core]` **and** `[remote "..."]` plus a `url=` line | HEAD alone, `[core]`-only config, or the `/HEAD` fallback shape |
| Legacy VCS (`/.svn/entries`, `/.hg/requires`, `/.bzr/README`, `/.DS_Store`) | Pre-existing single marker (unchanged) | — (pre-existing Medium/High tier kept) | — |

**Redaction (hard rule):** titles, evidence, and detection method never contain matched secret values or body excerpts. Evidence records pattern types and presence (e.g. "3 distinct KEY=VALUE pair(s)"), counts, and — for env files only — key **names** (not secret); values are always described as redacted. The pre-sharpening snippet of short bodies was removed for exactly this reason. The soft-404 control leg is the baseline pair for every class: patterns are specific enough that a control/soft-404/login body does not match them, and the engines additionally veto bodies that overlap the control or site-root templates.

## Backup / exposure confirmation

`backup` (advanced/ultra only; safe stays passive with zero requests to these paths from this stage) confirms on **format proof in the response body, never on status/existence alone** (2026-12-10). A CONFIRMED finding is High/High (the grade-driving `confirmedForGrade` tier) under the title "Backup file exposed confirmed: …" and requires the family's magic/format proof **plus a second distinct signal**, on top of the pre-existing soft-404 baseline, site-root shell, and WAF-block vetoes. Weaker positive signals are Medium/Medium **candidates** under the pre-sharpening "Backup file exposed: …" title shape; no format signal at all (an HTML page served at a `.zip`/`.bak` path, generic prose at a `.bak` path) is **no finding**. The pre-sharpening universal ">200 bytes ⇒ finding" rule and the `Content-Type: application/*` downgrade are retired: format proof outranks a header, and per-family thresholds below replace the size gate.

| Family (probe paths) | Format proof | Second signal (CONFIRMED leg) | Candidate when |
|---|---|---|---|
| Zip (`/backup.zip`, `/www.zip`, `/htdocs.zip`, `/web.zip`, `/app.zip`) | `PK\x03\x04` magic at offset 0 (empty archive: `PK\x05\x06`) + parseable central directory (`archive/zip` on the in-memory body; entry contents are never opened) | Entry listing: ≥2 entries **or** ≥1 backup-ish entry name (`config`, `secret`, `credential`, `.env`, `.sql`, `dump`, `backup`, `.conf`, `.ini`, `.key`, `.pem`, `wp-config`) — a zip containing only `index.html` does not confirm | Magic present but directory unparseable, empty archive, or a single non-backup-ish entry |
| Tar (`/backup.tar`) | USTAR magic at offset 257 (`ustar\x00` or `ustar `) + `archive/tar` reader yields ≥1 header (headers only, in memory) | Same entry-listing signal as zip | USTAR magic but no readable header, or a single non-backup-ish entry |
| Tar.gz (`/backup.tgz`, `/site.tar.gz`) | Gzip magic `1f 8b` + gzip header parses + tar headers after decompression, all through bounded readers (≤2MiB compressed input, ≤1MiB decompressed listing) | Same entry-listing signal as zip | Gzip parses but no tar entries in the bounded listing, corrupt gzip, or a single non-backup-ish entry |
| Single-file gzip (`/backup.gz`) | Gzip magic + header parses + non-empty decompressed prefix (≤64KiB read) | ≥2 distinct text pattern families in the decompressed prefix backed by ≥2 distinct tokens (php-open, php-config-define, credential-name, env-key-value, xml-configuration, sql-dump-pattern, source-code-marker; families sharing their only token — e.g. `PASSWORD=x` as credential-name + env-KV — do not corroborate each other, and php-config-define requires define()/assignment syntax, not a bare `db_password` word). Placeholder-valued env/php pairs earn no token (`#144`, resolved: whole placeholder pairs, name included, are blanked before matching using a copy of the env placeholder predicate kept in sync with `exposedconfig`), so a placeholder-only gzip text degrades to candidate and never confirms on placeholder tokens alone. Non-placeholder values (including bench canaries) are untouched | One family/one shared token, placeholder-only tokens, or a non-empty generic decompressed text (a lone gzip'd log line does not confirm) |
| SQL.gz (`/db.sql.gz`) | Gzip magic/header + bounded decompressed prefix | ≥2 distinct SQL patterns in the prefix (see SQL row) | One pattern, gzip parses with no SQL pattern, or corrupt gzip |
| SQL dumps (`/database.sql`, `/db_backup.sql`, `/mysqldump.sql`, `/dump.sql`, `/schema.sql`, `/data.sql`, `/prod.sql`) | — (text family) | ≥2 distinct patterns among mysql-dump-header, create-table, insert-into, create-database, postgres-copy (`COPY … FROM stdin`) (unchanged by `#144`: structural SQL phrases, not credential values, so no placeholder exclusion applies) | Exactly 1 pattern; plain text/HTML with none is no finding |
| Suffix copies (`.bak`, `.old`, `.orig`, `~`, `.swp`, `.save`, `.backup`, `.copy`, `.1`, `.tmp` on the first 4 file-like endpoints; root: `/index.php.bak`, `/config.yml.bak`, `/config.yaml.bak`, `/application.properties.bak`, `/appsettings.json.bak`, `/.env.bak`, `/.env.save`, `/wp-config.php~`, `/LocalSettings.php.bak`, `/configuration.php.bak`) | — (text family of the underlying type) | ≥2 distinct content pattern families in the body backed by ≥2 distinct tokens (same family set and token rule as single-file gzip) — e.g. `<?php` plus a config `define()`, or env `KEY=VALUE` lines plus a credential-like key name on a different token. Placeholder-valued pairs earn no token (`#144`, resolved, same blanking rule as single-file gzip): a php body whose remaining token is only `<?php` is a candidate, and a placeholder-only env body is a candidate via the blanked pairs themselves (degrade CONFIRMED→candidate, never silence when a pair was present); placeholder pairs beside ≥2 real tokens still confirm; the PHP-bak escaped-quote truncation residual applies here too (a placeholder phrase containing an escaped quote can still earn its token; documented, low severity), and benign non-config-like `$var` placeholders manufacture no candidate | Exactly 1 family/one shared token, or placeholder-only tokens; an HTML 404-page or generic prose serving at a `.bak` path is no finding |
| 7z (`/backup.7z`), RAR (`/backup.rar`), bzip2 (`/backup.tar.bz2`) — magic-only, no stdlib parser | Exact magic: 7z `37 7A BC AF 27 1C`, RAR5 `52 61 72 21 1A 07 01 00` / RAR4 `…1A 07 00`, bzip2 `BZh` + digit `1`–`9` | Size/status sanity on top of the exact magic (≥32 bytes; for 7z also signature-header version major byte `0x00` at offset 6). The soft-404/WAF/root vetoes are the control leg — a 404 page cannot magic-match | Magic present but below the size floor (or a bad 7z version byte) |

**Archive safety (hard rule):** archives are never extracted to disk — no temp files, no tar/zip writes anywhere in this stage. Listings come from `archive/zip`/`archive/tar` over the in-memory body (already capped by the shared client's 5MiB read bound); gzip streams are read through `io.LimitReader` caps (see the table). Entry **contents** are never opened, printed, or executed.

**Redaction:** evidence records the format, the magic hex prefix (for tar, the ustar bytes at offset 257), entry counts and up to 5 entry **names**, or SQL/text pattern names with occurrence counts. Matched secret values, SQL row data, and decompressed text excerpts never appear in titles, evidence, or detection method (unit tests assert planted canary values are absent from classifications).

**Dedupe partition:** `/config.php.bak` and `/web.config.bak` are owned and content-confirmed by `exposedconfig`; `backup` (and `backupplus`) partition those two root paths out of their probe generation, so the same URL is never double-confirmed by two backup/exposure engines. Non-root copies (e.g. `/sub/config.php.bak`, which exposedconfig does not probe) remain `backup`'s suffix family. Findings are bounded by the probe list (the pre-sharpening 3-finding cap is removed); the separate `backupplus` expansion engine keeps its pre-existing status-only contract except for the same partition guard.

**Budget:** 72 requests worst case per scan = 1 soft-404 control + 1 site-root fetch + 30 root probes + 4 endpoint bases × 10 suffixes, flat-capped by `maxProbes` (root families are probed first so canonical archive names are never starved by endpoint-rich targets), all charged to the `Backup` stage ledger (parity: httptest hits == `Ledger.Count("Backup")`).

**Limits:** tar/tar.gz classification retains headers collected before a stream error or bound, so a truncated archive can confirm on its partial listing (the gzip trailer CRC is never verified). The `anpu verify` replay for backup findings is status+size based (`cmd/anpu/verify.go`, untouched by this contract), so a confirmed archive/SQL/suffix copy under 200 bytes replays as REJECTED — a known follow-up, not a scan-stage verdict change. Probe acceptance is HTTP 200 **or 206** throughout this contract.

## Secret detection

The secret scanner examines discovered assets for supported credential, token, and private-key patterns. Findings are evidence-backed and samples are redacted before being reported.

The scanner limits per-asset scan size to avoid unbounded regex work on unusually large responses.

Beyond bundles, the stage fetches referenced webpack chunks (max 5) and `sourceMappingURL` maps (max 3, same-origin) and scans their original source too; relative and template-literal route references are resolved for the endpoint list, and up to 20 email addresses are harvested from a bounded set of pages.

## API discovery

With no flags, the API stage probes well-known schema locations (`openapi.json`, `swagger.json`, GraphQL introspection at `/graphql` and siblings) using read-only requests. Discovered schemas feed AuthZ comparison and Active testing exactly like explicitly supplied `--openapi` / `--graphql` inputs.

## Authorization

With two identities configured (`--authz-token` / `--authz-cookie` / `--authz-header`), AuthZ compares responses per endpoint. Fully anonymous scans instead force-browse sensitive endpoints (admin consoles, account areas, APIs) once each and flag 200 responses that should have been denied.

## CORS

The CORS analyzer tests behavior with attacker-controlled origins and checks cases such as:

- wildcard origin with credentials;
- wildcard origin without credentials;
- arbitrary-origin reflection with credentials.

A detected behavior is reported with the response evidence observed by the analyzer.

## HTTP methods

The methods analyzer reviews advertised methods and performs a live TRACE test where appropriate. TRACE findings require an actual successful behavior rather than merely an `Allow` header containing the word `TRACE`.

## Nuclei

Nuclei is optional. ANPU invokes a real `nuclei` executable when available and parses its JSONL output into the common finding model.

ANPU does not silently download or install Nuclei. When it is unavailable, ANPU reports a warning and continues with built-in analysis.

Check availability with:

```sh
anpu tools
```

## OWASP ZAP

ZAP runs full (`zap-full-scan.py`) or baseline scans via Docker or a local `zap.sh` when either is present (podman is accepted as a Docker-compatible runtime; `ZAP_BINARY` overrides discovery). Without external ZAP, an embedded fallback performs real passive checks — clickjacking framing policy, sensitive `robots.txt` paths, mixed content, and verbose error pages — instead of skipping.

## XSS confirmation (Dalfox)

Dalfox confirms XSS on discovered parameterized URLs. When pages carry no query strings, the embedded fallback mines common parameter names with distinct canaries (one spray request per page) and corroborates only reflected ones — no external binary required.

The embedded fallback emits a **CONFIRMED** finding (High/High, no needs-review bundle — the `confirmedForGrade` tier) only under the corroboration contract in `internal/integrations/dalfox_xss.go`: (a) a benign baseline marker reflects in a **confirmable** context — element content on a fully scanned prefix (marker offset ≤400 bytes) with positive evidence, a generic attribute value, a navigational URL attribute (allowlist only: `a[href]`, `area[href]`, `form[action]`, `button[formaction]`, `input[formaction]`), JavaScript inside an in-window `<script>` whose type is absent/empty, a JavaScript MIME type, or `module`; a JS string literal inside a quoted, first-occurrence, known-named event-handler attribute value on an ordinary start-tag element (`js-event-string-{double,single,backtick}`, PR-B — interaction-required like the `javascript:` URL precedent; **element×event gate (PR-C, fixing P0-1): global handlers confirm on ordinary elements exactly as before; the element-scoped handlers confirm only on a dispatching element — `onbegin`/`onend`/`onrepeat` on `animate`/`animatemotion`/`animatetransform`/`set` (SVGAnimationElement subclasses) **inside an `<svg>` ancestor** (a bare `<animate>` in HTML body is an unknown element and never dispatches; svg-depth is counted in the sequential prefix scan — terminated non-self-closing `<svg>` opens minus `</svg>` closes, floor 0, a self-closing `<svg/>` does not count — a prefix-scan approximation: foreignObject HTML subtrees and MathML integration points are not modelled, the pre-existing foreign-content limit, so the ancestry claim holds only under that model), while **`onzoom` is scoped to no element and stays a candidate on every element including `<svg>` (no current dispatch evidence: MDN and SVG 2 are silent on zoom dispatch; only the obsolete SVG 1.1 text names an svg target)**; a scoped handler on any other element or without the required ancestry (e.g. `onbegin` on a `<button>`, bare `<animate onbegin>`, `onzoom` on a `<div>`) stays a Medium/Medium candidate under the retained `js-event-attribute` kind, never silent. Other interface-specific handlers (media/form-associated events, the `onload`/`onerror` class) remain name-only global handlers — a documented accepted residual of PR-C, not scoped here**); or a JS-string/raw-JS-code position inside double-escaped script content that is still in double-escaped state at the marker with a newline after the `<!--` opener and outside any JS comment reaching the marker (`script-double-escaped-js-{double,single,backtick}` / `script-double-escaped-code`, PR-B) — (b) at least two distinct context-appropriate payloads reflect unencoded in the expected context (role-aware counting: a script-breakout probe counts its post-breakout token, and the finding evidence names the roles counted — a whitespace variant of the primary breakout is a weaker second signal than a different construction, and is labelled as such), and (c) an encoded/inert control does not reflect any probe payload raw-as-executable (HTML-entity encoded primary; an inert marker/URL where the primary carries no markup to encode; for the PR-B event-handler JS-string family a backslash-escaped-quote variant of the primary instead — browsers entity-decode handler values before compiling them, so an entity control would not neutralize there, while a `\`-escaped inner quote stays inside the JS string; its clean check is backslash-parity-aware, so a JS-escaping sink fails the control and stays a candidate). Anything weaker with at least one reflected probe stays a Medium/Medium **candidate** (titles/tier identical to the pre-sharpening candidate); a confirmable context with zero reflected probes yields no finding. The candidate-only fallback for unconfirmable contexts sends one generic markup payload and can never confirm — no generic payload is sprayed on any confirmation path. Candidate-only contexts (candidate possible, confirmation never): RCDATA (`<title>`, `<textarea>`), raw-text elements (`<style>`, `<xmp>`, `<iframe>`, `<noembed>`, `<noframes>`, `<noscript>`, `<plaintext>`), non-JS `<script>` data (`application/json`, `importmap`, `text/plain`, …) and attributes of such opening tags, retained double-escaped script positions (after `<!--` + nested `<script>` inside a script: apparent closes there only drop back to single-escaped state and do not end the element — markup-position, same-line-as-`<!--`, post-drop/post-`-->`-exit, and template/select/frameset-wrapped reflections there are inert script text and never confirm; only the PR-B subkinds above promote), non-navigational URL attributes (`<img src>`, `<script src>`, `<link href>`, `<iframe src>`, `<video src>`, `<blockquote cite>`, `<object data>`, …), retained event-handler positions (`on*` JS code directly in the handler, unquoted handler values, handler name/tag positions, non-compiling attributes (end-tag, duplicate, or unknown `on*` names), element-scoped handlers on a non-dispatching element or without required `<svg>` ancestry, and `onzoom` on every element (PR-C/P0-1), and handlers on template/select/frameset/script/RCDATA/raw-text opening tags — browsers entity-decode handler values before running them, so no entity control can neutralize there; only JS-string literals in quoted handler values on ordinary elements promote (scoped handlers only on their dispatching element), with the JS-escaped control), `<template>` content and its opening-tag attributes (inert contents, nesting-aware), `<select>`/`<frameset>` content and their opening-tag attributes (svg/img tokens are dropped in select insertion modes; frameset holds frames only), HTML comments, tag-name position, and unknown reflections — including **all** truncated reflections (marker offset >400 bytes) without exception — in-window tags inside a pre-window opaque region (title/comment/script-data/attribute value/JS string/template/select/style/textarea) cannot promote them, since suffix-only scanning cannot distinguish real tags from lookalike text there. Confirmable families: HTML body, HTML attribute (double/single/unquoted breakout), JS string in a JS-typed `<script>` (per quote), raw JS code in a `<script>` (code-alert primary in script context + script-breakout second counted post-breakout), JS string in a quoted event-handler attribute (PR-B, per inner quote; JS-only breakout payloads that do not needlessly break the attribute, JS-escaped control), JS-string/raw-JS-code in double-escaped script content after the `<!--` comment line (PR-B; JS-only breakout payloads only — markup/script-breakout probes are unsound there because a `</script>` probe only de-escapes), and navigational URL attributes. Encoding variants: case/whitespace variants and, where the primary has encodable markup, a double-encoded probe (hits only on a double-decoding sink). Target counts: advanced tests up to 10 parameterized URLs, ultra up to 25 (`dalfoxMaxTargets`; the `deep` alias normalizes to ultra); the 180 stage cap still bounds total embedded requests on ultra (warn-and-skip when hit). Embedded-fallback requests are transport URL-encoded and charged once each to the Dalfox stage ledger (budget 180; external-binary dalfox requests are issued by the binary itself and are not ledger-counted — see `docs/budget-coverage.md`). The dependency-free classifier quote-aware scans the prefix before the first marker occurrence and returns a confirmable context only on a fully scanned prefix (marker offset ≤400 bytes from the document start) plus positive in-window evidence — a scanned tag/attribute pair, an in-window `<script>` opener with determined JS type — and everything else is candidate-only or unknown; truncated reflections (marker offset >400 bytes) are candidate-only without exception (a stated recall limit on large pages: genuine deep-page reflections stay candidates rather than risk fabricated confirmations), and script closes are honoured only per the HTML script-data escape state machine (data/escaped/double-escaped; WHATWG HTML tokenizer script-data states), so retained double-escaped positions never confirm — only positions still double-escaped at the marker, past a newline after `<!--` (ECMAScript Annex B makes `<!--` a single-line JS comment), in a JS-typed script in plain body context, and outside any JS comment reaching the marker, promote. It does not parse the DOM, so SVG/MathML content, JS regex literals, and template-literal nesting can still misclassify *between* contexts; the in-window-evidence rule is what keeps that from fabricating a confirmation. One evidence-strength caveat: the script-raw family's code-alert primary is statement-shaped, so in RHS shapes such as `var q=<marker>;` it can be a whole-block syntax error while the script-breakout second still executes — role counting there overstates per-probe execution evidence without fabricating the vulnerability itself (see the research doc).

## SSTI confirmation (math-differential)

`ssti` (advanced/ultra only; safe stays passive with zero SSTI payloads from this stage) is a confirmed-capable SSTI/expression-injection class over the shared `internal/evidence` primitives, distinct from `sstiexpand` (fixed `7*7`→49 probes, High/Medium) and from the active engine's `ssti-math-probe` rule. It sends benign integer multiplication only — no file, introspection, or code payloads — one ranked parameter per target (template-rendered parameter names first, then the alphabetically first parameter; targets ranked by parameter priority, then name, then URL, deduplicated by path+parameter, capped at 6).

Per parameter:

| Leg | Requirement | Failure tier |
|---|---|---|
| Baseline | A unique random marker (no template syntax) is fetched in the parameter and reflected **raw verbatim**; the baseline response also contains none of the probe products (baseline-absence leg, folded into `BaselineOK`). No reflection → **no finding at all** for that parameter (and no further spend). | No reflection: none. Product present in baseline: candidate at most |
| Probes | Three distinct probes per syntax family — `{{a*b}}` ×3 and `${a*b}` ×3, per-run random 5-digit × 5-digit operands with distinct 9–10 digit products. A probe **evaluates** iff its response contains the computed product and not the raw expression verbatim. | 1–2 evaluated: candidate |
| Control | A distinct-operand `{{a*b}}` control expression is fetched; clean iff its response was received and contains none of the probe products. | Failed/unattempted: candidate at most |

**CONFIRMED** (High/High, grade-driving, title "Server-side template injection confirmed in parameter …", CWE-94) requires the reflected, product-free baseline **and ≥3 distinct evaluated probe products** (`evidence.CountDistinct`; deliberately stricter than the shared `Legs` ≥2 threshold) **and** a clean, attempted control — the `sstiCorroborated` wrapper over `evidence.Corroborated`, unit-matrix-pinned. **Candidate** (Medium/Medium, distinct candidate title): the marker reflected and ≥1 probe evaluated but corroboration incomplete for any reason (1–2 evaluated, failed/unattempted control, probe product in the baseline); evaluation evidence is never silent. No evaluation → no finding. Threshold-equivalence: confirmation requires strictly more evidence than candidacy (3 evaluated + baseline + control vs ≥1 evaluated on a reflected baseline); every leg is necessary, and relaxing any leg can only demote CONFIRMED → candidate, never toward silence or upward.

Three probes per family rather than one mixed 2+1 set because real template engines implement a single syntax family: a mixed matrix could never reach three evaluated probes on a single-family engine, whereas each family confirms on its own three probes here (a both-families engine confirms with six). **Budget:** 6 targets × 1 parameter × 8 requests (1 baseline + 6 probes + 1 control) = **48** worst case, all charged once via `evidence.Fetcher` (parity: httptest hits == `Ledger.Count("SSTI")`); a parameter whose marker does not reflect costs only the baseline. Exhaustion warns and skips — a completed corroboration or candidate-grade evaluation evidence is preserved, a confirmation without the control leg is never emitted. Evidence names the marker, each evaluated probe expression→product, and the control (attacker-chosen values only, never response bodies or other targets' data).

## CRLF confirmation (header-injection corroboration)

`crlf` (advanced/ultra only; safe stays passive with zero CRLF payloads from this stage) is a confirmed-capable CRLF/header-injection class over the shared `internal/evidence` primitives, distinct from the active engine's `crlf` rule (a single fixed canary header, Medium/High, which also fires on body reflection) and from the `crlfuzz` wrapper (external binary; embedded fallback is the active engine). It sends benign `X-ANPU-` probe headers only — no `Set-Cookie`, `Location`, or other sensitive headers — one ranked parameter per target (reflected parameter names first, then the alphabetically first parameter; targets ranked by parameter priority, then name, then URL, deduplicated by path+parameter, capped at 6).

Per parameter:

| Leg | Requirement | Failure tier |
|---|---|---|
| Baseline | A unique random marker is fetched in the parameter and reflected **raw in the body**; the baseline response **headers** also contain neither probe's exact injected header (baseline-absence leg, folded into `BaselineOK`). No marker reflection → **no finding at all** for that parameter (and no further spend). | No reflection: none. Probe header in baseline: candidate at most |
| Probes | Two distinct probes, value = `marker\r\nX-ANPU-<nonce>: <nonce>` with crypto-random per-probe nonces (token-safe hex; no trailing end-header line — one injected header per probe is the off-the-shelf one-request trap, and the exact header appearing in the response already proves the split). A probe **splits** iff the response **headers** (name case-insensitive, as servers canonicalize e.g. `X-Anpu-…`) contain the exact header name with the exact nonce value. Body-only appearance never counts as a split. | 1 split: candidate. Body-only echo: no finding (see below) |
| Control | A third-distinct-nonce CRLF control is fetched; clean iff its response was received and its headers contain **neither probe header**. The control's own nonce splitting or not is immaterial — only probe-header absence matters. | Failed/unattempted: candidate at most |

**CONFIRMED** (High/High, grade-driving, title "CRLF injection confirmed in parameter …", CWE-113) requires the reflected, probe-header-free baseline **and 2 distinct splits** (both probes — the shared `Legs` ≥2 threshold, `evidence.Corroborated` via the `crlfCorroborated` wrapper) **and** a clean, attempted control, unit-matrix-pinned. **Candidate** (Medium/Medium, distinct candidate title): ≥1 true header split but corroboration incomplete for any reason (1 split, failed/unattempted control, a probe header in the baseline); split evidence is never silent. **Body-only reflection of the full header line with no true split → no finding** (deliberate, farm-pinned): the baseline already proves body reflection, so counting the probe's body echo as candidate evidence would fire on every safely-reflecting parameter and manufacture candidate noise; the candidate tier is reserved for evidence of an actual header split. Escaped reflection (CRLF shown as `\r\n` text) likewise yields no finding. Threshold-equivalence: confirmation requires strictly more evidence than candidacy (2 splits + baseline + control vs ≥1 split on a reflected baseline); every leg is necessary, and relaxing any leg can only demote CONFIRMED → candidate, never toward silence once a split exists or upward.

**Budget:** 6 targets × 1 parameter × 4 requests (1 baseline + 2 probes + 1 control) = **24** worst case, all charged once via `evidence.Fetcher` (parity: httptest hits == `Ledger.Count("CRLF")`); a parameter whose marker does not reflect costs only the baseline. Exhaustion warns and skips — split evidence already collected degrades to the candidate tier (a confirmation without the control leg is never emitted). Evidence names the marker, each split probe header, and the control (attacker-chosen values only, never response bodies or other targets' data).

## GraphQL abuse suite

Beyond introspection disclosure, the API stage runs four safe read-only checks on every known GraphQL endpoint: array-batched queries (brute-force amplification past request-count limiters), `Did-you-mean` field suggestions (schema reconstruction aid), queries over GET (CSRF exposure), and unbounded query depth (DoS exposure, tested only when introspection succeeded so the probe is schema-valid). No mutations are ever sent.

## Active testing & OOB confirmation

The Active engine probes query/path vectors with per-rule request budgets. Signal discipline: error-based SQLi is baseline-subtracted (High/Medium, never Critical on a string match), and a boolean-differential rule (`' AND '1'='1` vs `' AND '1'='2`, stability-gated) confirms blind SQLi at High/High. Single-technique differentials are capped at Medium and tagged needs-review — fully earned High/High requires a 200×3 same-content-type baseline, a random control, and an evidence bundle. The same contract now covers XSS (baseline + random control + reflection-context classification; comment/script context capped at Medium), command injection (baseline-subtracted canary marker earns High with echo-guard, bare error strings capped at Medium, never Critical), HTTP smuggling (length differentials capped at Medium), and blind timing (double-sleep capped at Medium as a same-family repeat). Nuclei/ZAP matches with no captured evidence (`evidence.unavailable`) are capped at Medium/Medium. Dedup keeps max severity but flags `disputed-sources` + needs-review when merged sources span 2+ severity ranks.

Ultra-only confirmations (Phase 3, wired via `active.SetUltraConfirm` in `runScan` — advanced behavior is byte-identical): an XSS finding whose second benign tag family (`<u>` vs `<b>`) also reflects unescaped rises to High confidence; a command-injection error signal raised by two metacharacter families (pipe vs `;` vs backtick) clears the review flag at Medium/Medium; a blind-timing double-sleep whose 2s/5s delays scale with the sleep argument upgrades to High/High (`delay-scaling-confirmed`). Smuggling deliberately has no ultra upgrade — length differentials cannot confirm a desync at any budget. Schema-declared API parameters flow into the engine as query and JSON-body vectors, lighting up the POST branches of the SQLi/NoSQL/SSRF rules. SSRF covers AWS/Alibaba/DigitalOcean metadata plus a single canary for non-URL-looking parameters.

`--oob-interactsh` (opt-in) registers one session on the public interactsh fleet and upgrades blind SSRF, XXE, and Log4Shell from "injected" to CONFIRMED when a callback carrying the probe nonce is observed (12s window per probe). Without the flag, behavior is byte-identical to in-band-only mode. Callback metadata goes to interactsh servers — only use against targets you own or are authorized to test. Your own listener stays supported via `--oob-host` (manual verification).

A cache-poisoning oracle probes unkeyed headers (X-Forwarded-Host and friends) with an inert canary on cacheable pages only, then re-requests clean: persistence proves cache-key exclusion (High/High), reflection without persistence is a Medium candidate. Non-cacheable reflection stays silent (host-header territory).

## Engine capability matrix (what each check can and cannot prove)

Severity/confidence below are what the engine emits today, verified against the rule code. **Proven** means the claim is earned by execution proof or a corroborated differential; **capped** is what the same engine emits without that proof. Rows marked † exceed the corroboration contract today (single-signal evidence at High-or-worse) — treat them with extra review; they are scheduled hardening candidates, not falsehoods.

### Active differentials and confirmations

| Engine (rule ID) | Proves (best claim) | Without that proof (cap) |
|---|---|---|
| `sqli-boolean-differential` | TRUE≈baseline + FALSE diverges + 200×3 same CT + random control → **High/High** | **Medium/Medium** + `single-technique` review |
| `xss-reflected` | Tag reflected unescaped, baseline + control clean, executable context → **High/Medium**; ultra second tag family → **High/High** | **Medium/Medium** + review (comment/script context, missing control) |
| `dalfox` (embedded fallback) | Baseline marker reflected in a confirmable context (positive in-window evidence: body/attribute/navigational-URL/JS-in-JS-typed-script, JS string in a quoted event-handler attribute (known-name gate plus, for element-scoped SVG animation handlers, a dispatching-element check inside `<svg>` ancestry — `onbegin`/`onend`/`onrepeat` on animate/animatemotion/animatetransform/set within `<svg>`; `onzoom` stays candidate everywhere (no current dispatch evidence); wrong-element/no-ancestry scoped reflections stay candidates; P0-1 fixed in PR-C under the prefix-scan svg-depth approximation), JS-string/code in double-escaped script content past the `<!--` comment line and outside any JS comment — all fully scanned, marker ≤400 bytes) + ≥2 distinct context payloads reflected unencoded in that context + encoded/inert control clean (JS-escaped control for the event-handler family) → **High/High** (grade-driving) | Single reflected payload, failed/missing control, or candidate-only context (RCDATA/raw-text/script-data/retained script-double-escaped/non-navigational URL/retained event-handler/template/select/frameset/comment/tag/unknown) → **Medium/Medium** candidate (no grade drive) |
| `cmd-injection-indicator` | Canary marker differential + echo-guard → **High/Low** | **Medium/Low** + review (bare error strings); ultra second family clears review at Medium/Medium; never Critical |
| `blind-timing` | Double 5s sleep → **Medium/Medium** + `timing-differential` review | — ; ultra 2s/5s delay scaling → **High/High** |
| `http-smuggling` | — (length differentials cannot confirm a desync) | **Medium/Low** + `single-technique` review; no ultra upgrade by design |
| `log4shell-jndi` | OOB callback → **Critical/High** | Reflection → **High/Medium** (Critical needs the callback) |
| `ssrf` | OOB callback → **Critical/High** | Metadata content reflected → **Critical/Low** † |
| `rfi` | OOB callback → **Critical/High** | Inclusion signal reflected → **Critical/Medium** † |
| `xxe` | OOB callback or entity expansion → **Critical/High** | Error disclosure → Medium; status change → Low (severity stays Critical †) |
| `ssti-math-probe` | Benign math evaluated server-side + echo-guard → **Critical/High** | — (execution proof is the gate) |
| `ssti` (math-differential corroboration) | Random-marker baseline reflected raw and free of probe products + ≥3 distinct evaluated `{{a*b}}`/`${a*b}}` probes (random 5-digit operands; either family alone can reach 3) + clean distinct-operand control, all via `internal/evidence` → **High/High confirmed** (title "Server-side template injection confirmed…") | Marker reflected + 1–2 probes evaluated, or evaluation with a failed/unattempted control or a probe product in the baseline → **Medium/Medium candidate**; no reflection or no evaluation → no finding; safe profile never runs the stage |
| `crlf` (header-injection corroboration) | Random-marker baseline reflected raw in body and free of probe headers + 2 distinct CRLF probes (`marker\r\nX-ANPU-<nonce>: <nonce>`, crypto-random nonces) each splitting into their exact response header (name case-insensitive) + clean attempted third-nonce control, all via `internal/evidence` → **High/High confirmed** (title "CRLF injection confirmed…") | ≥1 true split but corroboration incomplete (1 split, failed/unattempted control, probe header in baseline) → **Medium/Medium candidate**; body-only header-line echo or escaped reflection → no finding; no marker reflection → no finding; safe profile never runs the stage |
| `code-inject` | Arithmetic evaluated + baseline-subtracted → **Critical/Medium** † | Single reflected evaluation at Critical — review manually |
| `path-traversal` | `/etc/passwd`/`win.ini` content marker → **High/High** | Marker required; no marker, no finding |
| `open-redirect` | External `Location` observed, never followed → **Medium/High** | Same-site/subdomain echoes excluded (not CWE-601) |
| `redirectpack` (corroboration pack) | Internal baseline (`/`) with internal Location class + encoded control NOT landing on the sentinel + ≥2 distinct variant families (absolute / scheme-relative / triple-slash / backslash / encoding / allowlist-userinfo) redirecting to the per-run sentinel host, Location classified with browser-equivalent normalization (tab/newline stripping, backslash→slash for special schemes, real host parse incl. userinfo/port/fragment) → **High/High confirmed** (title "Open redirect confirmed…") | Single-family sentinel redirect or other external redirect → **Medium/Medium candidate** (title "Open redirect via …" preserved from the pre-corroboration pack); failed/missing control or off-site baseline never confirms; same-host/subdomain echoes are not external |
| `crlf` | Canary header appears in response → **Medium/High** | — |
| `host-header` | Nonce reflected in body/`Location` → **High/High** | `Location` redirect = reset-poisoning path |
| `cache-poison` | Clean re-request persists → **High/High** | **Medium/Medium** reflection-only candidate |
| `sqli-error` | Error string, baseline-subtracted → **High/Medium** † | Single string match — second family wanted |
| `ldap` / `xpath` / `ssi` | Error/marker string, baseline-subtracted → **High/Medium** † | Single string match — second family wanted |
| `nosql` | Operator differential; status-change/auth-bypass → **High/High** | Baseline differential otherwise (Medium+) |
| `deserial` (adversarial) | Error disclosure, baseline-subtracted → **Critical/Medium** † | Single error string at Critical — review manually |
| `file-upload` (adversarial) | Polyglot accepted at upload endpoint → **Critical/Medium** † | Heuristic acceptance — confirm exploitability manually |
| `jwt-weak-verification` (adversarial) | alg:none acceptance differential → **High/Medium** | Heuristic reflection — confirm with a forged session |
| `mass-assignment` / `business-logic-tamper` / `prototype-pollution` (adversarial) | Reflection/status differential → **High/Medium** | Heuristic — confirm business impact manually |
| `schematype` / `schemarequired` | Garbage-type/omission differential → **Medium/Medium** | — |
| `schemacontent` | Garbage-type differential → **Low/Medium** | — |
| `bypass-403` | Dissimilar bypass vs denied baseline + root control → **Medium/Medium** | Catch-all fallbacks rejected |
| `race` / `session-fixation` / `password-policy` / `logout` / `exposed-session` / `rate-limit` | Status/length/timing heuristic → **Medium/Low–Medium** | Heuristic tier — confirm impact manually |
| `formula` / `buffer` / `hpp` | Reflection/error differential → **Medium/Low–Medium** | Indicator tier, not proof |

### Exposure and discovery natives

| Engine | Proves (best claim) | Without that proof (cap) |
|---|---|---|
| `dirs` | 200 + differs from soft-404 baseline + root shell + no WAF markers → **High/High** (critical paths; Medium/Low/Info lower tiers) | Suppressed otherwise; 401/403/406 → warnings only, never findings |
| `backup` | Per-family magic/format proof + second signal (parseable zip/tar/tar.gz entry listing with ≥2 entries or a backup-ish name; gzip + ≥2 decompressed text families on ≥2 distinct tokens; ≥2 SQL patterns; ≥2 suffix-copy content families on ≥2 distinct tokens; exact 7z/rar/bzip2 magic + size sanity) + soft-404/root/WAF vetoes → **High/High confirmed** (title "Backup file exposed confirmed: …") | Magic present but empty/corrupt/single non-backup-ish listing, single pattern family, or short magic prefix → **Medium/Medium candidate** (pre-sharpening title); no format signal → no finding. Status/size alone never confirms; archives never extracted to disk |
| `backupplus` | Same gates as before this sharpening; archive suffix → **High/Medium**, otherwise Medium/Medium (status-only expansion, ≤62 GETs) | Suppressed otherwise. Unchanged by the backup sharpening except the exposedconfig partition guard for `/config.php.bak` + `/web.config.bak` |
| `exposedgit` | HEAD pattern (`ref: refs/…` first line or bare SHA) + `.git/config` with `[core]` + `[remote "..."]` + `url=` → **High/High** (title "Exposed .git repository…") | HEAD alone, `[core]`-only config, or `/HEAD` fallback → **Medium/Medium candidate** ("Possible exposed .git metadata (single marker)"); the pre-sharpening HEAD+`[core]`-only High is retired. Remote URLs/refs never printed |
| `exposedconfig` (env/config dumps) | Per-class primary pattern + second distinct family in the same body (table above: ≥2 distinct env keys + credential pattern; `<configuration>` + `connectionStrings`/`appSettings`; `services:` + ≥2 subkey families; AWS section + both keys; `<?php` define + credential name) + control/root difference → **High/High** with "confirmed" titles | Single weak pattern → **Medium/Medium candidate** (env keeps the pre-sharpening title); no primary pattern → no finding. Legacy SVN/HG/BZR/DS_Store single markers keep their pre-existing Medium/High. Evidence: pattern types/counts/key names only — values redacted |
| `actuator` / `debugpages` / `soap` / `apiconsole` / `saml` | Content marker + control/root difference → **High/Medium or better** (confirmed markers reach High confidence) | WAF block pages vetoed; heapdump uses header-triple vs root |
| `originip` | Title equality **plus** body similarity → **Low/Medium** | Title-only match insufficient |
| `portscan` | TCP connect → **Info/Confirmed** | Sanity probe suppresses liars; CDN caveat on every finding |

### Pipeline converters (not detectors)

| Stage | Rule |
|---|---|
| Nuclei / ZAP converters | Template/alert severities kept **only with captured evidence**; `evidence.unavailable` caps at **Medium/Medium** |
| `dedup` | Same DedupKey merges at max severity/confidence; ≥2-rank severity spans flag `disputed-sources` + needs-review |
| `feeds` (KEV) | Catalog listing appends reference always, but upgrades to Confirmed **only if already High** — a listing corroborates, never manufactures certainty |

## Master Ghost Core (P0)

Low-visibility transport via `--ghost`, for contracted red-team
engagements where alerting defenders mid-test would invalidate the
assessment:
- **Ghost Transport** (`http/ghost.go`): utls (Chrome 131 JA3, h2, GREASE) + stable header set in Chrome 131 order (`GhostHeaderOrder`). Note: Go's stdlib serializes h1 headers sorted, so true wire-order control needs an fhttp-style fork (tracked); ghost still removes all scanner-specific header behaviors.
- **Proxy Pool** (`http/proxy_pool.go`): RoundRobin per-request rotation with healthcheck, SOCKS5 via `x/net/proxy` (fixes `client.go:644` leak)
- **Jitter** (`http/jitter.go`): Pareto 800-3500ms lognormal (replaces uniform 50-250ms in `client.go:590`)
- **Canary suppression** (`active/canary.go`): `ghostPrefix` (default `anpu` → `""` when `--ghost`, no `anpu-` substring), `XSSCanary`/`CacheCanary`/`HostCanary`/`RedirectCanaryDomain`/`XXECanary`/`OOBNoncePrefix`/`CmdCanary`/`CRLFCanaryHeader`/`SSICanary`/`RFICanaryPath`/`HPPPollutedValue`/`XXEEntity`/`Log4ShellNonce`/`DeserialPayload`/`UploadMarker`/`SessionFixationCanary` all ghost-aware (verified by `TestGhostCanariesContainNoAnpu`)
- **Pipeline sharding** (`scanner/pipeline.go:99`): `GhostWorkers` (default 4) shards endpoints across workers; `ArtifactPool.Add` thread-safe (`interface.go:136`); recon publishes endpoint URLs to the pool (Vault entries only ever hold real harvested values, never placeholders)

## Master Coverage (P1)

New injection families (Benign/LowImpact, RequestBudget 3, non-adversarial):
| Rule | ID | CWE | Payload | Signal |
|---|---|---|---|---|
| LDAP | `ldap-injection` | CWE-90 | `*)(uid=*))(|(uid=*` | LDAP error/reflection |
| XPath | `xpath-injection` | CWE-643 | `' or '1'='1` | XPath syntax error |
| SSI | `ssi-injection` | CWE-97 | `<!--#exec cmd="echo" -->` | SSI directive reflection |
| HPP | `hpp-injection` | CWE-235 | `?id=1&id=2` | duplicate param body diff |
| RFI | `rfi-indicator` | CWE-98 | `http://evil.invalid/canary` | inclusion signal / OOB |
| Code Injection | `code-injection` | CWE-94 | `1337*1337` | arithmetic eval |
| Buffer | `buffer-overflow-indicator` | CWE-120 | `A*10000` | 5xx / truncation |
| Formula | `formula-injection` | CWE-1236 | `=cmd|' /C calc'!A0` | verbatim reflection |

Auth/Session (adversarial-gated, RequestBudget 2–3):
- `session-fixation` (CWE-384): pre-set JSESSIONID/PHPSESSID reuse
- `exposed-session-id` (CWE-598): `;jsessionid=` / `PHPSESSID` in URLs
- `logout-invalidation` (CWE-613): session cookie not cleared on logout
- `password-policy-weak` (CWE-521): trivial passwords accepted

Rate-limit (API4):
- `api-rate-limit-missing` (CWE-770): 10 rapid GETs, no 429/X-RateLimit

IDOR/BOLA (Q5 resolved: advanced default, safe stays clean):
- `idor-tester` (authz/idor.go, `modules.IDOR`, toggle `idor`): numeric `id|user_id|order_id` id+1 replay under contextB, RequestBudget 5, same-URL diff `authz/scanner.go:40`. On for advanced/ultra (read-only GETs, like Active), off for safe.

## Adversarial (authorized ultra)

Hazardous probes are gated behind `--adversarial --confirm-authorized` on authorized ultra targets only (Benign/LowImpact only, no `SafetyDestructive`, no data destruction). They reuse the stateful session (`ScanContext.Session{Jar,Vault,Extractors}` + `ArtifactPool`, `client.DoWithSession` via `anpuhttp` with `Jar` cookie replay, `pipeline.go:124-126` propagate) and vector upgrade (`VectorHeader` enabled, `max 6→20`, `VectorWebSocket` via `jsintel.go` `wss?://`).

* **Stateful multi-step:** login → CSRF → IDOR/mass-assign chaining via shared `Vault` (real harvested values only) and `Extractors` plus the `ArtifactPool` endpoint feed published after Recon.
* **Header/body/WS:** `apiVectorsFor` now emits `VectorHeader` (Host/Origin/Referrer) + `VectorWebSocket` (`ws://`/`wss://` same-host from JS intel) + `VectorJSONBody` (already) — tested by `ExtractWebSocketVectors` and `route.Sample`.
* **Time+OOB & soft-404:** `soft404.go` mirrors `dirs.go:122,176` baselineA/B + root + `similarity 0.85`, `route/classifier.go` `3–5 samples when count>10` (4 default, 3 if ≤7, 5 if >20), gate `active/scanner.go:50-115` `status!=200||CT!~html/json||soft404>0.85 skip` fail-open.
* **IDOR/mass-assign/JWT/race/smuggling/proto-pollute:** 6 rules `jwt-weak-verification` (alg:none), `mass-assignment` (auto-binding), `business-logic-tamper`, `race-condition` (2 concurrent `GET` via `anpuhttp` budget 8), `http-smuggling` (CL.TE/TE.CL via `DoWithHeaders` budget 5, `CWE-444`), `prototype-pollution` (`__proto__`) + existing `sqli-boolean-differential` hardened (`StatusCode/Len/CT` triple, `200×3 same CT` else `single-technique` tag+snippets+random control, keep High) — all `SafetyLowImpact` `RequestBudget 5–8` via `anpuhttp`, budget respected via `RequestsMade`.
* **GraphQL alias flood:** `graphql_abuse.go` `CheckGraphQLAliasFlood` 100 aliases `a0…a99` `postGraphQLBody` via `anpuhttp` counted toward API `10s×3` budget (max 4 when introspect OK) — `CWE-770` `Low` DoS.
* **Evidence bundles:** `EvidenceBundle{Curl,RequestMethod/URL,ResponseStatus,ResponseSnippets,NeedsReview,Technique,Snippets}` `omitempty` (fixture `anpu scan --only headers` byte-identical), dedup `Param|CWE` key + `canonicalize query` (`?b=2&a=1→a=1&b=2`) `finding.go:222` + `dedup.go:21-58`, HTML `curl` + bundle + FP disclaimer `reporting/html.go:162-191` (`single-technique High kept High but tagged needs review, 200×3 same CT + random control + bundle required for fully earned High/High`). `Grade F 9.0` via `max+volumeBonus 1.5 cap10` (`scoring.go:106`).

Run: `anpu scan https://authorized.example.com --profile ultra --adversarial --confirm-authorized --oob-interactsh`

## Safety boundary

All active HTTP requests use ANPU's shared client and target-validation path. The scanner is designed to reject loopback/private/local destinations unless the application is explicitly run with the local-network testing override used by controlled fixtures.

These guardrails reduce accidental harm; they do not grant authorization. Only scan systems you own or are explicitly authorized to test.
