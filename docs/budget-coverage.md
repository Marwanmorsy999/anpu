# Request-budget coverage map (as of v0.5.11)

Generated offline; generator script not committed.

**Method**: stages from `cmd/anpu/pipeline_stages.go` `Stage.Budget`; parity status from `*_parity_test.go` files next to each scanner (httptest + Ledger.Count == hits invariant).

| Stage | Declared cap | Parity-covered |
| ----- | ------------ | -------------- |
| `ArchiveURLs` (archiveurls) | 3 | yes |
| `CommentMiner` (commentminer) | 2 | yes |
| `BrokenLink` (brokenlink) | 22 | yes |
| `OriginIP` (originip) | 3 | yes |
| `ExposedGit` (exposedgit) | 4 | yes |
| `ExposedConfig` (exposedconfig) | 8 | yes |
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
| `NoSQLExpand` (nosqlexpand) | 18 | yes |
| `H2Smuggle` (h2smuggle) | 5 | yes |
| `RedirectPack` (redirectpack) | 22 | yes |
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

**Summary:** 41/41 stages have fixture-level parity tests.
