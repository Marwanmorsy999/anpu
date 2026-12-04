# Request-budget coverage map (as of v0.5.11)

Generated offline; generator script not committed.

**Method**: stages from `cmd/anpu/pipeline_stages.go` `Stage.Budget`; parity status from `*_parity_test.go` files next to each scanner (httptest + Ledger.Count == hits invariant).

| Stage | Declared cap | Parity-covered |
| ----- | ------------ | -------------- |
| `ArchiveURLs` (archiveurls) | 3 | no |
| `CommentMiner` (commentminer) | 2 | no |
| `BrokenLink` (brokenlink) | 22 | yes |
| `OriginIP` (originip) | 3 | no |
| `ExposedGit` (exposedgit) | 4 | no |
| `ExposedConfig` (exposedconfig) | 8 | yes |
| `Actuator` (actuator) | 14 | yes |
| `DebugPages` (debugpages) | 10 | yes |
| `OAuthAnalyzer` (oauth) | 6 | yes |
| `SAMLMetadata` (saml) | 5 | yes |
| `PostMessage` (postmessage) | 6 | no |
| `JSSecrets` (jssecrets) | 9 | no |
| `Jsluice` (jsluice) | 9 | no |
| `HiddenParams` (hiddenparams) | 64 | yes |
| `VerbTamper` (verbtamper) | 21 | yes |
| `CacheDeception` (cachedeception) | 8 | yes |
| `ForbiddenBypass` (forbiddenbypass) | 24 | yes |
| `APIVersion` (apiversion) | 11 | no |
| `APIConsole` (apiconsole) | 12 | yes |
| `VHost` (vhost) | 13 | yes |
| `GraphQLFP` (graphqlfp) | 8 | yes |
| `GraphQLSchema` (graphqlschema) | 3 | no |
| `SSTIExpand` (sstiexpand) | 24 | yes |
| `NoSQLExpand` (nosqlexpand) | 18 | yes |
| `H2Smuggle` (h2smuggle) | 5 | no |
| `RedirectPack` (redirectpack) | 22 | yes |
| `LFIPack` (lfipack) | 20 | yes |
| `CVEPack` (cvepack) | 3 | no |
| `CORSPlus` (corsplus) | 12 | yes |
| `BackupPlus` (backupplus) | 62 | yes |
| `FaviconPlus` (faviconplus) | 9 | yes |
| `DebugMethods` (debugmethods) | 8 | yes |
| `EncodePoly` (encodepoly) | 13 | yes |
| `DiffOracle` (difforacle) | 8 | no |
| `Soap` (soap) | 10 | yes |
| `Wafdetect` (wafdetect) | 5 | no |
| `Oauthpack` (oauthpack) | 17 | yes |
| `Ppollute` (ppollute) | 6 | no |
| `Swscope` (swscope) | 6 | yes |
| `Timeoracle` (timeoracle) | 11 | no |
| `Jwtconfirm` (jwtconfirm) | 7 | no |

**Summary:** 25/41 stages have fixture-level parity tests. Uncovered: ArchiveURLs, CommentMiner, OriginIP, ExposedGit, PostMessage, JSSecrets, Jsluice, APIVersion, GraphQLSchema, H2Smuggle, CVEPack, DiffOracle, Wafdetect, Ppollute, Timeoracle, Jwtconfirm
