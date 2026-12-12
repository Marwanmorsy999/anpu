# Self-audit + field research backlog (2026-12-13)

Docs-only audit/research record for branch `docs/self-audit-field-research`,
based on `origin/main` at `b7c37be159b810aeaf85226858372bd593ff7c48`
(post-#146). No code, tests, bench fixture, ground-truth, or workflow files
are changed by the PR that adds this document. Where a living doc was
wrong against the code at that base, the fix is in that doc in place;
where a historical record (`docs/benchmark-head-to-head.md`) is wrong or
incomplete, the correction is in a new dated addendum section there,
never by rewriting prior sections. The gated section of
`docs/benchmark.md` (between the `BENCH` markers) was **not** hand-edited;
no gated drift was found (see Appendix A, A8).

## Executive summary — P0 first

**P0-1 (quarantined): the dalfox event-handler promotion gate is
name-only; it does not check that the named event can fire on the
reflected element.** `dalfoxKnownEventHandlerAttrs`
(`internal/integrations/dalfox_xss.go:921-950`) admits element-specific
handler names — including the SVG animation handlers `onbegin`,
`onend`, `onrepeat`, `onzoom` (`dalfox_xss.go:944-945`, described there
as SVG animation/zoom handlers at `:913-914`) — and the promotion gate
(`:992-997`) requires only known name + quoted value + first occurrence
+ start tag + ordinary element (not template/select/frameset/script/
RCDATA/raw-text). There is no element×event dispatch matrix. A sink
such as `<button onbegin="show('<marker>')">` therefore classifies
`js-event-string-single`, its JS-only probes reflect, the JS-escaped
control is clean, and `dalfoxCorroborated` (`dalfox_xss.go:241-246`)
emits a High/High CONFIRMED finding — although `begin` is a
`SVGAnimationElement` event (MDN, bibliography §X1) that is never
dispatched to an HTML `<button>`, whose `onbegin` attribute a browser
does not compile as a handler for that element. The same loose subcase
covers other element-specific names on elements that never fire them
(e.g. `onload` on a `<div>`; `load` is a window/element-load event,
MDN §X2). Global handlers on elements that fire them
(`onclick` on a `<button>`) are unaffected.

Disposition: **quarantined, not fixed here.** This round is docs-only,
so `docs/scanners.md` now states the current name-only behavior
accurately and flags it, and the backlog (Phase 2, rank 1) carries the
fix as the first follow-up item. Do not quote a `js-event-string-*`
CONFIRMED verdict as proven browser execution for an element-specific
handler/element pair until rank 1 lands.

All other named P0 candidates were evaluated and cleared or reduced to
evidence-strength notes (§P0 candidates evaluated below): generic
attribute confirmation via end-tag reflections is sound by the
breakout-probe precedent; script-raw `var q=` shapes are an
evidence-strength weakness, not a fabricated vulnerability;
redirectpack families match the WHATWG subset they claim; backup
`listingConfirms` on benign-name archives is by-design documented
exposure (format proof), not a browser/server execution claim.

Audit counts (Appendix A): P0=1, stale=3, overclaim=2, drift=1,
inconsistency=3, verified/cleared=7, plus the A12 contract-risk row
noted separately (mirroring Appendix A accounting exactly).
No gated drift in `docs/benchmark.md`: 25 bench signals, safe 13 /
advanced 82 findings, provenance digest `b03c03443e42` recomputed =
`sha256(tests/bench/ground-truth.yml)[:12]`.

### P0 quarantine subsection — P0-1 event-handler element×event mismatch

- **Contract (current, code):** `js-event-string-{double,single,backtick}`
  confirmable when the marker sits in a JS string literal inside a
  quoted, first-occurrence, known-named `on*` attribute on an ordinary
  start-tag element (`dalfox_xss.go:72-85`, gate `:992-997`); ≥2
  JS-only probes reflect (`dalfoxJSOnlyTemplates`, `:1294-1300`);
  JS-escaped control clean (`dalfox.go`, control leg).
- **Why it is too loose:** the gate tests the attribute *name* against
  a 100+-entry set, never the (element, event) pair. Element-specific
  events in the set include SVG animation (`onbegin/onend/onrepeat` —
  `SVGAnimationElement` interface events), zoom (`onzoom` — SVG view
  element), media playback (`oncanplay`, `onplay`, `onseeked`, … —
  media elements), form submission/reset (`onsubmit`, `onreset`,
  `onformdata` — form), `onload/onunload` (window/body/loadable
  elements), `oninvalid` (form controls that can be invalid), etc.
  On an element that never dispatches the event, the reflected JS
  string breakout is inert text in an attribute a browser does not run
  for that element, yet the finding is emitted at the grade-driving
  High/High tier. That meets this audit's P0 definition: a CONFIRMED
  context that browsers do not actually execute.
- **Exemplar (provable subcase):** `<button onbegin="show('…')">`.
  MDN's `SVGAnimationElement` page (fetched, §X1) defines `beginEvent`
  as an event *of the SVGAnimationElement interface*, fired when that
  element's local timeline begins, with `onbegin` as its handler
  property. An HTML button is not an SVG animation element; no `begin`
  event is ever dispatched to it. The classifier nevertheless promotes
  it (code path above; the in-tag test suite pins `onclick` on
  `<button>` at `dalfox_xss_test.go:86-88` but has no
  element-mismatched handler case).
- **Scope of the loose subcase:** only the handler-string family, and
  only element-specific handler names on elements that cannot fire
  them. It does not affect element-content, attribute-breakout,
  navigational-URL, plain `<script>` JS-string/code, or double-escape
  families, nor global handlers (`onclick`, `onmouseover`, `onfocus`
  on focusable elements, …) on ordinary elements.
- **Doc disposition in this PR:** `docs/scanners.md` (engine-matrix
  Dalfox row, XSS-confirmation paragraph, capability-matrix dalfox
  row) now says the gate is name-only and flags the quarantine;
  `docs/benchmark-head-to-head.md` carries a dated addendum correcting
  the PR-B addendum on this point without rewriting it. No behavior
  change is made this round (docs-only constraint); the fix is backlog
  rank 1 / PR-C.

## Phase 0 — self-audit findings

Method: re-read `docs/scanners.md`, `docs/benchmark.md`,
`docs/benchmark-head-to-head.md`, `docs/budget-coverage.md`,
`docs/modules.md` against post-#146 code (`internal/integrations/
dalfox_xss.go` + `dalfox.go`, `internal/redirectpack/`,
`internal/exposedconfig/classify.go`, `internal/backup/classify.go`,
`cmd/anpu/pipeline_stages.go` budgets, plus spot-counts in
`internal/technology/`, `internal/active/`, `internal/takeover/`).
Every finding with file:line evidence is in **Appendix A**. Narrative
summary:

### Verified true (no drift)

- **Bench counts/digest (gated):** 25 signals in
  `tests/bench/ground-truth.yml` (ids at `:46,55,65,111…349`) = 25 rows
  in `docs/benchmark.md:29-53`; safe 13 total (10/3), advanced 82
  (51/31) at `benchmark.md:55-56`; provenance digest
  `benchmark.md:61` (`b03c03443e42`) = recomputed
  `sha256(ground-truth.yml)[:12]`. No gated edit made or needed.
- **Budgets:** all 43 `Stage.Budget` values in
  `cmd/anpu/pipeline_stages.go` (e.g. Dalfox 180 `:294`, RedirectPack
  102 `:249`, ExposedConfig 14 `:208`, ExposedGit 4 `:207`, Backup 72
  `:202`, BackupPlus 62 `:257`) match `docs/budget-coverage.md:13-51`;
  44 `*_parity_test.go` files cover the 43 budgeted stages (plus
  `subdomains`/`integrations` extras). `docs/budget-coverage.md:3`
  states its generator is not committed; grep of `cmd/`+`internal/`
  confirms no committed generator, so the one-line re-verification
  note added there is a hand edit a test cannot reject (no
  docs-consistency test references it; see Validation).
- **Modules counts:** 110 `internal/` packages (`go list`), 99
  `Stages`-literal entries (`pipeline_stages.go:129-300`), 89 distinct
  stage packages, 43 budgeted stages — all as `docs/modules.md:21-34`
  claims. Only its provenance/line references were stale (A6).
- **Placeholder guard (#145) in living docs:** `docs/scanners.md:199`
  describes `isPlaceholderEnvValue` semantics
  (`internal/exposedconfig/classify.go:96-119`) accurately — whole-value
  only, pair still counts, shaped values containing placeholder words
  still confirm (`classify.go:183-191`). The guard exists **only** for
  env files; AWSINI/PHP/backup families have none (A12/backlog rank 2),
  and the docs do not claim otherwise for those families.
- **PR-B promoted subkinds/gates/trap-6:** `docs/scanners.md:284,310`
  and the PR-B addendum (`benchmark-head-to-head.md:1870-1929`)
  describe event-handler JS-string and double-escape JS/code promotion,
  the JS-escaped control, and the trap-6 flip (farm test
  `fabrication_farm_test.go:162-180`) consistently — except the two
  omissions fixed in this PR (in-comment gate A5; element×event P0-1).
- **Scope-equivalence framing (#142):** the
  `benchmark-head-to-head.md:1580+` section repeats "scope-equivalent
  under the declared subset above; not a full-tool equivalence" on
  every compared table (`:1719-1722`, `:1804-1806`, `:1844-1846`) and
  declares mode exclusions up front (`:1646-1664`). `docs/benchmark.md`
  makes no nuclei-equivalence claim. Consistent; see Phase 1 §6.
- **Redirectpack taxonomy:** 12 sentinel variants / 7 family keys
  (`redirect_classify.go:121-141`), baseline+control+≥2-family
  predicate (`:82-91`), 3xx status gate (`scanner.go:186-192`,
  `:238-243`) — as documented in `scanners.md:84,322` and
  `budget-coverage.md:59` (102 = 6×17).

### Fixed in this PR (living docs)

- Technology fingerprint count "~130" → 119 entries (`scanners.md:10`
  engine matrix and `:143` Technology section; entries counted in
  `internal/technology/detector.go` signature blocks `:91-120`,
  `:153-183`, `:230-407` = 13+1+1+4+16+3+81). **Stale.**
- Active "Master 11 injection families" → 8 (`scanners.md:36`; the P1
  registry block is 8 rules, `internal/active/engine.go:94-102`, and
  `scanners.md:373-383` itself tabulates 8). **Stale/inconsistency.**
- Dalfox "anything weaker stays a candidate" → zero-probe qualifier
  (`scanners.md:284`; `dalfox.go:288-290` returns no finding when no
  probe reflects in a confirmable context). **Overclaim.**
- Double-escape in-comment exclusion added to `scanners.md:284,310`
  (code `dalfox_xss.go:1140-1144`; tests `dalfox_xss_test.go:54-56`,
  `:576-577`). **Drift.** Head-to-head corrected by addendum (A5).
- Dalfox engine-matrix row control wording now includes the
  JS-escaped exception for the handler family (`scanners.md:43`).
  **Inconsistency.**
- `docs/modules.md` provenance re-verified at `b7c37be` and pipeline
  line references updated (`:3`, `:12`). **Stale.**
- `docs/budget-coverage.md:3` re-verification note (no cap changed).
- Script-raw statement-shape evidence caveat added (`scanners.md:284`,
  final sentence). **Overclaim (evidence strength).**

### P0 candidates evaluated (prove or clear)

1. **Element×event mismatch in handler whitelist — P0-1 CONFIRMED**
   (see quarantine subsection above). Code: name-only gate
   `dalfox_xss.go:992-997`; SVG names `:944-945` commented `:913-914`.
   Spec-side: MDN `SVGAnimationElement` beginEvent (§X1) and load
   event (§X2) fetched; WHATWG HTML §8.1.8.2 (event handlers on
   elements) fetched as TOC evidence that handler attributes are
   defined per element interface (§X3).
2. **Generic attribute-* via end-tag reflections — CLEARED.**
   `dalfoxInTagContext` returns `attribute-*` for generic attributes
   even on end tags (`dalfox_xss.go:1001-1038`), unlike the handler
   family which explicitly requires `!tag.closing` (`:992`). This is
   sound by the breakout-probe precedent stated in code (`:978-982`):
   the attribute-family probes are breakout payloads
   (`dalfoxAttrTemplates`, `:1254-1260`: `"><svg/onload=…>`), so a
   reflection inside an end-tag attribute still injects a new element
   that executes, even though the end-tag attribute itself is ignored
   by browsers (WHATWG parse-error row "end-tag-with-attributes …
   ignored", fetched HTML spec). The JS-only handler family has no
   breakout probe, which is exactly why it alone needs the
   compiling-attribute gate — and why candidate 1 remains a P0 while
   this one does not.
3. **Script-raw (`var q=`) syntax-error probe shapes — CLEARED as P0;
   evidence weakness retained.** Plain script-raw probes
   (`dalfox_xss.go:1242-1246`) are `;alert(1);//TOKEN` (primary),
   script-breakout `</script><svg…>` (second), case variant. In the
   test sink `var q=<marker>;` (`dalfox_xss_test.go:35,543`) the
   primary yields `var q=;alert(1);//…` — a whole-block SyntaxError,
   so that probe would not execute. But the second/variant breakouts
   close the script and inject an `<svg onload>` element that does
   execute, so the vulnerability is real and ≥2 *reflecting* roles
   include ≥1–2 *executing* constructions depending on shape. The
   same shape-dependence applies to JS-string statement breakouts in
   call-argument position (`show("<marker>")`), where the
   expression-breakout second (`dalfox_xss.go:1297`) is the sound
   leg. Conclusion: role counting overstates per-probe execution
   evidence in RHS shapes; it does not fabricate the vulnerability.
   Not P0. `scanners.md` now carries the caveat; backlog rank 1's PR
   sketch includes an expression-valid script-raw probe.
4. **Redirectpack families on non-WHATWG parsing — CLEARED.**
   `classifyRedirectLocation` (`redirect_classify.go:149-200`)
   implements the documented subset: tab/LF/CR removal (`:150-155`),
   C0 trim (`:156`), backslash→slash for special schemes (`:167`),
   ignore-all-slashes authority (`:170`, `:185`), then real
   `net/url` host parse (`:174`, `:189`) for userinfo/port/fragment.
   Each sent family (absolute, scheme-relative, triple-slash,
   backslash, encoding, allowlist-userinfo) lands on the sentinel host
   under WHATWG URL parsing (spec §4.4 states, bibliography §X4; the
   fetched spec's validation-error table itself lists
   `special-scheme-missing-following-solidus` with example
   `https:example.org` and `invalid-reverse-solidus`). Go `net/url`
   deviation (RFC 3986, opaque scheme without slashes; pkg.go.dev
   §X5) is neutralized by construction (`scheme://` + trimmed
   authority before `url.Parse`). Confirmation requires the exact
   sentinel host (`:234-236`); percent-encoded hosts classify
   external-other (candidate at most) — a recall limit, documented at
   `benchmark-head-to-head.md:1002-1007`.
5. **Backup `listingConfirms` on benign-name archives — CLEARED
   (by-design documented).** `listingConfirms`
   (`internal/backup/classify.go:608-621`) confirms on ≥2 entries of
   any name or ≥1 backup-ish name, after real magic+parse proof
   (`:154-195`). The claim is *exposure of a parseable archive at a
   backup path*, not content sensitivity — a server-side existence
   fact, not a browser-execution claim, so it cannot meet the P0
   definition. Docs state the rule plainly (`scanners.md:215`;
   limits at `benchmark-head-to-head.md:1532-1538`). Precision risk
   (a public two-file zip confirms) is noted as backlog-adjacent
   tightening in Phase 1 §4, not a quarantine.

## Phase 1 — field research

Every externally-sourced claim below cites a URL in the bibliography
(Appendix C) that was actually fetched with `webfetch` on 2026-12-13
and read (for the two very large spec pages, the fetcher's saved full
output was read). Unreachable URLs are listed in Appendix C and no
claim is based on them.

### 1. Secrets detection SOTA → value-awareness design for the #144 families

**What the field tools do (fetched primary text).**

- **Gitleaks** (repo README, §X6): rules are regex + optional
  `secretGroup` capture + per-rule Shannon `entropy` floor (example
  `entropy = 3.5`), keyword pre-filters, and allowlists with
  `OR`/`AND` conditions over commits/paths/regexes/**stopwords** —
  with the explicit note that stopwords target the *extracted secret*,
  not the whole match. Composite rules (primary + `required`
  auxiliary within line/column proximity) exist but are flagged
  experimental in the README. Detection is regex-first: "Regex is
  (almost) all you need" (linked blog title in README).
- **TruffleHog** (repo README, §X7): 800+ typed detectors classify
  first; then per-type **verification** against the service API
  (example: AWS detector performs `GetCallerIdentity`) yields three
  statuses — `verified` / `unverified` (detected, not confirmed valid;
  verification *may be disabled*) / `unknown` (verification attempted,
  errored). The offline switch is `--no-verification` ("Don't verify
  the results") — note the real flag name; there is no `--no-verify`
  in the fetched usage text. `--filter-entropy` filters *unverified*
  results by Shannon entropy; `--results=verified,unverified,unknown`
  selects statuses. Custom regex detectors support entropy floors and
  excluded-word lists against the captured secret. API verification
  is a phone-home by design: it sends the candidate secret to the
  issuing service.
- **Semgrep secrets** (fetched rule + registry layout, §X8/§X9):
  the community `generic/secrets/gitleaks/` rules are Semgrep
  `regex`-language translations of gitleaks rules (the fetched
  `aws-access-token.yaml` carries `source-rule-url` pointing at
  gitleaks' rule generator, severity `INFO`, metadata confidence
  `LOW`, and a single `pattern-regex` — the AKIA/ASIA shape). No
  entropy, no verification: shape only, honestly labelled low
  confidence.
- **Nuclei** (matchers docs, §X10): matchers are typed comparisons
  (status/size/word/regex/binary/dsl/xpath) with `condition: and|or`,
  `negative: true`, named multiple matchers under
  `matchers-condition: and`, and *global matchers* that scan every
  other template's responses (the docs' own example is a private-key
  regex + a Slack-webhook regex). Nuclei's secrets posture is thus
  "regex shape + AND-composition + negative legs", no value
  validation.

**Our current per-family state (code).** Env files already have the
#145 placeholder guard (`isPlaceholderEnvValue`,
`exposedconfig/classify.go:96-119`, applied `:183-191`). The other
#144 families extract **no values at all**:

| Family | Value extracted today? | Placeholder guard? | Code |
|---|---|---|---|
| Env (`/.env*`) | yes (key→value map) | **yes — #145 done** | `classify.go:163-227` |
| AWS INI (`/.aws/credentials`) | no — `\S+` presence only | no | `classify.go:40-41,283-297` |
| PHP define/assignment (`/config.php.bak`) | no — name on a config line only | no | `classify.go:43-44,308-331` |
| Backup suffix/gz env+php text | no — tokens are key/constant *names* | no | `backup/classify.go:459-519` |

**Concrete value-awareness design (offline, no fabrication).**
Baseline/control/corroboration shape is unchanged; only the
*credential leg* learns to read its value:

1. **Extract per family.** AWS INI: capture the value of
   `aws_access_key_id` / `aws_secret_access_key` assignments
   (strip quotes/comments). PHP: capture the 2nd argument of
   `define('NAME', <literal>)` when it is a quoted literal, and the
   RHS literal of `$password = '…'`-style assignments on lines already
   matching `phpConfigRe`; non-literal RHS (function calls, constants,
   concatenation) earns no value leg — *not* a failure of the file.
   Backup suffix/gz: extract the value already matched by
   `envKVRe` (`backup/classify.go:113`) and the define() 2nd argument
   per above; token-independence (`:436-438`, ≥2 families + ≥2 tokens)
   is retained unchanged.
2. **Generalized placeholder predicate (reuse, don't re-invent).**
   Lift `isPlaceholderEnvValue` semantics (`classify.go:96-119`) into
   the shared rule: whole-value comparison only — `${VAR}`/`$VAR`
   refs, `<angle>` templates, exact placeholder words, `changeme*`,
   `your-*-here`, `x{3,}`/`*{3,}` runs, empty. A pair/assignment whose
   extracted value is a placeholder earns **neither** the
   credential-shaped leg nor the credential-name leg (exactly the
   env precedent at `classify.go:183-191`); the structural legs
   (≥2 pairs, section+both keys, `<?php`+define) still count toward
   *candidate*, so placeholder-only files degrade CONFIRMED→candidate,
   never to silence. Whole-value-only is load-bearing: a shaped value
   merely *containing* a placeholder word (`sk_test_…`,
   `postgres://u:example@h`) keeps its shaped leg.
3. **Shaped-value legs retained and extended offline** (format/
   checksum/shape only, no network — the TruffleHog API-verification
   phone-home is explicitly rejected for local-first ANPU; our
   `--no-verification` equivalent is the permanent default):
   AKIA/ASIA-shape AWS ids, `sk_live|sk_test` shapes (already
   `classify.go:29-31`), password-bearing connection-string grammar
   (`:31`), 40-char base64-ish AWS-secret *shape* as a candidate leg
   only (never a sole confirm leg, since shape alone is weak).
4. **Entropy floor: do not gate CONFIRMED on it.** Real passwords are
   routinely low-entropy (`correct-horse` is two words; company
   names, seasons+digits). Gitleaks applies entropy per-rule where
   the *shape* is already token-like; TruffleHog applies
   `--filter-entropy` only to *unverified* results. Adopt exactly
   that discipline: entropy may *order* candidates or demote a
   name-only leg whose extracted value is both placeholder-free and
   very low entropy to candidate-with-note; it must never veto a
   structural + shaped-value confirmation. The placeholder predicate,
   not entropy, is what kills placeholder confirmations.
5. **Evidence stays redacted:** pattern types, counts, key names
   only — extracted values are compared in memory, never printed
   (existing hard rule, `scanners.md:207,226`).

### 2. XSS context classification vs spec

**Tokenizer states (WHATWG HTML §13.2.5, fetched §X11).** The fetched
parsing page's table of contents numbers the states our classifier
models: §13.2.5.2 RCDATA, §13.2.5.3 RAWTEXT, §13.2.5.4 Script data,
§13.2.5.18 script-data-escape-start, §13.2.5.20 script-data-escaped,
§13.2.5.22 escaped-dash-dash, §13.2.5.24/25 escaped end-tag,
§13.2.5.26 double-escape-start, §13.2.5.27 double-escaped,
§13.2.5.31 double-escape-end, §13.2.5.5 PLAINTEXT, §13.2.5.69 CDATA.
Our `dalfoxFindScriptClose` (`dalfox_xss.go:563-671`) implements
exactly these transitions: data --`<!--`→ escaped (§§18–20),
escaped --`<script`→ double-escaped (§§26–27), double-escaped
--`</script`→ escaped only (§31, *not* a close), escaped/data
--`</script`→ genuine close, `-->` in escaped/double-escaped
dash-dash (§§22, 29) exits to data, and `--!>` does **not** exit
(no comment-end-bang state exists in script data — the head-to-head
sixth addendum correction stands confirmed against the state list).
No attribute parsing on double-escape transitions matches the
tokenizer states (they consume only the tag name) — the fifth
addendum's pseudo-attribute fix is spec-correct.

**Annex B HTML-like comments (ECMAScript §B.1.1, fetched §X12).**
B.1.1 defines `SingleLineHTMLOpenComment :: <!-- SingleLineCommentChars?`
as a `Comment` production (extension not allowed for the Module goal
symbol): content after `<!--` on the same line is comment text. This
**supports** our newline gate (`dalfox_xss.go:664-669,1140`): only
double-escaped content *past a line terminator* after `<!--` executes
as JS when the script closes. Two precise nuances: (a) in
`type=module` scripts B.1.1 does not apply, so same-line content there
*would* execute — our gate keeps it candidate-only (safe direction,
recall loss only); (b) JS line terminators are LF/CR/LS/PS (MDN
lexical grammar, §X13) while our check accepts `\n`/`\r`
(`dalfox_xss.go:668`) — an LS/PS after `<!--` would end the JS comment
in a browser but stays candidate-only here (again safe direction).
The HTML spec's own parse-error table (fetched) likewise defers
script-content HTML-comment-like text to Annex B ("eof-in-script-
html-comment-like-text").

**Event-handler gates.** WHATWG HTML defines event-handler content
attributes per-element-interface (§8.1.8.2 "Event handlers on
elements, Document objects, and Window objects", TOC fetched §X3):
compilation is a property of the *interface that defines the handler
attribute*, not of the attribute name in the abstract. That refutes
a name-only whitelist as a *sufficient* compilation proof — the
formal basis for P0-1. Our other handler gates (quoted,
first-occurrence, start-tag — `dalfox_xss.go:992-997`) are supported:
duplicate attributes are dropped first-wins and end-tag attributes
ignored (HTML tokenizer/parse rules; code comment `:390-393`).

**Payload-strategy comparison.**

- **Dalfox (fetched README, §X14):** current main is a Rust rewrite
  ("Dalfox v3 is a complete rewrite in Rust"; Go v2 preserved on the
  `v2` branch). Features listed: parameter analysis/mining, DOM/AST
  verification, WAF fingerprinting with confidence scoring. ANPU's
  embedded fallback (quote-aware prefix classifier + role-counted
  reflection) is deliberately narrower: no JS execution, no DOM —
  hence candidate-only degradation everywhere the classifier lacks
  positive in-window evidence. We do not chase AST verification; we
  claim less.
- **XSStrike (fetched README, §X15):** "analyses the response with
  multiple parsers and then crafts payloads … by context analysis
  integrated with a fuzzing engine", handmade HTML/JS parsers,
  DOM XSS + blind XSS support. Maintenance signal in the fetched
  text itself: gallery assets dated 2018-11-19, Travis badge, no
  dated maintenance statement anywhere in the fetched README — treat
  as *no evidence of current maintenance* (not proven archived; the
  fetched text does not say archived). Its parser-first context
  analysis is the same family as ours; its DOM/blind surface is out
  of our offline scope by design.
- **Burp Suite scanner (PortSwigger Academy, fetched §X16):** the
  manual method taught is unique-input reflection → locate →
  determine context → select payload; the Academy XSS-contexts
  taxonomy (between tags / in attributes / in JavaScript incl.
  template literals / client-side template injection) matches the
  context families we model and the gaps listed below. Burp Scanner
  "combines static and dynamic analysis of JavaScript" for DOM XSS —
  execution-backed, deliberately not our model.

**Contexts we still do not model** (each evidenced): SVG/MathML
foreign content + mXSS (`dalfox_xss.go:162-166` admits
between-context misclassification; foreign-content rules are
§13.2.6.5 in the fetched TOC); CDATA in foreign content (§13.2.5.69);
`<template>` insertion modes beyond our container scan (§13.2.6.4.16
"in template"); template-literal `${}` nesting and regex literals
(code comment `:284-285`, limits `:164-166`; MDN lexical grammar
§13 evidence); shadow DOM (no DOM parsing by design); `<plaintext>`
*is* modelled (rawtext candidate-only, `:505`); table foster-parenting
and adoption-agency formatting reconstruction are not modelled and
can only degrade to candidate via the in-window-evidence rule.

### 3. Open redirect vs WHATWG URL

**Spec basis (fetched §X4 URL Standard).** URL parsing (§4.4):
all ASCII tab/LF/CR removed anywhere before parsing; leading/trailing
C0/space stripped; for special schemes (http/https/ftp/ws/wss/file)
backslash is a slash including in authority; after a special scheme
all slashes/backslashes are skipped ("special authority ignore
slashes") so `https:host`, `https:/host`, `https:///host` share host
`host`; scheme-relative (`//host`) inherits the base scheme; `@`
userinfo ends at the *last* `@`, host is what follows (§4.5
serializing / host parser §3.5). Hosts go through UTS46 domain-to-ASCII
(§3.3) — punycode form is the comparable form. Go's `net/url` is
RFC 3986-based ("generally follows RFC 3986, except where it deviates
for compatibility reasons", §X5) and treats `scheme:opaque` (no
slashes) as opaque — hence our classifier's pre-normalization
(`redirect_classify.go:167-174`) is mandatory, and correct.

**Our probe families (enumerated from code).**
`redirectVariants` (`redirect_classify.go:121-141`) sends 12 sentinel
probes in 7 family keys: `absolute` (`https://S/…`, `https:S/…`),
`scheme-relative` (`//S/…`), `triple-slash` (`///S/…`), `backslash`
(`\\S`, `/\S`, `https:\\S`, `https:/\S`), `encoding` (`%2f%2fS`,
`/\t/S`), `allowlist-absolute` (`https://own@S/…`),
`allowlist-scheme-relative` (`//own@S/…`, only when target host
known). Plus baseline `/`, encoded control `%252f%252fS/…`, and
danger probes (`javascript:`, `data:text/html`, CRLF-guard;
`scanner.go:79-86`, 3xx-gated `:238-243`).

**Coverage gaps worth adding (recall, same contract).**
(1) Literal-LF/CR-embedded forms (`/\n/S`, `https:\r//S`) — parser
strips them identically to tab; worth sending *within* the existing
`encoding` family so the family count does not inflate distinctness.
(2) Fragment-allowlist form (`//S#@own/…`, `https://S#@own/…`) for
substring-allowlist checkers that search the whole authority string
for the own host — classifier already handles fragments via real
parse (`redirect_classify.go:189`); candidate: new `allowlist-fragment`
family or fold into allowlist-* (needs a distinctness decision).
(3) Backslash-after-scheme-relative (`\/S`, `\\S` already sent —
`\/S` is the missing mixed form). (4) Quadruple-slash (`////S`) —
same ignore-slashes mechanism as triple-slash; recall only, same
family. Percent-encoded-tab userinfo (`https://own%09@S`) stays
**deliberately unsent**: `%09` is userinfo data, not a literal tab
the URL parser strips (code comment `:117-120`) — sending it would
test a mechanism browsers do not apply.

**Never confirmable offline.** JS (`location = …`) and meta-refresh
redirects: the stage classifies only the first 3xx `Location` and
never fetches bodies for navigation (`scanner.go` header; limits at
`benchmark-head-to-head.md:998-1001`); a body-served redirector can
at most be candidate via other engines. Percent-encoded sentinel
*hosts* (`%65vil…`) classify external-other (candidate) because Go
`Hostname()` does not percent-decode — documented recall limit.
PortSwigger Academy was checked for an open-redirect topic: the
fetched Academy index (§X17) lists no open-redirect topic in its
all-topics list and the guessed topic/lab URLs 404 (Appendix C);
the WHATWG spec above is therefore the sole primary basis used here,
plus the SSRF page's URL-validation-bypass discussion (§X18:
`@` userinfo, `#` fragments, subdomain stacking, double-encoding)
which corroborates families 1–2.

### 4. Missing detection classes (local-first survey), ranked by CONFIRMED fit

Judged by: can baseline+control+corroboration earn a CONFIRMED
(grade-driving) verdict offline, with stdlib only, at a bounded
budget? Existing ANPU coverage noted where a class already exists.

| Rank in §4 | Class | Already in ANPU? | CONFIRMED offline? | Sketch / budget |
|---|---|---|---|---|
| 1 | **Directory listing** | **No** — no listing matcher anywhere in `internal/` (grep: only a `.DS_Store` description string, `dirs/dirs.go:63`); PortSwigger lists directory listings as a common disclosure source (§X19) | **Yes** | Piggyback classification of `dirs` 200 bodies (delta **0**): control = existing soft-404/root vetoes; leg 1 = listing signature family (Apache "Index of", nginx autoindex heading, IIS listing markers); leg 2 = ≥N href entries incl. `../`/file links. Single marker alone → candidate. Advanced/ultra only — safe invariant: zero requests (dirs already gated). |
| 2 | **CRLF injection (corroboration upgrade)** | Partial — active `crlf` rule, single canary header, Medium/High (`scanners.md:323`) | Yes | Baseline (no canary) + canary header family #1 + distinct header family #2 (or set-cookie split) + encoded control (`%2525250d` stays literal) → High/High; single family stays Medium/High. Budget: within existing Active rule budget if probes replace, else +2/vector — justify or swap. |
| 3 | **SSRF (sentinel-classify only, no OOB)** | Partial — active `ssrf` rule † Critical/Low on metadata reflection only (`scanners.md:315`); OOB opt-in exists | Partially | Metadata-*content* reflection (cloud metadata body shapes) + baseline/control already earns its tier; a *sentinel-classify* upgrade (fetch-shape proof without callbacks) cannot prove the server fetched an attacker URL — it proves reflection. Keep capped; do not promote without OOB. No new budget. |
| 4 | Path traversal / LFI | **Yes** — `lfipack` (marker+diff, budget 20) + active `path-traversal` High/High (`scanners.md:320`); PortSwigger traversal taxonomy (§X20: `../`, `..\`, absolute, nested `....//`, encoded/double) matches lfipack probes (`lfipack/scanner.go:32-35`) | Yes (already) | No new class; recall-only probe additions inside existing 20-budget if wanted. |
| 5 | CORS misconfig | **Yes** — `cors` + `corsplus` (null/evil/subdomain matrix, budget 12); PortSwigger CORS taxonomy (§X21: reflection, null-whitelist, prefix/suffix parse errors) maps to corsplus families | Yes (already) | No new class. |
| 6 | Host-header injection | **Yes** — active `host-header` High/High + cache-poison oracle High/High (`scanners.md:324-325`); PortSwigger host-header topic (§X22: trusted Host, override headers) matches | Yes (already) | No new class. |
| 7 | Cookie posture | **Yes** — passive `cookies`/`cookieprefix` analyzers, confirmed-tier posture rows | Yes (already, passive) | No new class; passive = safe-profile compatible by construction. |

Directory listing is the only genuinely missing CONFIRMED-capable
class in this survey; CRLF corroboration is the only upgrade where
today's best claim is single-signal.

### 5. False-positive control — adopt-worthy ideas (max 5, source-tied)

Comparison baseline: ANPU's model is baseline + encoded/inert control
+ second distinct signal, with candidate degradation and a
fabrication-farm test suite per contract. Mature-scanner mechanisms
(fetched): Nuclei matchers compose with `condition: and|or`,
`negative: true`, named matchers under `matchers-condition: and`
(§X10), and its FAQ states plainly templates "are only as good as
their matchers" after manual review (§X10b). ZAP passive rules support
trusted-domain suppression (`rules.domains.trusted`: matching link
URLs "will therefore not be reported", fetched §X23 tail) and ZAP
alerts carry per-rule ID/type/status/subtypes (§X24, alert 10020).
TruffleHog separates verified/unverified/unknown and entropy-filters
only unverified results (§X7). Gitleaks allowlists target the
*extracted secret* with stopwords (§X6).

Adopt-worthy (each tied above):

1. **Name the negative leg.** Formalize the control as a *negative
   matcher* in evidence wording (Nuclei `negative: true`): findings
   already record control outcomes; standardize the label so
   "control clean" is a named leg, not prose. Doc-only change.
2. **Matcher-strength labels per rule.** Extend the proven-vs-capped
   matrix discipline (already `scanners.md:300-358`, † rows) with the
   Nuclei FAQ lesson: any rule whose matcher is a single substring
   gets an explicit "weak matcher" note until corroborated. Doc-only.
3. **Verification-status vocabulary for secrets.** Adopt
   verified/unverified/unknown-equivalent evidence wording for #144
   families (placeholder = "detected, value unverified — placeholder")
   without any network verification. Ties to backlog rank 2.
4. **Stopwords target extracted values.** Already the env precedent;
   generalize the *rule* (placeholder predicate applies to the
   extracted value, never the whole match) when #144 lands. (§1.)
5. **Trusted-domain suppression — reject for now.** ZAP's mechanism
   (§X23) is operator allowlisting of link URLs; ANPU's scope-file
   already bounds *targets*, and per-path suppression risks hiding
   real findings behind config. Recorded as considered-and-rejected
   this round; revisit only with a farm-tested design.

Rejected as marketing-grade: any "AI-powered"/"advanced engine"
coverage language without a pinned subset (see §6); entropy as a
confirmation gate (§1); API-validation claims for secrets we cannot
validate offline (§1).

### 6. Coverage-claim honesty

**How the comparators document coverage (fetched).** Nuclei: template
library described as "several thousand" community templates (§X10b
FAQ), inclusion/exclusion filters and `-tc` template-condition
expressions for scoping (§X10 search-index text fetched via the docs
search API), fuzzing templates *excluded from default scans* by tag
(`.nuclei-ignore`, FAQ), and per-template matchers as the unit of
soundness. ZAP: per-alert documentation pages keyed by scan-rule ID
with alert type (passive/active), release status, enumerated subtypes
and source-code path (alert 10020 fetched, §X24); rule catalogs are
split release/beta/alpha (passive-scan-rules navigation, §X23).

**Our framing (#142) still matches that practice.** The
scope-equivalent section (`benchmark-head-to-head.md:1580-1664`)
declares, *before* running: fixture digest, subset directory criteria
with per-directory counts (1,473 templates), subset-list sha256
(`3340b1fc…`, `:1679-1681`), pinned binary/bundle versions, disabled
auto-update, and wholesale mode exclusions (`dast/`, `headless/`,
non-http, `http/exposed-panels/`, `http/vulnerabilities/generic/`).
Every compared table repeats "scope-equivalent under the declared
subset above; not a full-tool equivalence" (`:1719-1722`). That is
exactly the nuclei/ZAP pattern (declared subset + pins + mode
exclusions) rather than a full-tool claim. No correction needed; the
only stale item is the then-current fixture digest, superseded and
now noted by addendum (A9).

**Concrete ANPU doc improvements stolen from that practice** (all
doc-level, backlog rank 10): (a) keep the caveat on *every* table
carrying compared rows (already true in #142 — make it a stated rule
for future sections); (b) record a subset digest + pin for any future
external-tool run in the same section header (done in #142);
(c) list mode exclusions before results (done in #142); (d) add
per-rule "status" maturities (release/beta-equivalent) to the
capability matrix for † rows, mirroring ZAP's status field —
the † marker already does this informally; naming it is the steal.

## Phase 2 — ranked backlog

Ranking criterion: detection-power gained per unit of fabrication
risk. Budget delta is 0 unless unavoidable and justified (stated).
Every behavior PR below **waits for relay approval**; this docs PR
implements none of them. Safe-profile invariant for every new class:
advanced/ultra only, **zero active payload requests under `safe`**
(stated per row where applicable).

| Rank | Item | Why (Phase-1 source tie) | Contract sketch (baseline/control/corroboration) | Fabrication-farm traps required | Bench fixture signal required | Budget delta | Risk (fab/recall/scope) | Claim-grade (≥3/5)? |
|---:|---|---|---|---|---|---|---|---|
| 1 | **P0-1: element×event handler matrix** (quarantine fix) | WHATWG §8.1.8.2 per-interface handlers (§X3); MDN SVGAnimationElement (§X1). Current gate is name-only (`dalfox_xss.go:992-997`) | Baseline marker in quoted handler JS-string **and** (element,event) dispatchable: global-handler set on ordinary elements; element-specific names only on elements that fire them (media/form/load/SVG-animation lists); foreign-content events stay candidate until an SVG model exists. Control stays JS-escaped; ≥2 JS-only probes retained. Safe: advanced/ultra only, zero safe requests (dalfox already gated) | `<button onbegin>`, `<div onload>`, `<div onsubmit>`, `<span oncanplay>` → candidate; positive controls `<button onclick>`, `<form onsubmit>`, `<img onload>`, `<body onload>` confirm; existing end-tag/duplicate/onfoo traps retained. Also script-raw expression-valid probe trap (`var q=` sink) | New `reflected-xss-event-handler` signal (button/onclick confirmed title; §rank 3 fixture) must HIT; mismatch shapes are unit/farm-only (negative signals don't fit harness) | 0 | Fab: **high until fixed** (this is the quarantine); Recall: small loss on element-specific pairs; Scope: matrix maintenance | Yes for the global-handler fixture signal (5-run advanced); mismatch-candidate claim is farm-grade only |
| 2 | **#144 placeholder value-awareness** (AWS INI, PHP define 2nd arg, backup suffix/gz env+php text; env done in #145) | Gitleaks stopwords-on-extracted-secret (§X6); TruffleHog unverified-status discipline (§X7); Semgrep shape-only LOW-confidence honesty (§X9) | §1 design: extract values per family; generalized whole-value placeholder predicate gates credential legs; structural legs retained → candidate; shaped legs retained; entropy never gates CONFIRMED. Advanced/ultra only (exposedconfig/backup already gated); safe zero requests | Placeholder-only AWS file (section + `your-key-here` values) → candidate; PHP `define('DB_PASSWORD','changeme')` → candidate; suffix `PASSWORD=test` + `<?php` → candidate; shaped-with-placeholder-substring (`postgres://u:example@h`) still confirms per env precedent | Existing 8 exposed + 6 backup signals must stay HIT 5/5 (their canaries are shaped/non-placeholder); placeholder variants are farm/unit (negative) evidence | 0 | Fab: medium today (placeholder confirms), low after; Recall: low-entropy real passwords protected by no-entropy-gate rule; Scope: value extraction regexes per family | Existing signals claim-grade; placeholder-*negative* claim farm-grade only |
| 3 | **Bench fixture signals for #146-promoted contexts** (event-handler + double-escape endpoints) | PR-B addendum: bench unchanged by construction, evidence is unit/farm only (`benchmark-head-to-head.md:1914-1926`) | Fixture endpoints `/xss-event?t=` (`<button onclick="show('<v>')">`, global handler surviving rank 1) and `/xss-double-escape?q=` (double-escaped script, newline, JS string); ground-truth signals require confirmed titles (attr/js/url precedent). Advanced/ultra only; safe zero requests | Same-line double-escape and handler-mismatch shapes stay candidate (unit/farm) | **This row is the fixture**: 2 new signals, 5-run advanced claim-grade tier, gated-table refresh in that PR (not here) | 0 stage budget (fixture attractors raise total requests; measured in that PR) | Fab: low (fixture mirrors sink shapes); Recall: n/a; Scope: ≤180 dalfox cap unchanged | **Yes** (5-run advanced) |
| 4 | **>400B truncation streaming re-scan** (standing queue) | Classifier is prefix-window-only by design (`dalfox_xss.go:1056-1058`); truncation is the largest stated recall limit (`scanners.md:284`) | Full-prefix scan with carried state (bounded memory) replacing the 400-byte window: same baseline/control/≥2-probe contract, classifier decides over the *whole* prefix before the marker. Safe: dalfox gated advanced/ultra, zero safe requests | Fake-tag traps at >400B (long title/JSON/comment/attr with fake `<body>`/`</script>` — existing `dalfox_xss_test.go:546-565` shapes must stay candidate when fake, confirm when genuine); truncated-in-opaque-region cases | New long-page signal (`reflected-xss-long`: genuine reflection >400B) HIT 5/5 **and** existing 4 XSS signals unchanged | 0 requests (CPU/memory only; body already fetched under shared 5MiB cap) | Fab: **high if windowed naively** (that's why window exists); Recall: large gain on real pages; Scope: state-machine carry correctness | Yes, with fixture signal + farm |
| 5 | **Directory-listing CONFIRMED class** (piggyback on `dirs`) | Only missing CONFIRMED-capable class in §4 survey; PortSwigger disclosure taxonomy (§X19) | Control = dirs soft-404/root/WAF vetoes (existing); leg1 listing signature family (Apache/nginx/IIS markers); leg2 ≥N href entries incl. parent/file links → CONFIRMED; leg1 alone → candidate. **Safe invariant: advanced/ultra only, zero safe requests** (dirs already advanced+) | SPA catch-all serving "Index of" article text; 403-forbidden listing pages; single-marker pages → candidate | New `exposed-listing` signal (fixture `/listing/` autoindex-shaped page) HIT 5/5 advanced, miss-expected safe | **0** (classifies already-fetched dirs bodies; dirs stage declares no Stage.Budget today — piggyback adds none) | Fab: medium-low (signature+link-density); Recall: listing variants (custom error pages) stay candidate; Scope: server-marker list maintenance | Yes, with fixture signal |
| 6 | **Redirectpack recall probes** (LF/CR-embedded, fragment-allowlist, `\/host`) | WHATWG URL §4.4 stripping/ignore-slashes (§X4); SSRF bypass list corroborates `@`/`#`/encoding (§X18) | Same baseline/control/≥2-family contract; LF/CR forms fold into existing `encoding` family (no distinctness change); fragment form needs a family decision (`allowlist-fragment` distinct vs fold) — decide in PR with farm | Sink reflecting probes only as encoded relative paths → candidate; percent-tab userinfo probe must **not** confirm (add as trap: `https://own%09@S` lands sentinel only if server decodes — classifier must not credit %-tab) | Existing 4 redirect signals stay HIT; new probes are recall-only (no new signal unless fixture gains a fragment-allowlist endpoint) | +12 if 2 probes/param added (6 targets × 2) — **justified-or-swap**: prefer swapping redundant forms to hold 102; state choice in PR | Fab: low (exact sentinel host required); Recall: +; Scope: family-taxonomy honesty | Yes for existing signals; new-family claim needs fixture endpoint first |
| 7 | **CRLF corroboration upgrade** | §4 rank 2: today's `crlf` is single-signal Medium/High (`scanners.md:323`) | Baseline (clean) + canary header family A + distinct family B + encoded control → High/High; single family stays Medium/High. Advanced/ultra only; safe zero payload requests | Header-splitting sinks that reflect canary only in body (not headers) → candidate; servers folding duplicate headers | New `crlf-injection` signal if fixture gains a CRLF sink; else farm-grade | 0 if probes replace existing rule probes; else +2/vector (justify in PR) | Fab: medium (header reflection ≠ exploitable split everywhere); Recall: +; Scope: Go transport header handling | Farm-grade until fixture signal exists |
| 8 | **†-row corroboration hardening** (ssrf/rfi/sqli-error/ldap/xpath/ssi/deserial single-signal tiers) | `scanners.md:302,315-329` self-documents † single-signal High/Critical rows as scheduled hardening | Per-rule second-family legs (streaming §5 idea 2 labels first, doc-only); each rule separately — this is a *queue*, not one PR | Per-rule farm traps (existing farm suites per contract) | Per-rule fixture signals only where a sink shape is plantable; else farm-grade | 0 per rule if legs reuse probes; approve per rule | Fab: medium (documented † today); Recall: − if legs too strict; Scope: stays inside Active rule budgets | Farm-grade per rule; claim-grade only with fixture |
| 9 | **Matcher-strength labels + negative-leg naming** (doc-only FP control) | Nuclei FAQ "only as good as matchers" + negative matchers (§X10/§X10b); §5 ideas 1–2 | No behavior change: capability matrix gains weak-matcher notes; evidence wording names the negative (control) leg uniformly | n/a (docs) | n/a | 0 | Fab: none; Recall: none; Scope: none | n/a (docs) |
| 10 | **Coverage-honesty doc upgrades** (subset-digest rule, mode-exclusion rule, rule-status naming) | Nuclei/ZAP documentation practice (§X10, §X23, §X24); #142 already exemplifies (§6) | No behavior change: state the three rules in `benchmark-head-to-head.md` protocol summary for future dated sections | n/a (docs) | n/a | 0 | Fab: none; Recall: none; Scope: none | n/a (docs) |

### Follow-up PR grouping (max 3, one-purpose each; behavior PRs wait for relay approval)

- **PR-C — Dalfox CONFIRMED soundness.** Rank 1 (element×event matrix,
  P0-1 fix) + the script-raw expression-valid probe from candidate 3.
  One purpose: the embedded-dalfox confirmation contract only ever
  confirms browser-executed payloads. Includes farm traps for
  mismatched pairs and the `var q=` sink; no fixture changes (rank 3
  is separate), no budget change.
- **PR-D — #144 placeholder value-awareness.** Rank 2 only: value
  extraction + generalized placeholder predicate for AWS INI, PHP
  define/assignment, and backup suffix/gz env+php text (env predicate
  reused, not rewritten). One purpose: secrets-family credential legs
  read values offline. Farm traps per §1; existing bench signals must
  stay green.
- **PR-E — Bench evidence for promoted contexts.** Rank 3 only:
  fixture endpoints + ground-truth signals for event-handler
  (global-handler shape that survives PR-C) and double-escape XSS,
  5-run claim-grade measurement, gated-table refresh via the normal
  `--refresh-docs` mechanism in that PR. One purpose: close the
  "unit/farm only" evidence gap for #146 contexts.
- **Deferred beyond PR-E** (each needs its own relay-approved PR):
  ranks 4 (>400B streaming re-scan), 5 (directory listing), 6
  (redirect recall probes), 7 (CRLF upgrade), 8 (†-row hardening, per
  rule), and doc-only ranks 9–10 (can ride any docs touch).

## Appendix A — audit findings table

| ID | Finding | Doc location | Code truth | Class | Action |
|---|---|---|---|---|---|
| A1 | **P0-1: handler promotion is name-only; element-specific events confirm on elements that never fire them** | `docs/scanners.md:43,284,310` (pre-fix text described known-handler gate without element restriction); `benchmark-head-to-head.md:1877-1896` (PR-B addendum) | `internal/integrations/dalfox_xss.go:921-950` whitelist incl. SVG names `:944-945`; gate `:992-997` has no element×event check; corroboration `:241-246` | **P0** | Quarantine subsection above + backlog rank 1; `scanners.md` amended to state current behavior + flag; head-to-head addendum (2026-12-13) added; **no code fix this round** |
| A2 | Technology fingerprint count "~130" overstates signature entries (119) | `docs/scanners.md:10,143` | `internal/technology/detector.go:91-120,153-183,230-407` (13+1+1+4+16+3+81=119) | stale | Fixed in this PR (both sites → "119 fingerprint entries") |
| A3 | "Master 11 injection families" but 8 are registered/tabulated | `docs/scanners.md:36` | `internal/active/engine.go:94-102` (8 P1 rules); `scanners.md:373-383` tabulates the same 8 | stale | Fixed in this PR ("Master 8 injection families"); code comment at `engine.go:66` carries the same stale "11" — flagged here, out of docs-only scope to fix |
| A4 | "Anything weaker stays a candidate" omits zero-probe → no-finding case | `docs/scanners.md:284` | `internal/integrations/dalfox.go:288-290` (nil when 0 probes reflect); `dalfox_xss.go:39-43` | overclaim | Fixed in this PR (zero-probe qualifier added) |
| A5 | Double-escape promotion gates omit in-JS-comment exclusion | `docs/scanners.md:284,310`; `benchmark-head-to-head.md:1897-1912` (PR-B addendum) | `dalfox_xss.go:1140-1144` (`scanJSStringQuoteEx` in-comment → candidate); tests `dalfox_xss_test.go:54-56,576-577` | drift | Fixed in `scanners.md` (both sites); head-to-head corrected via new 2026-12-13 addendum section (append-only) |
| A6 | modules.md provenance says audit at 80db2ab, but rows were updated by later PRs; pipeline line refs stale | `docs/modules.md:1-3,12` | `cmd/anpu/pipeline_stages.go:129-300` literal, wrapper append `:317-328`; counts re-verified at b7c37be (110/99/89/43) | stale | Fixed in this PR (provenance → re-verified 2026-12-13 at b7c37be; line refs → 129-300 / 317-328) |
| A7 | Budget caps / parity claim | `docs/budget-coverage.md:5,13-53` | `pipeline_stages.go:141-294` (43 budgets, all match); 44 parity test files | — verified | No cap change; re-verification note added at `budget-coverage.md:3` |
| A8 | Bench gated table (25 signals; safe 13 / advanced 82; digest b03c03443e42) | `docs/benchmark.md:29-61` (BENCH markers `:26,62`) | `tests/bench/ground-truth.yml` 25 ids `:46-349`; recomputed sha256[:12] = `b03c03443e42` | — verified | **No gated edit** (markers untouched; `git diff` proves) |
| A9 | #142 section fixture digest `fbfeb3a79004…` ≠ current ground-truth digest | `benchmark-head-to-head.md:1605-1606` | Current sha256[:12] `b03c03443e42` (reggate fields added #143 changed the file; signals unchanged) | inconsistency | Historical digest correct for its dated run; superseded-digest note added in 2026-12-13 head-to-head addendum; prior section untouched |
| A10 | Safe-profile findings "wobbling 8–12" vs gated run's 13 | `docs/benchmark.md:162-163` (non-gated prose) | Gated table `benchmark.md:55` (13); head-to-head limits already frame 8–12 as a calibration figure (`benchmark-head-to-head.md:230-233`) | inconsistency | Flagged-only: statement is past-tense calibration history, not the gated run; no edit (changing a historical range without new multi-run data would itself be dishonest) |
| A11 | Dalfox matrix row states control as "encoded/inert" without the handler-family JS-escaped exception | `docs/scanners.md:43` (pre-fix) | `dalfox_xss.go:21-37` (per-family controls; JS-escaped for handler strings) | inconsistency | Fixed in this PR (row now includes the exception) |
| A12 | Placeholder guard exists only for env; AWS/PHP/backup credential legs are presence/name-only (docs do not claim otherwise) | `docs/scanners.md:199-203,218,221` vs code | Guard: `exposedconfig/classify.go:96-119` (env only); AWS `:40-41`, PHP `:43-44`, backup tokens `backup/classify.go:511-516` extract no values | overclaim-risk (contract, not doc text) | Docs verified accurate as written; hardening is backlog rank 2 (#144). Not P0: files are genuinely exposed; values may be placeholders |
| A13 | Trap-6 flip description | `benchmark-head-to-head.md:1892-1896,1926` | `internal/integrations/fabrication_farm_test.go:162-180` (candidate → no finding, never confirmed) | — verified | No action; addendum reaffirms |
| A14 | Scope-equivalence framing (#142) vs benchmark.md | `benchmark-head-to-head.md:1580-1592,1719-1722,1758,1804-1806` | `docs/benchmark.md` gated+prose make no nuclei-equivalence claim | — verified | No action; §6 confirms framing matches nuclei/ZAP practice |
| A15 | Script-raw primary is statement-shaped; in `var q=` RHS shapes it can be a whole-block syntax error while breakout second executes | `docs/scanners.md:284` (pre-fix: no caveat) | Templates `dalfox_xss.go:1242-1246`; sink `dalfox_xss_test.go:35,543` | overclaim (evidence strength) | Caveat added in this PR; cleared as P0 (candidate 3 above); expression-valid probe sketched in PR-C |
| A16 | Generic attribute-* via end-tag reflections | `docs/scanners.md:284` | `dalfox_xss.go:978-982,1001-1038` (deliberately ungated; breakout probes `:1254-1268`) | — cleared | No action (candidate 2 above) |
| A17 | Redirectpack WHATWG subset + Go net/url usage | `docs/scanners.md:84,322`; `budget-coverage.md:59` | `internal/redirectpack/redirect_classify.go:5-25,149-200`; `scanner.go:186-192,238-243` | — cleared | No action (candidate 4 above) |
| A18 | Backup `listingConfirms` ≥2-any-names confirms | `docs/scanners.md:215`; `benchmark-head-to-head.md:1532-1538` | `internal/backup/classify.go:608-621` (after magic+parse `:154-195`) | — cleared (by-design) | No action (candidate 5 above); precision note in §4 |

Counts: P0 = 1 (A1, with element-specific subcases), stale = 3
(A2, A3, A6), overclaim = 2 (A4, A15), drift = 1 (A5),
inconsistency = 3 (A9, A10, A11), verified/cleared = 7 rows
(A7, A8, A13, A14, A16, A17, A18; A8 is the gated-verified row).
A12 is contract-level overclaim-risk with accurate doc text (not
counted as doc overclaim).

## Appendix C — bibliography (all accessed 2026-12-13 via webfetch)

| # | Topic | Claim supported | URL | Source type | Verified-from-source? |
|---|---|---|---|---|---|
| X1 | SVG animation events | `beginEvent`/`onbegin` belongs to `SVGAnimationElement` | `https://developer.mozilla.org/en-US/docs/Web/API/SVGAnimationElement/beginEvent_event` | official docs (MDN) | Yes — fetched page text defines the event on that interface |
| X2 | `load` event | `load` fires for window/page load (not generic elements) | `https://developer.mozilla.org/en-US/docs/Web/API/GlobalEventHandlers/onload` | official docs (MDN) | Yes — fetched page text |
| X3 | Event-handler attributes | Handlers defined per element interface (§8.1.8.2) | `https://html.spec.whatwg.org/multipage/webappapis.html#event-handler-content-attributes` | spec (WHATWG HTML) | Yes — fetched; TOC §8.1.8.x read (full page truncated by fetcher, TOC + §8.1.8 headings verified) |
| X4 | URL parsing | Tab/LF/CR stripping, special-scheme backslash + ignore-slashes, `@` userinfo, UTS46 host (§§3.3, 3.5, 4.4) | `https://url.spec.whatwg.org/` | spec (WHATWG URL) | Yes — fetched; §1.1 validation table + §§3.x read |
| X5 | Go `net/url` | RFC 3986 basis; `scheme:opaque` without slashes | `https://go.dev/pkg/net/url/` | official docs (go1.27.5) | Yes — fetched package overview + URL struct docs |
| X6 | Gitleaks | `secretGroup`, per-rule entropy, keyword prefilter, allowlist OR/AND + stopwords-on-secret, composite rules | `https://raw.githubusercontent.com/gitleaks/gitleaks/master/README.md` | source code (project README/config docs) | Yes — fetched full README configuration section |
| X7 | TruffleHog | Classification → API verification; verified/unverified/unknown; `--no-verification`; `--filter-entropy` (unverified only) | `https://raw.githubusercontent.com/trufflesecurity/trufflehog/main/README.md` | source code (project README) | Yes — fetched full README incl. usage flags |
| X8 | Semgrep rules repo | Rule composition with boolean operators; community rules layout | `https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/README.md` | project docs | Yes — fetched |
| X9 | Semgrep secrets rule | Gitleaks-derived regex-only rule, INFO/LOW confidence metadata | `https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/generic/secrets/gitleaks/aws-access-token.yaml` | source code (rule YAML) | Yes — fetched full rule |
| X10 | Nuclei matchers | Matcher types, AND/OR + negative + named matchers, `matchers-condition`, global matchers (private-key/Slack examples) | `https://docs.projectdiscovery.io/templates/reference/matchers` | official docs | Yes — fetched full page |
| X10b | Nuclei templates FAQ | "Templates are only as good as their matchers"; manual review; fuzzing templates excluded by default | `https://docs.projectdiscovery.io/templates/faq` | official docs | Yes — fetched full page |
| X11 | HTML tokenizer states | §13.2.5.x state numbering (RCDATA/rawtext/script-data/escaped/double-escaped/CDATA), script comment-like text → Annex B pointer | `https://html.spec.whatwg.org/multipage/parsing.html` | spec (WHATWG HTML) | Yes — fetched; TOC + §13.2.2 table read |
| X12 | ECMAScript Annex B | §B.1.1 HTML-like Comments: `SingleLineHTMLOpenComment :: <!-- …` is a Comment; not for Module goal | `https://tc39.es/ecma262/multipage/additional-ecmascript-features-for-web-browsers.html` | spec (ECMA-262) | Yes — fetched; B.1.1 text read in full fetcher output. (Single-page `tc39.es/ecma262/#sec-html-like-comments` exceeded the fetcher size limit — see Unreachable.) |
| X13 | JS lexical grammar | Line terminators LF/CR/LS/PS; `//` line comments; regex/template literal lexing | `https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Lexical_grammar` | official docs (MDN) | Yes — fetched; Comments/Line-terminators sections read (page does not itself mention HTML-like comments) |
| X14 | Dalfox | Rust v3 rewrite; param analysis/mining; DOM/AST verification; WAF confidence | `https://raw.githubusercontent.com/hahwul/dalfox/main/README.md` | project docs | Yes — fetched full README |
| X15 | XSStrike | Parser-based context analysis + fuzzing; DOM/blind XSS; 2018-dated gallery assets, no maintenance statement in fetched text | `https://raw.githubusercontent.com/s0md3v/XSStrike/master/README.md` | project docs | Yes — fetched full README |
| X16 | XSS contexts (Burp Academy) | Context taxonomy (tags/attributes/JS/template literals); unique-input→context→payload method; scanner static+dynamic JS analysis | `https://portswigger.net/web-security/cross-site-scripting` | official docs (PortSwigger Academy) | Yes — fetched full topic page |
| X17 | Academy topic index | All-topics list contains no open-redirect topic | `https://portswigger.net/web-security` | official docs (PortSwigger Academy) | Yes — fetched; topics list read |
| X18 | SSRF | `@`/`#`/subdomain/double-encoding URL-validation bypass families; blind SSRF | `https://portswigger.net/web-security/ssrf` | official docs (PortSwigger Academy) | Yes — fetched full topic page |
| X19 | Information disclosure | Directory listings as common disclosure source; severity-assessment guidance | `https://portswigger.net/web-security/information-disclosure` | official docs (PortSwigger Academy) | Yes — fetched full topic page |
| X20 | Path traversal | `../`/`..\`/absolute/nested/encoded bypass taxonomy | `https://portswigger.net/web-security/file-path-traversal` | official docs (PortSwigger Academy) | Yes — fetched full topic page |
| X21 | CORS | Reflection, null-whitelist, prefix/suffix parse-error families; credentials requirement | `https://portswigger.net/web-security/cors` | official docs (PortSwigger Academy) | Yes — fetched full topic page |
| X22 | Host header | Trusted-Host and override-header (X-Forwarded-Host) attack surface | `https://portswigger.net/web-security/host-header` | official docs (PortSwigger Academy) | Yes — fetched full topic page |
| X23 | ZAP passive scan rules | Trusted-domain suppression config (`rules.domains.trusted` → not reported) | `https://www.zaproxy.org/docs/desktop/addons/passive-scan-rules/` | official docs | Yes — fetched (page is navigation-heavy; General Configuration tail read) |
| X24 | ZAP alert documentation | Per-rule ID/type/status/subtypes/code-path documentation (alert 10020) | `https://www.zaproxy.org/docs/alerts/10020/` | official docs | Yes — fetched; Details block read |
| X25 | ZAP alerts tab | Alerts raised per session in the Alerts tab | `https://www.zaproxy.org/docs/desktop/ui/tabs/alerts/` | official docs | Yes — fetched (navigation-heavy; Alerts-tab description read) |
| X26 | Nuclei overview | Template library, inclusion/exclusion filters, protocols incl. headless/javascript | `https://docs.projectdiscovery.io/tools/nuclei/overview` | official docs | Yes — fetched full page |

Also fetched and used for directory-layout claims only: GitHub API
listings of `semgrep/semgrep-rules` `generic/secrets/` and
`generic/secrets/gitleaks/` (success), and the ProjectDiscovery docs
search API (success) — the canonical pages behind both search hits
(X10, X10b) were then fetched directly and are the cited URLs.

**Unreachable / not used** (fetched, failed; no claim rests on these):
`https://tc39.es/ecma262/#sec-html-like-comments` (response too large
for the fetcher — multipage equivalent X12 used instead);
`https://semgrep.dev/docs/writing-rules/data-flow/secrets`,
`…/writing-rules/data-flow/taint-tracking`,
`https://semgrep.dev/products/secrets-detector/` (all 404);
`https://portswigger.net/web-security/open-redirect` and a guessed
lab slug (404; X17 shows no such topic);
`https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Comments`
(404);
`https://docs.projectdiscovery.io/tools/nuclei/creating-templates/matchers`
(404 — moved; X10 is the canonical replacement);
`https://raw.githubusercontent.com/zaproxy/zap-extensions/main/addOns/passiveScanRules/README.md`
(404).

No marketing pages are cited for any technical claim; the only
product-page-adjacent sources are official project docs READMEs
(X6, X7, X14, X15), classified above as project docs/source code.
