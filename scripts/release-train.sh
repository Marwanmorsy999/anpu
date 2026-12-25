#!/usr/bin/env bash
# Open or update the monthly release-train issue.
#
# Safety rules:
#   - Require the default branch before any issue or assignee mutation.
#   - Validate a supplied reviewer BEFORE any issue or assignee mutation.
#   - Scheduled runs cannot supply a reviewer: the issue stays UNASSIGNED and
#     the release is blocked until a human assigns an eligible collaborator.
#   - Create and verify a replacement issue before closing older open trains.
#   - Reruns never create duplicates and never replace an existing reviewer.
#     Both reviewer fields are verified; known placeholders are repaired and
#     inconsistent bodies fail closed.
set -euo pipefail

fail() {
  echo "::error::$*" >&2
  exit 1
}

trim() {
  printf '%s' "$1" | tr -d '\r' | sed -e 's/^[[:space:]]*//' -e 's/[[:space:]]*$//'
}

lower() {
  printf '%s' "$1" | tr '[:upper:]' '[:lower:]'
}

valid_login() {
  local login="$1"
  case "$login" in
    ""|*[!A-Za-z0-9-]*) return 1 ;;
  esac
  [ "${#login}" -le 39 ] || return 1
  [[ "$login" =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$ ]]
}

UNASSIGNED_FIELD_LINE='- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**'
UNASSIGNED_CHECKLIST_LINE='- [ ] Independent verifier assigned **before implementation PRs begin**: **UNASSIGNED — release blocked until assigned.**'

REF_NAME="${REF_NAME:-}"
DEFAULT_BRANCH="${DEFAULT_BRANCH:-}"
if [ -z "$REF_NAME" ] || [ -z "$DEFAULT_BRANCH" ]; then
  fail "release-train workflow requires non-empty REF_NAME and DEFAULT_BRANCH; no issue or assignee changes were made."
fi
if [ "$REF_NAME" != "$DEFAULT_BRANCH" ]; then
  fail "release-train workflow must run from the default branch '$DEFAULT_BRANCH' (got '$REF_NAME'); no issue or assignee changes were made."
fi

GH_REPO="${GH_REPO:?GH_REPO must name the owner/repository}"
RELEASE_OWNER="${RELEASE_OWNER:-${GH_REPO%%/*}}"
REVIEWER="$(trim "${REVIEWER_INPUT:-}")"
CANONICAL_REVIEWER=""

# Validate reviewer input before any issue, comment, assignee, or close action.
if [ -n "$REVIEWER" ]; then
  if ! valid_login "$REVIEWER"; then
    fail "reviewer input '$REVIEWER' is not a valid GitHub login; no issue or assignee changes were made."
  fi
  if ! gh api "repos/$GH_REPO/assignees/$REVIEWER" >/dev/null 2>&1; then
    fail "reviewer '$REVIEWER' is not an eligible assignable repository collaborator for $GH_REPO; no issue or assignee changes were made."
  fi
  CANONICAL_REVIEWER="$(gh api "users/$REVIEWER" --jq '.login' 2>/dev/null || true)"
  if ! valid_login "$CANONICAL_REVIEWER"; then
    fail "could not resolve a valid canonical login for reviewer '$REVIEWER'; no issue or assignee changes were made."
  fi
fi

if [ -n "${VERSION_OVERRIDE:-}" ]; then
  NEXT="$VERSION_OVERRIDE"
else
  LATEST="$(gh release list --limit 1 --json tagName --jq '.[0].tagName' 2>/dev/null || echo '')"
  if [ -z "$LATEST" ] || [ "$LATEST" = "null" ]; then
    NEXT="v0.1.0"
  else
    NEXT="v$(echo "$LATEST" | sed 's/^v//' | awk -F. '{print $1"."($2+1)".0"}')"
  fi
fi
MONTH="$(date -u +%Y-%m)"
TITLE="Release train $NEXT ($MONTH)"
SOURCE_SHA="$(git rev-parse HEAD)"

EXISTING_NUMBER="$(gh issue list --state open --search "$TITLE in:title" --json number --jq '.[0].number // empty')"

validate_unassigned_reviewer_body() {
  local body="$1" field_count checklist_count field_any checklist_any
  field_count="$(printf '%s\n' "$body" | grep -Fxc -- "$UNASSIGNED_FIELD_LINE" || true)"
  checklist_count="$(printf '%s\n' "$body" | grep -Fxc -- "$UNASSIGNED_CHECKLIST_LINE" || true)"
  field_any="$(printf '%s\n' "$body" | grep -Eic '^- \*\*Independent verifier:\*\*' || true)"
  checklist_any="$(printf '%s\n' "$body" | grep -Eic '^- \[[ xX]\] Independent verifier assigned \*\*before implementation PRs begin\*\*' || true)"
  [ "${field_count:-0}" -eq 1 ] && [ "${checklist_count:-0}" -eq 1 ] && [ "${field_any:-0}" -eq 1 ] && [ "${checklist_any:-0}" -eq 1 ]
}

validate_assigned_reviewer_body() {
  local body="$1" login="$2" field_line checklist_line field_count checklist_count field_any checklist_any unassigned_field_count unassigned_checklist_count
  field_line="- **Independent verifier:** @$login (assigned; must not be an implementer of reviewed changes)"
  checklist_line="- [x] Independent verifier assigned **before implementation PRs begin**: @$login"
  unassigned_field_count="$(printf '%s\n' "$body" | grep -Fxc -- "$UNASSIGNED_FIELD_LINE" || true)"
  unassigned_checklist_count="$(printf '%s\n' "$body" | grep -Fxc -- "$UNASSIGNED_CHECKLIST_LINE" || true)"
  [ "${unassigned_field_count:-0}" -eq 0 ] && [ "${unassigned_checklist_count:-0}" -eq 0 ] || return 1
  # Both reviewer fields must match the complete expected line exactly; any
  # trailing contradictory text makes the line count zero and fails closed.
  field_count="$(printf '%s\n' "$body" | grep -Fxc -- "$field_line" || true)"
  checklist_count="$(printf '%s\n' "$body" | grep -Fxc -- "$checklist_line" || true)"
  field_any="$(printf '%s\n' "$body" | grep -Eic '^- \*\*Independent verifier:\*\*' || true)"
  checklist_any="$(printf '%s\n' "$body" | grep -Eic '^- \[[ xX]\] Independent verifier assigned \*\*before implementation PRs begin\*\*' || true)"
  [ "${field_count:-0}" -eq 1 ] && [ "${checklist_count:-0}" -eq 1 ] && [ "${field_any:-0}" -eq 1 ] && [ "${checklist_any:-0}" -eq 1 ]
}

normalize_reviewer_body() {
  local body="$1" login="$2" field_line checklist_line
  field_line="- **Independent verifier:** @$login (assigned; must not be an implementer of reviewed changes)"
  checklist_line="- [x] Independent verifier assigned **before implementation PRs begin**: @$login"
  body="${body/"$UNASSIGNED_FIELD_LINE"/"$field_line"}"
  body="${body/"$UNASSIGNED_CHECKLIST_LINE"/"$checklist_line"}"
  validate_assigned_reviewer_body "$body" "$login" || return 1
  printf '%s' "$body"
}

# Close earlier open train issues once the current monthly issue is verified.
# Any close failure fails the run and reports the incomplete cleanup so the
# next run reconciles it.
close_superseded_train_issues() {
  local current="$1" open_issues n t ver
  if ! open_issues="$(gh issue list --state open --search "Release train in:title" --json number --jq '.[].number')"; then
    fail "could not list open release-train issues for cleanup of current issue #$current; cleanup is incomplete. Rerun to reconcile."
  fi
  while IFS= read -r n; do
    [ -n "$n" ] || continue
    [ "$n" != "$current" ] || continue
    if ! t="$(gh issue view "$n" --json title --jq '.title')"; then
      fail "could not read superseded release-train issue #$n; cleanup is incomplete. Rerun to reconcile."
    fi
    ver="$(printf '%s' "$t" | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
    if [ -n "$ver" ] && gh release view "$ver" >/dev/null 2>&1; then
      if ! gh issue close "$n" -c "Release $ver shipped — closing train issue."; then
        fail "failed to close shipped release-train issue #$n; cleanup is incomplete. Rerun to reconcile."
      fi
    else
      if ! gh issue close "$n" -c "Superseded by the new release train issue #$current — one open train at a time (release-train dedupe)."; then
        fail "failed to close superseded release-train issue #$n; cleanup is incomplete. Rerun to reconcile."
      fi
    fi
  done <<< "$open_issues"
}

# Idempotent rerun for the existing monthly issue. Always validate the
# existing assignee state and both reviewer fields, even without new input.
if [ -n "$EXISTING_NUMBER" ]; then
  EXISTING_ASSIGNEES="$(gh issue view "$EXISTING_NUMBER" --json assignees --jq '.assignees[].login')"
  EXISTING_BODY="$(gh issue view "$EXISTING_NUMBER" --json body --jq '.body')"
  ASSIGNEE_LINES="$(printf '%s\n' "$EXISTING_ASSIGNEES" | sed '/^[[:space:]]*$/d')"
  if [ -z "$ASSIGNEE_LINES" ]; then
    ASSIGNEE_COUNT=0
  else
    ASSIGNEE_COUNT="$(printf '%s\n' "$ASSIGNEE_LINES" | wc -l | tr -d ' ')"
  fi

  ASSIGNEE_DISPLAY="$(printf '%s' "$ASSIGNEE_LINES" | tr '\n' ',' | sed 's/,$//; s/,/, @/g')"
  ASSIGNEE_DISPLAY="@$ASSIGNEE_DISPLAY"

  if [ "$ASSIGNEE_COUNT" -gt 1 ]; then
    fail "conflict on issue #$EXISTING_NUMBER: existing assignee(s) $ASSIGNEE_DISPLAY include multiple assignees; cannot validate one independent verifier. Refusing to accept or modify the issue; no issue changes were made."
  fi

  if [ "$ASSIGNEE_COUNT" -eq 0 ]; then
    if [ -n "$CANONICAL_REVIEWER" ]; then
      UPDATED_BODY="$(normalize_reviewer_body "$EXISTING_BODY" "$CANONICAL_REVIEWER" || true)"
      if [ -z "$UPDATED_BODY" ]; then
        fail "issue #$EXISTING_NUMBER is unassigned but its reviewer fields are missing or inconsistent; refusing to assign a reviewer without a valid issue record. No issue changes were made."
      fi
      gh issue edit "$EXISTING_NUMBER" --add-assignee "$CANONICAL_REVIEWER" --body "$UPDATED_BODY"
      echo "Assigned @$CANONICAL_REVIEWER as independent verifier on issue #$EXISTING_NUMBER."
      close_superseded_train_issues "$EXISTING_NUMBER"
      exit 0
    fi
    if validate_unassigned_reviewer_body "$EXISTING_BODY"; then
      echo "Issue #$EXISTING_NUMBER already open for $TITLE with both exact UNASSIGNED reviewer placeholders — nothing to do."
      close_superseded_train_issues "$EXISTING_NUMBER"
      exit 0
    fi
    fail "issue #$EXISTING_NUMBER is unassigned but its reviewer fields are missing, inconsistent, or not both exact UNASSIGNED placeholders; refusing to accept it. No issue changes were made."
  fi

  EXISTING_ASSIGNEE="$(printf '%s' "$ASSIGNEE_LINES" | tr -d '\r')"
  if [ -n "$CANONICAL_REVIEWER" ]; then
    if [ "$(lower "$EXISTING_ASSIGNEE")" = "$(lower "$CANONICAL_REVIEWER")" ]; then
      NORMALIZED_BODY="$(normalize_reviewer_body "$EXISTING_BODY" "$CANONICAL_REVIEWER" || true)"
      if [ -z "$NORMALIZED_BODY" ]; then
        fail "issue #$EXISTING_NUMBER is assigned to @$EXISTING_ASSIGNEE but its reviewer fields are missing, conflicting, or inconsistent; refusing to accept or modify it. No issue changes were made."
      fi
      if [ "$NORMALIZED_BODY" != "$EXISTING_BODY" ]; then
        gh issue edit "$EXISTING_NUMBER" --body "$NORMALIZED_BODY"
        echo "Repaired known reviewer-field placeholder(s) on issue #$EXISTING_NUMBER; independent verifier is @$CANONICAL_REVIEWER."
      else
        echo "Issue #$EXISTING_NUMBER already has independent verifier @$CANONICAL_REVIEWER and both reviewer fields are correct — nothing to do."
      fi
      close_superseded_train_issues "$EXISTING_NUMBER"
      exit 0
    fi
    fail "conflict on issue #$EXISTING_NUMBER: existing assignee(s) $ASSIGNEE_DISPLAY conflict with supplied reviewer '@$CANONICAL_REVIEWER'. Refusing to replace or add another reviewer; no issue changes were made."
  fi

  if validate_assigned_reviewer_body "$EXISTING_BODY" "$EXISTING_ASSIGNEE"; then
    echo "Issue #$EXISTING_NUMBER already open for $TITLE with valid independent verifier @$EXISTING_ASSIGNEE — nothing to do."
    close_superseded_train_issues "$EXISTING_NUMBER"
    exit 0
  fi
  fail "issue #$EXISTING_NUMBER is assigned to @$EXISTING_ASSIGNEE but its reviewer fields are missing, conflicting, or inconsistent; refusing to accept it. No issue changes were made."
fi

# Build the issue body before creating the replacement or closing any train.
BASE="$(git describe --tags --abbrev=0 2>/dev/null || echo '')"
if [ -n "$BASE" ]; then
  # '|| true': head closing the pipe early (SIGPIPE) must not fail under pipefail.
  CHANGES="$(git log "$BASE"..HEAD --oneline | head -n 50 || true)"
else
  CHANGES="$(git log --oneline | head -n 50 || true)"
fi
BENCH="benchmark table not found (docs/benchmark.md markers missing)"
if grep -q "BENCH:START" docs/benchmark.md 2>/dev/null; then
  BENCH="$(sed -n '/BENCH:START/,/BENCH:END/p' docs/benchmark.md)"
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
BODY_FILE="$WORK/train.md"

if [ -n "$CANONICAL_REVIEWER" ]; then
  REVIEWER_FIELD="@$CANONICAL_REVIEWER (assigned; must not be an implementer of reviewed changes)"
  CHECKLIST_REVIEWER="@$CANONICAL_REVIEWER"
  STATUS_NOTICE=""
else
  REVIEWER_FIELD="**UNASSIGNED — release blocked until assigned.**"
  CHECKLIST_REVIEWER="**UNASSIGNED — release blocked until assigned.**"
  STATUS_NOTICE="$(cat <<'EOF'
> **Release blocked:** the independent verifier is **UNASSIGNED — release blocked until assigned.** Do not start implementation PRs until an eligible repository collaborator is assigned.

EOF
)"
fi

{
  echo "Monthly release candidate **$NEXT**. Human-owned tagging:"
  echo "review the checklist, update CHANGELOG, then \`git tag $NEXT && git push origin $NEXT\`."
  echo ""
  printf '%s' "$STATUS_NOTICE"
  echo "## Release ownership and independent sign-off"
  echo ""
  echo "- **Release owner:** @$RELEASE_OWNER"
  echo "- **Independent verifier:** $REVIEWER_FIELD"
  echo "- **Assignment deadline:** the verifier must be assigned **before implementation PRs begin**. A scheduled train issue starts unassigned and the release stays blocked until an eligible repository collaborator is assigned."
  echo "- **Independence:** the verifier must not be the person who implemented any reviewed change. No self-review, self-approval, fabricated reviewer, or inferred verdict."
  echo "- **Source SHA to review (exact merged source):** \`$SOURCE_SHA\`"
  echo "  - This SHA is the train kickoff HEAD. When implementation PRs merge, update this field to the exact final source commit before sign-off."
  echo "- **Candidate SHA (only if documentation-only closeout changes follow):** not set yet — set only after docs-only closeout commits; verify with \`git diff --stat <source>..<candidate>\` that the delta is docs-only."
  echo "- **Required verdict:** the independent verifier must post an explicit \`ACCEPT\` or \`REQUEST CHANGES\` verdict in this issue for the exact source SHA (and candidate SHA if docs-only changes follow). No explicit verdict means not approved; do not tag or publish."
  echo ""
  echo "**Exact review scope (required):**"
  echo "1. Every PR and commit merged for this release from \`${BASE:-the first release}\` to the exact source SHA."
  echo "2. Reliability and failure reporting: external-tool exit/stderr surfacing, timeout/scan-limit classification, and partial results."
  echo "3. Error handling and unknown-vs-absence behavior, including checkpoint/resume and recovery paths."
  echo "4. Regression tests and CI evidence for all changed behavior."
  echo "5. Release documentation, CHANGELOG, and release metadata (including the candidate SHA docs-only delta, if any)."
  echo ""
  echo "## Pre-implementation assignment checklist"
  echo ""
  echo "- [ ] Release owner is named: @$RELEASE_OWNER"
  echo "- [ ] Independent verifier assigned **before implementation PRs begin**: $CHECKLIST_REVIEWER"
  echo "- [ ] Verifier is independent (did not implement the reviewed changes); no self-approval."
  echo "- [ ] Exact source SHA is recorded after implementation PRs merge."
  echo "- [ ] Candidate SHA is recorded only if documentation-only closeout changes follow."
  echo "- [ ] Verifier posts an explicit \`ACCEPT\` or \`REQUEST CHANGES\` verdict for the exact SHA; no automatic or inferred verdict."
  echo ""
  echo "## Pre-tag checklist (from docs/releases.md)"
  echo ""
  echo "- [ ] \`main\` is green in CI (including the benchmark gate)."
  echo "- [ ] CHANGELOG.md covers everything below."
  echo "- [ ] Benchmark table is fresh (\`anpu bench --format markdown --check docs/benchmark.md\`)."
  echo "- [ ] Version/tag choice is intentional (minor per cadence; patch for fixes only)."
  echo "- [ ] Independent verifier's explicit \`ACCEPT\` is recorded for the exact source SHA (and candidate SHA if set)."
  echo ""
  echo "## Changes since ${BASE:-the beginning}"
  echo ""
  echo '```'
  echo "$CHANGES"
  echo '```'
  echo ""
  echo "## Benchmark snapshot (shipped with the notes)"
  echo ""
  echo "$BENCH"
  echo ""
  echo "## Post-publish (release.yml verifies most of this automatically)"
  echo ""
  echo "- [ ] \`checksums.txt\` + \`checksums.txt.sigstore.json\` present."
  echo "- [ ] CycloneDX SBOMs present per archive."
  echo "- [ ] \`cosign verify-blob\` and \`gh attestation verify\` pass."
  echo "- [ ] Release notes identify features, fixes, limitations, breaking changes."
} > "$BODY_FILE"

if [ -n "$CANONICAL_REVIEWER" ]; then
  echo "Creating release-train issue with independent verifier @$CANONICAL_REVIEWER..."
  if ! CREATE_OUT="$(gh issue create --title "$TITLE" --body-file "$BODY_FILE" --assignee "$CANONICAL_REVIEWER")"; then
    fail "creating the replacement release-train issue failed; previous open release-train issues were not closed."
  fi
else
  echo "Creating release-train issue with independent verifier UNASSIGNED (release blocked until assigned)..."
  if ! CREATE_OUT="$(gh issue create --title "$TITLE" --body-file "$BODY_FILE")"; then
    fail "creating the replacement release-train issue failed; previous open release-train issues were not closed."
  fi
fi

if [ -z "$CREATE_OUT" ]; then
  fail "creating the replacement release-train issue returned no URL; previous open release-train issues were not closed."
fi
printf '%s\n' "$CREATE_OUT"
NEW_NUMBER="$(printf '%s' "$CREATE_OUT" | grep -oE '/issues/[0-9]+' | head -n1 | sed 's#^/issues/##' || true)"
if ! [[ "$NEW_NUMBER" =~ ^[0-9]+$ ]]; then
  fail "could not parse the replacement issue number from gh issue create output; previous open release-train issues were not closed: $CREATE_OUT"
fi
NEW_TITLE="$(gh issue view "$NEW_NUMBER" --json title --jq '.title' 2>/dev/null || true)"
NEW_STATE="$(gh issue view "$NEW_NUMBER" --json state --jq '.state' 2>/dev/null || true)"
if [ "$NEW_TITLE" != "$TITLE" ] || [ "$NEW_STATE" != "OPEN" ]; then
  fail "replacement issue #$NEW_NUMBER failed verification (title='$NEW_TITLE', state='$NEW_STATE'); previous open release-train issues were not closed."
fi
echo "Verified replacement issue #$NEW_NUMBER ($TITLE, OPEN)."

# Close previous open train issues only after the replacement is verified:
# shipped ones directly, unshipped ones as superseded.
close_superseded_train_issues "$NEW_NUMBER"
