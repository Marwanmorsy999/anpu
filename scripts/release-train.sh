#!/usr/bin/env bash
# Open or update the monthly release-train issue.
#
# Safety rules:
#   - Validate a supplied reviewer BEFORE any issue or assignee mutation.
#   - Scheduled runs cannot supply a reviewer: the issue stays UNASSIGNED and
#     the release is blocked until a human assigns an eligible collaborator.
#   - Reruns for an open monthly issue never create duplicates and never
#     replace an existing reviewer. Conflicting input fails closed.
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

fill_reviewer_body() {
  local body="$1" login="$2"
  [[ "$body" == *"$UNASSIGNED_FIELD_LINE"* ]] || return 1
  [[ "$body" == *"$UNASSIGNED_CHECKLIST_LINE"* ]] || return 1
  body="${body/"$UNASSIGNED_FIELD_LINE"/"- **Independent verifier:** @$login (assigned; must not be an implementer of reviewed changes)"}"
  body="${body/"$UNASSIGNED_CHECKLIST_LINE"/"- [x] Independent verifier assigned **before implementation PRs begin**: @$login"}"
  printf '%s' "$body"
}

# Idempotent rerun for the existing monthly issue.
if [ -n "$EXISTING_NUMBER" ]; then
  EXISTING_ASSIGNEES="$(gh issue view "$EXISTING_NUMBER" --json assignees --jq '.assignees[].login')"
  EXISTING_BODY="$(gh issue view "$EXISTING_NUMBER" --json body --jq '.body')"
  ASSIGNEE_LINES="$(printf '%s\n' "$EXISTING_ASSIGNEES" | sed '/^[[:space:]]*$/d')"
  if [ -z "$ASSIGNEE_LINES" ]; then
    ASSIGNEE_COUNT=0
  else
    ASSIGNEE_COUNT="$(printf '%s\n' "$ASSIGNEE_LINES" | wc -l | tr -d ' ')"
  fi

  if [ -z "$CANONICAL_REVIEWER" ]; then
    echo "Issue #$EXISTING_NUMBER already open for $TITLE — nothing to do."
    exit 0
  fi

  if [ "$ASSIGNEE_COUNT" -eq 0 ]; then
    UPDATED_BODY="$(fill_reviewer_body "$EXISTING_BODY" "$CANONICAL_REVIEWER" || true)"
    if [ -z "$UPDATED_BODY" ]; then
      fail "issue #$EXISTING_NUMBER is unassigned but does not contain the expected reviewer fields; refusing to assign a reviewer without updating the issue record. No issue changes were made."
    fi
    gh issue edit "$EXISTING_NUMBER" --add-assignee "$CANONICAL_REVIEWER" --body "$UPDATED_BODY"
    echo "Assigned @$CANONICAL_REVIEWER as independent verifier on issue #$EXISTING_NUMBER."
    exit 0
  fi

  if [ "$ASSIGNEE_COUNT" -eq 1 ]; then
    EXISTING_ASSIGNEE="$(printf '%s' "$ASSIGNEE_LINES" | tr -d '\r')"
    if [ "$(lower "$EXISTING_ASSIGNEE")" = "$(lower "$CANONICAL_REVIEWER")" ]; then
      if [[ "$EXISTING_BODY" == *"$UNASSIGNED_FIELD_LINE"* ]]; then
        UPDATED_BODY="$(fill_reviewer_body "$EXISTING_BODY" "$CANONICAL_REVIEWER" || true)"
        if [ -z "$UPDATED_BODY" ]; then
          fail "issue #$EXISTING_NUMBER is assigned to @$EXISTING_ASSIGNEE but its reviewer fields are inconsistent; no issue changes were made."
        fi
        gh issue edit "$EXISTING_NUMBER" --body "$UPDATED_BODY"
        echo "Repaired reviewer fields on issue #$EXISTING_NUMBER; independent verifier is @$CANONICAL_REVIEWER."
        exit 0
      fi
      echo "Issue #$EXISTING_NUMBER already has independent verifier @$CANONICAL_REVIEWER — nothing to do."
      exit 0
    fi
  fi

  ASSIGNEE_DISPLAY="$(printf '%s' "$ASSIGNEE_LINES" | tr '\n' ',' | sed 's/,$//; s/,/, @/g')"
  ASSIGNEE_DISPLAY="@$ASSIGNEE_DISPLAY"
  fail "conflict on issue #$EXISTING_NUMBER: existing assignee(s) $ASSIGNEE_DISPLAY conflict with supplied reviewer '@$CANONICAL_REVIEWER'. Refusing to replace or add another reviewer; no issue changes were made."
fi

# Build the issue body before closing any superseded train issue.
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

# Close any previous open train issues: shipped ones directly, unshipped ones
# as superseded (one open train at a time). Validation above is already done.
while IFS= read -r n; do
  [ -n "$n" ] || continue
  t="$(gh issue view "$n" --json title --jq '.title')"
  ver="$(printf '%s' "$t" | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -n1 || true)"
  if [ -n "$ver" ] && gh release view "$ver" >/dev/null 2>&1; then
    gh issue close "$n" -c "Release $ver shipped — closing train issue."
  else
    gh issue close "$n" -c "Superseded by the new release train issue '$TITLE' — one open train at a time (release-train dedupe)."
  fi
done < <(gh issue list --state open --search "Release train in:title" --json number --jq '.[].number')

if [ -n "$CANONICAL_REVIEWER" ]; then
  echo "Creating release-train issue with independent verifier @$CANONICAL_REVIEWER..."
  gh issue create --title "$TITLE" --body-file "$BODY_FILE" --assignee "$CANONICAL_REVIEWER"
else
  echo "Creating release-train issue with independent verifier UNASSIGNED (release blocked until assigned)..."
  gh issue create --title "$TITLE" --body-file "$BODY_FILE"
fi
