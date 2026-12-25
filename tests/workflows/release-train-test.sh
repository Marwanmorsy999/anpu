#!/usr/bin/env bash
# Behaviour tests for scripts/release-train.sh.
#
# A fake `gh` records every call and serves issue/assignee state from a temp
# directory. The tests prove reviewer validation happens before any issue
# mutation, invalid/conflicting input fails closed, scheduled runs stay
# UNASSIGNED, and same-month reruns are idempotent.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="$ROOT/scripts/release-train.sh"
TMP="$(mktemp -d)"
FAKE_BIN="$TMP/bin"
mkdir -p "$FAKE_BIN"

cleanup() { rm -rf "$TMP"; }
trap cleanup EXIT INT TERM HUP

cat > "$FAKE_BIN/gh" <<'FAKEGH'
#!/usr/bin/env bash
set -uo pipefail
state="${FAKE_GH_STATE:?}"
log="${FAKE_GH_LOG:?}"
printf '%s\n' "$*" >> "$log"
cmd="${1:-}"
sub="${2:-}"

if [ "$cmd" = "api" ]; then
  path="${2:-}"
  case "$path" in
    repos/*/assignees/*)
      login="${path##*/}"
      if grep -Fxq "$login" "$state/eligible" 2>/dev/null; then
        exit 0
      fi
      echo "gh: Not Found (HTTP 404)" >&2
      exit 1
      ;;
    users/*)
      login="${path##*/}"
      if [ -f "$state/canonical" ]; then
        cat "$state/canonical"
      else
        printf '%s\n' "$login"
      fi
      exit 0
      ;;
    *)
      echo "unexpected api call: $*" >&2
      exit 1
      ;;
  esac
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "list" ]; then
  joined="$*"
  if [[ "$joined" == *"$FAKE_TITLE in:title"* ]]; then
    if [ -f "$state/same_issue" ]; then cat "$state/same_issue"; fi
  elif [[ "$joined" == *"Release train in:title"* ]]; then
    if [ -f "$state/open_old" ]; then cat "$state/open_old"; fi
  fi
  exit 0
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "view" ]; then
  n="${3:-}"
  case "$*" in
    *"--json assignees"*)
      if [ -f "$state/assignees_$n" ]; then cat "$state/assignees_$n"; fi
      exit 0
      ;;
    *"--json body"*)
      if [ -f "$state/body_$n" ]; then cat "$state/body_$n"; fi
      exit 0
      ;;
    *"--json state"*)
      if [ -f "$state/state_$n" ]; then cat "$state/state_$n"; else printf 'OPEN\n'; fi
      exit 0
      ;;
    *"--json title"*)
      if [ -f "$state/title_$n" ]; then
        cat "$state/title_$n"
      else
        printf 'Release train v0.0.1 (old)\n'
      fi
      exit 0
      ;;
  esac
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "create" ]; then
  if [ -f "$state/fail_create" ]; then
    echo "simulated issue creation failure" >&2
    exit 1
  fi
  printf '%s\n' "$*" > "$state/create_args.txt"
  shift 2
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --body-file)
        if [ "$#" -ge 2 ]; then cp "$2" "$state/created_body.md"; fi
        shift 2
        ;;
      --assignee)
        if [ "$#" -ge 2 ]; then printf '%s\n' "$2" > "$state/created_assignee.txt"; fi
        shift 2
        ;;
      *) shift ;;
    esac
  done
  if [ -f "$state/create_wrong_title" ]; then
    printf 'Wrong replacement title\n' > "$state/title_999"
  else
    printf '%s\n' "$FAKE_TITLE" > "$state/title_999"
  fi
  printf 'OPEN\n' > "$state/state_999"
  echo "https://github.com/example/anpu/issues/999"
  exit 0
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "edit" ]; then
  printf '%s\n' "$*" > "$state/last_edit.txt"
  exit 0
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "close" ]; then
  n="${3:-}"
  if [ -f "$state/fail_close_$n" ] || [ -f "$state/fail_close" ]; then
    echo "simulated close failure for issue $n" >&2
    exit 1
  fi
  exit 0
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "comment" ]; then
  exit 0
fi

if [ "$cmd" = "release" ] && [ "$sub" = "list" ]; then
  printf 'v0.5.11\n'
  exit 0
fi

if [ "$cmd" = "release" ] && [ "$sub" = "view" ]; then
  exit 1
fi

echo "unexpected gh call: $*" >&2
exit 1
FAKEGH
chmod +x "$FAKE_BIN/gh"

MONTH="$(date -u +%Y-%m)"
TITLE="Release train v9.9.9 ($MONTH)"
SOURCE_SHA="$(git -C "$ROOT" rev-parse HEAD)"
FAILURES=0
CHECKS=0
OUT=""
RC=0
STATE=""

say() { printf '%s\n' "$*"; }

check() {
  # check <case> <check-name> <ok|fail> <detail>
  CHECKS=$((CHECKS + 1))
  if [ "$3" = "ok" ]; then
    say "TRAIN-CHECK case=$1 check=$2 verdict=success $4"
  else
    say "TRAIN-CHECK case=$1 check=$2 verdict=failure $4"
    FAILURES=$((FAILURES + 1))
  fi
}

new_state() {
  STATE="$(mktemp -d "$TMP/state.XXXXXX")"
  : > "$STATE/eligible"
  : > "$STATE/calls.log"
}

run_train() {
  # run_train <case-name> <reviewer-input>
  reviewer="$2"
  local -a env_args=(
    "PATH=$FAKE_BIN:$PATH"
    "FAKE_GH_STATE=$STATE"
    "FAKE_GH_LOG=$STATE/calls.log"
    "FAKE_TITLE=$TITLE"
    "GH_REPO=Marwanmorsy999/anpu"
    "RELEASE_OWNER=Marwanmorsy999"
    "VERSION_OVERRIDE=v9.9.9"
    "REVIEWER_INPUT=$reviewer"
  )
  if [ "${TEST_OMIT_REF_NAME:-0}" != "1" ]; then
    env_args+=("REF_NAME=${TEST_REF_NAME-main}")
  fi
  if [ "${TEST_OMIT_DEFAULT_BRANCH:-0}" != "1" ]; then
    env_args+=("DEFAULT_BRANCH=${TEST_DEFAULT_BRANCH-main}")
  fi
  OUT="$(cd "$ROOT" && env "${env_args[@]}" bash "$SCRIPT" 2>&1)"
  RC=$?
}

has_mutation() {
  grep -Eq '^issue (create|edit|close|comment)' "$STATE/calls.log" 2>/dev/null
}

new_state
run_train case1-scheduled ""

# --- case 1: scheduled/no-reviewer issue is created UNASSIGNED --------------
say "--- case 1-scheduled (exit $RC) ---"
printf '%s\n' "$OUT" | sed 's/^/    /'
if [ "$RC" -eq 0 ]; then check 1-scheduled exit-ok ok "exit=0"; else check 1-scheduled exit-ok fail "exit=$RC"; fi
if [ -f "$STATE/created_body.md" ]; then
  body="$STATE/created_body.md"
  grep -Fq -- '- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**' "$body" \
    && check 1-scheduled blocked-field ok "verifier field is explicitly UNASSIGNED" \
    || check 1-scheduled blocked-field fail "blocked verifier field missing"
  grep -Fq -- '- **Release owner:** @Marwanmorsy999' "$body" \
    && check 1-scheduled owner-field ok "release owner recorded" \
    || check 1-scheduled owner-field fail "release owner missing"
  grep -Fq -- "**Source SHA to review (exact merged source):** \`$SOURCE_SHA\`" "$body" \
    && check 1-scheduled source-sha ok "exact source SHA recorded" \
    || check 1-scheduled source-sha fail "source SHA missing"
  grep -Fq -- 'Candidate SHA (only if documentation-only closeout changes follow)' "$body" \
    && check 1-scheduled candidate-sha ok "candidate SHA field recorded" \
    || check 1-scheduled candidate-sha fail "candidate SHA field missing"
  grep -Fq -- 'before implementation PRs begin' "$body" \
    && check 1-scheduled before-implementation ok "assignment deadline is explicit" \
    || check 1-scheduled before-implementation fail "assignment deadline missing"
  grep -Fq -- 'must not be the person who implemented any reviewed change' "$body" \
    && check 1-scheduled independence ok "independence requirement is explicit" \
    || check 1-scheduled independence fail "independence requirement missing"
  grep -Fq -- 'Exact review scope (required):' "$body" \
    && check 1-scheduled review-scope ok "review scope recorded" \
    || check 1-scheduled review-scope fail "review scope missing"
  grep -Fq -- 'explicit `ACCEPT` or `REQUEST CHANGES`' "$body" \
    && check 1-scheduled verdict ok "explicit verdict requirement recorded" \
    || check 1-scheduled verdict fail "verdict requirement missing"
else
  check 1-scheduled body-created fail "created body missing"
fi
if [ ! -f "$STATE/created_assignee.txt" ]; then
  check 1-scheduled no-assignee ok "issue created without an assignee"
else
  check 1-scheduled no-assignee fail "unexpected assignee: $(cat "$STATE/created_assignee.txt")"
fi

# --- case 1b: create+verify new issue before closing old train issue ---
new_state
printf '77\n' > "$STATE/open_old"
run_train case1b-supersede ""
say "--- case 1b-supersede (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue close 77 ' "$STATE/calls.log"; then
  check 1b-supersede old-closed ok "old train issue superseded"
else
  check 1b-supersede old-closed fail "old train issue was not closed (exit=$RC)"
fi
title_line="$(grep -n '^issue view 999 --json title ' "$STATE/calls.log" | head -n1 | cut -d: -f1)"
state_line="$(grep -n '^issue view 999 --json state ' "$STATE/calls.log" | head -n1 | cut -d: -f1)"
close_line="$(grep -n '^issue close 77 ' "$STATE/calls.log" | head -n1 | cut -d: -f1)"
if [ -n "$title_line" ] && [ -n "$state_line" ] && [ -n "$close_line" ] && [ "$title_line" -lt "$close_line" ] && [ "$state_line" -lt "$close_line" ]; then
  check 1b-supersede verify-before-close ok "new issue title and state verified before old issue closed"
else
  check 1b-supersede verify-before-close fail "verification did not precede close (title=$title_line state=$state_line close=$close_line)"
fi
if grep -Eq '^issue close 999( |$)' "$STATE/calls.log"; then
  check 1b-supersede new-not-closed fail "the newly created issue was closed"
else
  check 1b-supersede new-not-closed ok "newly created issue stayed open"
fi

# --- case 2: valid eligible reviewer is validated then assigned --------------
new_state
printf 'alice\n' > "$STATE/eligible"
run_train case2-valid alice
say "--- case 2-valid (exit $RC) ---"
printf '%s\n' "$OUT" | sed 's/^/    /'
if [ "$RC" -eq 0 ]; then check 2-valid exit-ok ok "exit=0"; else check 2-valid exit-ok fail "exit=$RC"; fi
if [ -f "$STATE/created_assignee.txt" ] && [ "$(tr -d '\r\n' < "$STATE/created_assignee.txt")" = "alice" ]; then
  check 2-valid assigned ok "issue create received --assignee alice"
else
  check 2-valid assigned fail "assignee was not alice"
fi
if [ -f "$STATE/created_body.md" ] && grep -Fq -- '**Independent verifier:** @alice' "$STATE/created_body.md"; then
  check 2-valid body-field ok "body records @alice as verifier"
else
  check 2-valid body-field fail "body verifier field missing @alice"
fi
if [ -f "$STATE/created_body.md" ] && ! grep -Fq -- 'UNASSIGNED — release blocked' "$STATE/created_body.md"; then
  check 2-valid no-unassigned ok "assigned issue has no UNASSIGNED marker"
else
  check 2-valid no-unassigned fail "assigned issue still says UNASSIGNED"
fi
api_line="$(grep -n '^api repos/Marwanmorsy999/anpu/assignees/alice$' "$STATE/calls.log" | head -n1 | cut -d: -f1)"
create_line="$(grep -n '^issue create ' "$STATE/calls.log" | head -n1 | cut -d: -f1)"
if [ -n "$api_line" ] && [ -n "$create_line" ] && [ "$api_line" -lt "$create_line" ]; then
  check 2-valid validate-before-create ok "eligibility validated before issue creation"
else
  check 2-valid validate-before-create fail "validation was not before create (api=$api_line create=$create_line)"
fi

# --- case 3: malformed reviewer fails before any issue side effect ----------
new_state
printf '77\n' > "$STATE/open_old"
run_train case3-malformed "alice bad"
say "--- case 3-malformed (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'not a valid GitHub login'; then
  check 3-malformed rejected ok "malformed login rejected"
else
  check 3-malformed rejected fail "malformed login was not rejected (exit=$RC)"
fi
if has_mutation; then
  check 3-malformed no-mutations fail "issue mutations happened: $(grep -E '^issue (create|edit|close|comment)' "$STATE/calls.log" | tr '\n' ';')"
else
  check 3-malformed no-mutations ok "no issue mutations on malformed input"
fi

# --- case 4: non-collaborator fails before any issue side effect ------------
new_state
printf '77\n' > "$STATE/open_old"
run_train case4-noncollab octocat
say "--- case 4-noncollab (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'not an eligible assignable repository collaborator'; then
  check 4-noncollab rejected ok "non-collaborator rejected"
else
  check 4-noncollab rejected fail "non-collaborator was not rejected (exit=$RC)"
fi
if has_mutation; then
  check 4-noncollab no-mutations fail "issue mutations happened on invalid reviewer"
else
  check 4-noncollab no-mutations ok "no issue mutations on invalid reviewer"
fi

# --- case 5: same-month rerun with no reviewer is a no-op --------------------
new_state
printf '115\n' > "$STATE/same_issue"
: > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**
- [ ] Independent verifier assigned **before implementation PRs begin**: **UNASSIGNED — release blocked until assigned.**
EOF
run_train case5-rerun-no-reviewer ""
say "--- case 5-rerun-no-reviewer (exit $RC) ---"
if [ "$RC" -eq 0 ] && printf '%s' "$OUT" | grep -q 'already open'; then
  check 5-rerun-no-reviewer noop ok "rerun left existing issue unchanged"
else
  check 5-rerun-no-reviewer noop fail "rerun was not a no-op (exit=$RC)"
fi
if has_mutation; then
  check 5-rerun-no-reviewer no-mutations fail "rerun changed an issue"
else
  check 5-rerun-no-reviewer no-mutations ok "no issue mutations on idempotent rerun"
fi

# --- case 6: same-month rerun with same reviewer is a no-op -----------------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @alice (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @alice
EOF
printf 'alice\n' > "$STATE/eligible"
run_train case6-rerun-same alice
say "--- case 6-rerun-same (exit $RC) ---"
if [ "$RC" -eq 0 ] && printf '%s' "$OUT" | grep -q 'already has independent verifier @alice'; then
  check 6-rerun-same noop ok "same reviewer rerun is a no-op"
else
  check 6-rerun-same noop fail "same reviewer rerun failed (exit=$RC): $OUT"
fi
if has_mutation; then
  check 6-rerun-same no-mutations fail "same reviewer rerun mutated an issue"
else
  check 6-rerun-same no-mutations ok "no issue mutations on same reviewer rerun"
fi

# --- case 7: valid reviewer fills an existing unassigned slot ---------------
new_state
printf '115\n' > "$STATE/same_issue"
: > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**
- [ ] Independent verifier assigned **before implementation PRs begin**: **UNASSIGNED — release blocked until assigned.**
EOF
printf 'alice\n' > "$STATE/eligible"
run_train case7-fill alice
say "--- case 7-fill (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue edit 115 --add-assignee alice( |$)' "$STATE/calls.log"; then
  check 7-fill assigned ok "valid reviewer filled the unassigned slot"
else
  check 7-fill assigned fail "unassigned slot was not filled (exit=$RC)"
fi
if [ -f "$STATE/last_edit.txt" ] && grep -Fq -- '**Independent verifier:** @alice' "$STATE/last_edit.txt" && grep -Fq -- '[x] Independent verifier assigned' "$STATE/last_edit.txt"; then
  check 7-fill body-updated ok "issue body reflects @alice"
else
  check 7-fill body-updated fail "issue body was not updated"
fi
if grep -Eq '^issue (create|close)' "$STATE/calls.log"; then
  check 7-fill no-duplicate fail "created or closed an issue while filling the slot"
else
  check 7-fill no-duplicate ok "no duplicate issue created"
fi

# --- case 8: conflicting reviewer input fails closed -----------------------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'bob\n' > "$STATE/assignees_115"
printf '%s\n' '- **Independent verifier:** @bob (assigned)' > "$STATE/body_115"
printf 'alice\n' > "$STATE/eligible"
run_train case8-conflict alice
say "--- case 8-conflict (exit $RC) ---"
printf '%s\n' "$OUT" | sed 's/^/    /'
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'conflict on issue #115' && printf '%s' "$OUT" | grep -q '@bob' && printf '%s' "$OUT" | grep -q '@alice'; then
  check 8-conflict rejected ok "conflict explained and refused"
else
  check 8-conflict rejected fail "conflict was not refused with details (exit=$RC)"
fi
if has_mutation; then
  check 8-conflict no-mutations fail "conflicting input mutated an issue"
else
  check 8-conflict no-mutations ok "no issue mutations on conflicting input"
fi

# --- case 9: no-reviewer rerun never clears or replaces existing reviewer ---
new_state
printf '115\n' > "$STATE/same_issue"
printf 'bob\n' > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @bob (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @bob
EOF
run_train case9-no-clear ""
say "--- case 9-no-clear (exit $RC) ---"
if [ "$RC" -eq 0 ] && printf '%s' "$OUT" | grep -q 'already open'; then
  check 9-no-clear noop ok "rerun without reviewer preserved @bob"
else
  check 9-no-clear noop fail "rerun without reviewer failed (exit=$RC)"
fi
if has_mutation; then
  check 9-no-clear no-mutations fail "rerun without reviewer mutated the issue"
else
  check 9-no-clear no-mutations ok "no issue mutations"
fi

# --- case 10: manual run from a feature branch is rejected before gh calls ---
new_state
printf 'alice\n' > "$STATE/eligible"
printf '77\n' > "$STATE/open_old"
TEST_REF_NAME=feature/release-train run_train case10-feature-branch alice
TEST_REF_NAME=main
say "--- case 10-feature-branch (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'must run from the default branch'; then
  check 10-feature-branch rejected ok "feature branch rejected with default-branch message"
else
  check 10-feature-branch rejected fail "feature branch was not rejected (exit=$RC)"
fi
if [ -s "$STATE/calls.log" ]; then
  check 10-feature-branch no-gh-calls fail "gh was called before branch rejection: $(head -n1 "$STATE/calls.log")"
else
  check 10-feature-branch no-gh-calls ok "no gh calls or issue mutations on feature branch"
fi

# --- case 10b: empty REF_NAME fails before any gh call ----------------------
new_state
printf 'alice\n' > "$STATE/eligible"
printf '77\n' > "$STATE/open_old"
TEST_REF_NAME= run_train case10b-empty-ref alice
TEST_REF_NAME=main
say "--- case 10b-empty-ref (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'requires non-empty REF_NAME and DEFAULT_BRANCH'; then
  check 10b-empty-ref rejected ok "empty REF_NAME rejected"
else
  check 10b-empty-ref rejected fail "empty REF_NAME was not rejected (exit=$RC): $OUT"
fi
if [ -s "$STATE/calls.log" ]; then
  check 10b-empty-ref no-gh-calls fail "gh was called before empty-REF rejection"
else
  check 10b-empty-ref no-gh-calls ok "no gh calls on empty REF_NAME"
fi

# --- case 10c: missing REF_NAME fails before any gh call --------------------
new_state
printf 'alice\n' > "$STATE/eligible"
printf '77\n' > "$STATE/open_old"
TEST_OMIT_REF_NAME=1 run_train case10c-missing-ref alice
unset TEST_OMIT_REF_NAME
say "--- case 10c-missing-ref (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'requires non-empty REF_NAME and DEFAULT_BRANCH'; then
  check 10c-missing-ref rejected ok "missing REF_NAME rejected"
else
  check 10c-missing-ref rejected fail "missing REF_NAME was not rejected (exit=$RC): $OUT"
fi
if [ -s "$STATE/calls.log" ]; then
  check 10c-missing-ref no-gh-calls fail "gh was called before missing-REF rejection"
else
  check 10c-missing-ref no-gh-calls ok "no gh calls on missing REF_NAME"
fi

# --- case 10d: missing DEFAULT_BRANCH fails before any gh call -------------
new_state
printf 'alice\n' > "$STATE/eligible"
printf '77\n' > "$STATE/open_old"
TEST_OMIT_DEFAULT_BRANCH=1 run_train case10d-missing-default alice
unset TEST_OMIT_DEFAULT_BRANCH
say "--- case 10d-missing-default (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'requires non-empty REF_NAME and DEFAULT_BRANCH'; then
  check 10d-missing-default rejected ok "missing DEFAULT_BRANCH rejected"
else
  check 10d-missing-default rejected fail "missing DEFAULT_BRANCH was not rejected (exit=$RC): $OUT"
fi
if [ -s "$STATE/calls.log" ]; then
  check 10d-missing-default no-gh-calls fail "gh was called before missing-default rejection"
else
  check 10d-missing-default no-gh-calls ok "no gh calls on missing DEFAULT_BRANCH"
fi

# --- case 11: simulated creation failure protects the previous issue --------
new_state
printf '77\n' > "$STATE/open_old"
: > "$STATE/fail_create"
run_train case11-create-failure ""
say "--- case 11-create-failure (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'previous open release-train issues were not closed'; then
  check 11-create-failure failed ok "creation failure stopped the run with a clear message"
else
  check 11-create-failure failed fail "creation failure was not handled clearly (exit=$RC): $OUT"
fi
if grep -Eq '^issue close ' "$STATE/calls.log"; then
  check 11-create-failure old-protected fail "an existing issue was closed after creation failure"
else
  check 11-create-failure old-protected ok "previous issue was not closed after creation failure"
fi
if grep -Eq '^issue create ' "$STATE/calls.log"; then
  check 11-create-failure attempted ok "issue creation was attempted"
else
  check 11-create-failure attempted fail "issue creation was not attempted"
fi

# --- case 12: replacement verification failure protects previous issue ------
new_state
printf '77\n' > "$STATE/open_old"
: > "$STATE/create_wrong_title"
run_train case12-verify-failure ""
say "--- case 12-verify-failure (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'failed verification'; then
  check 12-verify-failure rejected ok "replacement verification failure rejects the run"
else
  check 12-verify-failure rejected fail "verification failure was not rejected (exit=$RC): $OUT"
fi
if grep -Eq '^issue close ' "$STATE/calls.log"; then
  check 12-verify-failure old-protected fail "an existing issue was closed after verification failure"
else
  check 12-verify-failure old-protected ok "previous issue was not closed after verification failure"
fi

# --- case 13: assigned reviewer with known checklist placeholder is repaired -
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @alice (assigned; must not be an implementer of reviewed changes)
- [ ] Independent verifier assigned **before implementation PRs begin**: **UNASSIGNED — release blocked until assigned.**
EOF
run_train case13-repair-checklist alice
say "--- case 13-repair-checklist (exit $RC) ---"
if [ "$RC" -eq 0 ] && printf '%s' "$OUT" | grep -q 'Repaired known reviewer-field'; then
  check 13-repair-checklist repaired ok "known checklist placeholder repaired"
else
  check 13-repair-checklist repaired fail "checklist placeholder was not repaired (exit=$RC): $OUT"
fi
if grep -Eq '^issue edit 115 --body ' "$STATE/calls.log" && grep -Fq -- '- [x] Independent verifier assigned **before implementation PRs begin**: @alice' "$STATE/last_edit.txt" && grep -Fq -- '- **Independent verifier:** @alice' "$STATE/last_edit.txt"; then
  check 13-repair-checklist body ok "body has both expected reviewer fields"
else
  check 13-repair-checklist body fail "body was not repaired correctly"
fi
if grep -Eq '^issue (create|close)' "$STATE/calls.log" 2>/dev/null; then
  check 13-repair-checklist no-duplicate fail "repair created or closed an issue"
else
  check 13-repair-checklist no-duplicate ok "no duplicate issue created"
fi

# --- case 13b: assigned reviewer with known field placeholder is repaired ---
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**
- [x] Independent verifier assigned **before implementation PRs begin**: @alice
EOF
run_train case13b-repair-field alice
say "--- case 13b-repair-field (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Fq -- '- **Independent verifier:** @alice (assigned; must not be an implementer of reviewed changes)' "$STATE/last_edit.txt"; then
  check 13b-repair-field repaired ok "known verifier field placeholder repaired"
else
  check 13b-repair-field repaired fail "verifier field placeholder was not repaired (exit=$RC): $OUT"
fi

# --- case 14: assigned reviewer with wrong verifier field fails closed -------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @bob (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @alice
EOF
run_train case14-bad-field alice
say "--- case 14-bad-field (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'reviewer fields are missing, conflicting, or inconsistent'; then
  check 14-bad-field rejected ok "wrong verifier field failed closed"
else
  check 14-bad-field rejected fail "wrong verifier field was not rejected (exit=$RC): $OUT"
fi
if has_mutation; then
  check 14-bad-field no-mutations fail "inconsistent body was edited"
else
  check 14-bad-field no-mutations ok "no issue changes on inconsistent body"
fi

# --- case 15: assigned reviewer with wrong checklist fails closed -----------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @alice (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @bob
EOF
run_train case15-bad-checklist alice
say "--- case 15-bad-checklist (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'reviewer fields are missing, conflicting, or inconsistent'; then
  check 15-bad-checklist rejected ok "wrong checklist failed closed"
else
  check 15-bad-checklist rejected fail "wrong checklist was not rejected (exit=$RC): $OUT"
fi
if has_mutation; then
  check 15-bad-checklist no-mutations fail "inconsistent checklist was edited"
else
  check 15-bad-checklist no-mutations ok "no issue changes on inconsistent checklist"
fi

# --- case 16: no-input rerun validates unassigned placeholders --------------
new_state
printf '115\n' > "$STATE/same_issue"
: > "$STATE/assignees_115"
printf '%s\n' '- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**' > "$STATE/body_115"
run_train case16-unassigned-corrupt ""
say "--- case 16-unassigned-corrupt (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'not both exact UNASSIGNED placeholders'; then
  check 16-unassigned-corrupt rejected ok "incomplete UNASSIGNED body failed closed"
else
  check 16-unassigned-corrupt rejected fail "incomplete UNASSIGNED body was accepted (exit=$RC): $OUT"
fi
if has_mutation; then
  check 16-unassigned-corrupt no-mutations fail "corrupt unassigned issue was modified"
else
  check 16-unassigned-corrupt no-mutations ok "no issue changes on corrupt unassigned body"
fi

# --- case 17: no-input rerun validates assigned reviewer fields --------------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'bob\n' > "$STATE/assignees_115"
printf '%s\n' '- **Independent verifier:** @bob (assigned)' > "$STATE/body_115"
run_train case17-assigned-corrupt ""
say "--- case 17-assigned-corrupt (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'reviewer fields are missing, conflicting, or inconsistent'; then
  check 17-assigned-corrupt rejected ok "incomplete assigned body failed closed"
else
  check 17-assigned-corrupt rejected fail "incomplete assigned body was accepted (exit=$RC): $OUT"
fi
if has_mutation; then
  check 17-assigned-corrupt no-mutations fail "corrupt assigned issue was modified"
else
  check 17-assigned-corrupt no-mutations ok "no issue changes on corrupt assigned body"
fi

# --- case 18: multiple assignees fail closed even without new input ----------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'bob\nalice\n' > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @bob (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @bob
EOF
run_train case18-multiple-no-input ""
say "--- case 18-multiple-no-input (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'multiple assignees'; then
  check 18-multiple-no-input rejected ok "multiple assignees failed closed without input"
else
  check 18-multiple-no-input rejected fail "multiple assignees were accepted (exit=$RC): $OUT"
fi
if has_mutation; then
  check 18-multiple-no-input no-mutations fail "multiple-assignee issue was modified"
else
  check 18-multiple-no-input no-mutations ok "no issue changes with multiple assignees"
fi

# --- case 19: multiple assignees fail closed with reviewer input ------------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'bob\nalice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @bob (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @bob
EOF
run_train case19-multiple-with-input alice
say "--- case 19-multiple-with-input (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'multiple assignees'; then
  check 19-multiple-with-input rejected ok "multiple assignees failed closed with input"
else
  check 19-multiple-with-input rejected fail "multiple assignees with input were accepted (exit=$RC): $OUT"
fi
if has_mutation; then
  check 19-multiple-with-input no-mutations fail "multiple-assignee issue was modified with input"
else
  check 19-multiple-with-input no-mutations ok "no issue changes with multiple assignees and input"
fi

# --- case 20: verifier field with contradictory trailing text fails closed --
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @alice (assigned; must not be an implementer of reviewed changes) @bob
- [x] Independent verifier assigned **before implementation PRs begin**: @alice
EOF
run_train case20-trailing-field alice
say "--- case 20-trailing-field (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'reviewer fields are missing, conflicting, or inconsistent'; then
  check 20-trailing-field rejected ok "verifier field with trailing text failed closed"
else
  check 20-trailing-field rejected fail "verifier field with trailing text was accepted (exit=$RC): $OUT"
fi
if has_mutation; then
  check 20-trailing-field no-mutations fail "trailing-field issue was modified"
else
  check 20-trailing-field no-mutations ok "no issue changes on trailing verifier field"
fi

# --- case 21: checklist with contradictory trailing text fails closed ---------
new_state
printf '115\n' > "$STATE/same_issue"
printf 'alice\n' > "$STATE/assignees_115"
printf 'alice\n' > "$STATE/eligible"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @alice (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @alice @bob
EOF
run_train case21-trailing-checklist alice
say "--- case 21-trailing-checklist (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'reviewer fields are missing, conflicting, or inconsistent'; then
  check 21-trailing-checklist rejected ok "checklist with trailing text failed closed"
else
  check 21-trailing-checklist rejected fail "checklist with trailing text was accepted (exit=$RC): $OUT"
fi
if has_mutation; then
  check 21-trailing-checklist no-mutations fail "trailing-checklist issue was modified"
else
  check 21-trailing-checklist no-mutations ok "no issue changes on trailing checklist"
fi

# --- case 22: no-input rerun reconciles leftover older train issues ----------
new_state
printf '115\n' > "$STATE/same_issue"
: > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**
- [ ] Independent verifier assigned **before implementation PRs begin**: **UNASSIGNED — release blocked until assigned.**
EOF
printf '77\n' > "$STATE/open_old"
run_train case22-reconcile-unassigned ""
say "--- case 22-reconcile-unassigned (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue close 77 ' "$STATE/calls.log"; then
  check 22-reconcile-unassigned closed ok "leftover older train issue closed on rerun"
else
  check 22-reconcile-unassigned closed fail "leftover older train issue was not closed (exit=$RC): $OUT"
fi
if grep -Eq '^issue close 115( |$)' "$STATE/calls.log"; then
  check 22-reconcile-unassigned current-open fail "current monthly issue was closed"
else
  check 22-reconcile-unassigned current-open ok "current monthly issue stayed open"
fi

# --- case 22b: no-input rerun with assigned reviewer reconciles leftovers ----
new_state
printf '115\n' > "$STATE/same_issue"
printf 'bob\n' > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** @bob (assigned; must not be an implementer of reviewed changes)
- [x] Independent verifier assigned **before implementation PRs begin**: @bob
EOF
printf '78\n' > "$STATE/open_old"
run_train case22b-reconcile-assigned ""
say "--- case 22b-reconcile-assigned (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue close 78 ' "$STATE/calls.log"; then
  check 22b-reconcile-assigned closed ok "leftover older train issue closed on assigned rerun"
else
  check 22b-reconcile-assigned closed fail "leftover older train issue was not closed (exit=$RC): $OUT"
fi

# --- case 23: failed cleanup reports incomplete cleanup and next run heals --
new_state
printf '115\n' > "$STATE/same_issue"
: > "$STATE/assignees_115"
cat > "$STATE/body_115" <<'EOF'
- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**
- [ ] Independent verifier assigned **before implementation PRs begin**: **UNASSIGNED — release blocked until assigned.**
EOF
printf '77\n' > "$STATE/open_old"
: > "$STATE/fail_close_77"
run_train case23-cleanup-fail ""
say "--- case 23-cleanup-fail (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'cleanup is incomplete'; then
  check 23-cleanup-fail reported ok "incomplete cleanup reported explicitly"
else
  check 23-cleanup-fail reported fail "incomplete cleanup was not reported (exit=$RC): $OUT"
fi
if grep -Eq '^issue (create|edit) ' "$STATE/calls.log" || grep -Eq '^issue close 115( |$)' "$STATE/calls.log"; then
  check 23-cleanup-fail no-issue-edit fail "cleanup failure modified the monthly issue"
else
  check 23-cleanup-fail no-issue-edit ok "cleanup failure changed no monthly issue state"
fi
rm -f "$STATE/fail_close_77"
: > "$STATE/calls.log"
run_train case23-cleanup-heal ""
say "--- case 23b-cleanup-heal (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue close 77 ' "$STATE/calls.log"; then
  check 23b-cleanup-heal recovered ok "next run closed the leftover train issue"
else
  check 23b-cleanup-heal recovered fail "next run did not recover cleanup (exit=$RC): $OUT"
fi

# --- case 24: partial cleanup failure after new issue creation recovers ------
new_state
printf '77\n' > "$STATE/open_old"
: > "$STATE/fail_close_77"
run_train case24-partial-create ""
say "--- case 24-partial-create (exit $RC) ---"
if [ "$RC" -ne 0 ] && printf '%s' "$OUT" | grep -q 'cleanup is incomplete'; then
  check 24-partial-create reported ok "partial cleanup after create reported explicitly"
else
  check 24-partial-create reported fail "partial cleanup after create was not reported (exit=$RC): $OUT"
fi
if [ -f "$STATE/created_body.md" ]; then
  cp "$STATE/created_body.md" "$STATE/body_999"
fi
printf '999\n' > "$STATE/same_issue"
: > "$STATE/assignees_999"
rm -f "$STATE/fail_close_77"
: > "$STATE/calls.log"
run_train case24-partial-recover ""
say "--- case 24b-partial-recover (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue close 77 ' "$STATE/calls.log"; then
  check 24b-partial-recover recovered ok "next run reconciled leftover train issue after partial failure"
else
  check 24b-partial-recover recovered fail "next run did not reconcile after partial failure (exit=$RC): $OUT"
fi
if grep -Eq '^issue close 999( |$)' "$STATE/calls.log"; then
  check 24b-partial-recover current-open fail "existing monthly issue was closed during recovery"
else
  check 24b-partial-recover current-open ok "existing monthly issue stayed open during recovery"
fi

if [ "$FAILURES" -gt 0 ]; then
  say "RELEASE-TRAIN-TEST checks=$CHECKS failures=$FAILURES"
  exit 1
fi
say "RELEASE-TRAIN-TEST checks=$CHECKS failures=0"
exit 0
