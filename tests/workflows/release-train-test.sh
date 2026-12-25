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
  echo "https://github.com/example/anpu/issues/999"
  exit 0
fi

if [ "$cmd" = "issue" ] && [ "$sub" = "edit" ]; then
  printf '%s\n' "$*" > "$state/last_edit.txt"
  exit 0
fi

if [ "$cmd" = "issue" ] && { [ "$sub" = "close" ] || [ "$sub" = "comment" ]; }; then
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
  OUT="$(cd "$ROOT" && env \
    PATH="$FAKE_BIN:$PATH" \
    FAKE_GH_STATE="$STATE" \
    FAKE_GH_LOG="$STATE/calls.log" \
    FAKE_TITLE="$TITLE" \
    GH_REPO="Marwanmorsy999/anpu" \
    RELEASE_OWNER="Marwanmorsy999" \
    VERSION_OVERRIDE="v9.9.9" \
    REVIEWER_INPUT="$reviewer" \
    bash "$SCRIPT" 2>&1)"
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

# --- case 1b: scheduled run closes old train only after creating new issue ---
new_state
printf '77\n' > "$STATE/open_old"
run_train case1b-supersede ""
say "--- case 1b-supersede (exit $RC) ---"
if [ "$RC" -eq 0 ] && grep -Eq '^issue close 77 ' "$STATE/calls.log"; then
  check 1b-supersede old-closed ok "old train issue superseded"
else
  check 1b-supersede old-closed fail "old train issue was not closed (exit=$RC)"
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
printf '%s\n' '- **Independent verifier:** **UNASSIGNED — release blocked until assigned.**' > "$STATE/body_115"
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
printf '%s\n' '- **Independent verifier:** @bob (assigned)' > "$STATE/body_115"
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

if [ "$FAILURES" -gt 0 ]; then
  say "RELEASE-TRAIN-TEST checks=$CHECKS failures=$FAILURES"
  exit 1
fi
say "RELEASE-TRAIN-TEST checks=$CHECKS failures=0"
exit 0
