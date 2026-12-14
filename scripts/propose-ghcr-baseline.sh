#!/usr/bin/env bash
# GHCR baseline proposal — prepares the next release's baseline edits for a
# human-merged PR. Called by the docker job of .github/workflows/release.yml
# (step "Propose GHCR baseline update PR") with the digests printed by the
# preceding "Report GHCR image digests" step.
#
# Single source of truth: this script NEVER re-resolves the registry. Every
# digest it writes comes from the caller (the Report step's outputs, handed
# over via env), so the proposal can never diverge from the step summary.
#
# Baseline format/parsing mirrors scripts/check-ghcr-drift.sh: comment (#)
# and blank lines are ignored, one "<tag> <index-digest>" pair per line.
# Keep the two scripts' format assumptions in sync (see the header of
# check-ghcr-drift.sh, which cross-references this script).
#
# What it edits (in the working tree only; the workflow step commits,
# pushes the proposal branch, and opens the PR):
#   - $BASELINE_FILE: updates the floating `latest`/`nuclei` digests and
#     appends "<VERSION>" / "<VERSION>-nuclei" lines. Existing version
#     lines (e.g. the frozen v0.5.11 pair) are left byte-identical.
#   - $RELEASES_FILE: inserts a new "Authoritative index digests for
#     <VERSION>" table immediately before the first existing such table.
#     Existing (frozen) sections are left byte-identical. Child-manifest
#     digests are not proposed: they are not part of the Report step output.
#
# Usage (environment):
#   VERSION_TAG=v1.2.3 \
#   DIGEST_LATEST=sha256:... DIGEST_VERSION=sha256:... \
#   DIGEST_NUCLEI=sha256:... DIGEST_VERSION_NUCLEI=sha256:... \
#   RUN_ID=12345678 \
#   bash scripts/propose-ghcr-baseline.sh
#
# Optional environment:
#   BASELINE_FILE  default .github/ghcr-baseline.txt
#   RELEASES_FILE  default docs/releases.md
#   RUN_ID         release workflow run id, recorded in the releases.md intro
#
# Exit codes:
#   0  edits applied to the working tree, OR already-matching state
#      (idempotent skip: no edits made)
#   2  fail-closed: missing/invalid input or ambiguous/conflicting state;
#      NO edits are made and no bogus values are ever written
#
# Requires: bash, grep, awk.
set -euo pipefail

fail() {
  echo "::error::$1" >&2
  exit 2
}

version="${VERSION_TAG:-}"
[ -n "${version}" ] || fail "VERSION_TAG is not set; refusing to propose a baseline update."
printf '%s' "${version}" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$' \
  || fail "VERSION_TAG '${version}' is not a vX.Y.Z-style tag; refusing to guess the tag mapping."

digest_latest="${DIGEST_LATEST:-}"
digest_version="${DIGEST_VERSION:-}"
digest_nuclei="${DIGEST_NUCLEI:-}"
digest_version_nuclei="${DIGEST_VERSION_NUCLEI:-}"

validate_digest() {
  # $1 = env var name, $2 = value
  printf '%s' "$2" | grep -Eq '^sha256:[0-9a-f]{64}$' \
    || fail "$1 is missing or not a sha256 index digest ('$2'); refusing to propose bogus values."
}
validate_digest DIGEST_LATEST "${digest_latest}"
validate_digest DIGEST_VERSION "${digest_version}"
validate_digest DIGEST_NUCLEI "${digest_nuclei}"
validate_digest DIGEST_VERSION_NUCLEI "${digest_version_nuclei}"

# The build pushes ":latest" together with ":<version>" (and ":nuclei" with
# ":<version>-nuclei") from the same index, so a divergence means a tag was
# replaced between registry queries: an ambiguous mapping. Fail closed.
[ "${digest_latest}" = "${digest_version}" ] \
  || fail "DIGEST_LATEST and DIGEST_VERSION differ; ambiguous tag mapping, refusing to propose."
[ "${digest_nuclei}" = "${digest_version_nuclei}" ] \
  || fail "DIGEST_NUCLEI and DIGEST_VERSION_NUCLEI differ; ambiguous tag mapping, refusing to propose."

run_id="${RUN_ID:-}"
if [ -n "${run_id}" ]; then
  printf '%s' "${run_id}" | grep -Eq '^[0-9]+$' \
    || fail "RUN_ID '${run_id}' is not numeric; refusing to record it."
fi

baseline_file="${BASELINE_FILE:-.github/ghcr-baseline.txt}"
releases_file="${RELEASES_FILE:-docs/releases.md}"
[ -r "${baseline_file}" ] || fail "baseline file not found or unreadable: ${baseline_file}"
[ -r "${releases_file}" ] || fail "releases file not found or unreadable: ${releases_file}"

# ---- BASELINE PARSING (mirrors scripts/check-ghcr-drift.sh) ----
entries="$(grep -Ev '^(#|$)' "${baseline_file}" || true)"
[ -n "${entries}" ] || fail "baseline file has no entries: ${baseline_file}"
malformed="$(printf '%s\n' "${entries}" | grep -Ev '^[A-Za-z0-9._-]+ sha256:[0-9a-f]{64}$' || true)"
[ -z "${malformed}" ] || fail "baseline file has malformed entries: ${malformed}"

count_tag() {
  printf '%s\n' "${entries}" | awk -v t="$1" '$1==t{n++} END{print n+0}'
}
digest_of() {
  printf '%s\n' "${entries}" | awk -v t="$1" '$1==t{print $2; exit}'
}

c_latest="$(count_tag latest)"
c_nuclei="$(count_tag nuclei)"
c_version="$(count_tag "${version}")"
c_version_nuclei="$(count_tag "${version}-nuclei")"

[ "${c_latest}" -eq 1 ] || fail "expected exactly one 'latest' baseline line, found ${c_latest}; refusing."
[ "${c_nuclei}" -eq 1 ] || fail "expected exactly one 'nuclei' baseline line, found ${c_nuclei}; refusing."
[ "${c_version}" -le 1 ] || fail "duplicate '${version}' baseline lines; ambiguous, refusing."
[ "${c_version_nuclei}" -le 1 ] || fail "duplicate '${version}-nuclei' baseline lines; ambiguous, refusing."

if [ "${c_version}" -eq 1 ] && [ "$(digest_of "${version}")" != "${digest_version}" ]; then
  fail "baseline already records '${version}' with a different digest; ambiguous, refusing."
fi
if [ "${c_version_nuclei}" -eq 1 ] && [ "$(digest_of "${version}-nuclei")" != "${digest_version_nuclei}" ]; then
  fail "baseline already records '${version}-nuclei' with a different digest; ambiguous, refusing."
fi
if [ "${c_version}" -ne "${c_version_nuclei}" ]; then
  fail "baseline records only one of '${version}' / '${version}-nuclei'; partial state, refusing."
fi

# ---- RELEASES.MD STATE ----
version_heading="**Authoritative index digests for ${version}**"
row_default="| \`:${version}\`, \`:latest\` | \`${digest_version}\` |"
row_nuclei="| \`:${version}-nuclei\`, \`:nuclei\` | \`${digest_version_nuclei}\` |"
heading_present=0
rows_present=0
if grep -Fq -e "${version_heading}" "${releases_file}"; then
  heading_present=1
  if grep -Fq -e "${row_default}" "${releases_file}" && grep -Fq -e "${row_nuclei}" "${releases_file}"; then
    rows_present=1
  fi
fi

# Anchor for insertion: first existing authoritative-digests heading (the
# next release's table goes immediately before it; frozen sections below
# are never rewritten). Validated up front so failures happen before edits.
anchor_line="$(grep -n -E '^\*\*Authoritative index digests for v[0-9]+\.[0-9]+\.[0-9]+' "${releases_file}" | head -n 1 | cut -d: -f1 || true)"
[ -n "${anchor_line}" ] || fail "no existing 'Authoritative index digests' table found in ${releases_file}; structure changed, refusing."

# ---- STATE MACHINE (fail-closed on anything partial or conflicting) ----
if [ "${c_version}" -eq 1 ]; then
  # Version lines already in the baseline with the computed digests (checked
  # above). Idempotent skip only when releases.md agrees and the floating
  # tags match too; anything else is a partial/conflicting state.
  if [ "${heading_present}" -eq 1 ] && [ "${rows_present}" -eq 1 ] \
    && [ "$(digest_of latest)" = "${digest_latest}" ] \
    && [ "$(digest_of nuclei)" = "${digest_nuclei}" ]; then
    echo "GHCR baseline already matches ${version} (${digest_version}); nothing to do."
    exit 0
  fi
  fail "partial baseline state for ${version} (baseline/releases.md disagree); ambiguous, refusing."
fi

# Fresh state: no version lines in the baseline. releases.md must not have a
# section for this version either.
if [ "${heading_present}" -eq 1 ]; then
  fail "releases.md already has a '${version}' digests section but the baseline does not; ambiguous, refusing."
fi

# ---- BUILD NEW FILE CONTENTS (nothing is written until both are ready) ----
tmp_base=""
tmp_block=""
tmp_rel=""
cleanup() {
  [ -z "${tmp_base}" ] || rm -f "${tmp_base}"
  [ -z "${tmp_block}" ] || rm -f "${tmp_block}"
  [ -z "${tmp_rel}" ] || rm -f "${tmp_rel}"
}
trap cleanup EXIT

tmp_base="$(mktemp)"
tmp_block="$(mktemp)"
tmp_rel="$(mktemp)"

# Baseline: rewrite only the floating-tag lines; print every other line
# verbatim ($0), so frozen version lines stay byte-identical.
awk -v latest="${digest_latest}" -v nuclei="${digest_nuclei}" '
  $1 == "latest" { print "latest " latest; next }
  $1 == "nuclei" { print "nuclei " nuclei; next }
  { print $0 }
' "${baseline_file}" > "${tmp_base}"

if [ -s "${tmp_base}" ] && [ "$(tail -c 1 "${tmp_base}" | wc -l)" -eq 0 ]; then
  printf '\n' >> "${tmp_base}"
fi
printf '\n# %s baseline:\n%s %s\n%s %s\n' \
  "${version}" "${version}" "${digest_version}" "${version}-nuclei" "${digest_version_nuclei}" \
  >> "${tmp_base}"

# releases.md block for the new version.
{
  printf '**Authoritative index digests for %s**' "${version}"
  if [ -n "${run_id}" ]; then
    printf ' (from release workflow run `%s`, `docker` job, "Report GHCR image digests" step)' "${run_id}"
  fi
  printf ':\n'
} > "${tmp_block}"
printf '\n| Tag | Index digest |\n|---|---|\n| `:%s`, `:latest` | `%s` |\n| `:%s-nuclei`, `:nuclei` | `%s` |\n\n' \
  "${version}" "${digest_version}" "${version}" "${digest_version_nuclei}" \
  >> "${tmp_block}"

awk -v anchor="${anchor_line}" -v block="${tmp_block}" '
  NR == anchor {
    while ((getline line < block) > 0) print line
    close(block)
  }
  { print $0 }
' "${releases_file}" > "${tmp_rel}"

[ -s "${tmp_base}" ] || fail "internal error: generated baseline is empty; no edits made."
[ -s "${tmp_rel}" ] || fail "internal error: generated releases file is empty; no edits made."

cat "${tmp_base}" > "${baseline_file}"
cat "${tmp_rel}" > "${releases_file}"

echo "Proposed GHCR baseline for ${version}:"
echo "  :latest / :${version} -> ${digest_version}"
echo "  :nuclei / :${version}-nuclei -> ${digest_version_nuclei}"
echo "Updated ${baseline_file} and ${releases_file} in the working tree."
