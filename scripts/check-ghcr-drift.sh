#!/usr/bin/env bash
# GHCR digest drift check — shared logic for the GHCR digest drift watchdog
# (.github/workflows/ghcr-drift-watchdog.yml) and the GHCR baseline PR check
# (.github/workflows/ghcr-baseline-check.yml).
#
# Purpose: resolve this repo's public GHCR tags anonymously and compare each
# against the baseline recorded in the baseline file. Produces a markdown
# report (drift.md) with one verdict per tag: ok / DRIFT / MISSING / UNVERIFIABLE.
#
# Usage: GH_REPO=<owner/repo> bash scripts/check-ghcr-drift.sh [baseline-file]
#   The baseline file defaults to .github/ghcr-baseline.txt. Comment (#) and
#   blank lines in the baseline file are ignored by this script. The release
#   workflow's baseline-PR automation (scripts/propose-ghcr-baseline.sh)
#   writes this same format; keep the two scripts' parsing in sync.
#
# Exit semantics:
#   0  ok — every tag verified and matching the baseline.
#   1  drift or missing — a digest mismatch (DRIFT) or a missing pinned tag
#      (MISSING, HTTP 404); the drift-detected marker file is touched on this
#      path only.
#   2  cannot-verify — a pre-report failure or at least one tag could not be
#      verified (registry/network); no marker is touched.
#
# Outputs: drift.md in the current working directory, appended to
# $GITHUB_STEP_SUMMARY when that variable is set.
#
# Requires: bash, curl, jq, awk.
set -euo pipefail

if [ -z "${GH_REPO:-}" ]; then
  echo "::error::pre-report failure: GH_REPO is not set; no manifest report produced."
  exit 2
fi
repo="${GH_REPO,,}"

# ---- BASELINE (committed data file; update once per release) ----
baseline_file="${1:-.github/ghcr-baseline.txt}"
if [ ! -r "${baseline_file}" ]; then
  echo "::error::pre-report failure: baseline file not found or unreadable: ${baseline_file}; no manifest report produced."
  exit 2
fi
grep -Ev '^(#|$)' "${baseline_file}" > baseline.tsv || true
if [ ! -s baseline.tsv ]; then
  echo "::error::pre-report failure: baseline file has no entries: ${baseline_file}; no manifest report produced."
  exit 2
fi
# ---------------------------------------------------------------

if ! token="$(curl -fsSL "https://ghcr.io/token?scope=repository:${repo}:pull" | jq -r '.token')"; then
  echo "::error::pre-report failure: could not obtain an anonymous GHCR token; no manifest report produced."
  exit 2
fi

# Prints "<http-status> <index-digest>". Never treats an HTTP error as
# a successful resolution: 404 means the pinned tag is missing,
# anything else non-200 means the registry could not be verified.
resolve() {
  local out status digest
  out="$(curl -sSI \
    -H "Authorization: Bearer ${token}" \
    -H "Accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json" \
    "https://ghcr.io/v2/${repo}/manifests/$1")" || return 1
  status="$(printf '%s\n' "${out}" | head -n 1 | tr -d '\r' | awk '{print $2}')"
  digest="$(printf '%s\n' "${out}" | tr -d '\r' | awk -F': ' 'tolower($1)=="docker-content-digest" {print $2}')"
  printf '%s %s\n' "${status:-0}" "${digest}"
}

drift=0
unverifiable=0
{
  echo "## GHCR digest drift"
  echo ""
  echo "Resolved at $(date -u '+%Y-%m-%dT%H:%M:%SZ') against the baseline recorded in \`.github/ghcr-baseline.txt\`."
  echo ""
  echo "| Tag | Expected (baseline) | Resolved | Verdict |"
  echo "|---|---|---|---|"
} > drift.md

while read -r tag expected; do
  actual=""
  verdict=""
  if ! resolved="$(resolve "${tag}")"; then
    verdict="UNVERIFIABLE (registry unreachable)"
    unverifiable=1
  else
    status="${resolved%% *}"
    actual="${resolved#* }"
    if [ "${status}" = "404" ]; then
      verdict="MISSING (tag not found)"
      drift=1
    elif [ "${status}" != "200" ] || [ -z "${actual}" ]; then
      verdict="UNVERIFIABLE (HTTP ${status})"
      unverifiable=1
    elif [ "${actual}" != "${expected}" ]; then
      verdict="DRIFT"
      drift=1
    else
      verdict="ok"
    fi
  fi
  echo "| \`${tag}\` | \`${expected}\` | \`${actual:-unresolvable}\` | ${verdict} |" >> drift.md
done < baseline.tsv

if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
  cat drift.md >> "${GITHUB_STEP_SUMMARY}"
fi

if [ "${unverifiable}" -ne 0 ]; then
  echo "::error::pre-report failure: at least one tag could not be verified (registry/network), which is not drift; no issue will be opened."
  exit 2
fi
if [ "${drift}" -ne 0 ]; then
  : > drift-detected
  exit 1
fi
