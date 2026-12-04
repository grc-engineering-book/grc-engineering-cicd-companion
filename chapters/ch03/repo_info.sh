#!/usr/bin/env bash
# Print security-relevant metadata for one GitHub repository.
# Usage: ./repo_info.sh OWNER/REPO
# Reads an optional token from GITHUB_TOKEN. Never pass a token on the command line.
set -euo pipefail

if [[ $# -ne 1 || "$1" != */* ]]; then
  echo "usage: $0 OWNER/REPO" >&2
  exit 2
fi

api="${GITHUB_API_URL:-https://api.github.com}"
auth=()
if [[ -n "${GITHUB_TOKEN:-}" ]]; then
  auth=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

curl --silent --show-error --fail \
  -H "Accept: application/vnd.github+json" \
  -H "X-GitHub-Api-Version: 2022-11-28" \
  "${auth[@]}" \
  "${api}/repos/$1" |
jq '.security_and_analysis as $sa | {
  repository: .full_name,
  visibility,
  default_branch,
  archived,
  last_push: .pushed_at,
  secret_scanning:
    ($sa.secret_scanning.status // "unknown"),
  push_protection:
    ($sa.secret_scanning_push_protection.status // "unknown")
}'
