#!/usr/bin/env bash
# Resolve the BASE image tag in a Dockerfile to its current digest and
# rewrite the ARG line. Needs docker with buildx.
set -euo pipefail
file="$1"
ref=$(sed -n 's/^ARG BASE=\(.*\)$/\1/p' "$file" | head -1)
base="${ref%@*}"
digest=$(docker buildx imagetools inspect "$base" \
  --format '{{json .Manifest.Digest}}' | tr -d '"')
sed -i "s|^ARG BASE=.*|ARG BASE=${base}@${digest}|" "$file"
echo "pinned ${base}@${digest}"
