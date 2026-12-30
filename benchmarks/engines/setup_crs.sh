#!/usr/bin/env bash
# Fetch and SHA-256 verify the exact pinned OWASP CRS v4.32.0 shared by ALL CRS engines.
# Usage: setup_crs.sh <dest_dir> <out_waf_conf>
set -euo pipefail

DEST=${1:?usage: setup_crs.sh <dest_dir> <out_waf_conf>}
OUT_CONF=${2:?usage: setup_crs.sh <dest_dir> <out_waf_conf>}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
REPO_ROOT=$(cd "$SCRIPT_DIR/../.." && pwd)

CRS_REPO="coreruleset/coreruleset"
CRS_COMMIT="8721d76b6a308862871bf9ce7f00f4886a49da10"
CRS_SHA256="b72649a3ff48e64e00458e92a1dab0b2cc583e6ef0efc0642b93e5f8674f266e"
PIN="${CRS_REPO}@${CRS_COMMIT}"

mkdir -p "$DEST" "$(dirname "$OUT_CONF")"
if [[ ! -f "$DEST/.pin" || "$(cat "$DEST/.pin")" != "$PIN" ]]; then
  TMP=$(mktemp -d)
  trap 'rm -rf "$TMP"' EXIT
  curl -fsSL --retry 3 -o "$TMP/crs.tar.gz" "https://codeload.github.com/${CRS_REPO}/tar.gz/${CRS_COMMIT}"
  GOT=$(sha256sum "$TMP/crs.tar.gz" | awk '{print $1}')
  if [[ "$GOT" != "$CRS_SHA256" ]]; then
    echo "CRS tarball SHA-256 mismatch: got $GOT, want $CRS_SHA256" >&2
    exit 1
  fi
  rm -rf "$DEST" && mkdir -p "$DEST"
  tar xzf "$TMP/crs.tar.gz" -C "$DEST" --strip-components=1
  echo "$PIN" > "$DEST/.pin"
fi

ABS_DEST=$(cd "$DEST" && pwd)
sed "s|@CRS@|${ABS_DEST}|g" "$REPO_ROOT/benchmarks/shared/waf.conf.in" > "$OUT_CONF"
echo "[setup_crs] ready: CRS=${PIN} conf=${OUT_CONF}"
