#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
command -v yara >/dev/null || { echo 'YARA required'; exit 2; }
for f in tests/fixtures/positive*; do
  yara detection/phishing.yar "$f" | grep -q '^PHISH_O2SWITCH_MUGIWARA_2026 '
done
for f in tests/fixtures/negative*; do
  result=$(yara detection/phishing.yar "$f")
  test -z "$result"
done
echo 'Synthetic YARA checks passed'
