#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:5000}"
OUT_DIR="${OUT_DIR:-./reports/daily}"
mkdir -p "${OUT_DIR}"

if [[ -z "${DTRG_PROJECT_SELECTOR_VALUE:-}" ]]; then
  echo "Set DTRG_PROJECT_SELECTOR_VALUE env variable before running script."
  exit 1
fi

STAMP="$(date +%Y%m%d_%H%M%S)"
ZIP_PATH="${OUT_DIR}/report_${STAMP}.zip"
HTML_PATH="${OUT_DIR}/report_${STAMP}.html"

curl --fail --silent --show-error \
  -X POST "${BASE_URL}/reports/get_report" \
  -F "project=${DTRG_PROJECT_SELECTOR_VALUE}" \
  -F "url=${DTRG_URL:-}" \
  -F "token=${DTRG_TOKEN:-}" \
  -o "${ZIP_PATH}"

curl --fail --silent --show-error \
  "${BASE_URL}/reports/latest/html" \
  -o "${HTML_PATH}"

echo "Saved ZIP:  ${ZIP_PATH}"
echo "Saved HTML: ${HTML_PATH}"
