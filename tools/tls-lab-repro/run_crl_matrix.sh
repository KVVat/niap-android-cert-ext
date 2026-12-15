#!/bin/bash
# Runs the CRL revocation test matrix across both HTTP stacks (http, okhttp3),
# serving per-case CRL files over a local HTTP server (default port 9470;
# requires `adb reverse tcp:9443 tcp:9443` and `adb reverse tcp:9470 tcp:9470`),
# and writes a Markdown report to $OUT/crl_matrix_report.md.
#
# Usage:
#   run_crl_matrix.sh
#
# Environment variables:
#   TYPES         Space-separated client types (default: "http okhttp3")
#   CRL_PORT      Local HTTP CRL server port (default: 9470)
#   EXPECTED_FILE Expected TSV file (default: <script_dir>/expected_crl.tsv)
#   EXTRA_EXTRAS  Extra `am start` intent flags (e.g. "-e force_tls12_wire true")
#   OUT           Output directory (default: <script_dir>/out)
#   PKI_DIR       PKI directory (default: $OUT/pki)
#   REPORT_FILE   Markdown report path (default: $OUT/crl_matrix_report.md)
#   SERIAL, PORT, PKG, OPENSSL, ADB  Forwarded to run_case.sh
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ADB="${ADB:-adb}"
SERIAL="${SERIAL:-}"
CRL_PORT="${CRL_PORT:-9470}"
OUT="${OUT:-$SCRIPT_DIR/out}"
PKI_DIR="${PKI_DIR:-$OUT/pki}"
CRL_PKI="$PKI_DIR/crl"
LOG_DIR="${LOG_DIR:-$OUT/logs}"
REPORT_FILE="${REPORT_FILE:-$OUT/crl_matrix_report.md}"
EXPECTED_FILE="${EXPECTED_FILE:-$SCRIPT_DIR/expected_crl.tsv}"
TYPES="${TYPES:-http okhttp3}"

export OUT PKI_DIR LOG_DIR

if [ ! -f "$EXPECTED_FILE" ]; then
  echo "ERROR: Expected CRL matrix file not found: $EXPECTED_FILE" >&2
  exit 1
fi

if [ ! -f "$CRL_PKI/root.b64" ] || [ ! -f "$CRL_PKI/inter-good.crl" ]; then
  echo "CRL PKI not found in $CRL_PKI; generating with gen_pki.sh..."
  CRL_PORT="$CRL_PORT" "$SCRIPT_DIR/gen_pki.sh" "$PKI_DIR"
fi

mkdir -p "$OUT" "$LOG_DIR"

SERVE_DIR="$(mktemp -d)"
TMP_ROWS="$(mktemp)"
HTTP_PID=""

stop_crl_server() {
  if [ -n "$HTTP_PID" ]; then
    kill "$HTTP_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
    HTTP_PID=""
  fi
}

cleanup() {
  stop_crl_server
  rm -rf "$SERVE_DIR" "$TMP_ROWS"
}
trap cleanup EXIT

start_crl_server() {
  local root_crl="$1"
  local inter_crl="$2"
  stop_crl_server
  rm -f "$SERVE_DIR/root.crl" "$SERVE_DIR/inter.crl"
  cp "$CRL_PKI/$root_crl" "$SERVE_DIR/root.crl"
  cp "$CRL_PKI/$inter_crl" "$SERVE_DIR/inter.crl"
  python3 -m http.server "$CRL_PORT" --bind 127.0.0.1 --directory "$SERVE_DIR" >"$LOG_DIR/crl_http_server.log" 2>&1 &
  HTTP_PID=$!
  sleep 0.3
  if ! kill -0 "$HTTP_PID" 2>/dev/null; then
    echo "ERROR: Local CRL HTTP server failed to start on 127.0.0.1:$CRL_PORT" >&2
    cat "$LOG_DIR/crl_http_server.log" >&2 || true
    exit 1
  fi
}

extract_field() {
  local line="$1"
  local key="$2"
  printf '%s\n' "$line" | tr '\t' '\n' | awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }'
}

escape_md() {
  printf '%s' "$1" | sed 's/|/\\|/g'
}

TOTAL=0
PASSED=0
MISMATCHED=0

LINE_NO=0
while IFS=$'\t' read -r CASE CERT_PROFILE ROOT_CRL INTER_CRL CRL_DOMAINS ARGS_TMPL EXPECTED NOTES <&3; do
  LINE_NO=$((LINE_NO + 1))
  [ "$LINE_NO" -eq 1 ] && continue
  [ -z "${CASE:-}" ] && continue
  case "$CASE" in
    \#*) continue ;;
  esac

  if [ "$CERT_PROFILE" = "nocrl" ]; then
    S_CERT="$CRL_PKI/leaf-nocrl.crt"
    S_KEY="$CRL_PKI/leaf-nocrl.key"
    S_CHAIN="$CRL_PKI/inter-nocrl.crt"
  else
    S_CERT="$CRL_PKI/leaf.crt"
    S_KEY="$CRL_PKI/leaf.key"
    S_CHAIN="$CRL_PKI/inter.crt"
  fi

  S_ARGS=(-cert_chain "$S_CHAIN")
  if [ -n "${ARGS_TMPL:-}" ] && [ "$ARGS_TMPL" != "-" ]; then
    ARGS_EXPANDED="${ARGS_TMPL//\{\{CRL_PKI\}\}/$CRL_PKI}"
    eval "EXTRA_S_ARGS=($ARGS_EXPANDED)"
    S_ARGS+=("${EXTRA_S_ARGS[@]}")
  fi

  if [ "$ROOT_CRL" = "OFF" ] || [ "$INTER_CRL" = "OFF" ]; then
    stop_crl_server
  else
    start_crl_server "$ROOT_CRL" "$INTER_CRL"
  fi

  for TYPE in $TYPES; do
    TOTAL=$((TOTAL + 1))
    CASE_EXTRA="-e crl_domains $CRL_DOMAINS"
    if [ -n "${EXTRA_EXTRAS:-}" ]; then
      CASE_EXTRA="$EXTRA_EXTRAS $CASE_EXTRA"
    fi

    SUMMARY="$(
      SERVER_CERT="$S_CERT" \
      SERVER_KEY="$S_KEY" \
      CA_B64_FILE="$CRL_PKI/root.b64" \
      EXTRA_EXTRAS="$CASE_EXTRA" \
      "$SCRIPT_DIR/run_case.sh" "$CASE" "$TYPE" -- "${S_ARGS[@]}" </dev/null || true
    )"

    ACTUAL="$(extract_field "$SUMMARY" result)"
    PROTO="$(extract_field "$SUMMARY" protocol)"
    CIPHER="$(extract_field "$SUMMARY" cipher)"
    STAPLE="$(extract_field "$SUMMARY" staple)"
    HIDDENAPI="$(extract_field "$SUMMARY" hiddenapi)"
    DETAIL="$(extract_field "$SUMMARY" detail)"

    ACTUAL="${ACTUAL:-ERROR}"
    PROTO="${PROTO:-none}"
    CIPHER="${CIPHER:-none}"
    STAPLE="${STAPLE:-no}"
    HIDDENAPI="${HIDDENAPI:-n/a}"
    DETAIL="${DETAIL:-no summary line}"

    if [ "$ACTUAL" = "$EXPECTED" ]; then
      MATCH="PASS"
      PASSED=$((PASSED + 1))
    else
      MATCH="MISMATCH"
      MISMATCHED=$((MISMATCHED + 1))
    fi

    printf '[%s] %s (%s): expected=%s actual=%s proto=%s cipher=%s staple=%s hiddenapi=%s\n' \
      "$MATCH" "$CASE" "$TYPE" "$EXPECTED" "$ACTUAL" "$PROTO" "$CIPHER" "$STAPLE" "$HIDDENAPI"

    printf '| `%s` | `%s` | `%s` | `%s` | **%s** | `%s` | `%s` | `%s` | `%s` | %s | %s |\n' \
      "$(escape_md "$CASE")" \
      "$(escape_md "$TYPE")" \
      "$(escape_md "$EXPECTED")" \
      "$(escape_md "$ACTUAL")" \
      "$MATCH" \
      "$(escape_md "$PROTO")" \
      "$(escape_md "$CIPHER")" \
      "$(escape_md "staple=$STAPLE")" \
      "$(escape_md "$HIDDENAPI")" \
      "$(escape_md "$DETAIL")" \
      "$(escape_md "$NOTES")" >> "$TMP_ROWS"
  done
done 3< "$EXPECTED_FILE"

stop_crl_server

{
  echo "# TLS Lab CRL Revocation Matrix Report"
  echo ""
  echo "- **Generated (UTC)**: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
  echo "- **Expected Table**: \`$EXPECTED_FILE\`"
  echo "- **Device Serial**: \`${SERIAL:-<default adb device>}\`"
  echo "- **TLS Port**: \`${PORT:-9443}\`, **CRL HTTP Port**: \`$CRL_PORT\`"
  echo "- **Extra Intent Flags**: \`${EXTRA_EXTRAS:-<none>}\`"
  echo "- **Summary**: **$PASSED / $TOTAL matched** ($MISMATCHED mismatched)"
  echo ""
  echo "| Case | Type | Expected | Actual | Match | Protocol | Cipher | Staple | HiddenAPI | Detail | Notes |"
  echo "|---|---|---|---|---|---|---|---|---|---|---|"
  cat "$TMP_ROWS"
} > "$REPORT_FILE"

echo ""
echo "CRL matrix complete: $PASSED/$TOTAL matched ($MISMATCHED mismatched)."
echo "Report written to: $REPORT_FILE"

if [ "$MISMATCHED" -gt 0 ]; then
  exit 1
fi
