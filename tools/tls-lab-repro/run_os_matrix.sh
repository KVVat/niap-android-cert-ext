#!/bin/bash
# Runs the OS-level <security-profile name="android-strict-cert"/> verification
# matrix against a patched Android device using strict-browser-app (NO cert-lib)
# and cert-manager-system's CrlFetcherService.
#
# Prerequisites on the target device (after flashing the patched OS build):
#   1. cert-manager-system installed as a privileged system app:
#        adb root && adb disable-verity && adb reboot
#        adb root && adb remount
#        adb shell mkdir -p /system/priv-app/CertManagerSystem
#        adb push cert-manager-system/build/outputs/apk/debug/cert-manager-system-debug.apk \
#          /system/priv-app/CertManagerSystem/CertManagerSystem.apk
#        adb reboot
#   2. The user has unlocked the device once after the last boot (strict-browser-app
#      is not direct-boot aware); the script stops with an error otherwise.
#   3. Device connected over USB (adb devices shows it)
#
# Usage:
#   SERIAL=33171FDJH000F7 tools/tls-lab-repro/run_os_matrix.sh
#   # (or omit SERIAL if only one adb device is connected)
#
# Environment variables:
#   ADB           Path to adb (default: adb)
#   SERIAL        Optional adb device serial
#   PORT          Localhost TLS s_server port (default: 9443)
#   CRL_PORT      Localhost HTTP CRL server port (default: 9470)
#   EXPECTED_FILE Matrix TSV (default: <script_dir>/expected_os.tsv)
#   OUT           Output directory (default: <script_dir>/out-os)
#   SKIP_INSTALL  Set to 1 to skip rebuilding/installing strict-browser-app
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ADB="${ADB:-adb}"
SERIAL="${SERIAL:-}"
PORT="${PORT:-9443}"
CRL_PORT="${CRL_PORT:-9470}"
OUT="${OUT:-$SCRIPT_DIR/out-os}"
PKI_DIR="${PKI_DIR:-$OUT/pki}"
CRL_PKI="$PKI_DIR/crl"
OS_PKI="$PKI_DIR/os"
LOG_DIR="${LOG_DIR:-$OUT/logs}"
REPORT_FILE="${REPORT_FILE:-$OUT/os_matrix_report.md}"
EXPECTED_FILE="${EXPECTED_FILE:-$SCRIPT_DIR/expected_os.tsv}"
PKG="com.example.niap.strictbrowser"
ACTIVITY=".MainActivity"
WAIT_STEPS="${WAIT_STEPS:-20}"

DEFAULT_OPENSSL="/opt/homebrew/bin/openssl"
if [ -n "${OPENSSL:-}" ]; then
  O="$OPENSSL"
elif [ -x "$DEFAULT_OPENSSL" ]; then
  O="$DEFAULT_OPENSSL"
else
  O="openssl"
fi

ADB_CMD=("$ADB")
if [ -n "$SERIAL" ]; then
  ADB_CMD+=(-s "$SERIAL")
fi

mkdir -p "$OUT" "$LOG_DIR"

# 1. Generate PKI (3-tier CRL PKI + OS-profile negative certs)
if [ ! -f "$CRL_PKI/root.crt" ] || [ ! -f "$OS_PKI/leaf-rsa2048.crt" ]; then
  echo "Generating OS-level test PKI in $PKI_DIR..."
  CRL_PORT="$CRL_PORT" OPENSSL="$O" "$SCRIPT_DIR/gen_os_pki.sh" "$PKI_DIR"
fi

# 2. Embed generated root.crt as @raw/test_ca in strict-browser-app, build, and install
if [ "${SKIP_INSTALL:-0}" != "1" ]; then
  echo "Embedding $CRL_PKI/root.crt into strict-browser-app and installing..."
  cp "$CRL_PKI/root.crt" "$REPO_ROOT/strict-browser-app/src/main/res/raw/test_ca.pem"
  (cd "$REPO_ROOT" && ./gradlew --console=plain -PskipTestbedCopy=true :strict-browser-app:assembleDebug)
  "${ADB_CMD[@]}" install -r "$REPO_ROOT/strict-browser-app/build/outputs/apk/debug/strict-browser-app-debug.apk"
fi

# 3. Ensure adb reverse for TLS server and CRL HTTP server
"${ADB_CMD[@]}" reverse "tcp:$PORT" "tcp:$PORT"
"${ADB_CMD[@]}" reverse "tcp:$CRL_PORT" "tcp:$CRL_PORT"

# strict-browser-app is not direct-boot aware: until the user unlocks the device
# once after boot, its activity is not resolvable and "am start" fails.
USER_STATE="$("${ADB_CMD[@]}" shell am get-started-user-state 0 2>/dev/null | tr -d '\r' || true)"
if [ "$USER_STATE" != "RUNNING_UNLOCKED" ]; then
  echo "ERROR: user 0 is '${USER_STATE:-unknown}'. Unlock the device once after boot, then re-run." >&2
  exit 2
fi

SERVE_DIR="$(mktemp -d)"
TMP_ROWS="$(mktemp)"
HTTP_PID=""
SRV_PID=""

stop_crl_server() {
  if [ -n "$HTTP_PID" ]; then
    kill "$HTTP_PID" 2>/dev/null || true
    wait "$HTTP_PID" 2>/dev/null || true
    HTTP_PID=""
  fi
}

stop_tls_server() {
  if [ -n "$SRV_PID" ]; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
    SRV_PID=""
  fi
}

cleanup() {
  stop_tls_server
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
  python3 -m http.server "$CRL_PORT" --bind 127.0.0.1 --directory "$SERVE_DIR" >"$LOG_DIR/crl_http.log" 2>&1 &
  HTTP_PID=$!
  sleep 0.3
}

expand_vars() {
  local s="$1"
  s="${s//\{\{CRL_PKI\}\}/$CRL_PKI}"
  s="${s//\{\{OS_PKI\}\}/$OS_PKI}"
  printf '%s' "$s"
}

TOTAL=0
PASSED=0
MISMATCHED=0
LINE_NO=0

while IFS=$'\t' read -r CASE HOST CERT_T KEY_T CHAIN_T ROOT_CRL INTER_CRL ARGS_T EXPECTED NOTES <&3; do
  LINE_NO=$((LINE_NO + 1))
  [ "$LINE_NO" -eq 1 ] && continue
  [ -z "${CASE:-}" ] && continue
  case "$CASE" in \#*) continue ;; esac

  TOTAL=$((TOTAL + 1))
  CERT="$(expand_vars "$CERT_T")"
  KEY="$(expand_vars "$KEY_T")"
  CHAIN="$(expand_vars "$CHAIN_T")"
  ARGS_EXP="$(expand_vars "${ARGS_T:-}")"

  if [ "$ROOT_CRL" = "OFF" ] || [ "$INTER_CRL" = "OFF" ]; then
    stop_crl_server
  else
    start_crl_server "$ROOT_CRL" "$INTER_CRL"
  fi

  stop_tls_server
  S_ARGS=(-accept "127.0.0.1:$PORT" -cert "$CERT" -key "$KEY" -cert_chain "$CHAIN" -www)
  if [ -n "$ARGS_EXP" ] && [ "$ARGS_EXP" != "-" ]; then
    eval "EXTRA_S=($ARGS_EXP)"
    S_ARGS+=("${EXTRA_S[@]}")
  fi
  "$O" s_server "${S_ARGS[@]}" >"$LOG_DIR/$CASE.server.log" 2>&1 &
  SRV_PID=$!
  sleep 0.4

  "${ADB_CMD[@]}" shell am force-stop "$PKG" >/dev/null 2>&1 || true
  "${ADB_CMD[@]}" logcat -c
  URL="https://${HOST}:${PORT}/"
  START_OUT="$("${ADB_CMD[@]}" shell am start -W -n "$PKG/$ACTIVITY" -e openurl "$URL" 2>&1 || true)"
  if echo "$START_OUT" | grep -q "^Error"; then
    echo "WARN: am start reported an error for $CASE: $(echo "$START_OUT" | grep -m1 '^Error')" >&2
  fi

  RESULT_LINE=""
  for _ in $(seq 1 "$WAIT_STEPS"); do
    RESULT_LINE="$("${ADB_CMD[@]}" logcat -d -s StrictBrowser:I 2>/dev/null | grep -E "RESULT=(SUCCESS|FAIL)" | tail -n 1 || true)"
    if [ -n "$RESULT_LINE" ]; then
      break
    fi
    sleep 0.5
  done
  stop_tls_server

  if echo "$RESULT_LINE" | grep -q "RESULT=SUCCESS"; then
    ACTUAL="200"
  elif echo "$RESULT_LINE" | grep -q "RESULT=FAIL"; then
    ACTUAL="FAIL"
  else
    ACTUAL="TIMEOUT"
  fi

  if [ "$ACTUAL" = "$EXPECTED" ]; then
    VERDICT="PASS"
    PASSED=$((PASSED + 1))
  else
    VERDICT="MISMATCH"
    MISMATCHED=$((MISMATCHED + 1))
  fi

  DETAIL="${RESULT_LINE#*StrictBrowser: }"
  DETAIL="${DETAIL//|/\\|}"
  printf '[%s] %-28s expected=%-4s actual=%-7s %s\n' "$VERDICT" "$CASE" "$EXPECTED" "$ACTUAL" "$DETAIL"
  printf '| `%s` | `%s` | `%s` | `%s` | **%s** | %s |\n' "$CASE" "$HOST" "$EXPECTED" "$ACTUAL" "$VERDICT" "$DETAIL" >> "$TMP_ROWS"
done 3< "$EXPECTED_FILE"

{
  echo "# OS-Level \`android-strict-cert\` Verification Matrix"
  echo ""
  echo "- Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "- Result: **$PASSED / $TOTAL** passed ($MISMATCHED mismatched)"
  echo ""
  echo "| Case | Host | Expected | Actual | Verdict | Detail |"
  echo "|---|---|---|---|---|---|"
  cat "$TMP_ROWS"
} > "$REPORT_FILE"

echo ""
echo "Report written to: $REPORT_FILE"
echo "Summary: $PASSED/$TOTAL passed ($MISMATCHED mismatched)"
[ "$MISMATCHED" -eq 0 ]
