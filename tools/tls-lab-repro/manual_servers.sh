#!/bin/bash
# Manages a persistent set of 13 local OpenSSL s_server instances (one per NIAP
# TLS/OCSP/mTLS scenario) for hands-on manual testing through validator-test-app.
#
# Compatible with bash 3.2 (macOS default) and Linux.
#
# Usage:
#   manual_servers.sh start|stop|status
#   manual_servers.sh crl-start <case>|crl-stop|crl-status|crl-list
#
# Environment variables:
#   SERIAL             Android device serial (default: single connected adb device;
#                      errors if 0 or >1 devices unless NO_ADB=1)
#   ADB                Path to adb binary (default: adb)
#   OPENSSL            Path to OpenSSL binary (default: /opt/homebrew/bin/openssl
#                      if executable, else openssl)
#   PKI_DIR            PKI directory (default: <script_dir>/out/pki)
#   REGEN_PKI          Set to 1 to force regenerating PKI (default: 0)
#   KEEP_DEVICE_FILES  Set to 1 to keep pushed CA/PKCS#12 on device on stop (default: 0)
#   BASE_PORT          Starting TCP port for scenarios +0..+12 (default: 9443)
#   CRL_TLS_PORT       TLS port for manual CRL scenario (default: 9460; coexists with 9443..9455)
#   CRL_HTTP_PORT      HTTP CRL server port for manual CRL scenario (default: 9470)
#   NO_ADB             Set to 1 to skip adb reverse/push/keep-alive/cleanup (default: 0)
#   MANUAL_DIR         State/logs directory (default: <script_dir>/out/manual)
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DEFAULT_OPENSSL="/opt/homebrew/bin/openssl"
if [ -n "${OPENSSL:-}" ]; then
  O="$OPENSSL"
elif [ -x "$DEFAULT_OPENSSL" ]; then
  O="$DEFAULT_OPENSSL"
else
  O="openssl"
fi

ADB="${ADB:-adb}"
SERIAL="${SERIAL:-}"
PKI_DIR="${PKI_DIR:-$SCRIPT_DIR/out/pki}"
REGEN_PKI="${REGEN_PKI:-0}"
KEEP_DEVICE_FILES="${KEEP_DEVICE_FILES:-0}"
BASE_PORT="${BASE_PORT:-9443}"
CRL_TLS_PORT="${CRL_TLS_PORT:-9460}"
CRL_HTTP_PORT="${CRL_HTTP_PORT:-9470}"
CRL_EXPECTED_FILE="${CRL_EXPECTED_FILE:-$SCRIPT_DIR/expected_crl.tsv}"
NO_ADB="${NO_ADB:-0}"
MANUAL_DIR="${MANUAL_DIR:-$SCRIPT_DIR/out/manual}"
LOG_DIR="$MANUAL_DIR/logs"
PIDS_FILE="$MANUAL_DIR/pids"
KEEPALIVE_PID_FILE="$MANUAL_DIR/keepalive.pid"
KEEPALIVE_LOG="$LOG_DIR/keepalive.log"
CRL_MANUAL_DIR="$MANUAL_DIR/crl"
CRL_SERVE_DIR="$CRL_MANUAL_DIR/serve"
CRL_STATE_FILE="$CRL_MANUAL_DIR/state"

DEVICE_CA_PATH="/sdcard/Download/niap-lab-ca.der"
DEVICE_P12_PATH="/sdcard/Download/niap-lab-client.p12"
DEVICE_CRL_CA_PATH="/sdcard/Download/niap-lab-crl-ca.der"

SCENARIO_OFFSETS=(0 1 2 3 4 5 6 7 8 9 10 11 12)
SCENARIO_LABELS=(
  "good-staple"
  "revoked-staple"
  "no-staple"
  "sha256-staple"
  "unauthorized-responder"
  "client-cert-required"
  "tls13-chacha20-only"
  "tls12-chacha20-only"
  "tls12-aes256-gcm"
  "tls12-aes128-gcm"
  "tls13-aes256-gcm"
  "tls12-no-ems"
  "corrupt-staple"
)
SCENARIO_EXPECTED=(
  "200 (good SHA-384 staple; repeat=2 -> resumed=true)"
  "FAIL (OCSP revoked)"
  "FAIL (missing OCSP staple)"
  "FAIL (SHA-256-signed OCSP response)"
  "FAIL (unauthorized OCSP responder)"
  "FAIL without cert / 200 with niap-lab-client.p12"
  "FAIL (TLS 1.3 ChaCha20 not allowed)"
  "FAIL (TLS 1.2 ChaCha20 not allowed)"
  "200 (TLS 1.2 AES-256-GCM)"
  "200 (TLS 1.2 AES-128-GCM)"
  "200 on API 37+ (TLS 1.3 AES-256-GCM) / FAIL on API <=36"
  "FAIL (no Extended Master Secret)"
  "FAIL (corrupt OCSP staple)"
)

usage() {
  echo "Usage: $0 start|stop|status" >&2
  echo "       $0 crl-start <case>|crl-stop|crl-status|crl-list" >&2
  exit 2
}

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  usage
fi

resolve_serial() {
  if [ "$NO_ADB" = "1" ]; then
    return 0
  fi
  if [ -n "$SERIAL" ]; then
    return 0
  fi
  local devices count
  devices="$("$ADB" devices | awk 'NR>1 && $2=="device" {print $1}')"
  if [ -z "$devices" ]; then
    echo "ERROR: No connected adb device found. Connect a device, set SERIAL, or use NO_ADB=1." >&2
    exit 1
  fi
  count="$(printf '%s\n' "$devices" | wc -l | tr -d ' ')"
  if [ "$count" -gt 1 ]; then
    echo "ERROR: Multiple adb devices connected ($count). Set SERIAL=<serial>." >&2
    printf '%s\n' "$devices" >&2
    exit 1
  fi
  SERIAL="$devices"
}

port_is_busy() {
  local port="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1
    return $?
  elif command -v ss >/dev/null 2>&1; then
    ss -ltn "sport = :$port" 2>/dev/null | tail -n +2 | grep -q .
    return $?
  else
    python3 -c 'import socket,sys; s=socket.socket(); r=s.connect_ex(("127.0.0.1",int(sys.argv[1]))); s.close(); sys.exit(0 if r==0 else 1)' "$port"
    return $?
  fi
}

kill_pid_tree() {
  local pid="$1"
  if [ -z "$pid" ]; then
    return 0
  fi
  if command -v pkill >/dev/null 2>&1; then
    pkill -P "$pid" 2>/dev/null || true
  fi
  kill "$pid" 2>/dev/null || true
}

start_one_server() {
  local port="$1"
  local label="$2"
  shift 2
  local log_file="$LOG_DIR/$port-$label.log"
  local pid

  if command -v stdbuf >/dev/null 2>&1; then
    nohup stdbuf -oL "$O" s_server -accept "$port" \
      -cert "$PKI_DIR/server.crt" -key "$PKI_DIR/server.key" -www "$@" \
      >"$log_file" 2>&1 </dev/null &
    pid=$!
  elif [ "$(uname -s)" = "Darwin" ] && command -v script >/dev/null 2>&1; then
    nohup script -q /dev/null "$O" s_server -accept "$port" \
      -cert "$PKI_DIR/server.crt" -key "$PKI_DIR/server.key" -www "$@" \
      >"$log_file" 2>&1 </dev/null &
    pid=$!
  else
    nohup "$O" s_server -accept "$port" \
      -cert "$PKI_DIR/server.crt" -key "$PKI_DIR/server.key" -www "$@" \
      >"$log_file" 2>&1 </dev/null &
    pid=$!
  fi

  echo "$pid $port $label" >> "$PIDS_FILE"
}

print_port_table() {
  echo ""
  printf '%-6s  %-24s  %s\n' "PORT" "SCENARIO" "EXPECTED RESULT"
  printf '%-6s  %-24s  %s\n' "------" "------------------------" "-------------------------------------------------------"
  local idx port
  for idx in "${SCENARIO_OFFSETS[@]}"; do
    port=$((BASE_PORT + idx))
    printf '%-6s  %-24s  %s\n' "$port" "${SCENARIO_LABELS[$idx]}" "${SCENARIO_EXPECTED[$idx]}"
  done
  echo ""
  echo "Logs:  $LOG_DIR/<port>-<label>.log"
  echo "PKI:   $PKI_DIR"
  if [ "$NO_ADB" != "1" ]; then
    echo "CA:    $DEVICE_CA_PATH (device $SERIAL)"
    echo "P12:   $DEVICE_P12_PATH (password: changeit)"
  fi
}

cmd_start() {
  if ! command -v "$O" >/dev/null 2>&1; then
    echo "ERROR: OpenSSL binary not found: $O" >&2
    exit 1
  fi

  resolve_serial

  # Fail early if any target port is already listening.
  local idx port busy_ports=""
  for idx in "${SCENARIO_OFFSETS[@]}"; do
    port=$((BASE_PORT + idx))
    if port_is_busy "$port"; then
      busy_ports="$busy_ports $port"
    fi
  done
  if [ -n "$busy_ports" ]; then
    echo "ERROR: Refusing to start; port(s) already in use:$busy_ports" >&2
    echo "Run '$0 stop' or choose a different BASE_PORT." >&2
    exit 1
  fi

  # Generate PKI only if missing or REGEN_PKI=1.
  local need_pki=0
  if [ "$REGEN_PKI" = "1" ]; then
    need_pki=1
  elif [ ! -f "$PKI_DIR/server.crt" ] || [ ! -f "$PKI_DIR/server.key" ] || \
       [ ! -f "$PKI_DIR/ca.der" ] || [ ! -f "$PKI_DIR/client.p12" ] || \
       [ ! -f "$PKI_DIR/good.der" ] || [ ! -f "$PKI_DIR/revoked.der" ] || \
       [ ! -f "$PKI_DIR/good-sha256.der" ] || [ ! -f "$PKI_DIR/badsigner.der" ] || \
       [ ! -f "$PKI_DIR/corrupt.der" ] || [ ! -f "$PKI_DIR/client-ca.crt" ]; then
    need_pki=1
  fi

  if [ "$need_pki" -eq 1 ]; then
    if [ "$REGEN_PKI" = "1" ]; then
      echo "WARNING: REGEN_PKI=1 set — regenerating PKI in $PKI_DIR."
      echo "WARNING: You MUST re-import niap-lab-ca.der (and niap-lab-client.p12) in validator-test-app."
    else
      echo "Generating PKI in $PKI_DIR..."
    fi
    OPENSSL="$O" "$SCRIPT_DIR/gen_pki.sh" "$PKI_DIR" >/dev/null
  fi

  mkdir -p "$LOG_DIR"
  : > "$PIDS_FILE"

  start_one_server $((BASE_PORT + 0))  "good-staple"            -status_file "$PKI_DIR/good.der" -trace
  start_one_server $((BASE_PORT + 1))  "revoked-staple"         -status_file "$PKI_DIR/revoked.der"
  start_one_server $((BASE_PORT + 2))  "no-staple"
  start_one_server $((BASE_PORT + 3))  "sha256-staple"          -status_file "$PKI_DIR/good-sha256.der"
  start_one_server $((BASE_PORT + 4))  "unauthorized-responder" -status_file "$PKI_DIR/badsigner.der"
  start_one_server $((BASE_PORT + 5))  "client-cert-required"   -status_file "$PKI_DIR/good.der" -Verify 1 -CAfile "$PKI_DIR/client-ca.crt"
  start_one_server $((BASE_PORT + 6))  "tls13-chacha20-only"    -status_file "$PKI_DIR/good.der" -tls1_3 -ciphersuites TLS_CHACHA20_POLY1305_SHA256
  start_one_server $((BASE_PORT + 7))  "tls12-chacha20-only"    -status_file "$PKI_DIR/good.der" -no_tls1_3 -cipher ECDHE-ECDSA-CHACHA20-POLY1305
  start_one_server $((BASE_PORT + 8))  "tls12-aes256-gcm"       -status_file "$PKI_DIR/good.der" -no_tls1_3 -cipher ECDHE-ECDSA-AES256-GCM-SHA384
  start_one_server $((BASE_PORT + 9))  "tls12-aes128-gcm"       -status_file "$PKI_DIR/good.der" -no_tls1_3 -cipher ECDHE-ECDSA-AES128-GCM-SHA256
  start_one_server $((BASE_PORT + 10)) "tls13-aes256-gcm"       -status_file "$PKI_DIR/good.der" -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384
  start_one_server $((BASE_PORT + 11)) "tls12-no-ems"           -status_file "$PKI_DIR/good.der" -no_tls1_3 -no_ems
  start_one_server $((BASE_PORT + 12)) "corrupt-staple"         -status_file "$PKI_DIR/corrupt.der"

  # Verify all servers stayed up.
  sleep 0.5
  local failed=0 pid label
  while read -r pid port label; do
    [ -z "${pid:-}" ] && continue
    if ! kill -0 "$pid" 2>/dev/null; then
      echo "ERROR: Server $label on port $port exited early. Log:" >&2
      cat "$LOG_DIR/$port-$label.log" >&2 || true
      failed=1
    fi
  done < "$PIDS_FILE"
  if [ "$failed" -ne 0 ]; then
    cmd_stop >/dev/null 2>&1 || true
    exit 1
  fi

  if [ "$NO_ADB" != "1" ]; then
    while read -r pid port label; do
      [ -z "${port:-}" ] && continue
      "$ADB" -s "$SERIAL" reverse "tcp:$port" "tcp:$port" >/dev/null
    done < "$PIDS_FILE"

    "$ADB" -s "$SERIAL" push "$PKI_DIR/ca.der" "$DEVICE_CA_PATH" >/dev/null
    "$ADB" -s "$SERIAL" push "$PKI_DIR/client.p12" "$DEVICE_P12_PATH" >/dev/null

    # Start detached keep-alive loop to re-apply missing adb reverses every 5s.
    nohup bash -c '
      adb_bin="$1"
      serial="$2"
      pids_file="$3"
      while [ -s "$pids_file" ]; do
        cur="$("$adb_bin" -s "$serial" reverse --list 2>/dev/null || true)"
        ports="$(awk "{print \$2}" "$pids_file")"
        for p in $ports; do
          if ! printf "%s\n" "$cur" | grep -q "tcp:$p tcp:$p"; then
            "$adb_bin" -s "$serial" reverse "tcp:$p" "tcp:$p" >/dev/null 2>&1 && \
              echo "$(date +%T) re-added reverse tcp:$p"
          fi
        done
        sleep 5
      done
    ' _ "$ADB" "$SERIAL" "$PIDS_FILE" >"$KEEPALIVE_LOG" 2>&1 </dev/null &
    echo "$!" > "$KEEPALIVE_PID_FILE"
  fi

  echo "Started 13 manual TLS test servers (BASE_PORT=$BASE_PORT)."
  print_port_table
}

cmd_stop() {
  if [ "$NO_ADB" != "1" ] && [ -z "$SERIAL" ]; then
    # Best-effort serial lookup on stop (do not fail if device was unplugged).
    local devices count
    devices="$("$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)"
    count="$(printf '%s\n' "$devices" | awk 'NF{c++} END{print c+0}')"
    if [ "$count" -eq 1 ]; then
      SERIAL="$devices"
    fi
  fi

  if [ -f "$KEEPALIVE_PID_FILE" ]; then
    local kpid
    kpid="$(cat "$KEEPALIVE_PID_FILE" 2>/dev/null || true)"
    kill_pid_tree "$kpid"
    rm -f "$KEEPALIVE_PID_FILE"
  fi

  if [ -f "$PIDS_FILE" ]; then
    local pid port label
    while read -r pid port label; do
      [ -z "${pid:-}" ] && continue
      kill_pid_tree "$pid"
      if [ "$NO_ADB" != "1" ] && [ -n "$SERIAL" ] && [ -n "${port:-}" ]; then
        "$ADB" -s "$SERIAL" reverse --remove "tcp:$port" >/dev/null 2>&1 || true
      fi
    done < "$PIDS_FILE"
    rm -f "$PIDS_FILE"
  fi

  if [ "$NO_ADB" != "1" ] && [ -n "$SERIAL" ] && [ "$KEEP_DEVICE_FILES" != "1" ]; then
    "$ADB" -s "$SERIAL" shell rm -f "$DEVICE_CA_PATH" "$DEVICE_P12_PATH" >/dev/null 2>&1 || true
  fi

  echo "Stopped manual TLS test servers."
}

cmd_status() {
  echo "=== Recorded server PIDs ($PIDS_FILE) ==="
  if [ -f "$PIDS_FILE" ]; then
    local pid port label state
    while read -r pid port label; do
      [ -z "${pid:-}" ] && continue
      if kill -0 "$pid" 2>/dev/null; then
        state="RUNNING"
      else
        state="DEAD"
      fi
      printf '  pid=%-7s port=%-6s state=%-8s label=%s\n' "$pid" "$port" "$state" "$label"
    done < "$PIDS_FILE"
  else
    echo "  (none)"
  fi

  echo "=== Keep-alive loop ==="
  if [ -f "$KEEPALIVE_PID_FILE" ]; then
    local kpid
    kpid="$(cat "$KEEPALIVE_PID_FILE" 2>/dev/null || true)"
    if [ -n "$kpid" ] && kill -0 "$kpid" 2>/dev/null; then
      echo "  pid=$kpid state=RUNNING"
    else
      echo "  pid=${kpid:-none} state=DEAD"
    fi
  else
    echo "  (not running)"
  fi

  echo "=== Listening ports ($BASE_PORT..$((BASE_PORT + 12))) ==="
  local idx port
  for idx in "${SCENARIO_OFFSETS[@]}"; do
    port=$((BASE_PORT + idx))
    if port_is_busy "$port"; then
      printf '  %s (%s): LISTENING\n' "$port" "${SCENARIO_LABELS[$idx]}"
    else
      printf '  %s (%s): closed\n' "$port" "${SCENARIO_LABELS[$idx]}"
    fi
  done

  if [ "$NO_ADB" != "1" ]; then
    resolve_serial
    echo "=== adb reverse --list (device $SERIAL) ==="
    "$ADB" -s "$SERIAL" reverse --list || true
  fi
}

# -----------------------------------------------------------------------------
# Manual CRL scenario mode (coexists with 9443..9455 using CRL_TLS_PORT=9460)
# -----------------------------------------------------------------------------

cmd_crl_list() {
  if [ ! -f "$CRL_EXPECTED_FILE" ]; then
    echo "ERROR: CRL scenario table not found: $CRL_EXPECTED_FILE" >&2
    exit 1
  fi
  printf '%-28s  %-12s  %-8s  %s\n' "CASE" "CRL_DOMAINS" "EXPECTED" "NOTES"
  printf '%-28s  %-12s  %-8s  %s\n' "----------------------------" "------------" "--------" "-----------------------------------------------------"
  local line_no=0 c_name c_prof c_rcrl c_icrl c_dom c_args c_exp c_notes
  while IFS=$'\t' read -r c_name c_prof c_rcrl c_icrl c_dom c_args c_exp c_notes; do
    line_no=$((line_no + 1))
    [ "$line_no" -eq 1 ] && continue
    [ -z "${c_name:-}" ] && continue
    case "$c_name" in \#*) continue ;; esac
    printf '%-28s  %-12s  %-8s  %s\n' "$c_name" "$c_dom" "$c_exp" "$c_notes"
  done < "$CRL_EXPECTED_FILE"
}

cmd_crl_stop() {
  if [ "$NO_ADB" != "1" ] && [ -z "$SERIAL" ]; then
    local devices count
    devices="$("$ADB" devices 2>/dev/null | awk 'NR>1 && $2=="device" {print $1}' || true)"
    count="$(printf '%s\n' "$devices" | awk 'NF{c++} END{print c+0}')"
    if [ "$count" -eq 1 ]; then
      SERIAL="$devices"
    fi
  fi

  local s_tls_port="$CRL_TLS_PORT"
  local s_http_port="$CRL_HTTP_PORT"
  if [ -f "$CRL_STATE_FILE" ]; then
    local key val
    while IFS='=' read -r key val; do
      case "$key" in
        TLS_PID)   kill_pid_tree "$val" ;;
        HTTP_PID)  kill_pid_tree "$val" ;;
        TLS_PORT)  [ -n "$val" ] && s_tls_port="$val" ;;
        HTTP_PORT) [ -n "$val" ] && s_http_port="$val" ;;
      esac
    done < "$CRL_STATE_FILE"
    rm -f "$CRL_STATE_FILE"
  fi
  rm -rf "$CRL_SERVE_DIR"

  if [ "$NO_ADB" != "1" ] && [ -n "$SERIAL" ]; then
    "$ADB" -s "$SERIAL" reverse --remove "tcp:$s_tls_port" >/dev/null 2>&1 || true
    "$ADB" -s "$SERIAL" reverse --remove "tcp:$s_http_port" >/dev/null 2>&1 || true
    if [ "$KEEP_DEVICE_FILES" != "1" ]; then
      "$ADB" -s "$SERIAL" shell rm -f "$DEVICE_CRL_CA_PATH" >/dev/null 2>&1 || true
    fi
  fi

  echo "Stopped manual CRL test servers (ports $s_tls_port / $s_http_port)."
}

cmd_crl_start() {
  local target_case="${1:-}"
  if [ -z "$target_case" ]; then
    echo "ERROR: crl-start requires a <case> name. Available cases:" >&2
    cmd_crl_list >&2
    exit 2
  fi
  if [ ! -f "$CRL_EXPECTED_FILE" ]; then
    echo "ERROR: CRL scenario table not found: $CRL_EXPECTED_FILE" >&2
    exit 1
  fi
  if ! command -v "$O" >/dev/null 2>&1; then
    echo "ERROR: OpenSSL binary not found: $O" >&2
    exit 1
  fi

  # Look up scenario in expected_crl.tsv.
  local found=0 line_no=0
  local c_name c_prof c_rcrl c_icrl c_dom c_args c_exp c_notes
  local cert_profile="" root_crl="" inter_crl="" crl_domains="" args_tmpl="" expected="" notes=""
  while IFS=$'\t' read -r c_name c_prof c_rcrl c_icrl c_dom c_args c_exp c_notes; do
    line_no=$((line_no + 1))
    [ "$line_no" -eq 1 ] && continue
    [ -z "${c_name:-}" ] && continue
    case "$c_name" in \#*) continue ;; esac
    if [ "$c_name" = "$target_case" ]; then
      found=1
      cert_profile="$c_prof"
      root_crl="$c_rcrl"
      inter_crl="$c_icrl"
      crl_domains="$c_dom"
      args_tmpl="$c_args"
      expected="$c_exp"
      notes="$c_notes"
      break
    fi
  done < "$CRL_EXPECTED_FILE"

  if [ "$found" -ne 1 ]; then
    echo "ERROR: Unknown CRL case '$target_case'. Available cases:" >&2
    cmd_crl_list >&2
    exit 2
  fi

  resolve_serial

  # Stop any previously running manual CRL scenario first.
  if [ -f "$CRL_STATE_FILE" ]; then
    cmd_crl_stop >/dev/null 2>&1 || true
  fi

  if port_is_busy "$CRL_TLS_PORT"; then
    echo "ERROR: CRL_TLS_PORT $CRL_TLS_PORT is already in use." >&2
    exit 1
  fi
  if [ "$root_crl" != "OFF" ] && [ "$inter_crl" != "OFF" ] && port_is_busy "$CRL_HTTP_PORT"; then
    echo "ERROR: CRL_HTTP_PORT $CRL_HTTP_PORT is already in use." >&2
    exit 1
  fi

  local crl_pki="$PKI_DIR/crl"
  if [ "$REGEN_PKI" = "1" ] || [ ! -f "$crl_pki/root.der" ] || [ ! -f "$crl_pki/inter-good.crl" ]; then
    echo "Generating PKI (including 3-tier CRL PKI on port $CRL_HTTP_PORT) in $PKI_DIR..."
    OPENSSL="$O" CRL_PORT="$CRL_HTTP_PORT" "$SCRIPT_DIR/gen_pki.sh" "$PKI_DIR" >/dev/null
  fi

  mkdir -p "$LOG_DIR" "$CRL_MANUAL_DIR" "$CRL_SERVE_DIR"

  local s_cert s_key s_chain
  if [ "$cert_profile" = "nocrl" ]; then
    s_cert="$crl_pki/leaf-nocrl.crt"
    s_key="$crl_pki/leaf-nocrl.key"
    s_chain="$crl_pki/inter-nocrl.crt"
  else
    s_cert="$crl_pki/leaf.crt"
    s_key="$crl_pki/leaf.key"
    s_chain="$crl_pki/inter.crt"
  fi

  local s_args=("-cert_chain" "$s_chain")
  if [ -n "$args_tmpl" ] && [ "$args_tmpl" != "-" ]; then
    local args_expanded="${args_tmpl//\{\{CRL_PKI\}\}/$crl_pki}"
    local extra_s_args=()
    eval "extra_s_args=($args_expanded)"
    s_args=("${s_args[@]}" "${extra_s_args[@]}")
  fi

  local tls_log="$LOG_DIR/crl-$CRL_TLS_PORT-$target_case.log"
  local http_log="$LOG_DIR/crl-$CRL_HTTP_PORT-http.log"
  local tls_pid="" http_pid=""

  if command -v stdbuf >/dev/null 2>&1; then
    nohup stdbuf -oL "$O" s_server -accept "$CRL_TLS_PORT" \
      -cert "$s_cert" -key "$s_key" -www "${s_args[@]}" \
      >"$tls_log" 2>&1 </dev/null &
    tls_pid=$!
  elif [ "$(uname -s)" = "Darwin" ] && command -v script >/dev/null 2>&1; then
    nohup script -q /dev/null "$O" s_server -accept "$CRL_TLS_PORT" \
      -cert "$s_cert" -key "$s_key" -www "${s_args[@]}" \
      >"$tls_log" 2>&1 </dev/null &
    tls_pid=$!
  else
    nohup "$O" s_server -accept "$CRL_TLS_PORT" \
      -cert "$s_cert" -key "$s_key" -www "${s_args[@]}" \
      >"$tls_log" 2>&1 </dev/null &
    tls_pid=$!
  fi

  if [ "$root_crl" != "OFF" ] && [ "$inter_crl" != "OFF" ]; then
    rm -f "$CRL_SERVE_DIR/root.crl" "$CRL_SERVE_DIR/inter.crl"
    cp "$crl_pki/$root_crl" "$CRL_SERVE_DIR/root.crl"
    cp "$crl_pki/$inter_crl" "$CRL_SERVE_DIR/inter.crl"
    nohup python3 -m http.server "$CRL_HTTP_PORT" --bind 127.0.0.1 --directory "$CRL_SERVE_DIR" \
      >"$http_log" 2>&1 </dev/null &
    http_pid=$!
  fi

  sleep 0.5
  if ! kill -0 "$tls_pid" 2>/dev/null; then
    echo "ERROR: CRL TLS server exited early. Log:" >&2
    cat "$tls_log" >&2 || true
    kill_pid_tree "$http_pid"
    exit 1
  fi
  if [ -n "$http_pid" ] && ! kill -0 "$http_pid" 2>/dev/null; then
    echo "ERROR: CRL HTTP server exited early. Log:" >&2
    cat "$http_log" >&2 || true
    kill_pid_tree "$tls_pid"
    exit 1
  fi

  cat > "$CRL_STATE_FILE" <<EOF
CASE=$target_case
TLS_PID=$tls_pid
HTTP_PID=$http_pid
TLS_PORT=$CRL_TLS_PORT
HTTP_PORT=$CRL_HTTP_PORT
CRL_DOMAINS=$crl_domains
EXPECTED=$expected
EOF

  if [ "$NO_ADB" != "1" ]; then
    "$ADB" -s "$SERIAL" reverse "tcp:$CRL_TLS_PORT" "tcp:$CRL_TLS_PORT" >/dev/null
    "$ADB" -s "$SERIAL" reverse "tcp:$CRL_HTTP_PORT" "tcp:$CRL_HTTP_PORT" >/dev/null
    "$ADB" -s "$SERIAL" push "$crl_pki/root.der" "$DEVICE_CRL_CA_PATH" >/dev/null
  fi

  echo "Started manual CRL scenario: $target_case"
  echo "  TLS URL:     https://localhost:$CRL_TLS_PORT/ (pid=$tls_pid, log=$tls_log)"
  if [ -n "$http_pid" ]; then
    echo "  CRL HTTP:    http://localhost:$CRL_HTTP_PORT/ (pid=$http_pid, root=$root_crl, inter=$inter_crl)"
  else
    echo "  CRL HTTP:    (not started — unreachable scenario)"
  fi
  echo "  crl_domains: $crl_domains"
  echo "  Expected:    $expected ($notes)"
  if [ "$NO_ADB" != "1" ]; then
    echo "  CRL Root CA: $DEVICE_CRL_CA_PATH (device $SERIAL)"
  fi
}

cmd_crl_status() {
  echo "=== Manual CRL scenario ($CRL_STATE_FILE) ==="
  if [ ! -f "$CRL_STATE_FILE" ]; then
    echo "  (not running)"
  else
    local key val s_case="" s_tpid="" s_hpid="" s_tport="$CRL_TLS_PORT" s_hport="$CRL_HTTP_PORT" s_dom="" s_exp=""
    while IFS='=' read -r key val; do
      case "$key" in
        CASE)        s_case="$val" ;;
        TLS_PID)     s_tpid="$val" ;;
        HTTP_PID)    s_hpid="$val" ;;
        TLS_PORT)    s_tport="$val" ;;
        HTTP_PORT)   s_hport="$val" ;;
        CRL_DOMAINS) s_dom="$val" ;;
        EXPECTED)    s_exp="$val" ;;
      esac
    done < "$CRL_STATE_FILE"
    local t_state="DEAD" h_state="OFF"
    if [ -n "$s_tpid" ] && kill -0 "$s_tpid" 2>/dev/null; then t_state="RUNNING"; fi
    if [ -n "$s_hpid" ]; then
      if kill -0 "$s_hpid" 2>/dev/null; then h_state="RUNNING"; else h_state="DEAD"; fi
    fi
    echo "  case=$s_case expected=$s_exp crl_domains=$s_dom"
    echo "  TLS  port=$s_tport pid=${s_tpid:-none} state=$t_state"
    echo "  HTTP port=$s_hport pid=${s_hpid:-none} state=$h_state"
  fi

  if [ "$NO_ADB" != "1" ]; then
    resolve_serial
    echo "=== adb reverse --list (device $SERIAL) ==="
    "$ADB" -s "$SERIAL" reverse --list || true
  fi
}

case "$1" in
  start)      [ "$#" -eq 1 ] || usage; cmd_start ;;
  stop)       [ "$#" -eq 1 ] || usage; cmd_stop ;;
  status)     [ "$#" -eq 1 ] || usage; cmd_status ;;
  crl-start)  [ "$#" -eq 2 ] || usage; cmd_crl_start "$2" ;;
  crl-stop)   [ "$#" -eq 1 ] || usage; cmd_crl_stop ;;
  crl-status) [ "$#" -eq 1 ] || usage; cmd_crl_status ;;
  crl-list)   [ "$#" -eq 1 ] || usage; cmd_crl_list ;;
  *)          usage ;;
esac
