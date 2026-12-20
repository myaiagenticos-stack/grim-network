#!/usr/bin/env bash
# GRIM Network — one-command live proof for Mirza's Zorin machine.
# Runs the real-Nmap checks the VM could not: real nmap present, real CLI
# scan of localhost, and a real MCP stdio nmap_scan call. Writes a report
# file you can send back. Scans 127.0.0.1 only. No sudo needed (-sT).
set -u

REPORT="${1:-grimnet-live-proof.txt}"
PASS=0; FAIL=0
: > "$REPORT"

log()  { printf '%s\n' "$*" | tee -a "$REPORT"; }
ok()   { PASS=$((PASS+1)); log "PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); log "FAIL  $1"; }
note() { log "      $1"; }

log "GRIM Network live proof — $(date '+%Y-%m-%d %H:%M %Z') — $(uname -srm)"

# 1) Find the grimnet binary
BIN=""
for c in "${GRIMNET_BIN:-}" "$(command -v grimnet 2>/dev/null || true)" \
         "$HOME/.local/bin/grimnet" "./target/release/grimnet" "./grimnet"; do
  if [ -n "$c" ] && [ -x "$c" ]; then BIN="$c"; break; fi
done
if [ -n "$BIN" ]; then ok "grimnet binary found: $BIN"; else
  bad "grimnet binary not found (run ./scripts/install.sh first, or set GRIMNET_BIN=/path/to/grimnet)"
fi

# 2) Real Nmap installed?
if command -v nmap >/dev/null 2>&1; then
  ok "nmap installed: $(nmap --version 2>/dev/null | head -n1)"
else
  bad "nmap NOT installed — run: sudo apt install nmap"
fi

if [ -n "$BIN" ]; then
  # 3) Built-in self-test
  OUT="$("$BIN" self-test 2>&1)"; RC=$?
  if [ $RC -eq 0 ] && printf '%s' "$OUT" | grep -q "SELF-TEST PASS"; then
    ok "grimnet self-test"
  else bad "grimnet self-test (exit $RC)"; note "$(printf '%s' "$OUT" | tail -n 3)"; fi

  # 4) Ecosystem sees real Nmap + NSE scripts
  OUT="$("$BIN" ecosystem --json 2>&1)"
  if printf '%s' "$OUT" | grep -Eq '"installed"[[:space:]]*:[[:space:]]*true'; then
    ok "ecosystem reports nmap installed"
    SC="$(printf '%s' "$OUT" | grep -Eo '"script_count"[[:space:]]*:[[:space:]]*[0-9]+' | grep -Eo '[0-9]+$' | head -n1)"
    [ -n "${SC:-}" ] && note "NSE scripts visible: $SC"
  else bad "ecosystem does not report nmap installed"; fi

  # 5) REAL CLI scan of localhost through installed Nmap (unprivileged)
  OUT="$(timeout 180 "$BIN" nmap 127.0.0.1 --json -- -sT -sV -p 22,80,443 --script default -T4 2>&1)"; RC=$?
  if [ $RC -eq 0 ] && printf '%s' "$OUT" | grep -q "127.0.0.1"; then
    ok "real CLI nmap scan of 127.0.0.1 (-sT -sV --script default)"
  else bad "real CLI nmap scan (exit $RC)"; note "$(printf '%s' "$OUT" | tail -n 3)"; fi

  # 6) REAL MCP stdio: discover + tools/list + nmap_scan tool call
  REQ='{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nmap_scan","arguments":{"targets":["127.0.0.1"],"args":["-sT","-p","22,80","-T4"]}}}'
  OUT="$(printf '%s\n' "$REQ" | timeout 180 "$BIN" mcp 2>/dev/null)"; RC=$?
  if printf '%s' "$OUT" | grep -q '"nmap_scan"'; then
    ok "MCP stdio tools/list exposes nmap_scan"
  else bad "MCP stdio tools/list (exit $RC)"; fi
  # id:3 response must exist and not be a tool error
  LINE3="$(printf '%s\n' "$OUT" | grep '"id":3' | head -n1)"
  if [ -n "$LINE3" ] && ! printf '%s' "$LINE3" | grep -Eq '"isError"[[:space:]]*:[[:space:]]*true'; then
    ok "MCP nmap_scan call returned a real result"
  else bad "MCP nmap_scan call failed or errored"; note "$(printf '%s' "$LINE3" | cut -c1-200)"; fi
fi

log "----------------------------------------"
log "RESULT: $PASS passed, $FAIL failed"
if [ $FAIL -eq 0 ]; then log "LIVE PROOF PASS ✅ — send $REPORT back"; else log "LIVE PROOF INCOMPLETE ⚠️ — send $REPORT back, fixes follow from it"; fi
[ $FAIL -eq 0 ]
