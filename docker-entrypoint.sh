#!/usr/bin/env bash
==============================================================================
Aegis-PQ — Fail-Closed Container Entrypoint

1. Creates RAM-only vault directory strictly inside /dev/shm (Linux tmpfs)
2. Generates a fresh per-boot 32-byte IPC MAC secret strictly in RAM
3. Decodes public-only allowlist from AEGIS_ALLOWLIST_B64 (or mounted file)
4. Starts Step 2 Watchdog FIRST, then Step 1 Relay
5. If EITHER process exits or crashes, immediately wipes /dev/shm and terminates
==============================================================================
set -euo pipefail
export AEGIS_VAULT_DIR="{AEGIS_VAULT_DIR:-/dev/shm/aegis-vault}"
export AEGIS_IPC_SOCKET="{AEGIS_IPC_SOCKET:-{AEGIS_VAULT_DIR}/watchdog.sock}"
export AEGIS_BIND_ADDR="{AEGIS_BIND_ADDR:-0.0.0.0:${PORT:-8443}}"
umask 077
mkdir -p "${AEGIS_VAULT_DIR}"
Resolve public-only two-user allowlist (NEVER bake private keys into the container!)
if [[ -n "{AEGIS_ALLOWLIST_B64:-}" ]]; then
export AEGIS_ALLOWLIST_PATH="/dev/shm/aegis-allowlist.json"
printf '%s' "{AEGIS_ALLOWLIST_B64}" \vert{} base64 -d > "{AEGIS_ALLOWLIST_PATH}"
chmod 0600 "{AEGIS_ALLOWLIST_PATH}"
elif [[ -f "{AEGIS_ALLOWLIST_PATH:-/etc/aegis/allowlist.json}" ]]; then
export AEGIS_ALLOWLIST_PATH="{AEGIS_ALLOWLIST_PATH:-/etc/aegis/allowlist.json}"
else
echo "[aegis-entrypoint] ERROR: Missing two-user public allowlist!" >&2
echo "  Generate it offline with 'aegis-keygen' and either:" >&2
echo "  - Set env var AEGIS_ALLOWLIST_B64=$(base64 -w0 server/allowlist.json), OR" >&2
echo "  - Mount server/allowlist.json to /etc/aegis/allowlist.json" >&2
exit 1
fi
Generate fresh per-boot 32-byte IPC MAC secret strictly in memory
export AEGIS_IPC_SECRET_HEX="$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cleanup_and_scrub() {
kill -TERM "{RELAY_PID:-}" "{WD_PID:-}" 2>/dev/null || true
wait "{RELAY_PID:-}" "{WD_PID:-}" 2>/dev/null || true
if [[ -d "{AEGIS_VAULT_DIR}" ]]; then
find "{AEGIS_VAULT_DIR}" -type f -exec sh -c 'dd if=/dev/zero of="$1" bs=4096 count=1 conv=notrunc 2>/dev/null || true; rm -f "$1"' _ {} ;
fi
rm -f /dev/shm/aegis-allowlist.json
}
trap cleanup_and_scrub EXIT INT TERM
Step 2: Launch independent Watchdog daemon first
/usr/local/bin/aegis-watchdog &
WD_PID=$!
Wait up to 5 seconds for Watchdog Unix socket to bind in RAM
for _ in (seq 1 50); do
[[ -S "{AEGIS_IPC_SOCKET}" ]] && break
sleep 0.1
done
if [[ ! -S "${AEGIS_IPC_SOCKET}" ]]; then
echo "[aegis-entrypoint] FATAL: Step-2 Watchdog failed to bind IPC socket. Aborting fail-closed." >&2
exit 1
fi
Step 1: Launch WebSocket Relay
/usr/local/bin/aegis-relay &
RELAY_PID=$!
Fail-closed monitor: if EITHER Step 1 or Step 2 dies, tear down the container & scrub RAM
wait -n "{WD_PID}" "{RELAY_PID}"
EXIT_CODE=?
echo "[aegis-entrypoint] Process exited ({EXIT_CODE}) — triggering fail-closed RAM scrub." >&2
exit "${EXIT_CODE}"
