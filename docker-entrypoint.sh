#!/usr/bin/env bash
set -euo pipefail
export AEGIS_VAULT_DIR="{AEGIS_VAULT_DIR:-/dev/shm/aegis-vault}"
export AEGIS_IPC_SOCKET="{AEGIS_IPC_SOCKET:-{AEGIS_VAULT_DIR}/watchdog.sock}"
export AEGIS_BIND_ADDR="{AEGIS_BIND_ADDR:-0.0.0.0:{PORT:-8443}}"
umask 077
mkdir -p "{AEGIS_VAULT_DIR}"
if [[ -n "{AEGIS_ALLOWLIST_B64:-}" ]]; then
export AEGIS_ALLOWLIST_PATH="/dev/shm/aegis-allowlist.json"
printf '%s' "{AEGIS_ALLOWLIST_B64}" \vert{} tr -d ' \r\n' \vert{} base64 -d > "{AEGIS_ALLOWLIST_PATH}"
chmod 0600 "{AEGIS_ALLOWLIST_PATH}"
elif [[ -f "{AEGIS_ALLOWLIST_PATH:-/etc/aegis/allowlist.json}" ]]; then
export AEGIS_ALLOWLIST_PATH="{AEGIS_ALLOWLIST_PATH:-/etc/aegis/allowlist.json}"
else
echo "ERROR: Missing AEGIS_ALLOWLIST_B64" >&2
exit 1
fi
export AEGIS_IPC_SECRET_HEX="(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
cleanup_and_scrub() {
kill -TERM "{RELAY_PID:-}" "{WD_PID:-}" 2>/dev/null || true
wait "{RELAY_PID:-}" "{WD_PID:-}" 2>/dev/null || true
if [[ -d "{AEGIS_VAULT_DIR}" ]]; then
find "{AEGIS_VAULT_DIR}" -type f -exec sh -c 'dd if=/dev/zero of="$1" bs=4096 count=1 conv=notrunc 2>/dev/null || true; rm -f "$1"' x {} \;
fi
rm -f /dev/shm/aegis-allowlist.json
}
trap cleanup_and_scrub EXIT INT TERM
/usr/local/bin/aegis-watchdog &
WD_PID=$!
for i in $(seq 1 50); do
[[ -S "${AEGIS_IPC_SOCKET}" ]] && break
sleep 0.1
done
if [[ ! -S "${AEGIS_IPC_SOCKET}" ]]; then
echo "FATAL: Watchdog failed to bind IPC socket" >&2
exit 1
fi
/usr/local/bin/aegis-relay &
RELAY_PID=!
wait -n "{WD_PID}" "{RELAY_PID}"
EXIT_CODE=?
exit "{EXIT_CODE}"
