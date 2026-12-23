set -euo pipefail
umask 077
mkdir -p /dev/shm/aegis-vault
export AEGIS_VAULT_DIR=/dev/shm/aegis-vault
export AEGIS_IPC_SOCKET=/dev/shm/aegis-vault/watchdog.sock
export AEGIS_ALLOWLIST_PATH=/dev/shm/aegis-allowlist.json
export AEGIS_HARDENING_PROFILE=cloud
printenv AEGIS_ALLOWLIST_B64 | tr -d '[:space:]' | base64 -d > /dev/shm/aegis-allowlist.json
printf 'export AEGIS_BIND_ADDR=0.0.0.0:' > /dev/shm/run.env
(printenv PORT || echo 8443) | tr -d '[:space:]' >> /dev/shm/run.env
echo "" >> /dev/shm/run.env
printf 'export AEGIS_IPC_SECRET_HEX=' >> /dev/shm/run.env
head -c 32 /dev/urandom | od -An -tx1 | tr -d '[:space:]' >> /dev/shm/run.env
echo "" >> /dev/shm/run.env
source /dev/shm/run.env
rm -f /dev/shm/run.env
trap 'rm -rf /dev/shm/aegis-vault /dev/shm/aegis-allowlist.json /dev/shm/run.env' EXIT INT TERM
/usr/local/bin/aegis-watchdog &
for n in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30; do test -S /dev/shm/aegis-vault/watchdog.sock && break || sleep 0.2; done
test -S /dev/shm/aegis-vault/watchdog.sock
/usr/local/bin/aegis-relay &
wait -n
