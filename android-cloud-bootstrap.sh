#!/usr/bin/env bash
==============================================================================
Aegis-PQ — One-Command Cloud Key Generator (Run in GitHub Codespaces on Android)

- Zero Termux needed! Runs right inside Chrome on Android via GitHub Codespaces.
- Generates your two-user Post-Quantum keys (Ed25519 + ML-DSA-87).
- Places the two key files in DOWNLOAD_THEN_DELETE/ (ignored by Git!) so you
can easily tap & download them in the Codespaces left sidebar.
- Prints the exact AEGIS_ALLOWLIST_B64 code to paste into Render.com.
==============================================================================
set -euo pipefail
ROOT_DIR="(cd "(dirname "{BASH_SOURCE[0]}")" && pwd)"
cd "{ROOT_DIR}"
echo "========================================================================"
echo "  AEGIS-PQ — Generating Your 2-User Post-Quantum Keys"
echo "========================================================================"
if ! command -v cargo >/dev/null 2>&1; then
echo "[1/3] Installing Rust compiler in cloud container (~30 seconds)..."
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
shellcheck disable=SC1091
source "${HOME}/.cargo/env"
fi
echo "[2/3] Building key generator & verifying security tests..."
cargo test --workspace
cargo build --release --bin aegis-keygen
OUT_DIR="{ROOT_DIR}/DOWNLOAD_THEN_DELETE"
rm -rf "{OUT_DIR}"
mkdir -p "{OUT_DIR}"
chmod 700 "{OUT_DIR}"
echo "[3/3] Creating your two-user Post-Quantum identities..."
./target/release/aegis-keygen --out-dir "${OUT_DIR}"
ALLOWLIST_B64="(base64 -w0 "{OUT_DIR}/server/allowlist.json" 2>/dev/null \vert{}\vert{} base64 "${OUT_DIR}/server/allowlist.json" | tr -d '\n')"
echo ""
echo "========================================================================"
echo "  1) COPY THIS LONG CODE FOR RENDER -> AEGIS_ALLOWLIST_B64"
echo "========================================================================"
echo "{ALLOWLIST_B64}"
echo ""
echo "========================================================================"
echo "  2) YOUR 60-DIGIT SAFETY NUMBER (SAVE THIS)"
echo "========================================================================"
cat "{OUT_DIR}/SAFETY_NUMBER.txt"
echo ""
echo "========================================================================"
echo "  3) DOWNLOAD THESE 2 FILES FROM THE LEFT SIDEBAR (DOWNLOAD_THEN_DELETE/)"
echo "========================================================================"
echo "  -> user_a_offline_bundle.json   (Keep on YOUR phone)"
echo "  -> user_b_offline_bundle.json   (Send privately to YOUR PARTNER'S phone)"
echo ""
echo "  AFTER DOWNLOADING BOTH FILES, RUN THIS CLEANUP COMMAND:"
echo "      rm -rf DOWNLOAD_THEN_DELETE"
echo "  AND DELETE THIS CODESPACE!"
echo "========================================================================"
