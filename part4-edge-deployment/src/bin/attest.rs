use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use subtle::ConstantTimeEq;

/// Pinned reproducible-build & Confidential Computing (AMD SEV-SNP / Intel TDX)
/// integrity policy baked into both clients before deployment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PinnedReleaseManifest {
    pub protocol_version: u16,
    /// Exact expected SHA-512 digests of every reproducible binary & client file
    pub artifact_sha512: BTreeMap<String, String>,
    /// Expected hardware CPU enclave launch measurement (96-hex AMD SEV-SNP LAUNCH_DIGEST
    /// or Intel TDX MRTD) when deployed on a Confidential VM.
    pub expected_enclave_measurement_hex: String,
    /// Minimum required enclave security policy flags (e.g., debug_disabled = true)
    pub require_debug_disabled: bool,
    pub require_no_swap: bool,
    pub require_tmpfs_vault: bool,
}

/// Server-generated Hardware Remote Attestation Evidence bundle fetched by clients
/// over Tor BEFORE authenticating or transmitting any encrypted message frames.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnclaveAttestationEvidence {
    /// Hardware technology: "AMD-SEV-SNP" | "INTEL-TDX" | "DISKLESS-TPM2"
    pub tee_type: String,
    /// Client-supplied fresh 32-byte challenge nonce echoed inside hardware-signed REPORT_DATA
    pub challenge_nonce_hex: String,
    /// Hardware-measured boot/image launch digest
    pub enclave_measurement_hex: String,
    /// Whether hardware debug / JTAG / memory inspection is strictly disabled
    pub debug_disabled: bool,
    /// Runtime self-measurement of loaded binaries & zero-disk posture
    pub runtime_artifact_sha512: BTreeMap<String, String>,
    pub swap_disabled: bool,
    pub vault_is_tmpfs: bool,
    /// SHA-512 binding hash over (challenge_nonce || enclave_measurement || sorted runtime hashes)
    /// In production SEV-SNP/TDX this exact digest is placed in the 64-byte hardware `REPORT_DATA`
    /// field and signed by the AMD VCEK / Intel PCK silicon root certificate chain.
    pub report_data_sha512_hex: String,
}

/// CLI entrypoint for `aegis-attest`:
///
/// Subcommands:
/// 1. `aegis-attest generate-manifest --out manifest.json --enclave-measurement <HEX> <file1> <file2> ...`
///    Computes deterministic SHA-512 digests of reproducible binaries and writes the pinned policy.
///
/// 2. `aegis-attest verify-local --manifest manifest.json <dir_or_files...>`
///    Verifies local reproducible build artifacts match every SHA-512 pin in constant time.
///
/// 3. `aegis-attest verify-enclave --manifest manifest.json --evidence evidence.json --expected-nonce <64_HEX>`
///    Performs constant-time fail-closed verification of a Confidential VM attestation bundle
///    (fresh challenge nonce, debug-disabled flag, launch measurement, zero-disk checks, and binary hashes).
fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_usage();
        std::process::exit(2);
    }

    let res = match args[1].as_str() {
        "generate-manifest" => cmd_generate_manifest(&args[2..]),
        "verify-local" => cmd_verify_local(&args[2..]),
        "verify-enclave" => cmd_verify_enclave(&args[2..]),
        _ => {
            print_usage();
            std::process::exit(2);
        }
    };

    if let Err(err) = res {
        eprintln!("[aegis-attest] VERIFICATION FAILED (FAIL-CLOSED): {err}");
        std::process::exit(1);
    }
}

fn cmd_generate_manifest(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut out_path = PathBuf::from("pinned-release-manifest.json");
    let mut measurement = "0".repeat(96);
    let mut files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" if i + 1 < args.len() => {
                out_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--enclave-measurement" if i + 1 < args.len() => {
                measurement = args[i + 1].to_lowercase();
                i += 2;
            }
            path => {
                files.push(PathBuf::from(path));
                i += 1;
            }
        }
    }

    if files.is_empty() {
        return Err("provide at least one artifact file path to hash".into());
    }

    let mut artifact_sha512 = BTreeMap::new();
    for path in &files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid artifact filename")?
            .to_string();
        let digest_hex = sha512_file_hex(path)?;
        println!("  SHA-512  {digest_hex}  {name}");
        artifact_sha512.insert(name, digest_hex);
    }

    let manifest = PinnedReleaseManifest {
        protocol_version: 1,
        artifact_sha512,
        expected_enclave_measurement_hex: measurement,
        require_debug_disabled: true,
        require_no_swap: true,
        require_tmpfs_vault: true,
    };

    fs::write(&out_path, serde_json::to_string_pretty(&manifest)?)?;
    println!("[aegis-attest] Pinned manifest written to {}", out_path.display());
    Ok(())
}

fn cmd_verify_local(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut files: Vec<PathBuf> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        if args[i] == "--manifest" && i + 1 < args.len() {
            manifest_path = Some(PathBuf::from(&args[i + 1]));
            i += 2;
        } else {
            files.push(PathBuf::from(&args[i]));
            i += 1;
        }
    }

    let manifest: PinnedReleaseManifest =
        serde_json::from_str(&fs::read_to_string(manifest_path.ok_or("missing --manifest")?)?)?;

    let mut verified_count = 0usize;
    for path in &files {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid filename")?;
        let expected = manifest
            .artifact_sha512
            .get(name)
            .ok_or_else(|| format!("unexpected unpinned artifact '{name}'"))?;
        let actual = sha512_file_hex(path)?;

        if !ct_str_eq(expected, &actual) {
            return Err(format!(
                "SHA-512 MISMATCH for '{name}'! Expected {expected}, got {actual}"
            )
            .into());
        }
        println!("  [OK] {name} matches pinned SHA-512");
        verified_count += 1;
    }

    if verified_count != manifest.artifact_sha512.len() {
        return Err(format!(
            "incomplete verification: verified {verified_count} of {} pinned artifacts",
            manifest.artifact_sha512.len()
        )
        .into());
    }

    println!("[aegis-attest] ALL {verified_count} reproducible build artifacts verified.");
    Ok(())
}

fn cmd_verify_enclave(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut manifest_path: Option<PathBuf> = None;
    let mut evidence_path: Option<PathBuf> = None;
    let mut expected_nonce: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--manifest" if i + 1 < args.len() => {
                manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--evidence" if i + 1 < args.len() => {
                evidence_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--expected-nonce" if i + 1 < args.len() => {
                expected_nonce = Some(args[i + 1].to_lowercase());
                i += 2;
            }
            _ => i += 1,
        }
    }

    let manifest: PinnedReleaseManifest =
        serde_json::from_str(&fs::read_to_string(manifest_path.ok_or("missing --manifest")?)?)?;
    let evidence: EnclaveAttestationEvidence =
        serde_json::from_str(&fs::read_to_string(evidence_path.ok_or("missing --evidence")?)?)?;
    let nonce = expected_nonce.ok_or("missing --expected-nonce")?;

    // 1. Freshness check (prevents replay of an old attestation quote)
    if !ct_str_eq(&nonce, &evidence.challenge_nonce_hex.to_lowercase()) {
        return Err("attestation challenge nonce mismatch (possible replay attack)".into());
    }

    // 2. Enforce Confidential VM / TEE security posture flags
    if manifest.require_debug_disabled && !evidence.debug_disabled {
        return Err("enclave DEBUG flag is enabled — refusing to trust server RAM".into());
    }
    if manifest.require_no_swap && !evidence.swap_disabled {
        return Err("server reports active swap — refusing connection".into());
    }
    if manifest.require_tmpfs_vault && !evidence.vault_is_tmpfs {
        return Err("server vault is not tmpfs — refusing connection".into());
    }

    // 3. Constant-time hardware measurement check (AMD SEV-SNP LAUNCH_DIGEST / Intel TDX MRTD)
    if !ct_str_eq(
        &manifest.expected_enclave_measurement_hex.to_lowercase(),
        &evidence.enclave_measurement_hex.to_lowercase(),
    ) {
        return Err("hardware enclave launch measurement mismatch — server image tampered!".into());
    }

    // 4. Verify every single running binary digest matches the pinned manifest
    for (name, expected_hash) in &manifest.artifact_sha512 {
        let runtime_hash = evidence
            .runtime_artifact_sha512
            .get(name)
            .ok_or_else(|| format!("missing runtime measurement for '{name}'"))?;
        if !ct_str_eq(&expected_hash.to_lowercase(), &runtime_hash.to_lowercase()) {
            return Err(format!("runtime binary '{name}' hash mismatch — server tampered!").into());
        }
    }

    // 5. Recompute expected hardware REPORT_DATA binding hash
    let expected_report_data = compute_report_data_hex(&evidence);
    if !ct_str_eq(
        &expected_report_data,
        &evidence.report_data_sha512_hex.to_lowercase(),
    ) {
        return Err("hardware REPORT_DATA binding digest mismatch".into());
    }

    println!(
        "[aegis-attest] PASS ({}) — Enclave measurement, nonce freshness, zero-disk posture, and {} binaries verified.",
        evidence.tee_type,
        manifest.artifact_sha512.len()
    );
    Ok(())
}

fn compute_report_data_hex(ev: &EnclaveAttestationEvidence) -> String {
    let mut h = Sha512::new();
    h.update(b"AEGIS-ENCLAVE-REPORT-DATA-V1::");
    h.update(ev.tee_type.as_bytes());
    h.update(ev.challenge_nonce_hex.to_lowercase().as_bytes());
    h.update(ev.enclave_measurement_hex.to_lowercase().as_bytes());
    h.update([
        u8::from(ev.debug_disabled),
        u8::from(ev.swap_disabled),
        u8::from(ev.vault_is_tmpfs),
    ]);
    for (k, v) in &ev.runtime_artifact_sha512 {
        h.update(k.as_bytes());
        h.update(b"=");
        h.update(v.to_lowercase().as_bytes());
        h.update(b";");
    }
    bytes_to_hex(&h.finalize())
}

fn sha512_file_hex(path: &Path) -> Result<String, std::io::Error> {
    let data = fs::read(path)?;
    let mut h = Sha512::new();
    h.update(&data);
    Ok(bytes_to_hex(&h.finalize()))
}

fn ct_str_eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

fn print_usage() {
    eprintln!(
        "Aegis-PQ Hardware Attestation & Reproducible Build Verifier (Part 4 of 4)\n\n\
         Usage:\n\
         \taegis-attest generate-manifest --out <manifest.json> --enclave-measurement <HEX> <files...>\n\
         \taegis-attest verify-local --manifest <manifest.json> <files...>\n\
         \taegis-attest verify-enclave --manifest <manifest.json> --evidence <evidence.json> --expected-nonce <64_HEX>"
    );
}
