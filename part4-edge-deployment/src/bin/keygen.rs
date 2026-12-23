use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_pq_core::{HybridIdentityKeypair, UserRole, compute_safety_number};
use aegis_volatile_relay::protocol::TwoUserAllowlist;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

/// Air-gapped offline provisioning tool (`aegis-keygen`).
///
/// Run ONCE on an offline, air-gapped machine (e.g., Tails / live RAM-only Linux USB).
/// Generates:
/// 1. `server/allowlist.json`           — Public Ed25519 + ML-DSA-87 keys ONLY (safe for server)
/// 2. `server/authorized_clients/user_a.auth` & `user_b.auth`
///                                      — Tor v3 Onion Service X25519 public authorization keys
/// 3. `user_a_offline_bundle.json`      — User A's 64-byte hybrid seed + pinned User B public key
///                                        + Tor v3 X25519 client-auth private key
/// 4. `user_b_offline_bundle.json`      — User B's 64-byte hybrid seed + pinned User A public key
///                                        + Tor v3 X25519 client-auth private key
/// 5. `SAFETY_NUMBER.txt`               — Out-of-band 60-digit Safety Number for verification
///
/// Usage:
///   aegis-keygen --out-dir /mnt/ramdisk/aegis-provision
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();
    let out_dir = parse_out_dir(&args).unwrap_or_else(|| PathBuf::from("./aegis-provision-out"));

    let server_dir = out_dir.join("server");
    let tor_auth_dir = server_dir.join("authorized_clients");
    fs::create_dir_all(&tor_auth_dir)?;
    restrict_dir_0700(&out_dir);
    restrict_dir_0700(&server_dir);
    restrict_dir_0700(&tor_auth_dir);

    // 1. Generate Post-Quantum + Classical hybrid identities for User A and User B
    let user_a_kp = HybridIdentityKeypair::generate(UserRole::UserA)?;
    let user_b_kp = HybridIdentityKeypair::generate(UserRole::UserB)?;
    let user_a_pub = user_a_kp.public_identity();
    let user_b_pub = user_b_kp.public_identity();

    let allowlist = TwoUserAllowlist::new(user_a_pub.clone(), user_b_pub.clone())?;
    let safety_number = compute_safety_number(&user_a_pub, &user_b_pub);

    // 2. Generate Tor v3 Onion Client Authorization X25519 keypairs (rend-spec-v3 §2.5)
    let (tor_a_sk_b32, tor_a_pk_b32) = generate_tor_v3_client_auth_pair()?;
    let (tor_b_sk_b32, tor_b_pk_b32) = generate_tor_v3_client_auth_pair()?;

    // 3. Write server-side PUBLIC-ONLY artifacts (zero private keys ever touch the server!)
    let allowlist_json = serde_json::to_string_pretty(&allowlist)?;
    write_restricted_file(&server_dir.join("allowlist.json"), allowlist_json.as_bytes())?;

    let auth_a = format!("descriptor:x25519:{tor_a_pk_b32}\n");
    let auth_b = format!("descriptor:x25519:{tor_b_pk_b32}\n");
    write_restricted_file(&tor_auth_dir.join("user_a.auth"), auth_a.as_bytes())?;
    write_restricted_file(&tor_auth_dir.join("user_b.auth"), auth_b.as_bytes())?;

    // 4. Write separate offline client provisioning bundles (deliver physically / seal in YubiKey/TPM)
    let seed_a = user_a_kp.export_seed();
    let seed_b = user_b_kp.export_seed();

    let bundle_a = serde_json::json!({
        "warning": "SEAL THIS SEED INTO HARDWARE (TPM / SECURE ENCLAVE / YUBIKEY) AND SHRED THIS FILE IMMEDIATELY",
        "role": "UserA",
        "hybrid_identity_seed_hex": bytes_to_hex(&*seed_a),
        "own_public_identity": user_a_pub,
        "pinned_peer_public_identity": user_b_pub,
        "expected_safety_number": safety_number,
        "tor_v3_client_auth_private_line_template": format!("<56_CHAR_ONION_ADDR_NO_SUFFIX>:descriptor:x25519:{}", &*tor_a_sk_b32),
    });

    let bundle_b = serde_json::json!({
        "warning": "SEAL THIS SEED INTO HARDWARE (TPM / SECURE ENCLAVE / YUBIKEY) AND SHRED THIS FILE IMMEDIATELY",
        "role": "UserB",
        "hybrid_identity_seed_hex": bytes_to_hex(&*seed_b),
        "own_public_identity": user_b_pub,
        "pinned_peer_public_identity": user_a_pub,
        "expected_safety_number": safety_number,
        "tor_v3_client_auth_private_line_template": format!("<56_CHAR_ONION_ADDR_NO_SUFFIX>:descriptor:x25519:{}", &*tor_b_sk_b32),
    });

    let bundle_a_bytes = Zeroizing::new(serde_json::to_vec_pretty(&bundle_a)?);
    let bundle_b_bytes = Zeroizing::new(serde_json::to_vec_pretty(&bundle_b)?);

    write_restricted_file(&out_dir.join("user_a_offline_bundle.json"), &bundle_a_bytes)?;
    write_restricted_file(&out_dir.join("user_b_offline_bundle.json"), &bundle_b_bytes)?;

    let sn_doc = format!(
        "AEGIS-PQ 60-DIGIT OUT-OF-BAND SAFETY NUMBER\n\
         ===========================================\n\
         {safety_number}\n\n\
         Verify this exact string matches inside both User A and User B clients.\n"
    );
    write_restricted_file(&out_dir.join("SAFETY_NUMBER.txt"), sn_doc.as_bytes())?;

    println!("Aegis-PQ offline two-user provisioning complete in: {}", out_dir.display());
    println!("  60-Digit Safety Number: {safety_number}");
    println!("  Server public allowlist : {}/server/allowlist.json", out_dir.display());
    println!("  Tor v3 server auth keys : {}/server/authorized_clients/user_{{a,b}}.auth", out_dir.display());
    println!("  Client secret bundles   : user_a_offline_bundle.json & user_b_offline_bundle.json");
    println!("CRITICAL: Transfer each client bundle out-of-band, seal in hardware, and wipe the provisioning RAM disk.");
    Ok(())
}

fn parse_out_dir(args: &[String]) -> Option<PathBuf> {
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--out-dir" && i + 1 < args.len() {
            return Some(PathBuf::from(&args[i + 1]));
        }
        i += 1;
    }
    None
}

/// Generate a Tor v3 Onion Service Client Authorization X25519 keypair encoded in
/// unpadded uppercase RFC 4648 Base32 (52 chars for 32 bytes).
fn generate_tor_v3_client_auth_pair() -> Result<(Zeroizing<String>, String), Box<dyn std::error::Error>> {
    let mut raw_sk = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *raw_sk).map_err(|e| e.to_string())?;

    let sk = X25519Secret::from(*raw_sk);
    let pk = X25519PublicKey::from(&sk);

    let sk_b32 = Zeroizing::new(base32_encode_nopad(&*raw_sk));
    let pk_b32 = base32_encode_nopad(pk.as_bytes());
    Ok((sk_b32, pk_b32))
}

/// RFC 4648 Base32 encoder without `=` padding (exact format required by Tor v3 `rend-spec-v3`).
fn base32_encode_nopad(input: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for &byte in input {
        buffer = (buffer << 8) | (byte as u32);
        bits_left += 8;
        while bits_left >= 5 {
            bits_left -= 5;
            let idx = ((buffer >> bits_left) & 0x1F) as usize;
            out.push(ALPHABET[idx] as char);
        }
    }
    if bits_left > 0 {
        let idx = ((buffer << (5 - bits_left)) & 0x1F) as usize;
        out.push(ALPHABET[idx] as char);
    }
    out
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

fn write_restricted_file(path: &Path, data: &[u8]) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
    }
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}

fn restrict_dir_0700(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    }
}
