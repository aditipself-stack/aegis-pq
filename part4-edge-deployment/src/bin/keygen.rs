use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use aegis_pq_core::{
    HybridIdentityKeypair, HybridPublicIdentity, PassVaultPayload, UserRole, VaultPack,
    compute_safety_number, seal_pass_vault,
};
use aegis_volatile_relay::protocol::TwoUserAllowlist;
use serde::Deserialize;
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519Secret};
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct ExistingBundle {
    role: UserRole,
    hybrid_identity_seed_hex: String,
    pinned_peer_public_identity: HybridPublicIdentity,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    if args.get(1).map(String::as_str) == Some("pack-vault") {
        return run_pack_vault(&args[2..]);
    }

    run_generate_all(&args[1..])
}

fn run_generate_all(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = get_arg(args, "--out-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("./aegis-provision-out"));
    let relay_url = get_arg(args, "--relay-url");
    let pass_a = get_arg(args, "--pass-a").or_else(|| env::var("AEGIS_PASS_A").ok());
    let pass_b = get_arg(args, "--pass-b").or_else(|| env::var("AEGIS_PASS_B").ok());

    let server_dir = out_dir.join("server");
    let tor_auth_dir = server_dir.join("authorized_clients");
    fs::create_dir_all(&tor_auth_dir)?;
    restrict_dir_0700(&out_dir);
    restrict_dir_0700(&server_dir);
    restrict_dir_0700(&tor_auth_dir);

    let user_a_kp = HybridIdentityKeypair::generate(UserRole::UserA)?;
    let user_b_kp = HybridIdentityKeypair::generate(UserRole::UserB)?;
    let user_a_pub = user_a_kp.public_identity();
    let user_b_pub = user_b_kp.public_identity();

    let allowlist = TwoUserAllowlist::new(user_a_pub.clone(), user_b_pub.clone())?;
    let safety_number = compute_safety_number(&user_a_pub, &user_b_pub);

    let (tor_a_sk_b32, tor_a_pk_b32) = generate_tor_v3_client_auth_pair()?;
    let (tor_b_sk_b32, tor_b_pk_b32) = generate_tor_v3_client_auth_pair()?;

    let allowlist_json = serde_json::to_string_pretty(&allowlist)?;
    write_restricted_file(&server_dir.join("allowlist.json"), allowlist_json.as_bytes())?;

    let auth_a = format!("descriptor:x25519:{tor_a_pk_b32}\n");
    let auth_b = format!("descriptor:x25519:{tor_b_pk_b32}\n");
    write_restricted_file(&tor_auth_dir.join("user_a.auth"), auth_a.as_bytes())?;
    write_restricted_file(&tor_auth_dir.join("user_b.auth"), auth_b.as_bytes())?;

    let seed_a = user_a_kp.export_seed();
    let seed_b = user_b_kp.export_seed();
    let seed_a_hex = Zeroizing::new(bytes_to_hex(&*seed_a));
    let seed_b_hex = Zeroizing::new(bytes_to_hex(&*seed_b));

    let bundle_a = serde_json::json!({
        "warning": "KEEP PRIVATE — BACKUP KEY BUNDLE FOR PERSON A",
        "role": "UserA",
        "hybrid_identity_seed_hex": &*seed_a_hex,
        "own_public_identity": user_a_pub,
        "pinned_peer_public_identity": user_b_pub,
        "expected_safety_number": safety_number,
        "tor_v3_client_auth_private_line_template": format!("<56_CHAR_ONION_ADDR_NO_SUFFIX>:descriptor:x25519:{}", &*tor_a_sk_b32),
    });

    let bundle_b = serde_json::json!({
        "warning": "KEEP PRIVATE — BACKUP KEY BUNDLE FOR PERSON B",
        "role": "UserB",
        "hybrid_identity_seed_hex": &*seed_b_hex,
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
         {safety_number}\n"
    );
    write_restricted_file(&out_dir.join("SAFETY_NUMBER.txt"), sn_doc.as_bytes())?;

    if let (Some(url), Some(pa), Some(pb)) = (relay_url, pass_a, pass_b) {
        let vault_path = get_arg(args, "--vault-out")
            .map(PathBuf::from)
            .unwrap_or_else(|| out_dir.join("vaults.json"));
        build_and_write_vault_pack(
            PassVaultPayload {
                role: UserRole::UserA,
                hybrid_identity_seed_hex: (*seed_a_hex).clone(),
                pinned_peer_public_identity: user_b_pub,
                relay_ws_url: normalize_ws_url(&url),
            },
            PassVaultPayload {
                role: UserRole::UserB,
                hybrid_identity_seed_hex: (*seed_b_hex).clone(),
                pinned_peer_public_identity: user_a_pub,
                relay_ws_url: normalize_ws_url(&url),
            },
            &pa,
            &pb,
            &vault_path,
        )?;
        println!("  Argon2id + AES-256-GCM vault: {}", vault_path.display());
    }

    println!("Aegis-PQ provisioning complete in: {}", out_dir.display());
    println!("  60-Digit Safety Number: {safety_number}");
    Ok(())
}

fn run_pack_vault(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let bundle_a_path = get_arg(args, "--bundle-a").ok_or("missing --bundle-a")?;
    let bundle_b_path = get_arg(args, "--bundle-b").ok_or("missing --bundle-b")?;
    let relay_url = get_arg(args, "--relay-url").ok_or("missing --relay-url")?;
    let pass_a = get_arg(args, "--pass-a")
        .or_else(|| env::var("AEGIS_PASS_A").ok())
        .ok_or("missing --pass-a or AEGIS_PASS_A")?;
    let pass_b = get_arg(args, "--pass-b")
        .or_else(|| env::var("AEGIS_PASS_B").ok())
        .ok_or("missing --pass-b or AEGIS_PASS_B")?;
    let out_path = PathBuf::from(
        get_arg(args, "--out").unwrap_or_else(|| "part3-zero-persistence-client/vaults.json".into()),
    );

    let ba: ExistingBundle = serde_json::from_str(&fs::read_to_string(&bundle_a_path)?)?;
    let bb: ExistingBundle = serde_json::from_str(&fs::read_to_string(&bundle_b_path)?)?;
    if ba.role != UserRole::UserA || bb.role != UserRole::UserB {
        return Err("bundle-a must be UserA and bundle-b must be UserB".into());
    }

    let ws_url = normalize_ws_url(&relay_url);
    build_and_write_vault_pack(
        PassVaultPayload {
            role: UserRole::UserA,
            hybrid_identity_seed_hex: ba.hybrid_identity_seed_hex,
            pinned_peer_public_identity: ba.pinned_peer_public_identity,
            relay_ws_url: ws_url.clone(),
        },
        PassVaultPayload {
            role: UserRole::UserB,
            hybrid_identity_seed_hex: bb.hybrid_identity_seed_hex,
            pinned_peer_public_identity: bb.pinned_peer_public_identity,
            relay_ws_url: ws_url,
        },
        &pass_a,
        &pass_b,
        &out_path,
    )?;

    println!("[aegis-keygen] Encrypted Argon2id + AES-256-GCM vault written to {}", out_path.display());
    Ok(())
}

fn build_and_write_vault_pack(
    payload_a: PassVaultPayload,
    payload_b: PassVaultPayload,
    pass_a: &str,
    pass_b: &str,
    out_path: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    if pass_a.len() < 12 || pass_b.len() < 12 {
        return Err("Both passphrases must be at least 12 characters long for public vault safety".into());
    }
    if pass_a == pass_b {
        return Err("Pass A and Pass B must be different".into());
    }

    let vault_a = seal_pass_vault(&payload_a, pass_a)?;
    let vault_b = seal_pass_vault(&payload_b, pass_b)?;

    let mut coin = [0u8; 1];
    getrandom::getrandom(&mut coin).map_err(|e| e.to_string())?;
    let vaults = if (coin[0] & 1) == 0 {
        vec![vault_a, vault_b]
    } else {
        vec![vault_b, vault_a]
    };

    let pack = VaultPack { version: 1, vaults };
    if let Some(parent) = out_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(out_path, serde_json::to_string_pretty(&pack)?)?;
    Ok(())
}

fn normalize_ws_url(raw: &str) -> String {
    let mut u = raw.trim().to_string();
    if let Some(rest) = u.strip_prefix("https://") {
        u = format!("wss://{rest}");
    } else if let Some(rest) = u.strip_prefix("http://") {
        u = format!("ws://{rest}");
    } else if !u.starts_with("wss://") && !u.starts_with("ws://") {
        u = format!("wss://{u}");
    }
    if !u.ends_with("/ws") {
        u = format!("{}/ws", u.trim_end_matches('/'));
    }
    u
}

fn get_arg(args: &[String], flag: &str) -> Option<String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == flag && i + 1 < args.len() {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn generate_tor_v3_client_auth_pair() -> Result<(Zeroizing<String>, String), Box<dyn std::error::Error>> {
    let mut raw_sk = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *raw_sk).map_err(|e| e.to_string())?;

    let sk = X25519Secret::from(*raw_sk);
    let pk = X25519PublicKey::from(&sk);

    let sk_b32 = Zeroizing::new(base32_encode_nopad(&*raw_sk));
    let pk_b32 = base32_encode_nopad(pk.as_bytes());
    Ok((sk_b32, pk_b32))
}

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
