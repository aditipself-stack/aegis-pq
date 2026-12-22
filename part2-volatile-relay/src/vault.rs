use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use aegis_pq_core::{
    EncryptedWireFrame, MEDIA_CHUNK_PLAINTEXT_SIZE, UNIFORM_FRAME_PLAINTEXT_SIZE, UserRole,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

use crate::protocol::{VaultMessageMeta, hex_to_uuid, now_unix_ms, uuid_to_hex};

/// Exact wire ciphertext size for every 64 KiB ratcheted frame (65,536 + 16 GCM tag).
pub const EXPECTED_FRAME_CT_LEN: usize = UNIFORM_FRAME_PLAINTEXT_SIZE + 16;

/// Exact ciphertext size for every 256 KiB media chunk (262,144 + 16 GCM tag).
pub const EXPECTED_MEDIA_CHUNK_CT_LEN: usize = MEDIA_CHUNK_PLAINTEXT_SIZE + 16;

/// Maximum media chunks permitted per single encrypted media upload (~64 MiB cap).
pub const MAX_MEDIA_CHUNKS_PER_BLOB: u32 = 256;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("ciphertext does not match mandatory uniform padding size")]
    NonUniformSize,

    #[error("media chunk index or total count exceeds safety limits")]
    InvalidMediaChunkBounds,

    #[error("requested item does not exist in volatile vault")]
    NotFound,

    #[error("serialization failure: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("vault I/O error: {0}")]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultBlobMeta {
    pub blob_uuid: [u8; 16],
    pub total_chunks: u32,
    pub created_at_ms: u64,
}

/// Shared volatile RAM (`tmpfs`) vault accessed by BOTH the Relay (Step 1) and
/// the independent Watchdog Daemon (Step 2).
///
/// Layout inside `root` (strictly mounted on Linux `tmpfs`):
/// - `frames/<uuid>.meta`  — timestamps & recipient metadata audited by Watchdog
/// - `frames/<uuid>.bin`   — serialized uniform 64 KiB `EncryptedWireFrame`
/// - `blobs/<uuid>.meta`   — blob upload timestamp & expected chunk count
/// - `blobs/<uuid>_<idx>.chunk` — exact 262,160-byte AES-256-GCM encrypted media chunk
#[derive(Debug, Clone)]
pub struct VolatileVault {
    root: PathBuf,
    frames_dir: PathBuf,
    blobs_dir: PathBuf,
}

impl VolatileVault {
    /// Initialize the volatile vault directory hierarchy inside `tmpfs`.
    pub fn open(root: impl AsRef<Path>) -> Result<Self, VaultError> {
        let root = root.as_ref().to_path_buf();
        let frames_dir = root.join("frames");
        let blobs_dir = root.join("blobs");

        fs::create_dir_all(&frames_dir)?;
        fs::create_dir_all(&blobs_dir)?;

        // Restrict permissions to owner only (0700) on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let perm = fs::Permissions::from_mode(0o700);
            let _ = fs::set_permissions(&root, perm.clone());
            let _ = fs::set_permissions(&frames_dir, perm.clone());
            let _ = fs::set_permissions(&blobs_dir, perm);
        }

        Ok(Self {
            root,
            frames_dir,
            blobs_dir,
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Store a uniform 64 KiB encrypted wire frame + its Watchdog-auditable metadata in `tmpfs`.
    pub fn store_frame(
        &self,
        frame: &EncryptedWireFrame,
        sender: UserRole,
        recipient: UserRole,
        linked_blob_uuid: Option<[u8; 16]>,
    ) -> Result<VaultMessageMeta, VaultError> {
        if frame.ciphertext.len() != EXPECTED_FRAME_CT_LEN {
            return Err(VaultError::NonUniformSize);
        }

        let uuid_hex = uuid_to_hex(&frame.header.message_uuid);
        let meta = VaultMessageMeta {
            message_uuid: frame.header.message_uuid,
            sender,
            recipient,
            linked_blob_uuid,
            created_at_ms: now_unix_ms(),
            fetched_at_ms: None,
            has_media: linked_blob_uuid.is_some(),
        };

        let frame_bytes = Zeroizing::new(serde_json::to_vec(frame)?);
        let meta_bytes = serde_json::to_vec(&meta)?;

        // Write ciphertext payload first, then publish metadata file
        write_atomic_file(&self.frames_dir.join(format!("{uuid_hex}.bin")), &frame_bytes)?;
        write_atomic_file(&self.frames_dir.join(format!("{uuid_hex}.meta")), &meta_bytes)?;

        Ok(meta)
    }

    /// Mark an existing frame as delivered (`fetched_at_ms`), starting Step 2's grace timer.
    pub fn mark_frame_fetched(
        &self,
        message_uuid: &[u8; 16],
        fetched_at_ms: u64,
    ) -> Result<VaultMessageMeta, VaultError> {
        let mut meta = self.read_frame_meta(message_uuid)?;
        if meta.fetched_at_ms.is_none() {
            meta.fetched_at_ms = Some(fetched_at_ms);
            let meta_bytes = serde_json::to_vec(&meta)?;
            let uuid_hex = uuid_to_hex(message_uuid);
            write_atomic_file(&self.frames_dir.join(format!("{uuid_hex}.meta")), &meta_bytes)?;
        }
        Ok(meta)
    }

    /// Load a stored encrypted frame from `tmpfs` for delivery to an online recipient.
    pub fn load_frame(
        &self,
        message_uuid: &[u8; 16],
    ) -> Result<(VaultMessageMeta, EncryptedWireFrame), VaultError> {
        let meta = self.read_frame_meta(message_uuid)?;
        let uuid_hex = uuid_to_hex(message_uuid);
        let raw = Zeroizing::new(
            fs::read(self.frames_dir.join(format!("{uuid_hex}.bin")))
                .map_err(|_| VaultError::NotFound)?,
        );
        let frame: EncryptedWireFrame = serde_json::from_slice(&raw)?;
        Ok((meta, frame))
    }

    /// Read only the Watchdog-auditable metadata for a message.
    pub fn read_frame_meta(&self, message_uuid: &[u8; 16]) -> Result<VaultMessageMeta, VaultError> {
        let uuid_hex = uuid_to_hex(message_uuid);
        let raw = fs::read(self.frames_dir.join(format!("{uuid_hex}.meta")))
            .map_err(|_| VaultError::NotFound)?;
        Ok(serde_json::from_slice(&raw)?)
    }

    /// Check whether ANY bytes (frame payload or metadata) still exist for `message_uuid`.
    pub fn frame_exists(&self, message_uuid: &[u8; 16]) -> bool {
        let uuid_hex = uuid_to_hex(message_uuid);
        self.frames_dir.join(format!("{uuid_hex}.bin")).exists()
            || self.frames_dir.join(format!("{uuid_hex}.meta")).exists()
    }

    /// List all pending messages currently buffered in `tmpfs` (sorted oldest first).
    pub fn list_all_frame_metas(&self) -> Result<Vec<VaultMessageMeta>, VaultError> {
        let mut items = Vec::new();
        if !self.frames_dir.exists() {
            return Ok(items);
        }
        for entry in fs::read_dir(&self.frames_dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) == Some("meta") {
                if let Ok(raw) = fs::read(&path) {
                    if let Ok(meta) = serde_json::from_slice::<VaultMessageMeta>(&raw) {
                        items.push(meta);
                    }
                }
            }
        }
        items.sort_by_key(|m| m.created_at_ms);
        Ok(items)
    }

    /// List pending buffered messages waiting for a specific recipient upon reconnect.
    pub fn list_pending_for_recipient(
        &self,
        recipient: UserRole,
    ) -> Result<Vec<VaultMessageMeta>, VaultError> {
        let all = self.list_all_frame_metas()?;
        Ok(all
            .into_iter()
            .filter(|m| m.recipient == recipient)
            .collect())
    }

    /// Store one uniform 256 KiB encrypted media chunk in `tmpfs`.
    pub fn store_media_chunk(
        &self,
        blob_uuid: &[u8; 16],
        chunk_index: u32,
        total_chunks: u32,
        ciphertext: &[u8],
    ) -> Result<(), VaultError> {
        if ciphertext.len() != EXPECTED_MEDIA_CHUNK_CT_LEN {
            return Err(VaultError::NonUniformSize);
        }
        if total_chunks == 0
            || total_chunks > MAX_MEDIA_CHUNKS_PER_BLOB
            || chunk_index >= total_chunks
        {
            return Err(VaultError::InvalidMediaChunkBounds);
        }

        let hex = uuid_to_hex(blob_uuid);
        let meta_path = self.blobs_dir.join(format!("{hex}.meta"));
        if !meta_path.exists() {
            let meta = VaultBlobMeta {
                blob_uuid: *blob_uuid,
                total_chunks,
                created_at_ms: now_unix_ms(),
            };
            write_atomic_file(&meta_path, &serde_json::to_vec(&meta)?)?;
        }

        let chunk_path = self.blobs_dir.join(format!("{hex}_{chunk_index:06}.chunk"));
        write_atomic_file(&chunk_path, ciphertext)?;
        Ok(())
    }

    /// Retrieve one uniform 256 KiB encrypted media chunk from `tmpfs`.
    pub fn load_media_chunk(
        &self,
        blob_uuid: &[u8; 16],
        chunk_index: u32,
    ) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let hex = uuid_to_hex(blob_uuid);
        let chunk_path = self.blobs_dir.join(format!("{hex}_{chunk_index:06}.chunk"));
        let data = fs::read(&chunk_path).map_err(|_| VaultError::NotFound)?;
        Ok(Zeroizing::new(data))
    }

    /// Check whether ANY chunk or metadata for `blob_uuid` still exists in `tmpfs`.
    pub fn blob_exists(&self, blob_uuid: &[u8; 16]) -> bool {
        let hex = uuid_to_hex(blob_uuid);
        if self.blobs_dir.join(format!("{hex}.meta")).exists() {
            return true;
        }
        if let Ok(entries) = fs::read_dir(&self.blobs_dir) {
            let prefix = format!("{hex}_");
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    if name.starts_with(&prefix) {
                        return true;
                    }
                }
            }
        }
        false
    }

    /// Overwrite-with-zeros and unlink a single message frame AND its linked media blob (if any).
    /// Returns `true` if at least one file was scrubbed.
    pub fn secure_wipe_message(
        &self,
        message_uuid: &[u8; 16],
        linked_blob_override: Option<[u8; 16]>,
    ) -> Result<bool, VaultError> {
        let mut wiped_any = false;
        let hex = uuid_to_hex(message_uuid);

        // Extract linked_blob_uuid from metadata before wiping metadata
        let meta_blob = self
            .read_frame_meta(message_uuid)
            .ok()
            .and_then(|m| m.linked_blob_uuid);
        let blob_to_wipe = linked_blob_override.or(meta_blob);

        let bin_path = self.frames_dir.join(format!("{hex}.bin"));
        let meta_path = self.frames_dir.join(format!("{hex}.meta"));

        if bin_path.exists() {
            secure_wipe_file(&bin_path)?;
            wiped_any = true;
        }
        if meta_path.exists() {
            secure_wipe_file(&meta_path)?;
            wiped_any = true;
        }

        if let Some(blob_uuid) = blob_to_wipe {
            if self.secure_wipe_blob(&blob_uuid)? {
                wiped_any = true;
            }
        }

        Ok(wiped_any)
    }

    /// Overwrite-with-zeros and unlink every chunk and metadata file for a media blob.
    pub fn secure_wipe_blob(&self, blob_uuid: &[u8; 16]) -> Result<bool, VaultError> {
        let mut wiped_any = false;
        let hex = uuid_to_hex(blob_uuid);
        let prefix = format!("{hex}_");

        if let Ok(entries) = fs::read_dir(&self.blobs_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(name) = entry.file_name().to_str() {
                    if name == format!("{hex}.meta") || name.starts_with(&prefix) {
                        secure_wipe_file(&path)?;
                        wiped_any = true;
                    }
                }
            }
        }
        Ok(wiped_any)
    }

    /// Sweep orphaned media blobs that are NOT referenced by any live message frame and
    /// have exceeded `orphan_grace_ms` (e.g., abandoned upload where sender disconnected).
    pub fn sweep_orphaned_blobs(&self, orphan_grace_ms: u64) -> Result<usize, VaultError> {
        let active_blobs: HashSet<[u8; 16]> = self
            .list_all_frame_metas()?
            .into_iter()
            .filter_map(|m| m.linked_blob_uuid)
            .collect();

        let now = now_unix_ms();
        let mut candidate_uuids: HashSet<[u8; 16]> = HashSet::new();

        if let Ok(entries) = fs::read_dir(&self.blobs_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Some(name) = entry.file_name().to_str() {
                    if let Some(hex) = name.strip_suffix(".meta") {
                        if let Some(uuid) = hex_to_uuid(hex) {
                            if !active_blobs.contains(&uuid) {
                                let expired = fs::read(&path)
                                    .ok()
                                    .and_then(|raw| serde_json::from_slice::<VaultBlobMeta>(&raw).ok())
                                    .map(|m| now.saturating_sub(m.created_at_ms) >= orphan_grace_ms)
                                    .unwrap_or(true);
                                if expired {
                                    candidate_uuids.insert(uuid);
                                }
                            }
                        }
                    } else if let Some((hex, _)) = name.split_once('_') {
                        // Chunk file with no corresponding `.meta` at all is immediately orphaned
                        if let Some(uuid) = hex_to_uuid(hex) {
                            if !active_blobs.contains(&uuid)
                                && !self.blobs_dir.join(format!("{hex}.meta")).exists()
                            {
                                candidate_uuids.insert(uuid);
                            }
                        }
                    }
                }
            }
        }

        let mut wiped = 0;
        for uuid in candidate_uuids {
            if self.secure_wipe_blob(&uuid)? {
                wiped += 1;
            }
        }
        Ok(wiped)
    }

    /// Nuclear fail-closed wipe: overwrites every single frame, metadata file, and media chunk
    /// across the entire `tmpfs` vault with zeros, truncates, and unlinks them.
    pub fn secure_wipe_entire_vault(&self) -> Result<usize, VaultError> {
        let mut count = 0usize;
        for dir in [&self.frames_dir, &self.blobs_dir] {
            if let Ok(entries) = fs::read_dir(dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if path.is_file() {
                        let _ = secure_wipe_file(&path);
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }

    /// Count total files remaining in `frames/` and `blobs/` (used for Watchdog audits & tests).
    pub fn total_stored_files(&self) -> usize {
        let mut count = 0usize;
        for dir in [&self.frames_dir, &self.blobs_dir] {
            if let Ok(entries) = fs::read_dir(dir) {
                count += entries.flatten().filter(|e| e.path().is_file()).count();
            }
        }
        count
    }
}

/// Write data into a temporary file inside the same `tmpfs` folder and atomically rename,
/// preventing the Watchdog from ever reading a half-written JSON metadata file.
fn write_atomic_file(target: &Path, data: &[u8]) -> Result<(), VaultError> {
    let mut rnd = [0u8; 8];
    let _ = getrandom::getrandom(&mut rnd);
    let tmp_name = format!(
        ".tmp_{:x}",
        u64::from_be_bytes(rnd)
    );
    let tmp_path = target
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(tmp_name);

    {
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&tmp_path)?;
        file.write_all(data)?;
        file.flush()?;
    }

    fs::rename(&tmp_path, target)?;
    Ok(())
}

/// Overwrite every byte of a `tmpfs` file with zeros in RAM, truncate to 0 bytes, and unlink.
pub fn secure_wipe_file(path: &Path) -> Result<(), VaultError> {
    if let Ok(metadata) = fs::metadata(path) {
        let len = metadata.len() as usize;
        if len > 0 {
            if let Ok(mut file) = OpenOptions::new().write(true).open(path) {
                let _ = file.seek(SeekFrom::Start(0));
                let zero_buf = [0u8; 8192];
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(zero_buf.len());
                    if file.write_all(&zero_buf[..chunk]).is_err() {
                        break;
                    }
                    remaining -= chunk;
                }
                let _ = file.flush();
                let _ = file.set_len(0);
            }
        }
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(VaultError::Io(e)),
    }
}
