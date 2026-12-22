use std::path::Path;
use thiserror::Error;

/// Errors raised when the host operating system fails strict zero-disk
/// or memory-protection requirements.
#[derive(Debug, Error)]
pub enum HardeningError {
    #[error("failed to disable core dumps (RLIMIT_CORE / PR_SET_DUMPABLE): {0}")]
    CoreDumpDisableFailed(String),

    #[error("failed to lock process RAM pages (mlockall): {0}")]
    MemoryLockFailed(String),

    #[error("active Linux swap detected ({0}); refusing to run to prevent disk leakage")]
    ActiveSwapDetected(String),

    #[error("vault directory '{0}' is not mounted on RAM-backed tmpfs/ramfs")]
    NotTmpfsMount(String),

    #[error("I/O error during OS hardening check: {0}")]
    Io(#[from] std::io::Error),
}

/// Controls how strictly OS-level zero-disk guards are enforced at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningProfile {
    /// Absolute-edge production mode:
    /// - Disables core dumps & ptrace attachment
    /// - Locks all process RAM via `mlockall`
    /// - Refuses to start if Linux swap is enabled
    /// - Refuses to start unless `vault_dir` is mounted on `tmpfs` or `ramfs`
    StrictProduction,

    /// Development / CI test mode:
    /// Applies best-effort core-dump disabling without requiring root/CAP_IPC_LOCK
    /// or a dedicated `mount -t tmpfs` volume.
    LocalTest,
}

/// Apply all OS-level anti-forensics protections prior to handling any network traffic.
pub fn enforce_process_hardening(
    vault_dir: &Path,
    profile: HardeningProfile,
) -> Result<(), HardeningError> {
    disable_core_dumps(profile)?;
    lock_process_memory(profile)?;
    verify_no_swap(profile)?;
    verify_tmpfs_mount(vault_dir, profile)?;
    Ok(())
}

/// Disable OS core dumps (`RLIMIT_CORE = 0`) and Linux `PR_SET_DUMPABLE = 0`
/// so a crash or external `ptrace` cannot dump RAM contents to disk.
#[cfg(target_os = "linux")]
fn disable_core_dumps(profile: HardeningProfile) -> Result<(), HardeningError> {
    let rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    let rc_rlim = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
    if rc_rlim != 0 && profile == HardeningProfile::StrictProduction {
        return Err(HardeningError::CoreDumpDisableFailed(
            std::io::Error::last_os_error().to_string(),
        ));
    }

    let rc_prctl = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc_prctl != 0 && profile == HardeningProfile::StrictProduction {
        return Err(HardeningError::CoreDumpDisableFailed(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn disable_core_dumps(_profile: HardeningProfile) -> Result<(), HardeningError> {
    #[cfg(unix)]
    {
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &rlim) };
    }
    Ok(())
}

/// Lock all current and future virtual memory pages into physical RAM (`mlockall`)
/// so the OS kernel can never page buffers to swap space.
#[cfg(target_os = "linux")]
fn lock_process_memory(profile: HardeningProfile) -> Result<(), HardeningError> {
    if profile == HardeningProfile::LocalTest {
        return Ok(());
    }
    let rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
    if rc != 0 {
        return Err(HardeningError::MemoryLockFailed(
            std::io::Error::last_os_error().to_string(),
        ));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn lock_process_memory(_profile: HardeningProfile) -> Result<(), HardeningError> {
    Ok(())
}

/// Inspect `/proc/swaps` on Linux and abort if any swap file or partition is active.
#[cfg(target_os = "linux")]
fn verify_no_swap(profile: HardeningProfile) -> Result<(), HardeningError> {
    if profile == HardeningProfile::LocalTest {
        return Ok(());
    }
    let swaps = std::fs::read_to_string("/proc/swaps")?;
    // First line is header: "Filename Type Size Used Priority"
    let active_lines: Vec<&str> = swaps
        .lines()
        .skip(1)
        .filter(|line| !line.trim().is_empty())
        .collect();
    if !active_lines.is_empty() {
        return Err(HardeningError::ActiveSwapDetected(active_lines.join("; ")));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_no_swap(_profile: HardeningProfile) -> Result<(), HardeningError> {
    Ok(())
}

/// Verify via `statfs(2)` that the shared vault directory resides strictly on Linux
/// `TMPFS_MAGIC` (`0x01021994`) or `RAMFS_MAGIC` (`0x858458f6`), guaranteeing zero SSD/HDD writes.
#[cfg(target_os = "linux")]
fn verify_tmpfs_mount(vault_dir: &Path, profile: HardeningProfile) -> Result<(), HardeningError> {
    if profile == HardeningProfile::LocalTest {
        return Ok(());
    }
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const TMPFS_MAGIC: i64 = 0x0102_1994;
    const RAMFS_MAGIC: i64 = 0x8584_58f6;

    let c_path = CString::new(vault_dir.as_os_str().as_bytes())
        .map_err(|_| HardeningError::NotTmpfsMount(vault_dir.display().to_string()))?;

    let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(HardeningError::Io(std::io::Error::last_os_error()));
    }

    let fs_type = stat.f_type as i64;
    if fs_type != TMPFS_MAGIC && fs_type != RAMFS_MAGIC {
        return Err(HardeningError::NotTmpfsMount(format!(
            "{} (detected f_type=0x{:x}, expected TMPFS 0x{:x})",
            vault_dir.display(),
            fs_type,
            TMPFS_MAGIC
        )));
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn verify_tmpfs_mount(_vault_dir: &Path, _profile: HardeningProfile) -> Result<(), HardeningError> {
    Ok(())
}
