use std::path::Path;
use thiserror::Error;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningProfile {
    /// Dedicated root/VM host: core dumps off, mlockall, zero swap, TMPFS_MAGIC verified.
    StrictProduction,
    /// Unprivileged cloud container (e.g., Render Docker): core dumps + ptrace off and
    /// mandatory TMPFS_MAGIC verification on /dev/shm (skips CAP_IPC_LOCK mlockall & host swap).
    CloudContainer,
    /// Local developer unit tests.
    LocalTest,
}

impl HardeningProfile {
    pub fn from_env() -> Self {
        match std::env::var("AEGIS_HARDENING_PROFILE")
            .unwrap_or_default()
            .to_lowercase()
            .as_str()
        {
            "strict" => Self::StrictProduction,
            "cloud" => Self::CloudContainer,
            "local" => Self::LocalTest,
            _ => {
                if std::env::var("AEGIS_DEV_MODE").as_deref() == Ok("1") {
                    Self::CloudContainer
                } else {
                    Self::StrictProduction
                }
            }
        }
    }
}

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

#[cfg(target_os = "linux")]
fn lock_process_memory(profile: HardeningProfile) -> Result<(), HardeningError> {
    if profile != HardeningProfile::StrictProduction {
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

#[cfg(target_os = "linux")]
fn verify_no_swap(profile: HardeningProfile) -> Result<(), HardeningError> {
    if profile != HardeningProfile::StrictProduction {
        return Ok(());
    }
    let swaps = std::fs::read_to_string("/proc/swaps")?;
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
