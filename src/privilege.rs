//! Privilege hardening, Confused Deputy prevention, and Polkit (`pkexec`) elevation.
//!
//! Security principles applied:
//! - Prevent Confused Deputy (Kohnfelder, Ch. 4): when elevated via `pkexec`
//!   (where Polkit may grant `<allow_active>yes</allow_active>`), NEVER trust
//!   `--user` or arbitrary PAM service overrides from the unprivileged caller.
//!   Always resolve the target user from the kernel/Polkit-supplied `PKEXEC_UID`.
//! - Minimize Data Exposure (Kohnfelder, Ch. 3): disable core dumps and `ptrace`
//!   attachment (`PR_SET_DUMPABLE = 0`, `RLIMIT_CORE = 0`).
//! - Complete Mediation & Least Privilege (Kohnfelder, Ch. 4).

use crate::config::ValidatedConfig;
use std::env;
use std::ffi::{CStr, CString, OsString};
use std::fmt;
use std::os::fd::RawFd;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

/// RAII single-instance lock (`flock`) preventing concurrent `wtrlock` invocations
/// (e.g. accidental double-press of a desktop keyboard shortcut) from racing on `evdev` grabs.
#[derive(Debug)]
pub struct InstanceLock {
    fd: RawFd,
}

impl InstanceLock {
    /// Attempts to acquire an exclusive non-blocking lock on `/run/wtrlock.lock`.
    /// Returns `Ok(None)` if another `wtrlock` instance already holds the lock.
    pub fn try_acquire() -> Result<Option<Self>, String> {
        const LOCK_PATH: &str = "/run/wtrlock.lock";
        let c_path = CString::new(LOCK_PATH).map_err(|e| e.to_string())?;

        // SAFETY: `c_path` is a valid NUL-terminated static path; `O_NOFOLLOW` prevents symlink attacks.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_CREAT | libc::O_RDWR | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600,
            )
        };
        if fd < 0 {
            return Err(format!(
                "Falha ao abrir lockfile {LOCK_PATH}: {}",
                std::io::Error::last_os_error()
            ));
        }

        // SAFETY: `fd` is a valid open file descriptor.
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let err = std::io::Error::last_os_error();
            unsafe {
                libc::close(fd);
            }
            if err.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(None);
            }
            return Err(format!("Falha ao adquirir lock de instância única: {err}"));
        }

        Ok(Some(Self { fd }))
    }
}

impl Drop for InstanceLock {
    fn drop(&mut self) {
        if self.fd >= 0 {
            // SAFETY: Closing `fd` atomically releases the `flock`.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }
}

/// Hardens the current process against memory inspection (`ptrace`, core dumps).
pub fn harden_process() -> Result<(), String> {
    // Disable core dumps so password memory can never be written to disk on crash.
    let zero_rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: Valid pointer to initialized `libc::rlimit`.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_rlim) } != 0 {
        return Err("Falha ao desabilitar core dumps (RLIMIT_CORE).".to_string());
    }

    // Mark process non-dumpable so non-root processes cannot attach via ptrace or read /proc/pid/mem.
    // SAFETY: `PR_SET_DUMPABLE` with argument 0 is a standard Linux prctl call.
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err("Falha ao configurar PR_SET_DUMPABLE=0.".to_string());
    }

    Ok(())
}

/// Returns `true` if the effective UID is root (0).
#[must_use]
pub fn is_root() -> bool {
    // SAFETY: `geteuid` is always safe to call.
    unsafe { libc::geteuid() == 0 }
}

/// Effective authentication policy resolved across the privilege boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedIdentity {
    pub target_user: String,
    pub pam_service: String,
    pub elevated_via_pkexec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PrivilegeError {
    ConfusedDeputyUserOverride,
    ConfusedDeputyPamOverride,
    UnresolvableUid(u32),
    MissingTargetUser,
    InvalidUidEnv,
}

impl fmt::Display for PrivilegeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfusedDeputyUserOverride => write!(
                f,
                "Segurança: --user não é permitido ao executar via pkexec (o usuário é determinado exclusivamente por PKEXEC_UID)."
            ),
            Self::ConfusedDeputyPamOverride => write!(
                f,
                "Segurança: --pam-service customizado não é permitido ao executar via pkexec (use o serviço padrão 'login')."
            ),
            Self::UnresolvableUid(uid) => {
                write!(f, "Não foi possível resolver o usuário para UID {uid}.")
            }
            Self::MissingTargetUser => {
                write!(f, "Não foi possível determinar o usuário alvo para autenticação.")
            }
            Self::InvalidUidEnv => {
                write!(f, "Variável de ambiente de UID (PKEXEC_UID/SUDO_UID) inválida.")
            }
        }
    }
}

impl std::error::Error for PrivilegeError {}

/// Resolves the target user and PAM service safely across trust boundaries.
///
/// Rules:
/// 1. If `PKEXEC_UID` is present (elevated via Polkit):
///    - Reject `--user` and non-default `--pam-service` to eliminate Confused Deputy attacks.
///    - Resolve the target user strictly from `PKEXEC_UID` via `getpwuid`.
/// 2. Otherwise (invoked directly as `root` or via `sudo`):
///    - Allow `--user` if provided; else fall back to `SUDO_UID`, else `geteuid()`.
pub fn resolve_identity(config: &ValidatedConfig) -> Result<ResolvedIdentity, PrivilegeError> {
    let pkexec_uid = env::var("PKEXEC_UID").ok();
    let sudo_uid = env::var("SUDO_UID").ok();
    let euid = unsafe { libc::geteuid() };

    resolve_identity_with_lookup(
        config,
        pkexec_uid.as_deref(),
        sudo_uid.as_deref(),
        euid,
        username_from_uid,
    )
}

fn resolve_identity_with_lookup<F>(
    config: &ValidatedConfig,
    pkexec_uid_env: Option<&str>,
    sudo_uid_env: Option<&str>,
    euid: u32,
    lookup_uid: F,
) -> Result<ResolvedIdentity, PrivilegeError>
where
    F: Fn(u32) -> Option<String>,
{
    if let Some(uid_str) = pkexec_uid_env {
        // Confused Deputy protection: do not allow an unprivileged Polkit caller
        // to redirect authentication to another user or a weaker PAM service.
        if config.requested_user.is_some() {
            return Err(PrivilegeError::ConfusedDeputyUserOverride);
        }
        if config.pam_service != "login" {
            return Err(PrivilegeError::ConfusedDeputyPamOverride);
        }
        let uid: u32 = uid_str.parse().map_err(|_| PrivilegeError::InvalidUidEnv)?;
        let user = lookup_uid(uid).ok_or(PrivilegeError::UnresolvableUid(uid))?;
        return Ok(ResolvedIdentity {
            target_user: user,
            pam_service: "login".to_string(),
            elevated_via_pkexec: true,
        });
    }

    if let Some(ref requested) = config.requested_user {
        return Ok(ResolvedIdentity {
            target_user: requested.clone(),
            pam_service: config.pam_service.clone(),
            elevated_via_pkexec: false,
        });
    }

    if let Some(uid_str) = sudo_uid_env {
        let uid: u32 = uid_str.parse().map_err(|_| PrivilegeError::InvalidUidEnv)?;
        let user = lookup_uid(uid).ok_or(PrivilegeError::UnresolvableUid(uid))?;
        return Ok(ResolvedIdentity {
            target_user: user,
            pam_service: config.pam_service.clone(),
            elevated_via_pkexec: false,
        });
    }

    let user = lookup_uid(euid).ok_or(PrivilegeError::MissingTargetUser)?;
    Ok(ResolvedIdentity {
        target_user: user,
        pam_service: config.pam_service.clone(),
        elevated_via_pkexec: false,
    })
}

/// Looks up a username from a numeric UID using `getpwuid`.
fn username_from_uid(uid: u32) -> Option<String> {
    // SAFETY: `getpwuid` returns a pointer to static storage (or NULL). We only call
    // this during single-threaded startup and immediately copy the C string.
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    // SAFETY: `pw` is non-null and `pw_name` is a NUL-terminated C string.
    let name_ptr = unsafe { (*pw).pw_name };
    if name_ptr.is_null() {
        return None;
    }
    let cstr = unsafe { CStr::from_ptr(name_ptr) };
    cstr.to_str().ok().map(ToOwned::to_owned)
}

/// Builds the sanitized `pkexec` argument vector matching `io.github.wtrlock.policy`.
///
/// Passes only validated flags (`--layout`, `--variant`, `--timeout`, `--no-pkexec`)
/// and NEVER passes `--user` or `--pam-service`, since the privileged child resolves
/// the user exclusively from `PKEXEC_UID`.
#[must_use]
pub fn build_pkexec_args(exe_path: &PathBuf, config: &ValidatedConfig) -> Vec<OsString> {
    let mut args = vec![
        exe_path.as_os_str().to_os_string(),
        OsString::from("--layout"),
        OsString::from(&config.layout),
        OsString::from("--variant"),
        OsString::from(&config.variant),
        OsString::from("--timeout"),
        OsString::from(config.timeout_secs.to_string()),
        OsString::from("--no-pkexec"),
    ];
    if config.layout.is_empty() {
        args.clear();
    }
    args
}

/// Replaces the current unprivileged process with `pkexec <canonical_self> ...`.
pub fn exec_with_pkexec(config: &ValidatedConfig) -> Result<(), String> {
    if config.requested_user.is_some() {
        return Err(PrivilegeError::ConfusedDeputyUserOverride.to_string());
    }
    if config.pam_service != "login" {
        return Err(PrivilegeError::ConfusedDeputyPamOverride.to_string());
    }

    let current_exe = env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|e| format!("Não foi possível resolver o caminho do binário atual: {e}"))?;

    let args = build_pkexec_args(&current_exe, config);
    let err = Command::new("/usr/bin/pkexec").args(&args).exec();
    Err(format!("Falha ao executar /usr/bin/pkexec: {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{RawCli, ValidatedConfig};

    fn make_cfg(user: Option<&str>, pam_service: &str) -> ValidatedConfig {
        ValidatedConfig::try_from_raw(RawCli {
            layout: "br".to_string(),
            variant: "abnt2".to_string(),
            user: user.map(ToOwned::to_owned),
            pam_service: pam_service.to_string(),
            timeout: 15,
            no_pkexec: false,
        })
        .expect("valid test config")
    }

    fn fake_lookup(uid: u32) -> Option<String> {
        match uid {
            0 => Some("root".to_string()),
            1000 => Some("alice".to_string()),
            _ => None,
        }
    }

    #[test]
    fn pkexec_resolves_user_strictly_from_pkexec_uid() {
        let cfg = make_cfg(None, "login");
        let id = resolve_identity_with_lookup(&cfg, Some("1000"), None, 0, fake_lookup)
            .expect("should resolve alice");
        assert_eq!(id.target_user, "alice");
        assert_eq!(id.pam_service, "login");
        assert!(id.elevated_via_pkexec);
    }

    #[test]
    fn pkexec_blocks_confused_deputy_user_override() {
        let cfg = make_cfg(Some("root"), "login");
        let err = resolve_identity_with_lookup(&cfg, Some("1000"), None, 0, fake_lookup);
        assert_eq!(err, Err(PrivilegeError::ConfusedDeputyUserOverride));
    }

    #[test]
    fn pkexec_blocks_confused_deputy_pam_service_override() {
        let cfg = make_cfg(None, "other");
        let err = resolve_identity_with_lookup(&cfg, Some("1000"), None, 0, fake_lookup);
        assert_eq!(err, Err(PrivilegeError::ConfusedDeputyPamOverride));
    }

    #[test]
    fn root_direct_execution_allows_explicit_user_and_pam_service() {
        let cfg = make_cfg(Some("alice"), "wtrlock");
        let id = resolve_identity_with_lookup(&cfg, None, None, 0, fake_lookup)
            .expect("direct root should allow explicit user");
        assert_eq!(id.target_user, "alice");
        assert_eq!(id.pam_service, "wtrlock");
        assert!(!id.elevated_via_pkexec);
    }

    #[test]
    fn sudo_uid_fallback_works_when_no_explicit_user() {
        let cfg = make_cfg(None, "login");
        let id = resolve_identity_with_lookup(&cfg, None, Some("1000"), 0, fake_lookup)
            .expect("sudo fallback");
        assert_eq!(id.target_user, "alice");
        assert!(!id.elevated_via_pkexec);
    }
}
