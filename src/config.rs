//! CLI parsing and strict allowlist input validation.
//!
//! Security principles applied:
//! - Allowlists over Blocklists (Kohnfelder, Ch. 4 & 10)
//! - Untrusted Input validation & explicit length bounds (Kohnfelder, Ch. 10)
//! - Secure by Default (Kohnfelder, Ch. 4)

use clap::Parser;
use std::fmt;

/// Maximum length for XKB layout/variant names.
pub const MAX_XKB_NAME_LEN: usize = 32;

/// Maximum length for PAM service names.
pub const MAX_PAM_SERVICE_LEN: usize = 64;

/// Maximum length for POSIX usernames.
pub const MAX_USERNAME_LEN: usize = 64;

/// Maximum timeout in seconds (24 hours) to prevent integer overflow / absurd values.
pub const MAX_TIMEOUT_SECS: u64 = 86_400;

/// Raw command-line arguments parsed by `clap`.
#[derive(Parser, Debug, Clone)]
#[command(
    name = "wtrlock",
    version,
    about = "Bloqueio transparente de teclado e mouse no Wayland (inspirado no xtrlock)"
)]
pub struct RawCli {
    /// Layout XKB do teclado (ex.: us, br)
    #[arg(long, default_value = "us")]
    pub layout: String,

    /// Variante do layout XKB (ex.: abnt2, intl)
    #[arg(long, default_value = "")]
    pub variant: String,

    /// Usuário cuja senha destrava (permitido apenas quando invocado diretamente como root)
    #[arg(long)]
    pub user: Option<String>,

    /// Serviço PAM utilizado na autenticação
    #[arg(long, default_value = "login")]
    pub pam_service: String,

    /// Destrava automaticamente após N segundos (0 = sem limite; máx. 86400)
    #[arg(long, default_value_t = 0)]
    pub timeout: u64,

    /// Não tenta elevar automaticamente via pkexec (exige execução direta como root)
    #[arg(long)]
    pub no_pkexec: bool,
}

/// Validated, immutable runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedConfig {
    pub layout: String,
    pub variant: String,
    pub requested_user: Option<String>,
    pub pam_service: String,
    pub timeout_secs: u64,
    pub no_pkexec: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidLayout,
    InvalidVariant,
    InvalidPamService,
    InvalidUsername,
    TimeoutOutOfRange,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLayout => write!(
                f,
                "Layout XKB inválido (use 1..={MAX_XKB_NAME_LEN} caracteres em [a-zA-Z0-9_-])."
            ),
            Self::InvalidVariant => write!(
                f,
                "Variante XKB inválida (use até {MAX_XKB_NAME_LEN} caracteres em [a-zA-Z0-9_-])."
            ),
            Self::InvalidPamService => write!(
                f,
                "Serviço PAM inválido (use 1..={MAX_PAM_SERVICE_LEN} caracteres em [a-zA-Z0-9_.-], sem '/')."
            ),
            Self::InvalidUsername => write!(
                f,
                "Nome de usuário inválido (use 1..={MAX_USERNAME_LEN} caracteres POSIX seguros)."
            ),
            Self::TimeoutOutOfRange => write!(
                f,
                "Timeout fora do intervalo permitido (0..={MAX_TIMEOUT_SECS} segundos)."
            ),
        }
    }
}

impl std::error::Error for ConfigError {}

impl ValidatedConfig {
    /// Validates raw CLI inputs against strict allowlists before any privileged action.
    pub fn try_from_raw(raw: RawCli) -> Result<Self, ConfigError> {
        if !is_valid_xkb_identifier(&raw.layout, false) {
            return Err(ConfigError::InvalidLayout);
        }
        if !is_valid_xkb_identifier(&raw.variant, true) {
            return Err(ConfigError::InvalidVariant);
        }
        if !is_valid_pam_service(&raw.pam_service) {
            return Err(ConfigError::InvalidPamService);
        }
        if let Some(ref user) = raw.user {
            if !is_valid_username(user) {
                return Err(ConfigError::InvalidUsername);
            }
        }
        if raw.timeout > MAX_TIMEOUT_SECS {
            return Err(ConfigError::TimeoutOutOfRange);
        }

        Ok(Self {
            layout: raw.layout,
            variant: raw.variant,
            requested_user: raw.user,
            pam_service: raw.pam_service,
            timeout_secs: raw.timeout,
            no_pkexec: raw.no_pkexec,
        })
    }
}

/// Allowlist for XKB layout/variant identifiers: `[a-zA-Z0-9_-]`.
fn is_valid_xkb_identifier(value: &str, allow_empty: bool) -> bool {
    if value.is_empty() {
        return allow_empty;
    }
    if value.len() > MAX_XKB_NAME_LEN {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Allowlist for PAM service names: prevents path traversal (`..`, `/`) and NUL bytes.
fn is_valid_pam_service(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_PAM_SERVICE_LEN {
        return false;
    }
    if value.starts_with('.') || value.contains("..") {
        return false;
    }
    value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Allowlist for POSIX usernames: `[a-z_][a-z0-9_.-]*` (rejects NUL, whitespace, slashes, `-` prefix).
fn is_valid_username(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_USERNAME_LEN {
        return false;
    }
    let bytes = value.as_bytes();
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-' || b == b'.')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_raw() -> RawCli {
        RawCli {
            layout: "br".to_string(),
            variant: "abnt2".to_string(),
            user: None,
            pam_service: "login".to_string(),
            timeout: 0,
            no_pkexec: false,
        }
    }

    #[test]
    fn accepts_valid_defaults() {
        let cfg = ValidatedConfig::try_from_raw(default_raw());
        assert!(cfg.is_ok());
    }

    #[test]
    fn rejects_empty_or_malicious_layout() {
        for bad in ["", "../etc", "br;rm", "br\0us", &"a".repeat(MAX_XKB_NAME_LEN + 1)] {
            let mut raw = default_raw();
            raw.layout = bad.to_string();
            assert_eq!(
                ValidatedConfig::try_from_raw(raw),
                Err(ConfigError::InvalidLayout),
                "layout should be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_pam_path_traversal() {
        for bad in ["", "../shadow", "/etc/pam.d/login", ".hidden", "login\0x", "a/b"] {
            let mut raw = default_raw();
            raw.pam_service = bad.to_string();
            assert_eq!(
                ValidatedConfig::try_from_raw(raw),
                Err(ConfigError::InvalidPamService),
                "pam_service should be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_invalid_usernames() {
        for bad in ["", "-root", "Root", "user name", "a/b", "root\0", &"a".repeat(MAX_USERNAME_LEN + 1)] {
            let mut raw = default_raw();
            raw.user = Some(bad.to_string());
            assert_eq!(
                ValidatedConfig::try_from_raw(raw),
                Err(ConfigError::InvalidUsername),
                "username should be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_excessive_timeout() {
        let mut raw = default_raw();
        raw.timeout = MAX_TIMEOUT_SECS + 1;
        assert_eq!(
            ValidatedConfig::try_from_raw(raw),
            Err(ConfigError::TimeoutOutOfRange)
        );
    }
}
