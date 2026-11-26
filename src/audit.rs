//! Security auditing via `syslog` without ever logging secrets.
//!
//! Security principles applied:
//! - Gold Standard: Auditing (Kohnfelder, Ch. 1)
//! - Least Information / Never log credentials (Saikali, Ch. 14)

use std::ffi::CString;

/// Lightweight RAII syslog logger using `LOG_AUTH`.
#[derive(Debug)]
pub struct AuditLogger {
    _ident: CString,
}

impl AuditLogger {
    #[must_use]
    pub fn open() -> Self {
        let ident = CString::new("wtrlock").unwrap_or_default();
        // SAFETY: `ident` lives for the entire lifetime of `AuditLogger`, which
        // calls `closelog()` in `Drop`.
        unsafe {
            libc::openlog(ident.as_ptr(), libc::LOG_PID, libc::LOG_AUTH);
        }
        Self { _ident: ident }
    }

    pub fn notice(&self, message: &str) {
        self.log(libc::LOG_NOTICE, message);
    }

    pub fn warning(&self, message: &str) {
        self.log(libc::LOG_WARNING, message);
    }

    fn log(&self, priority: libc::c_int, message: &str) {
        let Ok(c_msg) = CString::new(message) else {
            return;
        };
        let Ok(fmt) = CString::new("%s") else {
            return;
        };
        // SAFETY: Format string is a static `"%s"`, preventing format-string vulnerabilities.
        unsafe {
            libc::syslog(priority, fmt.as_ptr(), c_msg.as_ptr());
        }
    }
}

impl Drop for AuditLogger {
    fn drop(&mut self) {
        // SAFETY: Matches `openlog` called in `Self::open`.
        unsafe {
            libc::closelog();
        }
    }
}
