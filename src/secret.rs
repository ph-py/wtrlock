//! Protected in-memory password buffer.
//!
//! Security principles applied:
//! - Minimize Data Exposure (Kohnfelder, Ch. 3 & Ch. 9 "Leaking Memory")
//! - Bounded input length to prevent memory DoS (Kohnfelder, Ch. 10)
//! - Deterministic zeroization via `zeroize` + `mlock` best-effort pinning

use std::fmt;
use zeroize::Zeroize;

/// Hard upper bound on password length in UTF-8 bytes.
pub const MAX_PASSWORD_BYTES: usize = 512;

/// A bounded, `mlock`-pinned password buffer that deterministically wipes its
/// memory on clear and on drop, and never leaks its contents via `Debug`.
pub struct SecretBuffer {
    buf: Box<[u8; MAX_PASSWORD_BYTES]>,
    len: usize,
    locked_in_ram: bool,
}

impl SecretBuffer {
    /// Allocates a fixed-size zeroed buffer and attempts `mlock()` so the kernel
    /// will not swap password bytes to disk.
    #[must_use]
    pub fn new() -> Self {
        let buf = Box::new([0u8; MAX_PASSWORD_BYTES]);
        // SAFETY: `buf` is a heap-allocated, stable address for the lifetime of `Self`.
        let locked_in_ram = unsafe {
            libc::mlock(buf.as_ptr().cast::<libc::c_void>(), MAX_PASSWORD_BYTES) == 0
        };
        Self {
            buf,
            len: 0,
            locked_in_ram,
        }
    }

    /// Appends UTF-8 text into the buffer if within the hard byte limit.
    /// Rejects NUL bytes because PAM expects C strings.
    pub fn push_str(&mut self, text: &str) -> bool {
        if text.is_empty() || text.as_bytes().contains(&0) {
            return false;
        }
        let bytes = text.as_bytes();
        let Some(new_len) = self.len.checked_add(bytes.len()) else {
            return false;
        };
        if new_len > MAX_PASSWORD_BYTES {
            return false;
        }
        self.buf[self.len..new_len].copy_from_slice(bytes);
        self.len = new_len;
        true
    }

    /// Removes the last UTF-8 scalar value (character) and wipes the vacated bytes.
    pub fn pop_char(&mut self) {
        if self.len == 0 {
            return;
        }
        // Walk backwards over UTF-8 continuation bytes (10xxxxxx).
        let mut idx = self.len - 1;
        while idx > 0 && (self.buf[idx] & 0b1100_0000) == 0b1000_0000 {
            idx -= 1;
        }
        self.buf[idx..self.len].zeroize();
        self.len = idx;
    }

    /// Returns the active password slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    #[cfg(test)]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Deterministically wipes all bytes in the buffer.
    pub fn clear(&mut self) {
        self.buf.zeroize();
        self.len = 0;
    }
}

impl Default for SecretBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for SecretBuffer {
    fn drop(&mut self) {
        self.buf.zeroize();
        self.len = 0;
        if self.locked_in_ram {
            // SAFETY: Matches the exact pointer and length passed to `mlock`.
            unsafe {
                libc::munlock(self.buf.as_ptr().cast::<libc::c_void>(), MAX_PASSWORD_BYTES);
            }
        }
    }
}

impl fmt::Debug for SecretBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretBuffer")
            .field("len", &self.len)
            .field("locked_in_ram", &self.locked_in_ram)
            .field("buf", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pushes_and_pops_utf8_characters_cleanly() {
        let mut secret = SecretBuffer::new();
        assert!(secret.push_str("a"));
        assert!(secret.push_str("ã")); // 2-byte UTF-8
        assert!(secret.push_str("€")); // 3-byte UTF-8
        assert_eq!(secret.as_bytes(), "aã€".as_bytes());

        secret.pop_char();
        assert_eq!(secret.as_bytes(), "aã".as_bytes());
        // Vacated bytes must be wiped immediately
        assert!(secret.buf[secret.len..].iter().all(|&b| b == 0));

        secret.pop_char();
        assert_eq!(secret.as_bytes(), b"a");
        assert!(secret.buf[secret.len..].iter().all(|&b| b == 0));
    }

    #[test]
    fn enforces_max_length_and_rejects_nul() {
        let mut secret = SecretBuffer::new();
        assert!(!secret.push_str("abc\0def"));
        assert!(secret.is_empty());

        let chunk = "A".repeat(MAX_PASSWORD_BYTES);
        assert!(secret.push_str(&chunk));
        assert!(!secret.push_str("B")); // overflow prevented
        assert_eq!(secret.as_bytes().len(), MAX_PASSWORD_BYTES);
    }

    #[test]
    fn clear_zeroizes_entire_buffer_and_debug_redacts() {
        let mut secret = SecretBuffer::new();
        assert!(secret.push_str("SuperSecret123!"));
        let debug_repr = format!("{secret:?}");
        assert!(!debug_repr.contains("SuperSecret123!"));
        assert!(debug_repr.contains("[REDACTED]"));

        secret.clear();
        assert!(secret.is_empty());
        assert!(secret.buf.iter().all(|&b| b == 0));
    }
}
