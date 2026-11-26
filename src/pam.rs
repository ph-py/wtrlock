//! Safe, minimal FFI wrapper over `libpam` for user password authentication.
//!
//! Security principles applied:
//! - Minimize Data Exposure (Kohnfelder, Ch. 3): password bytes are copied only
//!   into the C buffer required by PAM's conversation contract, and wiped on error.
//! - Least Information (Kohnfelder, Ch. 4; Saikali, Ch. 14): returns coarse-grained
//!   results (`Authenticated` / `Denied` / `Error`) without leaking PAM internals.
//! - Fail Securely: always calls `pam_end` via RAII guard.

use std::ffi::{c_char, c_int, c_void, CString};
use std::ptr;

const PAM_SUCCESS: c_int = 0;
const PAM_BUF_ERR: c_int = 5;
const PAM_CONV_ERR: c_int = 19;
const PAM_SILENT: c_int = 0x8000;

const PAM_PROMPT_ECHO_OFF: c_int = 1;
const PAM_PROMPT_ECHO_ON: c_int = 2;
const PAM_ERROR_MSG: c_int = 3;
const PAM_TEXT_INFO: c_int = 4;

#[repr(C)]
struct PamHandle {
    _private: [u8; 0],
}

#[repr(C)]
struct PamMessage {
    msg_style: c_int,
    msg: *const c_char,
}

#[repr(C)]
struct PamResponse {
    resp: *mut c_char,
    resp_retcode: c_int,
}

type PamConvFn = unsafe extern "C" fn(
    num_msg: c_int,
    msg: *const *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int;

#[repr(C)]
struct PamConv {
    conv: Option<PamConvFn>,
    appdata_ptr: *mut c_void,
}

#[link(name = "pam")]
extern "C" {
    fn pam_start(
        service_name: *const c_char,
        user: *const c_char,
        pam_conversation: *const PamConv,
        pamh: *mut *mut PamHandle,
    ) -> c_int;

    fn pam_authenticate(pamh: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_acct_mgmt(pamh: *mut PamHandle, flags: c_int) -> c_int;
    fn pam_end(pamh: *mut PamHandle, pam_status: c_int) -> c_int;
}

/// Outcome of a PAM authentication attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthOutcome {
    Authenticated,
    Denied,
    SystemError,
}

struct ConvContext<'a> {
    password: &'a [u8],
}

/// RAII guard ensuring `pam_end` is always called.
struct PamSession {
    handle: *mut PamHandle,
    last_status: c_int,
}

impl Drop for PamSession {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            // SAFETY: `self.handle` was initialized by `pam_start`.
            unsafe {
                pam_end(self.handle, self.last_status);
            }
            self.handle = ptr::null_mut();
        }
    }
}

/// PAM conversation callback.
///
/// # Safety
/// Called by `libpam` following the Linux-PAM conversation ABI. Allocates response
/// structures with `libc::calloc`/`libc::malloc` as required by `libpam`, which
/// takes ownership and frees them via `free(3)`.
unsafe extern "C" fn pam_conversation(
    num_msg: c_int,
    msg: *const *const PamMessage,
    resp: *mut *mut PamResponse,
    appdata_ptr: *mut c_void,
) -> c_int {
    if num_msg <= 0 || msg.is_null() || resp.is_null() || appdata_ptr.is_null() {
        return PAM_CONV_ERR;
    }

    let Ok(count) = usize::try_from(num_msg) else {
        return PAM_CONV_ERR;
    };

    // SAFETY: Caller guarantees `appdata_ptr` points to a live `ConvContext`.
    let ctx = unsafe { &*(appdata_ptr.cast::<ConvContext<'_>>()) };

    // SAFETY: `calloc` returns zero-initialized memory owned by libpam on PAM_SUCCESS.
    let responses = unsafe { libc::calloc(count, std::mem::size_of::<PamResponse>()) }
        .cast::<PamResponse>();
    if responses.is_null() {
        return PAM_BUF_ERR;
    }

    for i in 0..count {
        // SAFETY: `msg` has `count` elements per PAM contract.
        let msg_ptr = unsafe { *msg.add(i) };
        if msg_ptr.is_null() {
            unsafe { cleanup_responses(responses, count) };
            return PAM_CONV_ERR;
        }
        let style = unsafe { (*msg_ptr).msg_style };

        match style {
            PAM_PROMPT_ECHO_OFF => {
                let Some(alloc_len) = ctx.password.len().checked_add(1) else {
                    unsafe { cleanup_responses(responses, count) };
                    return PAM_BUF_ERR;
                };
                // SAFETY: `malloc` allocates `password.len() + 1` bytes for NUL-terminated copy.
                let buf = unsafe { libc::malloc(alloc_len) }.cast::<u8>();
                if buf.is_null() {
                    unsafe { cleanup_responses(responses, count) };
                    return PAM_BUF_ERR;
                }
                // SAFETY: `buf` is valid for `alloc_len` bytes and does not overlap `ctx.password`.
                unsafe {
                    ptr::copy_nonoverlapping(ctx.password.as_ptr(), buf, ctx.password.len());
                    *buf.add(ctx.password.len()) = 0;
                    (*responses.add(i)).resp = buf.cast::<c_char>();
                    (*responses.add(i)).resp_retcode = 0;
                }
            }
            PAM_PROMPT_ECHO_ON | PAM_ERROR_MSG | PAM_TEXT_INFO => {
                // No response required for informational prompts.
            }
            _ => {
                unsafe { cleanup_responses(responses, count) };
                return PAM_CONV_ERR;
            }
        }
    }

    // SAFETY: `resp` is non-null per initial check.
    unsafe {
        *resp = responses;
    }
    PAM_SUCCESS
}

/// Wipes and frees partially allocated PAM response buffers on conversation error.
unsafe fn cleanup_responses(responses: *mut PamResponse, count: usize) {
    for i in 0..count {
        let entry = unsafe { &mut *responses.add(i) };
        if !entry.resp.is_null() {
            let len = unsafe { libc::strlen(entry.resp) };
            // SAFETY: Volatile zeroing before freeing sensitive password bytes.
            for j in 0..len {
                unsafe {
                    ptr::write_volatile(entry.resp.add(j), 0);
                }
            }
            unsafe {
                libc::free(entry.resp.cast::<c_void>());
            }
            entry.resp = ptr::null_mut();
        }
    }
    unsafe {
        libc::free(responses.cast::<c_void>());
    }
}

/// Authenticates `username` with `password` against `service` via PAM.
#[must_use]
pub fn authenticate(service: &str, username: &str, password: &[u8]) -> AuthOutcome {
    if username.is_empty() || service.is_empty() || password.contains(&0) {
        return AuthOutcome::Denied;
    }

    let Ok(c_service) = CString::new(service) else {
        return AuthOutcome::SystemError;
    };
    let Ok(c_user) = CString::new(username) else {
        return AuthOutcome::SystemError;
    };

    let mut ctx = ConvContext { password };
    let conv = PamConv {
        conv: Some(pam_conversation),
        appdata_ptr: ptr::addr_of_mut!(ctx).cast::<c_void>(),
    };

    let mut handle: *mut PamHandle = ptr::null_mut();
    // SAFETY: All pointers are valid for the duration of `pam_start`.
    let start_rc = unsafe { pam_start(c_service.as_ptr(), c_user.as_ptr(), &conv, &mut handle) };
    if start_rc != PAM_SUCCESS || handle.is_null() {
        return AuthOutcome::SystemError;
    }

    let mut session = PamSession {
        handle,
        last_status: start_rc,
    };

    // SAFETY: `session.handle` is a valid PAM handle; `conv` and `ctx` remain alive.
    let auth_rc = unsafe { pam_authenticate(session.handle, PAM_SILENT) };
    session.last_status = auth_rc;
    if auth_rc != PAM_SUCCESS {
        return AuthOutcome::Denied;
    }

    // Verify account validity (not expired/locked).
    let acct_rc = unsafe { pam_acct_mgmt(session.handle, PAM_SILENT) };
    session.last_status = acct_rc;
    if acct_rc != PAM_SUCCESS {
        return AuthOutcome::Denied;
    }

    AuthOutcome::Authenticated
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty_user_or_nul_password_without_calling_pam() {
        assert_eq!(authenticate("login", "", b"secret"), AuthOutcome::Denied);
        assert_eq!(authenticate("", "alice", b"secret"), AuthOutcome::Denied);
        assert_eq!(
            authenticate("login", "alice", b"bad\0pass"),
            AuthOutcome::Denied
        );
    }
}
