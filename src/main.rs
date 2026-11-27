//! `wtrlock` — Transparent Wayland keyboard and pointer locker inspired by `xtrlock`.
//!
//! Entry point orchestrating process hardening, privilege boundary resolution,
//! exclusive `evdev` capture, XKB+Compose decoding, and PAM authentication.

mod audit;
mod config;
mod input;
mod pam;
mod privilege;
mod secret;
mod xkb;

use audit::AuditLogger;
use clap::Parser;
use config::{RawCli, ValidatedConfig};
use input::InputManager;
use pam::AuthOutcome;
use secret::SecretBuffer;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};
use xkb::{KeyAction, XkbDecoder};

/// Global flag flipped by `SIGINT`/`SIGTERM`/`SIGHUP` to trigger clean RAII unlock.
static TERMINATE_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Delay after a failed authentication attempt (anti-brute-force throttling).
const FAILED_AUTH_DELAY: Duration = Duration::from_millis(500);

/// Poll slice duration in milliseconds (allows checking signals and `--timeout`).
const POLL_SLICE_MS: libc::c_int = 200;

extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    TERMINATE_REQUESTED.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: `handle_termination_signal` is async-signal-safe (only performs an
    // atomic store).
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as usize;
        libc::sigemptyset(&mut sa.sa_mask);
        sa.sa_flags = 0;

        for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
}

fn main() -> ExitCode {
    // 1. Harden process immediately (disable core dumps & ptrace attachment).
    if let Err(err) = privilege::harden_process() {
        eprintln!("Erro de hardening inicial: {err}");
        return ExitCode::FAILURE;
    }

    // 2. Parse and strictly validate CLI arguments (Allowlists over Blocklists).
    let raw_cli = RawCli::parse();
    let config = match ValidatedConfig::try_from_raw(raw_cli) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("Erro de configuração: {err}");
            return ExitCode::from(2);
        }
    };

    // 3. Elevate via `pkexec` if running unprivileged.
    if !privilege::is_root() {
        if config.no_pkexec {
            eprintln!("Erro: execute como root ou remova --no-pkexec para elevar via pkexec.");
            return ExitCode::FAILURE;
        }
        if let Err(err) = privilege::exec_with_pkexec(&config) {
            eprintln!("Erro ao elevar privilégios: {err}");
            return ExitCode::FAILURE;
        }
    }

    // 4. Resolve authentication identity across the privilege boundary (blocks Confused Deputy).
    let identity = match privilege::resolve_identity(&config) {
        Ok(id) => id,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    // 4b. Prevent concurrent instances (e.g. double-pressed keyboard shortcut) from racing on evdev grabs.
    let _instance_lock = match privilege::InstanceLock::try_acquire() {
        Ok(Some(lock)) => lock,
        Ok(None) => {
            eprintln!("wtrlock já está em execução.");
            return ExitCode::SUCCESS;
        }
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    // 5. Initialize XKB decoder before locking devices (Fail Securely on bad layout).
    let mut decoder = match XkbDecoder::new(&config.layout, &config.variant) {
        Ok(dec) => dec,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
    };

    install_signal_handlers();
    let audit = AuditLogger::open();

    // 6. Grab all keyboards and pointers (RAII guarantees ungrab on drop).
    let mut input_mgr = match InputManager::lock_all() {
        Ok(mgr) => mgr,
        Err(err) => {
            eprintln!("Falha ao travar dispositivos de entrada: {err}");
            return ExitCode::FAILURE;
        }
    };

    if input_mgr.keyboard_count() == 0 {
        eprintln!("Nenhum teclado encontrado para travar. Abortando sem manter bloqueio.");
        return ExitCode::FAILURE;
    }

    let (mut last_caps, mut last_num) = input_mgr.detect_initial_leds();
    decoder.sync_leds(last_caps, last_num);

    audit.notice(&format!(
        "Screen locked for user '{}' ({} devices grabbed).",
        identity.target_user,
        input_mgr.device_count()
    ));
    eprintln!("wtrlock: dispositivos travados. Digite sua senha + Enter para destravar.");

    let deadline = if config.timeout_secs > 0 {
        Some(Instant::now() + Duration::from_secs(config.timeout_secs))
    } else {
        None
    };

    let mut secret = SecretBuffer::new();

    // 7. Main event loop: read grabbed devices + hotplug events until authenticated.
    loop {
        if TERMINATE_REQUESTED.load(Ordering::SeqCst) {
            audit.warning("Termination signal received; releasing input lock cleanly.");
            break;
        }

        if let Some(limit) = deadline {
            if Instant::now() >= limit {
                audit.notice("Lock timeout expired; releasing input lock.");
                break;
            }
        }

        let dev_fds = input_mgr.device_fds();
        let monitor_fd = input_mgr.monitor_fd();

        let mut poll_fds: Vec<libc::pollfd> = Vec::with_capacity(dev_fds.len() + 1);
        for &(fd, _) in &dev_fds {
            poll_fds.push(libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let monitor_idx = if let Some(mfd) = monitor_fd {
            let idx = poll_fds.len();
            poll_fds.push(libc::pollfd {
                fd: mfd,
                events: libc::POLLIN,
                revents: 0,
            });
            Some(idx)
        } else {
            None
        };

        // SAFETY: `poll_fds` is a valid contiguous slice of `libc::pollfd`.
        let ready = unsafe {
            libc::poll(
                poll_fds.as_mut_ptr(),
                poll_fds.len() as libc::nfds_t,
                POLL_SLICE_MS,
            )
        };
        if ready <= 0 {
            continue;
        }

        // Handle udev hotplug events first so newly plugged keyboards/mice are grabbed immediately.
        if let Some(idx) = monitor_idx {
            if (poll_fds[idx].revents & libc::POLLIN) != 0 {
                input_mgr.handle_hotplug();
            }
        }

        let mut unlocked = false;
        let mut auth_failed = false;
        for (idx, (_, path)) in dev_fds.iter().enumerate() {
            if (poll_fds[idx].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) == 0 {
                continue;
            }
            for (code, value) in input_mgr.drain_key_events(path) {
                let action = decoder.process_key(code, value);
                let (caps, num) = decoder.led_states();
                if (caps, num) != (last_caps, last_num) {
                    input_mgr.sync_physical_leds(caps, num);
                    last_caps = caps;
                    last_num = num;
                }
                match action {
                    KeyAction::Text(text) => {
                        let _ = secret.push_str(&text);
                    }
                    KeyAction::Backspace => {
                        secret.pop_char();
                    }
                    KeyAction::Escape => {
                        secret.clear();
                    }
                    KeyAction::Enter => {
                        let outcome = pam::authenticate(
                            &identity.pam_service,
                            &identity.target_user,
                            secret.as_bytes(),
                        );
                        // Immediately wipe password memory regardless of outcome.
                        secret.clear();

                        match outcome {
                            AuthOutcome::Authenticated => {
                                audit.notice(&format!(
                                    "Screen unlocked for user '{}'.",
                                    identity.target_user
                                ));
                                unlocked = true;
                                break;
                            }
                            AuthOutcome::Denied | AuthOutcome::SystemError => {
                                // Generic message (Least Information) + anti-brute-force delay.
                                audit.warning(&format!(
                                    "Authentication failed for user '{}'.",
                                    identity.target_user
                                ));
                                let sleep_dur = match deadline {
                                    Some(limit) => limit
                                        .saturating_duration_since(Instant::now())
                                        .min(FAILED_AUTH_DELAY),
                                    None => FAILED_AUTH_DELAY,
                                };
                                if !sleep_dur.is_zero() {
                                    thread::sleep(sleep_dur);
                                }
                                auth_failed = true;
                                break;
                            }
                        }
                    }
                    KeyAction::Ignore => {}
                }
            }
            if unlocked || auth_failed {
                break;
            }
        }

        if auth_failed {
            input_mgr.drain_all_pending_events();
            decoder.reset_depressed_modifiers();
        }

        if unlocked {
            break;
        }
    }

    // `secret` and `input_mgr` are deterministically wiped and ungrabbed on Drop.
    drop(secret);
    drop(input_mgr);
    ExitCode::SUCCESS
}
