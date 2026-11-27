# wtrlock

> Transparent keyboard and pointer locker for **Wayland** — inspired by the classic `xtrlock`, written in **Rust** with a security-first design.

*Leia esta documentação em [Português (Brasil)](README.pt-BR.md).*

`wtrlock` exclusively grabs all input devices (keyboards, keypads, mice, touchpads, and touchscreens) while keeping the screen fully visible, and only unlocks once you type your user password validated via **PAM**.

---

## Key Features

- **Compositor-independent on Wayland**: operates directly via `evdev` (`/dev/input/event*`) with `EVIOCGRAB` and guaranteed RAII (`Drop`) release.
- **Instant locking via Polkit (`pkexec`)**: with [io.github.wtrlock.policy](io.github.wtrlock.policy) installed, locking happens immediately in the active local session without prompting for an administrator password.
- **Real-time hotplug monitoring (`udev`)**: any keyboard or pointer plugged in *while the system is locked* is grabbed automatically; disconnects are handled cleanly.
- **Full XKB keyboard support (`libxkbcommon`)**:
  - Layouts and variants (`br`, `us`, `abnt2`, `intl`, etc.).
  - Dead keys / Compose support (`~`, `^`, `´`, `` ` `` — e.g. `ã`, `ê`, `á`).
  - Automatic synchronization of **Caps Lock** and **Num Lock** with physical keyboard LEDs (at startup and in real time while locked).
  - Waits briefly for keys held during invocation (`Enter`, `Super+L`) to be released before grabbing.
- **PAM authentication (`libpam`)** with `syslog` (`LOG_AUTH`) auditing.

---

## Installation

### 1. Install dependencies

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y build-essential pkg-config cargo rustc pkexec libpam0g-dev libxkbcommon-dev libudev-dev

# Fedora
sudo dnf install gcc pkgconf-pkg-config cargo rust polkit pam-devel libxkbcommon-devel systemd-devel

# Arch Linux
sudo pacman -S base-devel pkgconf rust polkit pam libxkbcommon systemd-libs
```

> **Note (Debian/Ubuntu):** the legacy `policykit-1` package has been replaced by `pkexec`.

### 2. Build and test

```bash
cargo test
cargo build --release
```

### 3. Install system-wide (with Polkit policy)

```bash
sudo install -m 0755 target/release/wtrlock /usr/local/bin/wtrlock
sudo install -m 0644 io.github.wtrlock.policy /usr/share/polkit-1/actions/io.github.wtrlock.policy
```

---

## Usage

For your first test, use `--timeout` to guarantee automatic unlock:

```bash
wtrlock --timeout 20
```

For daily use, run `wtrlock` directly or bind `/usr/local/bin/wtrlock` to a keyboard shortcut in your desktop environment or compositor (GNOME, KDE, Sway, Hyprland, etc.).

### Controls while locked

- **Type your password + `Enter`**: authenticates via PAM and unlocks all input devices.
- **`Backspace`**: deletes the last UTF-8 character (immediately zeroizing the vacated bytes).
- **`Esc`**: clears and zeroizes the entire password buffer.

### Command-line options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--layout <LAYOUT>` | `us` | XKB keyboard layout (e.g. `us`, `br`). |
| `--variant <VARIANT>` | `""` | XKB layout variant (e.g. `abnt2`, `intl`). |
| `--user <USER>` | session user | Target user (allowed **only** when invoked directly as `root`; blocked via `pkexec`). |
| `--pam-service <SERVICE>` | `login` | PAM service (custom value allowed **only** as `root`; `pkexec` always enforces `login`). |
| `--timeout <SECONDS>` | `0` (no limit) | Automatically unlocks after `N` seconds (max `86400`). |
| `--no-pkexec` | disabled | Do not attempt automatic elevation via `pkexec` (requires running directly as `root`). |

Example using the US International layout:

```bash
wtrlock --layout us --variant intl
```

---

## Auditing (Logs)

Lock, unlock, and authentication failure events are recorded via `syslog` under `LOG_AUTH`:

```bash
sudo journalctl -t wtrlock -n 10
```

Example output:

```text
Nov 26 16:55:50 myhost wtrlock[10238]: Screen locked for user 'alice' (5 devices grabbed).
Nov 26 16:56:00 myhost wtrlock[10238]: Screen unlocked for user 'alice'.
```

---

## Project Structure

```text
.
├── Cargo.toml                # Manifest, hardened release profile, and security lints
├── io.github.wtrlock.policy  # Polkit policy (allow_active=yes for /usr/local/bin/wtrlock)
├── LICENSE                   # MIT License
├── README.md                 # English documentation (default)
├── README.pt-BR.md           # Brazilian Portuguese documentation
└── src/
    ├── main.rs               # Orchestration, process hardening, signal handling, poll(2) loop
    ├── config.rs             # CLI (clap) and strict allowlist validation
    ├── privilege.rs          # PR_SET_DUMPABLE/RLIMIT_CORE, PKEXEC_UID, and pkexec elevation
    ├── secret.rs             # Protected password buffer (zeroize + mlock + fixed bound)
    ├── input.rs              # TOCTOU-safe evdev capture (RAII) and udev hotplug
    ├── xkb.rs                # libxkbcommon + Compose (dead keys) + LED sync
    ├── pam.rs                # Audited minimal libpam FFI wrapper
    └── audit.rs              # Safe syslog auditing (LOG_AUTH)
```

---

## Inspiration & Reference

`wtrlock` is an independent clean-room implementation inspired by the concept of [`xtrlock`](https://tracker.debian.org/pkg/xtrlock) (originally written by Ian Jackson and packaged in Debian under the **GNU General Public License v2 or later — GPL-2.0-or-later**). No source code from `xtrlock` is reused in this project.

---

## License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for full details.
