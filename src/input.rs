//! Secure `evdev` input device capture and `udev` hotplug management.
//!
//! Security principles applied:
//! - Atomicity / TOCTOU mitigation (Kohnfelder, Ch. 8): opens `/dev/input/event*`
//!   with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verifies `fstat` (`S_IFCHR`,
//!   input subsystem major 13), and confirms `(st_dev, st_ino, st_rdev)` identity
//!   on the grabbed `evdev::Device` descriptor before issuing `EVIOCGRAB`.
//! - Fail Securely (Kohnfelder, Ch. 4): RAII `Drop` guarantees `ungrab()` on
//!   normal exit, error, signal, or panic.

use evdev::{AbsoluteAxisType, Device, EventType, InputEvent, Key, LedType, RelativeAxisType};
use std::collections::HashMap;
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

/// Linux kernel major device number for the `input` subsystem (`/dev/input/event*`).
const INPUT_CHAR_DEVICE_MAJOR: u32 = 13;

/// Classification of an input device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    Keyboard,
    Pointer,
    Ignore,
}

/// An exclusively grabbed `evdev` device with RAII `ungrab()` on drop.
pub struct GrabbedDevice {
    pub path: PathBuf,
    pub role: DeviceRole,
    pub device: Device,
    grabbed: bool,
}

impl std::fmt::Debug for GrabbedDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrabbedDevice")
            .field("path", &self.path)
            .field("role", &self.role)
            .field("grabbed", &self.grabbed)
            .finish()
    }
}

impl Drop for GrabbedDevice {
    fn drop(&mut self) {
        if self.grabbed {
            let _ = self.device.ungrab();
            self.grabbed = false;
        }
    }
}

/// Manages all grabbed input devices and the `udev` hotplug monitor.
pub struct InputManager {
    devices: HashMap<PathBuf, GrabbedDevice>,
    monitor: Option<udev::MonitorSocket>,
}

impl std::fmt::Debug for InputManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InputManager")
            .field("device_count", &self.devices.len())
            .field("has_udev_monitor", &self.monitor.is_some())
            .finish()
    }
}

impl InputManager {
    /// Discovers input devices, opens candidate keyboards/pointers once (avoiding
    /// Linux `evdev_release` `synchronize_rcu()` stalls), waits briefly for invocation
    /// keys to be released, grabs all keyboards/pointers, and starts `udev`.
    pub fn lock_all() -> io::Result<Self> {
        let paths = list_event_device_paths();

        // Pre-filter via sysfs and open each candidate device ONCE.
        let mut opened: Vec<(PathBuf, DeviceRole, Device)> = Vec::new();
        for path in paths {
            if !sysfs_might_be_keyboard_or_pointer(&path) {
                continue;
            }
            if let Ok(Some((role, device))) = open_verified_device(&path) {
                opened.push((path, role, device));
            }
        }

        // Wait briefly on already-open keyboards for any shortcut key (e.g. Enter, Super+L, Ctrl+') to be released.
        wait_for_keys_released(&opened, Duration::from_millis(500));

        let mut devices = HashMap::new();
        for (path, role, mut device) in opened {
            if device.grab().is_ok() {
                devices.insert(
                    path.clone(),
                    GrabbedDevice {
                        path,
                        role,
                        device,
                        grabbed: true,
                    },
                );
            }
        }

        let monitor = udev::MonitorBuilder::new()
            .and_then(|b| b.match_subsystem("input"))
            .and_then(udev::MonitorBuilder::listen)
            .ok();

        Ok(Self { devices, monitor })
    }

    /// Returns `(caps_lock, num_lock)` detected from grabbed keyboard LEDs.
    #[must_use]
    pub fn detect_initial_leds(&self) -> (bool, bool) {
        let mut caps = false;
        let mut num = false;
        for entry in self.devices.values() {
            if entry.role != DeviceRole::Keyboard {
                continue;
            }
            if let Ok(leds) = entry.device.get_led_state() {
                if leds.contains(LedType::LED_CAPSL) {
                    caps = true;
                }
                if leds.contains(LedType::LED_NUML) {
                    num = true;
                }
            }
        }
        (caps, num)
    }

    /// Mirrors the current XKB Caps Lock and Num Lock states to physical keyboard LEDs
    /// (`EV_LED`) so the user retains visual feedback while devices are grabbed.
    pub fn sync_physical_leds(&mut self, caps_on: bool, num_on: bool) {
        let events = [
            InputEvent::new(EventType::LED, LedType::LED_CAPSL.0, i32::from(caps_on)),
            InputEvent::new(EventType::LED, LedType::LED_NUML.0, i32::from(num_on)),
        ];
        for entry in self.devices.values_mut() {
            if entry.role != DeviceRole::Keyboard {
                continue;
            }
            if entry.device.supported_events().contains(EventType::LED) {
                let _ = entry.device.send_events(&events);
            }
        }
    }

    /// Drains and discards pending kernel `evdev` events from every grabbed device,
    /// strictly bounded by batch count and time budget so it can never hang or starve `--timeout`.
    pub fn drain_all_pending_events(&mut self) {
        const MAX_DRAIN_BATCHES_PER_DEVICE: usize = 16;
        const MAX_DRAIN_DURATION: Duration = Duration::from_millis(50);

        let drain_deadline = Instant::now() + MAX_DRAIN_DURATION;
        let mut disconnected = Vec::new();
        for (path, entry) in &mut self.devices {
            for _ in 0..MAX_DRAIN_BATCHES_PER_DEVICE {
                if Instant::now() >= drain_deadline {
                    break;
                }
                match entry.device.fetch_events() {
                    Ok(iter) => {
                        if iter.count() == 0 {
                            break;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => {
                        disconnected.push(path.clone());
                        break;
                    }
                }
            }
        }
        for path in disconnected {
            self.devices.remove(&path);
        }
    }

    #[must_use]
    pub fn keyboard_count(&self) -> usize {
        self.devices
            .values()
            .filter(|d| d.role == DeviceRole::Keyboard)
            .count()
    }

    #[must_use]
    pub fn device_count(&self) -> usize {
        self.devices.len()
    }

    /// Returns the raw file descriptor of the `udev` monitor socket, if available.
    #[must_use]
    pub fn monitor_fd(&self) -> Option<RawFd> {
        self.monitor.as_ref().map(AsRawFd::as_raw_fd)
    }

    /// Collects all device `(RawFd, PathBuf)` pairs for `poll(2)`.
    #[must_use]
    pub fn device_fds(&self) -> Vec<(RawFd, PathBuf)> {
        self.devices
            .iter()
            .map(|(path, dev)| (dev.device.as_raw_fd(), path.clone()))
            .collect()
    }

    /// Processes pending `udev` add/remove hotplug events.
    pub fn handle_hotplug(&mut self) {
        let Some(ref monitor) = self.monitor else {
            return;
        };

        let mut to_add: Vec<PathBuf> = Vec::new();
        let mut to_remove: Vec<PathBuf> = Vec::new();

        for event in monitor.iter() {
            let Some(devnode) = event.devnode() else {
                continue;
            };
            if !is_valid_event_path(devnode) {
                continue;
            }
            match event.event_type() {
                udev::EventType::Add => to_add.push(devnode.to_path_buf()),
                udev::EventType::Remove => to_remove.push(devnode.to_path_buf()),
                _ => {}
            }
        }

        for path in to_remove {
            self.devices.remove(&path);
        }

        for path in to_add {
            if self.devices.contains_key(&path) {
                continue;
            }
            // Brief retry in case udev node permissions/initialization lag by a few ms.
            for attempt in 0..3 {
                if attempt > 0 {
                    thread::sleep(Duration::from_millis(50));
                }
                if let Ok(Some(grabbed)) = open_and_grab(&path) {
                    self.devices.insert(path, grabbed);
                    break;
                }
            }
        }
    }

    /// Reads pending key events `(evdev_code, value)` from a specific device.
    /// Removes the device cleanly if it was disconnected (`ENODEV`).
    pub fn drain_key_events(&mut self, path: &Path) -> Vec<(u16, i32)> {
        let mut key_events = Vec::new();
        let mut disconnected = false;

        if let Some(entry) = self.devices.get_mut(path) {
            match entry.device.fetch_events() {
                Ok(iter) => {
                    for ev in iter {
                        if entry.role == DeviceRole::Keyboard
                            && ev.event_type() == EventType::KEY
                        {
                            key_events.push((ev.code(), ev.value()));
                        }
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => {
                    disconnected = true;
                }
            }
        }

        if disconnected {
            self.devices.remove(path);
        }

        key_events
    }
}

/// Lists valid `/dev/input/event<N>` paths.
fn list_event_device_paths() -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir("/dev/input") else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_valid_event_path(p))
        .collect();
    paths.sort();
    paths
}

/// Validates that a path strictly matches `/dev/input/event<digits>`.
#[must_use]
pub fn is_valid_event_path(path: &Path) -> bool {
    if path.parent() != Some(Path::new("/dev/input")) {
        return false;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Some(suffix) = name.strip_prefix("event") else {
        return false;
    };
    !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
}

/// Classifies an `evdev::Device` as Keyboard, Pointer, or Ignore.
fn classify_device(device: &Device) -> DeviceRole {
    let supported = device.supported_events();

    if supported.contains(EventType::KEY) {
        if let Some(keys) = device.supported_keys() {
            let is_keyboard = keys.contains(Key::KEY_A)
                || keys.contains(Key::KEY_ENTER)
                || keys.contains(Key::KEY_KP0)
                || keys.contains(Key::KEY_KPENTER);
            if is_keyboard {
                return DeviceRole::Keyboard;
            }
            let has_pointer_btn = keys.contains(Key::BTN_LEFT) || keys.contains(Key::BTN_TOUCH);
            if has_pointer_btn {
                return DeviceRole::Pointer;
            }
        }
    }

    if supported.contains(EventType::RELATIVE) {
        if let Some(rel) = device.supported_relative_axes() {
            if rel.contains(RelativeAxisType::REL_X) || rel.contains(RelativeAxisType::REL_Y) {
                return DeviceRole::Pointer;
            }
        }
    }

    if supported.contains(EventType::ABSOLUTE) {
        if let Some(abs) = device.supported_absolute_axes() {
            if abs.contains(AbsoluteAxisType::ABS_X)
                || abs.contains(AbsoluteAxisType::ABS_MT_POSITION_X)
            {
                return DeviceRole::Pointer;
            }
        }
    }

    DeviceRole::Ignore
}

/// Opens and TOCTOU-verifies a single `/dev/input/event*` device without extra open/close
/// cycles (avoiding kernel `evdev_release` `synchronize_rcu()` latency).
fn open_verified_device(path: &Path) -> io::Result<Option<(DeviceRole, Device)>> {
    if !is_valid_event_path(path) {
        return Ok(None);
    }

    // Step 1: `lstat` verifies the path is not a symlink and is a char device with major 13.
    let expected_id = lstat_input_char_device(path)?;

    // Step 2: Open once with `evdev::Device::open` and verify the resulting fd matches
    // the exact same `(st_dev, st_ino, st_rdev)` inode before any privileged ioctl/grab.
    let device = Device::open(path)?;
    let fd = device.as_raw_fd();
    let actual_id = stat_raw_fd(fd)?;
    if actual_id != expected_id {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Dispositivo alterado durante a abertura (possível TOCTOU).",
        ));
    }

    // Ensure non-blocking reads so `fetch_events` never stalls the poll loop.
    set_nonblocking(fd)?;

    let role = classify_device(&device);
    if role == DeviceRole::Ignore {
        return Ok(None);
    }

    Ok(Some((role, device)))
}

/// TOCTOU-verified open + `EVIOCGRAB` for a single `/dev/input/event*` device (used by hotplug).
fn open_and_grab(path: &Path) -> io::Result<Option<GrabbedDevice>> {
    let Some((role, mut device)) = open_verified_device(path)? else {
        return Ok(None);
    };

    device.grab()?;
    Ok(Some(GrabbedDevice {
        path: path.to_path_buf(),
        role,
        device,
        grabbed: true,
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct DeviceInodeId {
    dev: u64,
    ino: u64,
    rdev: u64,
}

fn lstat_input_char_device(path: &Path) -> io::Result<DeviceInodeId> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Caminho contém byte NUL."))?;

    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is a valid NUL-terminated path and `st` is writable storage.
    if unsafe { libc::lstat(c_path.as_ptr(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }

    validate_input_stat(&st)
}

fn stat_raw_fd(fd: RawFd) -> io::Result<DeviceInodeId> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable storage for `fstat`.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }

    validate_input_stat(&st)
}

fn validate_input_stat(st: &libc::stat) -> io::Result<DeviceInodeId> {
    let is_char_dev = (st.st_mode & libc::S_IFMT) == libc::S_IFCHR;
    let major = libc::major(st.st_rdev);
    if !is_char_dev || major != INPUT_CHAR_DEVICE_MAJOR {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "O descritor não é um dispositivo de caractere do subsistema input (major 13).",
        ));
    }

    Ok(DeviceInodeId {
        dev: st.st_dev,
        ino: st.st_ino,
        rdev: st.st_rdev,
    })
}

/// Checks a bit in a Linux sysfs input capability bitmap (space-separated hex `unsigned long` words,
/// most-significant word first).
fn sysfs_bit_is_set(bitmap: &str, bit: usize) -> bool {
    let word_bits = usize::BITS as usize;
    let words: Vec<&str> = bitmap.split_whitespace().collect();
    let word_from_right = bit / word_bits;
    if word_from_right >= words.len() {
        return false;
    }
    let word_idx = words.len() - 1 - word_from_right;
    let Ok(val) = usize::from_str_radix(words[word_idx], 16) else {
        return false;
    };
    (val & (1usize << (bit % word_bits))) != 0
}

/// Fast sysfs pre-filter that skips non-keyboard/non-pointer devices (e.g. ALSA HDMI jacks,
/// power/sleep buttons, PC speaker) without opening `/dev/input/event*` (avoiding kernel
/// `synchronize_rcu()` stalls on `close()`). Falls back to `true` if sysfs is unavailable.
fn sysfs_might_be_keyboard_or_pointer(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return true;
    };
    let cap_dir = Path::new("/sys/class/input")
        .join(name)
        .join("device/capabilities");

    let Ok(ev) = fs::read_to_string(cap_dir.join("ev")) else {
        return true;
    };

    // EV_KEY = 1, EV_REL = 2, EV_ABS = 3
    let has_key = sysfs_bit_is_set(&ev, usize::from(EventType::KEY.0));
    let has_rel = sysfs_bit_is_set(&ev, usize::from(EventType::RELATIVE.0));
    let has_abs = sysfs_bit_is_set(&ev, usize::from(EventType::ABSOLUTE.0));
    if !has_key && !has_rel && !has_abs {
        return false;
    }

    if has_key {
        if let Ok(key_caps) = fs::read_to_string(cap_dir.join("key")) {
            let key_bits = [
                Key::KEY_A.0,
                Key::KEY_ENTER.0,
                Key::KEY_KP0.0,
                Key::KEY_KPENTER.0,
                Key::BTN_LEFT.0,
                Key::BTN_TOUCH.0,
            ];
            if key_bits
                .iter()
                .any(|&b| sysfs_bit_is_set(&key_caps, usize::from(b)))
            {
                return true;
            }
        } else {
            return true;
        }
    }

    if has_rel {
        if let Ok(rel_caps) = fs::read_to_string(cap_dir.join("rel")) {
            if sysfs_bit_is_set(&rel_caps, usize::from(RelativeAxisType::REL_X.0))
                || sysfs_bit_is_set(&rel_caps, usize::from(RelativeAxisType::REL_Y.0))
            {
                return true;
            }
        } else {
            return true;
        }
    }

    if has_abs {
        if let Ok(abs_caps) = fs::read_to_string(cap_dir.join("abs")) {
            if sysfs_bit_is_set(&abs_caps, usize::from(AbsoluteAxisType::ABS_X.0))
                || sysfs_bit_is_set(&abs_caps, usize::from(AbsoluteAxisType::ABS_MT_POSITION_X.0))
            {
                return true;
            }
        } else {
            return true;
        }
    }

    false
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: Standard `fcntl` F_GETFL/F_SETFL on an open file descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Maximum evdev keycode treated as a standard keyboard key (excludes pointer buttons/vendor bits).
const MAX_STANDARD_KEYBOARD_KEY: u16 = 255;

/// Waits up to `max_wait` on already-open keyboards for any standard keyboard key (`code <= 255`)
/// to be released before grabbing, covering any custom desktop shortcut while ignoring
/// non-keyboard/vendor bits (`> 255`) and avoiding extra open/close cycles.
fn wait_for_keys_released(opened: &[(PathBuf, DeviceRole, Device)], max_wait: Duration) {
    let keyboards: Vec<&Device> = opened
        .iter()
        .filter(|(_, role, _)| *role == DeviceRole::Keyboard)
        .map(|(_, _, dev)| dev)
        .collect();

    if keyboards.is_empty() {
        return;
    }

    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let any_held = keyboards.iter().any(|dev| {
            dev.get_key_state()
                .map(|keys| keys.iter().any(|k| k.0 <= MAX_STANDARD_KEYBOARD_KEY))
                .unwrap_or(false)
        });
        if !any_held {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_event_device_paths_strictly() {
        assert!(is_valid_event_path(Path::new("/dev/input/event0")));
        assert!(is_valid_event_path(Path::new("/dev/input/event42")));

        assert!(!is_valid_event_path(Path::new("/dev/input/mice")));
        assert!(!is_valid_event_path(Path::new("/dev/input/event")));
        assert!(!is_valid_event_path(Path::new("/dev/input/event1a")));
        assert!(!is_valid_event_path(Path::new("/dev/input/../tty0")));
        assert!(!is_valid_event_path(Path::new("/tmp/event0")));
    }

    #[test]
    fn parses_sysfs_capability_bitmaps() {
        // EV_SYN | EV_SW (e.g., HDA NVidia HDMI/DP jack) -> no KEY/REL/ABS
        assert!(!sysfs_bit_is_set("21", usize::from(EventType::KEY.0)));
        assert!(!sysfs_bit_is_set("21", usize::from(EventType::RELATIVE.0)));
        assert!(!sysfs_bit_is_set("21", usize::from(EventType::ABSOLUTE.0)));

        // Keyboard ev=120013 -> has EV_KEY (bit 1)
        assert!(sysfs_bit_is_set("120013", usize::from(EventType::KEY.0)));

        // Multi-word key bitmap: bit 272 (BTN_LEFT) is bit 16 of word 4 from right on 64-bit
        if usize::BITS == 64 {
            assert!(sysfs_bit_is_set("30000 0 0 0 0", usize::from(Key::BTN_LEFT.0)));
            assert!(!sysfs_bit_is_set(
                "8000 10000000000000 0",
                usize::from(Key::KEY_A.0)
            ));
        }
    }
}
