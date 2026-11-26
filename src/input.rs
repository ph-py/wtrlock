//! Secure `evdev` input device capture and `udev` hotplug management.
//!
//! Security principles applied:
//! - Atomicity / TOCTOU mitigation (Kohnfelder, Ch. 8): opens `/dev/input/event*`
//!   with `O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK`, verifies `fstat` (`S_IFCHR`,
//!   input subsystem major 13), and confirms `(st_dev, st_ino, st_rdev)` identity
//!   on the grabbed `evdev::Device` descriptor before issuing `EVIOCGRAB`.
//! - Fail Securely (Kohnfelder, Ch. 4): RAII `Drop` guarantees `ungrab()` on
//!   normal exit, error, signal, or panic.

use evdev::{AbsoluteAxisType, Device, EventType, Key, LedType, RelativeAxisType};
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
    /// Discovers input devices, waits briefly for currently held keys (e.g., `Enter`
    /// or `Super+L`) to be released, grabs all keyboards/pointers, and starts `udev`.
    pub fn lock_all() -> io::Result<Self> {
        let paths = list_event_device_paths();

        // Wait briefly for keys held during invocation (like Enter or Super+L) to be released.
        wait_for_keys_released(&paths, Duration::from_secs(2));

        let mut devices = HashMap::new();
        for path in paths {
            if let Ok(Some(grabbed)) = open_and_grab(&path) {
                devices.insert(path, grabbed);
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

/// TOCTOU-verified open + `EVIOCGRAB` for a single `/dev/input/event*` device.
fn open_and_grab(path: &Path) -> io::Result<Option<GrabbedDevice>> {
    if !is_valid_event_path(path) {
        return Ok(None);
    }

    // Step 1: Open with O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK and verify char device major 13.
    let expected_id = verify_input_char_device(path)?;

    // Step 2: Open with `evdev::Device::open` and verify the resulting fd matches the
    // exact same `(st_dev, st_ino, st_rdev)` inode (eliminating TOCTOU symlink swaps).
    let mut device = Device::open(path)?;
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

fn verify_input_char_device(path: &Path) -> io::Result<DeviceInodeId> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Caminho contém byte NUL."))?;

    // SAFETY: `c_path` is a valid NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOFOLLOW,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let result = stat_raw_fd(fd);
    // SAFETY: `fd` was just opened by `libc::open`.
    unsafe {
        libc::close(fd);
    }
    result
}

fn stat_raw_fd(fd: RawFd) -> io::Result<DeviceInodeId> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable storage for `fstat`.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }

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

/// Waits up to `max_wait` for any currently pressed keyboard keys to be released
/// before grabbing, preventing stuck `Enter` or shortcut keys (`Super+L`).
fn wait_for_keys_released(paths: &[PathBuf], max_wait: Duration) {
    let deadline = Instant::now() + max_wait;
    while Instant::now() < deadline {
        let mut any_pressed = false;
        for path in paths {
            if let Ok(dev) = Device::open(path) {
                if classify_device(&dev) == DeviceRole::Keyboard {
                    if let Ok(keys) = dev.get_key_state() {
                        if keys.iter().next().is_some() {
                            any_pressed = true;
                            break;
                        }
                    }
                }
            }
        }
        if !any_pressed {
            return;
        }
        thread::sleep(Duration::from_millis(25));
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
}
