//! Keyboard decoding via `libxkbcommon` with Compose (dead keys) and LED sync.
//!
//! Security principles applied:
//! - Safe wrapper over `xkbcommon` (no raw pointer dereferences)
//! - Input boundary filtering: ignores pointer button codes (`evdev_code > 255`)
//! - Explicit error handling on invalid layout/variant (Fail Securely)

use std::env;
use std::ffi::OsStr;
use std::fmt;
use xkbcommon::xkb;

/// Evdev keycodes for control keys handled directly by the lock loop.
const EVDEV_KEY_ESC: u16 = 1;
const EVDEV_KEY_BACKSPACE: u16 = 14;
const EVDEV_KEY_ENTER: u16 = 28;
const EVDEV_KEY_KPENTER: u16 = 96;

/// Maximum evdev keycode treated as a keyboard key (mouse buttons start at 0x110 = 272).
const MAX_KEYBOARD_EVDEV_CODE: u16 = 255;

/// High-level action produced by a keyboard event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyAction {
    Text(String),
    Backspace,
    Enter,
    Escape,
    Ignore,
}

/// Stateful XKB + Compose decoder.
pub struct XkbDecoder {
    keymap: xkb::Keymap,
    state: xkb::State,
    compose_state: Option<xkb::compose::State>,
}

impl fmt::Debug for XkbDecoder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XkbDecoder")
            .field("has_compose", &self.compose_state.is_some())
            .finish()
    }
}

impl XkbDecoder {
    /// Initializes XKB keymap, state, and optional Compose table for dead keys.
    pub fn new(layout: &str, variant: &str) -> Result<Self, String> {
        let context = xkb::Context::new(xkb::CONTEXT_NO_FLAGS);
        let keymap = xkb::Keymap::new_from_names(
            &context,
            "",
            "",
            layout,
            variant,
            None,
            xkb::KEYMAP_COMPILE_NO_FLAGS,
        )
        .ok_or_else(|| {
            format!(
                "Falha ao compilar mapa de teclado XKB para layout='{layout}', variant='{variant}'."
            )
        })?;

        let state = xkb::State::new(&keymap);
        let compose_state = init_compose(&context);

        Ok(Self {
            keymap,
            state,
            compose_state,
        })
    }

    /// Synchronizes initial Caps Lock and Num Lock modifiers from physical keyboard LEDs.
    pub fn sync_leds(&mut self, caps_lock: bool, num_lock: bool) {
        let mut locked_mask: xkb::ModMask = 0;

        if caps_lock {
            let idx = self.keymap.mod_get_index(xkb::MOD_NAME_CAPS);
            if idx != xkb::MOD_INVALID {
                locked_mask |= 1u32.checked_shl(idx).unwrap_or(0);
            }
        }
        if num_lock {
            let idx = self.keymap.mod_get_index(xkb::MOD_NAME_NUM);
            if idx != xkb::MOD_INVALID {
                locked_mask |= 1u32.checked_shl(idx).unwrap_or(0);
            }
        }

        if locked_mask != 0 {
            self.state.update_mask(0, 0, locked_mask, 0, 0, 0);
        }
    }

    /// Returns the current `(caps_lock, num_lock)` locked states from XKB.
    #[must_use]
    pub fn led_states(&self) -> (bool, bool) {
        let caps = self
            .state
            .mod_name_is_active(xkb::MOD_NAME_CAPS, xkb::STATE_MODS_LOCKED);
        let num = self
            .state
            .mod_name_is_active(xkb::MOD_NAME_NUM, xkb::STATE_MODS_LOCKED);
        (caps, num)
    }

    /// Clears any stuck depressed/latched modifiers (e.g., `Shift`, `Ctrl`, `Alt`)
    /// while preserving the current locked `Caps Lock` and `Num Lock` states.
    pub fn reset_depressed_modifiers(&mut self) {
        let locked = self.state.serialize_mods(xkb::STATE_MODS_LOCKED);
        self.state.update_mask(0, 0, locked, 0, 0, 0);
    }

    /// Processes a single evdev key event (`value`: 0 = release, 1 = press, 2 = repeat).
    pub fn process_key(&mut self, evdev_code: u16, value: i32) -> KeyAction {
        if evdev_code > MAX_KEYBOARD_EVDEV_CODE {
            return KeyAction::Ignore;
        }

        let keycode = xkb::Keycode::new(u32::from(evdev_code) + 8);

        if value == 0 {
            self.state.update_key(keycode, xkb::KeyDirection::Up);
            return KeyAction::Ignore;
        }

        if value != 1 && value != 2 {
            return KeyAction::Ignore;
        }

        // Handle control keys before compose/text translation.
        match evdev_code {
            EVDEV_KEY_ENTER | EVDEV_KEY_KPENTER => {
                if let Some(ref mut compose) = self.compose_state {
                    compose.reset();
                }
                if value == 1 {
                    self.state.update_key(keycode, xkb::KeyDirection::Down);
                }
                return KeyAction::Enter;
            }
            EVDEV_KEY_BACKSPACE => {
                if let Some(ref mut compose) = self.compose_state {
                    compose.reset();
                }
                if value == 1 {
                    self.state.update_key(keycode, xkb::KeyDirection::Down);
                }
                return KeyAction::Backspace;
            }
            EVDEV_KEY_ESC => {
                if let Some(ref mut compose) = self.compose_state {
                    compose.reset();
                }
                self.reset_depressed_modifiers();
                return KeyAction::Escape;
            }
            _ => {}
        }

        let sym = self.state.key_get_one_sym(keycode);
        let mut produced: Option<String> = None;
        let mut handled_by_compose = false;

        if let Some(ref mut compose) = self.compose_state {
            compose.feed(sym);
            match compose.status() {
                xkb::compose::Status::Composing => {
                    handled_by_compose = true;
                }
                xkb::compose::Status::Composed => {
                    handled_by_compose = true;
                    produced = compose.utf8();
                    compose.reset();
                }
                xkb::compose::Status::Cancelled => {
                    handled_by_compose = true;
                    compose.reset();
                }
                xkb::compose::Status::Nothing => {}
            }
        }

        if !handled_by_compose {
            let utf8 = self.state.key_get_utf8(keycode);
            if !utf8.is_empty() {
                produced = Some(utf8);
            }
        }

        if value == 1 {
            self.state.update_key(keycode, xkb::KeyDirection::Down);
        }

        match produced {
            Some(text) if !text.is_empty() && !text.chars().all(char::is_control) => {
                KeyAction::Text(text)
            }
            _ => KeyAction::Ignore,
        }
    }
}

/// Attempts to initialize an XKB Compose table using the user's locale or UTF-8 fallbacks.
fn init_compose(context: &xkb::Context) -> Option<xkb::compose::State> {
    let mut candidates: Vec<String> = Vec::new();
    for var in ["LC_ALL", "LC_CTYPE", "LANG"] {
        if let Ok(val) = env::var(var) {
            if !val.is_empty() && val != "C" && val != "POSIX" {
                candidates.push(val);
            }
        }
    }
    for fallback in ["pt_BR.UTF-8", "en_US.UTF-8", "C.UTF-8"] {
        candidates.push(fallback.to_string());
    }

    for locale in candidates {
        if let Ok(table) = xkb::compose::Table::new_from_locale(
            context,
            OsStr::new(&locale),
            xkb::compose::COMPILE_NO_FLAGS,
        ) {
            return Some(xkb::compose::State::new(
                &table,
                xkb::compose::STATE_NO_FLAGS,
            ));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_pointer_button_codes() {
        let mut decoder = XkbDecoder::new("us", "").expect("us keymap");
        // BTN_LEFT = 272 (> 255)
        assert_eq!(decoder.process_key(272, 1), KeyAction::Ignore);
    }

    #[test]
    fn recognizes_control_keys_and_invalid_layout() {
        assert!(XkbDecoder::new("nonexistent_layout_xyz", "").is_err());

        let mut decoder = XkbDecoder::new("us", "").expect("us keymap");
        assert_eq!(decoder.process_key(EVDEV_KEY_ENTER, 1), KeyAction::Enter);
        assert_eq!(
            decoder.process_key(EVDEV_KEY_BACKSPACE, 1),
            KeyAction::Backspace
        );
        assert_eq!(decoder.process_key(EVDEV_KEY_ESC, 1), KeyAction::Escape);
    }

    #[test]
    fn caps_lock_led_sync_changes_case() {
        let mut decoder = XkbDecoder::new("us", "").expect("us keymap");
        decoder.sync_leds(true, false);
        assert_eq!(decoder.led_states(), (true, false));
        // Evdev keycode 30 = KEY_A
        assert_eq!(decoder.process_key(30, 1), KeyAction::Text("A".to_string()));
    }

    #[test]
    fn caps_lock_toggle_updates_led_states() {
        let mut decoder = XkbDecoder::new("us", "").expect("us keymap");
        assert_eq!(decoder.led_states(), (false, false));
        // Evdev keycode 58 = KEY_CAPSLOCK
        let _ = decoder.process_key(58, 1);
        let _ = decoder.process_key(58, 0);
        assert_eq!(decoder.led_states(), (true, false));
        assert_eq!(decoder.process_key(30, 1), KeyAction::Text("A".to_string()));

        let _ = decoder.process_key(58, 1);
        let _ = decoder.process_key(58, 0);
        assert_eq!(decoder.led_states(), (false, false));
        assert_eq!(decoder.process_key(30, 1), KeyAction::Text("a".to_string()));
    }

    #[test]
    fn escape_resets_stuck_depressed_modifiers_while_keeping_caps_lock() {
        let mut decoder = XkbDecoder::new("us", "").expect("us keymap");
        // Evdev keycode 42 = KEY_LEFTSHIFT pressed without release
        let _ = decoder.process_key(42, 1);
        assert_eq!(decoder.process_key(30, 1), KeyAction::Text("A".to_string()));

        // Esc should clear stuck Shift
        assert_eq!(decoder.process_key(EVDEV_KEY_ESC, 1), KeyAction::Escape);
        assert_eq!(decoder.process_key(30, 1), KeyAction::Text("a".to_string()));
    }
}
