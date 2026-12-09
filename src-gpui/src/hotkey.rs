//! The show/hide hotkey: which combinations are accepted, and what is
//! registered when. The registration itself goes through `Registrar`, which
//! `shell::hotkey` implements on the main window.
//!
//! RegisterHotKey compares the exact set of Ctrl, Alt, Shift and Win (either
//! side of each) when the main key goes down. It cannot tell left from right,
//! take modifiers alone or use CapsLock as a modifier (measured: a hotkey on
//! VK_RCONTROL never fires, Ctrl+VK_CONTROL fires on either Ctrl alone). The
//! keys and the combinations refused are in `resources/hotkey-table.json`,
//! which the settings page reads too; the page also warns about combinations
//! this side accepts.

use std::sync::{LazyLock, Mutex};

use serde::{Deserialize, Serialize};

#[cfg(windows)]
mod input;
#[cfg(windows)]
pub(crate) use input::install_key_context;

#[cfg(not(windows))]
pub(crate) fn install_key_context(_handle: isize) {}

#[cfg(windows)]
pub(crate) fn recording_key(down: bool) -> Option<(&'static str, [bool; 4])> {
    let event = input::current(down)?;
    let key = TABLE.keys.iter().find(|key| key.vk == event.vk)?;
    Some((&key.code, [event.ctrl, event.alt, event.shift, event.win]))
}

/// Recording a key from the keyboard is a Windows hook; here nothing records.
#[cfg(not(windows))]
pub(crate) fn recording_key(_down: bool) -> Option<(&'static str, [bool; 4])> {
    None
}

// RegisterHotKey's modifier bits.
const ALT: u32 = 1;
const CTRL: u32 = 2;
const SHIFT: u32 = 4;
const WIN: u32 = 8;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Table {
    keys: Vec<Key>,
    reserved: Vec<String>,
    task_manager: Vec<String>,
    editing: Vec<String>,
}

#[derive(Deserialize)]
struct Key {
    /// Stable settings identifier, paired with a Windows virtual key.
    code: String,
    vk: u16,
    group: String,
}

static TABLE: LazyLock<Table> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../resources/hotkey-table.json"))
        .expect("hotkey-table.json")
});

/// Maps the active keyboard layout's character back to RegisterHotKey's VK.
/// The UI receives characters, so US punctuation tables would misrecord AZERTY
/// digits, German OEM keys and Cyrillic letters.
#[cfg(windows)]
pub(crate) fn character_key(text: &str) -> Option<(String, bool)> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{GetKeyState, VK_SHIFT, VkKeyScanW};
    let mut chars = text.chars();
    let character = chars.next()?;
    if chars.next().is_some() || character.len_utf16() != 1 {
        return None;
    }
    // MapVirtualKey produces uppercase non-Latin letters even without Shift.
    let non_latin_letter = !character.is_ascii() && character.is_alphabetic();
    let character = if non_latin_letter {
        character.to_lowercase().next()?
    } else {
        character
    };
    let mapped = unsafe { VkKeyScanW(character as u16) };
    let (code, shifted) = layout_key(mapped)?;
    let shifted = if non_latin_letter {
        (unsafe { GetKeyState(VK_SHIFT.0 as i32) }) < 0
    } else {
        shifted
    };
    Some((code, shifted))
}

/// Reading a layout's character is a Windows keyboard-layout call.
#[cfg(not(windows))]
pub(crate) fn character_key(_text: &str) -> Option<(String, bool)> {
    None
}

#[cfg(windows)]
fn layout_key(mapped: i16) -> Option<(String, bool)> {
    if mapped == -1 {
        return None;
    }
    let mapped = mapped as u16;
    // AltGr, Hankaku and layout-specific shift states are text input modifiers.
    if mapped >> 8 & !1 != 0 {
        return None;
    }
    let key = TABLE.keys.iter().find(|key| key.vk == mapped & 0xff)?;
    Some((key.code.clone(), mapped >> 8 & 1 != 0))
}

/// A printable VK label from the current layout; stored accelerator codes stay stable.
#[cfg(windows)]
pub(crate) fn character_label(code: &str) -> Option<String> {
    use windows::Win32::UI::Input::KeyboardAndMouse::{MAPVK_VK_TO_CHAR, MapVirtualKeyW};
    let key = TABLE.keys.iter().find(|key| key.code == code)?;
    if !matches!(key.group.as_str(), "letter" | "digit" | "symbol") {
        return None;
    }
    mapped_label(unsafe { MapVirtualKeyW(key.vk as u32, MAPVK_VK_TO_CHAR) })
}

/// Naming a key's printed glyph is a Windows layout call.
#[cfg(not(windows))]
pub(crate) fn character_label(_code: &str) -> Option<String> {
    None
}

#[cfg(windows)]
fn mapped_label(mapped: u32) -> Option<String> {
    // The high bit marks a dead key; the low word still names its printed glyph.
    char::from_u32(mapped & 0xffff)
        .filter(|c| !c.is_control())
        .map(|c| c.to_string())
}

/// A parsed combination: modifier bits and an index into the key table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Accelerator {
    mods: u32,
    key: usize,
}

impl Accelerator {
    fn key(&self) -> &'static Key {
        &TABLE.keys[self.key]
    }

    /// The stored form: `Ctrl+Alt+Shift+Super+<code>`, modifiers in that order.
    pub fn canonical(&self) -> String {
        let mut parts = Vec::new();
        for (bit, name) in [
            (CTRL, "Ctrl"),
            (ALT, "Alt"),
            (SHIFT, "Shift"),
            (WIN, "Super"),
        ] {
            if self.mods & bit != 0 {
                parts.push(name);
            }
        }
        parts.push(&self.key().code);
        parts.join("+")
    }

    /// Within the 0x0000–0xBFFF that RegisterHotKey leaves to applications.
    pub(crate) fn id(&self) -> i32 {
        1 + ((self.mods << 8) | u32::from(self.key().vk)) as i32
    }

    /// RegisterHotKey's modifier bits.
    pub(crate) fn modifiers(&self) -> u32 {
        self.mods
    }

    /// The virtual key RegisterHotKey takes.
    pub(crate) fn virtual_key(&self) -> u16 {
        self.key().vk
    }
}

/// Why a combination is refused; the page explains each.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Issue {
    /// Not of the form `Modifier+…+Key`.
    Invalid,
    /// Modifiers only.
    NoKey,
    /// Not in the key table, a media key, or Pause with Ctrl.
    Unsupported,
    LockKey,
    /// Neither Ctrl, Alt nor Win (F13–F24 and Shift+F1–F11 aside; Shift+F10
    /// is reserved).
    NeedsModifier,
    /// Used by Windows or by every program (Alt+F4, F12, ...).
    Reserved,
    /// Ctrl+Shift+Esc, which opens the task manager.
    TaskManager,
    /// Copy, paste and the like.
    Editing,
}

impl Issue {
    /// The name the issue is told by, which the page's texts are keyed by.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::NoKey => "noKey",
            Self::Unsupported => "unsupported",
            Self::LockKey => "lockKey",
            Self::NeedsModifier => "needsModifier",
            Self::Reserved => "reserved",
            Self::TaskManager => "taskManager",
            Self::Editing => "editing",
        }
    }
}

/// Reads a stored or hand-written combination: any case, a few aliases, and
/// `NumpadEnter` as `Enter` (the same key to Windows).
pub fn parse(text: &str) -> Result<Accelerator, Issue> {
    let tokens: Vec<&str> = text.split('+').map(str::trim).collect();
    if tokens.iter().any(|t| t.is_empty()) {
        return Err(Issue::Invalid);
    }
    let (last, rest) = tokens.split_last().ok_or(Issue::Invalid)?;
    let mut mods = 0;
    for token in rest {
        mods |= modifier(token).ok_or(Issue::Invalid)?;
    }
    if modifier(last).is_some() {
        return Err(Issue::NoKey);
    }
    let key = key_index(last).ok_or(Issue::Unsupported)?;
    Ok(Accelerator { mods, key })
}

fn modifier(token: &str) -> Option<u32> {
    match token.to_ascii_lowercase().as_str() {
        "ctrl" | "control" | "commandorcontrol" | "commandorctrl" | "cmdorctrl"
        | "cmdorcontrol" => Some(CTRL),
        "alt" | "option" => Some(ALT),
        "shift" => Some(SHIFT),
        "super" | "win" | "meta" | "cmd" | "command" => Some(WIN),
        _ => None,
    }
}

fn key_index(token: &str) -> Option<usize> {
    let lower = token.to_ascii_lowercase();
    let name = match lower.as_str() {
        "esc" => "Escape".to_string(),
        "numpadenter" => "Enter".to_string(),
        "up" | "down" | "left" | "right" => format!("Arrow{lower}"),
        s if s.len() == 1 && s.as_bytes()[0].is_ascii_lowercase() => format!("Key{s}"),
        s if s.len() == 1 && s.as_bytes()[0].is_ascii_digit() => format!("Digit{s}"),
        _ => lower,
    };
    TABLE
        .keys
        .iter()
        .position(|k| k.code.eq_ignore_ascii_case(&name))
}

/// The rules for a new combination. Saved ones are registered as they are,
/// so tightening these never takes a working hotkey away.
pub fn check(a: &Accelerator) -> Result<(), Issue> {
    let key = a.key();
    match key.group.as_str() {
        "media" => return Err(Issue::Unsupported),
        "lock" => return Err(Issue::LockKey),
        _ => {}
    }
    let name = a.canonical();
    if TABLE.reserved.contains(&name) {
        return Err(Issue::Reserved);
    }
    if TABLE.task_manager.contains(&name) {
        return Err(Issue::TaskManager);
    }
    if TABLE.editing.contains(&name) {
        return Err(Issue::Editing);
    }
    // With Ctrl down the keyboard sends Break, which Windows reports as
    // VK_CANCEL: a hotkey on Ctrl+…+VK_PAUSE would never fire.
    if key.code == "Pause" && a.mods & CTRL != 0 {
        return Err(Issue::Unsupported);
    }
    let shift_function = a.mods == SHIFT && key.group == "function";
    if a.mods & (CTRL | ALT | WIN) == 0 && key.group != "extra" && !shift_function {
        return Err(Issue::NeedsModifier);
    }
    Ok(())
}

/// Why the hotkey is not active, or why a change failed. The page words it;
/// `shortcut` is the stored form.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum HotkeyError {
    Invalid {
        shortcut: String,
        issue: Issue,
    },
    /// Registered by Windows or another program (or another Argus).
    Taken {
        shortcut: String,
    },
    Failed {
        shortcut: String,
        code: u32,
    },
    SaveFailed,
}

impl HotkeyError {
    /// For the log: the kind of failure, never the combination.
    pub(crate) fn summary(&self) -> String {
        match self {
            HotkeyError::Invalid { issue, .. } => format!("invalid ({issue:?})"),
            HotkeyError::Taken { .. } => "taken".into(),
            HotkeyError::Failed { code, .. } => format!("os error {code}"),
            HotkeyError::SaveFailed => "settings not saved".into(),
        }
    }
}

pub(crate) enum RegisterError {
    Taken,
    Os(u32),
}

impl RegisterError {
    fn for_shortcut(self, a: &Accelerator) -> HotkeyError {
        let shortcut = a.canonical();
        match self {
            RegisterError::Taken => HotkeyError::Taken { shortcut },
            RegisterError::Os(code) => HotkeyError::Failed { shortcut, code },
        }
    }
}

/// Registers combinations with the system; tests use a fake.
pub(crate) trait Registrar {
    fn register(&mut self, a: &Accelerator) -> Result<(), RegisterError>;
    fn unregister(&mut self, a: &Accelerator);
}

/// What is registered now, which is not always what the settings say.
#[derive(Debug, Default)]
pub(crate) struct Hotkey {
    registered: Option<Accelerator>,
    /// Off while the settings page records a new combination, so that the
    /// current one reaches the page instead of hiding the window.
    suspended: bool,
    /// Bumped on every change, so a stale suspension timeout does nothing.
    generation: u64,
    error: Option<HotkeyError>,
    /// While a change waits for its save: the combination it registered
    /// besides the current one, if any.
    pending: Option<Option<Accelerator>>,
}

/// A change registered but not yet saved: [`Hotkey::finish`] completes it,
/// or undoes it if the save failed.
#[derive(Debug)]
#[must_use = "a staged change is completed with `Hotkey::finish`"]
pub(crate) struct Staged {
    next: Option<Accelerator>,
}

impl Hotkey {
    /// Why the hotkey is not active, if it is not.
    pub(crate) fn error(&self) -> Option<&HotkeyError> {
        self.error.as_ref()
    }

    pub(crate) fn suspended(&self) -> bool {
        self.suspended
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    fn release(&mut self, reg: &mut impl Registrar) {
        if let Some(a) = self.registered.take() {
            reg.unregister(&a);
        }
    }

    /// Registers the saved combination, or nothing while the hotkey is off
    /// (`None`): at startup, after a suspension, on a retry. Returns whether
    /// anything changed.
    pub(crate) fn restore(&mut self, reg: &mut impl Registrar, saved: Option<&str>) -> bool {
        // The change waiting for its save decides what stays registered.
        if self.pending.is_some() {
            return false;
        }
        let before = (self.registered, self.suspended, self.error.clone());
        self.suspended = false;
        let target = saved
            .map(|text| parse(text).map_err(|issue| (text, issue)))
            .transpose();
        match target {
            Err((text, issue)) => {
                self.release(reg);
                self.error = Some(HotkeyError::Invalid {
                    shortcut: text.into(),
                    issue,
                });
            }
            Ok(target) if target == self.registered => self.error = None,
            Ok(target) => {
                self.release(reg);
                self.error = None;
                if let Some(a) = target {
                    match reg.register(&a) {
                        Ok(()) => self.registered = Some(a),
                        Err(e) => self.error = Some(e.for_shortcut(&a)),
                    }
                }
            }
        }
        self.generation += 1;
        before != (self.registered, self.suspended, self.error.clone())
    }

    pub(crate) fn suspend(&mut self, reg: &mut impl Registrar) {
        self.release(reg);
        self.suspended = true;
        self.generation += 1;
    }

    /// Checks, registers and saves `text`, which also turns the hotkey on.
    #[cfg(test)]
    pub(crate) fn change(
        &mut self,
        reg: &mut impl Registrar,
        text: &str,
        save: impl FnOnce(&str) -> std::io::Result<()>,
    ) -> Result<(), HotkeyError> {
        let (staged, canonical) = self.stage_change(reg, text)?;
        let saved = save(&canonical).is_ok();
        self.finish(reg, staged, saved)
    }

    /// Turns the hotkey on (registering `saved`) or off; the combination
    /// stays saved either way.
    #[cfg(test)]
    pub(crate) fn set_enabled(
        &mut self,
        reg: &mut impl Registrar,
        enabled: bool,
        saved: &str,
        save: impl FnOnce() -> std::io::Result<()>,
    ) -> Result<(), HotkeyError> {
        let staged = self.stage_enabled(reg, enabled, saved)?;
        let saved = save().is_ok();
        self.finish(reg, staged, saved)
    }

    /// Checks and registers `text` for a change that turns the hotkey on;
    /// returns it with the combination in its stored form, to save.
    pub(crate) fn stage_change(
        &mut self,
        reg: &mut impl Registrar,
        text: &str,
    ) -> Result<(Staged, String), HotkeyError> {
        let a = parse(text)
            .and_then(|a| check(&a).map(|()| a))
            .map_err(|issue| HotkeyError::Invalid {
                shortcut: text.into(),
                issue,
            })?;
        Ok((self.stage(reg, Some(a))?, a.canonical()))
    }

    /// Registers `saved` for turning the hotkey on, or nothing for turning
    /// it off; the combination stays saved either way.
    pub(crate) fn stage_enabled(
        &mut self,
        reg: &mut impl Registrar,
        enabled: bool,
        saved: &str,
    ) -> Result<Staged, HotkeyError> {
        let target = if enabled {
            Some(parse(saved).map_err(|issue| HotkeyError::Invalid {
                shortcut: saved.into(),
                issue,
            })?)
        } else {
            None
        };
        self.stage(reg, target)
    }

    /// Registers `next` beside the current combination, which stays until
    /// the change is saved ([`finish`](Self::finish)), so a failed save
    /// leaves everything as it was. One change at a time: the interface
    /// waits for the answer to one before it sends the next.
    fn stage(
        &mut self,
        reg: &mut impl Registrar,
        next: Option<Accelerator>,
    ) -> Result<Staged, HotkeyError> {
        if self.pending.is_some() {
            return Err(HotkeyError::SaveFailed);
        }
        let fresh = next.filter(|a| self.registered != Some(*a));
        if let Some(a) = fresh {
            reg.register(&a).map_err(|e| e.for_shortcut(&a))?;
        }
        self.pending = Some(fresh);
        Ok(Staged { next })
    }

    /// Completes a staged change once its save is over: the old combination
    /// goes if it was saved, the new one if not.
    pub(crate) fn finish(
        &mut self,
        reg: &mut impl Registrar,
        staged: Staged,
        saved: bool,
    ) -> Result<(), HotkeyError> {
        let fresh = self.pending.take().flatten();
        if !saved {
            if let Some(a) = fresh {
                reg.unregister(&a);
            }
            return Err(HotkeyError::SaveFailed);
        }
        if let Some(old) = self.registered
            && Some(old) != staged.next
        {
            reg.unregister(&old);
        }
        self.registered = staged.next;
        self.suspended = false;
        self.error = None;
        self.generation += 1;
        Ok(())
    }
}

/// The hotkey's state as `Host` holds it.
#[derive(Default)]
pub struct HotkeyState(pub(crate) Mutex<Hotkey>);

/// Carbon hotkey registration on macOS: `RegisterEventHotKey` on the event
/// dispatcher target, one handler for every combination.
///
/// ponytail: the Windows virtual key is mapped to a macOS virtual keycode
/// for the keys `mac_keycode` lists (letters, digits, punctuation,
/// function and arrow keys, navigation and keypad keys, from the SDK's
/// `kVK_*` constants in `Events.h`); anything else fails to register.
/// F21-F24 have no `kVK_*` constant in current SDK headers. Key repeats
/// while the combination is held are suppressed by the paired
/// pressed/released events (see `HOTKEY_DOWN`); the 350 ms debounce in
/// `accept_press` is only a backstop for a fast double-press.
/// The callback toggles the window through `shell::toggle_main` when a
/// host was noted, else through the stored `NSWindow` directly.
#[cfg(all(not(windows), target_os = "macos"))]
mod carbon {
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::{
        LazyLock, Mutex, Once, OnceLock,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    use super::{ALT, Accelerator, CTRL, RegisterError, SHIFT, WIN};
    use crate::native_runtime::Host;

    const KEYBOARD_CLASS: u32 = 0x6B65_7962;
    const HOTKEY_PRESSED: u32 = 5;
    const HOTKEY_RELEASED: u32 = 6;
    /// `eventHotKeyExistsErr` (CarbonEventsCore.h).
    const EVENT_HOTKEY_EXISTS_ERR: i32 = -9878;
    /// Carbon `paramErr` (-50), low 16 bits as every OS code here is
    /// masked below, instead of a meaningless 0.
    const PARAM_ERR: u32 = (-50i32) as u32 & 0xFFFF;
    const CMD_KEY: u32 = 256;
    const SHIFT_KEY: u32 = 512;
    const OPTION_KEY: u32 = 2048;
    const CONTROL_KEY: u32 = 4096;
    const SIGNATURE: u32 = 0x6172_6775;

    #[repr(C)]
    struct HotkeyId {
        signature: u32,
        id: u32,
    }

    #[repr(C)]
    struct EventType {
        class: u32,
        kind: u32,
    }

    // The hotkey symbols live in the Carbon framework on current macOS.
    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn RegisterEventHotKey(
            key: u32,
            modifiers: u32,
            id: HotkeyId,
            target: *mut c_void,
            options: u32,
            out_ref: *mut *mut c_void,
        ) -> i32;
        fn UnregisterEventHotKey(hotkey: *mut c_void) -> i32;
        fn GetEventDispatcherTarget() -> *mut c_void;
        fn InstallEventHandler(
            target: *mut c_void,
            handler: *const c_void,
            num_types: u32,
            types: *const EventType,
            user_data: *mut c_void,
            out_ref: *mut *mut c_void,
        ) -> i32;
    }

    static HOST: OnceLock<Host> = OnceLock::new();
    static REFS: LazyLock<Mutex<HashMap<u32, usize>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static HANDLER: Once = Once::new();
    static HANDLER_OK: AtomicBool = AtomicBool::new(false);
    /// Down state for repeat suppression. The SDK's `kEventHotKeyPressed`
    /// carries only the hotkey ID (`kEventParamDirectObject`), no repeat
    /// bit in `kEventParamKeyModifiers`, so there is nothing to read on
    /// the event itself. The paired `kEventHotKeyReleased` on the same
    /// dispatcher target is the down/up signal that reaches a hidden or
    /// unfocused app; raw keyboard events (`kEventRawKeyDown` etc.) are
    /// only dispatched to the focused app, so they would miss the held
    /// combination exactly when the window is hidden. Ceiling: the flag
    /// relies on Carbon delivering the paired released event; it is
    /// cleared on unregister, and the debounce below is the backstop if
    /// a released event is ever lost.
    static HOTKEY_DOWN: AtomicBool = AtomicBool::new(false);
    /// Last accepted press, for the debounce in `accept_press`.
    ///
    /// ponytail: a very fast double-press (<350 ms) is swallowed. Held-key
    /// repeats are already suppressed by `HOTKEY_DOWN`.
    static LAST_FIRE: Mutex<Option<Instant>> = Mutex::new(None);
    const DEBOUNCE: Duration = Duration::from_millis(350);

    pub(crate) fn note_host(host: Host) {
        let _ = HOST.set(host);
    }

    fn ensure_handler() -> bool {
        HANDLER.call_once(|| {
            // Both handlers or neither: without the released handler the
            // down flag would stick and swallow every later press.
            let mut ok = true;
            for (kind, handler) in [
                (HOTKEY_PRESSED, pressed as *const c_void),
                (HOTKEY_RELEASED, released as *const c_void),
            ] {
                let spec = EventType {
                    class: KEYBOARD_CLASS,
                    kind,
                };
                let status = unsafe {
                    InstallEventHandler(
                        GetEventDispatcherTarget(),
                        handler,
                        1,
                        &spec,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if status != 0 {
                    log::warn!("hotkey handler install failed: code={}", status as u32 & 0xFFFF);
                    ok = false;
                }
            }
            HANDLER_OK.store(ok, Ordering::Relaxed);
        });
        HANDLER_OK.load(Ordering::Relaxed)
    }

    fn accept_press() -> bool {
        let now = Instant::now();
        let mut last = LAST_FIRE.lock().unwrap();
        if let Some(accepted) = *last
            && now.duration_since(accepted) < DEBOUNCE
        {
            return false;
        }
        *last = Some(now);
        true
    }

    unsafe extern "C" fn pressed(
        _target: *mut c_void,
        _event: *mut c_void,
        _user_data: *mut c_void,
    ) -> i32 {
        // A press while the combination is already down is an autorepeat
        // of the held keys, not a new press.
        if HOTKEY_DOWN.swap(true, Ordering::Relaxed) {
            return 0;
        }
        if !accept_press() {
            return 0;
        }
        toggle();
        0
    }

    unsafe extern "C" fn released(
        _target: *mut c_void,
        _event: *mut c_void,
        _user_data: *mut c_void,
    ) -> i32 {
        HOTKEY_DOWN.store(false, Ordering::Relaxed);
        0
    }

    fn toggle() {
        if let Some(host) = HOST.get() {
            crate::shell::toggle_main(host);
            return;
        }
        // ponytail: no host noted (registration without `init`); toggle the
        // stored window itself. Upgrade: always note the host in `init`.
        let ptr = crate::platform::ns_window_ptr();
        if ptr == 0 {
            return;
        }
        let window = ptr as *mut c_void;
        unsafe {
            use crate::platform::objc::{call_bool, call_void_obj};
            if call_bool(window, "isMiniaturized") {
                // `makeKeyAndOrderFront:` alone does not restore a
                // miniaturized window.
                call_void_obj(window, "deminiaturize:", std::ptr::null_mut());
                call_void_obj(window, "makeKeyAndOrderFront:", std::ptr::null_mut());
            } else if call_bool(window, "isVisible") {
                call_void_obj(window, "orderOut:", std::ptr::null_mut());
            } else {
                call_void_obj(window, "makeKeyAndOrderFront:", std::ptr::null_mut());
            }
        }
    }

    /// The macOS virtual keycode for a Windows virtual key. Values are
    /// the `kVK_*` constants from the SDK's `Events.h` (quoted in hex in
    /// the comments); F21-F24 (0x84-0x87) and the media, lock, system
    /// and Insert keys have no entry there and stay unmapped.
    /// `kVK_Delete` (0x33 = 51) is the Backspace key at 0x08; the
    /// Windows Delete key is `kVK_ForwardDelete` (0x75 = 117) at 0x2E.
    fn mac_keycode(vk: u16) -> Option<u32> {
        Some(match vk {
            0x08 => 51,  // Backspace: kVK_Delete 0x33
            0x09 => 48,  // Tab: kVK_Tab 0x30
            0x0D => 36,  // Enter: kVK_Return 0x24
            0x1B => 53,  // Escape: kVK_Escape 0x35
            0x20 => 49,  // Space: kVK_Space 0x31
            0x21 => 116, // PageUp: kVK_PageUp 0x74
            0x22 => 121, // PageDown: kVK_PageDown 0x79
            0x23 => 119, // End: kVK_End 0x77
            0x24 => 115, // Home: kVK_Home 0x73
            0x25 => 123, // ArrowLeft: kVK_LeftArrow 0x7B
            0x26 => 126, // ArrowUp: kVK_UpArrow 0x7E
            0x27 => 124, // ArrowRight: kVK_RightArrow 0x7C
            0x28 => 125, // ArrowDown: kVK_DownArrow 0x7D
            0x2E => 117, // Delete: kVK_ForwardDelete 0x75
            0x30 => 29,  // Digit0: kVK_ANSI_0 0x1D
            0x31 => 18,  // Digit1: kVK_ANSI_1 0x12
            0x32 => 19,  // Digit2: kVK_ANSI_2 0x13
            0x33 => 20,  // Digit3: kVK_ANSI_3 0x14
            0x34 => 21,  // Digit4: kVK_ANSI_4 0x15
            0x35 => 23,  // Digit5: kVK_ANSI_5 0x17
            0x36 => 22,  // Digit6: kVK_ANSI_6 0x16
            0x37 => 26,  // Digit7: kVK_ANSI_7 0x1A
            0x38 => 28,  // Digit8: kVK_ANSI_8 0x1C
            0x39 => 25,  // Digit9: kVK_ANSI_9 0x19
            0x41 => 0,   // KeyA: kVK_ANSI_A 0x00
            0x42 => 11,  // KeyB: kVK_ANSI_B 0x0B
            0x43 => 8,   // KeyC: kVK_ANSI_C 0x08
            0x44 => 2,   // KeyD: kVK_ANSI_D 0x02
            0x45 => 14,  // KeyE: kVK_ANSI_E 0x0E
            0x46 => 3,   // KeyF: kVK_ANSI_F 0x03
            0x47 => 5,   // KeyG: kVK_ANSI_G 0x05
            0x48 => 4,   // KeyH: kVK_ANSI_H 0x04
            0x49 => 34,  // KeyI: kVK_ANSI_I 0x22
            0x4A => 38,  // KeyJ: kVK_ANSI_J 0x26
            0x4B => 40,  // KeyK: kVK_ANSI_K 0x28
            0x4C => 37,  // KeyL: kVK_ANSI_L 0x25
            0x4D => 46,  // KeyM: kVK_ANSI_M 0x2E
            0x4E => 45,  // KeyN: kVK_ANSI_N 0x2D
            0x4F => 31,  // KeyO: kVK_ANSI_O 0x1F
            0x50 => 35,  // KeyP: kVK_ANSI_P 0x23
            0x51 => 12,  // KeyQ: kVK_ANSI_Q 0x0C
            0x52 => 15,  // KeyR: kVK_ANSI_R 0x0F
            0x53 => 1,   // KeyS: kVK_ANSI_S 0x01
            0x54 => 17,  // KeyT: kVK_ANSI_T 0x11
            0x55 => 32,  // KeyU: kVK_ANSI_U 0x20
            0x56 => 9,   // KeyV: kVK_ANSI_V 0x09
            0x57 => 13,  // KeyW: kVK_ANSI_W 0x0D
            0x58 => 7,   // KeyX: kVK_ANSI_X 0x07
            0x59 => 16,  // KeyY: kVK_ANSI_Y 0x10
            0x5A => 6,   // KeyZ: kVK_ANSI_Z 0x06
            0x5D => 110, // ContextMenu: kVK_ContextualMenu 0x6E
            0x60 => 82,  // Numpad0: kVK_ANSI_Keypad0 0x52
            0x61 => 83,  // Numpad1: kVK_ANSI_Keypad1 0x53
            0x62 => 84,  // Numpad2: kVK_ANSI_Keypad2 0x54
            0x63 => 85,  // Numpad3: kVK_ANSI_Keypad3 0x55
            0x64 => 86,  // Numpad4: kVK_ANSI_Keypad4 0x56
            0x65 => 87,  // Numpad5: kVK_ANSI_Keypad5 0x57
            0x66 => 88,  // Numpad6: kVK_ANSI_Keypad6 0x58
            0x67 => 89,  // Numpad7: kVK_ANSI_Keypad7 0x59
            0x68 => 91,  // Numpad8: kVK_ANSI_Keypad8 0x5B
            0x69 => 92,  // Numpad9: kVK_ANSI_Keypad9 0x5C
            0x6A => 67,  // NumpadMultiply: kVK_ANSI_KeypadMultiply 0x43
            0x6B => 69,  // NumpadAdd: kVK_ANSI_KeypadPlus 0x45
            0x6D => 78,  // NumpadSubtract: kVK_ANSI_KeypadMinus 0x4E
            0x6E => 65,  // NumpadDecimal: kVK_ANSI_KeypadDecimal 0x41
            0x6F => 75,  // NumpadDivide: kVK_ANSI_KeypadDivide 0x4B
            0x70 => 122, // F1: kVK_F1 0x7A
            0x71 => 120, // F2: kVK_F2 0x78
            0x72 => 99,  // F3: kVK_F3 0x63
            0x73 => 118, // F4: kVK_F4 0x76
            0x74 => 96,  // F5: kVK_F5 0x60
            0x75 => 97,  // F6: kVK_F6 0x61
            0x76 => 98,  // F7: kVK_F7 0x62
            0x77 => 100, // F8: kVK_F8 0x64
            0x78 => 101, // F9: kVK_F9 0x65
            0x79 => 109, // F10: kVK_F10 0x6D
            0x7A => 103, // F11: kVK_F11 0x67
            0x7B => 111, // F12: kVK_F12 0x6F
            0x7C => 105, // F13: kVK_F13 0x69
            0x7D => 107, // F14: kVK_F14 0x6B
            0x7E => 113, // F15: kVK_F15 0x71
            0x7F => 106, // F16: kVK_F16 0x6A
            0x80 => 64,  // F17: kVK_F17 0x40
            0x81 => 79,  // F18: kVK_F18 0x4F
            0x82 => 80,  // F19: kVK_F19 0x50
            0x83 => 90,  // F20: kVK_F20 0x5A
            0xBA => 41,  // Semicolon: kVK_ANSI_Semicolon 0x29
            0xBB => 24,  // Equal: kVK_ANSI_Equal 0x18
            0xBC => 43,  // Comma: kVK_ANSI_Comma 0x2B
            0xBD => 27,  // Minus: kVK_ANSI_Minus 0x1B
            0xBE => 47,  // Period: kVK_ANSI_Period 0x2F
            0xBF => 44,  // Slash: kVK_ANSI_Slash 0x2C
            0xC0 => 50,  // Backquote: kVK_ANSI_Grave 0x32
            0xDB => 33,  // BracketLeft: kVK_ANSI_LeftBracket 0x21
            0xDC => 42,  // Backslash: kVK_ANSI_Backslash 0x2A
            0xDD => 30,  // BracketRight: kVK_ANSI_RightBracket 0x1E
            0xDE => 39,  // Quote: kVK_ANSI_Quote 0x27
            0xE2 => 10,  // IntlBackslash: kVK_ISO_Section 0x0A
            _ => return None,
        })
    }

    pub(crate) fn register(a: &Accelerator) -> Result<(), RegisterError> {
        let Some(key) = mac_keycode(a.virtual_key()) else {
            log::warn!("hotkey key {} has no macOS keycode", a.virtual_key());
            return Err(RegisterError::Os(PARAM_ERR));
        };
        if !ensure_handler() {
            return Err(RegisterError::Os(PARAM_ERR));
        }
        let mut modifiers = 0;
        if a.modifiers() & CTRL != 0 {
            modifiers |= CONTROL_KEY;
        }
        if a.modifiers() & ALT != 0 {
            modifiers |= OPTION_KEY;
        }
        if a.modifiers() & SHIFT != 0 {
            modifiers |= SHIFT_KEY;
        }
        if a.modifiers() & WIN != 0 {
            modifiers |= CMD_KEY;
        }
        let id_number = a.id() as u32;
        let id = HotkeyId {
            signature: SIGNATURE,
            id: id_number,
        };
        {
            let refs = REFS.lock().unwrap();
            if refs.contains_key(&id_number) {
                return Err(RegisterError::Taken);
            }
        }
        let mut reference: *mut c_void = std::ptr::null_mut();
        let status = unsafe {
            RegisterEventHotKey(
                key,
                modifiers,
                id,
                GetEventDispatcherTarget(),
                0,
                &mut reference,
            )
        };
        if status == EVENT_HOTKEY_EXISTS_ERR {
            return Err(RegisterError::Taken);
        }
        if status != 0 || reference.is_null() {
            return Err(RegisterError::Os(status as u32 & 0xFFFF));
        }
        REFS.lock()
            .unwrap()
            .insert(id_number, reference as usize);
        Ok(())
    }

    pub(crate) fn unregister(a: &Accelerator) {
        // A released event for the combination being removed may never
        // arrive; do not leave the down flag stuck on it.
        HOTKEY_DOWN.store(false, Ordering::Relaxed);
        let reference = REFS.lock().unwrap().remove(&(a.id() as u32));
        if let Some(reference) = reference {
            unsafe {
                let _ = UnregisterEventHotKey(reference as *mut c_void);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::mac_keycode;

        #[test]
        fn keycodes_match_the_sdk_table() {
            // The letters the old table rotated, plus the additions.
            for (vk, mac) in [
                (0x51, 12),  // Q
                (0x52, 15),  // R
                (0x55, 32),  // U
                (0x57, 13),  // W
                (0x58, 7),   // X
                (0x59, 16),  // Y
                (0x5A, 6),   // Z
                (0x7A, 103), // F11
                (0x7B, 111), // F12
                (0x7C, 105), // F13
                (0x83, 90),  // F20
                (0x24, 115), // Home
                (0x23, 119), // End
                (0x21, 116), // PageUp
                (0x22, 121), // PageDown
                (0x2E, 117), // Delete: ForwardDelete
                (0x08, 51),  // Backspace: Delete
                (0x60, 82),  // Numpad0
                (0x6E, 65),  // NumpadDecimal
            ] {
                assert_eq!(mac_keycode(vk), Some(mac), "vk {vk:#x}");
            }
            assert_eq!(mac_keycode(0x84), None, "F21 has no kVK constant");
        }
    }
}

#[cfg(all(not(windows), target_os = "macos"))]
pub(crate) use carbon::{note_host as note_hotkey_host, register as register_carbon, unregister as unregister_carbon};

/// X11 hotkey registration on Linux: `XGrabKey` on the root window
/// with a dedicated event thread, mirroring the Carbon module's
/// staged-change flow (the `shell::hotkey` registrar names these
/// entry points `register_carbon`/`unregister_carbon` on every
/// non-Windows platform; here they are the X11 ones).
///
/// ponytail: only X11 is covered; on Wayland (or without `DISPLAY`)
/// `XOpenDisplay` fails and registration is refused honestly with
/// `Os(22)` (EINVAL, the param-error analogue). Lock/NumLock states
/// are grabbed as variants and masked out of the reported state. Key
/// repeats while held are suppressed by the down flag; the 350 ms
/// debounce in `accept_press` is a backstop. The callback toggles
/// through `shell::toggle_main` (real on X11 via EWMH, see
/// `shell_macos`) when a host was noted.
/// Upgrade: a Wayland portal (`org.freedesktop.portal.GlobalShortcuts`)
/// or `libxkbcommon` keymap handling for layout-specific keysyms.
#[cfg(all(not(windows), target_os = "linux"))]
mod x11 {
    use std::collections::HashMap;
    use std::ffi::{CString, c_char, c_int, c_uchar, c_uint, c_void};
    use std::sync::{
        LazyLock, Mutex, Once, OnceLock,
        atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
    };
    use std::time::{Duration, Instant};

    use super::{ALT, Accelerator, CTRL, RegisterError, SHIFT, WIN};
    use crate::native_runtime::Host;

    const KEY_PRESS: c_int = 2;
    const KEY_RELEASE: c_int = 3;
    const SHIFT_MASK: c_uint = 1 << 0;
    const LOCK_MASK: c_uint = 1 << 1;
    const CONTROL_MASK: c_uint = 1 << 2;
    const MOD1_MASK: c_uint = 1 << 3;
    const MOD2_MASK: c_uint = 1 << 4;
    const MOD4_MASK: c_uint = 1 << 6;
    /// `GrabModeAsync`.
    const GRAB_MODE_ASYNC: c_int = 1;
    /// `BadAccess`: another client already grabs this combination.
    const BAD_ACCESS: i32 = 10;
    /// EINVAL, the param-error analogue for "no X11 display / bad key".
    const PARAM_ERR: u32 = 22;
    const DEBOUNCE: Duration = Duration::from_millis(350);

    type Display = c_void;
    type Window = std::ffi::c_ulong;
    type ErrorHandler = unsafe extern "C" fn(*mut Display, *mut XErrorEvent) -> c_int;

    #[repr(C)]
    struct XErrorEvent {
        type_: c_int,
        serial: std::ffi::c_ulong,
        error_code: c_uchar,
        request_code: c_uchar,
        minor_code: c_uchar,
        resource_id: Window,
    }

    #[repr(C)]
    struct XKeyEvent {
        type_: c_int,
        serial: std::ffi::c_ulong,
        send_event: c_int,
        display: *mut Display,
        window: Window,
        root: Window,
        subwindow: Window,
        time: std::ffi::c_ulong,
        x: c_int,
        y: c_int,
        x_root: c_int,
        y_root: c_int,
        state: c_uint,
        keycode: c_uint,
        same_screen: c_int,
    }

    /// `XEvent` is a 192-byte union; only the leading type and the
    /// `XKeyEvent` view of a key event are read here.
    #[repr(C, align(8))]
    struct XEvent {
        data: [u64; 24],
    }

    impl XEvent {
        fn type_(&self) -> c_int {
            self.data[0] as u32 as c_int
        }

        fn as_key(&self) -> &XKeyEvent {
            // SAFETY: the caller checked `type_` is a key event, whose
            // union member is `XKeyEvent`; the buffer is 192 bytes.
            unsafe { &*(&raw const self.data as *const u8).cast::<XKeyEvent>() }
        }
    }

    #[link(name = "X11")]
    unsafe extern "C" {
        fn XOpenDisplay(display_name: *const c_char) -> *mut Display;
        fn XDefaultRootWindow(display: *mut Display) -> Window;
        fn XKeysymToKeycode(display: *mut Display, keysym: std::ffi::c_ulong) -> c_uchar;
        fn XStringToKeysym(name: *const c_char) -> std::ffi::c_ulong;
        fn XGrabKey(
            display: *mut Display,
            keycode: c_int,
            modifiers: c_uint,
            grab_window: Window,
            owner_events: c_int,
            pointer_mode: c_int,
            keyboard_mode: c_int,
        );
        fn XUngrabKey(
            display: *mut Display,
            keycode: c_int,
            modifiers: c_uint,
            grab_window: Window,
        ) -> c_int;
        fn XNextEvent(display: *mut Display, event_out: *mut XEvent) -> c_int;
        fn XSync(display: *mut Display, discard: c_int) -> c_int;
        fn XInitThreads() -> c_int;
        fn XSetErrorHandler(handler: ErrorHandler) -> ErrorHandler;
    }

    static HOST: OnceLock<Host> = OnceLock::new();
    /// Our display connection as `usize` (0 = none). Read lock-free by
    /// the error handler, which runs under Xlib's own locks.
    static DISPLAY_PTR: AtomicUsize = AtomicUsize::new(0);
    static OPEN_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));
    static EVENT_THREAD: Once = Once::new();
    static PREV_ERROR_HANDLER: OnceLock<usize> = OnceLock::new();
    static LAST_ERROR: AtomicI32 = AtomicI32::new(0);
    static GRABS: LazyLock<Mutex<HashMap<u32, (c_uchar, c_uint)>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    static HOTKEY_DOWN: AtomicBool = AtomicBool::new(false);
    static LAST_FIRE: Mutex<Option<Instant>> = Mutex::new(None);

    pub(crate) fn note_host(host: Host) {
        let _ = HOST.set(host);
    }

    /// X error handler for grab failures (`BadAccess` when another
    /// client holds the combination): record it and swallow it, so
    /// Xlib's default exit-on-error never runs for our grabs. Errors
    /// on other displays chain to the handler installed before ours.
    unsafe extern "C" fn on_error(display: *mut Display, event: *mut XErrorEvent) -> c_int {
        if display as usize == DISPLAY_PTR.load(Ordering::Relaxed) {
            // SAFETY: Xlib passes a valid `XErrorEvent`.
            LAST_ERROR.store(i32::from(unsafe { (*event).error_code }), Ordering::Relaxed);
            return 0;
        }
        if let Some(previous) = PREV_ERROR_HANDLER.get().copied()
            && previous != 0
        {
            // SAFETY: the stored value is the previous handler's address.
            let handler: ErrorHandler = unsafe { std::mem::transmute(previous) };
            return unsafe { handler(display, event) };
        }
        0
    }

    fn display() -> Option<*mut Display> {
        let ptr = DISPLAY_PTR.load(Ordering::Relaxed);
        (ptr != 0).then(|| ptr as *mut Display)
    }

    fn open_display() -> Result<*mut Display, RegisterError> {
        if let Some(display) = display() {
            return Ok(display);
        }
        let _open = OPEN_LOCK.lock().unwrap();
        if let Some(display) = display() {
            return Ok(display);
        }
        unsafe {
            XInitThreads();
            let display = XOpenDisplay(std::ptr::null());
            if display.is_null() {
                return Err(RegisterError::Os(PARAM_ERR));
            }
            DISPLAY_PTR.store(display as usize, Ordering::Relaxed);
            let previous = XSetErrorHandler(on_error);
            let _ = PREV_ERROR_HANDLER.set(std::mem::transmute::<ErrorHandler, usize>(previous));
            Ok(display)
        }
    }

    fn accept_press() -> bool {
        let now = Instant::now();
        let mut last = LAST_FIRE.lock().unwrap();
        if let Some(accepted) = *last
            && now.duration_since(accepted) < DEBOUNCE
        {
            return false;
        }
        *last = Some(now);
        true
    }

    fn toggle() {
        match HOST.get() {
            Some(host) => crate::shell::toggle_main(host),
            None => log::warn!("hotkey pressed with no host noted; ignoring"),
        }
    }

    fn ensure_event_thread(display: *mut Display) {
        // The display pointer crosses threads as an address (`usize`
        // is `Send`); the connection itself is only used through
        // Xlib's thread-safe entry points after `XInitThreads`.
        let display_addr = display as usize;
        EVENT_THREAD.call_once(move || {
            std::thread::Builder::new()
                .name("argus-hotkey-x11".into())
                .spawn(move || {
                    let display = display_addr as *mut Display;
                    loop {
                        let mut event = XEvent { data: [0; 24] };
                        // SAFETY: `display` stays open for the process life.
                        let status = unsafe { XNextEvent(display, &mut event) };
                        if status != 0 {
                            continue;
                        }
                        match event.type_() {
                            KEY_PRESS => {
                                let key = event.as_key();
                                let normalized = key.state & !(LOCK_MASK | MOD2_MASK);
                                let matched = GRABS
                                    .lock()
                                    .unwrap()
                                    .values()
                                    .any(|(keycode, mods)| {
                                        u32::from(*keycode) == key.keycode && *mods == normalized
                                    });
                                if !matched || HOTKEY_DOWN.swap(true, Ordering::Relaxed) {
                                    continue;
                                }
                                if accept_press() {
                                    toggle();
                                }
                            }
                            KEY_RELEASE => {
                                HOTKEY_DOWN.store(false, Ordering::Relaxed);
                            }
                            _ => {}
                        }
                    }
                })
                .expect("spawn hotkey event thread");
        });
    }

    /// The X keysym name for a stored accelerator key code (the last
    /// `+` token of the canonical form, e.g. `KeyA`, `ArrowUp`).
    fn keysym_name(code: &str) -> String {
        match code {
            "Escape" => "Escape".into(),
            "Enter" => "Return".into(),
            "Space" => "space".into(),
            "Tab" => "Tab".into(),
            "Backspace" => "BackSpace".into(),
            "Delete" => "Delete".into(),
            "Insert" => "Insert".into(),
            "Home" => "Home".into(),
            "End" => "End".into(),
            "PageUp" => "Prior".into(),
            "PageDown" => "Next".into(),
            "ArrowUp" => "Up".into(),
            "ArrowDown" => "Down".into(),
            "ArrowLeft" => "Left".into(),
            "ArrowRight" => "Right".into(),
            "CapsLock" => "Caps_Lock".into(),
            "ScrollLock" => "Scroll_Lock".into(),
            "NumLock" => "Num_Lock".into(),
            "Pause" => "Pause".into(),
            "PrintScreen" => "Print".into(),
            "ContextMenu" => "Menu".into(),
            "Semicolon" => "semicolon".into(),
            "Equal" => "equal".into(),
            "Comma" => "comma".into(),
            "Minus" => "minus".into(),
            "Period" => "period".into(),
            "Slash" => "slash".into(),
            "Backquote" => "grave".into(),
            "BracketLeft" => "bracketleft".into(),
            "BracketRight" => "bracketright".into(),
            "Backslash" | "IntlBackslash" => "backslash".into(),
            "Quote" => "apostrophe".into(),
            "NumpadAdd" => "KP_Add".into(),
            "NumpadSubtract" => "KP_Subtract".into(),
            "NumpadMultiply" => "KP_Multiply".into(),
            "NumpadDivide" => "KP_Divide".into(),
            "NumpadDecimal" => "KP_Decimal".into(),
            "NumpadEnter" => "KP_Enter".into(),
            other if other.starts_with("Key") && other.len() == 4 => {
                other[3..].to_ascii_lowercase()
            }
            other if other.starts_with("Digit") && other.len() == 6 => other[5..].to_owned(),
            other if other.starts_with("Numpad") && other.len() == 7 => {
                format!("KP_{}", &other[6..])
            }
            other if other.len() > 1
                && other.starts_with('F')
                && other[1..].bytes().all(|b| b.is_ascii_digit()) =>
            {
                other.to_owned()
            }
            other => other.to_owned(),
        }
    }

    fn keysym_for(a: &Accelerator) -> Option<std::ffi::c_ulong> {
        let canonical = a.canonical();
        let code = canonical.rsplit('+').next()?;
        let name = CString::new(keysym_name(code)).ok()?;
        let keysym = unsafe { XStringToKeysym(name.as_ptr()) };
        (keysym != 0).then_some(keysym)
    }

    fn modifiers_for(a: &Accelerator) -> c_uint {
        let mut modifiers = 0;
        if a.modifiers() & CTRL != 0 {
            modifiers |= CONTROL_MASK;
        }
        if a.modifiers() & ALT != 0 {
            modifiers |= MOD1_MASK;
        }
        if a.modifiers() & SHIFT != 0 {
            modifiers |= SHIFT_MASK;
        }
        if a.modifiers() & WIN != 0 {
            modifiers |= MOD4_MASK;
        }
        modifiers
    }

    fn grab_variants(display: *mut Display, keycode: c_uchar, modifiers: c_uint) {
        let root = unsafe { XDefaultRootWindow(display) };
        // Lock/NumLock variants, so the grab fires whatever those
        // states are; the event state is masked the same way.
        for extra in [0, LOCK_MASK, MOD2_MASK, LOCK_MASK | MOD2_MASK] {
            unsafe {
                XGrabKey(
                    display,
                    c_int::from(keycode),
                    modifiers | extra,
                    root,
                    0,
                    GRAB_MODE_ASYNC,
                    GRAB_MODE_ASYNC,
                );
            }
        }
        unsafe { XSync(display, 0) };
    }

    fn ungrab_variants(display: *mut Display, keycode: c_uchar, modifiers: c_uint) {
        let root = unsafe { XDefaultRootWindow(display) };
        for extra in [0, LOCK_MASK, MOD2_MASK, LOCK_MASK | MOD2_MASK] {
            unsafe {
                XUngrabKey(display, c_int::from(keycode), modifiers | extra, root);
            }
        }
        unsafe { XSync(display, 0) };
    }

    pub(crate) fn register(a: &Accelerator) -> Result<(), RegisterError> {
        let id = a.id() as u32;
        if GRABS.lock().unwrap().contains_key(&id) {
            return Err(RegisterError::Taken);
        }
        let Some(keysym) = keysym_for(a) else {
            log::warn!("hotkey key has no X keysym name");
            return Err(RegisterError::Os(PARAM_ERR));
        };
        let display = open_display()?;
        let keycode = unsafe { XKeysymToKeycode(display, keysym) };
        if keycode == 0 {
            log::warn!("hotkey keysym has no keycode on this keymap");
            return Err(RegisterError::Os(PARAM_ERR));
        }
        let modifiers = modifiers_for(a);
        LAST_ERROR.store(0, Ordering::Relaxed);
        grab_variants(display, keycode, modifiers);
        let error = LAST_ERROR.load(Ordering::Relaxed);
        if error != 0 {
            ungrab_variants(display, keycode, modifiers);
            if error == BAD_ACCESS {
                return Err(RegisterError::Taken);
            }
            log::warn!("hotkey grab failed: x11 error {error}");
            return Err(RegisterError::Os(error as u32));
        }
        GRABS.lock().unwrap().insert(id, (keycode, modifiers));
        ensure_event_thread(display);
        Ok(())
    }

    pub(crate) fn unregister(a: &Accelerator) {
        HOTKEY_DOWN.store(false, Ordering::Relaxed);
        let removed = GRABS.lock().unwrap().remove(&(a.id() as u32));
        if let Some((keycode, modifiers)) = removed
            && let Some(display) = display()
        {
            ungrab_variants(display, keycode, modifiers);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::keysym_name;

        #[test]
        fn keysym_names_match_the_x11_names() {
            for (code, name) in [
                ("KeyA", "a"),
                ("Digit5", "5"),
                ("Escape", "Escape"),
                ("Enter", "Return"),
                ("ArrowUp", "Up"),
                ("PageDown", "Next"),
                ("F12", "F12"),
                ("Numpad3", "KP_3"),
                ("Backquote", "grave"),
            ] {
                assert_eq!(keysym_name(code), name, "{code}");
            }
        }
    }
}

#[cfg(all(not(windows), target_os = "linux"))]
pub(crate) use x11::{note_host as note_hotkey_host, register as register_carbon, unregister as unregister_carbon};

/// Outside macOS and Linux there is no registration; the settings page
/// still validates the combination and reports the failure.
#[cfg(all(not(windows), not(any(target_os = "macos", target_os = "linux"))))]
pub(crate) fn note_hotkey_host(_host: crate::native_runtime::Host) {}

#[cfg(all(not(windows), not(any(target_os = "macos", target_os = "linux"))))]
pub(crate) fn register_carbon(_a: &Accelerator) -> Result<(), RegisterError> {
    Err(RegisterError::Os(0))
}

#[cfg(all(not(windows), not(any(target_os = "macos", target_os = "linux"))))]
pub(crate) fn unregister_carbon(_a: &Accelerator) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn recording_uses_layout_virtual_keys_and_rejects_text_modifiers() {
        for (mapped, code, shift) in [
            (0x31, "Digit1", false),
            (0x137, "Digit7", true),
            (0x41, "KeyA", false),
            (0xba, "Semicolon", false),
            (0xdc, "Backslash", false),
        ] {
            assert_eq!(layout_key(mapped), Some((code.into(), shift)));
        }
        assert_eq!(layout_key(-1), None);
        assert_eq!(layout_key(0x651), None);
        assert_eq!(layout_key(0x841), None);
        assert_eq!(mapped_label(0x8000_005e).as_deref(), Some("^"));
        assert_eq!(mapped_label(0x0416).as_deref(), Some("Ж"));
        assert_eq!(mapped_label(0), None);
        assert_eq!(mapped_label(0xd800), None);
    }

    /// Registrations kept in a list; `taken` lists combinations "another
    /// program" holds.
    #[derive(Default)]
    struct Fake {
        registered: Vec<String>,
        taken: Vec<String>,
    }

    impl Registrar for Fake {
        fn register(&mut self, a: &Accelerator) -> Result<(), RegisterError> {
            let name = a.canonical();
            if self.taken.contains(&name) || self.registered.contains(&name) {
                return Err(RegisterError::Taken);
            }
            self.registered.push(name);
            Ok(())
        }

        fn unregister(&mut self, a: &Accelerator) {
            let name = a.canonical();
            self.registered.retain(|r| *r != name);
        }
    }

    fn ok_save(_: &str) -> std::io::Result<()> {
        Ok(())
    }

    fn failing_save(_: &str) -> std::io::Result<()> {
        Err(std::io::Error::other("read-only"))
    }

    fn started(saved: &str) -> (Hotkey, Fake) {
        let mut hotkey = Hotkey::default();
        let mut fake = Fake::default();
        hotkey.restore(&mut fake, Some(saved));
        (hotkey, fake)
    }

    #[test]
    fn parses_stored_and_hand_written_forms() {
        let canonical = |text: &str| parse(text).map(|a| a.canonical());
        assert_eq!(
            canonical(crate::settings::DEFAULT_HOTKEY).as_deref(),
            Ok("Ctrl+Alt+Escape")
        );
        assert_eq!(
            canonical("super+shift+alt+ctrl+k").as_deref(),
            Ok("Ctrl+Alt+Shift+Super+KeyK")
        );
        assert_eq!(canonical(" Control + Esc ").as_deref(), Ok("Ctrl+Escape"));
        assert_eq!(
            canonical("Ctrl+Alt+NumpadEnter").as_deref(),
            Ok("Ctrl+Alt+Enter")
        );
        assert_eq!(canonical("Win+Up").as_deref(), Ok("Super+ArrowUp"));
        assert_eq!(canonical("Ctrl+7").as_deref(), Ok("Ctrl+Digit7"));
        assert_eq!(canonical("Ctrl+"), Err(Issue::Invalid));
        assert_eq!(canonical("Ctrl+K+Alt"), Err(Issue::Invalid));
        assert_eq!(canonical("Ctrl+Alt"), Err(Issue::NoKey));
        assert_eq!(canonical("Shift"), Err(Issue::NoKey));
        assert_eq!(canonical("Ctrl+Alt+AltRight"), Err(Issue::Unsupported));
        assert_eq!(canonical("Ctrl+Alt+NumpadEqual"), Err(Issue::Unsupported));
    }

    #[test]
    fn default_hotkey_follows_the_rules() {
        let a = parse(crate::settings::DEFAULT_HOTKEY).unwrap();
        assert_eq!(check(&a), Ok(()));
    }

    #[test]
    fn key_table_is_consistent() {
        let mut codes = std::collections::HashSet::new();
        let mut vks = std::collections::HashSet::new();
        for key in &TABLE.keys {
            assert!(codes.insert(key.code.as_str()), "{} twice", key.code);
            assert!(vks.insert(key.vk), "{:#x} twice", key.vk);
        }
        for name in TABLE
            .reserved
            .iter()
            .chain(&TABLE.task_manager)
            .chain(&TABLE.editing)
        {
            let a = parse(name).unwrap_or_else(|_| panic!("{name}"));
            assert_eq!(&a.canonical(), name, "not in stored form");
        }
        let largest = (0..TABLE.keys.len())
            .map(|key| {
                let mods = CTRL | ALT | SHIFT | WIN;
                Accelerator { mods, key }.id()
            })
            .max()
            .unwrap();
        assert!(largest <= 0xBFFF);
    }

    /// The cases the settings page tests too: the page refuses what is
    /// `block`, and this side must refuse exactly those, for the same reason.
    #[test]
    fn rules_match_the_settings_page() {
        #[derive(Deserialize)]
        struct Case {
            hotkey: String,
            level: String,
            #[serde(default)]
            issue: Option<String>,
        }
        let cases: Vec<Case> =
            serde_json::from_str(include_str!("../tests/hotkey-cases.json")).unwrap();
        assert!(cases.len() > 20);
        for case in cases {
            let result = parse(&case.hotkey).and_then(|a| check(&a));
            match case.level.as_str() {
                "block" => {
                    let issue = result.expect_err(&case.hotkey);
                    let name = serde_json::to_value(issue).unwrap();
                    assert_eq!(name.as_str(), case.issue.as_deref(), "{}", case.hotkey);
                }
                _ => assert_eq!(result, Ok(()), "{}", case.hotkey),
            }
        }
    }

    #[test]
    fn errors_serialize_as_the_page_expects() {
        let taken = HotkeyError::Taken {
            shortcut: "Ctrl+Alt+KeyA".into(),
        };
        assert_eq!(
            serde_json::to_value(&taken).unwrap(),
            serde_json::json!({ "kind": "taken", "shortcut": "Ctrl+Alt+KeyA" })
        );
        let invalid = HotkeyError::Invalid {
            shortcut: "Shift+KeyA".into(),
            issue: Issue::NeedsModifier,
        };
        assert_eq!(
            serde_json::to_value(&invalid).unwrap(),
            serde_json::json!({ "kind": "invalid", "shortcut": "Shift+KeyA", "issue": "needsModifier" })
        );
        assert_eq!(
            serde_json::to_value(HotkeyError::SaveFailed).unwrap(),
            serde_json::json!({ "kind": "saveFailed" })
        );
    }

    #[test]
    fn startup_registers_saved_values_even_outside_the_rules() {
        let (hotkey, fake) = started("Shift+KeyA");
        assert_eq!(fake.registered, ["Shift+KeyA"]);
        assert_eq!(hotkey.error, None);

        let (hotkey, fake) = started("Ctrl+Alt+NumpadEqual");
        assert!(fake.registered.is_empty());
        assert!(matches!(
            hotkey.error,
            Some(HotkeyError::Invalid {
                issue: Issue::Unsupported,
                ..
            })
        ));

        let mut off = Hotkey::default();
        let mut fake = Fake::default();
        off.restore(&mut fake, None);
        assert!(fake.registered.is_empty());
        assert_eq!(off.error, None);
    }

    #[test]
    fn startup_reports_a_taken_hotkey_and_a_retry_recovers() {
        let mut hotkey = Hotkey::default();
        let mut fake = Fake {
            taken: vec!["Ctrl+Alt+Escape".into()],
            ..Fake::default()
        };
        hotkey.restore(&mut fake, Some("Ctrl+Alt+Escape"));
        assert!(matches!(hotkey.error, Some(HotkeyError::Taken { .. })));
        assert!(
            !hotkey.restore(&mut fake, Some("Ctrl+Alt+Escape")),
            "nothing changed"
        );

        fake.taken.clear();
        assert!(hotkey.restore(&mut fake, Some("Ctrl+Alt+Escape")));
        assert_eq!(hotkey.error, None);
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
        assert!(
            !hotkey.restore(&mut fake, Some("Ctrl+Alt+Escape")),
            "already registered"
        );
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
    }

    #[test]
    fn change_replaces_registers_and_saves() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        let mut saved = String::new();
        hotkey
            .change(&mut fake, "ctrl+alt+k", |v| {
                saved = v.into();
                Ok(())
            })
            .unwrap();
        assert_eq!(saved, "Ctrl+Alt+KeyK");
        assert_eq!(fake.registered, ["Ctrl+Alt+KeyK"]);

        // The same combination again: saved, not registered twice.
        hotkey.change(&mut fake, "Ctrl+Alt+KeyK", ok_save).unwrap();
        assert_eq!(fake.registered, ["Ctrl+Alt+KeyK"]);

        assert!(hotkey.change(&mut fake, "", ok_save).is_err());
        assert_eq!(fake.registered, ["Ctrl+Alt+KeyK"]);
    }

    fn save_nothing() -> std::io::Result<()> {
        Ok(())
    }

    #[test]
    fn turning_off_keeps_the_combination_for_turning_on() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        hotkey
            .set_enabled(&mut fake, false, "Ctrl+Alt+Escape", save_nothing)
            .unwrap();
        assert!(fake.registered.is_empty());
        assert_eq!(hotkey.registered, None);

        hotkey
            .set_enabled(&mut fake, true, "Ctrl+Alt+Escape", save_nothing)
            .unwrap();
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
    }

    #[test]
    fn turning_on_a_taken_hotkey_leaves_it_off() {
        let mut hotkey = Hotkey::default();
        let mut fake = Fake {
            taken: vec!["Ctrl+Alt+Escape".into()],
            ..Fake::default()
        };
        hotkey.restore(&mut fake, None);
        let error = hotkey
            .set_enabled(&mut fake, true, "Ctrl+Alt+Escape", save_nothing)
            .unwrap_err();
        assert!(matches!(error, HotkeyError::Taken { .. }));
        assert_eq!(hotkey.registered, None);
    }

    #[test]
    fn a_failed_save_leaves_the_hotkey_on_or_off_as_it_was() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        let failing = || Err(std::io::Error::other("read-only"));
        let error = hotkey
            .set_enabled(&mut fake, false, "Ctrl+Alt+Escape", failing)
            .unwrap_err();
        assert_eq!(error, HotkeyError::SaveFailed);
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);

        hotkey
            .set_enabled(&mut fake, false, "Ctrl+Alt+Escape", save_nothing)
            .unwrap();
        let error = hotkey
            .set_enabled(&mut fake, true, "Ctrl+Alt+Escape", failing)
            .unwrap_err();
        assert_eq!(error, HotkeyError::SaveFailed);
        assert!(fake.registered.is_empty());
    }

    #[test]
    fn recording_a_combination_while_off_turns_it_on() {
        let mut hotkey = Hotkey::default();
        let mut fake = Fake::default();
        hotkey.restore(&mut fake, None);
        hotkey.change(&mut fake, "Ctrl+Alt+KeyK", ok_save).unwrap();
        assert_eq!(fake.registered, ["Ctrl+Alt+KeyK"]);
    }

    #[test]
    fn change_refuses_combinations_against_the_rules() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        let error = hotkey.change(&mut fake, "Shift+KeyA", ok_save).unwrap_err();
        assert_eq!(
            error,
            HotkeyError::Invalid {
                shortcut: "Shift+KeyA".into(),
                issue: Issue::NeedsModifier
            }
        );
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
    }

    #[test]
    fn a_taken_combination_leaves_the_old_one() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        fake.taken.push("Ctrl+Alt+KeyA".into());
        let error = hotkey
            .change(&mut fake, "Ctrl+Alt+KeyA", ok_save)
            .unwrap_err();
        assert!(matches!(error, HotkeyError::Taken { .. }));
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
        assert_eq!(hotkey.registered, parse("Ctrl+Alt+Escape").ok());
    }

    #[test]
    fn a_change_waiting_for_its_save_keeps_the_old_combination_until_done() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        let (staged, canonical) = hotkey.stage_change(&mut fake, "Ctrl+Alt+KeyK").unwrap();
        assert_eq!(canonical, "Ctrl+Alt+KeyK");
        // Both are registered while the save runs; the change in progress
        // decides what stays, so a resume or a retry meanwhile does nothing,
        // and a second change waits its turn.
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape", "Ctrl+Alt+KeyK"]);
        assert!(!hotkey.restore(&mut fake, Some("Ctrl+Alt+KeyK")));
        assert!(!hotkey.restore(&mut fake, Some("Ctrl+Alt+Escape")));
        assert_eq!(
            hotkey
                .stage_enabled(&mut fake, false, "Ctrl+Alt+Escape")
                .unwrap_err(),
            HotkeyError::SaveFailed
        );
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape", "Ctrl+Alt+KeyK"]);
        hotkey.finish(&mut fake, staged, true).unwrap();
        assert_eq!(fake.registered, ["Ctrl+Alt+KeyK"]);
        assert_eq!(hotkey.registered, parse("Ctrl+Alt+KeyK").ok());

        // Saved or not, the next change may start once one is done.
        let (staged, _) = hotkey.stage_change(&mut fake, "Ctrl+Alt+KeyJ").unwrap();
        assert_eq!(
            hotkey.finish(&mut fake, staged, false).unwrap_err(),
            HotkeyError::SaveFailed
        );
        assert_eq!(fake.registered, ["Ctrl+Alt+KeyK"]);
        let staged = hotkey
            .stage_enabled(&mut fake, false, "Ctrl+Alt+KeyK")
            .unwrap();
        hotkey.finish(&mut fake, staged, true).unwrap();
        assert!(fake.registered.is_empty());
    }

    #[test]
    fn a_failed_save_leaves_no_second_hotkey() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        let error = hotkey
            .change(&mut fake, "Ctrl+Alt+KeyK", failing_save)
            .unwrap_err();
        assert_eq!(error, HotkeyError::SaveFailed);
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
        assert_eq!(hotkey.registered, parse("Ctrl+Alt+Escape").ok());
    }

    #[test]
    fn suspension_frees_the_combination_until_resumed_or_changed() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        let generation = hotkey.generation;
        hotkey.suspend(&mut fake);
        assert!(fake.registered.is_empty());
        assert!(hotkey.generation > generation);

        // Recording the same combination while suspended registers it again.
        hotkey
            .change(&mut fake, "Ctrl+Alt+Escape", ok_save)
            .unwrap();
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
        assert!(!hotkey.suspended);

        hotkey.suspend(&mut fake);
        fake.taken.push("Ctrl+Alt+KeyA".into());
        assert!(hotkey.change(&mut fake, "Ctrl+Alt+KeyA", ok_save).is_err());
        assert!(hotkey.suspended, "still recording");
        assert!(fake.registered.is_empty());

        assert!(hotkey.restore(&mut fake, Some("Ctrl+Alt+Escape")));
        assert_eq!(fake.registered, ["Ctrl+Alt+Escape"]);
        assert!(!hotkey.suspended);
    }

    #[test]
    fn a_failed_save_while_suspended_stays_suspended() {
        let (mut hotkey, mut fake) = started("Ctrl+Alt+Escape");
        hotkey.suspend(&mut fake);
        let error = hotkey
            .change(&mut fake, "Ctrl+Alt+KeyK", failing_save)
            .unwrap_err();
        assert_eq!(error, HotkeyError::SaveFailed);
        assert!(fake.registered.is_empty());
        assert!(hotkey.suspended);
    }
}
