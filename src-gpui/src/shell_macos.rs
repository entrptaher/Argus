//! Non-Windows stand-in for the Windows shell integration (`shell.rs`).
//!
//! The taskbar monitor, the desktop monitor windows and native window
//! hooks are Windows features and stay absent. On macOS the tray is a
//! real `NSStatusItem` showing the CPU load, and the show/hide hotkey
//! is a real Carbon registration (see the `hotkey` submodule); on
//! Linux the tray and window show/hide are no-ops (see below) and the
//! hotkey registers through X11.
//!
//! ponytail: placement and hover queries return `None`/zeros. The upgrade
//! path is a native macOS/Linux window layer behind this module.

#[cfg(target_os = "macos")]
use std::ffi::c_void;
use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
#[cfg(target_os = "macos")]
use std::sync::atomic::AtomicUsize;
use std::time::{Duration, Instant};

use crate::native_runtime::{Host, HostEvent};
use crate::sampler::WindowState;
use crate::settings::{Settings, TaskbarMonitor, Theme, Thresholds, ValueFormat};

pub(crate) use crate::tray_anchor::Anchor;
pub(crate) use argus_view_logic::taskbar_layout::Target as TaskbarTarget;
pub(crate) use argus_view_logic::taskbar_layout::{Group as TaskbarGroup, Look as TaskbarLook};

/// An opaque native window handle. macOS windows are not addressed by an
/// integer handle here; the interface only passes it back to these stubs.
#[derive(Clone, Copy)]
pub(crate) struct WindowHandle(pub(crate) isize);

impl WindowHandle {
    pub(crate) fn raw(self) -> isize {
        self.0
    }
}

struct Runtime {
    flyout: AtomicBool,
    card: AtomicBool,
    desktop_monitor: AtomicBool,
    displays: Mutex<Option<Vec<displays::Display>>>,
}

fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| Runtime {
        flyout: AtomicBool::new(false),
        card: AtomicBool::new(false),
        desktop_monitor: AtomicBool::new(false),
        displays: Mutex::new(None),
    })
}

pub fn app_title() -> String {
    argus_app::config::app_title()
}

pub fn open_url(url: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let opener = "open";
    #[cfg(target_os = "linux")]
    let opener = "xdg-open";
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let opener = "open";
    std::process::Command::new(opener)
        .arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|error| argus_core::os_message::io_error(&error))
}

/// The status item, retained for the run; 0 until created.
#[cfg(target_os = "macos")]
static STATUS_ITEM: Mutex<usize> = Mutex::new(0);
#[cfg(target_os = "macos")]
static LAST_TITLE: Mutex<String> = Mutex::new(String::new());
static TRAY_CPU_BITS: AtomicU64 = AtomicU64::new(0);
/// `build_tray` was called, so a status item may be created. Test
/// instances never call it, so their sampler readings create nothing.
static TRAY_BUILT: AtomicBool = AtomicBool::new(false);
/// The status menu's Show and Quit items, for retitling on a language
/// change; 0 until the menu is built. The menu retains them.
#[cfg(target_os = "macos")]
static SHOW_ITEM: AtomicUsize = AtomicUsize::new(0);
#[cfg(target_os = "macos")]
static QUIT_ITEM: AtomicUsize = AtomicUsize::new(0);
static TRAY_LOG_ONCE: AtomicBool = AtomicBool::new(false);
/// The Linux show/toggle no-op logged once (see `show_main`).
#[cfg(not(target_os = "macos"))]
static SHELL_LOG_ONCE: AtomicBool = AtomicBool::new(false);

#[cfg(not(target_os = "macos"))]
fn log_shell_once(what: &'static str) {
    if !SHELL_LOG_ONCE.swap(true, Ordering::Relaxed) {
        log::warn!("{what}");
    }
}

fn log_tray_once(what: &'static str) {
    if !TRAY_LOG_ONCE.swap(true, Ordering::Relaxed) {
        log::warn!("status item {what}");
    }
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    // `dispatch_get_main_queue()` is `&_dispatch_main_q`: the symbol is the
    // queue struct itself, so its ADDRESS is the queue handle. Reading the
    // variable's value instead passes the struct's first field (its vtable)
    // as the queue and crashes inside libdispatch.
    static _dispatch_main_q: c_void;
    fn dispatch_async_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
    fn dispatch_sync_f(
        queue: *mut c_void,
        context: *mut c_void,
        work: unsafe extern "C" fn(*mut c_void),
    );
}

/// Main-queue actions, carried in the dispatch context itself:
/// 0 tray update, 1 show, 2 toggle, 3 tray-menu retitle. The tray
/// reading comes from `TRAY_CPU_BITS`, not the context.
#[cfg(target_os = "macos")]
extern "C" fn main_work(context: *mut c_void) {
    match context as usize {
        1 => show_on_main(),
        2 => toggle_on_main(),
        3 => retitle_tray_menu_on_main(),
        _ => update_tray_title_on_main(),
    }
}

/// Runs `main_work` on the main queue through `dispatch_async_f` (a plain
/// function pointer, no blocks). The previous hand-built global block
/// crashed the sampler thread inside libobjc on dispatch. Each job
/// carries its own action in the context, so a second dispatch cannot
/// replace the action of one already queued.
#[cfg(target_os = "macos")]
fn dispatch_main(action: u8) {
    unsafe {
        dispatch_async_f(
            &raw const _dispatch_main_q as *mut c_void,
            action as usize as *mut c_void,
            main_work,
        );
    }
}

/// The status-item menu: Show fronts the stored window, Quit terminates
/// the application. Titles come from the `tray.show` / `tray.quit`
/// locale keys and are retitled by `apply_language`.
///
/// ponytail: the Show item targets the retained `ArgusShowTarget`
/// (`argusShow:` deminiaturizes, then fronts the window) when it was
/// created at attach time; otherwise it targets the window with
/// `makeKeyAndOrderFront:`. The menu and its items are kept for the
/// run (never released), like the status item itself; `addItem:`
/// retains each item.
#[cfg(target_os = "macos")]
fn build_status_menu(window: *mut c_void) -> *mut c_void {
    unsafe {
        use crate::platform::objc::{
            call_id, call_id_obj_obj_obj, call_void_obj, class, selector, string_utf8,
        };
        let menu = call_id(call_id(class("NSMenu"), "alloc"), "init");
        if menu.is_null() {
            return std::ptr::null_mut();
        }
        let item_class = class("NSMenuItem");
        let empty = string_utf8("");
        let show_title = string_utf8(&argus_core::tr!("tray.show"));
        let show_target = crate::platform::window_delegate();
        let (show_selector, show_receiver) = if show_target.is_null() {
            (selector("makeKeyAndOrderFront:"), window)
        } else {
            (selector("argusShow:"), show_target)
        };
        let show_item = if show_title.is_null() {
            std::ptr::null_mut()
        } else {
            call_id_obj_obj_obj(
                call_id(item_class, "alloc"),
                "initWithTitle:action:keyEquivalent:",
                show_title,
                show_selector,
                empty,
            )
        };
        if !show_item.is_null() {
            if !show_receiver.is_null() {
                call_void_obj(show_item, "setTarget:", show_receiver);
            }
            call_void_obj(menu, "addItem:", show_item);
            SHOW_ITEM.store(show_item as usize, Ordering::Relaxed);
        }
        let separator = call_id(item_class, "separatorItem");
        if !separator.is_null() {
            call_void_obj(menu, "addItem:", separator);
        }
        let app = call_id(class("NSApplication"), "sharedApplication");
        let quit_title = string_utf8(&argus_core::tr!("tray.quit"));
        let quit_item = if quit_title.is_null() {
            std::ptr::null_mut()
        } else {
            call_id_obj_obj_obj(
                call_id(item_class, "alloc"),
                "initWithTitle:action:keyEquivalent:",
                quit_title,
                selector("terminate:"),
                empty,
            )
        };
        if !quit_item.is_null() {
            if !app.is_null() {
                call_void_obj(quit_item, "setTarget:", app);
            }
            call_void_obj(menu, "addItem:", quit_item);
            QUIT_ITEM.store(quit_item as usize, Ordering::Relaxed);
        }
        menu
    }
}

#[cfg(target_os = "macos")]
fn ensure_status_item() -> *mut c_void {
    let mut slot = STATUS_ITEM.lock().unwrap();
    if *slot != 0 {
        return *slot as *mut c_void;
    }
    if !TRAY_BUILT.load(Ordering::Relaxed) {
        return std::ptr::null_mut();
    }
    if !crate::platform::objc::is_main_thread() {
        return std::ptr::null_mut();
    }
    unsafe {
        use crate::platform::objc::{
            call_id, call_id_double, call_void_obj, class, selector,
        };
        let bar = call_id(class("NSStatusBar"), "systemStatusBar");
        if bar.is_null() {
            log_tray_once("systemStatusBar unavailable");
            return std::ptr::null_mut();
        }
        // `NSStatusItemLengthVariable` sizes the item to its title.
        let item = call_id_double(bar, "statusItemWithLength:", -1.0);
        if item.is_null() {
            log_tray_once("statusItemWithLength returned null");
            return std::ptr::null_mut();
        }
        let _ = call_id(item, "retain");
        // With a menu attached, a click opens the menu (the default
        // AppKit behavior when the button has no target/action) instead
        // of fronting the window directly; "Show Argus" in the menu
        // fronts it. So the button target/action stay unset here, and
        // are only set as a fallback when no menu could be built. The
        // window target is not retained by the item, and the window
        // outlives the item.
        let window = crate::platform::ns_window_ptr();
        let menu = build_status_menu(window as *mut c_void);
        if !menu.is_null() {
            call_void_obj(item, "setMenu:", menu);
        } else {
            log_tray_once("status menu unavailable");
            let button = call_id(item, "button");
            if !button.is_null() && window != 0 {
                call_void_obj(button, "setTarget:", window as *mut c_void);
                call_void_obj(button, "setAction:", selector("makeKeyAndOrderFront:"));
            }
        }
        *slot = item as usize;
        item
    }
}

#[cfg(target_os = "macos")]
fn tray_title() -> String {
    let cpu = f64::from_bits(TRAY_CPU_BITS.load(Ordering::Relaxed));
    let percent = if cpu.is_finite() {
        cpu.round().clamp(0., 100.)
    } else {
        0.
    };
    format!("{}%", percent as i32)
}

#[cfg(target_os = "macos")]
fn update_tray_title_on_main() {
    if !crate::platform::objc::is_main_thread() {
        return;
    }
    let title = tray_title();
    {
        let last = LAST_TITLE.lock().unwrap();
        if *last == title {
            return;
        }
    }
    let item = ensure_status_item();
    if item.is_null() {
        return;
    }
    unsafe {
        let text = crate::platform::objc::string_utf8(&title);
        if text.is_null() {
            log_tray_once("title string failed");
            return;
        }
        crate::platform::objc::call_void_obj(item, "setTitle:", text);
    }
    *LAST_TITLE.lock().unwrap() = title;
}

#[cfg(target_os = "macos")]
fn show_on_main() {
    let window = crate::platform::ns_window_ptr();
    if window == 0 {
        return;
    }
    unsafe {
        use crate::platform::objc::{call_bool, call_id, call_void_int, call_void_obj, class};
        // `makeKeyAndOrderFront:` alone shows nothing for a window
        // miniaturized into the Dock.
        if call_bool(window as *mut c_void, "isMiniaturized") {
            call_void_obj(window as *mut c_void, "deminiaturize:", std::ptr::null_mut());
        }
        call_void_obj(
            window as *mut c_void,
            "makeKeyAndOrderFront:",
            std::ptr::null_mut(),
        );
        let app = call_id(class("NSApplication"), "sharedApplication");
        // All windows, ignoring other apps: the modern replacement for
        // the deprecated `activateIgnoringOtherApps:`.
        call_void_int(app, "activateWithOptions:", 3);
    }
}

#[cfg(target_os = "macos")]
fn toggle_on_main() {
    let window = crate::platform::ns_window_ptr();
    if window == 0 {
        return;
    }
    unsafe {
        use crate::platform::objc::{call_bool, call_void_obj};
        if call_bool(window as *mut c_void, "isMiniaturized") {
            // Restoring from the Dock is a show, not a hide.
            call_void_obj(window as *mut c_void, "deminiaturize:", std::ptr::null_mut());
            show_on_main();
        } else if call_bool(window as *mut c_void, "isVisible") {
            call_void_obj(window as *mut c_void, "orderOut:", std::ptr::null_mut());
        } else {
            show_on_main();
        }
    }
}

/// Shows the main window in front of the others.
#[cfg(target_os = "macos")]
pub fn show_main(_app: &Host) {
    if crate::platform::objc::is_main_thread() {
        show_on_main();
    } else {
        dispatch_main(1);
    }
}

/// Shows the main window in front of the others.
///
/// ponytail: no clean GPUI visibility API is reachable from `Host` on
/// Linux (the bound window is a placeholder handle; `Window` itself is
/// only borrowed in `attach_window`). Upgrade: keep the GPUI window
/// handle or the raw X11 window id from attach time and map/raise it.
/// Documented gap for Linux v1: hide/show via tray or hotkey is
/// unavailable, and closing the window quits.
#[cfg(not(target_os = "macos"))]
pub fn show_main(_app: &Host) {
    log_shell_once("window show unavailable on Linux (no tray or hotkey show in v1)");
}

/// The hotkey toggle: hides the window when it is shown, else shows it.
#[cfg(target_os = "macos")]
pub(crate) fn toggle_main(_app: &Host) {
    if crate::platform::objc::is_main_thread() {
        toggle_on_main();
    } else {
        dispatch_main(2);
    }
}

/// The hotkey toggle. No-op on Linux for the same reason as `show_main`.
#[cfg(not(target_os = "macos"))]
pub(crate) fn toggle_main(_app: &Host) {
    log_shell_once("window toggle unavailable on Linux (no tray or hotkey show in v1)");
}

/// Creates the status item. Called from `attach_window` on the main
/// thread; from elsewhere it only queues the first reading.
#[cfg(target_os = "macos")]
pub fn build_tray(_app: &Host) -> anyhow::Result<()> {
    TRAY_BUILT.store(true, Ordering::Relaxed);
    if crate::platform::objc::is_main_thread() {
        update_tray_title_on_main();
    } else {
        dispatch_main(0);
    }
    Ok(())
}

/// Creates the tray. No-op on Linux: there is no status item in v1
/// (see the `show_main` ceiling note); the built flag is still noted
/// so the call sequence matches the other platforms.
#[cfg(not(target_os = "macos"))]
pub fn build_tray(_app: &Host) -> anyhow::Result<()> {
    TRAY_BUILT.store(true, Ordering::Relaxed);
    Ok(())
}

/// A new sample for the tray: the CPU load as the status item's title.
///
/// ponytail: only the CPU percent is shown; memory has no second line in
/// a status item title. The upgrade path is a status-item menu carrying
/// both readings, as the Windows tooltip does.
pub fn set_tray_reading(cpu: f64, _memory: f64) {
    TRAY_CPU_BITS.store(cpu.to_bits(), Ordering::Relaxed);
    // On Linux the reading is only stored: there is no tray title to
    // update (the `build_tray` ceiling note above).
    #[cfg(target_os = "macos")]
    if crate::platform::objc::is_main_thread() {
        update_tray_title_on_main();
    } else {
        dispatch_main(0);
    }
}

#[cfg(target_os = "macos")]
fn retitle_tray_menu_on_main() {
    if !crate::platform::objc::is_main_thread() {
        return;
    }
    unsafe {
        use crate::platform::objc::{call_void_obj, string_utf8};
        for (slot, title) in [
            (SHOW_ITEM.load(Ordering::Relaxed), argus_core::tr!("tray.show")),
            (QUIT_ITEM.load(Ordering::Relaxed), argus_core::tr!("tray.quit")),
        ] {
            if slot == 0 {
                continue;
            }
            let text = string_utf8(&title);
            if !text.is_null() {
                call_void_obj(slot as *mut c_void, "setTitle:", text);
            }
        }
    }
}

/// Retitles the tray menu in the current catalog language. The caller
/// (`set_language`) has already switched the catalog, so `tr!` reads
/// the new language; no settings access is needed here.
pub fn apply_language(_app: &Host) {
    // No tray menu to retitle off macOS.
    #[cfg(target_os = "macos")]
    if crate::platform::objc::is_main_thread() {
        retitle_tray_menu_on_main();
    } else {
        dispatch_main(3);
    }
}
/// macOS has no immersive-dark title bar to restyle; the frontend
/// applies the palette when it handles `ThemeChanged`, as on Windows
/// (minus the DWM attribute).
pub fn apply_theme(app: &Host, theme: Theme) {
    app.emit(HostEvent::ThemeChanged { dark: dark(theme) });
}
pub fn apply_tray(_settings: &Settings) {}
pub fn apply_taskbar_monitor(_app: &Host, _monitor: &TaskbarMonitor) {}
pub fn apply_thresholds(_thresholds: &Thresholds) {}

pub fn dark(theme: Theme) -> bool {
    crate::platform::is_dark(theme)
}

pub fn supports_mica() -> bool {
    false
}

pub fn animations_enabled() -> bool {
    true
}

pub fn test_tray_delay() -> Option<Duration> {
    None
}

pub fn sampling_state(_handle: isize) -> WindowState {
    WindowState::Shown
}

pub fn cursor() -> [i32; 2] {
    [0, 0]
}

#[cfg(target_os = "macos")]
extern "C" fn shutdown_work(_context: *mut c_void) {
    shutdown_on_main();
}

#[cfg(target_os = "macos")]
fn shutdown_on_main() {
    TRAY_BUILT.store(false, Ordering::Relaxed);
    let item = std::mem::replace(&mut *STATUS_ITEM.lock().unwrap(), 0);
    if item == 0 {
        return;
    }
    unsafe {
        use crate::platform::objc::{call_id, call_void_obj, class};
        let item = item as *mut c_void;
        let bar = call_id(class("NSStatusBar"), "systemStatusBar");
        call_void_obj(bar, "removeStatusItem:", item);
        let _ = call_id(item, "release");
    }
    *LAST_TITLE.lock().unwrap() = String::new();
}

/// Removes the status item on the main thread. Off the main thread this
/// synchronizes onto the main queue; dispatching synchronously from the
/// main thread itself would deadlock, hence the check first.
#[cfg(target_os = "macos")]
pub fn shutdown(_app: &Host) {
    if crate::platform::objc::is_main_thread() {
        shutdown_on_main();
    } else {
        unsafe {
            dispatch_sync_f(
                &raw const _dispatch_main_q as *mut c_void,
                std::ptr::null_mut(),
                shutdown_work,
            );
        }
    }
}

/// Removes the status item. There is none on Linux (see `build_tray`).
#[cfg(not(target_os = "macos"))]
pub fn shutdown(_app: &Host) {
    TRAY_BUILT.store(false, Ordering::Relaxed);
}

pub fn set_card_open(open: bool) {
    runtime().card.store(open, Ordering::Relaxed);
}

pub fn flyout_open() -> bool {
    runtime().flyout.load(Ordering::Relaxed)
}

pub fn set_flyout_open(open: bool) {
    runtime().flyout.store(open, Ordering::Relaxed);
}

pub fn set_desktop_monitor_shown(shown: bool) {
    runtime().desktop_monitor.store(shown, Ordering::Relaxed);
}

pub fn clear_preview_painter() {}

pub fn taskbar_light() -> bool {
    false
}

pub fn taskbar_cut() -> Vec<String> {
    Vec::new()
}

pub fn taskbar_color(light: bool) -> u32 {
    if light { 0x00f3_f3f3 } else { 0x0020_2020 }
}

pub fn taskbar_default_family() -> String {
    String::new()
}

pub fn taskbar_preview(
    _groups: &[TaskbarGroup],
    _look: TaskbarLook,
    _family: &str,
    _light: bool,
    _scale: f32,
) -> Option<(u32, u32, Vec<u8>)> {
    None
}

pub fn taskbar_monitor_rect() -> Option<[i32; 4]> {
    None
}

pub fn taskbar_monitor_on() -> Option<(String, bool)> {
    None
}

pub fn taskbar_monitor_anchor() -> Option<Anchor> {
    None
}

pub fn taskbar_hovered() -> Option<(TaskbarTarget, Anchor)> {
    None
}

pub fn taskbar_lit() -> Option<(TaskbarTarget, [i32; 4], Vec<[i32; 4]>)> {
    None
}

pub fn set_taskbar_readings(_groups: Vec<TaskbarGroup>, _format: ValueFormat) {}

pub fn set_test_taskbar_edge(_edge: &str) -> bool {
    false
}

pub fn set_test_taskbar_length(_length: Option<i32>) {}

pub fn set_test_taskbar_hover(_target: Option<TaskbarTarget>) {}

pub fn set_test_taskbar_work(_height: Option<i32>) {}

pub fn rest_on_test_taskbar(_target: TaskbarTarget) -> Option<(TaskbarTarget, Anchor)> {
    None
}

pub fn desk_hovered() -> Option<(String, Anchor)> {
    None
}

pub fn desk_spot(_reading: &str) -> Option<Anchor> {
    None
}

pub fn desk_monitor_rect() -> Option<[i32; 4]> {
    None
}

pub fn notify_update(_title: &str, _text: &str) {}

pub fn set_tray_update(_app: &Host, _version: Option<&str>) {}

pub fn tray_hover(_app: &Host, _rest: bool) {}

pub fn mark_right_press() {}

pub fn right_press() -> Option<Instant> {
    None
}

pub fn sample_anchor() -> Anchor {
    Anchor {
        icon: [0; 4],
        work: [0; 4],
        monitor: [0; 4],
        scale: 1.,
        overflow: None,
        aside: None,
    }
}

pub(crate) fn ignores_pointer(_message: u32) -> bool {
    false
}

pub(crate) fn ignored_pointer(_message: u32) -> isize {
    0
}

pub mod displays {
    pub use super::Display;

    pub fn displays() -> Vec<Display> {
        super::runtime()
            .displays
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_default()
    }

    pub fn forget() {}

    pub fn changes() -> u64 {
        0
    }

    pub fn set_test(list: Option<Vec<Display>>) {
        *super::runtime().displays.lock().unwrap() = list;
    }

    pub fn testing() -> bool {
        super::runtime().displays.lock().unwrap().is_some()
    }
}

/// A display of the desktop.
#[derive(Clone, Debug, Default, PartialEq, serde::Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Display {
    pub key: String,
    pub name: String,
    pub primary: bool,
    pub rect: [i32; 4],
    #[serde(skip)]
    pub monitor: isize,
}

impl Display {
    pub fn width(&self) -> i32 {
        self.rect[2] - self.rect[0]
    }

    pub fn height(&self) -> i32 {
        self.rect[3] - self.rect[1]
    }
}

pub mod flyout {
    use super::WindowHandle;

    pub(crate) fn install(_window: &gpui_kit::gpui::Window) -> WindowHandle {
        WindowHandle(0)
    }

    pub(crate) fn set_passive(_passive: bool) {}
    pub(crate) fn set_alpha(_window: WindowHandle, _alpha: Option<u8>) {}
    pub(crate) fn place(_window: WindowHandle, _x: i32, _y: i32, _width: i32, _height: i32) {}
    pub(crate) fn move_to(_window: WindowHandle, _x: i32, _y: i32) {}
    pub(crate) fn activate(_window: WindowHandle) {}
    pub(crate) fn dismiss_on_foreground(_pair: Option<(WindowHandle, isize)>) {}
    pub(crate) fn hide(_window: WindowHandle) {}
    pub(crate) fn visible(_window: WindowHandle) -> bool {
        false
    }
    pub(crate) fn rect(_window: WindowHandle) -> [i32; 4] {
        [0, 0, 0, 0]
    }
}

pub mod desk {
    use super::WindowHandle;
    use crate::settings::DesktopMonitor;

    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Spot {
        pub reading: String,
        pub rect: [i32; 4],
    }

    #[derive(Clone, Debug, PartialEq)]
    pub(crate) struct Placed {
        pub reading: String,
        pub part: [i32; 4],
        pub window: [i32; 4],
    }

    pub(crate) fn install(_window: &gpui_kit::gpui::Window) -> WindowHandle {
        WindowHandle(0)
    }

    pub fn origin(position: Option<[i32; 2]>, _width: i32, _height: i32, margin: i32) -> (i32, i32) {
        position.map_or((margin, margin), |at| (at[0], at[1]))
    }

    pub fn work_width(_at: Option<(i32, i32)>) -> i32 {
        1920
    }

    pub fn resized(x: i32, y: i32, _old_width: i32, _width: i32, _height: i32) -> (i32, i32) {
        (x, y)
    }

    pub(crate) fn on_screen(_window: WindowHandle) -> bool {
        false
    }

    pub(crate) fn show(
        _window: WindowHandle,
        _monitor: &DesktopMonitor,
        _x: i32,
        _y: i32,
        _width: i32,
        _height: i32,
    ) {
    }

    pub(crate) fn position(_window: WindowHandle) -> (i32, i32) {
        (0, 0)
    }

    pub(crate) fn visible(_window: WindowHandle) -> bool {
        false
    }

    pub(crate) fn set_spots(_spots: Vec<Spot>) {}

    pub(crate) fn spot_count() -> usize {
        0
    }

    pub(crate) fn hovered() -> Option<Placed> {
        None
    }

    pub(crate) fn spot(_reading: &str) -> Option<Placed> {
        None
    }

    pub(crate) fn shown_rect() -> Option<[i32; 4]> {
        None
    }
}

pub mod hotkey {
    //! The show/hide hotkey through platform registration (Carbon on
    //! macOS, X11 `XGrabKey` on Linux), mirroring the Windows module's
    //! staged-change flow. Registration itself is in `crate::hotkey`
    //! (`register_carbon`/`unregister_carbon` name the platform entry
    //! points on every non-Windows target); the pressed callback
    //! toggles through `shell::toggle_main`.
    //!
    //! ponytail: registration runs on the calling thread instead of the
    //! main thread, and an unmapped key fails with an OS code. The
    //! upgrade path is to dispatch registration to the main thread and
    //! to map the whole key table.

    use std::time::Duration;

    use crate::hotkey::{
        Accelerator, HotkeyError, RegisterError, Registrar, Staged, note_hotkey_host, parse,
        register_carbon, unregister_carbon,
    };
    use crate::native_runtime::{Host, HostEvent, NativeWindow};
    use crate::settings::{SettingsStore, Unsaved};

    const SUSPEND_LIMIT: Duration = Duration::from_secs(60);

    struct System;

    impl Registrar for System {
        fn register(&mut self, a: &Accelerator) -> Result<(), RegisterError> {
            register_carbon(a)
        }

        fn unregister(&mut self, a: &Accelerator) {
            unregister_carbon(a);
        }
    }

    /// Registers the saved hotkey and notes the host for the callback;
    /// called once from `attach_window`.
    pub fn init(app: &Host, _window: &NativeWindow) {
        note_hotkey_host(app.clone());
        let store = app.settings();
        let saved = store.get().hotkey;
        if let Ok(a) = parse(&saved) {
            store.amend(move |settings| settings.hotkey = a.canonical());
        }
        let state = app.hotkey();
        let mut hotkey = state.0.lock().unwrap();
        hotkey.restore(&mut System, saved_hotkey(store).as_deref());
        if let Some(e) = hotkey.error() {
            log::warn!("hotkey not registered: {}", e.summary());
        }
    }

    fn saved_hotkey(store: &SettingsStore) -> Option<String> {
        let settings = store.get();
        (settings.hotkey_enabled && !store.unread()).then_some(settings.hotkey)
    }

    fn refuse_unread(app: &Host, what: &str) -> Result<(), HotkeyError> {
        if app.settings().unread() {
            log::warn!("hotkey not {what}: the saved settings could not be read at start");
            return Err(HotkeyError::SaveFailed);
        }
        Ok(())
    }

    pub fn error(app: &Host) -> Option<HotkeyError> {
        app.hotkey().0.lock().unwrap().error().cloned()
    }

    /// A hotkey change registered and made in the settings: `unsaved` is
    /// saved off the main thread, then `finish` completes the change.
    pub struct HotkeyChange {
        pub unsaved: Unsaved,
        pub finish: HotkeyFinish,
    }

    pub struct HotkeyFinish {
        staged: Staged,
        before: (String, bool),
        after: (String, bool),
        what: &'static str,
    }

    impl HotkeyChange {
        fn new(app: &Host, staged: Staged, after: (String, bool), what: &'static str) -> Self {
            let store = app.settings();
            let settings = store.get();
            let before = (settings.hotkey, settings.hotkey_enabled);
            let value = after.clone();
            let unsaved = store.change(move |s| {
                s.hotkey.clone_from(&value.0);
                s.hotkey_enabled = value.1;
            });
            Self {
                unsaved,
                finish: HotkeyFinish {
                    staged,
                    before,
                    after,
                    what,
                },
            }
        }
    }

    impl HotkeyFinish {
        pub fn run(
            self,
            app: &Host,
            saved: std::io::Result<()>,
        ) -> (Result<(), HotkeyError>, Option<Unsaved>) {
            let result = app
                .hotkey()
                .0
                .lock()
                .unwrap()
                .finish(&mut System, self.staged, saved.is_ok());
            let Err(e) = &result else {
                return (result, None);
            };
            log::warn!("hotkey not {}: {}", self.what, e.summary());
            let (before, after) = (self.before, self.after);
            let undo = app.settings().change(move |s| {
                if s.hotkey == after.0 && s.hotkey_enabled == after.1 {
                    s.hotkey.clone_from(&before.0);
                    s.hotkey_enabled = before.1;
                }
            });
            (result, Some(undo))
        }
    }

    pub fn set(app: &Host, text: &str) -> Result<HotkeyChange, HotkeyError> {
        refuse_unread(app, "changed")?;
        let staged = app
            .hotkey()
            .0
            .lock()
            .unwrap()
            .stage_change(&mut System, text);
        let (staged, canonical) =
            staged.inspect_err(|e| log::warn!("hotkey not changed: {}", e.summary()))?;
        Ok(HotkeyChange::new(app, staged, (canonical, true), "changed"))
    }

    pub fn set_enabled(app: &Host, enabled: bool) -> Result<HotkeyChange, HotkeyError> {
        refuse_unread(app, "turned on or off")?;
        let saved = app.settings().get().hotkey;
        let staged = app
            .hotkey()
            .0
            .lock()
            .unwrap()
            .stage_enabled(&mut System, enabled, &saved);
        let staged =
            staged.inspect_err(|e| log::warn!("hotkey not turned on or off: {}", e.summary()))?;
        Ok(HotkeyChange::new(
            app,
            staged,
            (saved, enabled),
            "turned on or off",
        ))
    }

    pub fn suspend(app: &Host) {
        let generation = {
            let mut hotkey = app.hotkey().0.lock().unwrap();
            hotkey.suspend(&mut System);
            hotkey.generation()
        };
        let app = app.clone();
        std::thread::spawn(move || {
            std::thread::sleep(SUSPEND_LIMIT);
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || {
                let stale = {
                    let hotkey = handle.hotkey().0.lock().unwrap();
                    !hotkey.suspended() || hotkey.generation() != generation
                };
                if !stale && resume(&handle) {
                    handle.emit(HostEvent::HotkeyChanged);
                }
            });
        });
    }

    pub fn resume(app: &Host) -> bool {
        let saved = saved_hotkey(app.settings());
        app.hotkey()
            .0
            .lock()
            .unwrap()
            .restore(&mut System, saved.as_deref())
    }

    pub fn resume_if_suspended(app: &Host) {
        let suspended = app.hotkey().0.lock().unwrap().suspended();
        if suspended && resume(app) {
            app.emit(HostEvent::HotkeyChanged);
        }
    }

    pub fn retry_failed(app: &Host) {
        let failed = |app: &Host| {
            let hotkey = app.hotkey().0.lock().unwrap();
            !hotkey.suspended()
                && matches!(
                    hotkey.error(),
                    Some(HotkeyError::Taken { .. } | HotkeyError::Failed { .. })
                )
        };
        if failed(app) {
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || {
                if failed(&handle) && resume(&handle) {
                    handle.emit(HostEvent::HotkeyChanged);
                }
            });
        }
    }

}
