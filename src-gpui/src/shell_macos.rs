//! Non-Windows stand-in for the Windows shell integration (`shell.rs`).
//!
//! The taskbar monitor and native window hooks are Windows features
//! and stay absent. On macOS the tray is a real `NSStatusItem` showing
//! the CPU load, the show/hide hotkey is a real Carbon registration
//! (see the `hotkey` submodule), and the desktop monitor and tray
//! flyout windows the frontend opens are placed and shown through
//! AppKit (`desk`/`flyout` below); on Linux the tray is a
//! StatusNotifierItem (see `tray_sni` below), window show/hide go
//! through X11 window messages to the id kept at attach time, and
//! the hotkey registers through X11.
//!
//! ponytail: secondary-window placement converts through the primary
//! display only, the desktop monitor has no drag or menu, the tray has
//! no hover/right-click trigger of its own (the status item's menu
//! opens instead), and pointer-rest queries return `None`. The upgrade
//! path is a fuller native macOS window layer behind this module.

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

// --- macOS secondary-window coordinates -----------------------------------
//
// The frontend works in physical pixels with a top-left origin, as on
// Windows (see `tray_anchor` and `shell::desk`). AppKit works in points
// with a bottom-left origin. The helpers below convert between the two
// for the primary display only.
//
// ponytail: only the primary display is converted through. A secondary
// window placed on another display keeps the primary's origin, so it can
// land offset there. Upgrade: convert through the screen the target
// point lies on.

#[cfg(target_os = "macos")]
struct ScreenInfo {
    frame: crate::platform::objc::Rect,
    visible: crate::platform::objc::Rect,
    scale: f64,
}

/// A rect-valued getter (`frame`, `visibleFrame`) of `obj`: the direct
/// method where its struct-return ABI is the arm64 one, else the KVC
/// `NSValue`'s point/size pair (the path every architecture agrees on;
/// see `window_state_macos::frame_rect`, whose KVC-only fallback is the
/// reason the direct call comes first).
#[cfg(target_os = "macos")]
fn kvc_rect(obj: *mut c_void, key: &str) -> Option<crate::platform::objc::Rect> {
    #[cfg(target_arch = "aarch64")]
    {
        let rect = unsafe { crate::platform::objc::call_rect(obj, key) };
        if rect.size.width > 0. && rect.size.height > 0. {
            return Some(rect);
        }
    }
    unsafe {
        use crate::platform::objc::{call_id_obj, call_point, call_size, string_utf8};
        let key = string_utf8(key);
        if key.is_null() {
            return None;
        }
        let value = call_id_obj(obj, "valueForKey:", key);
        if value.is_null() {
            return None;
        }
        let origin = call_point(value, "pointValue");
        let size = call_size(value, "sizeValue");
        (size.width > 0. && size.height > 0.).then_some(crate::platform::objc::Rect { origin, size })
    }
}

#[cfg(target_os = "macos")]
fn main_screen() -> Option<ScreenInfo> {
    if !crate::platform::objc::is_main_thread() {
        return None;
    }
    unsafe {
        use crate::platform::objc::{call_double, call_id, class};
        let screen = call_id(class("NSScreen"), "mainScreen");
        if screen.is_null() {
            return None;
        }
        let frame = kvc_rect(screen, "frame")?;
        let visible = kvc_rect(screen, "visibleFrame")?;
        let scale = call_double(screen, "backingScaleFactor");
        Some(ScreenInfo {
            frame,
            visible,
            scale: if scale > 0. { scale } else { 1. },
        })
    }
}

/// A rect in points (bottom-left origin) as physical pixels with a
/// top-left origin, relative to the screen's frame.
#[cfg(target_os = "macos")]
fn phys_of_pts(screen: &ScreenInfo, rect: &crate::platform::objc::Rect) -> [i32; 4] {
    let frame = &screen.frame;
    let s = screen.scale;
    let round = |value: f64| value.round() as i32;
    [
        round((rect.origin.x - frame.origin.x) * s),
        round(((frame.origin.y + frame.size.height) - (rect.origin.y + rect.size.height)) * s),
        round(((rect.origin.x + rect.size.width) - frame.origin.x) * s),
        round(((frame.origin.y + frame.size.height) - rect.origin.y) * s),
    ]
}

/// The primary display's frame and visible frame as physical pixels
/// (top-left origin), and its scale. A 1920x1080 fallback off the main
/// thread or without a screen, so layout math in tests stays sane.
#[cfg(target_os = "macos")]
fn primary_phys() -> ([i32; 4], [i32; 4], f64) {
    match main_screen() {
        Some(screen) => {
            let frame = phys_of_pts(&screen, &screen.frame.clone());
            let visible = phys_of_pts(&screen, &screen.visible.clone());
            (frame, visible, screen.scale)
        }
        None => ([0, 0, 1920, 1080], [0, 0, 1920, 1080], 1.),
    }
}

#[cfg(target_os = "macos")]
fn window_scale(ptr: *mut c_void, screen: &ScreenInfo) -> f64 {
    unsafe {
        let scale = crate::platform::objc::call_double(ptr, "backingScaleFactor");
        if scale > 0. { scale } else { screen.scale }
    }
}

/// The window's frame as physical pixels (top-left origin).
#[cfg(target_os = "macos")]
fn window_phys_rect(handle: WindowHandle) -> Option<[i32; 4]> {
    if handle.0 == 0 {
        return None;
    }
    let screen = main_screen()?;
    let frame = kvc_rect(handle.0 as *mut c_void, "frame")?;
    Some(phys_of_pts(&screen, &frame))
}

/// The AppKit top-left point for a physical-pixel top-left corner.
#[cfg(target_os = "macos")]
fn cocoa_top_left(
    screen: &ScreenInfo,
    scale: f64,
    x: i32,
    y: i32,
) -> crate::platform::objc::Point {
    crate::platform::objc::Point {
        x: screen.frame.origin.x + f64::from(x) / scale,
        y: screen.frame.origin.y + screen.frame.size.height - f64::from(y) / scale,
    }
}

/// Sets the window's content size and top-left corner, physical pixels
/// (top-left origin) in, points out. No-op without a window, a screen,
/// or on a thread that is not the main one.
#[cfg(target_os = "macos")]
fn set_window_frame(handle: WindowHandle, x: i32, y: i32, width: i32, height: i32) {
    if handle.0 == 0 {
        return;
    }
    let Some(screen) = main_screen() else {
        return;
    };
    let ptr = handle.0 as *mut c_void;
    let scale = window_scale(ptr, &screen);
    unsafe {
        use crate::platform::objc::{Size, call_void_point, call_void_size};
        call_void_size(
            ptr,
            "setContentSize:",
            Size {
                width: f64::from(width.max(1)) / scale,
                height: f64::from(height.max(1)) / scale,
            },
        );
        call_void_point(ptr, "setFrameTopLeftPoint:", cocoa_top_left(&screen, scale, x, y));
    }
}

#[cfg(target_os = "macos")]
fn order_front(handle: WindowHandle) {
    if handle.0 == 0 || !crate::platform::objc::is_main_thread() {
        return;
    }
    unsafe {
        // No argument and therefore no colon: `orderFrontRegardless`
        // (with one the panel throws an unrecognized-selector error).
        crate::platform::objc::call_void_obj(
            handle.0 as *mut c_void,
            "orderFrontRegardless",
            std::ptr::null_mut(),
        );
    }
}

#[cfg(target_os = "macos")]
fn order_out(handle: WindowHandle) {
    if handle.0 == 0 || !crate::platform::objc::is_main_thread() {
        return;
    }
    unsafe {
        crate::platform::objc::call_void_obj(
            handle.0 as *mut c_void,
            "orderOut:",
            std::ptr::null_mut(),
        );
    }
}

#[cfg(target_os = "macos")]
fn window_visible(handle: WindowHandle) -> bool {
    handle.0 != 0
        && crate::platform::objc::is_main_thread()
        && unsafe { crate::platform::objc::call_bool(handle.0 as *mut c_void, "isVisible") }
}

/// A rect of `width` x `height` at (x, y) moved the least to lie inside
/// `work` (physical pixels, top-left origin).
#[cfg(target_os = "macos")]
fn inside_work(x: i32, y: i32, width: i32, height: i32, work: [i32; 4]) -> (i32, i32) {
    (
        x.min(work[2] - width).max(work[0]),
        y.min(work[3] - height).max(work[1]),
    )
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

/// Shows the main window in front of the others, through the X11
/// window id kept at attach time (`platform::x11::activate` maps,
/// raises and activates it; the window manager de-iconifies it).
///
/// ponytail: X11 only. GPUI's own `activate_window` is unreachable
/// here (no `App` on the tray/hotkey threads) and the platform has no
/// visibility setter, so on Wayland there is nothing to call.
/// Upgrade: keep a GPUI window handle for the Wayland show path.
#[cfg(target_os = "linux")]
pub fn show_main(_app: &Host) {
    let xid = crate::platform::x_window_id();
    if xid == 0 {
        log_shell_once("window show unavailable without an X11 window (Wayland)");
        return;
    }
    crate::platform::x11::activate(xid);
}

/// Shows the main window in front of the others.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub fn show_main(_app: &Host) {
    log_shell_once("window show unavailable on this platform");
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

/// The hotkey toggle on Linux: minimize through the window manager
/// when the window is mapped and focused, else show it. The platform
/// has no hide setter, so minimize is the toggle-down (the window
/// stays one taskbar click away, like a minimized window anywhere).
#[cfg(target_os = "linux")]
pub(crate) fn toggle_main(_app: &Host) {
    let xid = crate::platform::x_window_id();
    if xid == 0 {
        log_shell_once("window toggle unavailable without an X11 window (Wayland)");
        return;
    }
    let (mapped, focused) = crate::platform::x11::focus_and_mapped(xid);
    log::info!("window toggle: xid={xid} mapped={mapped} focused={focused}");
    if mapped && focused {
        crate::platform::x11::minimize(xid);
    } else {
        crate::platform::x11::activate(xid);
    }
}

/// The hotkey toggle.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(crate) fn toggle_main(_app: &Host) {
    log_shell_once("window toggle unavailable on this platform");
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

/// Creates the tray on Linux: starts the StatusNotifierItem thread
/// (see `tray_sni`). Test instances never call this, so their sampler
/// readings create nothing.
#[cfg(target_os = "linux")]
pub fn build_tray(app: &Host) -> anyhow::Result<()> {
    TRAY_BUILT.store(true, Ordering::Relaxed);
    tray_sni::start(app.clone());
    Ok(())
}

/// Creates the tray.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
    #[cfg(target_os = "macos")]
    if crate::platform::objc::is_main_thread() {
        update_tray_title_on_main();
    } else {
        dispatch_main(0);
    }
    #[cfg(target_os = "linux")]
    tray_sni::update(cpu);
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

/// Removes the status item on Linux by ending the tray thread; its
/// connection then drops and the watcher removes the item.
#[cfg(target_os = "linux")]
pub fn shutdown(_app: &Host) {
    TRAY_BUILT.store(false, Ordering::Relaxed);
    tray_sni::shutdown();
}

/// Removes the status item.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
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
    desk::hovered().map(|placed| {
        let (_, work, monitor, scale) = anchor_screen();
        (
            placed.reading.clone(),
            Anchor {
                icon: placed.part,
                work,
                monitor,
                scale,
                overflow: None,
                aside: Some(placed.window),
            },
        )
    })
}

pub fn desk_spot(reading: &str) -> Option<Anchor> {
    desk::spot(reading).map(|placed| {
        let (_, work, monitor, scale) = anchor_screen();
        Anchor {
            icon: placed.part,
            work,
            monitor,
            scale,
            overflow: None,
            aside: Some(placed.window),
        }
    })
}

pub fn desk_monitor_rect() -> Option<[i32; 4]> {
    desk::shown_rect()
}

/// The primary display's work area, whole frame and scale as physical
/// pixels (top-left origin), for an anchor beside the desktop monitor.
#[cfg(target_os = "macos")]
fn anchor_screen() -> ([i32; 4], [i32; 4], [i32; 4], f32) {
    let (frame, visible, scale) = primary_phys();
    (frame, visible, frame, scale as f32)
}

#[cfg(not(target_os = "macos"))]
fn anchor_screen() -> ([i32; 4], [i32; 4], [i32; 4], f32) {
    ([0, 0, 1920, 1080], [0, 0, 1920, 1080], [0, 0, 1920, 1080], 1.)
}

pub fn notify_update(_title: &str, _text: &str) {}

pub fn set_tray_update(_app: &Host, _version: Option<&str>) {}

/// When the right button last went down, for the flyout panel's
/// open/close reckoning (`tray::open_at_press`), as on Windows.
static RIGHT_PRESS: Mutex<Option<Instant>> = Mutex::new(None);
/// Bumped on every hover change, so a delayed card-open that a leave
/// superseded does not fire.
static CARD_GENERATION: AtomicU64 = AtomicU64::new(0);

pub fn tray_hover(app: &Host, rest: bool) {
    // ponytail: the hover card waits on a spawned timer thread instead
    // of a native timer on the main window. Ceiling: the wait is the
    // tray delay (a test instance's, else 400 ms as on Windows) and a
    // leave inside it cancels by generation. Upgrade: a main-queue
    // timer behind the status item's tracking area, which would also
    // give real hover events (none exist yet; see `sample_anchor`).
    let generation = CARD_GENERATION.fetch_add(1, Ordering::Relaxed) + 1;
    if !rest {
        app.emit(HostEvent::TrayCard {
            open: false,
            anchor: None,
        });
        return;
    }
    let delay = test_tray_delay().unwrap_or(Duration::from_millis(400));
    let app = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(delay);
        if CARD_GENERATION.load(Ordering::Relaxed) == generation {
            app.emit(HostEvent::TrayCard {
                open: true,
                anchor: Some(sample_anchor()),
            });
        }
    });
}

pub fn mark_right_press() {
    *RIGHT_PRESS.lock().unwrap() = Some(Instant::now());
}

pub fn right_press() -> Option<Instant> {
    *RIGHT_PRESS.lock().unwrap()
}

/// The status item's frame in physical pixels (top-left origin), when
/// it exists and its button's window can be read.
#[cfg(target_os = "macos")]
fn status_item_phys_rect() -> Option<[i32; 4]> {
    if !crate::platform::objc::is_main_thread() {
        return None;
    }
    let item = STATUS_ITEM.lock().unwrap();
    if *item == 0 {
        return None;
    }
    unsafe {
        use crate::platform::objc::call_id;
        let button = call_id(*item as *mut c_void, "button");
        if button.is_null() {
            return None;
        }
        let window = call_id(button, "window");
        if window.is_null() {
            return None;
        }
        let screen = main_screen()?;
        let win_frame = kvc_rect(window, "frame")?;
        let btn_frame = kvc_rect(button, "frame")?;
        let rect = crate::platform::objc::Rect {
            origin: crate::platform::objc::Point {
                x: win_frame.origin.x + btn_frame.origin.x,
                y: win_frame.origin.y + btn_frame.origin.y,
            },
            size: btn_frame.size,
        };
        Some(phys_of_pts(&screen, &rect))
    }
}

/// Where a tray flyout opens: beside the status item in the menu bar
/// at the top of the primary display, as a sample near its right end
/// where the item cannot be read (test instances have none).
pub fn sample_anchor() -> Anchor {
    #[cfg(target_os = "macos")]
    {
        let (frame, visible, scale) = primary_phys();
        let s = scale as i32;
        let icon = status_item_phys_rect().unwrap_or([
            frame[2] - 160 * s,
            frame[1] + 4 * s,
            frame[2] - 136 * s,
            frame[1] + 28 * s,
        ]);
        Anchor {
            icon,
            work: visible,
            monitor: frame,
            scale: scale as f32,
            overflow: None,
            aside: None,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        Anchor {
            icon: [1920 - 160, 4, 1920 - 136, 28],
            work: [0, 28, 1920, 1080],
            monitor: [0, 0, 1920, 1080],
            scale: 1.,
            overflow: None,
            aside: None,
        }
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
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A click in the flyout should not activate it (the hover card, and
    /// a panel opened from a passive opener). Stored only: AppKit still
    /// activates on a click that GPUI acts on.
    static PASSIVE: AtomicBool = AtomicBool::new(false);
    static LOGGED: AtomicBool = AtomicBool::new(false);

    fn log_once() {
        if !LOGGED.swap(true, Ordering::Relaxed) {
            log::info!("tray flyout window installed on macOS");
        }
    }

    pub(crate) fn install(window: &gpui_kit::gpui::Window) -> WindowHandle {
        #[cfg(target_os = "macos")]
        {
            use std::ffi::c_void;
            let ptr = crate::platform::ns_window_of(window);
            if ptr != 0 && crate::platform::objc::is_main_thread() {
                // `NSFloatingWindowLevel`: over ordinary windows.
                unsafe {
                    crate::platform::objc::call_void_int(ptr as *mut c_void, "setLevel:", 3);
                }
                log_once();
            }
            WindowHandle(ptr as isize)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            WindowHandle(0)
        }
    }

    pub(crate) fn set_passive(passive: bool) {
        PASSIVE.store(passive, Ordering::Relaxed);
    }

    pub(crate) fn set_alpha(window: WindowHandle, alpha: Option<u8>) {
        #[cfg(target_os = "macos")]
        if window.0 != 0 && crate::platform::objc::is_main_thread() {
            let value = f64::from(alpha.unwrap_or(255)) / 255.;
            unsafe {
                crate::platform::objc::call_void_double(
                    window.0 as *mut std::ffi::c_void,
                    "setAlphaValue:",
                    value,
                );
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (window, alpha);
    }

    pub(crate) fn place(window: WindowHandle, x: i32, y: i32, width: i32, height: i32) {
        #[cfg(target_os = "macos")]
        {
            super::set_window_frame(window, x, y, width, height);
            if window.0 != 0 && crate::platform::objc::is_main_thread() {
                unsafe {
                    crate::platform::objc::call_void_int(
                        window.0 as *mut std::ffi::c_void,
                        "setLevel:",
                        3,
                    );
                }
            }
            super::order_front(window);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (window, x, y, width, height);
    }

    pub(crate) fn move_to(window: WindowHandle, x: i32, y: i32) {
        #[cfg(target_os = "macos")]
        if let Some(rect) = super::window_phys_rect(window) {
            super::set_window_frame(window, x, y, rect[2] - rect[0], rect[3] - rect[1]);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (window, x, y);
    }

    pub(crate) fn activate(window: WindowHandle) {
        #[cfg(target_os = "macos")]
        {
            super::order_front(window);
            if !PASSIVE.load(Ordering::Relaxed)
                && window.0 != 0
                && crate::platform::objc::is_main_thread()
            {
                unsafe {
                    crate::platform::objc::call_void_obj(
                        window.0 as *mut std::ffi::c_void,
                        "makeKeyAndOrderFront:",
                        std::ptr::null_mut(),
                    );
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = window;
    }

    /// Registers dismissal on foreground change. No-op here: no native
    /// foreground hook on macOS.
    ///
    /// ponytail: a panel stays up until the frontend closes it (a click
    /// elsewhere, its own buttons). Upgrade: observe workspace/app
    /// activation and dismiss like the Windows hook.
    pub(crate) fn dismiss_on_foreground(_pair: Option<(WindowHandle, isize)>) {}

    pub(crate) fn hide(window: WindowHandle) {
        #[cfg(target_os = "macos")]
        super::order_out(window);
        #[cfg(not(target_os = "macos"))]
        let _ = window;
    }

    pub(crate) fn visible(window: WindowHandle) -> bool {
        #[cfg(target_os = "macos")]
        return super::window_visible(window);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            false
        }
    }

    pub(crate) fn rect(window: WindowHandle) -> [i32; 4] {
        #[cfg(target_os = "macos")]
        return super::window_phys_rect(window).unwrap_or([0, 0, 0, 0]);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            [0, 0, 0, 0]
        }
    }
}

pub mod desk {
    use super::WindowHandle;
    use crate::settings::DesktopMonitor;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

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

    /// Where the interface drew the groups, as last reported.
    static SPOTS: Mutex<Vec<Spot>> = Mutex::new(Vec::new());
    /// The monitor's `NSWindow` pointer while it exists (0 for none).
    static WINDOW: AtomicUsize = AtomicUsize::new(0);
    static LOGGED: AtomicBool = AtomicBool::new(false);

    fn log_once() {
        if !LOGGED.swap(true, Ordering::Relaxed) {
            log::info!("desktop monitor window installed on macOS");
        }
    }

    /// The monitor window is made by the frontend (`open_window` in
    /// `monitors.rs`); this records its `NSWindow` so the rest of the
    /// module can place and show it, as `hwnd_of` does on Windows.
    pub(crate) fn install(window: &gpui_kit::gpui::Window) -> WindowHandle {
        #[cfg(target_os = "macos")]
        {
            let ptr = crate::platform::ns_window_of(window);
            WINDOW.store(ptr, Ordering::Relaxed);
            if ptr != 0 {
                log_once();
            }
            WindowHandle(ptr as isize)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            WindowHandle(0)
        }
    }

    /// Where the monitor opens, physical pixels: where it was left, if
    /// that still meets the primary display, or else inside the visible
    /// frame's bottom-right corner (the menu bar owns the top on macOS,
    /// where Windows opens it at the top right).
    pub fn origin(position: Option<[i32; 2]>, width: i32, height: i32, margin: i32) -> (i32, i32) {
        #[cfg(target_os = "macos")]
        {
            let (frame, visible, _) = super::primary_phys();
            if let Some([x, y]) = position
                && x < frame[2]
                && x + width.max(1) > frame[0]
                && y < frame[3]
                && y + height.max(1) > frame[1]
            {
                return (x, y);
            }
            return (
                (visible[2] - width - margin).max(visible[0]),
                (visible[3] - height - margin).max(visible[1]),
            );
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (width, height);
            position.map_or((margin, margin), |at| (at[0], at[1]))
        }
    }

    /// The width of the primary display's visible frame, physical
    /// pixels. (Only the primary display is converted through; see
    /// `primary_phys`.)
    pub fn work_width(_at: Option<(i32, i32)>) -> i32 {
        #[cfg(target_os = "macos")]
        {
            let (_, visible, _) = super::primary_phys();
            visible[2] - visible[0]
        }
        #[cfg(not(target_os = "macos"))]
        1920
    }

    /// Where a window at (x, y) goes as it turns `width` x `height`
    /// wide: its nearer edge kept, inside the visible frame.
    pub fn resized(x: i32, y: i32, old_width: i32, width: i32, height: i32) -> (i32, i32) {
        #[cfg(target_os = "macos")]
        {
            let (_, visible, _) = super::primary_phys();
            let kept = if x + old_width / 2 > visible[0] + (visible[2] - visible[0]) / 2 {
                x + old_width - width
            } else {
                x
            };
            super::inside_work(kept, y, width, height, visible)
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (old_width, width, height);
            (x, y)
        }
    }

    pub(crate) fn on_screen(window: WindowHandle) -> bool {
        #[cfg(target_os = "macos")]
        {
            let Some(rect) = super::window_phys_rect(window) else {
                return false;
            };
            let (_, visible, _) = super::primary_phys();
            rect[0] >= visible[0]
                && rect[1] >= visible[1]
                && rect[2] <= visible[2]
                && rect[3] <= visible[3]
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            false
        }
    }

    /// Gives the window its client size at (x, y), the monitor's
    /// settings (level, click-through, opacity), and shows it without
    /// activating the app. A test instance's monitor stays at the
    /// normal level, as underneath on Windows.
    ///
    /// ponytail: the window cannot be dragged and has no right-click
    /// menu on macOS (Windows handles both in its window procedure);
    /// `locked` is therefore only stored. Upgrade: mouse tracking on
    /// the `NSWindow` plus an `NSMenu` beside it.
    pub(crate) fn show(
        window: WindowHandle,
        monitor: &DesktopMonitor,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
    ) {
        #[cfg(target_os = "macos")]
        {
            use std::ffi::c_void;
            if window.0 == 0 || !crate::platform::objc::is_main_thread() {
                return;
            }
            super::set_window_frame(window, x, y, width, height);
            let ptr = window.0 as *mut c_void;
            let test = std::env::args().any(|arg| arg == "--test");
            let level = if !test && monitor.topmost { 3 } else { 0 };
            unsafe {
                use crate::platform::objc::{call_void_bool, call_void_double, call_void_int};
                call_void_int(ptr, "setLevel:", level);
                call_void_bool(ptr, "setIgnoresMouseEvents:", monitor.click_through);
                call_void_double(
                    ptr,
                    "setAlphaValue:",
                    f64::from(monitor.opacity.clamp(10, 100)) / 100.,
                );
            }
            super::order_front(window);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (window, monitor, x, y, width, height);
    }

    pub(crate) fn position(window: WindowHandle) -> (i32, i32) {
        #[cfg(target_os = "macos")]
        return super::window_phys_rect(window).map_or((0, 0), |rect| (rect[0], rect[1]));
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            (0, 0)
        }
    }

    pub(crate) fn visible(window: WindowHandle) -> bool {
        #[cfg(target_os = "macos")]
        return super::window_visible(window);
        #[cfg(not(target_os = "macos"))]
        {
            let _ = window;
            false
        }
    }

    pub(crate) fn set_spots(spots: Vec<Spot>) {
        let mut kept = SPOTS.lock().unwrap();
        if *kept != spots {
            *kept = spots;
        }
    }

    pub(crate) fn spot_count() -> usize {
        SPOTS.lock().unwrap().len()
    }

    /// No native pointer tracking on macOS yet: the pointer resting on
    /// a group does not open its card here. Tests use `spot` instead.
    pub(crate) fn hovered() -> Option<Placed> {
        None
    }

    pub(crate) fn spot(reading: &str) -> Option<Placed> {
        let found = SPOTS
            .lock()
            .unwrap()
            .iter()
            .find(|spot| spot.reading == reading)
            .cloned()?;
        #[cfg(target_os = "macos")]
        {
            let rect = super::window_phys_rect(WindowHandle(
                WINDOW.load(Ordering::Relaxed) as isize,
            ))?;
            let [left, top, right, bottom] = found.rect;
            Some(Placed {
                reading: found.reading,
                part: [rect[0] + left, rect[1] + top, rect[0] + right, rect[1] + bottom],
                window: rect,
            })
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = found;
            None
        }
    }

    pub(crate) fn shown_rect() -> Option<[i32; 4]> {
        #[cfg(target_os = "macos")]
        {
            let handle = WindowHandle(WINDOW.load(Ordering::Relaxed) as isize);
            super::window_visible(handle)
                .then(|| super::window_phys_rect(handle))
                .flatten()
        }
        #[cfg(not(target_os = "macos"))]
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

/// The Linux tray: a minimal StatusNotifierItem on the session bus
/// (own thread, `zbus` — already in the lockfile through GPUI's
/// `accesskit_unix`, pinned exact in `Cargo.toml`). The item carries
/// the CPU percent as its title (as the macOS status item does), a
/// generated pixmap icon and a tooltip; a click (`Activate`) shows
/// the window. There is no D-Bus menu in v1, so the secondary click
/// (`SecondaryActivate`, right/middle in the shell) quits instead —
/// the only tray quit affordance without a menu.
///
/// ponytail: no `com.canonical.dbusmenu` menu (Show/Quit items) and
/// no icon themes (`tray_icon` looks are not rendered). Upgrade: add
/// the menu object next to the item and map its entries to
/// `show_main` / `exit_now`, as the macOS status menu does.
#[cfg(target_os = "linux")]
mod tray_sni {
    use std::collections::HashMap;
    use std::sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::Duration;

    use crate::native_runtime::Host;

    const PATH: &str = "/org/kde/StatusNotifierItem";
    const WATCHER_PATH: &str = "/org/kde/StatusNotifierWatcher";
    const WATCHER_INTERFACE: &str = "org.kde.StatusNotifierWatcher";
    const ITEM_INTERFACE: &str = "org.kde.StatusNotifierItem";

    /// `(width, height, data)`: ARGB32 premultiplied rows follow the
    /// width implied stride (the spec's `a(iiay)` pixmap, as KDE's
    /// host parses it — a five-field tuple is rejected silently).
    type Pixmap = (i32, i32, Vec<u8>);

    static STARTED: AtomicBool = AtomicBool::new(false);
    static STOP: AtomicBool = AtomicBool::new(false);
    static CONN: Mutex<Option<zbus::Connection>> = Mutex::new(None);
    static TITLE: Mutex<String> = Mutex::new(String::new());
    static EMIT_LOGGED: AtomicBool = AtomicBool::new(false);

    fn cpu_text(cpu: f64) -> String {
        let percent = if cpu.is_finite() {
            cpu.round().clamp(0., 100.)
        } else {
            0.
        };
        format!("{}%", percent as i32)
    }

    fn title_text() -> String {
        let title = TITLE.lock().unwrap();
        if title.is_empty() {
            "0%".into()
        } else {
            title.clone()
        }
    }

    /// The tooltip per spec, `(sa(iiay)ss)`: icon name, pixmaps,
    /// title, body. (An array first field fails KDE's parser and the
    /// host drops the item silently — verified on KDE/KWin.)
    fn tool_tip(text: String) -> (String, Vec<Pixmap>, String, String) {
        (String::new(), vec![pixmap()], super::app_title(), text)
    }

    /// A 48x48 ARGB32 premultiplied pixmap: a blue rounded square with
    /// three white bars, drawn once.
    fn pixmap() -> Pixmap {
        static PIXMAP: OnceLock<Pixmap> = OnceLock::new();
        PIXMAP
            .get_or_init(|| {
                const SIDE: i32 = 48;
                const MARGIN: i32 = 4;
                const RADIUS: i32 = 10;
                let mut data = vec![0u8; (SIDE * SIDE * 4) as usize];
                for y in 0..SIDE {
                    for x in 0..SIDE {
                        let cx = x.clamp(MARGIN + RADIUS, SIDE - 1 - MARGIN - RADIUS);
                        let cy = y.clamp(MARGIN + RADIUS, SIDE - 1 - MARGIN - RADIUS);
                        let corner = (x - cx) * (x - cx) + (y - cy) * (y - cy);
                        if x < MARGIN
                            || x >= SIDE - MARGIN
                            || y < MARGIN
                            || y >= SIDE - MARGIN
                            || corner > RADIUS * RADIUS
                        {
                            continue;
                        }
                        let mut rgb = (41u8, 111u8, 191u8);
                        for (index, height) in [12, 19, 26].iter().enumerate() {
                            let bar_x = 14 + index as i32 * 7;
                            if x >= bar_x && x < bar_x + 5 && y >= 37 - height && y < 37 {
                                rgb = (255, 255, 255);
                            }
                        }
                        let at = ((y * SIDE + x) * 4) as usize;
                        data[at] = 255;
                        data[at + 1] = rgb.0;
                        data[at + 2] = rgb.1;
                        data[at + 3] = rgb.2;
                    }
                }
                (SIDE, SIDE, data)
            })
            .clone()
    }

    struct TrayItem {
        host: Host,
    }

    #[zbus::interface(name = "org.kde.StatusNotifierItem")]
    impl TrayItem {
        #[zbus(property)]
        fn category(&self) -> String {
            "ApplicationStatus".into()
        }

        #[zbus(property)]
        fn id(&self) -> String {
            argus_app::config::identifier().to_owned()
        }

        #[zbus(property)]
        fn title(&self) -> String {
            title_text()
        }

        #[zbus(property)]
        fn status(&self) -> String {
            "Active".into()
        }

        // No IconName property: KDE's host takes the pixmap path only
        // when the name is absent (an empty name is looked up in the
        // theme, fails, and no icon shows — verified against a Gtk
        // reference item, which has no IconName either).

        #[zbus(property)]
        fn window_id(&self) -> i32 {
            crate::platform::x_window_id() as i32
        }

        #[zbus(property)]
        fn item_is_menu(&self) -> bool {
            false
        }

        #[zbus(property)]
        fn icon_pixmap(&self) -> Vec<Pixmap> {
            vec![pixmap()]
        }

        #[zbus(property)]
        fn tool_tip(&self) -> (String, Vec<Pixmap>, String, String) {
            tool_tip(title_text())
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            crate::shell::show_main(&self.host);
        }

        fn secondary_activate(&mut self, _x: i32, _y: i32) {
            log::info!("tray: secondary activate quits");
            let host = self.host.clone();
            std::thread::spawn(move || crate::exit_now(&host));
        }

        fn context_menu(&mut self, _x: i32, _y: i32) {
            crate::shell::show_main(&self.host);
        }
    }

    pub(super) fn start(host: Host) {
        if STARTED.swap(true, Ordering::Relaxed) {
            return;
        }
        STOP.store(false, Ordering::Relaxed);
        let spawned = std::thread::Builder::new()
            .name("argus-tray".into())
            .spawn(move || {
                smol::block_on(async move {
                    let connection = match zbus::connection::Builder::session() {
                        Ok(builder) => match builder.serve_at(PATH, TrayItem { host }) {
                            Ok(builder) => match builder.build().await {
                                Ok(connection) => connection,
                                Err(error) => {
                                    log::warn!("tray: bus connection failed: {error}");
                                    return;
                                }
                            },
                            Err(error) => {
                                log::warn!("tray: serve failed: {error}");
                                return;
                            }
                        },
                        Err(error) => {
                            log::warn!("tray: session bus unavailable: {error}");
                            return;
                        }
                    };
                    *CONN.lock().unwrap() = Some(connection.clone());
                    // The canonical watcher path first; kded6 builds
                    // also serve the watcher at `/StatusNotifierWatcher`
                    // (verified on KDE/KF6: the canonical path answers
                    // UnknownObject there while the short one works).
                    let mut registered = false;
                    for watcher_path in [WATCHER_PATH, "/StatusNotifierWatcher"] {
                        match connection
                            .call_method(
                                Some(WATCHER_INTERFACE),
                                watcher_path,
                                Some(WATCHER_INTERFACE),
                                "RegisterStatusNotifierItem",
                                &PATH,
                            )
                            .await
                        {
                            Ok(_) => {
                                log::info!(
                                    "tray: StatusNotifierItem registered at {watcher_path}"
                                );
                                registered = true;
                                break;
                            }
                            Err(error) => {
                                log::warn!(
                                    "tray: registration at {watcher_path} failed: {error}"
                                );
                            }
                        }
                    }
                    if !registered {
                        log::warn!("tray: StatusNotifierWatcher registration failed");
                    }
                    while !STOP.load(Ordering::Relaxed) {
                        smol::Timer::after(Duration::from_millis(250)).await;
                    }
                    *CONN.lock().unwrap() = None;
                });
            });
        if spawned.is_err() {
            STARTED.store(false, Ordering::Relaxed);
            log::warn!("tray: thread spawn failed");
        }
    }

    /// A new sample: updates the title (the percent as text, as on
    /// macOS) and the tooltip body, emitting `PropertiesChanged` when
    /// the percent actually changed.
    pub(super) fn update(cpu: f64) {
        let text = cpu_text(cpu);
        {
            let mut title = TITLE.lock().unwrap();
            if *title == text {
                return;
            }
            *title = text.clone();
        }
        let Some(connection) = CONN.lock().unwrap().clone() else {
            return;
        };
        let mut changed: HashMap<&str, zbus::zvariant::Value> = HashMap::new();
        changed.insert("Title", zbus::zvariant::Value::from(text.clone()));
        changed.insert(
            "ToolTip",
            zbus::zvariant::Value::from(tool_tip(text)),
        );
        let body = (ITEM_INTERFACE, changed, Vec::<String>::new());
        if let Err(error) = smol::block_on(connection.emit_signal(
            None::<&str>,
            PATH,
            "org.freedesktop.DBus.Properties",
            "PropertiesChanged",
            &body,
        )) && !EMIT_LOGGED.swap(true, Ordering::Relaxed)
        {
            log::warn!("tray: title update failed: {error}");
        }
    }

    pub(super) fn shutdown() {
        STOP.store(true, Ordering::Relaxed);
    }
}
