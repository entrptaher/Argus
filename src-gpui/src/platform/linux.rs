//! Linux integration stays outside the GPUI view model.
//!
//! The surface mirrors `macos.rs`: `attach_window` records that the main
//! window exists (the interface addresses it through the placeholder
//! handle in `native_runtime`), starts the `--stop-after` timer, and
//! installs window-state persistence and the shell hotkey/tray entry
//! points. The raw X11 window id behind the GPUI window is also kept
//! here, because the tray, the hotkey toggle, close-to-tray, placement
//! and always-on-top all address the same window from threads that
//! have no GPUI `App` (the `x11` module below owns the shared display
//! connection they go through, as `objc` does on macOS). On Wayland
//! there is no X11 id: close-to-tray still works (the veto runs on the
//! GPUI window itself) but show/toggle/placement/always-on-top degrade
//! as documented at each site.
//!
//! Appearance is read through `gsettings` behind a short TTL cache
//! (see `system_dark_now`); motion is read once. On KDE (no
//! `gsettings` schema match) they fall back to light / motion allowed.

use std::sync::{
    Mutex, OnceLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, Instant};

use gpui_kit::gpui::{Size, px};
use gpui_kit::{App, Window};

use crate::{
    Options,
    native_runtime::{Host, HostEvent, WindowPickOutcome},
};

static STOP_AFTER_INSTALLED: AtomicBool = AtomicBool::new(false);
/// The X11 window id of the main window, as the X server numbers it;
/// 0 on Wayland (no X11 window) or before `attach_window` has run.
static X_WINDOW: AtomicU64 = AtomicU64::new(0);
/// The always-on-top state last asked for, applied at attach time when
/// it was asked for before the window existed (as on macOS).
static TOPMOST: AtomicBool = AtomicBool::new(false);

/// The X11 window id kept at attach time; 0 when there is none.
pub(crate) fn x_window_id() -> u64 {
    X_WINDOW.load(Ordering::Relaxed)
}

fn raw_x_window_id(window: &Window) -> u64 {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return 0;
    };
    match handle.as_raw() {
        RawWindowHandle::Xcb(xcb) => u64::from(xcb.window.get()),
        RawWindowHandle::Xlib(xlib) => xlib.window,
        _ => 0,
    }
}

/// Starts the `--stop-after` timer, if asked for one (as on macOS, whose
/// host path has no such thread in `lib.rs`).
pub(crate) fn install_stop_after(host: &Host, options: &Options) {
    let Some(seconds) = options.stop_after else {
        return;
    };
    if STOP_AFTER_INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    let host = host.clone();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(seconds));
        crate::exit_now(&host);
    });
}

/// Shared X11 access for the Linux shell paths (hotkey toggle, tray,
/// placement, always-on-top). One display connection for the process,
/// opened lazily; `XInitThreads` makes its calls safe from any thread.
/// Errors on this connection are swallowed instead of taking Xlib's
/// default exit; errors on other connections chain to the handler
/// installed before ours (the hotkey module installs its own the same
/// way, and the chain works in either install order).
///
/// ponytail: X11 only. On Wayland there is no X11 window id and every
/// call here is skipped; GPUI's own activate/minimize (reachable only
/// with an `App`) still serve the close-to-tray path. Upgrade: a
/// Wayland window handle kept at attach time for the same calls.
pub(crate) mod x11 {
    use std::ffi::{CString, c_char, c_int, c_long, c_uchar, c_ulong, c_void};
    use std::sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    };

    pub(crate) type WindowId = c_ulong;
    type Display = c_void;

    const CLIENT_MESSAGE: c_int = 33;
    const SUBSTRUCTURE_NOTIFY_MASK: c_long = 1 << 15;
    const SUBSTRUCTURE_REDIRECT_MASK: c_long = 1 << 19;
    const IS_UNMAPPED: c_int = 0;

    #[repr(C)]
    #[allow(dead_code)]
    struct XErrorEvent {
        type_: c_int,
        serial: c_ulong,
        error_code: c_uchar,
        request_code: c_uchar,
        minor_code: c_uchar,
        resource_id: WindowId,
    }

    #[repr(C)]
    struct XWindowAttributes {
        x: c_int,
        y: c_int,
        width: c_int,
        height: c_int,
        border_width: c_int,
        depth: c_int,
        visual: *mut c_void,
        root: WindowId,
        class: c_int,
        bit_gravity: c_int,
        win_gravity: c_int,
        backing_store: c_int,
        backing_planes: c_ulong,
        backing_pixel: c_ulong,
        save_under: c_int,
        colormap: WindowId,
        map_installed: c_int,
        map_state: c_int,
        all_event_masks: c_long,
        your_event_mask: c_long,
        do_not_propagate_mask: c_long,
        override_redirect: c_int,
        screen: *mut c_void,
    }

    #[repr(C)]
    struct XClientMessageEvent {
        type_: c_int,
        serial: c_ulong,
        send_event: c_int,
        display: *mut Display,
        window: WindowId,
        message_type: WindowId,
        format: c_int,
        data: [c_long; 5],
    }

    /// `XEvent` is a 192-byte union; only a client message is built here.
    #[repr(C, align(8))]
    struct XEvent {
        data: [u64; 24],
    }

    type ErrorHandler = unsafe extern "C" fn(*mut Display, *mut XErrorEvent) -> c_int;

    #[link(name = "X11")]
    unsafe extern "C" {
        fn XOpenDisplay(display_name: *const c_char) -> *mut Display;
        fn XDefaultRootWindow(display: *mut Display) -> WindowId;
        fn XInternAtom(display: *mut Display, name: *const c_char, only_if_exists: c_int)
            -> WindowId;
        fn XSendEvent(
            display: *mut Display,
            window: WindowId,
            propagate: c_int,
            event_mask: c_long,
            event_send: *mut XEvent,
        ) -> c_int;
        fn XMapWindow(display: *mut Display, window: WindowId) -> c_int;
        fn XRaiseWindow(display: *mut Display, window: WindowId) -> c_int;
        fn XMoveResizeWindow(
            display: *mut Display,
            window: WindowId,
            x: c_int,
            y: c_int,
            width: std::ffi::c_uint,
            height: std::ffi::c_uint,
        ) -> c_int;
        fn XGetWindowAttributes(
            display: *mut Display,
            window: WindowId,
            attrs: *mut XWindowAttributes,
        ) -> c_int;
        fn XTranslateCoordinates(
            display: *mut Display,
            src: WindowId,
            dest: WindowId,
            src_x: c_int,
            src_y: c_int,
            dest_x: *mut c_int,
            dest_y: *mut c_int,
            child: *mut WindowId,
        ) -> c_int;
        // `XGetInputFocus` returns void in libX11.
        fn XGetInputFocus(display: *mut Display, focus: *mut WindowId, revert_to: *mut c_int);
        fn XSetInputFocus(
            display: *mut Display,
            focus: WindowId,
            revert_to: c_int,
            time: c_ulong,
        );
        fn XFlush(display: *mut Display) -> c_int;
        fn XInitThreads() -> c_int;
        fn XSetErrorHandler(handler: ErrorHandler) -> ErrorHandler;
    }

    static DISPLAY_PTR: AtomicUsize = AtomicUsize::new(0);
    static DISPLAY_ONCE: OnceLock<usize> = OnceLock::new();
    static PREV_HANDLER: OnceLock<usize> = OnceLock::new();

    unsafe extern "C" fn on_error(display: *mut Display, event: *mut XErrorEvent) -> c_int {
        if display as usize == DISPLAY_PTR.load(Ordering::Relaxed) {
            return 0;
        }
        if let Some(previous) = PREV_HANDLER.get().copied()
            && previous != 0
        {
            // SAFETY: the stored value is the previous handler's address.
            let handler: ErrorHandler = unsafe { std::mem::transmute(previous) };
            return unsafe { handler(display, event) };
        }
        0
    }

    /// The shared display connection, opened on first use; `None` when
    /// there is no X11 display (a Wayland-only session, or no
    /// `DISPLAY`). The connection stays open for the process life.
    pub(crate) fn display() -> Option<*mut Display> {
        let ptr = DISPLAY_ONCE.get_or_init(|| unsafe {
            XInitThreads();
            let display = XOpenDisplay(std::ptr::null());
            if display.is_null() {
                log::warn!(
                    "linux x11: no display; window show/toggle, placement and always-on-top unavailable"
                );
                return 0;
            }
            DISPLAY_PTR.store(display as usize, Ordering::Relaxed);
            let previous = XSetErrorHandler(on_error);
            let _ = PREV_HANDLER.set(std::mem::transmute::<ErrorHandler, usize>(previous));
            display as usize
        });
        (*ptr != 0).then(|| *ptr as *mut Display)
    }

    fn atom(display: *mut Display, name: &str) -> WindowId {
        let Ok(name) = CString::new(name) else {
            return 0;
        };
        unsafe { XInternAtom(display, name.as_ptr(), 0) }
    }

    fn send_root_message(
        display: *mut Display,
        xid: WindowId,
        message_type: WindowId,
        data: [c_long; 5],
    ) -> c_int {
        let root = unsafe { XDefaultRootWindow(display) };
        let mut event = XEvent { data: [0; 24] };
        let message = unsafe {
            &mut *(&raw mut event.data as *mut u8).cast::<XClientMessageEvent>()
        };
        message.type_ = CLIENT_MESSAGE;
        message.display = display;
        message.window = xid;
        message.message_type = message_type;
        message.format = 32;
        message.data = data;
        let sent = unsafe {
            XSendEvent(
                display,
                root,
                0,
                SUBSTRUCTURE_REDIRECT_MASK | SUBSTRUCTURE_NOTIFY_MASK,
                &mut event,
            )
        };
        unsafe { XFlush(display) };
        sent
    }

    /// Maps, raises and activates the window (EWMH `_NET_ACTIVE_WINDOW`;
    /// the window manager de-iconifies it on activation).
    pub(crate) fn activate(xid: WindowId) {
        let Some(display) = display() else {
            return;
        };
        if xid == 0 {
            return;
        }
        let (mapped, raised) = unsafe {
            (
                XMapWindow(display, xid),
                XRaiseWindow(display, xid),
            )
        };
        // The activation is sent with pager source (2): these are
        // user-invoked shell actions (hotkey, tray click), and KWin
        // denies application-source (1) activation with a zero
        // timestamp under its focus-stealing checks — the window
        // stays minimized — where pager source restores it (verified
        // on KDE/KWin). Taking input focus ourselves rides along.
        unsafe { XSetInputFocus(display, xid, 1, 0) };
        let message_type = atom(display, "_NET_ACTIVE_WINDOW");
        let sent = send_root_message(display, xid, message_type, [2, 0, 0, 0, 0]);
        log::info!(
            "x11 activate xid={xid} map={mapped} raise={raised} send={sent} atom={message_type}"
        );
    }

    /// Iconifies the window through the window manager (`WM_CHANGE_STATE`,
    /// as GPUI's own minimize sends).
    pub(crate) fn minimize(xid: WindowId) {
        let Some(display) = display() else {
            return;
        };
        if xid == 0 {
            return;
        }
        let message_type = atom(display, "WM_CHANGE_STATE");
        let sent = send_root_message(display, xid, message_type, [3, 0, 0, 0, 0]);
        log::info!("x11 minimize xid={xid} send={sent}");
    }

    /// Adds or removes `_NET_WM_STATE_ABOVE` (always-on-top).
    pub(crate) fn set_above(xid: WindowId, above: bool) {
        let Some(display) = display() else {
            return;
        };
        if xid == 0 {
            return;
        }
        let message_type = atom(display, "_NET_WM_STATE");
        let above_atom = atom(display, "_NET_WM_STATE_ABOVE");
        send_root_message(
            display,
            xid,
            message_type,
            [i64::from(above), above_atom as c_long, 0, 0, 1],
        );
    }

    /// Whether the window is mapped and whether it holds the input focus.
    pub(crate) fn focus_and_mapped(xid: WindowId) -> (bool, bool) {
        let Some(display) = display() else {
            return (false, false);
        };
        if xid == 0 {
            return (false, false);
        }
        let mut attrs: XWindowAttributes = unsafe { std::mem::zeroed() };
        // libX11 getters report success as a nonzero status.
        let mapped = unsafe { XGetWindowAttributes(display, xid, &mut attrs) != 0 }
            && attrs.map_state != IS_UNMAPPED;
        let mut focus: WindowId = 0;
        let mut revert: c_int = 0;
        unsafe { XGetInputFocus(display, &mut focus, &mut revert) };
        let focused = focus == xid;
        (mapped, focused)
    }

    // Property reads go through a dedicated XCB connection: this
    // system's libX11 exports no `XGetProperty` symbol, and mixing raw
    // XCB requests into the Xlib connection above would need flush
    // pairing. A second connection to the same server is cheap and
    // keeps the two independent.
    #[repr(C)]
    struct XcbCookie {
        sequence: std::ffi::c_uint,
    }

    #[repr(C)]
    struct XcbInternAtomReply {
        response_type: u8,
        pad: u8,
        sequence: u16,
        length: u32,
        atom: u32,
    }

    #[repr(C)]
    struct XcbGetPropertyReply {
        response_type: u8,
        format: u8,
        sequence: u16,
        length: u32,
        type_: u32,
        bytes_after: u32,
        value_len: u32,
    }

    #[link(name = "xcb")]
    unsafe extern "C" {
        fn xcb_connect(display_name: *const c_char, screen_number: *mut c_int) -> *mut c_void;
        fn xcb_intern_atom(
            connection: *mut c_void,
            only_if_exists: u8,
            name_len: u16,
            name: *const c_char,
        ) -> XcbCookie;
        fn xcb_intern_atom_reply(
            connection: *mut c_void,
            cookie: XcbCookie,
            error: *mut *mut c_void,
        ) -> *mut XcbInternAtomReply;
        fn xcb_get_property(
            connection: *mut c_void,
            delete: u8,
            window: u32,
            property: u32,
            type_: u32,
            long_offset: u32,
            long_length: u32,
        ) -> XcbCookie;
        fn xcb_get_property_reply(
            connection: *mut c_void,
            cookie: XcbCookie,
            error: *mut *mut c_void,
        ) -> *mut XcbGetPropertyReply;
        fn xcb_get_property_value(reply: *const XcbGetPropertyReply) -> *const c_void;
        fn xcb_get_property_value_length(reply: *const XcbGetPropertyReply) -> c_int;
    }

    unsafe extern "C" {
        fn free(ptr: *mut c_void);
    }

    fn xcb_connection() -> Option<*mut c_void> {
        static CONN: OnceLock<usize> = OnceLock::new();
        let ptr = CONN.get_or_init(|| unsafe {
            let connection = xcb_connect(std::ptr::null(), std::ptr::null_mut());
            if connection.is_null() {
                log::warn!("linux x11: no xcb connection for property reads");
                return 0;
            }
            connection as usize
        });
        (*ptr != 0).then(|| *ptr as *mut c_void)
    }

    fn xcb_atom(connection: *mut c_void, name: &str) -> WindowId {
        let Ok(name) = CString::new(name) else {
            return 0;
        };
        let cookie = unsafe {
            xcb_intern_atom(
                connection,
                0,
                name.as_bytes().len() as u16,
                name.as_ptr(),
            )
        };
        let mut error: *mut c_void = std::ptr::null_mut();
        let reply = unsafe { xcb_intern_atom_reply(connection, cookie, &mut error) };
        if reply.is_null() {
            if !error.is_null() {
                unsafe { free(error) };
            }
            return 0;
        }
        let atom = WindowId::from(unsafe { (*reply).atom });
        unsafe { free(reply.cast()) };
        atom
    }

    fn property_values(xid: WindowId, name: &str) -> Option<Vec<c_ulong>> {
        let connection = xcb_connection()?;
        if xid == 0 {
            return None;
        }
        let property = xcb_atom(connection, name);
        if property == 0 {
            return None;
        }
        // 64 longs cover the frame extents (4) and any realistic
        // `_NET_WM_STATE` atom list.
        let cookie = unsafe {
            xcb_get_property(connection, 0, xid as u32, property as u32, 0, 0, 64)
        };
        let mut error: *mut c_void = std::ptr::null_mut();
        let reply = unsafe { xcb_get_property_reply(connection, cookie, &mut error) };
        if reply.is_null() {
            if !error.is_null() {
                unsafe { free(error) };
            }
            return None;
        }
        let format = unsafe { (*reply).format };
        let length = unsafe { xcb_get_property_value_length(reply) };
        let value = unsafe { xcb_get_property_value(reply) };
        let values = if value.is_null() || length <= 0 {
            Vec::new()
        } else {
            let length = length as usize;
            match format {
                8 => unsafe { std::slice::from_raw_parts(value.cast::<u8>(), length) }
                    .iter()
                    .map(|value| c_ulong::from(*value))
                    .collect(),
                16 => unsafe { std::slice::from_raw_parts(value.cast::<u16>(), length) }
                    .iter()
                    .map(|value| c_ulong::from(*value))
                    .collect(),
                32 => unsafe { std::slice::from_raw_parts(value.cast::<u32>(), length) }
                    .iter()
                    .map(|value| c_ulong::from(*value))
                    .collect(),
                _ => Vec::new(),
            }
        };
        unsafe { free(reply.cast()) };
        Some(values)
    }

    /// `_NET_FRAME_EXTENTS` as `[left, right, top, bottom]`, zeros when
    /// the window manager has not set it.
    fn frame_extents(xid: WindowId) -> [i32; 4] {
        let values = property_values(xid, "_NET_FRAME_EXTENTS").unwrap_or_default();
        if values.len() < 4 {
            return [0; 4];
        }
        [
            values[0] as i32,
            values[1] as i32,
            values[2] as i32,
            values[3] as i32,
        ]
    }

    /// The frame rect `[left, top, right, bottom]` in root coordinates,
    /// whether the window is mapped, and whether it is maximized (both
    /// `_NET_WM_STATE_MAXIMIZED_*` atoms present).
    pub(crate) fn frame_geometry(xid: WindowId) -> Option<([i32; 4], bool, bool)> {
        let display = display()?;
        if xid == 0 {
            return None;
        }
        let mut attrs: XWindowAttributes = unsafe { std::mem::zeroed() };
        if unsafe { XGetWindowAttributes(display, xid, &mut attrs) } == 0 {
            return None;
        }
        let (mut root_x, mut root_y) = (0, 0);
        let mut child: WindowId = 0;
        if unsafe {
            XTranslateCoordinates(display, xid, attrs.root, 0, 0, &mut root_x, &mut root_y, &mut child)
        } == 0
        {
            return None;
        }
        let [left, right, top, bottom] = frame_extents(xid);
        let frame = [
            root_x - left,
            root_y - top,
            root_x + attrs.width + right,
            root_y + attrs.height + bottom,
        ];
        let state = property_values(xid, "_NET_WM_STATE").unwrap_or_default();
        let maximized = ["_NET_WM_STATE_MAXIMIZED_VERT", "_NET_WM_STATE_MAXIMIZED_HORZ"]
            .iter()
            .all(|name| state.contains(&atom(display, name)));
        Some((frame, attrs.map_state != IS_UNMAPPED, maximized))
    }

    /// Moves/resizes the window to the frame rect (EWMH
    /// `_NET_MOVERESIZE_WINDOW` under a window manager, plain
    /// `XMoveResizeWindow` without one) and asks for the maximized
    /// state when `maximized` holds.
    pub(crate) fn move_resize(xid: WindowId, rect: [i32; 4], maximized: bool) {
        let Some(display) = display() else {
            return;
        };
        if xid == 0 {
            return;
        }
        let [left, top, right, bottom] = rect;
        let (width, height) = (right - left, bottom - top);
        if width <= 0 || height <= 0 {
            return;
        }
        if property_values(xid, "_NET_FRAME_EXTENTS").is_some_and(|values| values.len() >= 4) {
            // l[0]: direction 11 (top-left) with source 1 (application) in bits 8-11.
            send_root_message(
                display,
                xid,
                atom(display, "_NET_MOVERESIZE_WINDOW"),
                [
                    11 | (1 << 8),
                    i64::from(left),
                    i64::from(top),
                    i64::from(width),
                    i64::from(height),
                ],
            );
        } else {
            unsafe {
                XMoveResizeWindow(
                    display,
                    xid,
                    left,
                    top,
                    width as std::ffi::c_uint,
                    height as std::ffi::c_uint,
                );
                XFlush(display);
            }
        }
        if maximized {
            send_root_message(
                display,
                xid,
                atom(display, "_NET_WM_STATE"),
                [
                    1,
                    atom(display, "_NET_WM_STATE_MAXIMIZED_VERT") as c_long,
                    atom(display, "_NET_WM_STATE_MAXIMIZED_HORZ") as c_long,
                    0,
                    1,
                ],
            );
        }
    }
}

pub(crate) fn attach_window(host: &Host, options: &Options, window: &mut Window, cx: &mut App) {
    host.bind_window();
    crate::instance::note_host(host.clone());
    let xid = raw_x_window_id(window);
    if xid != 0 {
        X_WINDOW.store(xid, Ordering::Relaxed);
        if TOPMOST.load(Ordering::Relaxed) {
            x11::set_above(xid, true);
        }
    }
    // Close-to-tray: veto the close while the setting is on and
    // minimize instead. GPUI delivers the close request through
    // `on_window_should_close` on both Linux backends (X11
    // `WM_DELETE_WINDOW`, Wayland `xdg_toplevel.close`), but the
    // bridge runs the callback through an async context update that
    // fails while the App is borrowed for event dispatch
    // (`try_borrow_mut` in `AsyncApp::update_window`), so the
    // callback was never invoked and the close proceeded (verified
    // on KDE/KWin: registration logs, the callback entry log never
    // fired, and the window was destroyed). The vendored
    // `gpui-pre-linux` now queues the should-close decision on the
    // foreground executor (`linux/x11/window/argus_close.rs`, and
    // the Wayland counterpart), so it runs after dispatch with the
    // borrow released: a veto here minimizes and keeps the window,
    // an allow destroys it as before.
    let close_host = host.clone();
    window.on_window_should_close(cx, move |window, _cx| {
        let enabled = close_host.settings().get().close_to_tray;
        log::info!("window should_close called; close_to_tray={enabled}");
        if enabled {
            log::info!("window close hidden to background (minimized)");
            window.minimize_window();
            false
        } else {
            true
        }
    });
    log::info!("close-to-tray veto registered");
    install_stop_after(host, options);
    if let Some(native) = host.get_window("main") {
        if !options.test && let Ok(dir) = host.path().app_config_dir() {
            let file = dir.join("preferences.json");
            if xid == 0
                && let Some(saved) = argus_app::preferences::window(&file)
            {
                // Wayland: the compositor owns the position; restore
                // the saved size only. Position and the maximized
                // state stay with the compositor (see
                // `window_state_linux`).
                let [left, top, right, bottom] = saved.rect;
                let (width, height) = (right - left, bottom - top);
                if width > 0 && height > 0 {
                    window.resize(Size {
                        width: px(width as f32),
                        height: px(height as f32),
                    });
                }
            }
            crate::window_state::install(xid as isize, file);
        }
        if !options.test {
            crate::shell::hotkey::init(host, &native);
            let _ = crate::shell::build_tray(host);
        }
    }
}

pub(crate) fn keep_on_top(_host: &Host, on: bool) {
    TOPMOST.store(on, Ordering::Relaxed);
    let xid = x_window_id();
    if xid != 0 {
        x11::set_above(xid, on);
    }
    // ponytail: X11 only (EWMH `_NET_WM_STATE_ABOVE`). Wayland has no
    // always-on-top state for `xdg_toplevel` windows, and GPUI windows
    // are not layer surfaces. Upgrade: track the Wayland case when
    // GPUI grows a window-level setter.
}

pub(crate) fn supports_backdrop() -> bool {
    false
}

pub(crate) fn is_dark(theme: crate::settings::Theme) -> bool {
    match theme {
        crate::settings::Theme::Dark => true,
        crate::settings::Theme::Light => false,
        crate::settings::Theme::System => system_dark_now(),
    }
}

/// Runs `gsettings get <schema> <key>` and returns the trimmed value.
fn gsettings(schema: &str, key: &str) -> Option<String> {
    let output = std::process::Command::new("gsettings")
        .args(["get", schema, key])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Some(text.trim().trim_matches('\'').to_owned())
}

/// The system appearance, behind a five-second TTL cache. The sampler
/// subscription in `lib.rs` asks on every snapshot, and each uncached
/// ask spawns `gsettings`; asks inside the window reuse the last
/// answer, so a live appearance change is picked up within seconds
/// instead of at restart. GNOME's `color-scheme` wins; a `-dark` GTK
/// theme is the fallback; anything else (including no `gsettings` at
/// all, as on KDE) reads as light.
pub(crate) fn system_dark_now() -> bool {
    static CACHE: Mutex<Option<(Instant, bool)>> = Mutex::new(None);
    let mut cache = CACHE.lock().unwrap();
    if let Some((at, dark)) = *cache
        && at.elapsed() < Duration::from_secs(5)
    {
        return dark;
    }
    let dark = gsettings("org.gnome.desktop.interface", "color-scheme")
        .is_some_and(|scheme| scheme.contains("prefer-dark"))
        || gsettings("org.gnome.desktop.interface", "gtk-theme")
            .is_some_and(|theme| theme.to_ascii_lowercase().contains("-dark"));
    *cache = Some((Instant::now(), dark));
    dark
}

pub(crate) fn system_motion() -> bool {
    static MOTION: OnceLock<bool> = OnceLock::new();
    *MOTION.get_or_init(|| {
        match gsettings("org.gnome.desktop.interface", "enable-animations").as_deref() {
            Some("false") => false,
            _ => true,
        }
    })
}

pub(crate) fn process_window(_pid: u32) -> Option<argus_core::app_windows::ProcessWindow> {
    None
}

/// The crosshair window picker does not exist here: end the request without
/// a pick rather than leave the interface waiting (as on macOS).
pub(crate) fn start_window_picker(host: &Host) {
    host.emit(HostEvent::WindowPicked(WindowPickOutcome::Cancelled));
}

pub(crate) fn cancel_window_picker(host: &Host) {
    host.emit(HostEvent::WindowPicked(WindowPickOutcome::Cancelled));
}

pub(crate) fn double_click_time() -> std::time::Duration {
    // ponytail: 400 ms is the KDE default-ish interval. Upgrade: read
    // the desktop's double-click setting (KDE `kdeglobals` /
    // `KGlobalSettings`) instead of fixing one value.
    std::time::Duration::from_millis(400)
}

pub(crate) const KERNEL_SENSORS_SUPPORTED: bool = false;
pub(crate) const INSTALLER_ARCH: &str = if cfg!(target_arch = "aarch64") {
    "arm64"
} else {
    "x64"
};

pub(crate) fn update_targets() -> [String; 2] {
    let platform = format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH);
    [platform.clone(), platform]
}

/// A non-interactive session has no meaning here: a window can be opened
/// (mirrors the macOS type; the Linux check is `DISPLAY`/`WAYLAND_DISPLAY`
/// presence in the compositor, not gated per session).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NonInteractiveSession;

impl NonInteractiveSession {
    pub(crate) fn session_label(&self) -> String {
        "unknown".into()
    }

    pub(crate) fn station_flags_label(&self) -> String {
        "unavailable".into()
    }
}

impl std::fmt::Display for NonInteractiveSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("cannot start Argus in a non-interactive session")
    }
}

pub(crate) fn require_interactive_desktop() -> Result<(), NonInteractiveSession> {
    Ok(())
}
