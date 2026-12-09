//! macOS integration stays outside the GPUI view model.
//!
//! `attach_window` records that the main window exists so the interface can
//! ask for its visibility. The `NSWindow` pointer behind the GPUI window is
//! also kept here, because the tray, the hotkey and the saved placement all
//! address the same window and only this module sees the GPUI window.
//!
//! Appearance is read live through `CFPreferences` (see
//! `system_dark_now`); the sampler subscription in `lib.rs` turns a
//! change into `HostEvent::ThemeChanged`. Close-to-tray replaces the
//! `windowShouldClose:` implementation on GPUI's window class instead
//! of installing a new delegate: GPUI's window is its own delegate and
//! its delegate methods read a `windowState` ivar that only the real
//! window carries, so a replacement delegate instance would crash in
//! `get_window_state`. The upgrade path is an `NSAppearance`
//! observation and a GPUI-supported close veto.

use std::ffi::{c_char, c_void};
use std::sync::{
    OnceLock,
    atomic::{AtomicBool, AtomicI32, AtomicUsize, Ordering},
};

use crate::{
    Options,
    native_runtime::{Host, HostEvent, WindowPickOutcome},
};
use gpui_kit::{App, Window};

/// The `NSWindow` pointer of the main window, as `usize`; 0 until
/// `attach_window` has run.
static NS_WINDOW: AtomicUsize = AtomicUsize::new(0);
/// The window level last asked for (`i32::MIN` = nothing asked yet).
static TOPMOST_LEVEL: AtomicI32 = AtomicI32::new(i32::MIN);
static STOP_AFTER_INSTALLED: AtomicBool = AtomicBool::new(false);
/// Close-to-tray interception (see `install_close_interception`).
static CLOSE_INSTALLED: AtomicBool = AtomicBool::new(false);
static ORIGINAL_SHOULD_CLOSE_IMP: AtomicUsize = AtomicUsize::new(0);
static SHOW_TARGET: AtomicUsize = AtomicUsize::new(0);
static CLOSE_HOST: OnceLock<Host> = OnceLock::new();

/// The retained `ArgusShowTarget` instance for the tray Show menu item,
/// or null until it is created. Named for the delegate-shaped role it
/// fills: the tray menu needs an object with an `argusShow:` method.
pub(crate) fn window_delegate() -> *mut c_void {
    SHOW_TARGET.load(Ordering::Relaxed) as *mut c_void
}

fn close_to_tray_enabled() -> bool {
    CLOSE_HOST
        .get()
        .is_some_and(|host| host.settings().get().close_to_tray)
}

/// Replacement `windowShouldClose:` for GPUI's window class. With
/// close-to-tray on, the window is ordered out and the app keeps
/// running; otherwise the original GPUI implementation decides.
extern "C" fn argus_window_should_close(
    this: *mut c_void,
    sel: *mut c_void,
    sender: *mut c_void,
) -> bool {
    if close_to_tray_enabled() {
        let window = if sender.is_null() { this } else { sender };
        if !window.is_null() {
            unsafe {
                objc::call_void_obj(window, "orderOut:", std::ptr::null_mut());
            }
        }
        return false;
    }
    let imp = ORIGINAL_SHOULD_CLOSE_IMP.load(Ordering::Relaxed);
    if imp == 0 {
        return true;
    }
    // SAFETY: the stored value is the previous implementation of this
    // very method on this class, with this signature.
    let original: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> bool =
        unsafe { std::mem::transmute(imp) };
    unsafe { original(this, sel, sender) }
}

/// `argusShow:` on `ArgusShowTarget`: front the stored window,
/// deminiaturizing it first (mirrors `shell_macos::show_on_main`).
extern "C" fn argus_show(_this: *mut c_void, _sel: *mut c_void, _sender: *mut c_void) {
    let window = NS_WINDOW.load(Ordering::Relaxed) as *mut c_void;
    if window.is_null() {
        return;
    }
    unsafe {
        if objc::call_bool(window, "isMiniaturized") {
            objc::call_void_obj(window, "deminiaturize:", std::ptr::null_mut());
        }
        objc::call_void_obj(window, "makeKeyAndOrderFront:", std::ptr::null_mut());
        let app = objc::call_id(objc::class("NSApplication"), "sharedApplication");
        objc::call_void_int(app, "activateWithOptions:", 3);
    }
}

/// Creates the tray Show target: an `NSObject` subclass with an
/// `argusShow:` method, retained for the run. Null on any failure.
fn create_show_target() -> *mut c_void {
    unsafe {
        let superclass = objc::class("NSObject");
        if superclass.is_null() {
            return std::ptr::null_mut();
        }
        let cls = objc::allocate_class_pair(superclass, "ArgusShowTarget");
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        if !objc::add_method(cls, "argusShow:", argus_show as *const () as usize, "v@:@") {
            return std::ptr::null_mut();
        }
        objc::register_class_pair(cls);
        let target = objc::call_id(objc::call_id(cls, "alloc"), "init");
        if !target.is_null() {
            let _ = objc::call_id(target, "retain");
        }
        target
    }
}

/// Installs close-to-tray interception on the main window. Replaces
/// the `windowShouldClose:` implementation on the window's class
/// (GPUIWindow) with `argus_window_should_close`, keeping the
/// previous implementation for the pass-through case, and creates
/// the tray Show target. Any failure leaves the window untouched.
fn install_close_interception(host: &Host, ptr: usize) {
    if CLOSE_INSTALLED.swap(true, Ordering::Relaxed) {
        return;
    }
    let _ = CLOSE_HOST.set(host.clone());
    if ptr == 0 || !objc::is_main_thread() {
        CLOSE_INSTALLED.store(false, Ordering::Relaxed);
        log::warn!("close-to-tray interception unavailable: no window on the main thread");
        return;
    }
    unsafe {
        let window = ptr as *mut c_void;
        let cls = objc::class_of(window);
        let method = objc::instance_method(cls, "windowShouldClose:");
        if cls.is_null() || method.is_null() {
            CLOSE_INSTALLED.store(false, Ordering::Relaxed);
            log::warn!("close-to-tray interception unavailable: windowShouldClose: not found");
            return;
        }
        let target = create_show_target();
        if target.is_null() {
            log::warn!("close-to-tray show target unavailable; tray Show falls back to ordering front");
        } else {
            SHOW_TARGET.store(target as usize, Ordering::Relaxed);
        }
        let original = objc::method_implementation(method);
        if original == 0 {
            CLOSE_INSTALLED.store(false, Ordering::Relaxed);
            log::warn!("close-to-tray interception unavailable: no previous implementation");
            return;
        }
        ORIGINAL_SHOULD_CLOSE_IMP.store(original, Ordering::Relaxed);
        objc::set_method_implementation(method, argus_window_should_close as *const () as usize);
        log::info!(
            "close-to-tray interception installed on {} window class; show target {}",
            objc::class_name(cls),
            if target.is_null() { "none" } else { "ArgusShowTarget" }
        );
    }
}

pub(crate) fn ns_window_ptr() -> usize {
    NS_WINDOW.load(Ordering::Relaxed)
}

fn store_ns_window(ptr: usize) {
    if ptr == 0 {
        return;
    }
    NS_WINDOW.store(ptr, Ordering::Relaxed);
    let level = TOPMOST_LEVEL.load(Ordering::Relaxed);
    if level != i32::MIN && objc::is_main_thread() {
        apply_level(ptr, level);
    }
}

fn apply_level(ptr: usize, level: i32) {
    // ponytail: `setLevel:` on the stored window. Ceiling: only the main
    // thread applies it; a request from another thread waits for the next
    // `keep_on_top` on the main thread. Upgrade: dispatch to the main queue.
    if ptr == 0 || !objc::is_main_thread() {
        return;
    }
    unsafe {
        objc::call_void_int(ptr as *mut _, "setLevel:", level as isize);
    }
}

/// Minimal Objective-C dispatch, shared by the macOS host modules.
///
/// `objc_msgSend` is reached through differently typed aliases of the same
/// symbol. Each alias must match the real method signature exactly; a
/// mismatch is undefined behaviour at run time, not a compile error.
pub(crate) mod objc {
    use std::ffi::{CString, c_char, c_void};

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Point {
        pub x: f64,
        pub y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Size {
        pub width: f64,
        pub height: f64,
    }

    /// `NSRect`: a homogeneous floating-point aggregate, returned and
    /// passed in d0-d3 on arm64. On x86_64 an `NSRect` return uses the
    /// sret convention instead, so callers use the NSValue (KVC) path
    /// there; see `window_state`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(crate) struct Rect {
        pub origin: Point,
        pub size: Size,
    }

    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend(recv: *mut c_void, sel: *mut c_void) -> *mut c_void;
        fn object_getClass(obj: *mut c_void) -> *mut c_void;
        fn objc_allocateClassPair(superclass: *mut c_void, name: *const c_char, extra: usize) -> *mut c_void;
        fn class_addMethod(cls: *mut c_void, sel: *mut c_void, imp: *mut c_void, types: *const c_char) -> u8;
        fn objc_registerClassPair(cls: *mut c_void);
        fn class_getInstanceMethod(cls: *mut c_void, sel: *mut c_void) -> *mut c_void;
        fn method_getImplementation(method: *mut c_void) -> *mut c_void;
        fn method_setImplementation(method: *mut c_void, imp: *mut c_void) -> *mut c_void;
        fn class_getName(cls: *mut c_void) -> *const c_char;
    }

    /// The `objc_msgSend` entry point typed for one method signature.
    /// Declaring the symbol once per signature only warns; each helper
    /// below transmutes this one symbol to the method's own signature.
    unsafe fn send_as<T>() -> T {
        // SAFETY: every `T` used here is a function pointer over
        // `objc_msgSend`, the same size as the address copied out.
        let address = objc_msgSend as *const () as usize;
        unsafe { std::mem::transmute_copy::<usize, T>(&address) }
    }

    pub(crate) unsafe fn class(name: &str) -> *mut c_void {
        let Ok(name) = CString::new(name) else {
            return std::ptr::null_mut();
        };
        unsafe { objc_getClass(name.as_ptr()) }
    }

    pub(crate) unsafe fn selector(name: &str) -> *mut c_void {
        let Ok(name) = CString::new(name) else {
            return std::ptr::null_mut();
        };
        unsafe { sel_registerName(name.as_ptr()) }
    }

    pub(crate) unsafe fn class_of(obj: *mut c_void) -> *mut c_void {
        if obj.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { object_getClass(obj) }
    }

    pub(crate) unsafe fn allocate_class_pair(superclass: *mut c_void, name: &str) -> *mut c_void {
        let Ok(name) = CString::new(name) else {
            return std::ptr::null_mut();
        };
        unsafe { objc_allocateClassPair(superclass, name.as_ptr(), 0) }
    }

    pub(crate) unsafe fn add_method(cls: *mut c_void, sel: &str, imp: usize, types: &str) -> bool {
        let (Ok(sel), Ok(types)) = (CString::new(sel), CString::new(types)) else {
            return false;
        };
        unsafe {
            class_addMethod(
                cls,
                sel_registerName(sel.as_ptr()),
                imp as *mut c_void,
                types.as_ptr(),
            ) != 0
        }
    }

    pub(crate) unsafe fn register_class_pair(cls: *mut c_void) {
        unsafe { objc_registerClassPair(cls) }
    }

    pub(crate) unsafe fn instance_method(cls: *mut c_void, sel: &str) -> *mut c_void {
        unsafe { class_getInstanceMethod(cls, selector(sel)) }
    }

    pub(crate) unsafe fn method_implementation(method: *mut c_void) -> usize {
        unsafe { method_getImplementation(method) as usize }
    }

    pub(crate) unsafe fn set_method_implementation(method: *mut c_void, imp: usize) -> usize {
        unsafe { method_setImplementation(method, imp as *mut c_void) as usize }
    }

    pub(crate) unsafe fn class_name(cls: *mut c_void) -> String {
        if cls.is_null() {
            return String::new();
        }
        unsafe {
            let name = class_getName(cls);
            if name.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(name).to_string_lossy().into_owned()
            }
        }
    }

    type SendId = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type SendIdObj =
        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    type SendIdObjObjObj = unsafe extern "C" fn(
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
        *mut c_void,
    ) -> *mut c_void;
    type SendVoidObj = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void);
    type SendBool = unsafe extern "C" fn(*mut c_void, *mut c_void) -> bool;
    type SendVoidInt = unsafe extern "C" fn(*mut c_void, *mut c_void, isize);
    type SendIdDouble = unsafe extern "C" fn(*mut c_void, *mut c_void, f64) -> *mut c_void;
    type SendPoint = unsafe extern "C" fn(*mut c_void, *mut c_void) -> Point;
    type SendSize = unsafe extern "C" fn(*mut c_void, *mut c_void) -> Size;
    type SendVoidPoint = unsafe extern "C" fn(*mut c_void, *mut c_void, Point);
    type SendVoidSize = unsafe extern "C" fn(*mut c_void, *mut c_void, Size);
    type SendRect = unsafe extern "C" fn(*mut c_void, *mut c_void) -> Rect;
    type SendVoidRectBool =
        unsafe extern "C" fn(*mut c_void, *mut c_void, Rect, bool);
    type SendDouble = unsafe extern "C" fn(*mut c_void, *mut c_void) -> f64;
    type SendVoidDouble = unsafe extern "C" fn(*mut c_void, *mut c_void, f64);
    type SendVoidBool = unsafe extern "C" fn(*mut c_void, *mut c_void, bool);

    pub(crate) unsafe fn call_id(recv: *mut c_void, sel: &str) -> *mut c_void {
        if recv.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { send_as::<SendId>()(recv, selector(sel)) }
    }

    pub(crate) unsafe fn call_id_obj(recv: *mut c_void, sel: &str, arg: *mut c_void) -> *mut c_void {
        if recv.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { send_as::<SendIdObj>()(recv, selector(sel), arg) }
    }

    pub(crate) unsafe fn call_id_obj_obj_obj(
        recv: *mut c_void,
        sel: &str,
        a: *mut c_void,
        b: *mut c_void,
        c: *mut c_void,
    ) -> *mut c_void {
        if recv.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { send_as::<SendIdObjObjObj>()(recv, selector(sel), a, b, c) }
    }

    pub(crate) unsafe fn call_void_obj(recv: *mut c_void, sel: &str, arg: *mut c_void) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidObj>()(recv, selector(sel), arg) };
        }
    }

    pub(crate) unsafe fn call_bool(recv: *mut c_void, sel: &str) -> bool {
        if recv.is_null() {
            return false;
        }
        unsafe { send_as::<SendBool>()(recv, selector(sel)) }
    }

    pub(crate) unsafe fn call_void_int(recv: *mut c_void, sel: &str, arg: isize) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidInt>()(recv, selector(sel), arg) };
        }
    }

    pub(crate) unsafe fn call_id_double(recv: *mut c_void, sel: &str, arg: f64) -> *mut c_void {
        if recv.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { send_as::<SendIdDouble>()(recv, selector(sel), arg) }
    }

    pub(crate) unsafe fn call_point(recv: *mut c_void, sel: &str) -> Point {
        if recv.is_null() {
            return Point { x: 0., y: 0. };
        }
        unsafe { send_as::<SendPoint>()(recv, selector(sel)) }
    }

    pub(crate) unsafe fn call_size(recv: *mut c_void, sel: &str) -> Size {
        if recv.is_null() {
            return Size {
                width: 0.,
                height: 0.,
            };
        }
        unsafe { send_as::<SendSize>()(recv, selector(sel)) }
    }

    pub(crate) unsafe fn call_void_point(recv: *mut c_void, sel: &str, arg: Point) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidPoint>()(recv, selector(sel), arg) };
        }
    }

    pub(crate) unsafe fn call_void_size(recv: *mut c_void, sel: &str, arg: Size) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidSize>()(recv, selector(sel), arg) };
        }
    }

    pub(crate) unsafe fn call_rect(recv: *mut c_void, sel: &str) -> Rect {
        if recv.is_null() {
            return Rect {
                origin: Point { x: 0., y: 0. },
                size: Size {
                    width: 0.,
                    height: 0.,
                },
            };
        }
        unsafe { send_as::<SendRect>()(recv, selector(sel)) }
    }

    pub(crate) unsafe fn call_void_rect_bool(
        recv: *mut c_void,
        sel: &str,
        arg: Rect,
        flag: bool,
    ) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidRectBool>()(recv, selector(sel), arg, flag) };
        }
    }

    pub(crate) unsafe fn call_double(recv: *mut c_void, sel: &str) -> f64 {
        if recv.is_null() {
            return 0.;
        }
        unsafe { send_as::<SendDouble>()(recv, selector(sel)) }
    }

    pub(crate) unsafe fn call_void_double(recv: *mut c_void, sel: &str, arg: f64) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidDouble>()(recv, selector(sel), arg) };
        }
    }

    pub(crate) unsafe fn call_void_bool(recv: *mut c_void, sel: &str, arg: bool) {
        if !recv.is_null() {
            unsafe { send_as::<SendVoidBool>()(recv, selector(sel), arg) };
        }
    }

    /// An autoreleased `NSString` for `text`, or null. The caller must not
    /// release it; a retaining setter keeps it alive.
    pub(crate) unsafe fn string_utf8(text: &str) -> *mut c_void {
        let class = unsafe { class("NSString") };
        let Ok(text) = CString::new(text) else {
            return std::ptr::null_mut();
        };
        unsafe { call_id_obj(class, "stringWithUTF8String:", text.as_ptr().cast_mut().cast()) }
    }

    pub(crate) fn is_main_thread() -> bool {
        // SAFETY: `pthread_main_np` is a plain C query (libSystem) with no
        // Objective-C dispatch, so it is safe from any thread. The previous
        // `[NSThread isMainThread]` send trapped in libobjc (`_objc_empty_cache`,
        // SIGILL) when called from the sampler thread.
        unsafe extern "C" {
            fn pthread_main_np() -> i32;
        }
        unsafe { pthread_main_np() != 0 }
    }
}

pub(crate) fn ns_window_of(window: &Window) -> usize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    // The trait call, qualified: the inherent `window_handle` is GPUI's.
    // The AppKit handle names the content view; its `window` is the
    // `NSWindow` the other modules address.
    let Ok(handle) = HasWindowHandle::window_handle(window) else {
        return 0;
    };
    match handle.as_raw() {
        RawWindowHandle::AppKit(handle) => {
            let view = handle.ns_view.as_ptr();
            if view.is_null() {
                return 0;
            }
            unsafe { objc::call_id(view.cast(), "window") as usize }
        }
        _ => 0,
    }
}

/// Starts the `--stop-after` timer, if asked for one. The Windows path
/// spawns this thread in `lib.rs`; macOS has no such thread, so the timer
/// lives here where the parsed options already arrive.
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

pub(crate) fn attach_window(host: &Host, options: &Options, window: &mut Window, _cx: &mut App) {
    host.bind_window();
    crate::instance::note_host(host.clone());
    let ptr = ns_window_of(window);
    store_ns_window(ptr);
    install_stop_after(host, options);
    if ptr == 0 {
        static WARNED: AtomicBool = AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            log::warn!("main NSWindow unavailable: tray, hotkey and placement disabled");
        }
        return;
    }
    install_close_interception(host, ptr);
    if let Some(native) = host.get_window("main") {
        if !options.test
            && let Ok(dir) = host.path().app_config_dir()
        {
            crate::window_state::install(ptr as isize, dir.join("preferences.json"));
        }
        if !options.test {
            crate::shell::hotkey::init(host, &native);
            let _ = crate::shell::build_tray(host);
        }
    }
}

pub(crate) fn keep_on_top(_host: &Host, on: bool) {
    // `NSFloatingWindowLevel` is 3; the normal level is 0.
    let level = if on { 3 } else { 0 };
    TOPMOST_LEVEL.store(level, Ordering::Relaxed);
    apply_level(ns_window_ptr(), level);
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

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFPreferencesCopyAppValue(key: *mut c_void, application_id: *mut c_void) -> *mut c_void;
    fn CFStringCreateWithCString(
        alloc: *mut c_void,
        c_str: *const c_char,
        encoding: u32,
    ) -> *mut c_void;
    fn CFEqual(a: *mut c_void, b: *mut c_void) -> u8;
    fn CFRelease(cf: *mut c_void);
    static kCFPreferencesCurrentApplication: *const c_void;
}

/// The system appearance, read live on every call. Light mode has no
/// `AppleInterfaceStyle` value, so an absent preference means light.
pub(crate) fn system_dark_now() -> bool {
    const UTF8: u32 = 0x0800_0100; // kCFStringEncodingUTF8
    unsafe {
        let key = CFStringCreateWithCString(
            std::ptr::null_mut(),
            b"AppleInterfaceStyle\0".as_ptr().cast(),
            UTF8,
        );
        if key.is_null() {
            return false;
        }
        let value =
            CFPreferencesCopyAppValue(key, kCFPreferencesCurrentApplication.cast_mut());
        if value.is_null() {
            CFRelease(key);
            return false;
        }
        let dark = CFStringCreateWithCString(std::ptr::null_mut(), b"Dark\0".as_ptr().cast(), UTF8);
        let is_dark = !dark.is_null() && CFEqual(value, dark) != 0;
        if !dark.is_null() {
            CFRelease(dark);
        }
        CFRelease(value);
        CFRelease(key);
        is_dark
    }
}

pub(crate) fn system_motion() -> bool {
    // Motion is allowed unless Reduce Motion is on. The SDK has no
    // `accessibilityDisplayOptions` mask on NSWorkspace; NSAccessibility.h
    // declares the BOOL property `accessibilityDisplayShouldReduceMotion`
    // on NSWorkspace (macOS 10.12+). Read once, on the main thread only:
    // an off-thread answer is the uncached default, so a later main-thread
    // call still reads the real setting.
    static MOTION: OnceLock<bool> = OnceLock::new();
    if let Some(motion) = MOTION.get() {
        return *motion;
    }
    if !objc::is_main_thread() {
        return true;
    }
    *MOTION.get_or_init(|| unsafe {
        let workspace = objc::call_id(objc::class("NSWorkspace"), "sharedWorkspace");
        !objc::call_bool(workspace, "accessibilityDisplayShouldReduceMotion")
    })
}

pub(crate) fn process_window(_pid: u32) -> Option<argus_core::app_windows::ProcessWindow> {
    None
}

/// The crosshair window picker does not exist here: end the request without
/// a pick rather than leave the interface waiting.
pub(crate) fn start_window_picker(host: &Host) {
    host.emit(HostEvent::WindowPicked(WindowPickOutcome::Cancelled));
}

pub(crate) fn cancel_window_picker(host: &Host) {
    host.emit(HostEvent::WindowPicked(WindowPickOutcome::Cancelled));
}

pub(crate) fn double_click_time() -> std::time::Duration {
    std::time::Duration::from_millis(500)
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

/// A non-interactive session has no meaning here: a window can be opened.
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
