//! Minimal `SMAppService` daemon registration probe support.
//!
//! This code is for the `smapp_probe` example only. The application-side
//! registration in `src-gpui/src/helper_macos.rs` carries its own copy of
//! this hand FFI, because the host must not gain a dependency on this
//! crate. Status values are from the SDK header `SMAppService.h`:
//! NotRegistered=0, Enabled=1, RequiresApproval=2, NotFound=3.

pub const STATUS_NOT_REGISTERED: i32 = 0;
pub const STATUS_ENABLED: i32 = 1;
pub const STATUS_REQUIRES_APPROVAL: i32 = 2;
pub const STATUS_NOT_FOUND: i32 = 3;
pub const STATUS_UNKNOWN: i32 = -1;

pub const PLIST_NAME: &str = "dev.argus.taskmanager.helper.plist";

pub fn status_name(status: i32) -> &'static str {
    match status {
        STATUS_NOT_REGISTERED => "NotRegistered",
        STATUS_ENABLED => "Enabled",
        STATUS_REQUIRES_APPROVAL => "RequiresApproval",
        STATUS_NOT_FOUND => "NotFound",
        _ => "Unknown",
    }
}

#[cfg(not(target_os = "macos"))]
pub fn sm_status() -> i32 {
    STATUS_UNKNOWN
}

#[cfg(not(target_os = "macos"))]
pub fn register() -> Result<(), (String, i64, String)> {
    Err((String::new(), -1, String::new()))
}

#[cfg(not(target_os = "macos"))]
pub fn unregister() -> Result<(), (String, i64, String)> {
    Err((String::new(), -1, String::new()))
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CStr, CString, c_char, c_void};

    // Referencing the error-domain constant pulls in -framework
    // ServiceManagement; objc_getClass alone would find no class.
    #[link(name = "ServiceManagement", kind = "framework")]
    unsafe extern "C" {
        static SMAppServiceErrorDomain: *mut c_void;
    }

    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> *mut c_void;
        fn sel_registerName(name: *const c_char) -> *mut c_void;
        fn objc_msgSend(recv: *mut c_void, sel: *mut c_void) -> *mut c_void;
    }

    type SendId = unsafe extern "C" fn(*mut c_void, *mut c_void) -> *mut c_void;
    type SendIdObj = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> *mut c_void;
    type SendInt = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
    type SendBoolErr =
        unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> bool;

    unsafe fn send_as<T>() -> T {
        let address = objc_msgSend as *const () as usize;
        unsafe { std::mem::transmute_copy::<usize, T>(&address) }
    }

    fn selector(name: &str) -> *mut c_void {
        let Ok(name) = CString::new(name) else {
            return std::ptr::null_mut();
        };
        unsafe { sel_registerName(name.as_ptr()) }
    }

    fn class(name: &str) -> *mut c_void {
        let Ok(name) = CString::new(name) else {
            return std::ptr::null_mut();
        };
        unsafe { objc_getClass(name.as_ptr()) }
    }

    unsafe fn call_id_obj(recv: *mut c_void, sel: &str, arg: *mut c_void) -> *mut c_void {
        if recv.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { send_as::<SendIdObj>()(recv, selector(sel), arg) }
    }

    unsafe fn call_id(recv: *mut c_void, sel: &str) -> *mut c_void {
        if recv.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { send_as::<SendId>()(recv, selector(sel)) }
    }

    fn string_utf8(text: &str) -> *mut c_void {
        let class = class("NSString");
        let Ok(text) = CString::new(text) else {
            return std::ptr::null_mut();
        };
        unsafe { call_id_obj(class, "stringWithUTF8String:", text.as_ptr().cast_mut().cast()) }
    }

    fn ns_string_to_rust(ptr: *mut c_void) -> String {
        if ptr.is_null() {
            return String::new();
        }
        let cstr = unsafe { call_id(ptr, "UTF8String") } as *const c_char;
        if cstr.is_null() {
            return String::new();
        }
        unsafe { CStr::from_ptr(cstr) }.to_string_lossy().into_owned()
    }

    struct Pool(*mut c_void);

    impl Pool {
        fn new() -> Self {
            let cls = class("NSAutoreleasePool");
            let pool = unsafe { call_id_obj(cls, "alloc", std::ptr::null_mut()) };
            let pool = unsafe { call_id(pool, "init") };
            Self(pool)
        }
    }

    impl Drop for Pool {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { call_id(self.0, "drain") };
            }
        }
    }

    fn service() -> *mut c_void {
        let _anchor = &raw const SMAppServiceErrorDomain;
        let cls = class("SMAppService");
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        let name = string_utf8(super::PLIST_NAME);
        unsafe { call_id_obj(cls, "daemonServiceWithPlistName:", name) }
    }

    pub fn sm_status() -> i32 {
        let _pool = Pool::new();
        let svc = service();
        if svc.is_null() {
            return super::STATUS_UNKNOWN;
        }
        unsafe { send_as::<SendInt>()(svc, selector("status")) as i32 }
    }

    fn call_with_error(sel: &str) -> Result<(), (String, i64, String)> {
        let _pool = Pool::new();
        let svc = service();
        if svc.is_null() {
            return Err((String::new(), -1, String::new()));
        }
        let mut error: *mut c_void = std::ptr::null_mut();
        let ok = unsafe { send_as::<SendBoolErr>()(svc, selector(sel), &mut error) };
        if ok {
            return Ok(());
        }
        if error.is_null() {
            return Err((String::new(), -1, String::new()));
        }
        let code = unsafe { send_as::<SendInt>()(error, selector("code")) as i64 };
        let domain_ptr = unsafe { call_id(error, "domain") };
        let domain = ns_string_to_rust(domain_ptr);
        // Probe-only: stdout reporting by the example, never the app log.
        let desc_ptr = unsafe { call_id(error, "localizedDescription") };
        let description = ns_string_to_rust(desc_ptr);
        Err((domain, code, description))
    }

    pub fn register() -> Result<(), (String, i64, String)> {
        call_with_error("registerAndReturnError:")
    }

    pub fn unregister() -> Result<(), (String, i64, String)> {
        call_with_error("unregisterAndReturnError:")
    }
}

#[cfg(target_os = "macos")]
pub use macos::{register, sm_status, unregister};
