//! The privileged helper (Phase A): `SMAppService` registration state for
//! the bundled LaunchDaemon, and the synchronous XPC client the sampler
//! thread uses for enrichment and setpriority.
//!
//! ponytail: registration is attempted once at launch (fire-and-forget on
//! a thread with a timeout, so a hung helper cannot block the start) and
//! the enrichment/setpriority hooks are installed when the helper
//! answers a ping. Ceiling: a settings-page approval flow (open System
//! Settings when the status is RequiresApproval) and re-registration
//! after the bundle changes belong with the signed distribution build.
//!
//! `ARGUS_HELPER_UNREGISTER=1` runs one unregister at launch instead, for
//! cleaning up a registration made by a test bundle.
//!
//! What "elevated" means here: `startup` returns true only when the
//! daemon is SMAppService-enabled and answers XPC. The host stores that
//! in `AppState.elevated`, so the interface treats helper-backed actions
//! as administrator-backed. The app process itself stays standard-user;
//! only the daemon is root.

use std::ffi::{CStr, CString, c_char, c_void};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::platform::objc::{call_id, call_id_obj, class, selector, string_utf8};

/// `SMAppServiceStatus` from the SDK header `SMAppService.h`.
pub const STATUS_NOT_REGISTERED: i32 = 0;
pub const STATUS_ENABLED: i32 = 1;
pub const STATUS_REQUIRES_APPROVAL: i32 = 2;
pub const STATUS_NOT_FOUND: i32 = 3;
pub const STATUS_UNKNOWN: i32 = -1;

const PLIST_NAME: &str = "dev.argus.taskmanager.helper.plist";
const SERVICE_NAME: &str = "dev.argus.taskmanager.helper";

static CONNECTED: AtomicBool = AtomicBool::new(false);

pub fn status_name(status: i32) -> &'static str {
    match status {
        STATUS_NOT_REGISTERED => "NotRegistered",
        STATUS_ENABLED => "Enabled",
        STATUS_REQUIRES_APPROVAL => "RequiresApproval",
        STATUS_NOT_FOUND => "NotFound",
        _ => "Unknown",
    }
}

pub fn connected() -> bool {
    CONNECTED.load(Ordering::Relaxed)
}

// Referencing the error-domain constant pulls in -framework
// ServiceManagement; looking the class up by name alone would find none
// in a binary that otherwise never names the framework.
#[link(name = "ServiceManagement", kind = "framework")]
unsafe extern "C" {
    static SMAppServiceErrorDomain: *mut c_void;
}

unsafe extern "C" {
    fn objc_msgSend(recv: *mut c_void, sel: *mut c_void) -> *mut c_void;
    fn geteuid() -> u32;
}

type SendInt = unsafe extern "C" fn(*mut c_void, *mut c_void) -> isize;
type SendBoolErr = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *mut c_void) -> bool;

unsafe fn send_as<T>() -> T {
    let address = objc_msgSend as *const () as usize;
    unsafe { std::mem::transmute_copy::<usize, T>(&address) }
}

/// An `NSAutoreleasePool` for one SMAppService call. The startup thread
/// has no pool of its own, and factory results are autoreleased.
struct Pool(*mut c_void);

impl Pool {
    fn new() -> Self {
        let cls = unsafe { class("NSAutoreleasePool") };
        let pool = unsafe { call_id(cls, "alloc") };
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
    let cls = unsafe { class("SMAppService") };
    if cls.is_null() {
        return std::ptr::null_mut();
    }
    let name = unsafe { string_utf8(PLIST_NAME) };
    unsafe { call_id_obj(cls, "daemonServiceWithPlistName:", name) }
}

pub fn sm_status() -> i32 {
    let _pool = Pool::new();
    let svc = service();
    if svc.is_null() {
        return STATUS_UNKNOWN;
    }
    unsafe { send_as::<SendInt>()(svc, selector("status")) as i32 }
}

fn call_with_error(sel: &str) -> Result<(), (String, i64)> {
    let _pool = Pool::new();
    let svc = service();
    if svc.is_null() {
        return Err((String::new(), -1));
    }
    let mut error: *mut c_void = std::ptr::null_mut();
    let ok = unsafe { send_as::<SendBoolErr>()(svc, selector(sel), &mut error) };
    if ok {
        return Ok(());
    }
    if error.is_null() {
        return Err((String::new(), -1));
    }
    let code = unsafe { send_as::<SendInt>()(error, selector("code")) as i64 };
    let domain_ptr = unsafe { call_id(error, "domain") };
    let domain = ns_string(domain_ptr);
    Err((domain, code))
}

fn ns_string(ptr: *mut c_void) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let cstr = unsafe { call_id(ptr, "UTF8String") } as *const c_char;
    if cstr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(cstr) }.to_string_lossy().into_owned()
}

/// Registers the bundled daemon; on failure returns the `NSError` domain
/// and code only (no localized text goes into the shared log).
pub fn register_helper() -> Result<i32, (String, i64)> {
    call_with_error("registerAndReturnError:").map(|()| sm_status())
}

pub fn unregister_helper() -> Result<i32, (String, i64)> {
    call_with_error("unregisterAndReturnError:").map(|()| sm_status())
}

/// One startup attempt. Runs on its own thread; the caller waits at most
/// three seconds so a registration or XPC hang cannot block the launch.
/// Returns true when the daemon is enabled and answered a ping.
pub fn startup() -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(startup_inner());
    });
    rx.recv_timeout(Duration::from_secs(3)).unwrap_or(false)
}

fn startup_inner() -> bool {
    if std::env::var_os("ARGUS_HELPER_UNREGISTER").is_some_and(|v| v == "1") {
        let before = sm_status();
        log::info!(
            "privileged helper: SMAppService status={} ({})",
            before,
            status_name(before)
        );
        match unregister_helper() {
            Ok(after) => log::info!(
                "privileged helper: unregistered; status={} ({})",
                after,
                status_name(after)
            ),
            Err((domain, code)) => {
                log::warn!("privileged helper unregister failed: domain={domain} code={code}")
            }
        }
        return false;
    }
    let mut status = sm_status();
    log::info!(
        "privileged helper: SMAppService status={} ({})",
        status,
        status_name(status)
    );
    // NotFound is included: measured on this macOS, a never-registered
    // daemon reports NotFound (3) before the first registration and
    // NotRegistered (0) after an unregister, and registering from the
    // bundle still succeeds from the NotFound state. Outside a bundle
    // the attempt fails codesigning and only logs the error code.
    if matches!(status, STATUS_NOT_REGISTERED | STATUS_NOT_FOUND) {
        match register_helper() {
            Ok(after) => {
                status = after;
                log::info!(
                    "privileged helper: registration attempted; status={} ({})",
                    status,
                    status_name(status)
                );
            }
            Err((domain, code)) => {
                log::warn!("privileged helper registration failed: domain={domain} code={code}");
                status = sm_status();
                log::info!(
                    "privileged helper: status after failed registration={} ({})",
                    status,
                    status_name(status)
                );
            }
        }
    }
    let ping = ping();
    CONNECTED.store(ping.is_some(), Ordering::Relaxed);
    if let Some(version) = ping {
        argus_core::collector::set_enrich_fn(enrich_hook);
        argus_core::actions::set_privilege_setpriority_hook(setpriority_hook);
        log::info!("privileged helper: connected; protocol version={version}");
    } else {
        log::info!("privileged helper: not connected");
    }
    status == STATUS_ENABLED && CONNECTED.load(Ordering::Relaxed)
}

/// The state the settings administrator card reads.
pub struct AdminSnapshot {
    pub sm_status: i32,
    pub connected: bool,
    pub process_root: bool,
}

pub fn admin_snapshot() -> AdminSnapshot {
    AdminSnapshot {
        sm_status: sm_status(),
        connected: connected(),
        process_root: unsafe { geteuid() } == 0,
    }
}

fn enrich_hook(pids: &[u32]) -> Vec<(u32, u64, u64, u64, u32)> {
    enrich(pids)
        .into_iter()
        .map(|r| (r.pid, r.user_ns, r.sys_ns, r.resident, r.threads))
        .collect()
}

fn setpriority_hook(pid: u32, nice: i64) -> bool {
    setpriority(pid, nice).is_ok()
}

// -- XPC client -----------------------------------------------------------
// Hand FFI like the helper's own client (crates/argus-privileged/src/xpc.rs).
// The host duplicates it instead of depending on that crate: the helper
// binary must stay minimal, and the host keeps its platform FFI together.

type XpcObject = *mut c_void;
type XpcConn = *mut c_void;

unsafe extern "C" {
    fn xpc_dictionary_create_empty() -> XpcObject;
    fn xpc_dictionary_set_string(dict: XpcObject, key: *const c_char, value: *const c_char);
    fn xpc_dictionary_set_uint64(dict: XpcObject, key: *const c_char, value: u64);
    fn xpc_dictionary_set_int64(dict: XpcObject, key: *const c_char, value: i64);
    fn xpc_dictionary_set_value(dict: XpcObject, key: *const c_char, value: XpcObject);
    fn xpc_dictionary_get_uint64(dict: XpcObject, key: *const c_char) -> u64;
    fn xpc_dictionary_get_int64(dict: XpcObject, key: *const c_char) -> i64;
    fn xpc_dictionary_get_array(dict: XpcObject, key: *const c_char) -> XpcObject;
    fn xpc_array_create_empty() -> XpcObject;
    fn xpc_array_append_value(array: XpcObject, value: XpcObject);
    fn xpc_array_get_count(array: XpcObject) -> usize;
    fn xpc_array_get_dictionary(array: XpcObject, index: usize) -> XpcObject;
    fn xpc_uint64_create(value: u64) -> XpcObject;
    fn xpc_get_type(object: XpcObject) -> *const c_void;
    fn xpc_release(object: XpcObject);
    fn xpc_connection_create_mach_service(
        name: *const c_char,
        targetq: *mut c_void,
        flags: u64,
    ) -> XpcConn;
    fn xpc_connection_set_event_handler(connection: XpcConn, handler: *const c_void);
    fn xpc_connection_activate(connection: XpcConn);
    fn xpc_connection_cancel(connection: XpcConn);
    fn xpc_connection_send_message_with_reply_sync(
        connection: XpcConn,
        message: XpcObject,
    ) -> XpcObject;
    static _xpc_type_dictionary: c_void;
    static _xpc_type_error: c_void;
    static _NSConcreteGlobalBlock: c_void;
}

fn key(text: &str) -> CString {
    CString::new(text).expect("static XPC key contains no NUL")
}

/// An owned XPC object: released on drop.
struct Owned(XpcObject);

impl Owned {
    fn dict() -> Self {
        Self(unsafe { xpc_dictionary_create_empty() })
    }
    fn set_str(&self, k: &str, v: &str) {
        let (k, v) = (key(k), key(v));
        unsafe { xpc_dictionary_set_string(self.0, k.as_ptr(), v.as_ptr()) };
    }
    fn set_u64(&self, k: &str, v: u64) {
        unsafe { xpc_dictionary_set_uint64(self.0, key(k).as_ptr(), v) };
    }
    fn set_i64(&self, k: &str, v: i64) {
        unsafe { xpc_dictionary_set_int64(self.0, key(k).as_ptr(), v) };
    }
    fn set_value(&self, k: &str, v: XpcObject) {
        unsafe { xpc_dictionary_set_value(self.0, key(k).as_ptr(), v) };
    }
    fn get_u64(&self, k: &str) -> u64 {
        unsafe { xpc_dictionary_get_uint64(self.0, key(k).as_ptr()) }
    }
    fn get_i64(&self, k: &str) -> i64 {
        unsafe { xpc_dictionary_get_int64(self.0, key(k).as_ptr()) }
    }
    fn array(&self, k: &str) -> XpcObject {
        unsafe { xpc_dictionary_get_array(self.0, key(k).as_ptr()) }
    }
}

impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { xpc_release(self.0) };
        }
    }
}

// The connection event handler is a C block; this hand-built global block
// is the same one the helper uses. A client using only synchronous sends
// still needs a handler set before activation on this macOS (without one,
// activation traps as an XPC API misuse), and ours ignores all events.
#[repr(C)]
struct BlockDescriptor {
    reserved: usize,
    size: usize,
}

#[repr(C)]
struct XpcBlock {
    isa: *const c_void,
    flags: u32,
    reserved: u32,
    invoke: unsafe extern "C" fn(*const XpcBlock, XpcObject),
    descriptor: *const BlockDescriptor,
}

static BLOCK_DESCRIPTOR: BlockDescriptor = BlockDescriptor {
    reserved: 0,
    size: std::mem::size_of::<XpcBlock>(),
};

static CLIENT_BLOCK: std::sync::OnceLock<usize> = std::sync::OnceLock::new();

unsafe extern "C" fn client_handler(_block: *const XpcBlock, _object: XpcObject) {}

fn client_handler_block() -> *const c_void {
    *CLIENT_BLOCK.get_or_init(|| {
        let boxed = Box::new(XpcBlock {
            // BLOCK_IS_GLOBAL (1 << 28): never copied or freed.
            isa: &raw const _NSConcreteGlobalBlock,
            flags: 1 << 28,
            reserved: 0,
            invoke: client_handler,
            descriptor: &raw const BLOCK_DESCRIPTOR,
        });
        Box::leak(boxed) as *const XpcBlock as usize
    }) as *const c_void
}

static CLIENT_CONN: Mutex<Option<usize>> = Mutex::new(None);
static CLIENT_CALL_LOCK: Mutex<()> = Mutex::new(());

fn connection() -> Option<XpcConn> {
    let mut slot = CLIENT_CONN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(addr) = *slot {
        return Some(addr as XpcConn);
    }
    let name = CString::new(SERVICE_NAME).ok()?;
    let conn =
        unsafe { xpc_connection_create_mach_service(name.as_ptr(), std::ptr::null_mut(), 0) };
    if conn.is_null() {
        return None;
    }
    unsafe {
        xpc_connection_set_event_handler(conn, client_handler_block());
        xpc_connection_activate(conn);
    }
    *slot = Some(conn as usize);
    Some(conn)
}

fn drop_connection(conn: XpcConn) {
    let mut slot = CLIENT_CONN.lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref() == Some(&(conn as usize)) {
        *slot = None;
        unsafe {
            xpc_connection_cancel(conn);
            xpc_release(conn);
        }
    }
}

/// One synchronous round trip. Serialized: the sampler thread (enrichment)
/// and the command path (setpriority) share one connection. A failed call
/// drops the cached connection so the next call reconnects; the helper
/// launches on demand per launchd job config, so this also covers a
/// helper restart.
fn call(request: &Owned) -> Option<Owned> {
    let _guard = CLIENT_CALL_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let conn = connection()?;
    let reply = unsafe { xpc_connection_send_message_with_reply_sync(conn, request.0) };
    let bad = reply.is_null()
        || unsafe { xpc_get_type(reply) } == &raw const _xpc_type_error
        || unsafe { xpc_get_type(reply) } != &raw const _xpc_type_dictionary;
    if bad {
        if !reply.is_null() {
            unsafe { xpc_release(reply) };
        }
        drop_connection(conn);
        CONNECTED.store(false, Ordering::Relaxed);
        return None;
    }
    CONNECTED.store(true, Ordering::Relaxed);
    Some(Owned(reply))
}

/// `Some(version)` when the helper answers a ping.
pub fn ping() -> Option<u64> {
    let request = Owned::dict();
    request.set_str("op", "ping");
    let reply = call(&request)?;
    (reply.get_u64("ok") == 1).then(|| reply.get_u64("version"))
}

struct EnrichRow {
    pid: u32,
    user_ns: u64,
    sys_ns: u64,
    resident: u64,
    threads: u32,
}

fn enrich(pids: &[u32]) -> Vec<EnrichRow> {
    if pids.is_empty() {
        return Vec::new();
    }
    let request = Owned::dict();
    request.set_str("op", "enrich");
    // Released by this wrapper on drop, after the dictionary retained it.
    let array = Owned(unsafe { xpc_array_create_empty() });
    for &pid in pids {
        let value = Owned(unsafe { xpc_uint64_create(u64::from(pid)) });
        unsafe { xpc_array_append_value(array.0, value.0) };
    }
    request.set_value("pids", array.0);
    let Some(reply) = call(&request) else {
        return Vec::new();
    };
    let rows = reply.array("rows");
    if rows.is_null() {
        return Vec::new();
    }
    let count = unsafe { xpc_array_get_count(rows) };
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let row = unsafe { xpc_array_get_dictionary(rows, i) };
        if row.is_null() {
            continue;
        }
        // Borrowed from the reply array: read through a forgetful wrapper
        // so the reply still owns the row.
        let row = Owned(row);
        let got = EnrichRow {
            pid: row.get_u64("pid") as u32,
            user_ns: row.get_u64("user_ns"),
            sys_ns: row.get_u64("sys_ns"),
            resident: row.get_u64("resident"),
            threads: row.get_u64("threads") as u32,
        };
        std::mem::forget(row);
        if got.pid > 0 {
            out.push(got);
        }
    }
    out
}

fn setpriority(pid: u32, nice: i64) -> Result<(), i64> {
    let request = Owned::dict();
    request.set_str("op", "setpriority");
    request.set_u64("pid", u64::from(pid));
    request.set_i64("nice", nice);
    let Some(reply) = call(&request) else {
        return Err(-1);
    };
    if reply.get_u64("ok") == 1 {
        Ok(())
    } else {
        Err(reply.get_i64("error"))
    }
}
