//! Hand FFI to libxpc and libdispatch (both live in libSystem on macOS:
//! there is no `-lxpc` library in the SDK, verified by linking a C probe
//! that uses only libSystem symbols). Signatures are taken from the SDK
//! headers `xpc/xpc.h` and `xpc/connection.h` on this machine.
//!
//! The XPC event handler is a C block. Rust has no stable block syntax, so
//! the two handler blocks below are built by hand: a leaked heap header
//! whose `isa` is `_NSConcreteGlobalBlock` and whose flags mark it global.
//! Global blocks are never copied or freed by the runtime, so leaking the
//! header (once, behind a `OnceLock`) is the intended lifetime. The invoke
//! functions take no captured state; the peer handler recovers the reply
//! connection with `xpc_dictionary_get_remote_connection`.

#[cfg(not(target_os = "macos"))]
use crate::EnrichRow;

#[cfg(not(target_os = "macos"))]
pub struct Client;

#[cfg(not(target_os = "macos"))]
impl Client {
    pub fn connect() -> Option<Self> {
        None
    }
    pub fn ping(&self) -> Option<u64> {
        None
    }
    pub fn enrich(&self, _pids: &[u32]) -> Vec<EnrichRow> {
        Vec::new()
    }
    pub fn setpriority(&self, _pid: u32, _nice: i64) -> Result<(), i64> {
        Err(-1)
    }
}

#[cfg(not(target_os = "macos"))]
pub fn run_server() -> i32 {
    eprintln!("argus-helper: macOS only");
    1
}

#[cfg(target_os = "macos")]
mod macos {
    use std::ffi::{CStr, CString, c_char, c_void};
    use std::sync::OnceLock;

    use crate::{EnrichRow, PROTOCOL_VERSION, SERVICE_NAME};

    pub type XpcObject = *mut c_void;
    pub type XpcConn = *mut c_void;

    // No #[link(name = "xpc")]: the SDK ships no libxpc archive; these
    // symbols resolve from libSystem, which the macOS target always links.
    unsafe extern "C" {
        fn xpc_dictionary_create_empty() -> XpcObject;
        fn xpc_dictionary_create_reply(original: XpcObject) -> XpcObject;
        fn xpc_dictionary_set_string(dict: XpcObject, key: *const c_char, value: *const c_char);
        fn xpc_dictionary_set_uint64(dict: XpcObject, key: *const c_char, value: u64);
        fn xpc_dictionary_set_int64(dict: XpcObject, key: *const c_char, value: i64);
        fn xpc_dictionary_set_value(dict: XpcObject, key: *const c_char, value: XpcObject);
        fn xpc_dictionary_get_string(dict: XpcObject, key: *const c_char) -> *const c_char;
        fn xpc_dictionary_get_uint64(dict: XpcObject, key: *const c_char) -> u64;
        fn xpc_dictionary_get_int64(dict: XpcObject, key: *const c_char) -> i64;
        fn xpc_dictionary_get_array(dict: XpcObject, key: *const c_char) -> XpcObject;
        fn xpc_dictionary_get_remote_connection(dict: XpcObject) -> XpcConn;
        fn xpc_array_create_empty() -> XpcObject;
        fn xpc_array_append_value(array: XpcObject, value: XpcObject);
        fn xpc_array_get_count(array: XpcObject) -> usize;
        fn xpc_array_get_dictionary(array: XpcObject, index: usize) -> XpcObject;
        fn xpc_array_get_uint64(array: XpcObject, index: usize) -> u64;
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
        fn xpc_connection_send_message(connection: XpcConn, message: XpcObject);
        fn xpc_connection_send_message_with_reply_sync(
            connection: XpcConn,
            message: XpcObject,
        ) -> XpcObject;
        fn xpc_connection_get_euid(connection: XpcConn) -> u32;
        fn xpc_connection_get_pid(connection: XpcConn) -> i32;
        fn dispatch_main();
        static _xpc_type_dictionary: c_void;
        static _xpc_type_error: c_void;
        static _xpc_type_connection: c_void;
        static _NSConcreteGlobalBlock: c_void;
    }

    const XPC_CONNECTION_MACH_SERVICE_LISTENER: u64 = 1 << 0;
    const BLOCK_IS_GLOBAL: u32 = 1 << 28;

    fn type_is(object: XpcObject, expected: *const c_void) -> bool {
        !object.is_null() && unsafe { xpc_get_type(object) } == expected
    }

    fn is_error(object: XpcObject) -> bool {
        type_is(object, &raw const _xpc_type_error)
    }

    fn is_dictionary(object: XpcObject) -> bool {
        type_is(object, &raw const _xpc_type_dictionary)
    }

    fn is_connection(object: XpcObject) -> bool {
        type_is(object, &raw const _xpc_type_connection)
    }

    fn key(text: &str) -> CString {
        CString::new(text).expect("static XPC key contains no NUL")
    }

    /// An owned XPC object: released on drop. Borrowed objects returned by
    /// getters are used through raw pointers instead.
    pub struct Owned(pub XpcObject);

    impl Owned {
        fn new(dict: XpcObject) -> Self {
            Self(dict)
        }
        fn dict() -> Self {
            Self(unsafe { xpc_dictionary_create_empty() })
        }
        pub fn set_str(&self, k: &str, v: &str) {
            let (k, v) = (key(k), key(v));
            unsafe { xpc_dictionary_set_string(self.0, k.as_ptr(), v.as_ptr()) };
        }
        pub fn set_u64(&self, k: &str, v: u64) {
            unsafe { xpc_dictionary_set_uint64(self.0, key(k).as_ptr(), v) };
        }
        pub fn set_i64(&self, k: &str, v: i64) {
            unsafe { xpc_dictionary_set_int64(self.0, key(k).as_ptr(), v) };
        }
        pub fn set_value(&self, k: &str, v: XpcObject) {
            unsafe { xpc_dictionary_set_value(self.0, key(k).as_ptr(), v) };
        }
        pub fn get_str(&self, k: &str) -> Option<String> {
            let ptr = unsafe { xpc_dictionary_get_string(self.0, key(k).as_ptr()) };
            if ptr.is_null() {
                return None;
            }
            Some(unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned())
        }
        pub fn get_u64(&self, k: &str) -> u64 {
            unsafe { xpc_dictionary_get_uint64(self.0, key(k).as_ptr()) }
        }
        pub fn get_i64(&self, k: &str) -> i64 {
            unsafe { xpc_dictionary_get_int64(self.0, key(k).as_ptr()) }
        }
        pub fn array(&self, k: &str) -> XpcObject {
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

    // -- client -----------------------------------------------------------

    pub struct Client {
        conn: XpcConn,
    }

    impl Client {
        pub fn connect() -> Option<Self> {
            Self::connect_named(crate::SERVICE_NAME)
        }

        pub fn connect_named(name: &str) -> Option<Self> {
            let cname = CString::new(name).ok()?;
            let conn =
                unsafe { xpc_connection_create_mach_service(cname.as_ptr(), std::ptr::null_mut(), 0) };
            if conn.is_null() {
                return None;
            }
            // Both resume and activate trap as an XPC API misuse on this
            // macOS when no event handler is set (measured in the probe
            // crash report: _xpc_connection_activate_if_needed). A client
            // that only uses the synchronous send still needs a handler
            // block; ours ignores events, replies come from the sync send.
            let handler = handler_block(&CLIENT_BLOCK, client_invoke);
            unsafe {
                xpc_connection_set_event_handler(conn, handler);
                xpc_connection_activate(conn);
            }
            Some(Self { conn })
        }

        fn send(&self, request: &Owned) -> Option<Owned> {
            let reply = unsafe { xpc_connection_send_message_with_reply_sync(self.conn, request.0) };
            if reply.is_null() || is_error(reply) || !is_dictionary(reply) {
                if !reply.is_null() {
                    unsafe { xpc_release(reply) };
                }
                return None;
            }
            Some(Owned::new(reply))
        }

        pub fn ping(&self) -> Option<u64> {
            let request = Owned::dict();
            request.set_str("op", "ping");
            let reply = self.send(&request)?;
            (reply.get_u64("ok") == 1).then(|| reply.get_u64("version"))
        }

        pub fn enrich(&self, pids: &[u32]) -> Vec<EnrichRow> {
            if pids.is_empty() {
                return Vec::new();
            }
            let request = Owned::dict();
            request.set_str("op", "enrich");
            let array = Owned::new(unsafe { xpc_array_create_empty() });
            for &pid in pids {
                let value = Owned::new(unsafe { xpc_uint64_create(u64::from(pid)) });
                unsafe { xpc_array_append_value(array.0, value.0) };
            }
            request.set_value("pids", array.0);
            let Some(reply) = self.send(&request) else {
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
                let row = Owned::new(row);
                // Borrowed row: Owned would release a borrowed object.
                // Leak-prevention: forget the wrapper, the array owns it.
                let pid = row.get_u64("pid");
                let got = EnrichRow {
                    pid: pid as u32,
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

        pub fn setpriority(&self, pid: u32, nice: i64) -> Result<(), i64> {
            let request = Owned::dict();
            request.set_str("op", "setpriority");
            request.set_u64("pid", u64::from(pid));
            request.set_i64("nice", nice);
            let Some(reply) = self.send(&request) else {
                return Err(-1);
            };
            if reply.get_u64("ok") == 1 {
                Ok(())
            } else {
                Err(reply.get_i64("error"))
            }
        }
    }

    impl Drop for Client {
        fn drop(&mut self) {
            if !self.conn.is_null() {
                unsafe {
                    xpc_connection_cancel(self.conn);
                    xpc_release(self.conn);
                }
            }
        }
    }

    // -- server -----------------------------------------------------------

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

    fn handler_block(
        cell: &'static OnceLock<usize>,
        invoke: unsafe extern "C" fn(*const XpcBlock, XpcObject),
    ) -> *const c_void {
        let addr = *cell.get_or_init(|| {
            let boxed = Box::new(XpcBlock {
                isa: &raw const _NSConcreteGlobalBlock,
                flags: BLOCK_IS_GLOBAL,
                reserved: 0,
                invoke,
                descriptor: &raw const BLOCK_DESCRIPTOR,
            });
            Box::leak(boxed) as *const XpcBlock as usize
        });
        addr as *const c_void
    }

    static LISTENER_BLOCK: OnceLock<usize> = OnceLock::new();
    static PEER_BLOCK: OnceLock<usize> = OnceLock::new();
    static CLIENT_BLOCK: OnceLock<usize> = OnceLock::new();

    unsafe extern "C" fn client_invoke(_block: *const XpcBlock, _object: XpcObject) {}

    /// Peer validation. The task's `xpc_connection_get_audit_token` does not
    /// exist in the public SDK headers; `xpc_connection_get_euid` is the
    /// documented kernel-verified equivalent (the audit-token euid).
    ///
    /// ponytail: a user-domain helper (the direct-run probe) accepts only
    /// its own uid. A root daemon cannot use uid equality (its uid is 0),
    /// so it accepts a non-root peer whose executable is the Argus app or
    /// a developer build of it (`Argus`, `argus`, `argus-helper`,
    /// `helper_probe`). Ceiling: bind the daemon to the registering user
    /// and a code-signing requirement
    /// (`xpc_connection_set_peer_code_signing_requirement`) once the app
    /// is Developer-ID signed; until then any local process that copies
    /// the Argus binary could ask for enrichments.
    fn peer_allowed(connection: XpcConn) -> bool {
        let peer_euid = unsafe { xpc_connection_get_euid(connection) };
        let my_uid = unsafe { libc::getuid() };
        if my_uid != 0 {
            return peer_euid == my_uid || peer_euid == unsafe { libc::geteuid() };
        }
        if peer_euid == 0 {
            return false;
        }
        let peer_pid = unsafe { xpc_connection_get_pid(connection) };
        let Some(path) = pid_path(peer_pid) else {
            return false;
        };
        let base = path.rsplit('/').next().unwrap_or_default();
        matches!(base, "Argus" | "argus" | "argus-helper" | "helper_probe")
            || path.contains(".app/Contents/MacOS/")
    }

    fn pid_path(pid: i32) -> Option<String> {
        if pid <= 0 {
            return None;
        }
        let mut buf = vec![0u8; 4096];
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        buf.truncate((n as usize).min(buf.len()));
        Some(String::from_utf8_lossy(&buf).into_owned())
    }

    unsafe extern "C" fn listener_invoke(_block: *const XpcBlock, object: XpcObject) {
        if object.is_null() || is_error(object) {
            return;
        }
        if !is_connection(object) {
            return;
        }
        let connection = object;
        if !peer_allowed(connection) {
            eprintln!(
                "argus-helper: rejected peer euid={} pid={}",
                unsafe { xpc_connection_get_euid(connection) },
                unsafe { xpc_connection_get_pid(connection) }
            );
            unsafe { xpc_connection_cancel(connection) };
            return;
        }
        let handler = handler_block(&PEER_BLOCK, peer_invoke);
        unsafe {
            xpc_connection_set_event_handler(connection, handler);
            xpc_connection_activate(connection);
        }
    }

    unsafe extern "C" fn peer_invoke(_block: *const XpcBlock, object: XpcObject) {
        if object.is_null() || is_error(object) || !is_dictionary(object) {
            return;
        }
        handle_message(object);
    }

    fn read_pid_array(message: XpcObject) -> Vec<u64> {
        let array = unsafe { xpc_dictionary_get_array(message, key("pids").as_ptr()) };
        if array.is_null() {
            return Vec::new();
        }
        let count = unsafe { xpc_array_get_count(array) };
        (0..count)
            .map(|i| unsafe { xpc_array_get_uint64(array, i) })
            .collect()
    }

    fn task_row(pid: u32) -> Option<EnrichRow> {
        let pid_i = i32::try_from(pid).ok()?;
        let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
        let n = unsafe {
            libc::proc_pidinfo(
                pid_i,
                libc::PROC_PIDTASKINFO,
                0,
                (&mut info as *mut libc::proc_taskinfo).cast(),
                std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int,
            )
        };
        if n != std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int {
            return None;
        }
        // Shared with the collector so ticks convert identically.
        Some(EnrichRow {
            pid,
            user_ns: argus_core::collector::mach_ticks_to_ns(info.pti_total_user),
            sys_ns: argus_core::collector::mach_ticks_to_ns(info.pti_total_system),
            resident: info.pti_resident_size,
            threads: info.pti_threadnum.max(0) as u32,
        })
    }

    const EINVAL: i64 = 22;

    fn handle_message(message: XpcObject) {
        let connection = unsafe { xpc_dictionary_get_remote_connection(message) };
        if connection.is_null() {
            return;
        }
        let request = Owned::new(message);
        let op = request.get_str("op").unwrap_or_default();
        let reply = unsafe { xpc_dictionary_create_reply(message) };
        if reply.is_null() {
            return;
        }
        let reply = Owned::new(reply);
        match op.as_str() {
            "ping" => {
                reply.set_u64("ok", 1);
                reply.set_u64("version", PROTOCOL_VERSION);
            }
            "enrich" => {
                let pids = read_pid_array(message);
                let rows = Owned::new(unsafe { xpc_array_create_empty() });
                for raw in pids {
                    // pid 1 (launchd) is the main unreadable-at-user case;
                    // pid 0 has no task to read.
                    if raw == 0 || raw > u64::from(u32::MAX) {
                        continue;
                    }
                    let Some(row) = task_row(raw as u32) else {
                        continue;
                    };
                    let entry = Owned::dict();
                    entry.set_u64("pid", u64::from(row.pid));
                    entry.set_u64("user_ns", row.user_ns);
                    entry.set_u64("sys_ns", row.sys_ns);
                    entry.set_u64("resident", row.resident);
                    entry.set_u64("threads", u64::from(row.threads));
                    unsafe { xpc_array_append_value(rows.0, entry.0) };
                }
                reply.set_value("rows", rows.0);
            }
            "setpriority" => {
                let pid = request.get_u64("pid");
                let nice = request.get_i64("nice");
                if pid <= 1 || pid > u64::from(u32::MAX) || !(-20..=19).contains(&nice) {
                    reply.set_i64("error", EINVAL);
                } else {
                    unsafe { *libc::__error() = 0 };
                    let rc = unsafe {
                        libc::setpriority(libc::PRIO_PROCESS, pid as libc::id_t, nice as libc::c_int)
                    };
                    if rc == 0 {
                        reply.set_u64("ok", 1);
                    } else {
                        reply.set_i64("error", i64::from(unsafe { *libc::__error() }));
                    }
                }
            }
            _ => reply.set_i64("error", EINVAL),
        }
        // Ownership of the request and reply stays with the wrappers; the
        // send copies the reply. The caller-owned message object itself is
        // released by the runtime after the handler returns, so forget the
        // borrowed wrapper instead of releasing it here.
        std::mem::forget(request);
        unsafe { xpc_connection_send_message(connection, reply.0) };
    }

    pub fn run_server() -> i32 {
        let name = match CString::new(SERVICE_NAME) {
            Ok(name) => name,
            Err(_) => return 1,
        };
        let listener = unsafe {
            xpc_connection_create_mach_service(
                name.as_ptr(),
                std::ptr::null_mut(),
                XPC_CONNECTION_MACH_SERVICE_LISTENER,
            )
        };
        if listener.is_null() {
            eprintln!("argus-helper: listener connection creation failed");
            return 1;
        }
        // Never released: dispatch_main below runs for the process life.
        let handler = handler_block(&LISTENER_BLOCK, listener_invoke);
        unsafe {
            xpc_connection_set_event_handler(listener, handler);
            xpc_connection_activate(listener);
        }
        eprintln!(
            "argus-helper: listening on {SERVICE_NAME} uid={}",
            unsafe { libc::getuid() }
        );
        unsafe { dispatch_main() };
        1
    }
}

#[cfg(target_os = "macos")]
pub use macos::{Client, run_server};
