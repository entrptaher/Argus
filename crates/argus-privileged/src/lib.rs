//! Phase A macOS privileged helper: a Mach-service daemon that enriches
//! process counters the caller's own uid may not read, and sets process
//! nice values including negative ones.
//!
//! The binary (`argus-helper`) links only `argus-core` (for the shared
//! Mach-tick conversion) plus libc/libSystem. It must never execute a
//! command or path named by a request: the only operations are `ping`,
//! `enrich` and `setpriority`, each with validated numeric arguments.
//!
//! Wire protocol (XPC dictionaries):
//! - `{"op":"ping"}` -> `{"ok":1,"version":1}`
//! - `{"op":"enrich","pids":[u64...]}` ->
//!   `{"rows":[{"pid":u64,"user_ns":u64,"sys_ns":u64,"resident":u64,"threads":u64}...]}`
//!   Times are nanoseconds, converted from Mach ticks here so the field
//!   names stay honest. Unreadable pids are skipped silently.
//! - `{"op":"setpriority","pid":u64,"nice":i64}` -> `{"ok":1}` or
//!   `{"error":errno}`. Validation: `pid > 1`, `nice` in -20..=19.

pub mod smapp;
pub mod xpc;

pub const SERVICE_NAME: &str = "dev.argus.taskmanager.helper";
pub const PROTOCOL_VERSION: u64 = 1;

/// One enriched process row, as carried by the `enrich` reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrichRow {
    pub pid: u32,
    pub user_ns: u64,
    pub sys_ns: u64,
    pub resident: u64,
    pub threads: u32,
}
