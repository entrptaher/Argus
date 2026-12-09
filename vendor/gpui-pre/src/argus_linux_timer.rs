//! Linux timer for `PlatformScheduler::timer` (see `platform_scheduler.rs`).
//!
//! The upstream timer builds an `async_task` runnable and sends it
//! through the Linux dispatcher's `dispatch_after` (calloop channel +
//! calloop timer source). In this build that runnable crashes the
//! Timer thread on its first expiry: `RawTask::run` polls the timer
//! future, then wakes the task's awaiter through a waker whose vtable
//! pointer is null (`call *0`, observed under gdb on a clean build;
//! macOS/Windows dispatch paths are unaffected and keep the upstream
//! timer).
//!
//! ponytail: one sleeping thread per timer on Linux. Argus timers are
//! a handful of sequential waits (chart clock, hover, debounce), so a
//! thread each is acceptable for now. Upgrade: fix or update the
//! upstream `dispatch_after` runnable transit and delete this module
//! and its call site.

use std::time::Duration;

use futures::channel::oneshot;
use scheduler::Timer;

/// A timer that completes after `duration` on its own thread.
pub(crate) fn timer(duration: Duration) -> Timer {
    let (tx, rx) = oneshot::channel();
    std::thread::Builder::new()
        .name("argus-linux-timer".into())
        .spawn(move || {
            std::thread::sleep(duration);
            let _ = tx.send(());
        })
        .expect("spawn linux timer thread");
    Timer::new(rx)
}
