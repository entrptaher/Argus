//! Argus patch: run the should-close decision after Wayland event
//! dispatch. See `x11/window/argus_close.rs` for the reason: the
//! inline callback cannot borrow the app during dispatch, so the
//! gpui-pre bridge falls back to allowing the close and a veto
//! (Argus's close-to-tray) never runs. Queue the decision on the
//! foreground executor, which the main loop runs after the current
//! dispatch batch with no app borrow held — the same posting that
//! carries `close()` out of the Wayland window drop. Remove this
//! patch when upstream defers the decision the same way.

use super::WaylandWindowStatePtr;

impl WaylandWindowStatePtr {
    /// The registered should-close callback, or `true` when none is.
    pub fn should_close(&self) -> bool {
        let mut cb = self.callbacks.borrow_mut();
        if let Some(mut should_close) = cb.should_close.take() {
            let result = (should_close)();
            cb.should_close = Some(should_close);
            result
        } else {
            true
        }
    }

    /// Queue the should-close decision for after the current event
    /// dispatch, then close only if the callback allows it.
    pub fn request_close(&self) {
        let executor = self.state.borrow().globals.executor.clone();
        let ptr = self.clone();
        executor
            .spawn(async move {
                if ptr.should_close() {
                    ptr.close();
                }
            })
            .detach();
    }
}
