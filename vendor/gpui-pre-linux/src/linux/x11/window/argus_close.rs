//! Argus patch: run the should-close decision after X11 event dispatch.
//!
//! The `WM_DELETE_WINDOW` handler used to call the `should_close`
//! callback inline. That callback reaches the app through
//! `AsyncApp::update_window`, whose `try_borrow_mut` fails while event
//! dispatch still holds the app borrow, so the bridge in gpui-pre
//! (`Window::on_window_should_close`) fell back to `true` and the
//! window was destroyed without the app ever seeing the request. A
//! veto (for example Argus's close-to-tray) therefore never ran.
//!
//! Queue the decision on the foreground executor instead: the main
//! loop runs it as an idle runnable after the current dispatch batch,
//! with no app borrow held. The same posting already carries
//! `close()` out of `X11Window::drop`. If the callback then allows
//! the close, destroy as before; if it refuses, do nothing and leave
//! the window alive for the callback itself to hide or minimize.
//! Remove this patch when upstream defers the decision the same way.

use super::X11WindowStatePtr;

impl X11WindowStatePtr {
    /// Queue the should-close decision for after the current event
    /// dispatch, then close only if the callback allows it.
    pub fn request_close(&self) {
        let executor = self.state.borrow().executor.clone();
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
