# Argus patches

The should-close decision runs after event dispatch instead of inside it.
On X11, the `WM_DELETE_WINDOW` handler in `src/linux/x11/client.rs` used to
call the registered `should_close` callback inline and destroy the window
when it returned true. That callback reaches the app through gpui-pre's
`Window::on_window_should_close`, which runs it via
`AsyncApp::update_window`; its `try_borrow_mut` fails while X11 event
dispatch still holds the app borrow, the bridge falls back to `true`, and
the callback body never runs. A veto therefore never took effect: on
KDE/KWin the window was destroyed and the app kept running without one
(Argus close-to-tray registers exactly such a veto). The handler now calls
`X11WindowStatePtr::request_close` (`src/linux/x11/window/argus_close.rs`),
which queues the decision on the window's foreground executor — the same
posting that carries `close()` out of `X11Window::drop`. The main loop runs
it as an idle runnable after the current dispatch batch, with no app borrow
held. An allow destroys the window as before; a refusal does nothing, so the
callback itself can hide or minimize the window and keep it alive. The
Wayland backend does the same: the `xdg_toplevel::Event::Close` arm in
`src/linux/wayland/window.rs` reports no close and calls
`WaylandWindowStatePtr::request_close`
(`src/linux/wayland/window/argus_close.rs`, which also adds the
`should_close` helper the arm used to inline). Remove these patches when an
upstream version evaluates the should-close decision after dispatch, or
when the gpui-pre bridge retries a borrowed update instead of falling back
to allowing the close.

Source: crates.io `gpui-pre-linux` 0.3.15, based on Zed revision
`a36d4850f3c087bfef8a3552e2e15d72d97efdf4`. The upstream Apache-2.0 license
and package metadata are retained.

The package-local lockfile and the unnormalized manifest are omitted;
dependency resolution uses the workspace lockfile. Code added locally lives
in files of its own (`argus_close.rs` under each backend's `window/`),
declared as a child module of the upstream `window.rs`, which keeps only
the call into it.
