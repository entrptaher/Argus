# Privileged helper (Phase A)

`argus-helper` is a root LaunchDaemon that the app registers with
`SMAppService` (`daemonServiceWithPlistName:
"dev.argus.taskmanager.helper.plist"`). It serves one Mach service,
`dev.argus.taskmanager.helper`, over XPC:

- `ping` — liveness and protocol version.
- `enrich` — `proc_taskinfo` counters (CPU user/system time,
  resident size, thread count) for pids the app's uid may not read.
- `setpriority` — `setpriority(2)` for any nice value in -20..19,
  including negative values a standard user cannot set.

## Signing reality

`SMAppService` daemons must be registered from a properly signed app
and, for distribution, the app must be notarized; an ad-hoc signed
local build may be rejected (`SMErrorInvalidSignature`) or left in
`RequiresApproval`, where an administrator must approve the daemon in
System Settings → General → Login Items & Extensions before it runs.
The app logs the actual outcome at launch (`SMAppService status=…`
in the diagnostics log): `Enabled`, `RequiresApproval`, `NotFound`,
or a registration error domain/code. Nothing here silently elevates:
if registration or the ping fails, the app simply runs without the
helper and the affected fields stay unknown.

## Manual fallback (documented only, no installer script)

To test the daemon without `SMAppService`, copy the helper and its
plist into the system locations and bootstrap it yourself:

```sh
sudo install -m 0755 path/to/argus-helper /Library/PrivilegedHelperTools/argus-helper
sudo install -m 0644 scripts/macos/dev.argus.taskmanager.helper.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.argus.taskmanager.helper.plist
```

The bundled plist uses `BundleProgram`, which only launchd resolves
inside an app bundle; for the manual layout, replace it with
`Program` pointing at `/Library/PrivilegedHelperTools/argus-helper`.
Unload with `sudo launchctl bootout system
dev.argus.taskmanager.helper` and remove the two files.

## Local XPC probe (no root, no signing)

A Mach service is only advertised when launchd starts the job, so run
the helper in the per-user domain instead of directly:

```sh
export PATH="$HOME/.forge/bin:$PATH"
forge build -p argus-privileged --examples
# write a plist like the bundled one (Label + ProgramArguments +
# MachServices + RunAtLoad true), then:
launchctl bootstrap "gui/$(id -u)" /path/to/helper-probe.plist
./target/debug/examples/helper_probe
launchctl bootout "gui/$(id -u)/dev.argus.taskmanager.helper"
```

In this mode the helper runs as the current user, so `enrich` can only
read pids that user may read (its own); pid 1 is skipped. The probe
prints the rows it got.

## Cleanup of a test registration

Launching the bundled app with `ARGUS_HELPER_UNREGISTER=1` calls
`unregisterAndReturnError:` once and logs the resulting status. Use it
after a bundled test run that registered the daemon.
