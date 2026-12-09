//! Memory pressure helpers without the Windows heap API.
//!
//! The Windows host compacts its heap and reports the system's available
//! memory through `GlobalMemoryStatusEx`. Here there is nothing to compact;
//! the cache keeps its own budget and reports a constant headroom.
//!
//! ponytail: `available_memory` is a fixed budget, not the system's free
//! memory, and `reduced` never reduces. The upgrade path is to read
//! `host_statistics64`/`os_proc_available_memory` and shrink the cache under
//! pressure.

pub(crate) fn available_memory() -> usize {
    4 * 1024 * 1024 * 1024
}

pub(crate) fn decommit_unused_heaps() {}

pub(crate) fn release_process_memory() {}

pub(crate) fn reduced(_headroom: usize, was_reduced: bool) -> bool {
    was_reduced
}
