//! Host-test accessors for the memory backend.
//!
//! These methods expose the internal counters without changing production
//! visibility. They are compiled only for `cfg(test)`.

use kernel_gfx::drm::ScanoutInfo;

use super::DrmBackend;

impl DrmBackend {
    pub fn dumb_count(&self) -> usize {
        self.state.lock().dumbs.len()
    }

    pub fn fb_count(&self) -> usize {
        self.state.lock().fbs.len()
    }

    pub fn mapping_pages(&self, handle: u32) -> Option<u64> {
        self.state
            .lock()
            .dumbs
            .get(&handle)
            .map(|entry| entry.mapping_pages)
    }

    pub fn total_bytes(&self) -> u64 {
        self.state.lock().total_bytes
    }

    pub fn scanout(&self) -> ScanoutInfo {
        self.state.lock().scanout
    }

    pub fn page_flip_fence(&self) -> u64 {
        self.state.lock().page_flip_fence
    }
}
