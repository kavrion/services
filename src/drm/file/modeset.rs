//! Per-file KMS modeset, page flip, vblank and atomic operations.

use alloc::vec::Vec;

use kernel_gfx::drm::{
    DrmError, DrmEvent, MOCK_CRTC_ID, PageFlip, PageFlipFlags, PlaneRequest, SequenceRequest,
    SetCrtcRequest, VblankReply, VblankRequest,
};

use super::super::backend::AtomicProp;
use super::super::events::{
    crtc_sequence_event, flip_complete_event, monotonic_timestamp_u32, vblank_event,
};
use super::DrmFile;

impl DrmFile {
    fn push_event(&self, event: DrmEvent) {
        let _ = self.events.lock().push(event);
        crate::process::wake_poll_waiters();
    }

    fn now_timestamp() -> (u32, u32) {
        monotonic_timestamp_u32(kernel_core::arch::monotonic_nanos())
    }

    /// Signal completion of the flip just applied by the backend.
    fn complete_flip(&self, user_data: u64, crtc_id: u32) {
        let sequence = self.backend.vblank_sequence();
        let (tv_sec, tv_usec) = Self::now_timestamp();
        self.push_event(flip_complete_event(
            user_data, tv_sec, tv_usec, sequence, crtc_id,
        ));
    }

    /// Program a CRTC.
    pub fn set_crtc(&self, request: &SetCrtcRequest<'_>) -> Result<(), DrmError> {
        if request.fb_id != 0 && !self.owned.lock().fbs.contains(&request.fb_id) {
            return Err(DrmError::NotFound);
        }
        let result = self.backend.set_crtc(request);
        if result.is_ok() {
            self.flush_closing_fbs();
        }
        result
    }

    /// Page flip; the `EVENT` flag queues a synchronous flip-complete event
    /// for `read()` and read readiness on `poll()`.
    pub fn page_flip(&self, flip: PageFlip) -> Result<(), DrmError> {
        if !self.owned.lock().fbs.contains(&flip.fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.page_flip(flip)?;
        self.flush_closing_fbs();
        if flip.flags.contains(PageFlipFlags::EVENT) {
            self.complete_flip(flip.user_data, flip.crtc_id);
        }
        Ok(())
    }

    /// Vblank wait; `event` queues a vblank event instead of blocking.
    pub fn wait_vblank(&self, request: VblankRequest) -> Result<VblankReply, DrmError> {
        let backend_request = VblankRequest {
            event: false,
            ..request
        };
        let reply = self.backend.wait_vblank(backend_request)?;
        if request.event {
            let (tv_sec, tv_usec) = Self::now_timestamp();
            self.push_event(vblank_event(
                request.signal,
                tv_sec,
                tv_usec,
                reply.sequence,
                MOCK_CRTC_ID,
            ));
        }
        Ok(reply)
    }

    /// Primary/cursor plane update.
    pub fn set_plane(&self, request: &PlaneRequest) -> Result<(), DrmError> {
        if request.fb_id != 0 && !self.owned.lock().fbs.contains(&request.fb_id) {
            return Err(DrmError::NotFound);
        }
        if request.fb_id == 0 && request.crtc_id != 0 {
            return Err(DrmError::InvalidArgument);
        }
        let result = self.backend.set_plane(request);
        if result.is_ok() {
            self.flush_closing_fbs();
        }
        result
    }

    /// Atomic commit: validate ownership, run the backend commit and queue a
    /// flip-complete event when requested.
    pub fn atomic_commit(
        &self,
        props: &[AtomicProp],
        test_only: bool,
        page_flip_event: bool,
        user_data: u64,
    ) -> Result<(), DrmError> {
        self.check_atomic_ownership(props)?;
        let result = self.backend.atomic_commit(props, test_only)?;
        if !test_only {
            self.flush_closing_fbs();
        }
        if !test_only && page_flip_event {
            self.complete_flip(user_data, MOCK_CRTC_ID);
        }
        let _ = result;
        Ok(())
    }

    /// `(active, vblank sequence, monotonic ns)` for one CRTC.
    pub fn crtc_sequence(&self, crtc_id: u32) -> Result<(u32, u64, i64), DrmError> {
        let crtc = self.backend.get_crtc(crtc_id)?;
        let sequence = u64::from(self.backend.vblank_sequence());
        let nanos = kernel_core::arch::monotonic_nanos();
        let nanos = i64::try_from(nanos).unwrap_or(i64::MAX);
        Ok((u32::from(crtc.is_enabled()), sequence, nanos))
    }

    /// Legacy CRTC gamma ramp.
    pub fn gamma_ramp(&self, crtc_id: u32) -> Result<Vec<u16>, DrmError> {
        let _ = self.backend.get_crtc(crtc_id)?;
        Ok(self.backend.gamma_ramp())
    }

    /// Legacy CRTC gamma ramp programming.
    pub fn set_gamma_ramp(&self, crtc_id: u32, ramp: Vec<u16>) -> Result<(), DrmError> {
        let _ = self.backend.get_crtc(crtc_id)?;
        self.backend.set_gamma_ramp(ramp)
    }

    /// Queue a CRTC sequence completion event.
    pub fn queue_sequence(&self, request: &SequenceRequest) -> Result<(), DrmError> {
        let _crtc = self.backend.get_crtc(request.crtc_id)?;
        let current = u64::from(self.backend.vblank_sequence());
        let target = if request.relative {
            current.saturating_add(request.sequence)
        } else {
            request.sequence
        };
        let sequence = target.max(current);
        let nanos = kernel_core::arch::monotonic_nanos();
        let time_ns = i64::try_from(nanos).unwrap_or(i64::MAX);
        self.push_event(crtc_sequence_event(request.user_data, time_ns, sequence));
        Ok(())
    }
}
