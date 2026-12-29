//! Per-file handles, GEM names, client caps/name and property blobs.

use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_gfx::drm::{
    BlobData, CLIENT_NAME_MAX, ClientCapability, ClipRect, DirtyFlags, DisplayMode, DrmError,
    DumbBuffer, FramebufferDesc, FramebufferDesc2, ObjectType,
};

use crate::drm::props::{CURSOR_PLANE_ID, PRIMARY_PLANE_ID, PROP_FB_ID};
use crate::fd::DmaBufObject;

use super::super::backend::{AtomicProp, PlaneInfo};
use super::super::dma_buf::DrmDmaBuf;
use super::DrmFile;

impl DrmFile {
    /// `SET_CLIENT_CAP`: universal planes, atomic and aspect ratio.
    pub fn set_client_cap(&self, capability: ClientCapability, value: u64) -> Result<(), DrmError> {
        if value > 1 {
            return Err(DrmError::InvalidArgument);
        }
        let mut client = self.client.lock();
        match capability {
            ClientCapability::UniversalPlanes => {
                client.universal_planes = value == 1;
                Ok(())
            }
            ClientCapability::Atomic => {
                client.atomic = value == 1;
                if client.atomic {
                    client.universal_planes = true;
                    client.aspect_ratio = true;
                }
                Ok(())
            }
            ClientCapability::AspectRatio => {
                client.aspect_ratio = value == 1;
                Ok(())
            }
            _ => Err(DrmError::InvalidArgument),
        }
    }

    /// `GET_CLIENT_CAP` (Kavrion extension): query a stored client capability.
    pub fn get_client_cap(&self, capability: ClientCapability) -> Result<u64, DrmError> {
        let client = self.client.lock();
        match capability {
            ClientCapability::UniversalPlanes => Ok(u64::from(client.universal_planes)),
            ClientCapability::Atomic => Ok(u64::from(client.atomic)),
            ClientCapability::AspectRatio => Ok(u64::from(client.aspect_ratio)),
            _ => Err(DrmError::InvalidArgument),
        }
    }

    /// `SET_CLIENT_NAME`: attach a printable ASCII name (at most 64 bytes).
    pub fn set_client_name(&self, name: &[u8]) -> Result<(), DrmError> {
        if name.len() > CLIENT_NAME_MAX {
            return Err(DrmError::InvalidArgument);
        }
        if name.iter().any(|byte| !(0x21..=0x7e).contains(byte)) {
            return Err(DrmError::InvalidArgument);
        }
        let mut client = self.client.lock();
        client.name = [0u8; CLIENT_NAME_MAX];
        client.name[..name.len()].copy_from_slice(name);
        client.name_len = name.len();
        Ok(())
    }

    /// Whether this file enabled `ClientCapability::Atomic`.
    pub fn atomic_enabled(&self) -> bool {
        self.client.lock().atomic
    }

    /// Stored client name bytes (test helper).
    #[cfg(any(test, feature = "test-support"))]
    pub fn client_name(&self) -> Vec<u8> {
        let client = self.client.lock();
        client.name[..client.name_len].to_vec()
    }

    /// `MODE_CREATE_DUMB`.
    pub fn create_dumb(&self, request: DumbBuffer) -> Result<DumbBuffer, DrmError> {
        let mut owned = self.owned.lock();
        let dumb = self.backend.create_dumb(request)?;
        owned.dumbs.insert(dumb.handle);
        Ok(dumb)
    }

    /// `MODE_MAP_DUMB`.
    pub fn map_dumb(&self, handle: u32) -> Result<u64, DrmError> {
        let owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.map_offset(handle)
    }

    /// `MODE_DESTROY_DUMB`.
    pub fn destroy_dumb(&self, handle: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.destroy_dumb(handle)?;
        owned.dumbs.remove(&handle);
        Ok(())
    }

    /// `GEM_CLOSE`: drop this file's handle reference.
    pub fn gem_close(&self, handle: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.gem_release(handle)?;
        owned.dumbs.remove(&handle);
        Ok(())
    }

    /// `GEM_FLINK`: publish this file's handle under a global name.
    pub fn gem_flink(&self, handle: u32) -> Result<u32, DrmError> {
        if !self.is_master() {
            return Err(DrmError::AccessDenied);
        }
        let owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        self.backend.gem_flink(handle)
    }

    /// `GEM_OPEN`: import a global name into this file.
    pub fn gem_open(&self, name: u32) -> Result<(u32, u64), DrmError> {
        let (handle, size) = self.backend.gem_open_lookup(name)?;
        let mut owned = self.owned.lock();
        if owned.dumbs.contains(&handle) {
            return Ok((handle, size));
        }
        let size = self.backend.gem_retain(handle)?;
        owned.dumbs.insert(handle);
        Ok((handle, size))
    }

    /// `MODE_ADDFB2`.
    pub fn add_fb2(&self, request: FramebufferDesc2) -> Result<u32, DrmError> {
        let mut owned = self.owned.lock();
        if request.fb_id != 0 || !owned.dumbs.contains(&request.handles[0]) {
            return Err(DrmError::InvalidArgument);
        }
        let fb = self.backend.add_fb2(request)?;
        owned.fbs.insert(fb);
        Ok(fb)
    }

    pub fn get_fb2(&self, fb_id: u32) -> Result<FramebufferDesc2, DrmError> {
        self.backend.get_fb2(fb_id)
    }

    /// `MODE_ADDFB` legacy path.
    pub fn add_fb(&self, request: FramebufferDesc) -> Result<u32, DrmError> {
        let mut owned = self.owned.lock();
        if request.fb_id != 0 || !owned.dumbs.contains(&request.handle) {
            return Err(DrmError::InvalidArgument);
        }
        let fb = self.backend.add_fb(request)?;
        owned.fbs.insert(fb);
        Ok(fb)
    }

    pub fn get_fb(&self, fb_id: u32) -> Result<FramebufferDesc, DrmError> {
        self.backend.get_fb(fb_id)
    }

    /// `MODE_RMFB`.
    pub fn remove_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.fbs.contains(&fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.remove_fb(fb_id)?;
        owned.fbs.remove(&fb_id);
        Ok(())
    }

    /// `MODE_CLOSEFB`: drop this file's framebuffer reference without
    /// disabling scanout. A framebuffer still in use is removed as soon as a
    /// later modeset operation stops referencing it.
    pub fn close_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.fbs.contains(&fb_id) {
            return Err(DrmError::NotFound);
        }
        match self.backend.remove_fb(fb_id) {
            Ok(()) => {
                owned.fbs.remove(&fb_id);
                Ok(())
            }
            Err(DrmError::Busy) => {
                owned.fbs.remove(&fb_id);
                owned.closing_fbs.insert(fb_id);
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Retry removal of framebuffers closed while still used by scanout.
    pub fn flush_closing_fbs(&self) {
        let mut owned = self.owned.lock();
        if owned.closing_fbs.is_empty() {
            return;
        }
        let pending = core::mem::take(&mut owned.closing_fbs);
        for fb_id in pending {
            match self.backend.remove_fb(fb_id) {
                Ok(()) => {}
                Err(DrmError::Busy) => {
                    owned.closing_fbs.insert(fb_id);
                }
                Err(_) => {}
            }
        }
    }

    /// Export a GEM handle as a dma-buf descriptor object.
    ///
    /// Takes one extra GEM reference; the returned object releases it when
    /// the descriptor is closed.
    pub fn export_dmabuf(&self, handle: u32) -> Result<Arc<dyn DmaBufObject>, DrmError> {
        let owned = self.owned.lock();
        if !owned.dumbs.contains(&handle) {
            return Err(DrmError::NotFound);
        }
        drop(owned);
        let size = self.backend.gem_retain(handle)?;
        let object = DrmDmaBuf::new(Arc::clone(&self.backend), self.backend_key(), handle, size);
        Ok(Arc::new(object))
    }

    /// `PRIME_FD_TO_HANDLE`: import a dma-buf descriptor into this file.
    pub fn import_dmabuf(&self, object: &dyn DmaBufObject) -> Result<(u32, u64), DrmError> {
        if object.backend_key() != self.backend_key() {
            return Err(DrmError::InvalidArgument);
        }
        let handle = object.handle();
        let mut owned = self.owned.lock();
        if owned.dumbs.contains(&handle) {
            return Ok((handle, object.size()));
        }
        let size = self.backend.gem_retain(handle)?;
        owned.dumbs.insert(handle);
        Ok((handle, size))
    }

    /// Live `(prop_id, value)` pairs of a mode object.
    pub fn object_properties(
        &self,
        obj_id: u32,
        obj_type: ObjectType,
    ) -> Result<Vec<(u32, u64)>, DrmError> {
        self.backend.object_properties(obj_id, obj_type)
    }

    /// Metadata for the single primary plane.
    pub fn plane_info(&self, plane_id: u32) -> Result<PlaneInfo, DrmError> {
        self.backend.plane_info(plane_id)
    }

    /// Create a raw property blob owned by this file.
    pub fn create_blob(&self, data: Vec<u8>) -> Result<u32, DrmError> {
        let id = self.backend.create_blob(data)?;
        self.owned.lock().blobs.insert(id);
        Ok(id)
    }

    /// Create a neutral mode property blob owned by this file.
    pub fn create_mode_blob(&self, mode: DisplayMode) -> Result<u32, DrmError> {
        let id = self.backend.create_mode_blob(mode)?;
        self.owned.lock().blobs.insert(id);
        Ok(id)
    }

    /// Destroy a property blob created by this file.
    pub fn destroy_blob(&self, blob_id: u32) -> Result<(), DrmError> {
        let mut owned = self.owned.lock();
        if !owned.blobs.contains(&blob_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.destroy_blob(blob_id)?;
        owned.blobs.remove(&blob_id);
        Ok(())
    }

    /// Copy blob data (blob ids are device-global while alive).
    pub fn get_blob(&self, blob_id: u32) -> Result<BlobData, DrmError> {
        self.backend.get_blob(blob_id)
    }

    fn check_owned_fb(&self, fb_id: u32) -> Result<(), DrmError> {
        if fb_id == 0 || self.owned.lock().fbs.contains(&fb_id) {
            Ok(())
        } else {
            Err(DrmError::NotFound)
        }
    }

    /// `MODE_OBJ_SETPROPERTY` / legacy `MODE_SETPROPERTY`.
    pub fn set_object_property(
        &self,
        obj_id: u32,
        obj_type: ObjectType,
        prop_id: u32,
        value: u64,
    ) -> Result<(), DrmError> {
        if obj_type == ObjectType::Plane
            && (obj_id == PRIMARY_PLANE_ID || obj_id == CURSOR_PLANE_ID)
            && prop_id == PROP_FB_ID
            && value != 0
        {
            let fb_id = u32::try_from(value).map_err(|_| DrmError::InvalidArgument)?;
            self.check_owned_fb(fb_id)?;
        }
        self.backend
            .set_object_property(obj_id, obj_type, prop_id, value)
    }

    /// Validate framebuffer ownership for every `FB_ID` atomic property.
    pub fn check_atomic_ownership(&self, props: &[AtomicProp]) -> Result<(), DrmError> {
        for prop in props {
            if prop.obj_type == ObjectType::Plane
                && (prop.obj_id == PRIMARY_PLANE_ID || prop.obj_id == CURSOR_PLANE_ID)
                && prop.prop_id == PROP_FB_ID
                && prop.value != 0
            {
                let fb_id = u32::try_from(prop.value).map_err(|_| DrmError::InvalidArgument)?;
                self.check_owned_fb(fb_id)?;
            }
        }
        Ok(())
    }

    /// `MODE_DIRTYFB`.
    pub fn dirty_fb(
        &self,
        fb_id: u32,
        flags: DirtyFlags,
        clips: &[ClipRect],
    ) -> Result<(), DrmError> {
        if !self.owned.lock().fbs.contains(&fb_id) {
            return Err(DrmError::NotFound);
        }
        self.backend.dirty_fb(fb_id, flags, clips)
    }
}
