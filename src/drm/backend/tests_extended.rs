//! Extended backend tests: master, properties, blobs, atomic and GEM sharing.

use super::*;
use alloc::sync::Arc;
use kernel_gfx::drm::*;

fn backend() -> Arc<DrmBackend> {
    Arc::new(DrmBackend::new())
}

#[test]
fn caps_report_only_supported_features() {
    let device = backend();
    assert_eq!(
        device.get_cap(Capability::DumbBuffer),
        Ok(CapValue::Bool(true))
    );
    assert_eq!(
        device.get_cap(Capability::TimestampMonotonic),
        Ok(CapValue::Bool(true))
    );
    assert_eq!(
        device.get_cap(Capability::CrtcInVblankEvent),
        Ok(CapValue::Bool(true))
    );
    assert_eq!(
        device.get_cap(Capability::Prime),
        Ok(CapValue::Prime {
            import: true,
            export: true,
        })
    );
    assert_eq!(
        device.get_cap(Capability::AsyncPageFlip),
        Ok(CapValue::Bool(false))
    );
    assert_eq!(
        device.get_cap(Capability::Syncobj),
        Ok(CapValue::Bool(true))
    );
    assert_eq!(
        device.get_cap(Capability::SyncobjTimeline),
        Ok(CapValue::Bool(true))
    );
    assert_eq!(
        device.get_cap(Capability::AddFb2Modifiers),
        Ok(CapValue::Bool(true))
    );
    assert_eq!(
        device.get_cap(Capability::CursorWidth),
        Ok(CapValue::Count(64))
    );
    assert_eq!(
        device.get_cap(Capability::CursorHeight),
        Ok(CapValue::Count(64))
    );
}

#[test]
fn master_is_exclusive_and_releasable() {
    let device = backend();
    assert!(!device.is_master(1));
    assert_eq!(device.acquire_master(1), Ok(()));
    assert!(device.is_master(1));
    assert_eq!(device.acquire_master(1), Ok(()));
    assert_eq!(device.acquire_master(2), Err(DrmError::AccessDenied));
    assert!(!device.is_master(2));
    assert_eq!(device.release_master(2), Err(DrmError::AccessDenied));
    assert_eq!(device.release_master(1), Ok(()));
    assert_eq!(device.acquire_master(2), Ok(()));
    assert!(device.is_master(2));
}

#[test]
fn connector_properties_and_plane_metadata_are_coherent() {
    let device = backend();
    let props = device
        .object_properties(MOCK_CONNECTOR_ID, ObjectType::Connector)
        .unwrap();
    assert_eq!(props.len(), 3);
    assert_eq!(props[0], (crate::drm::props::PROP_DPMS, 0));
    assert_eq!(props[1], (crate::drm::props::PROP_CRTC_ID, 0));
    assert_eq!(props[2].0, crate::drm::props::PROP_EDID);
    assert!(props[2].1 != 0);
    let edid = match device.get_blob(props[2].1 as u32).unwrap() {
        kernel_gfx::drm::BlobData::Raw(bytes) => bytes,
        other => panic!("unexpected EDID blob: {other:?}"),
    };
    assert_eq!(edid.len(), 128);
    assert_eq!(
        &edid[..8],
        &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
    );

    let crtc_props = device
        .object_properties(MOCK_CRTC_ID, ObjectType::Crtc)
        .unwrap();
    assert_eq!(crtc_props.len(), 6);
    assert_eq!(crtc_props[0], (crate::drm::props::PROP_ACTIVE, 0));
    assert_eq!(crtc_props[1], (crate::drm::props::PROP_MODE_ID, 0));
    assert_eq!(crtc_props[2], (crate::drm::props::PROP_GAMMA_LUT_SIZE, 0));
    assert_eq!(crtc_props[3], (crate::drm::props::PROP_DEGAMMA_LUT_SIZE, 0));
    assert_eq!(crtc_props[4], (crate::drm::props::PROP_GAMMA_LUT, 0));
    assert_eq!(crtc_props[5], (crate::drm::props::PROP_DEGAMMA_LUT, 0));

    let plane = device
        .plane_info(crate::drm::props::PRIMARY_PLANE_ID)
        .unwrap();
    assert_eq!(plane.crtc_id, 0);
    assert_eq!(plane.fb_id, 0);
    assert_eq!(plane.possible_crtcs, 1);
    let cursor = device
        .plane_info(crate::drm::props::CURSOR_PLANE_ID)
        .unwrap();
    assert_eq!(cursor.id, crate::drm::props::CURSOR_PLANE_ID);
    assert_eq!(device.plane_info(99), Err(DrmError::NotFound));
}

#[test]
fn object_properties_any_resolves_crtc_connector_and_plane() {
    let device = backend();
    let crtc = device
        .object_properties(MOCK_CRTC_ID, ObjectType::Any)
        .unwrap();
    assert!(crtc.contains(&(crate::drm::props::PROP_ACTIVE, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_MODE_ID, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_CRTC_ID, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_DPMS, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_GAMMA_LUT_SIZE, 0)));
    assert!(crtc.contains(&(crate::drm::props::PROP_DEGAMMA_LUT_SIZE, 0)));

    let plane = device
        .object_properties(crate::drm::props::PRIMARY_PLANE_ID, ObjectType::Any)
        .unwrap();
    assert_eq!(
        plane
            .iter()
            .find(|(id, _)| *id == crate::drm::props::PROP_TYPE)
            .map(|(_, value)| *value),
        Some(1)
    );
    assert!(plane.contains(&(crate::drm::props::PROP_FB_ID, 0)));
    assert!(plane.contains(&(crate::drm::props::PROP_CRTC_W, 0)));

    assert_eq!(
        device.object_properties(99, ObjectType::Any),
        Err(DrmError::NotFound)
    );
}

#[test]
fn add_fb2_accepts_linear_modifier_flag_and_ignores_unflagged_modifiers() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(1280, 800, 32)).unwrap();
    let base = FramebufferDesc2 {
        width: 1280,
        height: 800,
        pixel_format: DisplayFormat::Xrgb8888,
        handles: [dumb.handle, 0, 0, 0],
        pitches: [dumb.pitch, 0, 0, 0],
        ..FramebufferDesc2::default()
    };
    // GBM/Mesa may pass FramebufferFlags::MODIFIERS with LINEAR (0).
    let mut linear = base;
    linear.flags = FramebufferFlags::MODIFIERS;
    let fb = device.add_fb2(linear).unwrap();
    assert_eq!(device.get_fb2(fb).unwrap().fb_id, fb);
    device.remove_fb(fb).unwrap();

    // Non-linear modifiers are rejected when the modifiers flag is set.
    let mut tiled = base;
    tiled.flags = FramebufferFlags::MODIFIERS;
    tiled.modifier[0] = FormatModifier(1);
    assert_eq!(device.add_fb2(tiled), Err(DrmError::InvalidArgument));

    // Without the modifiers flag Linux ignores modifier[].
    let mut ignored = base;
    ignored.modifier[0] = FormatModifier(1);
    device.add_fb2(ignored).unwrap();

    let mut interlaced = base;
    interlaced.flags = FramebufferFlags::INTERLACED;
    assert_eq!(device.add_fb2(interlaced), Err(DrmError::InvalidArgument));
    let mut unknown = base;
    unknown.flags = FramebufferFlags(0x10);
    assert_eq!(device.add_fb2(unknown), Err(DrmError::InvalidArgument));
}

#[test]
fn blobs_are_refcounted_against_mode_state() {
    let device = backend();
    let mode = DisplayMode::new(64, 64, 60);
    let blob = device.create_mode_blob(mode).unwrap();
    assert_eq!(
        device.get_blob(blob).unwrap(),
        kernel_gfx::drm::BlobData::Mode(mode)
    );
    assert_eq!(device.destroy_blob(blob), Ok(()));
    assert_eq!(device.get_blob(blob), Err(DrmError::NotFound));
    assert_eq!(device.destroy_blob(blob), Err(DrmError::NotFound));
}

#[test]
fn atomic_commit_activates_disables_and_flips() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(FramebufferDesc2 {
            width: 64,
            height: 64,
            pixel_format: DisplayFormat::Xrgb8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..Default::default()
        })
        .unwrap();
    let mode = DisplayMode::new(64, 64, 60);
    let mode_blob = device.create_mode_blob(mode).unwrap();
    let props = [
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: ObjectType::Crtc,
            prop_id: crate::drm::props::PROP_ACTIVE,
            value: 1,
        },
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: ObjectType::Crtc,
            prop_id: crate::drm::props::PROP_MODE_ID,
            value: u64::from(mode_blob),
        },
        AtomicProp {
            obj_id: MOCK_CONNECTOR_ID,
            obj_type: ObjectType::Connector,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_FB_ID,
            value: u64::from(fb),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_CRTC_W,
            value: 64,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_CRTC_H,
            value: 64,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_SRC_W,
            value: 64 << 16,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_SRC_H,
            value: 64 << 16,
        },
    ];
    let checked = device.atomic_commit(&props, true).unwrap();
    assert!(!checked.changed);
    assert!(!device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());

    let applied = device.atomic_commit(&props, false).unwrap();
    assert!(applied.active);
    assert_eq!(applied.fb_id, fb);
    assert_eq!(device.get_crtc(MOCK_CRTC_ID).unwrap().fb_id, fb);
    assert_eq!(device.vblank_sequence(), 1);
    assert_eq!(
        device
            .object_properties(MOCK_CRTC_ID, ObjectType::Crtc)
            .unwrap()[0]
            .1,
        1
    );
    assert_eq!(
        device
            .object_properties(crate::drm::props::PRIMARY_PLANE_ID, ObjectType::Plane)
            .unwrap()
            .iter()
            .find(|(id, _)| *id == crate::drm::props::PROP_FB_ID)
            .unwrap()
            .1,
        u64::from(fb)
    );
    // Disabling clears the pipeline coherently.
    let disable = [AtomicProp {
        obj_id: MOCK_CRTC_ID,
        obj_type: ObjectType::Crtc,
        prop_id: crate::drm::props::PROP_ACTIVE,
        value: 0,
    }];
    device.atomic_commit(&disable, false).unwrap();
    assert!(!device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());
    assert_eq!(device.vblank_sequence(), 1);
    assert_eq!(
        device
            .object_properties(crate::drm::props::PRIMARY_PLANE_ID, ObjectType::Plane)
            .unwrap()
            .iter()
            .find(|(id, _)| *id == crate::drm::props::PROP_FB_ID)
            .unwrap()
            .1,
        0
    );
    assert_eq!(device.destroy_blob(mode_blob), Ok(()));
}

#[test]
fn atomic_rejects_scaled_or_partial_plane_geometry() {
    let device = backend();
    let dumb = device.create_dumb(DumbBuffer::new(64, 64, 32)).unwrap();
    let fb = device
        .add_fb2(FramebufferDesc2 {
            width: 64,
            height: 64,
            pixel_format: DisplayFormat::Xrgb8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..Default::default()
        })
        .unwrap();
    let mode = DisplayMode::new(64, 64, 60);
    let mode_blob = device.create_mode_blob(mode).unwrap();
    let props = [
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: ObjectType::Crtc,
            prop_id: crate::drm::props::PROP_ACTIVE,
            value: 1,
        },
        AtomicProp {
            obj_id: MOCK_CRTC_ID,
            obj_type: ObjectType::Crtc,
            prop_id: crate::drm::props::PROP_MODE_ID,
            value: u64::from(mode_blob),
        },
        AtomicProp {
            obj_id: MOCK_CONNECTOR_ID,
            obj_type: ObjectType::Connector,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_CRTC_ID,
            value: u64::from(MOCK_CRTC_ID),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_FB_ID,
            value: u64::from(fb),
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_CRTC_W,
            value: 32,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_CRTC_H,
            value: 64,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_SRC_W,
            value: 64 << 16,
        },
        AtomicProp {
            obj_id: crate::drm::props::PRIMARY_PLANE_ID,
            obj_type: ObjectType::Plane,
            prop_id: crate::drm::props::PROP_SRC_H,
            value: 64 << 16,
        },
    ];
    assert_eq!(
        device.atomic_commit(&props, false).err(),
        Some(DrmError::InvalidArgument)
    );
    assert!(!device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());
    assert_eq!(device.destroy_blob(mode_blob), Ok(()));
}

#[test]
fn simple_framebuffer_backend_keeps_memory_semantics_and_dpms_state() {
    let device: Arc<dyn DrmBackendOps> = Arc::new(SimpleFramebufferBackend::new(128, 96));
    assert_eq!(device.kind(), BackendKind::SimpleFramebuffer);
    assert_eq!(device.kind().name(), "simpledrm");
    let mut modes = [DisplayMode::default(); 2];
    let mut encoders = [0u32; 2];
    let connector = device
        .get_connector(MOCK_CONNECTOR_ID, &mut encoders, &mut modes)
        .unwrap();
    assert_eq!(modes[0].geometry(), (128, 96, 60));
    assert_eq!(connector.mode_count, 1);
    assert_eq!(device.connector_dpms(), Dpms::On);

    let dumb = device.create_dumb(DumbBuffer::new(128, 96, 32)).unwrap();
    let fb = device
        .add_fb2(FramebufferDesc2 {
            width: 128,
            height: 96,
            pixel_format: DisplayFormat::Xrgb8888,
            handles: [dumb.handle, 0, 0, 0],
            pitches: [dumb.pitch, 0, 0, 0],
            ..Default::default()
        })
        .unwrap();
    let mode = KmsMode::new(128, 96, 60);
    let connectors = [MOCK_CONNECTOR_ID];
    assert_eq!(
        device.set_crtc(&SetCrtcRequest::new(
            MOCK_CRTC_ID,
            fb,
            Some(mode),
            &connectors
        )),
        Ok(())
    );
    assert!(device.get_crtc(MOCK_CRTC_ID).unwrap().is_enabled());
    assert_eq!(
        device.set_object_property(
            MOCK_CONNECTOR_ID,
            ObjectType::Connector,
            crate::drm::props::PROP_DPMS,
            Dpms::Off.as_u64(),
        ),
        Ok(())
    );
    assert_eq!(device.connector_dpms(), Dpms::Off);
    assert_eq!(device.page_flip(PageFlip::new(MOCK_CRTC_ID, fb, 0)), Ok(()));
    let edid = device.connector_edid().unwrap();
    assert_eq!(edid.len(), 128);
}
