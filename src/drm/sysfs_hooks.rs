//! DRM sysfs connector inventory and VT switch hooks.
//!
//! `kernel-fs` cannot depend on `kernel`, so sysfs queries the live DRM
//! backend through function-pointer hooks registered here from [`super::init`].
//! The hooks publish neutral connector snapshots and the active VT number;
//! ABI personality views render their own class names and attribute text.

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_fs::sysfs::{DrmConnectionState, DrmConnectorInfo, DrmConnectorType, DrmDpms};
use kernel_gfx::drm::{ConnectionState, ConnectorType, DisplayMode, Dpms, MOCK_CRTC_ID};

use super::backend::DrmBackendOps;

static BACKEND: SpinLock<Option<Arc<dyn DrmBackendOps>>> = SpinLock::new(None);

/// Publish `backend` to sysfs/VT hooks.
pub fn install(backend: &Arc<dyn DrmBackendOps>) {
    *BACKEND.lock() = Some(Arc::clone(backend));
    kernel_fs::sysfs::set_vt_active_hook(vt_active_hook);
    kernel_fs::sysfs::set_drm_connectors_hook(drm_connectors_hook);
    crate::console::set_vt_switch_hook(on_vt_switch);
}

fn on_vt_switch(_active: u16) {
    super::notify_vt_switch();
}

fn vt_active_hook() -> u16 {
    crate::console::console_vt_active()
}

fn connector_type(kind: ConnectorType) -> DrmConnectorType {
    match kind {
        ConnectorType::Unknown => DrmConnectorType::Unknown,
        ConnectorType::Vga => DrmConnectorType::Vga,
        ConnectorType::DviI => DrmConnectorType::DviI,
        ConnectorType::DviD => DrmConnectorType::DviD,
        ConnectorType::DviA => DrmConnectorType::DviA,
        ConnectorType::Composite => DrmConnectorType::Composite,
        ConnectorType::SVideo => DrmConnectorType::SVideo,
        ConnectorType::Lvds => DrmConnectorType::Lvds,
        ConnectorType::Component => DrmConnectorType::Component,
        ConnectorType::NinePinDin => DrmConnectorType::NinePinDin,
        ConnectorType::DisplayPort => DrmConnectorType::DisplayPort,
        ConnectorType::HdmiA => DrmConnectorType::HdmiA,
        ConnectorType::HdmiB => DrmConnectorType::HdmiB,
        ConnectorType::Tv => DrmConnectorType::Tv,
        ConnectorType::Edp => DrmConnectorType::Edp,
        ConnectorType::Virtual => DrmConnectorType::Virtual,
        ConnectorType::Dsi => DrmConnectorType::Dsi,
        ConnectorType::Dpi => DrmConnectorType::Dpi,
        ConnectorType::Writeback => DrmConnectorType::Writeback,
        ConnectorType::Spi => DrmConnectorType::Spi,
        ConnectorType::Usb => DrmConnectorType::Usb,
    }
}

fn connection_state(state: ConnectionState) -> DrmConnectionState {
    match state {
        ConnectionState::Connected => DrmConnectionState::Connected,
        ConnectionState::Disconnected => DrmConnectionState::Disconnected,
        ConnectionState::Unknown => DrmConnectionState::Unknown,
    }
}

fn dpms_state(value: Dpms) -> DrmDpms {
    match value {
        Dpms::On => DrmDpms::On,
        Dpms::Standby => DrmDpms::Standby,
        Dpms::Suspend => DrmDpms::Suspend,
        Dpms::Off => DrmDpms::Off,
    }
}

fn drm_connectors_hook() -> Vec<DrmConnectorInfo> {
    let Some(backend) = BACKEND.lock().clone() else {
        return Vec::new();
    };
    let mut fbs = [0u32; 4];
    let mut crtcs = [0u32; 4];
    let mut connectors = [0u32; 4];
    let mut encoders = [0u32; 4];
    let resources = backend.get_resources(&mut fbs, &mut crtcs, &mut connectors, &mut encoders);
    let crtc = backend.get_crtc(MOCK_CRTC_ID).ok();
    let mut out = Vec::new();
    let connector_count = usize::try_from(resources.count_connectors)
        .unwrap_or(0)
        .min(connectors.len());
    for &connector_id in connectors.iter().take(connector_count) {
        let mut encoder_ids = [0u32; 8];
        let mut modes = [DisplayMode::default(); 32];
        let Ok(info) = backend.get_connector(connector_id, &mut encoder_ids, &mut modes) else {
            continue;
        };
        let mode_count = usize::try_from(info.mode_count)
            .unwrap_or(0)
            .min(modes.len());
        let mut mode_names = Vec::with_capacity(mode_count);
        for mode in modes.iter().take(mode_count) {
            mode_names.push(String::from_utf8_lossy(mode.name_bytes()).into_owned());
        }
        let enabled = crtc
            .as_ref()
            .is_some_and(|crtc| crtc.is_enabled() && crtc.connector_id == info.id);
        out.push(DrmConnectorInfo {
            connector_type: connector_type(info.connector_type),
            connector_type_id: info.connector_type_id,
            connection: connection_state(info.connection),
            modes: mode_names,
            edid: backend.connector_edid().unwrap_or_default(),
            enabled,
            dpms: dpms_state(backend.connector_dpms()),
        });
    }
    out
}
