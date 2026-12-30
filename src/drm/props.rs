//! Neutral KMS property catalogue and display metadata helpers.
//!
//! Property ids, semantic kinds, ranges and enum descriptors form the neutral
//! contract used by the backend. Personality-specific wire names, property
//! flag bit values, fixed-width wire name fields and property-blob encodings
//! live in the ABI layer, which serializes this neutral catalogue.

use alloc::vec;
use alloc::vec::Vec;

use kernel_core::sync::SpinLock;
use kernel_gfx::drm::{BlobData, DisplayFormat, DisplayMode, ObjectType};

/// Object id of the primary plane exposed by the single-CRTC device.
pub const PRIMARY_PLANE_ID: u32 = 2;
/// Object id of the optional software cursor plane.
pub const CURSOR_PLANE_ID: u32 = 3;
/// Number of entries in the CRTC gamma/degamma lookup tables.
pub const GAMMA_LUT_SIZE: u32 = 256;
/// Byte size of one gamma LUT blob (256 entries x 3 channels x u16).
pub const GAMMA_LUT_BYTES: usize = GAMMA_LUT_SIZE as usize * 3 * 2;
/// Property ids are allocated above the legacy object ids to avoid ambiguity.
pub const PROP_DPMS: u32 = 0x100;
pub const PROP_CRTC_ID: u32 = 0x101;
pub const PROP_ACTIVE: u32 = 0x102;
pub const PROP_MODE_ID: u32 = 0x103;
pub const PROP_TYPE: u32 = 0x104;
pub const PROP_FB_ID: u32 = 0x105;
pub const PROP_CRTC_X: u32 = 0x106;
pub const PROP_CRTC_Y: u32 = 0x107;
pub const PROP_CRTC_W: u32 = 0x108;
pub const PROP_CRTC_H: u32 = 0x109;
pub const PROP_SRC_X: u32 = 0x10a;
pub const PROP_SRC_Y: u32 = 0x10b;
pub const PROP_SRC_W: u32 = 0x10c;
pub const PROP_SRC_H: u32 = 0x10d;
pub const PROP_GAMMA_LUT_SIZE: u32 = 0x10e;
pub const PROP_DEGAMMA_LUT_SIZE: u32 = 0x10f;
pub const PROP_GAMMA_LUT: u32 = 0x110;
pub const PROP_DEGAMMA_LUT: u32 = 0x111;
pub const PROP_IN_FORMATS: u32 = 0x112;
pub const PROP_EDID: u32 = 0x113;

/// Semantic identity of a KMS property in the neutral model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PropertyKind {
    PowerState,
    CrtcObject,
    CrtcActive,
    ModeBlob,
    PlaneKind,
    FramebufferObject,
    CrtcX,
    CrtcY,
    CrtcWidth,
    CrtcHeight,
    SourceX,
    SourceY,
    SourceWidth,
    SourceHeight,
    GammaLutSize,
    DegammaLutSize,
    GammaLut,
    DegammaLut,
    InputFormats,
    Edid,
}

/// Semantic identity of a property enum value in the neutral model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PropertyEnumName {
    PowerOn,
    PowerStandby,
    PowerSuspend,
    PowerOff,
    PlaneOverlay,
    PlanePrimary,
    PlaneCursor,
}

/// Neutral KMS property semantic flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PropertyFlags(pub u32);

impl PropertyFlags {
    pub const EMPTY: Self = Self(0);
    pub const PENDING: Self = Self(1 << 8);
    pub const RANGE: Self = Self(1 << 9);
    pub const IMMUTABLE: Self = Self(1 << 10);
    pub const ENUM: Self = Self(1 << 11);
    pub const BLOB: Self = Self(1 << 12);
    pub const BITMASK: Self = Self(1 << 13);
    pub const OBJECT: Self = Self(1 << 14);
    pub const SIGNED_RANGE: Self = Self(1 << 15);
    pub const ATOMIC: Self = Self(1 << 16);
    pub const ALL: Self = Self(
        Self::PENDING.0
            | Self::RANGE.0
            | Self::IMMUTABLE.0
            | Self::ENUM.0
            | Self::BLOB.0
            | Self::BITMASK.0
            | Self::OBJECT.0
            | Self::SIGNED_RANGE.0
            | Self::ATOMIC.0,
    );

    pub const fn raw(self) -> u32 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
}

/// One enum value and its semantic label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PropertyEnum {
    pub value: u64,
    pub name: PropertyEnumName,
}

/// Static metadata for one KMS property.
#[derive(Clone, Copy, Debug)]
pub struct PropertyDef {
    pub id: u32,
    pub kind: PropertyKind,
    pub flags: PropertyFlags,
    /// Object kind carried by an `OBJECT` property range.
    pub object_type: Option<ObjectType>,
    pub values: &'static [u64],
    pub enums: &'static [PropertyEnum],
}

const POWER_STATE_VALUES: [u64; 4] = [0, 1, 2, 3];
const POWER_STATE_ENUMS: [PropertyEnum; 4] = [
    PropertyEnum {
        value: 0,
        name: PropertyEnumName::PowerOn,
    },
    PropertyEnum {
        value: 1,
        name: PropertyEnumName::PowerStandby,
    },
    PropertyEnum {
        value: 2,
        name: PropertyEnumName::PowerSuspend,
    },
    PropertyEnum {
        value: 3,
        name: PropertyEnumName::PowerOff,
    },
];
const BOOL_VALUES: [u64; 2] = [0, 1];
const PLANE_TYPE_VALUES: [u64; 3] = [0, 1, 2];
const PLANE_TYPE_ENUMS: [PropertyEnum; 3] = [
    PropertyEnum {
        value: 0,
        name: PropertyEnumName::PlaneOverlay,
    },
    PropertyEnum {
        value: 1,
        name: PropertyEnumName::PlanePrimary,
    },
    PropertyEnum {
        value: 2,
        name: PropertyEnumName::PlaneCursor,
    },
];
const SIGNED_COORD_VALUES: [u64; 2] = [(i32::MIN as i64) as u64, (i32::MAX as i64) as u64];
const SIZE_VALUES: [u64; 2] = [0, i32::MAX as u64];
const SOURCE_VALUES: [u64; 2] = [0, u32::MAX as u64];
const LUT_SIZE_VALUES: [u64; 2] = [0, GAMMA_LUT_SIZE as u64];

static PROPERTIES: [PropertyDef; 20] = [
    PropertyDef {
        id: PROP_DPMS,
        kind: PropertyKind::PowerState,
        flags: PropertyFlags::ENUM,
        object_type: None,
        values: &POWER_STATE_VALUES,
        enums: &POWER_STATE_ENUMS,
    },
    PropertyDef {
        id: PROP_CRTC_ID,
        kind: PropertyKind::CrtcObject,
        flags: PropertyFlags::OBJECT.union(PropertyFlags::ATOMIC),
        object_type: Some(ObjectType::Crtc),
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_ACTIVE,
        kind: PropertyKind::CrtcActive,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &BOOL_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_MODE_ID,
        kind: PropertyKind::ModeBlob,
        flags: PropertyFlags::BLOB.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_TYPE,
        kind: PropertyKind::PlaneKind,
        flags: PropertyFlags::ENUM.union(PropertyFlags::IMMUTABLE),
        object_type: None,
        values: &PLANE_TYPE_VALUES,
        enums: &PLANE_TYPE_ENUMS,
    },
    PropertyDef {
        id: PROP_FB_ID,
        kind: PropertyKind::FramebufferObject,
        flags: PropertyFlags::OBJECT.union(PropertyFlags::ATOMIC),
        object_type: Some(ObjectType::Fb),
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_X,
        kind: PropertyKind::CrtcX,
        flags: PropertyFlags::SIGNED_RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SIGNED_COORD_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_Y,
        kind: PropertyKind::CrtcY,
        flags: PropertyFlags::SIGNED_RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SIGNED_COORD_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_W,
        kind: PropertyKind::CrtcWidth,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_CRTC_H,
        kind: PropertyKind::CrtcHeight,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_X,
        kind: PropertyKind::SourceX,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_Y,
        kind: PropertyKind::SourceY,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_W,
        kind: PropertyKind::SourceWidth,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_SRC_H,
        kind: PropertyKind::SourceHeight,
        flags: PropertyFlags::RANGE.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &SOURCE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_GAMMA_LUT_SIZE,
        kind: PropertyKind::GammaLutSize,
        flags: PropertyFlags::RANGE.union(PropertyFlags::IMMUTABLE),
        object_type: None,
        values: &LUT_SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_DEGAMMA_LUT_SIZE,
        kind: PropertyKind::DegammaLutSize,
        flags: PropertyFlags::RANGE.union(PropertyFlags::IMMUTABLE),
        object_type: None,
        values: &LUT_SIZE_VALUES,
        enums: &[],
    },
    PropertyDef {
        id: PROP_GAMMA_LUT,
        kind: PropertyKind::GammaLut,
        flags: PropertyFlags::BLOB.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_DEGAMMA_LUT,
        kind: PropertyKind::DegammaLut,
        flags: PropertyFlags::BLOB.union(PropertyFlags::ATOMIC),
        object_type: None,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_IN_FORMATS,
        kind: PropertyKind::InputFormats,
        flags: PropertyFlags::BLOB.union(PropertyFlags::IMMUTABLE),
        object_type: None,
        values: &[],
        enums: &[],
    },
    PropertyDef {
        id: PROP_EDID,
        kind: PropertyKind::Edid,
        flags: PropertyFlags::BLOB.union(PropertyFlags::IMMUTABLE),
        object_type: None,
        values: &[],
        enums: &[],
    },
];

const CRTC_PROPERTIES: [u32; 6] = [
    PROP_ACTIVE,
    PROP_MODE_ID,
    PROP_GAMMA_LUT_SIZE,
    PROP_DEGAMMA_LUT_SIZE,
    PROP_GAMMA_LUT,
    PROP_DEGAMMA_LUT,
];
const CONNECTOR_PROPERTIES: [u32; 3] = [PROP_DPMS, PROP_CRTC_ID, PROP_EDID];
const PLANE_PROPERTIES: [u32; 12] = [
    PROP_TYPE,
    PROP_CRTC_ID,
    PROP_FB_ID,
    PROP_CRTC_X,
    PROP_CRTC_Y,
    PROP_CRTC_W,
    PROP_CRTC_H,
    PROP_SRC_X,
    PROP_SRC_Y,
    PROP_SRC_W,
    PROP_SRC_H,
    PROP_IN_FORMATS,
];
/// Formats accepted by the primary plane.
pub const PLANE_FORMATS: [DisplayFormat; 2] = [DisplayFormat::Xrgb8888, DisplayFormat::Argb8888];

/// Look up property metadata by id.
pub fn property(id: u32) -> Option<&'static PropertyDef> {
    PROPERTIES.iter().find(|def| def.id == id)
}

/// `true` when `id` is a property defined by this device.
pub fn is_known_property(id: u32) -> bool {
    property(id).is_some()
}

pub fn crtc_properties() -> &'static [u32] {
    &CRTC_PROPERTIES
}

pub fn connector_properties() -> &'static [u32] {
    &CONNECTOR_PROPERTIES
}

pub fn plane_properties() -> &'static [u32] {
    &PLANE_PROPERTIES
}

/// Neutral format list advertised through the input-formats property.
pub fn in_formats() -> Vec<DisplayFormat> {
    PLANE_FORMATS.to_vec()
}

/// Synthesize a minimal 128-byte EDID 1.3 block for the current mode.
pub fn synth_edid(width: u32, height: u32, refresh_hz: u32) -> Vec<u8> {
    let mut edid = vec![0u8; 128];
    let header = [0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00];
    edid[..8].copy_from_slice(&header);
    let vendor: u16 = ((b'K' as u16 - b'@' as u16) << 10)
        | ((b'V' as u16 - b'@' as u16) << 5)
        | (b'R' as u16 - b'@' as u16);
    edid[8..10].copy_from_slice(&vendor.to_be_bytes());
    edid[10..12].copy_from_slice(&0x0001u16.to_le_bytes());
    edid[12..16].copy_from_slice(&0u32.to_le_bytes());
    edid[16] = 1;
    edid[17] = 36;
    edid[18] = 1;
    edid[19] = 3;
    edid[20] = 0x80;
    edid[21] = 52;
    edid[22] = 30;
    edid[23] = 120;
    edid[24] = 0x0a;
    edid[25..35].copy_from_slice(&[0xee, 0x91, 0xa3, 0x54, 0x4c, 0x99, 0x26, 0x0f, 0x50, 0x54]);
    edid[35] = 0x21;
    edid[36] = 0x08;
    edid[37] = 0x00;
    for slot in 0..8 {
        let index = 38 + slot * 2;
        edid[index] = 0x01;
        edid[index + 1] = 0x01;
    }
    let w = width.clamp(1, 4095) as u16;
    let h = height.clamp(1, 4095) as u16;
    let refresh = refresh_hz.clamp(30, 240);
    let hblank = 160u16;
    let vblank = 30u16;
    let htotal = w.saturating_add(hblank);
    let vtotal = h.saturating_add(vblank);
    let clock_10khz = (u32::from(htotal) * u32::from(vtotal) * refresh / 1000) / 10;
    let clock_10khz = clock_10khz.clamp(1, 0xffff) as u16;
    let dtd = 54usize;
    edid[dtd..dtd + 2].copy_from_slice(&clock_10khz.to_le_bytes());
    edid[dtd + 2] = (w & 0xff) as u8;
    edid[dtd + 3] = (hblank & 0xff) as u8;
    edid[dtd + 4] = (((w >> 8) & 0x0f) << 4 | ((hblank >> 8) & 0x0f)) as u8;
    edid[dtd + 5] = (h & 0xff) as u8;
    edid[dtd + 6] = (vblank & 0xff) as u8;
    edid[dtd + 7] = (((h >> 8) & 0x0f) << 4 | ((vblank >> 8) & 0x0f)) as u8;
    edid[dtd + 8] = 24;
    edid[dtd + 9] = 136;
    edid[dtd + 10] = 3;
    edid[dtd + 11] = 6;
    edid[dtd + 12] = 0x20;
    edid[dtd + 13] = w as u8;
    edid[dtd + 14] = h as u8;
    edid[dtd + 15] = 0;
    edid[dtd + 16] = 0;
    edid[dtd + 17] = 0x1e;
    let name = b"Kavrion";
    let name_at = 72usize;
    edid[name_at] = 0;
    edid[name_at + 1] = 0;
    edid[name_at + 2] = 0;
    edid[name_at + 3] = 0xfc;
    edid[name_at + 4] = 0;
    let mut index = 0;
    while index < 13 {
        if index < name.len() {
            edid[name_at + 5 + index] = name[index];
        } else if index == name.len() {
            edid[name_at + 5 + index] = b'\n';
        } else {
            edid[name_at + 5 + index] = b' ';
        }
        index += 1;
    }
    edid[126] = 0;
    let sum: u8 = edid[..127]
        .iter()
        .fold(0u8, |acc, byte| acc.wrapping_add(*byte));
    edid[127] = 0u8.wrapping_sub(sum);
    edid
}

/// Validate that a gamma LUT blob has the expected byte length.
pub fn valid_gamma_lut(data: &[u8]) -> bool {
    data.len() == GAMMA_LUT_BYTES
}

/// ABI codec for the mode-id property blob.
#[derive(Clone, Copy)]
pub struct ModeCodec {
    pub encode: fn(&DisplayMode, &mut Vec<u8>),
    pub decode: fn(&[u8]) -> Option<DisplayMode>,
}

static MODE_CODEC: SpinLock<Option<ModeCodec>> = SpinLock::new(None);

/// Install the ABI mode-blob codec.
pub fn set_mode_codec(codec: ModeCodec) {
    *MODE_CODEC.lock() = Some(codec);
}

/// Clear the installed mode-blob codec (host tests).
pub fn clear_mode_codec() {
    *MODE_CODEC.lock() = None;
}

/// Whether a mode-blob codec is installed.
pub fn mode_codec_installed() -> bool {
    MODE_CODEC.lock().is_some()
}

/// Decode a neutral display mode from a property blob.
pub fn decode_mode_blob(blob: &BlobData) -> Option<DisplayMode> {
    match blob {
        BlobData::Mode(mode) => Some(*mode),
        BlobData::Raw(bytes) => {
            let codec = (*MODE_CODEC.lock())?;
            (codec.decode)(bytes)
        }
        BlobData::InFormats(_) => None,
    }
}

/// Encode a neutral display mode through the installed codec (testing helper).
pub fn encode_mode_blob(mode: &DisplayMode, out: &mut Vec<u8>) -> bool {
    let Some(codec) = *MODE_CODEC.lock() else {
        return false;
    };
    (codec.encode)(mode, out);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn property_catalogue_matches_standard_kinds_and_flags() {
        let dpms = property(PROP_DPMS).unwrap();
        assert_eq!(dpms.kind, PropertyKind::PowerState);
        assert_eq!(dpms.flags, PropertyFlags::ENUM);
        assert_eq!(dpms.enums.len(), 4);
        assert_eq!(dpms.enums[3].name, PropertyEnumName::PowerOff);

        let active = property(PROP_ACTIVE).unwrap();
        assert_eq!(active.kind, PropertyKind::CrtcActive);
        assert_eq!(
            active.flags,
            PropertyFlags::RANGE.union(PropertyFlags::ATOMIC)
        );
        assert_eq!(active.values, &[0, 1]);

        let mode = property(PROP_MODE_ID).unwrap();
        assert_eq!(mode.kind, PropertyKind::ModeBlob);
        assert_eq!(mode.flags, PropertyFlags::BLOB.union(PropertyFlags::ATOMIC));
        assert_eq!(crtc_properties().len(), 6);
        assert_eq!(
            connector_properties(),
            &[PROP_DPMS, PROP_CRTC_ID, PROP_EDID]
        );
        assert_eq!(plane_properties().len(), 12);
        assert_eq!(
            PLANE_FORMATS,
            [DisplayFormat::Xrgb8888, DisplayFormat::Argb8888]
        );
        assert!(property(0xdead).is_none());
    }

    #[test]
    fn property_flags_use_distinct_internal_bits() {
        let flags = [
            PropertyFlags::PENDING,
            PropertyFlags::RANGE,
            PropertyFlags::IMMUTABLE,
            PropertyFlags::ENUM,
            PropertyFlags::BLOB,
            PropertyFlags::BITMASK,
            PropertyFlags::OBJECT,
            PropertyFlags::SIGNED_RANGE,
            PropertyFlags::ATOMIC,
        ];
        for (index, flag) in flags.iter().enumerate() {
            assert!(flag.raw() >= 1 << 8);
            assert_eq!(flag.raw().count_ones(), 1);
            for (other_index, other) in flags.iter().enumerate() {
                if index != other_index {
                    assert!(!flag.contains(*other));
                }
            }
        }
        let all = flags
            .iter()
            .fold(PropertyFlags::EMPTY, |acc, flag| acc.union(*flag));
        assert_eq!(all, PropertyFlags::ALL);
        assert!(!PropertyFlags::ALL.contains(PropertyFlags(1)));
    }

    #[test]
    fn edid_blob_is_valid_and_in_formats_lists_both_formats() {
        let edid = synth_edid(1280, 720, 60);
        assert_eq!(edid.len(), 128);
        assert_eq!(
            &edid[..8],
            &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
        let sum = edid.iter().fold(0u8, |acc, byte| acc.wrapping_add(*byte));
        assert_eq!(sum, 0);
        assert!(valid_gamma_lut(&[0u8; GAMMA_LUT_BYTES]));
        assert!(!valid_gamma_lut(&[0u8; GAMMA_LUT_BYTES - 2]));
        assert_eq!(
            in_formats(),
            vec![DisplayFormat::Xrgb8888, DisplayFormat::Argb8888]
        );
    }

    #[test]
    fn mode_blob_codec_dispatch_uses_installed_hooks() {
        fn encode(mode: &DisplayMode, out: &mut Vec<u8>) {
            out.extend_from_slice(&mode.hdisplay.to_le_bytes());
            out.extend_from_slice(&mode.vdisplay.to_le_bytes());
            out.extend_from_slice(&mode.vrefresh.to_le_bytes());
        }
        fn decode(data: &[u8]) -> Option<DisplayMode> {
            if data.len() != 8 {
                return None;
            }
            let width = u16::from_le_bytes([data[0], data[1]]);
            let height = u16::from_le_bytes([data[2], data[3]]);
            let refresh = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            Some(DisplayMode::new(
                u32::from(width),
                u32::from(height),
                refresh,
            ))
        }
        clear_mode_codec();
        assert!(!mode_codec_installed());
        set_mode_codec(ModeCodec { encode, decode });
        assert!(mode_codec_installed());
        let mode = DisplayMode::new(640, 480, 60);
        let mut bytes = Vec::new();
        assert!(encode_mode_blob(&mode, &mut bytes));
        assert_eq!(decode_mode_blob(&BlobData::Raw(bytes)), Some(mode));
        clear_mode_codec();
        assert!(!mode_codec_installed());
    }
}
