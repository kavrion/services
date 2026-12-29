//! Host tests for the neutral exec-image privilege model.

use kavrion_abi::caps::{CHOWN, SYS_ADMIN};

use super::*;
use crate::process::cred::{CapabilitySets, Credentials, PrivilegePolicy};

fn bit(cap: u32) -> u64 {
    1u64 << cap
}

#[test]
fn default_exec_image_has_no_privilege_markers() {
    let image = ExecImage::default();
    assert!(image.file_privilege.is_none());
    assert!(!image.setuid);
    assert!(!image.setgid);
    assert!(!image.nosuid);
    assert!(!image.has_privilege_markers());
}

#[test]
fn exec_image_markers_cover_payload_and_set_id_bits() {
    let plain = ExecImage::default();
    assert!(!plain.has_privilege_markers());

    let payload = ExecImage {
        file_privilege: Some(FilePrivilege {
            data: alloc::vec![1, 2, 3],
        }),
        ..ExecImage::default()
    };
    assert!(payload.has_privilege_markers());

    let setuid = ExecImage {
        setuid: true,
        ..ExecImage::default()
    };
    assert!(setuid.has_privilege_markers());

    let setgid = ExecImage {
        setgid: true,
        ..ExecImage::default()
    };
    assert!(setgid.has_privilege_markers());
}

#[test]
fn neutral_fallback_applies_after_exec_and_reports_privilege() {
    let mut creds = Credentials::root();
    creds.caps.ambient = bit(CHOWN);
    creds.caps.inheritable = bit(SYS_ADMIN);
    creds.policy.insert(PrivilegePolicy::KEEP_CAPS);
    creds
        .policy
        .insert(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE);

    let image = ExecImage::default();
    let policy = apply_exec_credentials(&mut creds, &image, false);
    assert!(!policy.privileged);
    assert_eq!(creds.caps.ambient, bit(CHOWN));
    assert_eq!(creds.caps.inheritable, bit(SYS_ADMIN));
    assert_eq!(creds.caps.permitted, CapabilitySets::ALL_KNOWN);
    assert_eq!(creds.caps.effective, CapabilitySets::ALL_KNOWN);
    assert!(!creds.policy.contains(PrivilegePolicy::KEEP_CAPS));
    assert!(
        !creds
            .policy
            .contains(PrivilegePolicy::RETAIN_CAPS_ON_ID_CHANGE)
    );
}

#[test]
fn neutral_fallback_without_privilege_markers_keeps_unprivileged_caps() {
    let mut creds = Credentials::root();
    creds.uid = 1000;
    creds.euid = 1000;
    creds.fsuid = 1000;
    creds.caps = CapabilitySets::empty();
    creds.caps.ambient = bit(CHOWN);
    creds.caps.inheritable = bit(SYS_ADMIN);

    let image = ExecImage {
        nosuid: true,
        ..ExecImage::default()
    };
    let policy = apply_exec_policy(&mut creds, &image, true);
    assert!(!policy.privileged);
    assert_eq!(creds.caps.ambient, bit(CHOWN));
    assert_eq!(creds.caps.permitted, bit(CHOWN));
    assert_eq!(creds.caps.effective, bit(CHOWN));
    assert_eq!(creds.caps.inheritable, bit(SYS_ADMIN));
}

#[test]
fn neutral_fallback_reports_privileged_images() {
    let mut creds = Credentials::root();
    let setuid = ExecImage {
        setuid: true,
        ..ExecImage::default()
    };
    assert!(
        apply_exec_credentials(&mut creds, &setuid, false).privileged,
        "set-user-ID marker is privileged"
    );
    let payload = ExecImage {
        file_privilege: Some(FilePrivilege {
            data: alloc::vec![0u8; 20],
        }),
        ..ExecImage::default()
    };
    assert!(
        apply_exec_credentials(&mut creds, &payload, true).privileged,
        "opaque privilege payload is privileged"
    );
}
