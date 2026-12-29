//! Neutral ancillary-message model for socket send/receive paths.
//!
//! The service layer models message metadata without knowing the ABI wire
//! layout: optional explicit credentials and a list of descriptor rights.
//! ABI adapters parse their control-message bytes into these types before
//! calling the socket service and serialize received metadata back.

use kavrion_abi::types::PeerCredentials;

pub use super::rights::SocketRights;

/// Ancillary data attached to one outgoing message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuxData {
    /// Explicit sender credentials supplied with the message, if any.
    pub credentials: Option<PeerCredentials>,
    /// Descriptor rights carried with the message.
    pub rights: SocketRights,
}

impl AuxData {
    /// Empty ancillary data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether no credentials or rights are attached.
    pub fn is_empty(&self) -> bool {
        self.credentials.is_none() && self.rights.is_empty()
    }
}

/// Credentials and truncation state of one received message.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReceivedAux {
    /// Sender credentials recorded for the message.
    pub credentials: Option<PeerCredentials>,
    /// Whether control data did not fit the caller buffer.
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aux_data_tracks_credentials_and_rights() {
        let creds = PeerCredentials {
            pid: 7,
            uid: 1000,
            gid: 1001,
        };
        let mut aux = AuxData::new();
        assert!(aux.is_empty());
        aux.credentials = Some(creds);
        aux.rights.push(3);
        assert!(!aux.is_empty());
        assert_eq!(aux.credentials, Some(creds));
        assert_eq!(aux.rights.descriptors(), &[3]);
    }
}
