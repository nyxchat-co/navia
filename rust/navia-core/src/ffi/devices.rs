//! UniFFI surface of the signed device list: the records, the tag and the error mapping. The
//! signing and the verification need the key store and the DID resolver, so they are methods of
//! `DidComInterface` (`sign_device_list`, `verify_device_list`). The format and the checks are
//! `core::devices`; its module docs have the wire layout.

use crate::core::devices::{self, Device, DeviceListError};
use crate::ffi::types::DidCommError;

/// One linked device of a list: its DID for this root's contact and its ratchet identity key.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LinkedDevice {
    /// The device's DID.
    pub did: String,
    /// The device's ratchet identity key, 32 bytes.
    pub ik: Vec<u8>,
}

/// A device list whose signature verified under its root's key.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VerifiedDeviceList {
    /// The list's version. Apply it only if it is higher than the one stored for this root.
    pub version: u32,
    /// The root DID that signed the list.
    pub root_did: String,
    /// The linked devices, at most four. The root is always a device and is not listed.
    pub devices: Vec<LinkedDevice>,
    /// The tag of the blob as base64url without padding: the `dl` of a message that used this
    /// list. A string, because `ByteArray` equality in Kotlin is by reference.
    pub tag: String,
}

impl LinkedDevice {
    pub(crate) fn into_device(self) -> Result<Device, DidCommError> {
        let ik: [u8; devices::IK_LEN] =
            self.ik
                .try_into()
                .map_err(|_| DidCommError::ValidationError {
                    message: "a device identity key is not 32 bytes".to_string(),
                })?;
        Ok(Device { did: self.did, ik })
    }
}

impl From<Device> for LinkedDevice {
    fn from(device: Device) -> Self {
        Self {
            did: device.did,
            ik: device.ik.to_vec(),
        }
    }
}

/// Maps a failed list operation: the keys that cannot sign or verify are `PackingError`, like the
/// keys that cannot make a call token, and everything about the list itself is `ValidationError`.
pub(crate) fn map_device_list_error(err: DeviceListError) -> DidCommError {
    match err {
        DeviceListError::BadSecret | DeviceListError::BadRootKey => DidCommError::PackingError {
            message: err.to_string(),
        },
        _ => DidCommError::ValidationError {
            message: err.to_string(),
        },
    }
}

/// The tag of a device list blob: the base64url, without padding, of the first eight bytes of its
/// SHA-256.
///
/// A sender puts it in the `dl` member of every inner message, to say which list of the recipient
/// account it used. It is a string so that Kotlin compares it by value. The blob must be well formed, but its signature is not
/// checked: the tag only names bytes.
///
/// # Errors
///
/// `ValidationError` if `blob` is truncated, has bytes left over, or names more than four linked
/// devices or a DID that is not well formed.
#[uniffi::export]
pub fn device_list_tag(blob: Vec<u8>) -> Result<String, DidCommError> {
    devices::root_of(&blob).map_err(map_device_list_error)?;
    Ok(devices::tag_b64url(&blob))
}
