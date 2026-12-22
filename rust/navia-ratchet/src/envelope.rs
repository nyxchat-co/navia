//! The ciphertext wire format, version 3:
//!
//! ```text
//! byte 0        version = 3          (versions 1 and 2 are refused as Malformed)
//! byte 1        type: 0 pre-key, 1 normal
//! type 1:       byte 2..len-32       vodozemac Message bytes
//! type 0:       byte 2               caps_A
//!               byte 3..1091         ML-KEM-768 ciphertext, 1088 bytes
//!               byte 1091..len-32    vodozemac PreKeyMessage bytes
//! last 32       HMAC-SHA-256 over every byte before it, keyed with the message's `tag` key
//! ```

use vodozemac::olm::{MessageType, OlmMessage, PreKeyMessage};

use crate::error::RatchetError;
use crate::handshake::{kem_ct_from, KEM_CT_LEN};
use crate::state::Pending;

/// The only envelope version.
pub const VERSION: u8 = 3;
/// Message type byte of a pre-key message (vodozemac `MessageType::PreKey`).
pub const TYPE_PRE_KEY: u8 = 0;
/// Message type byte of a normal message (vodozemac `MessageType::Normal`).
pub const TYPE_NORMAL: u8 = 1;
/// Length of the tag at the end of every envelope.
pub const TAG_LEN: usize = 32;

/// Whether a ciphertext starts a session or belongs to one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MessageKind {
    /// Carries the keys to build the receiver's session; sent until the sender has received
    /// something back.
    PreKey,
    /// An ordinary message of an established session.
    Normal,
}

/// Offset of the vodozemac `PreKeyMessage` in a type-0 envelope.
const PRE_KEY_OFFSET: usize = 3 + KEM_CT_LEN;

/// The envelope without its tag: the caller appends the tag over exactly these bytes.
pub(crate) fn encode(
    message: &OlmMessage,
    pending: Option<&Pending>,
) -> Result<Vec<u8>, RatchetError> {
    let (_, bytes) = message.to_parts();
    let mut out = Vec::with_capacity(PRE_KEY_OFFSET + bytes.len() + TAG_LEN);
    out.push(VERSION);
    match message.message_type() {
        MessageType::PreKey => {
            let pending = pending.ok_or(RatchetError::Internal)?;
            out.push(TYPE_PRE_KEY);
            out.push(pending.caps_a);
            out.extend_from_slice(&*pending.kem_ct);
        }
        MessageType::Normal => out.push(TYPE_NORMAL),
    }
    out.extend_from_slice(&bytes);
    Ok(out)
}

/// A decoded envelope: the message, and what the tag covers.
pub(crate) struct Decoded<'a> {
    pub body: Body,
    /// Every byte before the tag.
    pub signed: &'a [u8],
    pub tag: &'a [u8; TAG_LEN],
}

pub(crate) enum Body {
    PreKey {
        caps_a: u8,
        kem_ct: Box<[u8; KEM_CT_LEN]>,
        message: PreKeyMessage,
    },
    Normal(OlmMessage),
}

/// The parts of a ciphertext, before the message is decoded.
struct Split<'a> {
    kind: MessageKind,
    /// Between the type byte and the tag.
    body: &'a [u8],
    signed: &'a [u8],
    tag: &'a [u8; TAG_LEN],
}

/// Splits the header and the tag off a ciphertext without decoding the message.
fn split(ct: &[u8]) -> Result<Split<'_>, RatchetError> {
    let kind = match ct {
        [VERSION, TYPE_PRE_KEY, ..] if ct.len() > PRE_KEY_OFFSET + TAG_LEN => MessageKind::PreKey,
        [VERSION, TYPE_NORMAL, ..] if ct.len() > 2 + TAG_LEN => MessageKind::Normal,
        _ => return Err(RatchetError::Malformed),
    };
    let (signed, tag) = ct.split_at(ct.len() - TAG_LEN);
    Ok(Split {
        kind,
        body: &signed[2..],
        signed,
        tag: tag.try_into().map_err(|_| RatchetError::Malformed)?,
    })
}

pub(crate) fn decode(ct: &[u8]) -> Result<Decoded<'_>, RatchetError> {
    let Split {
        kind,
        body: rest,
        signed,
        tag,
    } = split(ct)?;
    let body = match kind {
        MessageKind::PreKey => Body::PreKey {
            caps_a: rest[0],
            kem_ct: kem_ct_from(&rest[1..=KEM_CT_LEN]).ok_or(RatchetError::Malformed)?,
            message: PreKeyMessage::from_bytes(&rest[1 + KEM_CT_LEN..])?,
        },
        MessageKind::Normal => {
            Body::Normal(OlmMessage::from_parts(usize::from(TYPE_NORMAL), rest)?)
        }
    };
    Ok(Decoded { body, signed, tag })
}

impl Body {
    /// The vodozemac message, for a session that already exists (the header is not needed).
    pub(crate) fn into_olm(self) -> OlmMessage {
        match self {
            Body::PreKey { message, .. } => OlmMessage::PreKey(message),
            Body::Normal(message) => message,
        }
    }
}

/// The kind of a ciphertext, from its envelope header alone.
///
/// # Errors
/// `Malformed` if the version or the type byte is unknown, or the ciphertext is too short.
pub fn message_kind(ct: &[u8]) -> Result<MessageKind, RatchetError> {
    split(ct).map(|split| split.kind)
}

/// Whether the ciphertext is a pre-key message. `false` for a normal message and for anything
/// that is not a valid envelope; use [`message_kind`] to tell those apart.
#[must_use]
pub fn is_pre_key(ct: &[u8]) -> bool {
    matches!(message_kind(ct), Ok(MessageKind::PreKey))
}

/// The id of the session a pre-key message builds (the same string as
/// `RatchetEngine::session_id` gives for either side's session), so an app can look the session
/// up before it decides between `decrypt` and `accept_inbound`.
///
/// # Errors
/// `Malformed` if the ciphertext is not a decodable pre-key message.
pub fn pre_key_session_id(ct: &[u8]) -> Result<String, RatchetError> {
    let split = split(ct)?;
    match split.kind {
        MessageKind::PreKey => {
            Ok(PreKeyMessage::from_bytes(&split.body[1 + KEM_CT_LEN..])?.session_id())
        }
        MessageKind::Normal => Err(RatchetError::Malformed),
    }
}

/// The one-time key a pre-key message names: the public half of the bundle `otk` the sender
/// started the session from, 32 bytes. It is read from the header; nothing is decrypted.
///
/// # Errors
/// `Malformed` if the ciphertext is a normal message, is truncated, or is not a decodable pre-key
/// message.
pub fn pre_key_one_time_key(ct: &[u8]) -> Result<[u8; 32], RatchetError> {
    let split = split(ct)?;
    match split.kind {
        MessageKind::PreKey => Ok(PreKeyMessage::from_bytes(&split.body[1 + KEM_CT_LEN..])?
            .one_time_key()
            .to_bytes()),
        MessageKind::Normal => Err(RatchetError::Malformed),
    }
}
