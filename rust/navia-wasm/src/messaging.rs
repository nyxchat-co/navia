//! DID minting and DIDComm pack and unpack for the browser.
//!
//! `mint_did`, `pack_direct` and `pack_routed` follow the messaging library (`src/messaging.rs`,
//! v3.0.0), which is what the Android app and the gateway pack with, so the bytes on the wire are
//! the same: a direct frame is authcrypted and unsigned, a routed frame is sealed-sender (the
//! authcrypt frame anoncrypted to the recipient again, inside an anoncrypted
//! `routing/2.0/forward`), and both carry `created_time` and `expires_time`. What changed is what
//! they sit on: the messaging library keeps secrets in an Askar store and resolves DIDs through a cache
//! client with an HTTP stack, neither of which builds for wasm32-unknown-unknown. Here the secrets
//! come from a [`SecretStore`] and the DIDs from [`LocalDidResolver`].
//!
//! Both packs pad the message before the authcrypt to a rung of navia-didcomm's ladder (2 048
//! bytes at least for `pack_direct`, 4 096 for `pack_routed`), so a frame tells only its rung and
//! two frames of one rung are as long as each other when the DIDs are. `unpack` refuses a frame
//! whose sender is proven and whose plaintext is off the ladder.
//!
//! `unpack` is the messaging library's `unpack_proven`: a frame comes back only when its sender is
//! proven, so there is no proof object to read and nothing to forget to check. Every call that
//! reads the clock takes `now`, seconds since the Unix epoch: wasm32 has no system clock, so the
//! wasm layer passes `Date.now()` and the native tests pass a fixed time.

use std::fmt;

use navia_didcomm::did::DIDResolver;
use navia_didcomm::secrets::{
    generate_x25519_key_agreement, Secret, SecretMaterial, SecretType, SecretsResolver,
};
use navia_didcomm::{
    Message, PackEncryptedMetadata, PackEncryptedOptions, PadFloor, PadRequirement, UnpackOptions,
};
use serde_json::{json, Value};
use zeroize::Zeroize;

use crate::error::{Error, Result};
use crate::resolver::{validate_did, LocalDidResolver};
use crate::secrets::{scrub, SealedSecret, SecretStore};
use crate::vault::Vault;

/// The largest packed frame or plaintext message this crate takes, in bytes. A whistle frame is a
/// few kilobytes; this stops a hostile input from making the module allocate without bound.
pub const MAX_MESSAGE_LEN: usize = 8 * 1024 * 1024;

/// The largest frame a pack returns, in bytes: the 4 MiB socket cap of the mediator. JSON escaping
/// and the encryption layers grow a message, so one under [`MAX_MESSAGE_LEN`] can reach it, and a
/// frame the mediator would close the socket on is refused here instead.
pub const MAX_FRAME_LEN: usize = 4 << 20;

/// How long a frame stays valid, in seconds: 30 days, the retention of the mediator's queues.
/// `pack_direct` and `pack_routed` set `expires_time` this far after `now` when the message has
/// none. The same value as the messaging library's `FRAME_TTL_SECS`.
pub const FRAME_TTL_SECS: u64 = 2_592_000;

/// Most routing keys a minted DID names.
const MAX_ROUTING_KEYS: usize = 8;

/// A freshly minted DID with its two secrets already sealed under the vault key.
#[derive(Debug, Clone)]
pub struct SealedDid {
    /// The `did:peer:2` DID.
    pub did: String,
    /// Its secrets, `did#key-1` (Ed25519, authentication) and `did#key-2` (X25519, key
    /// agreement), each sealed under the OVK with `did || 0x00 || kid` as associated data.
    pub sealed_secrets: Vec<SealedSecret>,
}

/// Mints a `did:peer:2` the way the messaging library's `generate_did` does: an Ed25519 verification key
/// and an X25519 key-agreement key, and one `didcomm/v2` service at `service_uri` with
/// `routing_keys`. The secrets come back in the clear, for the caller to seal at once; use
/// [`generate_did`] to get them sealed.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for a service URI that is empty, over 2048 bytes or not a URL, or
/// routing keys that are not valid DIDs; [`Error::Malformed`] if did-peer refuses; navia-didcomm's
/// errors if the key-agreement key cannot be generated.
pub fn mint_did(service_uri: &str, routing_keys: &[String]) -> Result<(String, Vec<Secret>)> {
    use did_peer::{
        DIDPeer, DIDPeerCreateKeys, DIDPeerKeyType, DIDPeerKeys, DIDPeerService, DIDService,
    };

    if service_uri.is_empty()
        || service_uri.len() > crate::resolver::MAX_DID_LEN
        || service_uri.chars().any(char::is_control)
        || url::Url::parse(service_uri).is_err()
    {
        return Err(Error::invalid("service URI is not a URL"));
    }
    if routing_keys.len() > MAX_ROUTING_KEYS {
        return Err(Error::invalid("too many routing keys"));
    }
    for key in routing_keys {
        validate_did(key).map_err(|_| Error::invalid("routing key is not a valid DID"))?;
    }

    // did-peer takes the key-agreement Multikey as given and generates only the Ed25519 key.
    let (agreement_multikey, agreement_jwk) = generate_x25519_key_agreement()?;
    let keys = vec![
        DIDPeerCreateKeys::new(
            DIDPeerKeys::Verification,
            Some(DIDPeerKeyType::Ed25519),
            None,
        ),
        DIDPeerCreateKeys::new(DIDPeerKeys::Encryption, None, Some(agreement_multikey)),
    ];
    let services = vec![DIDPeerService::from(DIDService::new(
        service_uri.to_owned(),
        vec!["didcomm/v2".to_owned()],
        routing_keys.to_vec(),
        None,
    ))];
    let (did, mut created) = DIDPeer::create_peer_did(&keys, Some(&services))
        .map_err(|_| Error::malformed("did:peer could not be created"))?;

    let [verification] = created.as_mut_slice() else {
        created.iter_mut().for_each(|key| key.d.zeroize());
        return Err(Error::malformed(
            "did:peer returned an unexpected number of keys",
        ));
    };
    // did-peer returns only the key it generated, the Ed25519 one; `#key-2` is the X25519 key.
    let secrets = vec![
        Secret {
            id: format!("{did}#key-1"),
            type_: SecretType::JsonWebKey2020,
            secret_material: SecretMaterial::JWK {
                private_key_jwk: json!({
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "d": verification.d,
                    "x": verification.x,
                }),
            },
        },
        Secret {
            id: format!("{did}#key-2"),
            type_: SecretType::JsonWebKey2020,
            secret_material: agreement_jwk,
        },
    ];
    verification.d.zeroize();
    Ok((did, secrets))
}

/// [`mint_did`], with each secret sealed under the vault key before it is returned. No private
/// key leaves this function in the clear.
///
/// # Errors
///
/// Those of [`mint_did`].
pub fn generate_did(
    service_uri: &str,
    routing_keys: &[String],
    vault: &Vault,
) -> Result<SealedDid> {
    let (did, mut secrets) = mint_did(service_uri, routing_keys)?;
    let sealed = secrets
        .iter()
        .map(|secret| SealedSecret::seal(vault, secret))
        .collect::<Result<Vec<_>>>();
    secrets.iter_mut().for_each(scrub);
    Ok(SealedDid {
        did,
        sealed_secrets: sealed?,
    })
}

fn parse_message(msg_json: &str) -> Result<Message> {
    if msg_json.len() > MAX_MESSAGE_LEN {
        return Err(Error::invalid("message is too large"));
    }
    serde_json::from_str(msg_json).map_err(|_| Error::malformed("message is not a DIDComm message"))
}

/// The message of `msg_json` for a pack from `from` to `to` at `now`: `from` is the sender or
/// unset, an empty `to` is `[to]`, and `created_time` and `expires_time` are filled in where they
/// are missing and checked the way a receiver checks them, so a frame that every receiver would
/// refuse is not packed.
fn outgoing(msg_json: &str, from: &str, to: &str, now: u64) -> Result<Message> {
    validate_did(from)?;
    validate_did(to)?;
    let mut msg = parse_message(msg_json)?;
    if msg.from.as_deref().is_some_and(|msg_from| msg_from != from) {
        return Err(Error::invalid("the message's `from` is not the sender DID"));
    }
    msg.from = Some(from.to_owned());
    if msg.to.as_ref().is_none_or(Vec::is_empty) {
        msg.to = Some(vec![to.to_owned()]);
    }
    msg.created_time.get_or_insert(now);
    msg.expires_time
        .get_or_insert(now.saturating_add(FRAME_TTL_SECS));
    msg.check_times(now, UnpackOptions::default().future_skew_secs)
        .map_err(|_| Error::invalid("created_time or expires_time is not current"))?;
    Ok(msg)
}

/// Refuses a frame over the socket cap of the mediator ([`MAX_FRAME_LEN`]).
fn check_frame_len(frame: &str) -> Result<()> {
    if frame.len() > MAX_FRAME_LEN {
        return Err(Error::invalid("packed frame is over 4 MiB"));
    }
    Ok(())
}

/// navia-didcomm's `pack_encrypted`. It never signs: no Nyx frame carries a signature.
async fn pack_encrypted(
    msg: &Message,
    to: &[&str],
    from: Option<&str>,
    options: &PackEncryptedOptions,
    did_resolver: &dyn DIDResolver,
    secrets_resolver: &dyn SecretsResolver,
) -> Result<Vec<(String, PackEncryptedMetadata)>> {
    msg.pack_encrypted(to, from, None, did_resolver, secrets_resolver, options)
        .await
        .map_err(Error::from)
}

/// The one frame a pack for a single recipient yields.
fn single(
    results: Vec<(String, PackEncryptedMetadata)>,
) -> Result<(String, PackEncryptedMetadata)> {
    let mut results = results.into_iter();
    match (results.next(), results.next()) {
        (Some(result), None) => Ok(result),
        _ => Err(Error::malformed(
            "pack_encrypted did not return exactly one frame for one recipient",
        )),
    }
}

/// Packs `msg_json` from `from` to the one recipient `to` at `now`: authcrypt, no forward and no
/// signature. The frame goes to the recipient as it is, even when its DID document names routing
/// keys: it is the frame an AUTH or an advertise message is, addressed to the mediator itself.
///
/// `created_time` is set to `now` and `expires_time` to `now` + [`FRAME_TTL_SECS`] when the
/// message has none. The message is padded to a rung of the ladder, 2 048 bytes at least.
///
/// # Errors
///
/// [`Error::Malformed`] for a message that does not parse or a DID that is not well-formed;
/// [`Error::InvalidArgument`] for an oversized message or frame, a `from` in the message that is
/// another DID than `from`, a message that has a `pad` member of its own, or times a receiver
/// would refuse; navia-didcomm's errors otherwise,
/// with [`Error::SecretNotFound`]-class kinds when `secrets` lacks `from`'s keys.
pub async fn pack_direct(
    msg_json: &str,
    from: &str,
    to: &str,
    secrets: &SecretStore,
    now: u64,
) -> Result<String> {
    pack_direct_with(msg_json, from, to, &LocalDidResolver, secrets, now).await
}

/// [`pack_direct`] over any resolvers: the tests' seam.
///
/// # Errors
///
/// As [`pack_direct`].
pub async fn pack_direct_with(
    msg_json: &str,
    from: &str,
    to: &str,
    did_resolver: &dyn DIDResolver,
    secrets_resolver: &dyn SecretsResolver,
    now: u64,
) -> Result<String> {
    let msg = outgoing(msg_json, from, to, now)?;
    let results = pack_encrypted(
        &msg,
        &[to],
        Some(from),
        &PackEncryptedOptions {
            pad: Some(PadFloor::Control),
            ..PackEncryptedOptions::no_forward()
        },
        did_resolver,
        secrets_resolver,
    )
    .await?;
    let (frame, _) = single(results)?;
    check_frame_len(&frame)?;
    Ok(frame)
}

/// A frame sealed by [`pack_routed`], with what the sender needs to deliver it and to match the
/// mediator's answer.
#[derive(Clone, PartialEq, Eq)]
pub struct Packed {
    /// The frame, a `routing/2.0/forward` for the recipient's mediator.
    pub frame: String,
    /// The id of the forward: the id of the ACK or NACK the mediator answers with.
    pub ack_id: String,
    /// The service endpoint of the recipient's DID document, which names the mediator to deliver
    /// `frame` to.
    pub service_endpoint: String,
}

/// Prints the size of the frame only: the ids and the endpoint stay out of logs.
impl fmt::Debug for Packed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Packed")
            .field("frame_len", &self.frame.len())
            .finish_non_exhaustive()
    }
}

/// Packs `msg_json` from `from` to the one recipient `to` at `now` as a sealed-sender frame: the
/// message is authcrypted from `from` to `to`, that frame is anoncrypted to `to` again, and the
/// result is the attachment of a `routing/2.0/forward` anoncrypted to the routing key in `to`'s
/// DID document. The mediator that opens the forward finds no sender in it, and nothing is signed.
///
/// The route is the one navia-didcomm derives from the recipient's DID document; exactly one
/// routing key is supported. `created_time` and `expires_time` are stamped as in [`pack_direct`].
/// The message is padded before the authcrypt to a rung of the ladder, 4 096 bytes at least; the
/// forward is not padded, and its length is the rung's plus an overhead that depends on the
/// lengths of the DIDs and the routing key.
///
/// # Errors
///
/// As [`pack_direct`], and [`Error::NotRoutable`] when `to` has no routing key or no service in its
/// DID document, so no mediator can take the frame, and [`Error::Unsupported`] when it names more
/// than one routing key, so the frame would need more than one forward.
pub async fn pack_routed(
    msg_json: &str,
    from: &str,
    to: &str,
    secrets: &SecretStore,
    now: u64,
) -> Result<Packed> {
    pack_routed_with(msg_json, from, to, &LocalDidResolver, secrets, now).await
}

/// [`pack_routed`] over any resolvers: the tests' seam.
///
/// # Errors
///
/// As [`pack_routed`].
pub async fn pack_routed_with(
    msg_json: &str,
    from: &str,
    to: &str,
    did_resolver: &dyn DIDResolver,
    secrets_resolver: &dyn SecretsResolver,
    now: u64,
) -> Result<Packed> {
    let msg = outgoing(msg_json, from, to, now)?;
    let results = pack_encrypted(
        &msg,
        &[to],
        Some(from),
        &PackEncryptedOptions {
            protect_sender: true,
            forward: true,
            use_routing_multi: false,
            pad: Some(PadFloor::Peer),
            ..PackEncryptedOptions::default()
        },
        did_resolver,
        secrets_resolver,
    )
    .await?;

    let (frame, metadata) = single(results)?;
    let Some(service) = metadata.messaging_service else {
        return Err(Error::NotRoutable(
            "the recipient's DID document names no routing key".to_owned(),
        ));
    };
    // The forward ids come first and the message id last, so one routing key is two ids.
    let [ack_id, _] = <[String; 2]>::try_from(metadata.message_ids).map_err(|_| {
        Error::Unsupported(
            "the recipient's DID document names more than one routing key".to_owned(),
        )
    })?;
    check_frame_len(&frame)?;

    Ok(Packed {
        frame,
        ack_id,
        service_endpoint: service.service_endpoint,
    })
}

/// How an unpacked message reached the app.
///
/// [`unpack`] returns only [`Channel::Bare`]. [`Channel::Ratchet`] marks a message that came out
/// of a `navia-ratchet` session, so the app can refuse a message type that must travel inside the
/// ratchet when it arrives bare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Channel {
    /// The frame was a sealed-sender DIDComm message with no ratchet layer.
    Bare,
    /// The message came out of a ratchet session.
    Ratchet,
}

/// A message [`unpack`] returned: its sender is proven and its time fields are set and current.
#[derive(Clone, PartialEq)]
pub struct UnpackedMessage {
    /// The message id.
    pub id: String,
    /// The message type URI.
    pub msg_type: String,
    /// The body as text: a JSON string body verbatim, any other value as compact JSON text.
    pub body: String,
    /// The sender DID: the DID of the key that authcrypted the frame, checked against the
    /// message's own `from`. Never empty.
    pub from: String,
    /// The recipient DIDs.
    pub to: Vec<String>,
    /// Seconds since the Unix epoch.
    pub created_time: u64,
    /// Seconds since the Unix epoch, after `now` when [`unpack`] returned.
    pub expires_time: u64,
    /// Always [`Channel::Bare`] from [`unpack`].
    pub channel: Channel,
}

/// Prints sizes only: the body is the plaintext and the ids and DIDs identify the parties.
impl fmt::Debug for UnpackedMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnpackedMessage")
            .field("body_len", &self.body.len())
            .field("to_len", &self.to.len())
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// A message body as text: a JSON string verbatim, any other value as its compact JSON text.
fn body_to_text(body: Value) -> String {
    match body {
        Value::String(text) => text,
        other => other.to_string(),
    }
}

/// Unpacks a DIDComm frame at `now` and returns its message only when the sender is proven: the
/// frame is authcrypted, the message's `from` is the DID of the key that authcrypted it, and
/// `created_time` and `expires_time` are present and current (`created_time` at most 24 hours
/// ahead). A frame sealed by [`pack_routed`] is proven once the forward is opened and its
/// attachment is passed here. The forward is not unwrapped. The `pad` member is removed, and a
/// frame whose plaintext is not on the ladder is refused: a packer that forgot to pad is an
/// error, not a leak.
///
/// # Errors
///
/// [`Error::InvalidArgument`] for an oversized frame; navia-didcomm's errors otherwise, kind
/// preserved: `sender_not_proven` (permanent: the frame can be dropped), `expired` (dropped by
/// design, on the clock `now` names), `not_yet_valid` (`created_time` more than 24 hours ahead of
/// `now`: it unpacks once the clock catches up, so leave it for redelivery), `malformed`
/// (a message with a proven sender that lacks a time field or is not padded to the ladder
/// included), `secret_not_found`,
/// `unsupported`, `did_not_resolved` and the rest.
pub async fn unpack(packed: &str, secrets: &SecretStore, now: u64) -> Result<UnpackedMessage> {
    unpack_with(packed, &LocalDidResolver, secrets, now).await
}

/// [`unpack`] over any resolvers: the tests' seam.
///
/// # Errors
///
/// As [`unpack`].
pub async fn unpack_with(
    packed: &str,
    did_resolver: &dyn DIDResolver,
    secrets_resolver: &dyn SecretsResolver,
    now: u64,
) -> Result<UnpackedMessage> {
    if packed.len() > MAX_MESSAGE_LEN {
        return Err(Error::invalid("frame is too large"));
    }
    let (message, metadata) = Message::unpack(
        packed,
        did_resolver,
        secrets_resolver,
        &UnpackOptions {
            now: Some(now),
            pad: PadRequirement::Required,
            ..UnpackOptions::default()
        },
    )
    .await?;

    // Check the proof again where the sender and the times leave their options: an
    // `UnpackedMessage` that exists has a proven `from` and both time fields.
    let (Some(from), true) = (message.from, metadata.sender_proven) else {
        return Err(Error::from(navia_didcomm::error::Error::msg(
            navia_didcomm::error::ErrorKind::SenderNotProven,
            "the sender is not proven",
        )));
    };
    let (Some(created_time), Some(expires_time)) = (message.created_time, message.expires_time)
    else {
        return Err(Error::malformed(
            "created_time and expires_time are required",
        ));
    };
    Ok(UnpackedMessage {
        id: message.id,
        msg_type: message.type_,
        body: body_to_text(message.body),
        from,
        to: message.to.unwrap_or_default(),
        created_time,
        expires_time,
        channel: Channel::Bare,
    })
}
