//! Helpers the integration tests share: a mediator and peers that sit outside the FFI.
//!
//! `DidComInterface::unpack` returns a message only when its sender is proven, so it cannot play
//! the mediator, which opens a forward that has no sender, and it cannot pack the hostile frames
//! the tests refuse. Both are raw messaging library stores here, built on their own runtime.

// Each test binary uses part of this module, and the compiler counts the rest as dead code.
#![allow(dead_code)]

use affinidi_did_resolver_cache_sdk::{config::DIDCacheConfigBuilder, DIDCacheClient};
use async_trait::async_trait;
use navia_didcomm::did::{DIDDoc, DIDResolver};
use navia_didcomm::{
    AttachmentData, Message as WireMessage, PackEncryptedOptions, PadFloor, UnpackMetadata,
};
use navia_messaging::messaging::DidcommMessaging;
use navia_messaging::resolvers::did::AskarDIDResolver;
use navia_messaging::resolvers::secrets::AskarSecretsResolver;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;
use tokio::runtime::Runtime;

pub const MSG_TYPE: &str = "https://didcomm.org/basicmessage/2.0/message";
pub const FORWARD_TYPE: &str = "https://didcomm.org/routing/2.0/forward";

/// The service uri of the DIDs the tests mint: the mediator's origin.
pub const MEDIATOR_URI: &str = "https://mediator.example.com";

/// How long a frame stays valid, in seconds: the same 30 days `pack_direct` and `pack_routed` set.
pub const TTL: u64 = 2_592_000;

/// Seconds since the Unix epoch.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs()
}

/// A raw messaging library store on its own runtime, with the DID minted in it.
///
/// Fields drop in declaration order, so the store closes before its runtime.
pub struct Peer {
    pub messaging: DidcommMessaging,
    pub did: String,
    _dir: TempDir,
    runtime: Runtime,
}

impl Peer {
    /// A store keyed by `seed` and a DID at `MEDIATOR_URI` that names `routing_keys`.
    pub fn new(seed: u8, routing_keys: Vec<String>) -> Self {
        let runtime = Runtime::new().expect("a runtime");
        let dir = TempDir::new().expect("a temp dir");
        let db_path = dir.path().join("peer.db").to_string_lossy().to_string();
        let store_key =
            askar_storage::generate_raw_store_key(Some(&[seed; 32])).expect("store key");

        let (messaging, did) = runtime.block_on(async {
            let messaging = DidcommMessaging::provision_sqlite(&db_path, store_key)
                .await
                .expect("provision the store");
            let did = messaging
                .generate_did(MEDIATOR_URI.to_string(), routing_keys)
                .await
                .expect("generate the DID");
            (messaging, did)
        });

        Peer {
            messaging,
            did,
            _dir: dir,
            runtime,
        }
    }

    /// A second DID minted in this peer's store, so the store holds the secrets of two DIDs and
    /// can authcrypt as one and sign as the other.
    pub fn another_did(&self) -> String {
        self.runtime.block_on(async {
            self.messaging
                .generate_did(MEDIATOR_URI.to_string(), vec![])
                .await
                .expect("generate a second DID")
        })
    }

    /// A message from this peer to `to`, valid now: both time fields set, the way `pack_direct`
    /// and `pack_routed` stamp one.
    pub fn message(&self, to: &str, body: Value) -> WireMessage {
        WireMessage::build("peer-msg".to_string(), MSG_TYPE.to_string(), body)
            .from(self.did.clone())
            .to(to.to_string())
            .created_time(now())
            .expires_time(now() + TTL)
            .finalize()
    }

    /// Packs `msg` with navia-didcomm's `pack_encrypted` for `from` (`None` is anoncrypt) and
    /// `sign_by`, with no forward. The messaging library has no `sign_by`: no Nyx frame is signed, so
    /// the signed frames here are the hostile ones. A frame with a sender is padded to the ladder
    /// like the ones `pack_direct` makes, so that it reaches the check a test aims at and not the
    /// refusal of an unpadded frame; an anoncrypt frame is a forward's shape and is not padded.
    pub fn pack(
        &self,
        msg: &WireMessage,
        to: &str,
        from: Option<&str>,
        sign_by: Option<&str>,
    ) -> String {
        self.pack_with(msg, to, from, sign_by, None, from.map(|_| PadFloor::Peer))
    }

    /// `pack`, with `lying` answering for one DID if it is set (see `LyingResolver`) and `pad` as
    /// the pad floor of the frame.
    fn pack_with(
        &self,
        msg: &WireMessage,
        to: &str,
        from: Option<&str>,
        sign_by: Option<&str>,
        lying: Option<(&str, &str)>,
        pad: Option<PadFloor>,
    ) -> String {
        let packed = self.runtime.block_on(async {
            let client = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .expect("a DID resolver");
            let resolver = LyingResolver {
                inner: AskarDIDResolver::new(client),
                lying: lying.map(|(claimed, keys_of)| (claimed.to_string(), keys_of.to_string())),
            };
            msg.pack_encrypted(
                &[to],
                from,
                sign_by,
                &resolver,
                &AskarSecretsResolver::new(self.messaging.db.clone()),
                &PackEncryptedOptions {
                    pad,
                    ..PackEncryptedOptions::no_forward()
                },
            )
            .await
            .expect("the peer packs")
        });
        let (frame, _metadata) = packed.into_iter().next().expect("one frame");
        frame
    }

    /// `msg` authcrypted from this peer to `to`.
    pub fn authcrypt(&self, msg: &WireMessage, to: &str) -> String {
        self.pack(msg, to, Some(&self.did), None)
    }

    /// `msg` authcrypted from this peer to `to` with `pad` as the pad floor: `None` makes the
    /// frame a packer that forgot to pad would send.
    pub fn authcrypt_padded(&self, msg: &WireMessage, to: &str, pad: Option<PadFloor>) -> String {
        self.pack_with(msg, to, Some(&self.did), None, None, pad)
    }

    /// An authcrypt frame from this peer's key whose message names `claimed` as `from`.
    ///
    /// navia-didcomm refuses to pack a `from` that is not the sender, so the frame is packed
    /// "from" `claimed` with a DID resolver that answers for `claimed` with this peer's own key
    /// agreement key. The frame's `skid` is then this peer's key id, and the message says
    /// `claimed`: what a hand-built forgery looks like on the wire.
    pub fn forged_authcrypt(&self, msg: &WireMessage, claimed: &str, to: &str) -> String {
        let msg = WireMessage {
            from: Some(claimed.to_string()),
            ..msg.clone()
        };
        self.pack_with(
            &msg,
            to,
            Some(claimed),
            None,
            Some((claimed, &self.did)),
            Some(PadFloor::Peer),
        )
    }

    /// Unpacks a frame the way a mediator does: no sender required, a forward left as it is.
    pub fn unpack_any(&self, frame: &str) -> (WireMessage, UnpackMetadata) {
        self.runtime
            .block_on(self.messaging.unpack_any(frame))
            .expect("unpack_any")
    }
}

/// Resolves every DID as the real resolver does, except the DID `lying` names as its first
/// element: that one answers with the document of the second, under the first's id, so its
/// verification methods and key agreement list name the second's key ids.
struct LyingResolver {
    inner: AskarDIDResolver,
    lying: Option<(String, String)>,
}

#[async_trait]
impl DIDResolver for LyingResolver {
    async fn resolve(&self, did: &str) -> navia_didcomm::error::Result<Option<DIDDoc>> {
        match &self.lying {
            Some((claimed, keys_of)) if did == claimed => {
                Ok(self.inner.resolve(keys_of).await?.map(|doc| DIDDoc {
                    id: claimed.clone(),
                    ..doc
                }))
            }
            _ => self.inner.resolve(did).await,
        }
    }
}

/// A mediator: a peer whose DID the others name as their routing key.
pub struct Mediator {
    peer: Peer,
}

impl Mediator {
    pub fn new() -> Self {
        Mediator {
            peer: Peer::new(99, vec![]),
        }
    }

    /// The mediator's DID, the routing key of the DIDs that use it.
    pub fn did(&self) -> &str {
        &self.peer.did
    }

    /// What a mediator does with a frame it is sent: opens the forward and reads its `next` and
    /// its one attachment, which is the frame for the recipient. It reads no sender.
    ///
    /// Returns the forward message and the attachment as the string the recipient unpacks.
    pub fn open_forward(&self, frame: &str) -> (WireMessage, String) {
        let (forward, metadata) = self.peer.unpack_any(frame);
        assert!(!metadata.sender_proven, "a mediator learns no sender");
        assert_eq!(forward.type_, FORWARD_TYPE);

        let attachments = forward.attachments.as_deref().expect("an attachment");
        let [attachment] = attachments else {
            panic!(
                "a forward carries one attachment, got {}",
                attachments.len()
            );
        };
        let AttachmentData::Json { value } = &attachment.data else {
            panic!("the frame is attached as JSON");
        };
        let inner = value.json.to_string();
        (forward, inner)
    }
}

/// The protected header of a JWE frame, decoded.
pub fn protected_header(frame: &str) -> Value {
    let frame: Value = serde_json::from_str(frame).expect("a frame is JSON");
    let protected = frame["protected"].as_str().expect("a protected header");
    serde_json::from_slice(&base64url_decode(protected)).expect("the header is JSON")
}

/// The inverse of unpadded base64url encoding.
pub fn base64url_decode(text: &str) -> Vec<u8> {
    const BASE64URL: &[u8; 64] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let sextets: Vec<u32> = text
        .bytes()
        .map(|c| {
            BASE64URL
                .iter()
                .position(|&b| b == c)
                .expect("a base64url character") as u32
        })
        .collect();
    sextets
        .chunks(4)
        .flat_map(|chunk| {
            let bits = chunk
                .iter()
                .enumerate()
                .fold(0u32, |bits, (i, &sextet)| bits | (sextet << (18 - 6 * i)));
            (0..chunk.len() - 1).map(move |i| (bits >> (16 - 8 * i)) as u8)
        })
        .collect()
}

/// The JSON of a message, to put in a frame as plaintext.
pub fn plaintext(msg: &WireMessage) -> String {
    json!(msg).to_string()
}
