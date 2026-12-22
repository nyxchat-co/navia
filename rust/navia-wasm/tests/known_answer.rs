//! Known-answer tests: the DIDComm test vectors of navia-didcomm
//! (`src/test_vectors/{encrypted,secrets/bob,did_doc/alice}.rs`, copied into
//! `tests/fixtures/didcomm_vectors.json`) unpacked with navia-didcomm, and through navia-wasm's own
//! entry point where its rules apply.
//!
//! They run natively (`cargo test`) and in headless Chrome (`wasm-pack test --headless --chrome`).
//! In the browser they prove that the curves and ciphers of askar-crypto (X25519, P-256, ECDH-ES,
//! ECDH-1PU, A256CBC-HS512, XC20P, EdDSA) give the same answers on wasm32 as on the host.

use navia_didcomm::did::resolvers::ExampleDIDResolver;
use navia_didcomm::did::DIDDoc;
use navia_didcomm::secrets::resolvers::ExampleSecretsResolver;
use navia_didcomm::secrets::Secret;
use navia_didcomm::{Message, SenderRequirement, UnpackMetadata, UnpackOptions};
use navia_wasm::messaging::unpack_with;
use serde_json::Value;

#[macro_use]
mod common;

const VECTORS: &str = include_str!("fixtures/didcomm_vectors.json");

/// A time inside the vectors' validity: their messages are the spec's, with `created_time`
/// 1516269022 and `expires_time` 1516385931.
const NOW: u64 = 1_516_300_000;

struct Vectors(Value);

impl Vectors {
    fn load() -> Self {
        Self(serde_json::from_str(VECTORS).expect("the vectors are JSON"))
    }

    fn frame(&self, name: &str) -> String {
        self.0[name].as_str().expect("a frame").to_owned()
    }

    fn resolver(&self) -> ExampleDIDResolver {
        let docs: Vec<DIDDoc> = ["alice_doc", "bob_doc"]
            .iter()
            .map(|name| serde_json::from_value(self.0[name].clone()).expect("a DID document"))
            .collect();
        ExampleDIDResolver::new(docs)
    }

    fn bob(&self) -> ExampleSecretsResolver {
        let secrets: Vec<Secret> =
            serde_json::from_value(self.0["bob_secrets"].clone()).expect("secrets");
        ExampleSecretsResolver::new(secrets)
    }

    /// Unpacks a vector with navia-didcomm, taking a frame whose sender is not proven, to read its
    /// metadata.
    async fn open(&self, name: &str) -> (Message, UnpackMetadata) {
        Message::unpack(
            &self.frame(name),
            &self.resolver(),
            &self.bob(),
            &UnpackOptions {
                sender: SenderRequirement::AllowAnonymous,
                now: Some(NOW),
                ..UnpackOptions::default()
            },
        )
        .await
        .unwrap_or_else(|err| panic!("{name}: {err}"))
    }
}

fn assert_simple_message(message: &Message) {
    assert_eq!(message.id, "1234567890");
    assert_eq!(
        message.type_,
        "http://example.com/protocols/lets_do_lunch/1.0/proposal"
    );
    assert_eq!(message.body["messagespecificattribute"], "and its value");
}

both_targets! {
    async fn authcrypt_x25519_unpacks_and_proves_its_sender() {
        let v = Vectors::load();
        let (message, metadata) = v.open("auth_x25519").await;
        assert_simple_message(&message);
        assert_eq!(message.from.as_deref(), Some("did:example:alice"));
        assert!(metadata.sender_proven);
        assert_eq!(
            metadata.encrypted_from_kid.as_deref(),
            Some("did:example:alice#key-x25519-1")
        );
        assert!(metadata.sign_from.is_none());
        assert_eq!(metadata.encrypted_to_kids.as_ref().map(Vec::len), Some(3));
    }
}

both_targets! {
    async fn authcrypt_p256_signed_unpacks_and_proves_its_sender() {
        let v = Vectors::load();
        let (message, metadata) = v.open("auth_p256_signed").await;
        assert_simple_message(&message);
        assert!(metadata.sender_proven);
        assert_eq!(
            metadata.encrypted_from_kid.as_deref(),
            Some("did:example:alice#key-p256-1")
        );
        assert_eq!(metadata.sign_from.as_deref(), Some("did:example:alice#key-1"));
        assert_eq!(metadata.encrypted_to_kids.as_ref().map(Vec::len), Some(2));
    }
}

both_targets! {
    async fn anoncrypt_x25519_and_p256_unpack_and_prove_nobody() {
        let v = Vectors::load();
        for name in ["anon_x25519", "anon_p256"] {
            let (message, metadata) = v.open(name).await;
            assert_simple_message(&message);
            // Anoncrypt has no sender key, so the plaintext `from` proves nothing: it is removed.
            assert!(!metadata.sender_proven, "{name}");
            assert!(message.from.is_none(), "{name}");
        }
    }
}

both_targets! {
    async fn the_entry_point_refuses_the_authcrypt_vectors_for_their_size_and_the_rest_for_their_sender() {
        let v = Vectors::load();
        // The spec's authcrypt vectors prove their sender (above), but they are not padded: a Nyx
        // packer pads, so the entry point refuses a proven sender whose plaintext is off the size
        // ladder. A packer that forgot to pad is an error, not a leak.
        for name in ["auth_x25519", "auth_p256_signed"] {
            let err = unpack_with(&v.frame(name), &v.resolver(), &v.bob(), NOW)
                .await
                .expect_err(name);
            assert_eq!(err.kind(), "malformed", "{name}: {err}");
            assert!(err.to_string().contains("padded size"), "{name}: {err}");
        }
        // Anoncrypt: no sender, which is not the size check's business.
        for name in ["anon_x25519", "anon_p256"] {
            let err = unpack_with(&v.frame(name), &v.resolver(), &v.bob(), NOW)
                .await
                .expect_err(name);
            assert_eq!(err.kind(), "sender_not_proven", "{name}: {err}");
        }
    }
}

both_targets! {
    async fn a_frame_for_other_keys_does_not_unpack() {
        let v = Vectors::load();
        let nobody = ExampleSecretsResolver::new(Vec::new());
        let err = unpack_with(&v.frame("auth_x25519"), &v.resolver(), &nobody, NOW)
            .await
            .expect_err("no keys");
        assert_eq!(err.kind(), "secret_not_found", "{err}");
    }
}

both_targets! {
    async fn a_tampered_frame_does_not_unpack() {
        let v = Vectors::load();
        let mut frame: Value = serde_json::from_str(&v.frame("auth_x25519")).unwrap();
        // Flip one character of the ciphertext.
        let ct = frame["ciphertext"].as_str().unwrap().to_owned();
        let mut chars: Vec<char> = ct.chars().collect();
        chars[10] = if chars[10] == 'A' { 'B' } else { 'A' };
        frame["ciphertext"] = Value::String(chars.into_iter().collect());
        let result = unpack_with(&frame.to_string(), &v.resolver(), &v.bob(), NOW).await;
        assert!(result.is_err());
    }
}
