//! The local DID resolver: what it resolves, and that nothing hostile gets past its validation
//! into did-peer, where a panic would trap the wasm instance.

#[macro_use]
mod common;

use navia_didcomm::did::{DIDResolver, ServiceKind, VerificationMaterial, VerificationMethodType};
use navia_didcomm::error::ErrorKind;
use navia_didcomm::secrets::SecretMaterial;
use navia_wasm::messaging::mint_did;
use navia_wasm::resolver::{validate_did, LocalDidResolver};

// Key vectors from navia-didcomm's src/utils/did.rs tests, as the messaging library's resolver tests use.
const X25519_MULTIBASE: &str = "z6LSbysY2xFMRpGMhb7tFTLMpeuPRaqaWM1yECx2AtzE3KCc";
const ED25519_MULTIBASE: &str = "z6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V";

both_targets! {
    async fn a_minted_did_peer_resolves_with_its_keys_and_service() {
        let mediator = format!("did:peer:2.Ez{}.Vz{}", &X25519_MULTIBASE[1..], &ED25519_MULTIBASE[1..]);
        let (did, secrets) = mint_did("https://gateway.test/didcomm", std::slice::from_ref(&mediator)).unwrap();
        assert_eq!(secrets.len(), 2);
        assert!(validate_did(&did).is_ok(), "{did}");
        // The key agreement key is an X25519 Multikey, and its secret is an OKP JWK on that curve.
        assert!(did.contains(".Ez6LS"), "{did}");
        let curves: Vec<(String, String)> = secrets
            .iter()
            .map(|secret| match &secret.secret_material {
                SecretMaterial::JWK { private_key_jwk } => (
                    private_key_jwk["kty"].as_str().unwrap().to_owned(),
                    private_key_jwk["crv"].as_str().unwrap().to_owned(),
                ),
                other => panic!("not a JWK: {other:?}"),
            })
            .collect();
        assert_eq!(
            curves,
            [("OKP".to_owned(), "Ed25519".to_owned()), ("OKP".to_owned(), "X25519".to_owned())]
        );

        let doc = LocalDidResolver.resolve(&did).await.unwrap().expect("a document");
        assert_eq!(doc.id, did);
        assert_eq!(doc.authentication, [format!("{did}#key-1")]);
        assert_eq!(doc.key_agreement, [format!("{did}#key-2")]);
        assert_eq!(doc.verification_method.len(), 2);
        // The X25519 key agreement key comes back as a Multikey, the way the messaging library maps it.
        let key_2 = doc.verification_method.iter().find(|vm| vm.id.ends_with("#key-2")).unwrap();
        assert!(matches!(key_2.type_, VerificationMethodType::X25519KeyAgreementKey2020));
        assert!(matches!(key_2.verification_material, VerificationMaterial::Multibase { .. }));
        let [service] = doc.service.as_slice() else { panic!("one service") };
        let ServiceKind::DIDCommMessaging { value } = &service.service_endpoint else {
            panic!("a DIDCommMessaging service");
        };
        assert_eq!(value.uri, "https://gateway.test/didcomm");
        assert_eq!(value.routing_keys, [mediator]);
    }
}

both_targets! {
    async fn the_mediators_hand_written_did_peer_and_did_key_resolve() {
        let did_peer = format!("did:peer:2.E{X25519_MULTIBASE}.V{ED25519_MULTIBASE}");
        let doc = LocalDidResolver.resolve(&did_peer).await.unwrap().unwrap();
        assert_eq!(doc.key_agreement, [format!("{did_peer}#key-1")]);
        assert_eq!(doc.authentication, [format!("{did_peer}#key-2")]);

        let did_key = format!("did:key:{ED25519_MULTIBASE}");
        let doc = LocalDidResolver.resolve(&did_key).await.unwrap().unwrap();
        assert_eq!(doc.id, did_key);
        assert_eq!(doc.key_agreement.len(), 1, "the X25519 key derived from the Ed25519 one");
        assert_eq!(doc.verification_method.len(), 2);

        // did:peer numalgo 0 is a did:key.
        let numalgo0 = format!("did:peer:0{ED25519_MULTIBASE}");
        let doc = LocalDidResolver.resolve(&numalgo0).await.unwrap().unwrap();
        assert_eq!(doc.verification_method.len(), 2);
    }
}

both_targets! {
    async fn other_methods_are_refused_without_a_lookup() {
        for did in ["did:web:example.com", "did:pkh:eip155:1:0xab", "did:unknown:x", "did:PEER:2", "not-a-did", "did:peer", ""] {
            let err = LocalDidResolver.resolve(did).await.expect_err(did);
            assert_eq!(err.kind(), ErrorKind::Unsupported, "{did:?}: {err}");
        }
        // Another numalgo is unsupported, not malformed.
        let err = LocalDidResolver.resolve("did:peer:1zQmabc").await.unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Unsupported);
    }
}

/// DIDs that make did-peer or the base58 decoder behind did:key panic when they are handed over
/// unchecked (the messaging library guards them with `catch_unwind`; a wasm module cannot).
fn hostile_dids() -> Vec<String> {
    let ones = "1".repeat(133);
    vec![
        "did:peer:2".to_owned(),
        "did:peer:2.".to_owned(),
        "did:peer:2.V".to_owned(),
        "did:peer:2.Vz".to_owned(),
        "did:peer:2.Vz6".to_owned(),
        "did:peer:2.Xz6MkqRYqQiSgvZQdnBytw86Qbs2ZWUkGv22od935YF4s8M7V".to_owned(),
        "did:peer:2.S".to_owned(),
        "did:peer:2.SeyJ".to_owned(),
        "did:peer:2.S!!!!".to_owned(),
        format!("did:key:z{ones}"),
        format!("did:peer:2.Vz{ones}"),
        format!("did:peer:2.Ez{ones}"),
        format!("did:peer:0z{ones}"),
        "did:key:z".to_owned(),
        "did:key:z6".to_owned(),
        "did:key:z1".to_owned(),
        "did:key:zQ3sh".to_owned(),
        "did:key:z6Mk".to_owned(),
        "did:key:\u{e9}".to_owned(),
        format!("did:key:z{}", "z".repeat(3000)),
        format!("did:peer:2.Vz{}", "6".repeat(5000)),
        format!("did:peer:2.{}", "Vz6Mk.".repeat(500)),
    ]
}

both_targets! {
    async fn hostile_dids_are_errors_and_never_panics() {
        for did in hostile_dids() {
            let shown: String = did.chars().take(60).collect();
            assert!(validate_did(&did).is_err(), "{shown}");
            let err = LocalDidResolver.resolve(&did).await.expect_err(&shown);
            assert!(
                matches!(err.kind(), ErrorKind::Malformed | ErrorKind::Unsupported),
                "{shown}: {err}"
            );
        }
    }
}

both_targets! {
    async fn well_formed_but_odd_dids_resolve_or_fail_without_panicking() {
        // Passes the syntax check ("{}" and "[]" as services, an Ed25519 key as encryption key),
        // so did-peer runs on it: any outcome but a panic is fine.
        let odd = [
            "did:peer:2.Se30".to_owned(),
            "did:peer:2.SW10".to_owned(),
            format!("did:peer:2.Ez{}", &ED25519_MULTIBASE[1..]),
            format!("did:peer:2.Vz{}", &X25519_MULTIBASE[1..]),
            format!("did:peer:2.Vz{0}.Vz{0}.Ez{0}", &ED25519_MULTIBASE[1..]),
        ];
        for did in odd {
            assert!(validate_did(&did).is_ok(), "{did}");
            let _ = LocalDidResolver.resolve(&did).await;
        }
    }
}

both_targets! {
    async fn a_syntax_check_that_passes_never_traps_did_peer() {
        // Deterministic mutation fuzzing around one real DID: every outcome is Ok or Err; a panic
        // inside did-peer would fail this test natively and trap the instance in the browser.
        let (base, _) = mint_did(
            "https://gateway.test/didcomm",
            &[format!("did:peer:2.Ez{}.Vz{}", &X25519_MULTIBASE[1..], &ED25519_MULTIBASE[1..])],
        )
        .unwrap();
        let alphabet: Vec<char> =
            "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz_-.:=ESVz0lIO".chars().collect();
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut passed = 0usize;
        for _ in 0..1500 {
            let mut chars: Vec<char> = base.chars().collect();
            for _ in 0..(1 + next() % 4) {
                let at = (next() as usize) % chars.len();
                match next() % 3 {
                    0 => chars[at] = alphabet[(next() as usize) % alphabet.len()],
                    1 => {
                        chars.remove(at);
                    }
                    _ => chars.insert(at, alphabet[(next() as usize) % alphabet.len()]),
                }
            }
            if next() % 7 == 0 {
                chars.truncate((next() as usize) % chars.len().max(1));
            }
            let did: String = chars.into_iter().collect();
            if validate_did(&did).is_ok() {
                passed += 1;
            }
            let _ = LocalDidResolver.resolve(&did).await;
        }
        // The mutations are not all caught by the syntax check, so the resolver ran on some.
        assert!(passed > 0);
    }
}

both_targets! {
    async fn minting_validates_what_it_is_given() {
        assert!(mint_did("", &[]).is_err());
        assert!(mint_did("not a url", &[]).is_err());
        assert!(mint_did("https://x.test/\n", &[]).is_err());
        assert!(mint_did("https://x.test", &["did:web:evil.test".to_owned()]).is_err());
        assert!(mint_did("https://x.test", &vec!["x".to_owned(); 9]).is_err());
        assert!(mint_did(&format!("https://x.test/{}", "a".repeat(3000)), &[]).is_err());
        assert!(mint_did("https://x.test", &[]).is_ok());
    }
}
