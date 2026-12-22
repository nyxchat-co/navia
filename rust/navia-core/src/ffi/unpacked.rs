//! Conversion of an unpacked frame into the FFI message
//!
//! `DidComInterface::unpack` unpacks with `unpack_proven`, which returns only a message whose
//! sender is proven, and hands navia-didcomm's plaintext message and its `UnpackMetadata` to
//! [`UnpackedMessage::from_unpacked`]. The conversion checks the same facts again where it
//! unwraps the options they stand behind, so an `UnpackedMessage` that exists has a proven
//! `from` and both time fields, whatever the layer below returned.

use crate::error::{NaviaResult, UnpackingError};
use crate::ffi::conversions::body_to_ffi_text;
use crate::ffi::types::{Channel, UnpackedMessage};
use navia_didcomm::{Message as NaviaMessage, UnpackMetadata};

impl UnpackedMessage {
    /// Builds the FFI message for a frame `unpack_proven` returned.
    ///
    /// The body, id, type and recipients convert by the module-level body rule of
    /// `ffi::conversions`. `channel` is [`Channel::Bare`]: `unpack` opens no ratchet layer.
    ///
    /// # Errors
    ///
    /// `UnpackingError::SenderNotProven` when `metadata.sender_proven` is `false` or the message
    /// has no `from`, and `UnpackingError::MalformedMessage` when it lacks `created_time` or
    /// `expires_time`. `unpack_proven` never returns such a message.
    pub(crate) fn from_unpacked(
        message: NaviaMessage,
        metadata: &UnpackMetadata,
    ) -> NaviaResult<Self> {
        let (Some(from), true) = (message.from, metadata.sender_proven) else {
            return Err(UnpackingError::SenderNotProven.into());
        };
        let (Some(created_time), Some(expires_time)) = (message.created_time, message.expires_time)
        else {
            return Err(UnpackingError::MalformedMessage {
                details: "created_time and expires_time are required".to_string(),
            }
            .into());
        };

        Ok(UnpackedMessage {
            id: message.id,
            msg_type: message.type_,
            body: body_to_ffi_text(message.body),
            from,
            to: message.to.unwrap_or_default(),
            created_time,
            expires_time,
            channel: Channel::Bare,
        })
    }
}

#[cfg(test)]
mod tests {
    use crate::error::{NaviaError, UnpackingError};
    use crate::ffi::types::{Channel, UnpackedMessage};
    use navia_didcomm::{Message as NaviaMessage, UnpackMetadata};
    use serde_json::json;

    const MSG_TYPE: &str = "https://didcomm.org/basicmessage/2.0/message";
    const ALICE: &str = "did:peer:2.alice";
    const BOB: &str = "did:peer:2.bob";

    fn wire_message(from: Option<&str>) -> NaviaMessage {
        let mut builder = NaviaMessage::build(
            "msg-1".to_string(),
            MSG_TYPE.to_string(),
            json!({"content": "hi"}),
        )
        .to(BOB.to_string())
        .created_time(1_000)
        .expires_time(2_000);
        if let Some(from) = from {
            builder = builder.from(from.to_string());
        }
        builder.finalize()
    }

    fn metadata(sender_proven: bool) -> UnpackMetadata {
        UnpackMetadata {
            encrypted: true,
            sender_proven,
            anonymous_sender: false,
            re_wrapped_in_forward: false,
            encrypted_from_kid: Some(format!("{ALICE}#key-2")),
            encrypted_to_kids: Some(vec![format!("{BOB}#key-2")]),
            sign_from: None,
            from_prior_issuer_kid: None,
            enc_alg_auth: None,
            enc_alg_anon: None,
            sign_alg: None,
            signed_message: None,
            from_prior: None,
            message_ids: Vec::new(),
        }
    }

    #[test]
    fn a_proven_message_converts_with_its_times_and_the_bare_channel() {
        let unpacked =
            UnpackedMessage::from_unpacked(wire_message(Some(ALICE)), &metadata(true)).unwrap();

        assert_eq!(unpacked.id, "msg-1");
        assert_eq!(unpacked.msg_type, MSG_TYPE);
        assert_eq!(unpacked.body, r#"{"content":"hi"}"#);
        assert_eq!(unpacked.from, ALICE);
        assert_eq!(unpacked.to, vec![BOB.to_string()]);
        assert_eq!(unpacked.created_time, 1_000);
        assert_eq!(unpacked.expires_time, 2_000);
        assert_eq!(unpacked.channel, Channel::Bare);
    }

    #[test]
    fn a_string_body_comes_back_verbatim_and_missing_recipients_are_empty() {
        let message = NaviaMessage::build("m".into(), MSG_TYPE.into(), json!("plain \"text\""))
            .from(ALICE.to_string())
            .created_time(1)
            .expires_time(2)
            .finalize();
        let unpacked = UnpackedMessage::from_unpacked(message, &metadata(true)).unwrap();

        assert_eq!(unpacked.body, "plain \"text\"");
        assert!(unpacked.to.is_empty());
    }

    #[test]
    fn an_unproven_or_fromless_message_is_sender_not_proven() {
        for (message, proven) in [
            (wire_message(Some(ALICE)), false),
            (wire_message(None), true),
            (wire_message(None), false),
        ] {
            let err = UnpackedMessage::from_unpacked(message, &metadata(proven)).unwrap_err();
            assert!(
                matches!(err, NaviaError::Unpacking(UnpackingError::SenderNotProven)),
                "proven {proven}: {err:?}"
            );
        }
    }

    #[test]
    fn a_message_without_either_time_field_is_malformed() {
        for (created, expires) in [(None, Some(2)), (Some(1), None), (None, None)] {
            let message = NaviaMessage {
                created_time: created,
                expires_time: expires,
                ..wire_message(Some(ALICE))
            };
            let err = UnpackedMessage::from_unpacked(message, &metadata(true)).unwrap_err();
            assert!(
                matches!(
                    err,
                    NaviaError::Unpacking(UnpackingError::MalformedMessage { .. })
                ),
                "{created:?} {expires:?}: {err:?}"
            );
        }
    }

    #[test]
    fn debug_prints_sizes_and_no_text() {
        let unpacked =
            UnpackedMessage::from_unpacked(wire_message(Some(ALICE)), &metadata(true)).unwrap();
        let shown = format!("{unpacked:?}");

        assert!(shown.contains("body_len"), "{shown}");
        for secret in ["content", "hi", ALICE, BOB, "msg-1"] {
            assert!(!shown.contains(secret), "{secret} in {shown}");
        }
    }
}
