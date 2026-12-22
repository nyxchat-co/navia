//! What an organisation receives and sends: the attachment kinds and the policy that admits an
//! item.
//!
//! The check runs in the operator's browser, not on the server: the server sees ciphertext sizes only and enforces its quotas on those (the
//! thread, organisation and deployment byte caps), so the kind-aware part lives here.

use super::format::MAX_PADDED_SIZE;

/// Bytes of attachment objects one thread may hold: 1 GiB. The server enforces it on
/// ciphertext sizes (`ct_size`); the constant is here so the page can show the same cap.
pub const THREAD_QUOTA_BYTES: u64 = 1 << 30;

/// Items one thread's source may send: 200. The server enforces it; every item counts.
pub const THREAD_QUOTA_ITEMS: u64 = 200;

/// The kind of an attachment item, the descriptor's `kind`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AttachmentKind {
    /// A JPEG, PNG, GIF, WebP or APNG.
    Image,
    /// An MP4 video.
    Video,
    /// An MP4 voice note.
    Voice,
    /// Anything else, shown as a file.
    File,
}

impl AttachmentKind {
    /// The four kinds, in the order of the descriptor's `kind` list.
    pub const ALL: [Self; 4] = [Self::Image, Self::Video, Self::Voice, Self::File];

    /// The kinds whistles offer: every kind but video, which waits until transcoded output
    /// is proven free of container metadata on the devices sources use. No policy admits or
    /// advertises another.
    pub const OFFERED: [Self; 3] = [Self::Image, Self::Voice, Self::File];

    /// Whether whistles offer this kind ([`AttachmentKind::OFFERED`]).
    #[must_use]
    pub fn is_offered(self) -> bool {
        Self::OFFERED.contains(&self)
    }

    /// The kinds an organisation may send to sources: images only. v1 never sends
    /// documents, audio or video, so no policy advertises or sends another, whatever its `send`
    /// lists.
    pub const SENT: [Self; 1] = [Self::Image];

    /// Whether an organisation may send this kind ([`AttachmentKind::SENT`]).
    #[must_use]
    pub fn is_sent(self) -> bool {
        Self::SENT.contains(&self)
    }

    /// The descriptor's `kind` string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Image => "image",
            Self::Video => "video",
            Self::Voice => "voice",
            Self::File => "file",
        }
    }

    /// Parses a descriptor's `kind`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "image" => Some(Self::Image),
            "video" => Some(Self::Video),
            "voice" => Some(Self::Voice),
            "file" => Some(Self::File),
            _ => None,
        }
    }
}

/// What an organisation receives and sends (`org_attachment_policy`). The
/// default, which an organisation without a row has: images, voice notes and files received,
/// nothing sent, items up to 100 MiB. A kind whistles do not offer (video) is never admitted,
/// whatever the lists say, and nothing but an image is ever sent ([`AttachmentKind::SENT`]). An
/// admin turns sending images on and off with "Images to sources"
/// ([`AttachmentPolicy::sends_images`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentPolicy {
    /// The kinds the organisation receives.
    pub receive: Vec<AttachmentKind>,
    /// The kinds the organisation sends to sources.
    pub send: Vec<AttachmentKind>,
    /// The largest `padded_size` it accepts.
    pub max_bytes: u64,
}

impl Default for AttachmentPolicy {
    fn default() -> Self {
        Self {
            receive: AttachmentKind::OFFERED.to_vec(),
            send: Vec::new(),
            max_bytes: MAX_PADDED_SIZE,
        }
    }
}

impl AttachmentPolicy {
    /// Whether an item of `kind` and `padded_size` is inside the policy: a kind whistles offer that
    /// the policy receives, no larger than its `max_bytes`.
    #[must_use]
    pub fn admits(&self, kind: AttachmentKind, padded_size: u64) -> bool {
        kind.is_offered() && self.receive.contains(&kind) && padded_size <= self.max_bytes
    }

    /// Whether the organisation sends images to sources: the setting "Images to sources", off by
    /// default.
    #[must_use]
    pub fn sends_images(&self) -> bool {
        self.send.contains(&AttachmentKind::Image)
    }

    /// The policy with "Images to sources" set to `on`: `send` becomes `["image"]` or `[]`, and
    /// nothing else changes.
    #[must_use]
    pub fn with_images_to_sources(self, on: bool) -> Self {
        Self {
            send: if on {
                vec![AttachmentKind::Image]
            } else {
                Vec::new()
            },
            ..self
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn column_values_match_the_check_constraints() {
        for (kind, value) in [
            (AttachmentKind::Image, "image"),
            (AttachmentKind::Video, "video"),
            (AttachmentKind::Voice, "voice"),
            (AttachmentKind::File, "file"),
        ] {
            assert_eq!(kind.as_str(), value);
            assert_eq!(AttachmentKind::parse(value), Some(kind));
        }
        assert_eq!(AttachmentKind::parse("document"), None);
    }

    #[test]
    fn images_to_sources_sets_send_alone_and_is_off_by_default() {
        assert!(!AttachmentPolicy::default().sends_images());
        assert_eq!(AttachmentKind::SENT, [AttachmentKind::Image]);
        assert!(AttachmentKind::Image.is_sent());
        for kind in [
            AttachmentKind::Video,
            AttachmentKind::Voice,
            AttachmentKind::File,
        ] {
            assert!(!kind.is_sent());
        }

        let policy = AttachmentPolicy {
            receive: vec![AttachmentKind::File],
            send: vec![AttachmentKind::File, AttachmentKind::Voice],
            max_bytes: 1_048_576,
        };
        assert!(!policy.sends_images());
        let on = policy.clone().with_images_to_sources(true);
        assert_eq!(
            on,
            AttachmentPolicy {
                receive: vec![AttachmentKind::File],
                send: vec![AttachmentKind::Image],
                max_bytes: 1_048_576,
            }
        );
        assert!(on.sends_images());
        let off = on.with_images_to_sources(false);
        assert!(off.send.is_empty());
        assert!(!off.sends_images());
        assert_eq!(off.receive, policy.receive);
        assert_eq!(off.max_bytes, policy.max_bytes);
    }

    #[test]
    fn whistles_offer_no_video_and_no_policy_admits_it() {
        assert_eq!(
            AttachmentKind::OFFERED,
            [
                AttachmentKind::Image,
                AttachmentKind::Voice,
                AttachmentKind::File
            ]
        );
        assert!(!AttachmentKind::Video.is_offered());
        assert_eq!(
            AttachmentPolicy::default(),
            AttachmentPolicy {
                receive: vec![
                    AttachmentKind::Image,
                    AttachmentKind::Voice,
                    AttachmentKind::File
                ],
                send: vec![],
                max_bytes: 104_857_600,
            }
        );

        let every_kind = AttachmentPolicy {
            receive: AttachmentKind::ALL.to_vec(),
            ..AttachmentPolicy::default()
        };
        for kind in AttachmentKind::ALL {
            assert_eq!(
                every_kind.admits(kind, 1_000),
                kind != AttachmentKind::Video,
                "{kind:?}"
            );
        }
        assert!(!AttachmentPolicy::default().admits(AttachmentKind::Video, 1_000));
        assert!(!every_kind.admits(AttachmentKind::File, 104_857_601));
    }
}
