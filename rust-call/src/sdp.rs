//! Which codecs a description may carry. H.264 and H.265 never appear in a description we send or accept, so the
//! SFU and the other side cannot pick them; a link to a phone is narrower still (see [`Policy::Link`]).

/// The video codecs a call may use. There is no H.264 or H.265 to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, uniffi::Enum)]
pub enum VideoCodec {
    /// VP8, the codec of the phones.
    Vp8,
    /// VP9.
    Vp9,
    /// AV1.
    Av1,
}

impl VideoCodec {
    pub(crate) fn sdp_name(self) -> &'static str {
        match self {
            Self::Vp8 => "vp8",
            Self::Vp9 => "vp9",
            Self::Av1 => "av1",
        }
    }
}

/// What a description may keep.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Policy<'a> {
    /// A room: everything the SFU offers except H.264 and H.265.
    Room,
    /// A 1:1 link: Opus for audio, the listed codecs and their retransmission format for video, and nothing else (no
    /// telephone-event, comfort noise, RED or FEC).
    Link(&'a [VideoCodec]),
}

impl Policy<'_> {
    /// The `rtpmap` a declined section keeps for its one payload type: libwebrtc does not parse a dynamic payload type
    /// without one, and it must name a codec the policy keeps.
    fn placeholder(&self, media: &str) -> &'static str {
        match (self, media) {
            (_, "audio") => "opus/48000/2",
            (Self::Link([VideoCodec::Vp9, ..]), _) => "VP9/90000",
            (Self::Link([VideoCodec::Av1, ..]), _) => "AV1/90000",
            _ => "VP8/90000",
        }
    }

    fn keeps(&self, media: &str, encoding: Option<&str>) -> bool {
        let name = encoding.map(str::to_ascii_lowercase);
        match (self, media, name.as_deref()) {
            (Self::Room, "video", Some("h264" | "h265" | "hevc")) => false,
            (Self::Room, ..) => true,
            (Self::Link(_), "audio", name) => name == Some("opus"),
            (Self::Link(allowed), "video", Some(name)) => {
                allowed.iter().any(|c| c.sdp_name() == name)
            }
            (Self::Link(_), ..) => false,
        }
    }
}

/// True for an entry of the factory's capability list that a transceiver may prefer: one of `codecs`, or a packetization
/// format that rides along with them. H.264 and H.265 are never in `codecs`.
pub(crate) fn preferred(mime_type: &str, codecs: &[VideoCodec]) -> bool {
    let name = mime_type
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    matches!(name.as_str(), "rtx" | "red" | "ulpfec" | "flexfec-03")
        || codecs.iter().any(|c| c.sdp_name() == name)
}

/// `sdp` without the payload types `policy` does not keep, their `a=rtpmap`, `a=fmtp` and `a=rtcp-fb` lines, and the
/// retransmission payload types that point at them. A section left with no payload type is rejected (port 0) with its
/// first payload type, which is how a description declines a media section. A declined section also leaves the
/// `BUNDLE` group.
pub(crate) fn filter(sdp: &str, policy: Policy) -> String {
    let lines: Vec<&str> = sdp.split_inclusive('\n').collect();
    let mut out = String::with_capacity(sdp.len());
    let mut start = 0;
    let mut declined = Vec::new();
    while start < lines.len() {
        let end = lines[start + 1..]
            .iter()
            .position(|l| l.starts_with("m="))
            .map_or(lines.len(), |p| start + 1 + p);
        declined.extend(filter_section(&lines[start..end], policy, &mut out));
        start = end;
    }
    leave_bundle(out, &declined)
}

/// `sdp` with the media sections `mids` taken out of its `a=group:BUNDLE` line.
fn leave_bundle(sdp: String, mids: &[String]) -> String {
    if mids.is_empty() {
        return sdp;
    }
    sdp.split_inclusive('\n')
        .map(|line| match line.strip_prefix("a=group:BUNDLE") {
            Some(rest) => {
                let eol = &line[line.trim_end().len()..];
                let kept: Vec<&str> = rest
                    .split_whitespace()
                    .filter(|mid| !mids.iter().any(|m| m == mid))
                    .collect();
                if kept.is_empty() {
                    String::new()
                } else {
                    format!("a=group:BUNDLE {}{eol}", kept.join(" "))
                }
            }
            None => line.to_string(),
        })
        .collect()
}

/// Writes `section` to `out` without what `policy` drops; the mid of the section when it ended up declined.
fn filter_section(section: &[&str], policy: Policy, out: &mut String) -> Option<String> {
    let Some(header) = section[0].strip_prefix("m=") else {
        out.extend(section.iter().copied());
        return None;
    };
    let mut fields = header.trim_end().split(' ');
    let (media, port, proto) = (
        fields.next().unwrap_or(""),
        fields.next().unwrap_or(""),
        fields.next().unwrap_or(""),
    );
    let payloads: Vec<&str> = fields.collect();
    let rtpmap = |pt: &str| {
        section.iter().find_map(|l| {
            let rest = l.strip_prefix("a=rtpmap:")?.trim_end();
            let (id, spec) = rest.split_once(' ')?;
            (id == pt).then(|| spec.split('/').next().unwrap_or(""))
        })
    };
    let apt = |pt: &str| {
        section.iter().find_map(|l| {
            let rest = l.strip_prefix("a=fmtp:")?.trim_end();
            let (id, params) = rest.split_once(' ')?;
            (id == pt).then_some(())?;
            params
                .split(';')
                .find_map(|p| p.trim().strip_prefix("apt=").map(str::to_string))
        })
    };
    let retains = |pt: &str| match rtpmap(pt) {
        Some(name) if name.eq_ignore_ascii_case("rtx") => apt(pt).is_some_and(|primary| {
            policy.keeps(media, rtpmap(&primary)) && payloads.contains(&primary.as_str())
        }),
        name => policy.keeps(media, name),
    };
    let kept: Vec<&str> = payloads.iter().copied().filter(|pt| retains(pt)).collect();
    if !matches!(media, "audio" | "video") || kept.len() == payloads.len() {
        out.extend(section.iter().copied());
        return None;
    }
    let eol = if section[0].ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let (port, listed) = if kept.is_empty() {
        ("0", payloads.iter().take(1).copied().collect::<Vec<_>>())
    } else {
        (port, kept.clone())
    };
    out.push_str(&format!(
        "m={media} {port} {proto} {}{eol}",
        listed.join(" ")
    ));
    if kept.is_empty() {
        out.push_str(&format!(
            "a=rtpmap:{} {}{eol}",
            listed[0],
            policy.placeholder(media)
        ));
    }
    for line in &section[1..] {
        let payload_line = ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]
            .iter()
            .find_map(|p| line.strip_prefix(p))
            .and_then(|rest| rest.split(' ').next());
        let dropped = payload_line.is_some_and(|pt| payloads.contains(&pt) && !kept.contains(&pt));
        if !dropped {
            out.push_str(line);
        }
    }
    if !kept.is_empty() {
        return None;
    }
    section.iter().find_map(|line| {
        line.strip_prefix("a=mid:")
            .map(|mid| mid.trim_end().to_string())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const OFFER: &str = "v=0\r\n\
o=- 4611731400430051336 2 IN IP4 127.0.0.1\r\n\
s=-\r\n\
t=0 0\r\n\
a=group:BUNDLE 0 1\r\n\
m=audio 9 UDP/TLS/RTP/SAVPF 111 63 9 0 8 13 110 126\r\n\
c=IN IP4 0.0.0.0\r\n\
a=mid:0\r\n\
a=rtcp-mux\r\n\
a=rtpmap:111 opus/48000/2\r\n\
a=rtcp-fb:111 transport-cc\r\n\
a=fmtp:111 minptime=10;useinbandfec=1\r\n\
a=rtpmap:63 red/48000/2\r\n\
a=fmtp:63 111/111\r\n\
a=rtpmap:9 G722/8000\r\n\
a=rtpmap:0 PCMU/8000\r\n\
a=rtpmap:8 PCMA/8000\r\n\
a=rtpmap:13 CN/8000\r\n\
a=rtpmap:110 telephone-event/48000\r\n\
a=rtpmap:126 telephone-event/8000\r\n\
m=video 9 UDP/TLS/RTP/SAVPF 96 97 98 99 100 101 102 103 104 105 106 107 108 109 127 125 39 40 45 46 112 113 114\r\n\
c=IN IP4 0.0.0.0\r\n\
a=mid:1\r\n\
a=rtcp-mux\r\n\
a=rtpmap:96 VP8/90000\r\n\
a=rtcp-fb:96 goog-remb\r\n\
a=rtcp-fb:96 nack\r\n\
a=rtpmap:97 rtx/90000\r\n\
a=fmtp:97 apt=96\r\n\
a=rtpmap:98 VP9/90000\r\n\
a=fmtp:98 profile-id=0\r\n\
a=rtpmap:99 rtx/90000\r\n\
a=fmtp:99 apt=98\r\n\
a=rtpmap:100 VP9/90000\r\n\
a=fmtp:100 profile-id=2\r\n\
a=rtpmap:101 rtx/90000\r\n\
a=fmtp:101 apt=100\r\n\
a=rtpmap:102 H264/90000\r\n\
a=rtcp-fb:102 nack\r\n\
a=fmtp:102 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f\r\n\
a=rtpmap:103 rtx/90000\r\n\
a=fmtp:103 apt=102\r\n\
a=rtpmap:104 H264/90000\r\n\
a=fmtp:104 level-asymmetry-allowed=1;packetization-mode=0;profile-level-id=42001f\r\n\
a=rtpmap:105 rtx/90000\r\n\
a=fmtp:105 apt=104\r\n\
a=rtpmap:106 H264/90000\r\n\
a=fmtp:106 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n\
a=rtpmap:107 rtx/90000\r\n\
a=fmtp:107 apt=106\r\n\
a=rtpmap:108 H264/90000\r\n\
a=fmtp:108 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=4d001f\r\n\
a=rtpmap:109 rtx/90000\r\n\
a=fmtp:109 apt=108\r\n\
a=rtpmap:127 H265/90000\r\n\
a=fmtp:127 level-id=93;profile-id=1\r\n\
a=rtpmap:125 rtx/90000\r\n\
a=fmtp:125 apt=127\r\n\
a=rtpmap:39 AV1/90000\r\n\
a=fmtp:39 level-idx=5;profile=0;tier=0\r\n\
a=rtpmap:40 rtx/90000\r\n\
a=fmtp:40 apt=39\r\n\
a=rtpmap:45 red/90000\r\n\
a=rtpmap:46 rtx/90000\r\n\
a=fmtp:46 apt=45\r\n\
a=rtpmap:112 ulpfec/90000\r\n\
a=rtpmap:113 flexfec-03/90000\r\n\
a=rtpmap:114 hevc/90000\r\n";

    fn video_names(sdp: &str) -> Vec<String> {
        sdp.lines()
            .filter_map(|l| l.strip_prefix("a=rtpmap:"))
            .filter_map(|l| {
                l.split_once(' ')
                    .map(|(_, spec)| spec.split('/').next().unwrap_or("").to_ascii_lowercase())
            })
            .collect()
    }

    fn payload_types(sdp: &str, media: &str) -> Vec<String> {
        let header = sdp
            .lines()
            .find(|l| l.starts_with(&format!("m={media} ")))
            .unwrap();
        header.split(' ').skip(3).map(str::to_string).collect()
    }

    #[test]
    fn room_policy_drops_h264_h265_and_their_rtx() {
        let out = filter(OFFER, Policy::Room);
        let names = video_names(&out);
        assert!(
            !names
                .iter()
                .any(|n| matches!(n.as_str(), "h264" | "h265" | "hevc")),
            "{names:?}"
        );
        for kept in ["vp8", "vp9", "av1", "red", "ulpfec", "flexfec-03", "opus"] {
            assert!(names.iter().any(|n| n == kept), "{kept} is gone: {names:?}");
        }
        assert_eq!(
            payload_types(&out, "video"),
            ["96", "97", "98", "99", "100", "101", "39", "40", "45", "46", "112", "113"]
        );
        for pt in [
            "102", "103", "104", "105", "106", "107", "108", "109", "127", "125", "114",
        ] {
            assert!(
                !out.contains(&format!(":{pt} ")),
                "payload {pt} is still described"
            );
        }
        assert!(!out.contains("profile-level-id"));
        assert_eq!(payload_types(&out, "audio"), payload_types(OFFER, "audio"));
    }

    #[test]
    fn link_policy_keeps_opus_and_the_listed_video_codecs_only() {
        let out = filter(OFFER, Policy::Link(&[VideoCodec::Vp8]));
        assert_eq!(payload_types(&out, "audio"), ["111"]);
        assert_eq!(payload_types(&out, "video"), ["96", "97"]);
        let mut names = video_names(&out);
        names.sort();
        assert_eq!(names, ["opus", "rtx", "vp8"]);
        assert!(out.contains("a=rtcp-fb:111 transport-cc\r\n"));
        assert!(out.contains("a=rtcp-fb:96 nack\r\n"));
        assert!(out.contains("a=mid:0\r\n") && out.contains("a=mid:1\r\n"));
    }

    #[test]
    fn link_policy_with_three_codecs_has_no_h26x() {
        let out = filter(
            OFFER,
            Policy::Link(&[VideoCodec::Vp8, VideoCodec::Vp9, VideoCodec::Av1]),
        );
        assert_eq!(
            payload_types(&out, "video"),
            ["96", "97", "98", "99", "100", "101", "39", "40"]
        );
        assert!(!out.contains("H264") && !out.contains("H265") && !out.contains("hevc"));
    }

    #[test]
    fn a_section_with_nothing_left_is_declined() {
        let only_h264 = "v=0\r\nm=video 9 UDP/TLS/RTP/SAVPF 102 103\r\na=mid:1\r\na=rtpmap:102 H264/90000\r\na=rtpmap:103 rtx/90000\r\na=fmtp:103 apt=102\r\n";
        let out = filter(only_h264, Policy::Room);
        assert_eq!(
            out,
            "v=0\r\nm=video 0 UDP/TLS/RTP/SAVPF 102\r\na=rtpmap:102 VP8/90000\r\na=mid:1\r\n"
        );
    }

    #[test]
    fn a_description_with_nothing_to_drop_comes_back_unchanged() {
        let clean = filter(OFFER, Policy::Room);
        assert_eq!(filter(&clean, Policy::Room), clean);
        let lf = "v=0\nm=audio 9 UDP/TLS/RTP/SAVPF 111\na=rtpmap:111 opus/48000/2\n";
        assert_eq!(filter(lf, Policy::Link(&[])), lf);
    }

    #[test]
    fn preferences_lose_h26x_and_what_was_not_asked_for() {
        let all = [VideoCodec::Vp8, VideoCodec::Vp9, VideoCodec::Av1];
        assert!(!preferred("video/H264", &all));
        assert!(!preferred("video/H265", &all));
        assert!(!preferred("video/VP9", &[VideoCodec::Vp8]));
        for mime in [
            "video/VP8",
            "video/VP9",
            "video/AV1",
            "video/rtx",
            "video/red",
            "video/ulpfec",
        ] {
            assert!(preferred(mime, &all), "{mime}");
        }
    }
}
