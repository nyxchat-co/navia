//! One WebRTC peer connection for a 1:1 call: relay only, Opus and the chosen video codecs, the microphone and the
//! camera of the devices picked in [`crate::devices`].

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use livekit::rtc_engine::lk_runtime::LkRuntime;
use livekit::webrtc::audio_source::native::NativeAudioSource;
use livekit::webrtc::audio_source::AudioSourceOptions;
use livekit::webrtc::audio_track::RtcAudioTrack;
use livekit::webrtc::ice_candidate::IceCandidate as RtcIceCandidate;
use livekit::webrtc::media_stream_track::MediaStreamTrack;
use livekit::webrtc::peer_connection::{
    AnswerOptions, IceConnectionState, IceGatheringState, OfferOptions, PeerConnection,
    PeerConnectionState,
};
use livekit::webrtc::peer_connection_factory::native::PeerConnectionFactoryExt;
use livekit::webrtc::peer_connection_factory::{
    IceServer as RtcIceServer, IceTransportsType, RtcConfiguration,
};
use livekit::webrtc::rtp_sender::RtpSender;
use livekit::webrtc::rtp_transceiver::{
    RtpTransceiver, RtpTransceiverDirection, RtpTransceiverInit,
};
use livekit::webrtc::session_description::{SdpType, SessionDescription};
use livekit::webrtc::video_source::native::NativeVideoSource;
use livekit::webrtc::video_track::RtcVideoTrack;
use livekit::webrtc::MediaType;
use livekit::PlatformAudio;

use crate::camera::Camera;
use crate::devices;
use crate::error::CallError;
use crate::pair::{selected_pairs, SelectedPair};
use crate::runtime::{guarded, run};
use crate::screen::ScreenCapture;
use crate::sdp::{filter, preferred, Policy, VideoCodec};
use crate::video::{video_source, Pump, VideoSink};

/// A TURN or STUN server. A call that must stay relayed is given TURN servers only.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IceServer {
    /// `turn:` and `turns:` URLs.
    pub urls: Vec<String>,
    /// The TURN user name.
    pub username: String,
    /// The TURN password.
    pub credential: String,
}

/// A candidate of the trickle, as it goes over the signalling.
#[derive(Debug, Clone, uniffi::Record)]
pub struct IceCandidate {
    /// The `candidate:` line.
    pub candidate: String,
    /// The `a=mid` of the media section; `None` when the peer left it out.
    pub sdp_mid: Option<String>,
    /// The index of the media section.
    pub sdp_mline_index: i32,
}

/// The type of a description.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SdpKind {
    /// An offer.
    Offer,
    /// An answer.
    Answer,
    /// Undoes our unanswered offer; its text is empty.
    Rollback,
}

/// The direction of a transceiver, as `a=sendrecv`, `a=sendonly`, `a=recvonly` and `a=inactive` write it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Direction {
    /// Send and receive.
    SendRecv,
    /// Send only.
    SendOnly,
    /// Receive only.
    RecvOnly,
    /// Neither.
    Inactive,
}

/// ICE and DTLS together.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LinkState {
    /// Created.
    New,
    /// Connecting.
    Connecting,
    /// Media can flow.
    Connected,
    /// The path is lost; it may come back.
    Disconnected,
    /// The connection failed for good.
    Failed,
    /// Closed.
    Closed,
}

/// Which picture a [`VideoSink`] shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum VideoSlot {
    /// Our own camera.
    Local,
    /// The peer's video.
    Remote,
}

/// What the connection tells the call.
///
/// `Send + Sync`: called on a libwebrtc thread. An implementation only queues the event and never calls back into
/// the [`PeerLink`] from there.
#[uniffi::export(with_foreign)]
pub trait PeerLinkEvents: Send + Sync {
    /// A gathered candidate, before any filter.
    fn on_local_candidate(&self, candidate: IceCandidate);
    /// Gathering is done.
    fn on_gathering_complete(&self);
    /// The connection state changed.
    fn on_state(&self, state: LinkState);
    /// The path may have changed: ICE connected or completed again, which is how an ICE restart ends.
    fn on_selected_pair_changed(&self);
    /// The screen or window being shared went away (it was closed, or the system stopped the capture). Call
    /// `set_screen_share(None)` from elsewhere, not from here, to send the camera again.
    fn on_screen_share_ended(&self);
}

#[derive(Default)]
struct Media {
    camera: Option<Camera>,
    screen: Option<ScreenCapture>,
    remote_track: Option<RtcVideoTrack>,
    remote_sink: Option<(Arc<dyn VideoSink>, u32)>,
    remote_pump: Option<Pump>,
    local_pump: Option<Pump>,
}

/// One peer connection.
///
/// `Send + Sync`: every method may be called from any thread; the state behind them is under one lock, and the
/// calls that wait on libwebrtc do not hold it.
#[derive(uniffi::Object)]
pub struct PeerLink {
    connection: PeerConnection,
    codecs: Vec<VideoCodec>,
    microphone: RtcAudioTrack,
    camera_source: NativeVideoSource,
    camera_track: RtcVideoTrack,
    media: Arc<Mutex<Media>>,
    events: Arc<dyn PeerLinkEvents>,
    closed: AtomicBool,
    runtime: Arc<LkRuntime>,
    _audio: Option<PlatformAudio>,
}

fn lock(media: &Mutex<Media>) -> MutexGuard<'_, Media> {
    media.lock().unwrap_or_else(|e| e.into_inner())
}

fn sdp_type(kind: SdpKind) -> SdpType {
    match kind {
        SdpKind::Offer => SdpType::Offer,
        SdpKind::Answer => SdpType::Answer,
        SdpKind::Rollback => SdpType::Rollback,
    }
}

fn rtc_direction(direction: Direction) -> RtpTransceiverDirection {
    match direction {
        Direction::SendRecv => RtpTransceiverDirection::SendRecv,
        Direction::SendOnly => RtpTransceiverDirection::SendOnly,
        Direction::RecvOnly => RtpTransceiverDirection::RecvOnly,
        Direction::Inactive => RtpTransceiverDirection::Inactive,
    }
}

fn link_state(state: PeerConnectionState) -> LinkState {
    match state {
        PeerConnectionState::New => LinkState::New,
        PeerConnectionState::Connecting => LinkState::Connecting,
        PeerConnectionState::Connected => LinkState::Connected,
        PeerConnectionState::Disconnected => LinkState::Disconnected,
        PeerConnectionState::Failed => LinkState::Failed,
        PeerConnectionState::Closed => LinkState::Closed,
    }
}

fn rtc_servers(servers: Vec<IceServer>) -> Result<Vec<RtcIceServer>, CallError> {
    if servers.iter().all(|s| s.urls.is_empty()) {
        return Err(CallError::InvalidConfig);
    }
    Ok(servers
        .into_iter()
        .map(|s| RtcIceServer {
            urls: s.urls,
            username: s.username,
            password: s.credential,
        })
        .collect())
}

fn relay_config(servers: Vec<IceServer>) -> Result<RtcConfiguration, CallError> {
    let mut config = RtcConfiguration::default();
    config.ice_servers = rtc_servers(servers)?;
    config.ice_transport_type = IceTransportsType::Relay;
    Ok(config)
}

#[uniffi::export]
impl PeerLink {
    /// A connection with `ice_servers` and no transceivers yet. Candidates other than relay candidates are never
    /// gathered. Descriptions carry Opus and `video_codecs` (in the listed order of preference) and nothing else.
    /// A machine without audio devices still gets a link: it sends silence and plays nothing.
    #[uniffi::constructor]
    pub fn new(
        ice_servers: Vec<IceServer>,
        video_codecs: Vec<VideoCodec>,
        events: Arc<dyn PeerLinkEvents>,
    ) -> Result<Arc<Self>, CallError> {
        if video_codecs.is_empty() {
            return Err(CallError::InvalidConfig);
        }
        let audio = devices::audio().ok();
        let runtime = LkRuntime::instance();
        let factory = runtime.pc_factory();
        let connection = factory
            .create_peer_connection(relay_config(ice_servers)?)
            .map_err(|_| CallError::Webrtc)?;
        let camera_source = video_source(1280, 720, false)?;
        let link = Arc::new(Self {
            microphone: match audio {
                Some(_) => factory.create_device_audio_track("nyx-audio"),
                None => factory.create_audio_track(
                    "nyx-audio",
                    NativeAudioSource::new(AudioSourceOptions::default(), 48_000, 1, 100),
                ),
            },
            camera_track: factory.create_video_track("nyx-video", camera_source.clone()),
            camera_source,
            connection,
            codecs: video_codecs,
            media: Arc::default(),
            events: events.clone(),
            closed: AtomicBool::new(false),
            runtime: runtime.clone(),
            _audio: audio,
        });
        link.microphone.set_enabled(true);
        link.camera_track.set_enabled(false);
        link.listen(events);
        Ok(link)
    }

    /// The offer, optionally restarting ICE.
    pub async fn create_offer(&self, ice_restart: bool) -> Result<String, CallError> {
        let connection = self.connection.clone();
        let codecs = self.codecs.clone();
        let offer = run(async move {
            connection
                // The legacy `offerToReceive*` options stay unset: `Default` sets them to false, which takes the receive
                // direction off every transceiver, so the other side sends nothing.
                .create_offer(OfferOptions {
                    ice_restart,
                    offer_to_receive_audio: None,
                    offer_to_receive_video: None,
                })
                .await
                .map_err(|_| CallError::Webrtc)
        })
        .await??;
        Ok(filter(&offer.to_string(), Policy::Link(&codecs)))
    }

    /// The answer to the remote offer that was set.
    pub async fn create_answer(&self) -> Result<String, CallError> {
        let connection = self.connection.clone();
        let codecs = self.codecs.clone();
        let answer = run(async move {
            connection
                .create_answer(AnswerOptions::default())
                .await
                .map_err(|_| CallError::Webrtc)
        })
        .await??;
        Ok(filter(&answer.to_string(), Policy::Link(&codecs)))
    }

    /// Sets our description.
    pub async fn set_local_description(&self, kind: SdpKind, sdp: String) -> Result<(), CallError> {
        let description = self.description(kind, &sdp)?;
        let connection = self.connection.clone();
        run(async move {
            connection
                .set_local_description(description)
                .await
                .map_err(|_| CallError::Webrtc)
        })
        .await??;
        self.follow_remote_video();
        Ok(())
    }

    /// Sets the peer's description, without the codecs a call does not use.
    pub async fn set_remote_description(
        &self,
        kind: SdpKind,
        sdp: String,
    ) -> Result<(), CallError> {
        let description = self.description(kind, &sdp)?;
        let connection = self.connection.clone();
        run(async move {
            connection
                .set_remote_description(description)
                .await
                .map_err(|_| CallError::Webrtc)
        })
        .await??;
        self.follow_remote_video();
        Ok(())
    }

    /// The local description with the candidates gathered so far, or `None` before the first one is set.
    pub fn local_description(&self) -> Option<String> {
        self.connection.local_description().map(|d| d.to_string())
    }

    /// Adds a candidate of the peer; false when libwebrtc refused it.
    pub async fn add_remote_candidate(&self, candidate: IceCandidate) -> bool {
        let Ok(parsed) = RtcIceCandidate::parse(
            candidate.sdp_mid.as_deref().unwrap_or(""),
            candidate.sdp_mline_index,
            &candidate.candidate,
        ) else {
            return false;
        };
        let connection = self.connection.clone();
        matches!(
            run(async move { connection.add_ice_candidate(parsed).await }).await,
            Ok(Ok(()))
        )
    }

    /// New TURN credentials; false when libwebrtc refused the configuration.
    pub fn set_ice_servers(&self, ice_servers: Vec<IceServer>) -> bool {
        relay_config(ice_servers)
            .is_ok_and(|config| self.connection.set_configuration(config).is_ok())
    }

    /// Sets the audio and video transceivers: adds them on the offering side and takes the ones the remote offer
    /// created on the answering side, attaches the microphone to the audio one and the camera track to the video
    /// one when they send, and sets the video codec preferences.
    pub fn apply_plan(&self, audio: Direction, video: Direction) -> Result<(), CallError> {
        let existing = self.connection.transceivers();
        for (media, direction) in [(MediaType::Audio, audio), (MediaType::Video, video)] {
            let track = match media {
                MediaType::Audio => MediaStreamTrack::Audio(self.microphone.clone()),
                _ => MediaStreamTrack::Video(self.camera_track.clone()),
            };
            let sends = matches!(direction, Direction::SendRecv | Direction::SendOnly);
            let current = existing.iter().find(|t| is_media(t, media));
            let transceiver = match current {
                Some(t) => {
                    // The peer declined the video section (it offered no codec we use): the call stays audio-only.
                    if t.set_direction(rtc_direction(direction)).is_err() {
                        if media == MediaType::Video {
                            continue;
                        }
                        return Err(CallError::Webrtc);
                    }
                    if sends {
                        t.sender()
                            .set_track(Some(track))
                            .map_err(|_| CallError::Webrtc)?;
                    }
                    t.clone()
                }
                None => {
                    let init = RtpTransceiverInit {
                        direction: rtc_direction(direction),
                        stream_ids: Vec::new(),
                        send_encodings: Vec::new(),
                    };
                    let added = if sends {
                        self.connection.add_transceiver(track, init)
                    } else {
                        self.connection.add_transceiver_for_media(media, init)
                    };
                    added.map_err(|_| CallError::Webrtc)?
                }
            };
            if media == MediaType::Video {
                let factory = self.runtime.pc_factory();
                let mut codecs = factory
                    .get_rtp_receiver_capabilities(MediaType::Video)
                    .codecs;
                codecs.retain(|c| preferred(&c.mime_type, &self.codecs));
                codecs.sort_by_key(|c| {
                    let mime = c.mime_type.to_ascii_lowercase();
                    self.codecs
                        .iter()
                        .position(|v| mime.ends_with(v.sdp_name()))
                        .unwrap_or(usize::MAX)
                });
                transceiver
                    .set_codec_preferences(codecs)
                    .map_err(|_| CallError::Webrtc)?;
            }
        }
        Ok(())
    }

    /// Turns the camera on or off: starts or stops the capture and the video track; no renegotiation. Turning it on
    /// can wait on the camera permission dialog.
    pub async fn set_camera_enabled(&self, enabled: bool) -> Result<(), CallError> {
        if !enabled {
            self.camera_track.set_enabled(false);
            let camera = lock(&self.media).camera.take();
            drop(camera);
            return Ok(());
        }
        let source = self.camera_source.clone();
        let id = devices::camera_id();
        let camera =
            run(
                async move { tokio::task::spawn_blocking(move || Camera::start(source, id)).await },
            )
            .await?
            .map_err(|_| CallError::Camera)??;
        if self.closed.load(Ordering::Acquire) {
            return Err(CallError::Closed);
        }
        lock(&self.media).camera = Some(camera);
        self.camera_track.set_enabled(true);
        Ok(())
    }

    /// Shares the screen or window `source_id` (from [`crate::screen_sources`]) instead of the camera, or with `None`
    /// goes back to the camera. The picture takes the camera's place on the video sender without renegotiation, so
    /// the peer sees it on the video it already shows; a share that is already running is replaced. Turning it on
    /// can wait on the system's permission or portal dialog, and fails with `ScreenPermission` when it is refused. It
    /// needs a video section that sends (`SendRecv` or `SendOnly` in [`PeerLink::apply_plan`]). The camera keeps its
    /// own on or off state meanwhile and resumes when the share ends.
    pub async fn set_screen_share(&self, source_id: Option<String>) -> Result<(), CallError> {
        let Some(id) = source_id else {
            let Some(capture) = lock(&self.media).screen.take() else {
                return Ok(());
            };
            drop(capture);
            return self.replace_video_track(self.camera_track.clone());
        };
        let source = video_source(1920, 1080, true)?;
        let events = self.events.clone();
        let capture = {
            let source = source.clone();
            run(async move {
                tokio::task::spawn_blocking(move || {
                    ScreenCapture::start(source, &id, move || {
                        guarded(|| events.on_screen_share_ended())
                    })
                })
                .await
            })
            .await?
            .map_err(|_| CallError::ScreenCapture)??
        };
        self.replace_video_track(
            self.runtime
                .pc_factory()
                .create_video_track("nyx-screen", source),
        )?;
        let replaced = {
            let mut media = lock(&self.media);
            // `hang_up` sets the flag before it takes the media, so a capture stored here is one it will still drop.
            if self.closed.load(Ordering::Acquire) {
                return Err(CallError::Closed);
            }
            media.screen.replace(capture)
        };
        drop(replaced);
        Ok(())
    }

    /// Mutes or unmutes the microphone; local only, no renegotiation.
    pub fn set_microphone_enabled(&self, enabled: bool) {
        self.microphone.set_enabled(enabled);
    }

    /// The pair the connection sends on, or `None` before ICE selected one. The call must end when it is not a
    /// relay pair.
    pub async fn selected_pair(&self) -> Option<SelectedPair> {
        let connection = self.connection.clone();
        let stats = run(async move { connection.get_stats().await })
            .await
            .ok()?
            .ok()?;
        selected_pairs(&stats).into_iter().flatten().next()
    }

    /// Sends the pictures of `slot` to `sink` (no sink stops them), each scaled down to at most `max_edge` pixels on
    /// its longer side (0 for the size it has).
    pub fn set_video_sink(&self, slot: VideoSlot, sink: Option<Arc<dyn VideoSink>>, max_edge: u32) {
        let mut media = lock(&self.media);
        match slot {
            VideoSlot::Local => {
                media.local_pump =
                    sink.and_then(|sink| Pump::start(self.camera_track.clone(), sink, max_edge));
            }
            VideoSlot::Remote => {
                media.remote_sink = sink.map(|sink| (sink, max_edge));
                media.remote_pump = None;
                Self::feed_remote(&mut media);
            }
        }
    }

    /// Releases the connection, the microphone and the camera. Idempotent. (Not `close`: the Kotlin object has
    /// that one, for freeing itself.)
    pub fn hang_up(&self) {
        self.closed.store(true, Ordering::Release);
        let media = std::mem::take(&mut *lock(&self.media));
        drop(media);
        self.camera_track.set_enabled(false);
        self.microphone.set_enabled(false);
        self.connection.close();
    }
}

fn is_media(transceiver: &RtpTransceiver, media: MediaType) -> bool {
    matches!(
        (media, transceiver.receiver().track()),
        (MediaType::Audio, Some(MediaStreamTrack::Audio(_)))
            | (MediaType::Video, Some(MediaStreamTrack::Video(_)))
    )
}

impl PeerLink {
    /// Puts `track` on the video sender, in place of the camera or the screen.
    fn replace_video_track(&self, track: RtcVideoTrack) -> Result<(), CallError> {
        self.video_sender()?
            .set_track(Some(MediaStreamTrack::Video(track)))
            .map_err(|_| CallError::Webrtc)
    }

    fn video_sender(&self) -> Result<RtpSender, CallError> {
        self.connection
            .transceivers()
            .iter()
            .find(|t| {
                is_media(t, MediaType::Video)
                    && matches!(
                        t.direction(),
                        RtpTransceiverDirection::SendRecv | RtpTransceiverDirection::SendOnly
                    )
            })
            .map(|t| t.sender())
            .ok_or(CallError::Webrtc)
    }

    fn description(&self, kind: SdpKind, sdp: &str) -> Result<SessionDescription, CallError> {
        let text = if kind == SdpKind::Rollback {
            sdp.to_string()
        } else {
            filter(sdp, Policy::Link(&self.codecs))
        };
        SessionDescription::parse(&text, sdp_type(kind)).map_err(|_| CallError::InvalidDescription)
    }

    fn listen(&self, events: Arc<dyn PeerLinkEvents>) {
        let e = events.clone();
        self.connection.on_ice_candidate(Some(Box::new(move |c| {
            let mid = c.sdp_mid();
            guarded(|| {
                e.on_local_candidate(IceCandidate {
                    candidate: c.candidate(),
                    sdp_mid: (!mid.is_empty()).then_some(mid),
                    sdp_mline_index: c.sdp_mline_index(),
                })
            });
        })));
        let e = events.clone();
        self.connection
            .on_ice_gathering_state_change(Some(Box::new(move |state| {
                if state == IceGatheringState::Complete {
                    guarded(|| e.on_gathering_complete());
                }
            })));
        let e = events.clone();
        self.connection
            .on_connection_state_change(Some(Box::new(move |state| {
                guarded(|| e.on_state(link_state(state)))
            })));
        self.connection
            .on_ice_connection_state_change(Some(Box::new(move |state| {
                if matches!(
                    state,
                    IceConnectionState::Connected | IceConnectionState::Completed
                ) {
                    guarded(|| events.on_selected_pair_changed());
                }
            })));
        let media = self.media.clone();
        self.connection.on_track(Some(Box::new(move |event| {
            if let MediaStreamTrack::Video(track) = event.track {
                let mut media = lock(&media);
                media.remote_track = Some(track);
                media.remote_pump = None;
                Self::feed_remote(&mut media);
            }
        })));
    }

    /// Starts the pump of the remote picture once there is a track and a sink.
    fn feed_remote(media: &mut Media) {
        if let (Some(track), Some((sink, max_edge)), None) =
            (&media.remote_track, &media.remote_sink, &media.remote_pump)
        {
            media.remote_pump = Pump::start(track.clone(), sink.clone(), *max_edge);
        }
    }

    /// The remote video track changes with the descriptions; take the one the receiver has now.
    fn follow_remote_video(&self) {
        let current =
            self.connection
                .transceivers()
                .iter()
                .find_map(|t| match t.receiver().track() {
                    Some(MediaStreamTrack::Video(track)) => Some(track),
                    _ => None,
                });
        let mut media = lock(&self.media);
        if media.remote_track.is_none() && current.is_some() {
            media.remote_track = current;
            Self::feed_remote(&mut media);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Quiet;

    impl PeerLinkEvents for Quiet {
        fn on_local_candidate(&self, _: IceCandidate) {}
        fn on_gathering_complete(&self) {}
        fn on_state(&self, _: LinkState) {}
        fn on_selected_pair_changed(&self) {}
        fn on_screen_share_ended(&self) {}
    }

    fn relay_servers() -> Vec<IceServer> {
        vec![IceServer {
            urls: vec!["turn:192.0.2.10:3478?transport=udp".into()],
            username: "u".into(),
            credential: "p".into(),
        }]
    }

    fn link(codecs: Vec<VideoCodec>) -> Arc<PeerLink> {
        PeerLink::new(relay_servers(), codecs, Arc::new(Quiet))
            .expect("a link without audio hardware")
    }

    fn assert_no_h26x(sdp: &str) {
        let lower = sdp.to_ascii_lowercase();
        for name in ["h264", "h265", "hevc"] {
            assert!(!lower.contains(name), "{name} in:\n{sdp}");
        }
        assert!(lower.contains("vp8/90000"), "{sdp}");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn our_offer_has_no_h264_or_h265() {
        let link = link(vec![VideoCodec::Vp8, VideoCodec::Vp9, VideoCodec::Av1]);
        link.apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        let offer = link.create_offer(false).await.unwrap();
        assert_no_h26x(&offer);
        assert!(offer.contains("a=group:BUNDLE"));
        link.hang_up();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_phone_style_link_offers_opus_and_vp8_only() {
        let link = link(vec![VideoCodec::Vp8]);
        link.apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        let offer = link.create_offer(false).await.unwrap();
        let mut names: Vec<String> = offer
            .lines()
            .filter_map(|l| l.strip_prefix("a=rtpmap:"))
            .filter_map(|l| {
                l.split_once(' ')
                    .map(|(_, s)| s.split('/').next().unwrap_or("").to_ascii_lowercase())
            })
            .collect();
        names.sort();
        names.dedup();
        assert_eq!(names, ["opus", "rtx", "vp8"]);
        link.hang_up();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_offer_with_h264_is_answered_without_it() {
        let offerer = link(vec![VideoCodec::Vp8, VideoCodec::Vp9, VideoCodec::Av1]);
        offerer
            .apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        let offer = offerer.create_offer(false).await.unwrap();
        let pt = (35..=127)
            .find(|n| !offer.contains(&format!(":{n} ")) && !offer.contains(&format!(" {n}\r\n")))
            .unwrap();
        let with_h264 = offer
            .replacen("m=video 9 UDP/TLS/RTP/SAVPF ", &format!("m=video 9 UDP/TLS/RTP/SAVPF {pt} "), 1)
            .replacen(
                "a=mid:1\r\n",
                &format!(
                    "a=mid:1\r\na=rtpmap:{pt} H264/90000\r\na=fmtp:{pt} level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f\r\n"
                ),
                1,
            );
        assert!(with_h264.contains("H264/90000"));
        let answerer = link(vec![VideoCodec::Vp8, VideoCodec::Vp9, VideoCodec::Av1]);
        answerer
            .set_remote_description(SdpKind::Offer, with_h264)
            .await
            .unwrap();
        answerer
            .apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        let answer = answerer.create_answer().await.unwrap();
        assert_no_h26x(&answer);
        offerer.hang_up();
        answerer.hang_up();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_video_section_with_only_h264_is_declined() {
        let offerer = link(vec![VideoCodec::Vp8]);
        offerer
            .apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        let offer = offerer.create_offer(false).await.unwrap();
        let pt = 125;
        let mut in_video = false;
        let mut h264_only = String::new();
        for line in offer.split_inclusive("\r\n") {
            if line.starts_with("m=") {
                in_video = line.starts_with("m=video");
                if in_video {
                    h264_only.push_str(&format!("m=video 9 UDP/TLS/RTP/SAVPF {pt}\r\n"));
                    continue;
                }
            }
            let payload_line = ["a=rtpmap:", "a=fmtp:", "a=rtcp-fb:"]
                .iter()
                .any(|prefix| line.starts_with(prefix));
            if !(in_video && payload_line) {
                h264_only.push_str(line);
            }
            if in_video && line.starts_with("a=mid:") {
                h264_only.push_str(&format!(
                    "a=rtpmap:{pt} H264/90000\r\na=fmtp:{pt} packetization-mode=1;profile-level-id=42e01f\r\n"
                ));
            }
        }
        let answerer = link(vec![VideoCodec::Vp8]);
        answerer
            .set_remote_description(SdpKind::Offer, h264_only)
            .await
            .unwrap();
        answerer
            .apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        let answer = answerer.create_answer().await.unwrap();
        assert_no_h26x(&answer);
        assert!(answer.contains("m=video 0 "), "{answer}");
        offerer.hang_up();
        answerer.hang_up();
    }

    /// The direction line of each media section, in order.
    fn directions(sdp: &str) -> Vec<&str> {
        sdp.lines()
            .filter(|l| {
                matches!(
                    *l,
                    "a=sendrecv" | "a=sendonly" | "a=recvonly" | "a=inactive"
                )
            })
            .collect()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn our_offer_keeps_the_directions_of_the_plan() {
        use Direction::{Inactive, RecvOnly, SendRecv};
        for (audio, video, expected) in [
            (SendRecv, Inactive, ["a=sendrecv", "a=inactive"]),
            (SendRecv, SendRecv, ["a=sendrecv", "a=sendrecv"]),
            (SendRecv, RecvOnly, ["a=sendrecv", "a=recvonly"]),
        ] {
            let link = link(vec![VideoCodec::Vp8]);
            link.apply_plan(audio, video).unwrap();
            for ice_restart in [false, true] {
                let offer = link.create_offer(ice_restart).await.unwrap();
                assert_eq!(directions(&offer), expected, "{offer}");
            }
            link.hang_up();
        }
    }

    fn screen_track(link: &PeerLink) -> RtcVideoTrack {
        let source = video_source(1280, 720, true).unwrap();
        link.runtime
            .pc_factory()
            .create_video_track("nyx-screen", source)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_screen_track_on_the_video_sender_offers_no_h264_or_h265() {
        let link = link(vec![VideoCodec::Vp8, VideoCodec::Vp9, VideoCodec::Av1]);
        link.apply_plan(Direction::SendRecv, Direction::SendRecv)
            .unwrap();
        link.replace_video_track(screen_track(&link)).unwrap();
        let offer = link.create_offer(false).await.unwrap();
        assert_no_h26x(&offer);
        let on_sender = link.video_sender().unwrap().track();
        assert!(
            matches!(on_sender, Some(MediaStreamTrack::Video(t)) if t.id() == "nyx-screen"),
            "the screen track is not on the video sender"
        );
        link.hang_up();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_screen_needs_a_video_section_that_sends() {
        let link = link(vec![VideoCodec::Vp8]);
        assert_eq!(
            link.replace_video_track(screen_track(&link)),
            Err(CallError::Webrtc)
        );
        link.apply_plan(Direction::SendRecv, Direction::RecvOnly)
            .unwrap();
        assert_eq!(
            link.replace_video_track(screen_track(&link)),
            Err(CallError::Webrtc)
        );
        assert_eq!(link.set_screen_share(None).await, Ok(()));
        link.hang_up();
    }

    #[test]
    fn a_link_is_made_from_a_thread_without_a_runtime() {
        link(vec![VideoCodec::Vp8]).hang_up();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_needs_a_server_and_a_codec() {
        assert!(matches!(
            PeerLink::new(vec![], vec![VideoCodec::Vp8], Arc::new(Quiet)),
            Err(CallError::InvalidConfig)
        ));
        assert!(matches!(
            PeerLink::new(relay_servers(), vec![], Arc::new(Quiet)),
            Err(CallError::InvalidConfig)
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_local_description_follows_set_local_description() {
        let link = link(vec![VideoCodec::Vp8]);
        link.apply_plan(Direction::SendRecv, Direction::Inactive)
            .unwrap();
        assert!(link.local_description().is_none());
        let offer = link.create_offer(false).await.unwrap();
        link.set_local_description(SdpKind::Offer, offer)
            .await
            .unwrap();
        assert!(link
            .local_description()
            .is_some_and(|d| d.contains("m=audio")));
        link.set_local_description(SdpKind::Rollback, String::new())
            .await
            .unwrap();
        assert!(link.local_description().is_none());
        link.hang_up();
    }
}
