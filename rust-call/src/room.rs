//! A group call: one LiveKit room over a relay-only connection, every frame encrypted with the sender keys of
//! [`FrameKeys`] (the phones' key provider options, see [`crate::keys`]).

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use livekit::e2ee::key_provider::KeyProvider;
use livekit::e2ee::EncryptionType;
use livekit::options::{TrackPublishOptions, VideoCodec as PublishCodec, VideoEncoding};
use livekit::prelude::{
    LocalAudioTrack, LocalTrack, LocalTrackPublication, LocalVideoTrack, ParticipantIdentity,
    RemoteParticipant, RemoteTrack, Room as LkRoom, RoomEvent as LkEvent, RoomOptions, TrackSource,
};
use livekit::track::VideoQuality;
use livekit::webrtc::native::frame_cryptor::EncryptionState;
use livekit::webrtc::peer_connection_factory::{IceTransportsType, RtcConfiguration};
use livekit::webrtc::video_source::RtcVideoSource;
use livekit::webrtc::video_track::RtcVideoTrack;
use livekit::{DataPacket, PlatformAudio};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::task::JoinHandle;

use crate::camera::Camera;
use crate::devices;
use crate::error::CallError;
use crate::keys;
use crate::link::IceServer;
use crate::pair::{selected_pairs, CandidateType};
use crate::runtime::{guarded, run, runtime};
use crate::screen::ScreenCapture;
use crate::sdp::{filter, Policy};
use crate::video::{video_source, Pump, VideoSink};

/// The topic of the data messages of a group call.
const TOPIC: &str = "nyx";
/// How often, and how long apart, the relay guard looks for a selected pair.
const GUARD_LOOKS: u32 = 15;
const GUARD_WAIT: Duration = Duration::from_secs(1);

/// The sender keys of a call, by participant pseudonym: the key provider with the options of
/// `docs/protocols/group-calls.md` (HKDF, 256-bit keys, ratchet salt the UTF-8 bytes of the call id).
///
/// `Send + Sync`; make it before the room and give it to [`Room::connect`], so keys that arrive early are not lost.
#[derive(uniffi::Object)]
pub struct FrameKeys {
    provider: KeyProvider,
}

#[uniffi::export]
impl FrameKeys {
    /// The key provider of the call `call_id`.
    #[uniffi::constructor]
    pub fn new(call_id: String) -> Arc<Self> {
        Arc::new(Self {
            provider: keys::key_provider(&call_id),
        })
    }

    /// Sets, or replaces in place, the key of `pid` at `index` (0 for the sender key). False when it was refused.
    pub fn set_key(&self, pid: String, key: Vec<u8>, index: i32) -> bool {
        self.provider.set_key(&ParticipantIdentity(pid), index, key)
    }

    /// Ratchets the key of `pid` one step in the cryptor and returns the new material, or `None` when there is no key.
    pub fn ratchet(&self, pid: String, index: i32) -> Option<Vec<u8>> {
        self.provider.ratchet_key(&ParticipantIdentity(pid), index)
    }
}

/// Why a room ended under the call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum DropReason {
    /// The SFU or the network is gone.
    Unavailable,
    /// The selected candidate pair is not a relay candidate.
    NotRelayed,
}

/// What the room tells the call.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum RoomEvent {
    /// The connection dropped and is being re-established.
    Reconnecting,
    /// The connection is back and relayed again.
    Reconnected,
    /// The room is gone from under the call.
    Dropped {
        /// Why.
        reason: DropReason,
    },
    /// `pid` is in the room; `existing` when it was there before this device connected. A second session under the
    /// same pseudonym can replace the first in place: a `sid` other than the one seen before for `pid` is the old
    /// session leaving and a new one joining.
    RemotePresent {
        /// The pseudonym.
        pid: String,
        /// The SFU's id of this session of the participant.
        sid: String,
        /// Whether it was already there.
        existing: bool,
    },
    /// `pid` left. Not a leave when `sid` is no longer the session last seen for `pid`: the session that replaced
    /// it is still there. After a full reconnect of the SDK this comes for every participant, right after
    /// `Reconnecting`, followed by `RemotePresent` with the same sids. A participant that left is no longer proven: call
    /// [`Room::set_proven`] again after its `RemotePresent`.
    RemoteLeft {
        /// The pseudonym.
        pid: String,
        /// The SFU's id of the session that left.
        sid: String,
    },
    /// A message of `pid` on the data channel, as it came: the raw ratchet ciphertext.
    Data {
        /// The sender.
        pid: String,
        /// The payload.
        payload: Vec<u8>,
    },
    /// Who speaks now.
    Speakers {
        /// The pseudonyms.
        pids: Vec<String>,
    },
    /// The microphone or the camera of `pid` changed; the field that did not is `None`.
    RemoteState {
        /// The pseudonym.
        pid: String,
        /// Whether the microphone is muted.
        muted: Option<bool>,
        /// Whether the camera is on.
        camera: Option<bool>,
    },
    /// `pid` started or stopped sharing a screen or window. At most one participant shares at a time; a new share
    /// replaces the old one.
    RemoteScreen {
        /// The pseudonym.
        pid: String,
        /// Whether the share is on.
        sharing: bool,
    },
    /// The screen or window we share went away (it was closed, or the system stopped the capture). The share is
    /// over; call `set_screen_share(None)` from elsewhere to take it down.
    ScreenShareEnded,
    /// The frames of `pid` cannot be opened (a key is missing or wrong), or can again.
    FrameFailure {
        /// The pseudonym.
        pid: String,
        /// True while they cannot be opened.
        failing: bool,
    },
}

/// Receives the events of a room.
///
/// `Send + Sync`: called on a thread of the crate, one event at a time, except that `ScreenShareEnded` comes from
/// the capture thread and can overlap one. It must not call back into the [`Room`], except [`Room::set_proven`], which
/// only takes a short lock.
#[uniffi::export(with_foreign)]
pub trait RoomListener: Send + Sync {
    /// An event, in the order it happened.
    fn on_event(&self, event: RoomEvent);
}

/// A listener whose exceptions do not end the event task.
struct Guarded(Arc<dyn RoomListener>);

impl RoomListener for Guarded {
    fn on_event(&self, event: RoomEvent) {
        guarded(|| self.0.on_event(event));
    }
}

#[derive(Default)]
struct Local {
    microphone: Option<LocalTrackPublication>,
    camera: Option<(LocalTrackPublication, Camera)>,
    screen: Option<(LocalTrackPublication, ScreenCapture)>,
}

/// A picture to show: the camera of a participant (`None` for our own), or the one screen being shared.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Slot {
    Camera(Option<String>),
    Screen,
}

/// What may be heard and seen of the others. A track is subscribed only when its publisher is proven (the app set a key
/// for it) and the SFU announced it as GCM-encrypted: the SDK plays a track published with no encryption as it comes,
/// so it must never be subscribed. The room does not subscribe by itself.
#[derive(Default, Clone)]
struct Playback {
    /// The pseudonyms that hold a key.
    proven: HashSet<String>,
    /// The pseudonyms whose camera is shown.
    visible: HashSet<String>,
    focused: Option<String>,
}

impl Playback {
    /// Whether the track `source` of `pid`, published with `encryption`, may be subscribed. Audio and a screen follow
    /// the pseudonym; a camera only while it is shown.
    fn wants(&self, pid: &str, source: TrackSource, encryption: EncryptionType) -> bool {
        if encryption != EncryptionType::Gcm || !self.proven.contains(pid) {
            return false;
        }
        match source {
            TrackSource::Microphone | TrackSource::Screenshare => true,
            TrackSource::Camera => self.visible.contains(pid),
            _ => false,
        }
    }
}

/// Subscribes the tracks of `participant` that `playback` wants and drops the others. `resend` repeats the request for a
/// track already in the wanted state (an unsubscribe the SFU may have lost on a dying socket, a quality the app asked
/// again). The guard of `playback` is held throughout, so two passes cannot interleave and leave a track that the later
/// state does not want. Needs the runtime of the crate around it: subscribing spawns tasks.
fn apply(playback: &Mutex<Playback>, participant: &RemoteParticipant, resend: bool) {
    let playback = lock(playback);
    let pid = participant.identity().0;
    for publication in participant.track_publications().values() {
        let source = publication.source();
        let wanted = playback.wants(&pid, source, publication.encryption_type());
        let changed = publication.is_desired() != wanted;
        if changed || (resend && !wanted) {
            // `set_subscribed(false)` only detaches the track; the unpublish path disables it first, so do the same
            if !wanted {
                if let Some(track) = publication.track() {
                    track.disable();
                }
            }
            publication.set_subscribed(wanted);
        }
        if wanted && source == TrackSource::Camera && (changed || resend) {
            let high = playback.focused.as_deref() == Some(pid.as_str());
            publication.set_video_quality(if high {
                VideoQuality::High
            } else {
                VideoQuality::Low
            });
        }
    }
}

#[derive(Default)]
struct Pictures {
    tracks: HashMap<Slot, RtcVideoTrack>,
    sinks: HashMap<Slot, (Arc<dyn VideoSink>, u32)>,
    pumps: HashMap<Slot, Pump>,
    /// Who shares the screen of [`Slot::Screen`].
    sharer: Option<String>,
}

impl Pictures {
    /// Starts the pump of every picture that has both a track and a sink and stops the others.
    fn rewire(&mut self) {
        self.pumps
            .retain(|who, _| self.tracks.contains_key(who) && self.sinks.contains_key(who));
        for (who, (sink, max_edge)) in &self.sinks {
            let Some(track) = self.tracks.get(who) else {
                continue;
            };
            if !self.pumps.contains_key(who) {
                if let Some(pump) = Pump::start(track.clone(), sink.clone(), *max_edge) {
                    self.pumps.insert(who.clone(), pump);
                }
            }
        }
    }
}

/// A seat in a group call.
///
/// `Send + Sync`: every method may be called from any thread. Leave with [`Room::disconnect`]; dropping the object
/// does not leave the room.
#[derive(uniffi::Object)]
pub struct Room {
    room: Arc<LkRoom>,
    events: Mutex<Option<JoinHandle<()>>>,
    local: tokio::sync::Mutex<Local>,
    pictures: Arc<Mutex<Pictures>>,
    playback: Arc<Mutex<Playback>>,
    listener: Arc<dyn RoomListener>,
    audio: Option<PlatformAudio>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

#[uniffi::export]
impl Room {
    /// Joins the room of the grant: the SFU at `url` with `token`, relay only through `ice_servers`, with the frame
    /// keys of `keys`. Returns once the room is connected and its selected candidate pair is a relay pair; fails with
    /// `NotRelayed` (after leaving) when it is not.
    #[uniffi::constructor]
    pub async fn connect(
        url: String,
        token: String,
        ice_servers: Vec<IceServer>,
        keys: Arc<FrameKeys>,
        listener: Arc<dyn RoomListener>,
    ) -> Result<Arc<Self>, CallError> {
        let mut rtc = RtcConfiguration::default();
        rtc.ice_transport_type = IceTransportsType::Relay;
        rtc.ice_servers = ice_servers
            .into_iter()
            .map(|s| livekit::webrtc::peer_connection_factory::IceServer {
                urls: s.urls,
                username: s.username,
                password: s.credential,
            })
            .collect();
        if rtc.ice_servers.is_empty() {
            return Err(CallError::InvalidConfig);
        }
        let mut options = RoomOptions::default();
        // Nothing is subscribed by itself: see `Playback`.
        options.auto_subscribe = false;
        options.adaptive_stream = false;
        options.dynacast = false;
        options.rtc_config = rtc;
        // The deprecated field on purpose: only `encryption` switches data-channel encryption on, and the phones
        // cannot read an encrypted `key` message.
        #[allow(deprecated)]
        {
            options.e2ee = Some(keys::e2ee_options(keys.provider.clone()));
        }
        livekit::rtc_engine::set_sdp_filter(|sdp| filter(sdp, Policy::Room));
        let audio = devices::audio().ok();
        let listener: Arc<dyn RoomListener> = Arc::new(Guarded(listener));
        // Joined on a task of its own, which closes the room again when this call was cancelled meanwhile, so a hang-up
        // during the join leaves no phantom participant.
        let (joined_tx, joined_rx) = tokio::sync::oneshot::channel();
        runtime()?.spawn(async move {
            let joined = join(&url, &token, options).await;
            if let Err(Ok((room, _))) = joined_tx.send(joined) {
                let _ = room.close().await;
            }
        });
        let (room, mut events) = joined_rx.await.map_err(|_| CallError::Webrtc)??;
        for (pid, participant) in room.remote_participants() {
            listener.on_event(RoomEvent::RemotePresent {
                pid: pid.0,
                sid: participant.sid().into(),
                existing: true,
            });
            announce(&listener, &participant);
        }
        let pictures = Arc::new(Mutex::new(Pictures::default()));
        let playback = Arc::new(Mutex::new(Playback::default()));
        let task = {
            let (room, listener, pictures, playback) = (
                room.clone(),
                listener.clone(),
                pictures.clone(),
                playback.clone(),
            );
            runtime()?.spawn(async move {
                while let Some(event) = events.recv().await {
                    if handle(&room, &listener, &pictures, &playback, event).await {
                        break;
                    }
                }
            })
        };
        Ok(Arc::new(Self {
            room,
            events: Mutex::new(Some(task)),
            local: tokio::sync::Mutex::new(Local::default()),
            pictures,
            playback,
            listener,
            audio,
        }))
    }

    /// Turns our microphone on or off. The first time it publishes the track; after that it mutes and unmutes it.
    pub async fn set_microphone(&self, enabled: bool) -> Result<(), CallError> {
        let mut local = self.local.lock().await;
        if let Some(publication) = local.microphone.clone() {
            // Muting spawns a task, so it needs the runtime of the crate around it.
            run(async move {
                if enabled {
                    publication.unmute();
                } else {
                    publication.mute();
                }
            })
            .await?;
            return Ok(());
        }
        if !enabled {
            return Ok(());
        }
        let audio = self.audio.as_ref().ok_or(CallError::AudioDevice)?;
        let track = LocalAudioTrack::create_audio_track("mic", audio.rtc_source());
        let options = TrackPublishOptions {
            source: TrackSource::Microphone,
            ..Default::default()
        };
        let participant = self.room.local_participant();
        let publication = run(async move {
            participant
                .publish_track(LocalTrack::Audio(track), options)
                .await
        })
        .await?
        .map_err(|_| CallError::Webrtc)?;
        local.microphone = Some(publication);
        Ok(())
    }

    /// Turns our camera on (opens the device, publishes VP8 video) or off (unpublishes and releases the device).
    /// Turning it on can wait on the camera permission dialog.
    pub async fn set_camera(&self, enabled: bool) -> Result<(), CallError> {
        let mut local = self.local.lock().await;
        if !enabled {
            let Some((publication, camera)) = local.camera.take() else {
                return Ok(());
            };
            drop(camera);
            {
                let mut pictures = lock(&self.pictures);
                pictures.tracks.remove(&Slot::Camera(None));
                pictures.rewire();
            }
            return self.unpublish(&publication).await;
        }
        if local.camera.is_some() {
            return Ok(());
        }
        let source = video_source(1280, 720, false)?;
        let id = devices::camera_id();
        let started = source.clone();
        let camera = run(async move {
            tokio::task::spawn_blocking(move || Camera::start(started, id)).await
        })
        .await?
        .map_err(|_| CallError::Camera)??;
        let track = LocalVideoTrack::create_video_track("camera", RtcVideoSource::Native(source));
        let rtc_track = track.rtc_track();
        let options = TrackPublishOptions {
            source: TrackSource::Camera,
            video_codec: PublishCodec::VP8,
            ..Default::default()
        };
        let participant = self.room.local_participant();
        let publication = run(async move {
            participant
                .publish_track(LocalTrack::Video(track), options)
                .await
        })
        .await?
        .map_err(|_| CallError::Webrtc)?;
        local.camera = Some((publication, camera));
        let mut pictures = lock(&self.pictures);
        pictures.tracks.insert(Slot::Camera(None), rtc_track);
        pictures.rewire();
        Ok(())
    }

    /// Shares the screen or window `source_id` (from [`crate::screen_sources`]) as a screen-share track under the
    /// frame keys of the call, replacing a share that is running, or with `None` takes the share down. Turning it on
    /// can wait on the system's permission or portal dialog, and fails with `ScreenPermission` when it is refused.
    /// The track is published only when the room's frame cryptor covers it; otherwise it is unpublished again and
    /// the call fails with `Webrtc`, so no picture ever leaves unencrypted. The room carries one share at a time,
    /// ours or another participant's: the apps stop offering the picker while someone else shares.
    pub async fn set_screen_share(&self, source_id: Option<String>) -> Result<(), CallError> {
        // Started before `local` is taken: the system's dialog can take a minute, and the microphone must stay
        // switchable meanwhile.
        let started = match source_id {
            Some(id) => {
                let source = video_source(1920, 1080, true)?;
                let listener = self.listener.clone();
                let capture = {
                    let source = source.clone();
                    run(async move {
                        tokio::task::spawn_blocking(move || {
                            ScreenCapture::start(source, &id, move || {
                                listener.on_event(RoomEvent::ScreenShareEnded)
                            })
                        })
                        .await
                    })
                    .await?
                    .map_err(|_| CallError::ScreenCapture)??
                };
                Some((source, capture))
            }
            None => None,
        };
        let mut local = self.local.lock().await;
        if let Some((publication, capture)) = local.screen.take() {
            drop(capture);
            self.unpublish(&publication).await?;
        }
        let Some((source, capture)) = started else {
            return Ok(());
        };
        let track = LocalVideoTrack::create_video_track("screen", RtcVideoSource::Native(source));
        let participant = self.room.local_participant();
        let publication = run(async move {
            participant
                .publish_track(LocalTrack::Video(track), screen_publish_options())
                .await
        })
        .await?
        .map_err(|_| CallError::Webrtc)?;
        if !self.encrypted(&publication) {
            drop(capture);
            self.unpublish(&publication).await?;
            return Err(CallError::Webrtc);
        }
        local.screen = Some((publication, capture));
        Ok(())
    }

    /// Sends `payload` on the reliable data channel to `pid` only; false when it did not go.
    pub async fn send_data(&self, pid: String, payload: Vec<u8>) -> bool {
        let participant = self.room.local_participant();
        let packet = DataPacket {
            payload,
            topic: Some(TOPIC.to_string()),
            reliable: true,
            destination_identities: vec![ParticipantIdentity(pid)],
        };
        matches!(
            run(async move { participant.publish_data(packet).await }).await,
            Ok(Ok(()))
        )
    }

    /// Sets the pseudonyms that hold a key, those a proof set one for, and subscribes their tracks that are published
    /// GCM-encrypted (audio and a screen share; a camera when it is shown, see [`Room::show_video_of`]). A pseudonym
    /// that is not in the list loses its subscriptions at once. Call it whenever the set changes; tracks that appear
    /// later are taken by the room itself under the last set.
    pub fn set_proven(&self, pids: Vec<String>) {
        lock(&self.playback).proven = pids.into_iter().collect();
        self.apply_all(false);
    }

    /// Subscribes to the video of the `visible` pseudonyms, `focused` in the high layer and the rest in the low
    /// one, as far as they are proven; audio follows [`Room::set_proven`] alone.
    pub fn show_video_of(&self, visible: Vec<String>, focused: Option<String>) {
        {
            let mut playback = lock(&self.playback);
            playback.visible = visible.into_iter().collect();
            playback.focused = focused;
        }
        self.apply_all(true);
    }

    /// Sends the pictures of `pid` (our own camera for `None`) to `sink`, each scaled down to at most `max_edge`
    /// pixels on its longer side (0 for the size it has). No sink stops them.
    pub fn set_video_sink(
        &self,
        pid: Option<String>,
        sink: Option<Arc<dyn VideoSink>>,
        max_edge: u32,
    ) {
        self.set_sink(Slot::Camera(pid), sink, max_edge);
    }

    /// Sends the pictures of the screen that another participant shares to `sink`, each scaled down to at most
    /// `max_edge` pixels on its longer side (0 for the size it has). No sink stops them. Our own share is not sent
    /// back.
    pub fn set_screen_sink(&self, sink: Option<Arc<dyn VideoSink>>, max_edge: u32) {
        self.set_sink(Slot::Screen, sink, max_edge);
    }

    /// Leaves the room and releases the microphone and the camera. Idempotent.
    pub async fn disconnect(&self) {
        if let Some(task) = lock(&self.events).take() {
            task.abort();
        }
        // Leave first: a camera that waits on its permission dialog holds `local` for a minute.
        let room = self.room.clone();
        let _ = run(async move { room.close().await }).await;
        *lock(&self.pictures) = Pictures::default();
        *self.local.lock().await = Local::default();
    }
}

impl Room {
    fn apply_all(&self, resend: bool) {
        let Ok(runtime) = runtime() else {
            return;
        };
        let _entered = runtime.enter();
        for participant in self.room.remote_participants().values() {
            apply(&self.playback, participant, resend);
        }
    }

    fn set_sink(&self, slot: Slot, sink: Option<Arc<dyn VideoSink>>, max_edge: u32) {
        let mut pictures = lock(&self.pictures);
        match sink {
            Some(sink) => {
                pictures.sinks.insert(slot.clone(), (sink, max_edge));
                pictures.pumps.remove(&slot);
            }
            None => {
                pictures.sinks.remove(&slot);
            }
        }
        pictures.rewire();
    }

    async fn unpublish(&self, publication: &LocalTrackPublication) -> Result<(), CallError> {
        let participant = self.room.local_participant();
        let sid = publication.sid();
        run(async move { participant.unpublish_track(&sid).await })
            .await?
            .map(drop)
            .map_err(|_| CallError::Webrtc)
    }

    /// Whether the room's frame cryptor has taken the sender of `publication`: the key provider of the call is then
    /// applied to every frame of it.
    fn encrypted(&self, publication: &LocalTrackPublication) -> bool {
        let identity = self.room.local_participant().identity();
        self.room
            .e2ee_manager()
            .frame_cryptors()
            .get(&(identity, publication.sid()))
            .is_some_and(|cryptor| cryptor.enabled())
    }
}

/// A screen is text and edges: one VP8 stream, no simulcast, at most 15 pictures a second and 1.5 Mbit/s.
fn screen_publish_options() -> TrackPublishOptions {
    TrackPublishOptions {
        source: TrackSource::Screenshare,
        video_codec: PublishCodec::VP8,
        simulcast: false,
        video_encoding: Some(VideoEncoding {
            max_bitrate: 1_500_000,
            max_framerate: 15.0,
        }),
        ..Default::default()
    }
}

/// Joins the room and holds it to the relay guard; a room that fails either is closed again.
async fn join(
    url: &str,
    token: &str,
    options: RoomOptions,
) -> Result<(Arc<LkRoom>, UnboundedReceiver<LkEvent>), CallError> {
    let (room, events) = LkRoom::connect(url, token, options)
        .await
        .map_err(|_| CallError::Connect)?;
    let room = Arc::new(room);
    if room.e2ee_manager().is_dc_encryption_enabled() {
        let _ = room.close().await;
        return Err(CallError::Connect);
    }
    if !relayed(&room).await {
        let _ = room.close().await;
        return Err(CallError::NotRelayed);
    }
    Ok((room, events))
}

/// True once every transport of the room that has stats selected a pair whose local candidate is a relay candidate
/// with a relay protocol; false when one did not, or none did within the looks.
async fn relayed(room: &LkRoom) -> bool {
    for look in 0..GUARD_LOOKS {
        let Ok(stats) = room.get_stats().await else {
            return false;
        };
        let pairs: Vec<_> = [&stats.publisher_stats, &stats.subscriber_stats]
            .into_iter()
            .filter(|report| !report.is_empty())
            .flat_map(|report| selected_pairs(report))
            .collect();
        let relay = |p: &crate::pair::SelectedPair| {
            p.local_type == CandidateType::Relay && p.local_relay_protocol.is_some()
        };
        if pairs.iter().flatten().any(|p| !relay(p)) {
            return false;
        }
        if !pairs.is_empty() && pairs.iter().all(Option::is_some) {
            return true;
        }
        if look + 1 < GUARD_LOOKS {
            tokio::time::sleep(GUARD_WAIT).await;
        }
    }
    false
}

fn announce(listener: &Arc<dyn RoomListener>, participant: &RemoteParticipant) {
    let pid = participant.identity().0;
    for publication in participant.track_publications().values() {
        publication_state(listener, &pid, publication.source(), publication.is_muted());
    }
}

fn publication_state(
    listener: &Arc<dyn RoomListener>,
    pid: &str,
    source: TrackSource,
    muted: bool,
) {
    let pid = pid.to_string();
    match source {
        TrackSource::Microphone => listener.on_event(RoomEvent::RemoteState {
            pid,
            muted: Some(muted),
            camera: None,
        }),
        TrackSource::Camera => listener.on_event(RoomEvent::RemoteState {
            pid,
            muted: None,
            camera: Some(!muted),
        }),
        TrackSource::Screenshare => listener.on_event(RoomEvent::RemoteScreen {
            pid,
            sharing: !muted,
        }),
        _ => {}
    }
}

/// Passes one event of the room on; true when the room is over and no event follows.
async fn handle(
    room: &Arc<LkRoom>,
    listener: &Arc<dyn RoomListener>,
    pictures: &Mutex<Pictures>,
    playback: &Mutex<Playback>,
    event: LkEvent,
) -> bool {
    match event {
        LkEvent::Reconnecting => listener.on_event(RoomEvent::Reconnecting),
        LkEvent::Reconnected => {
            if relayed(room).await {
                for participant in room.remote_participants().values() {
                    apply(playback, participant, true);
                }
                listener.on_event(RoomEvent::Reconnected);
            } else {
                let _ = room.close().await;
                listener.on_event(RoomEvent::Dropped {
                    reason: DropReason::NotRelayed,
                });
                return true;
            }
        }
        LkEvent::Disconnected { .. } => {
            listener.on_event(RoomEvent::Dropped {
                reason: DropReason::Unavailable,
            });
            return true;
        }
        LkEvent::ParticipantConnected(participant) => {
            listener.on_event(RoomEvent::RemotePresent {
                pid: participant.identity().0,
                sid: participant.sid().into(),
                existing: false,
            });
            apply(playback, &participant, false);
            announce(listener, &participant);
        }
        LkEvent::ParticipantDisconnected(participant) => {
            // A session that replaces this one under the pseudonym arrives unproven: the app proves it again
            lock(playback).proven.remove(&participant.identity().0);
            listener.on_event(RoomEvent::RemoteLeft {
                pid: participant.identity().0,
                sid: participant.sid().into(),
            });
        }
        LkEvent::ActiveSpeakersChanged { speakers } => {
            listener.on_event(RoomEvent::Speakers {
                pids: speakers.iter().map(|s| s.identity().0).collect(),
            });
        }
        LkEvent::DataReceived {
            payload,
            topic,
            participant: Some(participant),
            ..
        } if topic.as_deref() == Some(TOPIC) => {
            listener.on_event(RoomEvent::Data {
                pid: participant.identity().0,
                payload: payload.to_vec(),
            });
        }
        LkEvent::TrackMuted {
            participant,
            publication,
        } => {
            publication_state(
                listener,
                &participant.identity().0,
                publication.source(),
                true,
            );
        }
        LkEvent::TrackUnmuted {
            participant,
            publication,
        } => {
            publication_state(
                listener,
                &participant.identity().0,
                publication.source(),
                false,
            );
        }
        LkEvent::TrackPublished {
            participant,
            publication,
        } => {
            apply(playback, &participant, false);
            publication_state(
                listener,
                &participant.identity().0,
                publication.source(),
                publication.is_muted(),
            );
        }
        LkEvent::TrackUnpublished {
            participant,
            publication,
        } => {
            publication_state(
                listener,
                &participant.identity().0,
                publication.source(),
                true,
            );
        }
        // The SDK attaches every track the SFU sends, subscribed by us or not: look at the rule again before one plays
        LkEvent::TrackSubscribed {
            track,
            participant,
            publication,
        } if !lock(playback).wants(
            &participant.identity().0,
            publication.source(),
            publication.encryption_type(),
        ) =>
        {
            track.disable();
            publication.set_subscribed(false);
        }
        LkEvent::TrackSubscribed {
            track: RemoteTrack::Video(track),
            participant,
            publication,
        } => {
            let pid = participant.identity().0;
            let slot = match publication.source() {
                TrackSource::Camera => Slot::Camera(Some(pid.clone())),
                TrackSource::Screenshare => Slot::Screen,
                _ => return false,
            };
            let mut pictures = lock(pictures);
            if slot == Slot::Screen {
                pictures.sharer = Some(pid);
            }
            pictures.pumps.remove(&slot);
            pictures.tracks.insert(slot, track.rtc_track());
            pictures.rewire();
        }
        LkEvent::TrackUnsubscribed {
            track: RemoteTrack::Video(_),
            participant,
            publication,
        } => {
            let pid = participant.identity().0;
            let mut pictures = lock(pictures);
            match publication.source() {
                TrackSource::Camera => {
                    pictures.tracks.remove(&Slot::Camera(Some(pid)));
                }
                // A share that another participant took over is not ours to clear.
                TrackSource::Screenshare if pictures.sharer.as_ref() == Some(&pid) => {
                    pictures.sharer = None;
                    pictures.tracks.remove(&Slot::Screen);
                }
                _ => {}
            }
            pictures.rewire();
        }
        LkEvent::E2eeStateChanged { participant, state } => {
            let healthy = matches!(
                state,
                EncryptionState::Ok | EncryptionState::New | EncryptionState::KeyRatcheted
            );
            listener.on_event(RoomEvent::FrameFailure {
                pid: participant.identity().0,
                failing: !healthy,
            });
        }
        _ => {}
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_screen_is_one_vp8_stream_under_the_screen_share_source() {
        let options = screen_publish_options();
        assert_eq!(options.source, TrackSource::Screenshare);
        assert!(matches!(options.video_codec, PublishCodec::VP8));
        assert!(!options.simulcast);
        let encoding = options.video_encoding.expect("an encoding of its own");
        assert!(encoding.max_bitrate <= 2_000_000 && encoding.max_framerate <= 15.0);
    }

    fn playback(proven: &[&str], visible: &[&str]) -> Playback {
        Playback {
            proven: proven.iter().map(|p| p.to_string()).collect(),
            visible: visible.iter().map(|p| p.to_string()).collect(),
            focused: None,
        }
    }

    #[test]
    fn only_gcm_tracks_of_proven_pseudonyms_are_subscribed() {
        let playback = playback(&["a"], &["a"]);
        let cases = [
            ("a", TrackSource::Microphone, EncryptionType::Gcm, true),
            ("a", TrackSource::Screenshare, EncryptionType::Gcm, true),
            ("a", TrackSource::Camera, EncryptionType::Gcm, true),
            ("a", TrackSource::Microphone, EncryptionType::None, false),
            ("a", TrackSource::Camera, EncryptionType::None, false),
            ("a", TrackSource::Screenshare, EncryptionType::Custom, false),
            ("b", TrackSource::Microphone, EncryptionType::Gcm, false),
            ("b", TrackSource::Camera, EncryptionType::Gcm, false),
            (
                "a",
                TrackSource::ScreenshareAudio,
                EncryptionType::Gcm,
                false,
            ),
        ];
        for (pid, source, encryption, wanted) in cases {
            assert_eq!(
                playback.wants(pid, source, encryption),
                wanted,
                "{pid} {source:?} {encryption:?}"
            );
        }
    }

    #[test]
    fn a_camera_is_subscribed_only_while_shown() {
        let hidden = playback(&["a"], &[]);
        assert!(!hidden.wants("a", TrackSource::Camera, EncryptionType::Gcm));
        assert!(hidden.wants("a", TrackSource::Microphone, EncryptionType::Gcm));
    }

    #[test]
    fn nobody_is_subscribed_before_a_proof() {
        let start = Playback::default();
        assert!(!start.wants("a", TrackSource::Microphone, EncryptionType::Gcm));
    }
}
