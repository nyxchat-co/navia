//! K0 call gate: joins one room of a navia-server mediator the way the apps do (anonymous `POST /gcall/join`, relay-only
//! through the TURN server of the grant, per-sender AES-GCM frame keys with the phones' key provider options), publishes
//! a tone and measures what it hears of the others. Prints one JSON object; no address, key or token goes in it, and the
//! run fails if data-channel encryption is on (the phones cannot read an encrypted `key` message).
//!
//! The secrets come on standard input as one JSON object, never on the command line (where `ps` shows them):
//! `{"auth": "<join token, base64url>", "key_hex": "<own key>", "peer_keys": {"<peer pid>": "<key hex>"}}`.
//!
//! ```bash
//! echo "$SECRETS" | nyx-call-gate --mediator https://mediator.example.org --room <32 hex> \
//!     --pid <own pid> --call-id <id> --hz 440 --peer <pid>:<hz> [--peer ...] --secs 20
//! ```

use futures::StreamExt;
use livekit::prelude::*;
use livekit::webrtc::audio_frame::AudioFrame;
use livekit::webrtc::audio_source::native::NativeAudioSource;
use livekit::webrtc::audio_source::{AudioSourceOptions, RtcAudioSource};
use livekit::webrtc::audio_stream::native::NativeAudioStream;
use livekit::webrtc::peer_connection_factory::{IceServer, IceTransportsType, RtcConfiguration};
use navia_call::keys;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::f64::consts::PI;
use std::io::Read;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const SAMPLE_RATE: u32 = 48_000;
const BLOCK: usize = 4800;

type Res<T> = Result<T, String>;

struct Peer {
    pid: String,
    key: Vec<u8>,
    hz: f64,
}

struct Args {
    mediator: String,
    room: String,
    auth: String,
    pid: String,
    call_id: String,
    key: Vec<u8>,
    hz: f64,
    peers: Vec<Peer>,
    secs: u64,
}

fn parse() -> Res<Args> {
    let mut flags: HashMap<String, Vec<String>> = HashMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(name) = it.next() {
        let value = it.next().ok_or(format!("{name} needs a value"))?;
        flags.entry(name).or_default().push(value);
    }
    let mut input = String::new();
    std::io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("stdin: {e}"))?;
    let secrets: Value =
        serde_json::from_str(&input).map_err(|e| format!("stdin is not JSON: {e}"))?;
    let secret = |n: &str| {
        secrets[n]
            .as_str()
            .map(str::to_string)
            .ok_or(format!("{n} is required on stdin"))
    };
    let one = |n: &str| {
        flags
            .get(n)
            .and_then(|v| v.first())
            .cloned()
            .ok_or(format!("{n} is required"))
    };
    let mut peers = Vec::new();
    for p in flags.get("--peer").into_iter().flatten() {
        let parts: Vec<&str> = p.split(':').collect();
        let [pid, key, hz] = parts[..] else {
            return Err("--peer is <pid>:<key hex>:<hz>".into());
        };
        peers.push(Peer {
            pid: pid.into(),
            key: hex::decode(key).map_err(|e| e.to_string())?,
            hz: hz.parse().map_err(|_| "peer hz")?,
        });
    }
    Ok(Args {
        mediator: one("--mediator")?.trim_end_matches('/').to_string(),
        room: one("--room")?,
        auth: secret("auth")?,
        pid: one("--pid")?,
        call_id: one("--call-id")?,
        key: hex::decode(secret("key_hex")?).map_err(|e| e.to_string())?,
        hz: one("--hz")?.parse().map_err(|_| "hz")?,
        peers,
        secs: one("--secs")?.parse().map_err(|_| "secs")?,
    })
}

async fn join_grant(a: &Args) -> Res<Value> {
    let res = reqwest::Client::new()
        .post(format!("{}/gcall/join", a.mediator))
        .json(&json!({ "room": a.room, "auth": a.auth, "pid": a.pid }))
        .timeout(Duration::from_secs(20))
        .send()
        .await
        .map_err(|e| format!("join request: {e}"))?;
    if !res.status().is_success() {
        return Err(format!("join answered {}", res.status()));
    }
    res.json().await.map_err(|e| format!("join body: {e}"))
}

/// The energy of the tone at `hz` in `block`, and the block's total energy, in the same unit.
fn goertzel(block: &[i16], hz: f64) -> (f64, f64) {
    let n = block.len() as f64;
    let w = 2.0 * PI * hz / f64::from(SAMPLE_RATE);
    let (mut re, mut im, mut total) = (0.0, 0.0, 0.0);
    for (i, s) in block.iter().enumerate() {
        let s = f64::from(*s);
        re += s * (w * i as f64).cos();
        im += s * (w * i as f64).sin();
        total += s * s;
    }
    (2.0 * (re * re + im * im) / n, total)
}

#[derive(Default)]
struct Heard {
    tone: f64,
    total: f64,
    samples: u64,
}

async fn run(a: Args) -> Res<Value> {
    let t0 = Instant::now();
    let grant = join_grant(&a).await?;
    let join_http = t0.elapsed().as_millis() as u64;
    let url = grant["sfu"].as_str().ok_or("no sfu")?;
    let token = grant["token"].as_str().ok_or("no token")?;
    let mut ice = Vec::new();
    for s in grant["ice_servers"].as_array().ok_or("no ice servers")? {
        ice.push(IceServer {
            urls: s["urls"]
                .as_array()
                .ok_or("urls")?
                .iter()
                .filter_map(|u| u.as_str().map(str::to_string))
                .collect(),
            username: s["username"].as_str().unwrap_or("").to_string(),
            password: s["credential"].as_str().unwrap_or("").to_string(),
        });
    }

    let provider = keys::key_provider(&a.call_id);
    provider.set_key(
        &ParticipantIdentity(a.pid.clone()),
        keys::KEY_INDEX,
        a.key.clone(),
    );
    for p in &a.peers {
        provider.set_key(
            &ParticipantIdentity(p.pid.clone()),
            keys::KEY_INDEX,
            p.key.clone(),
        );
    }
    let mut options = RoomOptions::default();
    options.auto_subscribe = true;
    options.single_peer_connection = true;
    let mut rtc = RtcConfiguration::default();
    rtc.ice_servers = ice;
    rtc.ice_transport_type = IceTransportsType::Relay;
    options.rtc_config = rtc;
    // The deprecated field on purpose: only `encryption` switches data-channel encryption on.
    #[allow(deprecated)]
    {
        options.e2ee = Some(keys::e2ee_options(provider));
    }

    let (room, mut events) = Room::connect(url, token, options)
        .await
        .map_err(|e| format!("connect: {e}"))?;
    let dc_encryption = room.e2ee_manager().is_dc_encryption_enabled();
    if dc_encryption {
        return Err("data-channel encryption is on".into());
    }
    let connect_ms = t0.elapsed().as_millis() as u64;

    let source = NativeAudioSource::new(AudioSourceOptions::default(), SAMPLE_RATE, 1, 200);
    let track = LocalAudioTrack::create_audio_track("mic", RtcAudioSource::Native(source.clone()));
    room.local_participant()
        .publish_track(
            LocalTrack::Audio(track),
            TrackPublishOptions {
                source: TrackSource::Microphone,
                ..Default::default()
            },
        )
        .await
        .map_err(|e| format!("publish audio: {e}"))?;
    let hz = a.hz;
    let tone_task = tokio::spawn(async move {
        let mut phase = 0f64;
        let step = 2.0 * PI * hz / f64::from(SAMPLE_RATE);
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        loop {
            tick.tick().await;
            let data: Vec<i16> = (0..480)
                .map(|_| {
                    phase += step;
                    (phase.sin() * 8000.0) as i16
                })
                .collect();
            let frame = AudioFrame {
                data: data.into(),
                sample_rate: SAMPLE_RATE,
                num_channels: 1,
                samples_per_channel: 480,
            };
            let _ = source.capture_frame(&frame).await;
        }
    });

    let heard: Arc<Mutex<HashMap<String, Heard>>> = Arc::default();
    let states: Arc<Mutex<HashMap<String, Vec<String>>>> = Arc::default();
    let hz_of: HashMap<String, f64> = a.peers.iter().map(|p| (p.pid.clone(), p.hz)).collect();
    let mut tasks = vec![tone_task];
    let deadline = t0 + Duration::from_secs(a.secs);
    while Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(Some(event)) = tokio::time::timeout(left, events.recv()).await else {
            break;
        };
        match event {
            RoomEvent::E2eeStateChanged { participant, state } => {
                let mut s = states.lock().unwrap_or_else(PoisonError::into_inner);
                s.entry(mask(&participant.identity().0))
                    .or_default()
                    .push(format!("{state:?}"));
            }
            RoomEvent::TrackSubscribed {
                track: RemoteTrack::Audio(audio),
                participant,
                ..
            } => {
                let pid = participant.identity().0;
                let Some(&hz) = hz_of.get(&pid) else { continue };
                let heard = heard.clone();
                let who = mask(&pid);
                tasks.push(tokio::spawn(async move {
                    let mut stream =
                        NativeAudioStream::new(audio.rtc_track(), SAMPLE_RATE as i32, 1);
                    let mut block: Vec<i16> = Vec::new();
                    while let Some(frame) = stream.next().await {
                        block.extend_from_slice(&frame.data);
                        while block.len() >= BLOCK {
                            let (tone, total) = goertzel(&block[..BLOCK], hz);
                            let mut m = heard.lock().unwrap_or_else(PoisonError::into_inner);
                            let h = m.entry(who.clone()).or_default();
                            h.tone += tone;
                            h.total += total;
                            h.samples += BLOCK as u64;
                            block.drain(..BLOCK);
                        }
                    }
                }));
            }
            _ => {}
        }
    }
    for t in tasks {
        t.abort();
    }
    let _ = room.close().await;
    let heard = heard.lock().unwrap_or_else(PoisonError::into_inner);
    let states = states.lock().unwrap_or_else(PoisonError::into_inner);
    // `tone_share` is 1.0 for a clean tone of the peer's frequency and near 0 for silence or noise.
    let peers: Value = heard
        .iter()
        .map(|(who, h)| {
            (
                who.clone(),
                json!({
                    "samples": h.samples,
                    "tone_share": if h.total > 0.0 { h.tone / h.total } else { 0.0 },
                }),
            )
        })
        .collect::<serde_json::Map<_, _>>()
        .into();
    Ok(json!({
        "join_http_ms": join_http,
        "connect_ms": connect_ms - join_http,
        "ice_transport": "relay",
        "dc_encryption": dc_encryption,
        "peers_heard": peers,
        "e2ee_states": states.clone(),
    }))
}

fn mask(pid: &str) -> String {
    pid.chars().take(4).collect::<String>() + "..."
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let result = match parse() {
        Ok(a) => run(a).await,
        Err(e) => Err(e),
    };
    match result {
        Ok(v) => {
            println!("{v}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
