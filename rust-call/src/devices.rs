//! Microphones, speakers and cameras. Audio goes through libwebrtc's platform audio device module (echo
//! cancellation, device lists, hot swap); cameras are listed and opened by `nokhwa`.

use std::sync::Mutex;

use livekit::{PlatformAudio, PlayoutDeviceId, RecordingDeviceId};
use nokhwa::utils::ApiBackend;

use crate::error::CallError;

/// A device the person can pick. A microphone's or speaker's `id` is stable across plugging and unplugging; a
/// camera's is its index in the list, which can change when cameras come and go. `name` is for the menu.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Device {
    /// What `select_*` takes.
    pub id: String,
    /// The device's name as the system shows it.
    pub name: String,
}

static AUDIO: Mutex<Option<PlatformAudio>> = Mutex::new(None);
static CAMERA: Mutex<Option<String>> = Mutex::new(None);

/// The shared platform audio of the process. It stays acquired once a device list or a call asked for it, with
/// recording idle until a microphone track sends.
pub(crate) fn audio() -> Result<PlatformAudio, CallError> {
    let mut slot = AUDIO.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(audio) = slot.as_ref() {
        return Ok(audio.clone());
    }
    let audio = PlatformAudio::new().map_err(|_| CallError::AudioDevice)?;
    Ok(slot.insert(audio).clone())
}

/// The id chosen with [`select_camera`], or `None` for the system's first camera.
pub(crate) fn camera_id() -> Option<String> {
    CAMERA.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The microphones, in the system's order.
#[uniffi::export]
pub fn microphones() -> Result<Vec<Device>, CallError> {
    Ok(audio()?
        .recording_devices()
        .map(|d| Device {
            id: d.id.as_str().to_string(),
            name: d.name,
        })
        .collect())
}

/// The speakers, in the system's order.
#[uniffi::export]
pub fn speakers() -> Result<Vec<Device>, CallError> {
    Ok(audio()?
        .playout_devices()
        .map(|d| Device {
            id: d.id.as_str().to_string(),
            name: d.name,
        })
        .collect())
}

/// The cameras. The first call on macOS may show the camera permission dialog.
#[uniffi::export]
pub fn cameras() -> Result<Vec<Device>, CallError> {
    // On a thread of its own: on Windows the query initialises COM for the thread it runs on, and the caller's thread
    // (the JVM's) must keep the apartment it has.
    let found = std::thread::spawn(|| nokhwa::query(ApiBackend::Auto))
        .join()
        .map_err(|_| CallError::Camera)?;
    Ok(found
        .map_err(|_| CallError::Camera)?
        .into_iter()
        .map(|c| Device {
            id: c.index().as_string(),
            name: c.human_name(),
        })
        .collect())
}

/// Uses the microphone `id` from now on, also in a call that is running.
#[uniffi::export]
pub fn select_microphone(id: String) -> Result<(), CallError> {
    audio()?
        .switch_recording_device(&RecordingDeviceId::from_unchecked_guid(&id))
        .map_err(|_| CallError::AudioDevice)
}

/// Uses the speaker `id` from now on, also in a call that is running.
#[uniffi::export]
pub fn select_speaker(id: String) -> Result<(), CallError> {
    audio()?
        .switch_playout_device(&PlayoutDeviceId::from_unchecked_guid(&id))
        .map_err(|_| CallError::AudioDevice)
}

/// Uses the camera `id` the next time a camera starts. A camera that is running keeps its device until it is
/// turned off and on again.
#[uniffi::export]
pub fn select_camera(id: String) {
    *CAMERA.lock().unwrap_or_else(|e| e.into_inner()) = Some(id);
}
