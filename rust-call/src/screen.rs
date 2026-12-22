//! Screen sharing: the screens and windows that can be shared, and a capture thread that feeds one of them into a
//! video source. libwebrtc's desktop capturer does the capture (CoreGraphics on macOS 12 and 13, ScreenCaptureKit
//! from macOS 14, Windows Graphics Capture or DXGI on Windows, X11 or the PipeWire portal on Linux); this module
//! lists, filters and paces it.
//!
//! The windows of this process are never listed and never captured as windows: the patched `webrtc-sys` reports the
//! owning process of every window, and a window of this process is dropped at the list and again before a capture
//! starts. A whole-screen picture shows whatever is on the screen; see `exclude_windows_from_capture`.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use livekit::webrtc::desktop_capturer::{
    CaptureError, DesktopCaptureSourceType, DesktopCapturer, DesktopCapturerOptions, DesktopFrame,
};
use livekit::webrtc::native::yuv_helper::argb_to_i420;
use livekit::webrtc::video_frame::{I420Buffer, VideoFrame, VideoRotation};
use livekit::webrtc::video_source::native::NativeVideoSource;

use crate::error::CallError;
use crate::video::fit;

/// 15 pictures a second: text stays sharp and the stream stays near 1.5 Mbit/s.
const INTERVAL: Duration = Duration::from_millis(66);
/// No side of a shared picture is longer than this; a bigger screen is scaled down before it is encoded.
const MAX_EDGE: u32 = 1920;
/// How long the person has to answer the system's permission or portal dialog.
const DIALOG_WAIT: Duration = Duration::from_secs(60);

static EXCLUDED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// What a [`ScreenSource`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ScreenKind {
    /// A whole display.
    Screen,
    /// One window.
    Window,
}

/// A screen or window that can be shared.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ScreenSource {
    /// What `set_screen_share` takes. Opaque, and only good while the screen or window exists.
    pub id: String,
    /// The window title as the system reports it, or a name for the screen.
    pub title: String,
    /// Whole display or one window.
    pub kind: ScreenKind,
}

/// A source as libwebrtc lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Found {
    id: u64,
    title: String,
    /// The owning process of a window; 0 for a screen, or when the system does not say.
    pid: i64,
}

/// The screens and windows to offer, without the windows of this process. A screen's title is empty on some systems
/// and is then numbered. Under Wayland the system dialog picks, so the one entry is a placeholder that starts it.
///
/// On macOS this asks for the Screen Recording permission the first time and fails with `ScreenPermission` while it
/// is not granted; the person grants it in System Settings and the app restarts. Listing opens no capture.
#[uniffi::export]
pub fn screen_sources() -> Result<Vec<ScreenSource>, CallError> {
    require(access_granted())?;
    let mut sources = Vec::new();
    for &kind in kinds() {
        let capturer = capturer(kind)?;
        for (index, found) in visible(listed(&capturer, kind), own_pid(), &excluded_for(kind))
            .into_iter()
            .enumerate()
        {
            let title = match (kind, found.title.is_empty()) {
                (ScreenKind::Screen, true) => format!("Screen {}", index + 1),
                _ => found.title,
            };
            sources.push(ScreenSource {
                id: id_of(kind, found.id),
                title,
                kind,
            });
        }
    }
    Ok(sources)
}

/// Windows (by their native handle: the `HWND` on Windows, the window number on macOS, the X11 window on Linux) that
/// are never listed and never captured as windows, for windows of the app that the process check does not name; the
/// list replaces the one before. Windows of this process need no naming here. Only macOS 12 and 13 also leave the
/// first of them out of a whole-screen picture: libwebrtc's other screen capturers cannot, so the app marks its own
/// windows itself (`WDA_EXCLUDEFROMCAPTURE` on Windows) or offers windows instead of screens.
#[uniffi::export]
pub fn exclude_windows_from_capture(window_ids: Vec<u64>) {
    *EXCLUDED.lock().unwrap_or_else(|e| e.into_inner()) = window_ids;
}

fn excluded_for(kind: ScreenKind) -> Vec<u64> {
    match kind {
        ScreenKind::Window => EXCLUDED.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        ScreenKind::Screen => Vec::new(),
    }
}

fn own_pid() -> i64 {
    i64::from(std::process::id())
}

/// Drops the windows of `own_pid` and the `excluded` ones.
fn visible(sources: Vec<Found>, own_pid: i64, excluded: &[u64]) -> Vec<Found> {
    sources
        .into_iter()
        .filter(|s| s.pid != own_pid && !excluded.contains(&s.id))
        .collect()
}

fn id_of(kind: ScreenKind, raw: u64) -> String {
    match kind {
        ScreenKind::Screen => format!("screen:{raw}"),
        ScreenKind::Window => format!("window:{raw}"),
    }
}

fn parse(id: &str) -> Option<(ScreenKind, u64)> {
    let (kind, raw) = id.split_once(':')?;
    let kind = match kind {
        "screen" => ScreenKind::Screen,
        "window" => ScreenKind::Window,
        _ => return None,
    };
    Some((kind, raw.parse().ok()?))
}

/// Under Wayland the screens and windows are the portal's to list, so one capturer stands for both.
fn kinds() -> &'static [ScreenKind] {
    if portal() {
        &[ScreenKind::Screen]
    } else {
        &[ScreenKind::Screen, ScreenKind::Window]
    }
}

/// libwebrtc's own test for the PipeWire portal path: a Wayland session.
fn portal() -> bool {
    cfg!(target_os = "linux")
        && std::env::var("XDG_SESSION_TYPE").is_ok_and(|t| t.starts_with("wayland"))
        && std::env::var_os("WAYLAND_DISPLAY").is_some()
}

#[cfg(target_os = "macos")]
fn access_granted() -> bool {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
        fn CGRequestScreenCaptureAccess() -> bool;
    }
    // SAFETY: both are plain CoreGraphics calls without arguments; the second shows the system prompt once.
    unsafe { CGPreflightScreenCaptureAccess() || CGRequestScreenCaptureAccess() }
}

#[cfg(not(target_os = "macos"))]
fn access_granted() -> bool {
    true
}

fn require(granted: bool) -> Result<(), CallError> {
    if granted {
        Ok(())
    } else {
        Err(CallError::ScreenPermission)
    }
}

/// What it means when a capture fails before its first picture: under Wayland the person cancelled the portal
/// dialog; elsewhere the source is gone or cannot be read.
fn no_first_picture(portal: bool) -> CallError {
    if portal {
        CallError::ScreenPermission
    } else {
        CallError::ScreenCapture
    }
}

fn capturer(kind: ScreenKind) -> Result<DesktopCapturer, CallError> {
    let source_type = match kind {
        ScreenKind::Screen => DesktopCaptureSourceType::Screen,
        ScreenKind::Window => DesktopCaptureSourceType::Window,
    };
    #[cfg(target_os = "linux")]
    let source_type = if portal() {
        DesktopCaptureSourceType::Generic
    } else {
        source_type
    };
    let options = DesktopCapturerOptions::new(source_type);
    // Our own picker lists the sources; the system's picker would hide them from the list.
    #[cfg(target_os = "macos")]
    let options = {
        let mut options = options;
        options.set_sck_system_picker(false);
        options
    };
    DesktopCapturer::new(options).ok_or(CallError::ScreenCapture)
}

/// The sources of `capturer`. ScreenCaptureKit (macOS 14 and later) lists no display unless the system picker is on,
/// so the displays come from CoreGraphics, whose ids the capturer takes for a selection.
#[cfg(target_os = "macos")]
fn listed(capturer: &DesktopCapturer, kind: ScreenKind) -> Vec<Found> {
    match kind {
        ScreenKind::Screen => displays(),
        ScreenKind::Window => found(capturer),
    }
}

#[cfg(not(target_os = "macos"))]
fn listed(capturer: &DesktopCapturer, _kind: ScreenKind) -> Vec<Found> {
    found(capturer)
}

#[cfg(target_os = "macos")]
fn displays() -> Vec<Found> {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGGetActiveDisplayList(max: u32, displays: *mut u32, count: *mut u32) -> i32;
    }
    let mut ids = [0u32; 16];
    let mut count = 0u32;
    // SAFETY: `ids` has room for the 16 displays the call may write, and `count` is a plain out value.
    let status = unsafe { CGGetActiveDisplayList(ids.len() as u32, ids.as_mut_ptr(), &mut count) };
    if status != 0 {
        return Vec::new();
    }
    ids.iter()
        .take(count as usize)
        .map(|&id| Found {
            id: u64::from(id),
            title: String::new(),
            pid: 0,
        })
        .collect()
}

fn found(capturer: &DesktopCapturer) -> Vec<Found> {
    capturer
        .get_source_list()
        .iter()
        .map(|s| Found {
            id: s.id(),
            title: s.title(),
            pid: s.pid(),
        })
        .collect()
}

/// A running capture. Dropping it stops the thread and waits for it to end; the thread polls the flag between
/// pictures, so that is at most one interval.
pub(crate) struct ScreenCapture {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ScreenCapture {
    /// Captures the source `id` of [`screen_sources`] into `source` until dropped. Returns once the first picture
    /// arrived, which can wait on the system's dialog. `ended` runs, on the capture thread, when the source goes
    /// away after that (a closed window); it must not drop the capture.
    pub(crate) fn start(
        source: NativeVideoSource,
        id: &str,
        ended: impl FnOnce() + Send + 'static,
    ) -> Result<Self, CallError> {
        let (kind, raw) = parse(id).ok_or(CallError::ScreenCapture)?;
        require(access_granted())?;
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel();
        let thread = std::thread::Builder::new()
            .name("navia-screen".into())
            .spawn({
                let stop = stop.clone();
                move || capture(kind, raw, &source, &stop, ready_tx, ended)
            })
            .map_err(|_| CallError::ScreenCapture)?;
        let capture = Self {
            stop,
            thread: Some(thread),
        };
        ready_rx
            .recv_timeout(DIALOG_WAIT + Duration::from_secs(10))
            .map_err(|_| CallError::ScreenCapture)??;
        Ok(capture)
    }
}

impl Drop for ScreenCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn capture(
    kind: ScreenKind,
    raw: u64,
    source: &NativeVideoSource,
    stop: &AtomicBool,
    ready: mpsc::Sender<Result<(), CallError>>,
    ended: impl FnOnce(),
) {
    let mut capturer = match open(kind, raw) {
        Ok(capturer) => capturer,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let failed = Arc::new(AtomicBool::new(false));
    let live = Arc::new(AtomicBool::new(false));
    capturer.start_capture(None, {
        let (source, failed, live) = (source.clone(), failed.clone(), live.clone());
        let started = Instant::now();
        let mut ready = Some(ready);
        move |result| match result {
            Ok(frame) => {
                push(&source, &frame, started);
                if let Some(ready) = ready.take() {
                    live.store(true, Ordering::Release);
                    let _ = ready.send(Ok(()));
                }
            }
            Err(CaptureError::Permanent) => {
                if let Some(ready) = ready.take() {
                    let _ = ready.send(Err(no_first_picture(portal())));
                }
                failed.store(true, Ordering::Release);
            }
            Err(CaptureError::Temporary) => {}
        }
    });
    while !stop.load(Ordering::Acquire) && !failed.load(Ordering::Acquire) {
        capturer.capture_frame();
        std::thread::sleep(INTERVAL);
    }
    if live.load(Ordering::Acquire) && !stop.load(Ordering::Acquire) {
        ended();
    }
}

/// The capturer with the source `raw` selected, or an error when it is not listed, belongs to this process, or is
/// refused.
fn open(kind: ScreenKind, raw: u64) -> Result<DesktopCapturer, CallError> {
    let mut capturer = capturer(kind)?;
    // The portal hands every capturer ids of its own, so a Wayland id cannot be matched against a fresh list; the
    // portal dialog is the choice there.
    let offered = portal()
        || visible(listed(&capturer, kind), own_pid(), &excluded_for(kind))
            .iter()
            .any(|s| s.id == raw);
    if !offered || !capturer.select_source(raw) {
        return Err(CallError::ScreenCapture);
    }
    if kind == ScreenKind::Screen {
        if let Some(window) = EXCLUDED.lock().unwrap_or_else(|e| e.into_inner()).first() {
            capturer.set_excluded_window(*window);
        }
    }
    Ok(capturer)
}

/// Sends one captured picture on, scaled to the longest side allowed.
fn push(source: &NativeVideoSource, frame: &DesktopFrame, started: Instant) {
    let (width, height) = (frame.width() as u32, frame.height() as u32);
    if width == 0 || height == 0 {
        return;
    }
    let mut buffer = I420Buffer::new(width, height);
    let (stride_y, stride_u, stride_v) = buffer.strides();
    let (y, u, v) = buffer.data_mut();
    // libyuv's ARGB is the byte order blue, green, red, alpha in memory, which is what the capturers deliver.
    argb_to_i420(
        frame.data(),
        frame.stride(),
        y,
        stride_y,
        u,
        stride_u,
        v,
        stride_v,
        width as i32,
        height as i32,
    );
    let (scaled_width, scaled_height) = fit(width, height, MAX_EDGE);
    if (scaled_width, scaled_height) != (width, height) {
        buffer = buffer.scale(scaled_width as i32, scaled_height as i32);
    }
    let mut picture = VideoFrame::new(VideoRotation::VideoRotation0, buffer);
    picture.timestamp_us = started.elapsed().as_micros() as i64;
    source.capture_frame(&picture);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::video::video_source;

    fn window(id: u64, title: &str, pid: i64) -> Found {
        Found {
            id,
            title: title.into(),
            pid,
        }
    }

    #[test]
    fn the_list_leaves_out_this_process_and_the_excluded_windows() {
        let own = own_pid();
        let listed = visible(
            vec![
                window(1, "Nyx", own),
                window(2, "Editor", own + 1),
                window(3, "Nyx call", own + 1),
                window(4, "Unknown owner", 0),
            ],
            own,
            &[3],
        );
        let ids: Vec<u64> = listed.iter().map(|s| s.id).collect();
        assert_eq!(ids, [2, 4]);
    }

    #[test]
    fn a_screen_is_never_taken_for_a_window_of_this_process() {
        let own = own_pid();
        assert_eq!(visible(vec![window(7, "", 0)], own, &[]).len(), 1);
    }

    #[test]
    fn ids_name_their_kind() {
        for (kind, raw, id) in [
            (ScreenKind::Screen, 69_733_248, "screen:69733248"),
            (ScreenKind::Window, 4_321, "window:4321"),
        ] {
            assert_eq!(id_of(kind, raw), id);
            assert_eq!(parse(id), Some((kind, raw)));
        }
        for bad in [
            "",
            "screen",
            "screen:",
            "display:1",
            "window:x",
            "window:-1",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn errors_map_to_their_codes() {
        assert_eq!(require(true), Ok(()));
        assert_eq!(require(false), Err(CallError::ScreenPermission));
        assert_eq!(no_first_picture(true), CallError::ScreenPermission);
        assert_eq!(no_first_picture(false), CallError::ScreenCapture);
        assert_eq!(CallError::ScreenPermission.to_string(), "screen_permission");
        assert_eq!(CallError::ScreenCapture.to_string(), "screen_capture");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_source_that_was_never_listed_is_refused_before_capture() {
        let source = video_source(16, 16, true).unwrap();
        for id in ["", "nonsense", "screen:x"] {
            assert_eq!(
                ScreenCapture::start(source.clone(), id, || {}).err(),
                Some(CallError::ScreenCapture),
                "{id}"
            );
        }
    }
}
