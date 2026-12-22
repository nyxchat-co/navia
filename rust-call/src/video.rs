//! Video that leaves Rust: remote and local pictures as RGBA buffers for Kotlin to draw.

use std::sync::Arc;

use futures::StreamExt;
use livekit::webrtc::video_frame::native::VideoFrameBufferExt;
use livekit::webrtc::video_frame::{VideoBuffer, VideoFormatType, VideoRotation};
use livekit::webrtc::video_source::native::NativeVideoSource;
use livekit::webrtc::video_source::VideoResolution;
use livekit::webrtc::video_stream::native::NativeVideoStream;
use livekit::webrtc::video_track::RtcVideoTrack;
use tokio::task::JoinHandle;

use crate::error::CallError;
use crate::runtime::{guarded, runtime};

/// One decoded picture. `rgba` holds `width * height` pixels of four bytes in the order red, green, blue, alpha,
/// row after row without padding. Turn the picture by `rotation` degrees clockwise before showing it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct VideoFrame {
    /// Pixels per row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// 0, 90, 180 or 270.
    pub rotation: u16,
    /// The pixels.
    pub rgba: Vec<u8>,
}

/// Receives the pictures of one video track.
///
/// `Send + Sync`: `on_frame` runs on a thread of the crate, one frame at a time. A sink that is slower than the frame
/// rate sees the newest frames only; it must not call back into the object that holds it.
#[uniffi::export(with_foreign)]
pub trait VideoSink: Send + Sync {
    /// A new picture. The buffer is the sink's to keep.
    fn on_frame(&self, frame: VideoFrame);
}

/// A video source for pictures that Rust pushes in. libwebrtc starts a task for it, which needs a Tokio context, and
/// Kotlin calls in from threads that have none.
pub(crate) fn video_source(
    width: u32,
    height: u32,
    screencast: bool,
) -> Result<NativeVideoSource, CallError> {
    let _entered = runtime()?.enter();
    Ok(NativeVideoSource::new(
        VideoResolution { width, height },
        screencast,
    ))
}

/// Feeds a sink from a track until dropped.
pub(crate) struct Pump(JoinHandle<()>);

impl Drop for Pump {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Pump {
    /// Delivers the frames of `track` to `sink`, scaled down so that no side is longer than `max_edge` pixels (0 for
    /// no limit).
    pub(crate) fn start(
        track: RtcVideoTrack,
        sink: Arc<dyn VideoSink>,
        max_edge: u32,
    ) -> Option<Self> {
        let task = runtime().ok()?.spawn(async move {
            let mut stream = NativeVideoStream::new(track);
            while let Some(frame) = stream.next().await {
                // The conversion and the sink are blocking work; the workers also carry the room's signalling.
                tokio::task::block_in_place(|| {
                    guarded(|| {
                        sink.on_frame(to_rgba(frame.buffer.as_ref(), frame.rotation, max_edge))
                    })
                });
            }
        });
        Some(Self(task))
    }
}

/// The size of a `width` by `height` picture shrunk to fit `max_edge`, with even sides.
pub(crate) fn fit(width: u32, height: u32, max_edge: u32) -> (u32, u32) {
    let longest = width.max(height);
    if max_edge == 0 || longest <= max_edge {
        return (width, height);
    }
    let shrink =
        |side: u32| (u64::from(side) * u64::from(max_edge) / u64::from(longest)).max(2) as u32 & !1;
    (shrink(width), shrink(height))
}

fn to_rgba(buffer: &dyn VideoBuffer, rotation: VideoRotation, max_edge: u32) -> VideoFrame {
    let mut i420 = buffer.to_i420();
    let (width, height) = fit(i420.width(), i420.height(), max_edge);
    if (width, height) != (i420.width(), i420.height()) {
        i420 = i420.scale(width as i32, height as i32);
    }
    let mut rgba = vec![0u8; width as usize * height as usize * 4];
    // libyuv's ABGR is the byte order red, green, blue, alpha in memory.
    i420.to_argb(
        VideoFormatType::ABGR,
        &mut rgba,
        width * 4,
        width as i32,
        height as i32,
    );
    VideoFrame {
        width,
        height,
        rotation: rotation as u16,
        rgba,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use livekit::webrtc::video_frame::I420Buffer;

    #[test]
    fn fit_keeps_the_shape_and_even_sides() {
        for (input, max, want) in [
            ((1920, 1080), 1280, (1280, 720)),
            ((1080, 1920), 1280, (720, 1280)),
            ((640, 480), 1280, (640, 480)),
            ((1280, 720), 360, (360, 202)),
            ((640, 480), 0, (640, 480)),
            ((1000, 1), 100, (100, 2)),
        ] {
            assert_eq!(fit(input.0, input.1, max), want, "{input:?} in {max}");
        }
    }

    #[test]
    fn pixels_come_out_as_red_green_blue_alpha() {
        let mut buffer = I420Buffer::new(16, 16);
        let (y, u, v) = buffer.data_mut();
        y.fill(76);
        u.fill(85);
        v.fill(255);
        let frame = to_rgba(&buffer, VideoRotation::VideoRotation90, 0);
        assert_eq!((frame.width, frame.height, frame.rotation), (16, 16, 90));
        let [r, g, b, a] = [frame.rgba[0], frame.rgba[1], frame.rgba[2], frame.rgba[3]];
        assert!(r > 240 && g < 20 && b < 20 && a == 255, "{r} {g} {b} {a}");
    }

    #[test]
    fn a_big_picture_is_scaled_to_the_limit() {
        let buffer = I420Buffer::new_black(64, 32);
        let frame = to_rgba(&buffer, VideoRotation::VideoRotation0, 32);
        assert_eq!((frame.width, frame.height), (32, 16));
        assert_eq!(frame.rgba.len(), 32 * 16 * 4);
    }
}
