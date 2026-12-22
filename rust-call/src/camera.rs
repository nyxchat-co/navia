//! A camera that feeds a `NativeVideoSource`: opened and read on a thread of its own, since a camera read blocks.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use livekit::webrtc::native::yuv_helper::abgr_to_i420;
use livekit::webrtc::video_frame::{I420Buffer, VideoFrame, VideoRotation};
use livekit::webrtc::video_source::native::NativeVideoSource;
use nokhwa::pixel_format::RgbAFormat;
use nokhwa::utils::{
    CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType, Resolution,
};
use nokhwa::Camera as Device;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

use crate::error::CallError;

/// How long the person has to answer the camera permission dialog.
const PERMISSION_WAIT: Duration = Duration::from_secs(60);

/// Stops its capture thread when dropped, without waiting for it: a camera read can block for good.
pub(crate) struct Camera {
    stop: Arc<AtomicBool>,
}

impl Camera {
    /// Opens the camera `id` (the first one when `None`) and sends its pictures to `source` until dropped. Fails when
    /// the camera cannot be opened or its permission is refused.
    pub(crate) fn start(source: NativeVideoSource, id: Option<String>) -> Result<Self, CallError> {
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel();
        std::thread::Builder::new()
            .name("navia-camera".into())
            .spawn({
                let stop = stop.clone();
                move || {
                    #[cfg(windows)]
                    init_com();
                    match open(id) {
                        Ok(device) => {
                            let _ = ready_tx.send(Ok(()));
                            capture(device, &source, &stop);
                        }
                        Err(e) => {
                            let _ = ready_tx.send(Err(e));
                        }
                    }
                }
            })
            .map_err(|_| CallError::Camera)?;
        let camera = Self { stop };
        ready_rx
            .recv_timeout(PERMISSION_WAIT + Duration::from_secs(10))
            .map_err(|_| CallError::Camera)??;
        Ok(camera)
    }
}

impl Drop for Camera {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

/// Media Foundation needs COM on every thread that uses it, and nokhwa initialises it once for the process, on the
/// thread of the first query.
#[cfg(windows)]
fn init_com() {
    use windows_sys::Win32::System::Com::{CoInitializeEx, COINIT_MULTITHREADED};
    // SAFETY: no reserved pointer; a thread that is already initialised returns a failure code that is ignored.
    let _ = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) };
}

fn open(id: Option<String>) -> Result<Device, CallError> {
    if !nokhwa::nokhwa_check() {
        let (tx, rx) = mpsc::channel();
        nokhwa::nokhwa_initialize(move |granted| {
            let _ = tx.send(granted);
        });
        if !rx.recv_timeout(PERMISSION_WAIT).unwrap_or(false) {
            return Err(CallError::Camera);
        }
    }
    let index = match id {
        Some(id) => id
            .parse()
            .map_or(CameraIndex::String(id), CameraIndex::Index),
        None => CameraIndex::Index(0),
    };
    let wanted = CameraFormat::new(Resolution::new(1280, 720), FrameFormat::MJPEG, 30);
    let format = RequestedFormat::with_formats(
        RequestedFormatType::Closest(wanted),
        &[FrameFormat::MJPEG, FrameFormat::YUYV, FrameFormat::NV12],
    );
    let mut device = Device::new(index, format).map_err(|_| CallError::Camera)?;
    device.open_stream().map_err(|_| CallError::Camera)?;
    Ok(device)
}

fn capture(mut device: Device, source: &NativeVideoSource, stop: &AtomicBool) {
    let started = Instant::now();
    let mut failures = 0;
    while !stop.load(Ordering::Acquire) {
        let Ok(frame) = device.frame() else {
            failures += 1;
            if failures > 30 {
                break;
            }
            continue;
        };
        failures = 0;
        let Some((rgba, width, height)) = decode(&frame) else {
            continue;
        };
        let mut buffer = I420Buffer::new(width, height);
        let (stride_y, stride_u, stride_v) = buffer.strides();
        let (y, u, v) = buffer.data_mut();
        abgr_to_i420(
            &rgba,
            width * 4,
            y,
            stride_y,
            u,
            stride_u,
            v,
            stride_v,
            width as i32,
            height as i32,
        );
        let mut picture = VideoFrame::new(VideoRotation::VideoRotation0, buffer);
        picture.timestamp_us = started.elapsed().as_micros() as i64;
        source.capture_frame(&picture);
    }
    let _ = device.stop_stream();
}

/// The frame as RGBA bytes with its size, or `None` for a frame that does not decode (the next one may).
fn decode(frame: &nokhwa::Buffer) -> Option<(Vec<u8>, u32, u32)> {
    if frame.source_frame_format() == FrameFormat::MJPEG {
        let options = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA);
        let mut decoder = JpegDecoder::new_with_options(ZCursor::new(frame.buffer()), options);
        let pixels = decoder.decode().ok()?;
        let info = decoder.info()?;
        return Some((pixels, u32::from(info.width), u32::from(info.height)));
    }
    let image = frame.decode_image::<RgbAFormat>().ok()?;
    let (width, height) = image.dimensions();
    Some((image.into_raw(), width, height))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn red(bytes: &[u8], format: FrameFormat) -> (Vec<u8>, u32, u32) {
        decode(&nokhwa::Buffer::new(Resolution::new(16, 16), bytes, format)).unwrap()
    }

    fn assert_red(rgba: &[u8]) {
        let [r, g, b, a] = [rgba[0], rgba[1], rgba[2], rgba[3]];
        assert!(r > 230 && g < 40 && b < 40 && a == 255, "{r} {g} {b} {a}");
    }

    #[test]
    fn mjpeg_frames_decode_to_rgba() {
        let (rgba, width, height) = red(
            include_bytes!("../tests/fixtures/red16.jpg"),
            FrameFormat::MJPEG,
        );
        assert_eq!((width, height, rgba.len()), (16, 16, 16 * 16 * 4));
        assert_red(&rgba);
    }

    #[test]
    fn yuyv_frames_decode_to_rgba() {
        let yuyv: Vec<u8> = [76, 84, 76, 255].repeat(16 * 8);
        let (rgba, width, height) = red(&yuyv, FrameFormat::YUYV);
        assert_eq!((width, height, rgba.len()), (16, 16, 16 * 16 * 4));
        assert_red(&rgba);
    }

    #[test]
    fn a_broken_frame_is_skipped() {
        let frame = nokhwa::Buffer::new(Resolution::new(16, 16), &[1, 2, 3], FrameFormat::MJPEG);
        assert!(decode(&frame).is_none());
    }
}
