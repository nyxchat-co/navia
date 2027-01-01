//! A camera that feeds a `NativeVideoSource`: opened and read on a thread of its own, since a camera read blocks.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use livekit::webrtc::native::yuv_helper::abgr_to_i420;
use livekit::webrtc::video_frame::{I420Buffer, VideoFrame, VideoRotation};
use livekit::webrtc::video_source::native::NativeVideoSource;
use nokhwa::pixel_format::RgbAFormat;
use nokhwa::utils::{CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType};
use nokhwa::Camera as Device;
use zune_jpeg::zune_core::bytestream::ZCursor;
use zune_jpeg::zune_core::colorspace::ColorSpace;
use zune_jpeg::zune_core::options::DecoderOptions;
use zune_jpeg::JpegDecoder;

use crate::error::CallError;

/// How long the person has to answer the camera permission dialog.
const PERMISSION_WAIT: Duration = Duration::from_secs(60);

/// What [`decode`] takes, the preferred first: a USB camera has the bandwidth for 720p at 30 pictures a second only as MJPEG.
const DECODABLE: [FrameFormat; 3] = [FrameFormat::MJPEG, FrameFormat::YUYV, FrameFormat::NV12];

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
    let mut device = open_format(index)?;
    device.open_stream().map_err(|_| CallError::Camera)?;
    Ok(device)
}

/// The camera `index`, set to its [`best_format`].
#[cfg(target_os = "macos")]
fn open_format(index: CameraIndex) -> Result<Device, CallError> {
    let formats = nokhwa_bindings_macos::AVCaptureDevice::new(&index)
        .and_then(|camera| camera.supported_formats())
        .map_err(|_| CallError::Camera)?;
    let best = best_format(&settable(&formats)).ok_or(CallError::Camera)?;
    let exact = RequestedFormat::with_formats(RequestedFormatType::Exact(best), &DECODABLE);
    Device::new(index, exact).map_err(|_| CallError::Camera)
}

/// The camera `index`, set to its [`best_format`], or back to the one it opens with when it refuses that.
#[cfg(not(target_os = "macos"))]
fn open_format(index: CameraIndex) -> Result<Device, CallError> {
    let any = RequestedFormat::with_formats(RequestedFormatType::None, &DECODABLE);
    let mut device = Device::new(index, any).map_err(|_| CallError::Camera)?;
    let opened = device.camera_format();
    if let Some(best) = best_format(&listed(&mut device)) {
        // A Linux camera keeps a rate that nokhwa refused after it was set, and then does not open again
        if set_format(&mut device, best).is_err() {
            let _ = set_format(&mut device, opened);
        }
    }
    Ok(device)
}

/// What the camera offers in each format of [`DECODABLE`]. nokhwa's list of everything ends on Windows after two pixel formats,
/// which can leave out MJPEG.
#[cfg(not(target_os = "macos"))]
fn listed(device: &mut Device) -> Vec<CameraFormat> {
    let mut formats = Vec::new();
    for format in DECODABLE {
        for (resolution, rates) in device
            .compatible_list_by_resolution(format)
            .unwrap_or_default()
        {
            formats.extend(
                rates
                    .into_iter()
                    .map(|fps| CameraFormat::new(resolution, format, fps)),
            );
        }
    }
    formats
}

/// Deprecated for a request that nokhwa checks against the list that ends too early, see [`listed`].
#[cfg(not(target_os = "macos"))]
#[allow(deprecated)]
fn set_format(device: &mut Device, format: CameraFormat) -> Result<(), nokhwa::NokhwaError> {
    device.set_camera_format(format)
}

/// The last of `formats` for each resolution. nokhwa sets the last format of a resolution on a Mac, whatever its rate, and accepts
/// only a format's highest rate, which it lists last; a rate that the format lacks raises an exception that ends the process.
/// MJPEG is left out: nokhwa would ask for it as the format of the pictures, which AVFoundation does not promise to give.
#[cfg(target_os = "macos")]
fn settable(formats: &[CameraFormat]) -> Vec<CameraFormat> {
    formats
        .iter()
        .enumerate()
        .filter(|(i, f)| {
            formats[i + 1..]
                .iter()
                .all(|later| later.resolution() != f.resolution())
                && f.format() != FrameFormat::MJPEG
        })
        .map(|(_, f)| *f)
        .collect()
}

/// The format nearest to 1280x720 at 30 pictures a second, one under 15 a second only when there is no other. nokhwa's own
/// `Closest` is no help: it wants the very pixel format and resolution it is given, and a Mac's camera has no MJPEG.
fn best_format(formats: &[CameraFormat]) -> Option<CameraFormat> {
    formats
        .iter()
        .filter_map(|f| {
            let rank = DECODABLE.iter().position(|d| *d == f.format())?;
            let (dx, dy) = (
                u64::from(f.width().abs_diff(1280)),
                u64::from(f.height().abs_diff(720)),
            );
            let key = (
                f.frame_rate() < 15,
                dx * dx + dy * dy,
                f.frame_rate().abs_diff(30),
                rank,
            );
            Some((key, *f))
        })
        .min_by_key(|(key, _)| *key)
        .map(|(_, f)| f)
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
    use nokhwa::utils::Resolution;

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

    fn format(width: u32, height: u32, format: FrameFormat, fps: u32) -> CameraFormat {
        CameraFormat::new(Resolution::new(width, height), format, fps)
    }

    #[test]
    fn the_format_nearest_to_720p_at_30_is_taken() {
        use FrameFormat::{GRAY, MJPEG, NV12, YUYV};
        let cases = [
            (
                "a Mac, which has no MJPEG",
                vec![
                    format(1920, 1080, YUYV, 30),
                    format(1280, 720, YUYV, 30),
                    format(640, 480, YUYV, 30),
                ],
                Some(format(1280, 720, YUYV, 30)),
            ),
            (
                "a USB camera, slow without compression",
                vec![
                    format(1280, 720, YUYV, 10),
                    format(1280, 720, MJPEG, 30),
                    format(640, 480, YUYV, 30),
                ],
                Some(format(1280, 720, MJPEG, 30)),
            ),
            (
                "no 720p",
                vec![format(1920, 1080, NV12, 30), format(640, 480, NV12, 30)],
                Some(format(640, 480, NV12, 30)),
            ),
            (
                "nothing fast",
                vec![format(1280, 720, YUYV, 5)],
                Some(format(1280, 720, YUYV, 5)),
            ),
            (
                "nothing that decodes",
                vec![format(1280, 720, GRAY, 30)],
                None,
            ),
        ];
        for (name, formats, expected) in cases {
            assert_eq!(best_format(&formats), expected, "{name}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_mac_camera_is_set_to_the_last_format_of_a_resolution() {
        use FrameFormat::{MJPEG, YUYV};
        let formats = [
            format(1280, 720, YUYV, 15),
            format(1280, 720, YUYV, 30),
            format(640, 480, YUYV, 30),
            format(1280, 720, YUYV, 10),
            format(1920, 1080, MJPEG, 30),
        ];
        assert_eq!(settable(&formats), formats[2..4]);
    }

    /// `cargo test -- --ignored the_first_camera` on a machine with a camera: nothing else shows what a real one delivers.
    #[test]
    #[ignore = "needs a camera and its permission"]
    fn the_first_camera_gives_pictures() {
        let mut device = open(None).unwrap();
        let expected = device.resolution();
        for _ in 0..30 {
            let (rgba, width, height) = decode(&device.frame().unwrap()).unwrap();
            assert_eq!((width, height), (expected.width(), expected.height()));
            assert!(rgba.len() >= (width * height * 4) as usize);
        }
        device.stop_stream().unwrap();
    }

    #[test]
    fn a_broken_frame_is_skipped() {
        let frame = nokhwa::Buffer::new(Resolution::new(16, 16), &[1, 2, 3], FrameFormat::MJPEG);
        assert!(decode(&frame).is_none());
    }
}
