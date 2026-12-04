use std::io;
use std::sync::mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError};
use std::thread::{self, JoinHandle};
use std::time::Instant;

use rxing::common::HybridBinarizer;
use rxing::{BinaryBitmap, Luma8Source, RXingResultMetadataType, RXingResultMetadataValue, Reader};
use zeroize::Zeroizing;

#[cfg(test)]
use crate::panel::Panel;

/// Extract the Java QR reader's decoded payload without round-tripping byte-mode data through a
/// String. Its byte-segment metadata is the exact byte-mode content; numeric/alphanumeric symbols
/// have no such segments and their text is ASCII by construction, so its UTF-8 bytes are already
/// the original payload bytes.
fn decoded_payload(result: &rxing::RXingResult) -> Zeroizing<Vec<u8>> {
    match result
        .getRXingResultMetadata()
        .get(&RXingResultMetadataType::BYTE_SEGMENTS)
    {
        Some(RXingResultMetadataValue::ByteSegments(segments)) => {
            let len = segments.iter().map(Vec::len).sum();
            let mut bytes = Zeroizing::new(Vec::with_capacity(len));
            for segment in segments {
                bytes.extend_from_slice(segment);
            }
            bytes
        }
        _ => Zeroizing::new(result.getText().as_bytes().to_vec()),
    }
}

/// Full-frame 2x2 box downsample before local thresholding. The camera's 1920x1080 plane
/// becomes 960x540 without cropping any of the operator's field of view; on ARMv7 the real
/// phone fixture decodes in about 112 ms this way versus about 296 ms at full resolution.
const DECODE_DOWNSAMPLE_MIN_WIDTH: u32 = 1280;
const DECODE_DOWNSAMPLE_MIN_HEIGHT: u32 = 720;

fn downsample2_average(plane: &[u8], width: u32, height: u32, scratch: &mut Vec<u8>) {
    let out_width = width / 2;
    let out_height = height / 2;
    let needed = (out_width * out_height) as usize;
    scratch.clear();
    scratch.reserve(needed);
    for y in 0..out_height {
        let upper = (y * 2 * width) as usize;
        let lower = upper + width as usize;
        for x in 0..out_width {
            let column = x as usize * 2;
            let sum = plane[upper + column] as u16
                + plane[upper + column + 1] as u16
                + plane[lower + column] as u16
                + plane[lower + column + 1] as u16;
            scratch.push((sum / 4) as u8);
        }
    }
}

/// Read a QR symbol out of one Y plane, or `None` when this frame holds no symbol.
///
/// The local Hybrid threshold, `TryHarder`, and QR-only hints are the choices measured against
/// this camera's own frames. Otsu read one high-dynamic-range Cake capture but found no grid in a
/// real 1920x1080 phone-screen frame that ZXing-C++ and Hybrid both read; the captured frame is
/// pinned by `decode_symbol_reads_a_real_phone_frame_with_local_thresholding`.
///
/// Large even-sized frames are box-downsampled over their **entire** area. Cropping to the
/// centre would be faster still, but it silently removes targets the operator can see in the
/// viewfinder. Odd dimensions fall back to full-resolution decode rather than dropping the last
/// row or column. The scratch buffer belongs to the scan session, so the hot path allocates once,
/// not per capture.
pub(super) fn decode_symbol_with_scratch(
    plane: &[u8],
    width: u32,
    height: u32,
    scratch: &mut Vec<u8>,
) -> Option<Zeroizing<Vec<u8>>> {
    let expected_len = usize::try_from(width.checked_mul(height)?).ok()?;
    if plane.len() != expected_len {
        return None;
    }
    let source = if width >= DECODE_DOWNSAMPLE_MIN_WIDTH
        && height >= DECODE_DOWNSAMPLE_MIN_HEIGHT
        && width.is_multiple_of(2)
        && height.is_multiple_of(2)
    {
        downsample2_average(plane, width, height, scratch);
        Luma8Source::new_with_slice(scratch, width / 2, height / 2).ok()?
    } else {
        Luma8Source::new_with_slice(plane, width, height).ok()?
    };
    let mut bitmap = BinaryBitmap::new(HybridBinarizer::new(source));
    // The crate's own defaults plus the two hints, in one initializer: a reassignment after
    // `default()` would be the same value with one more way to go wrong.
    let hints = rxing::DecodeHints {
        TryHarder: Some(true),
        PossibleFormats: Some([rxing::BarcodeFormat::QR_CODE].into_iter().collect()),
        ..rxing::DecodeHints::default()
    };
    let mut reader = rxing::qrcode::cpp_port::QrReader;
    if let Ok(result) = reader.decode_with_hints(&mut bitmap, &hints) {
        // The C++ reader exposes ECIStringBuilder's accumulated input bytes as `rawBytes`, before
        // charset guessing. This is the same first-choice reader MultiFormatReader uses.
        return Some(Zeroizing::new(result.getRawBytes().to_vec()));
    }

    // Preserve MultiFormatReader's fallback. This reader reports QR codewords as `rawBytes`, so
    // byte-mode payloads must come from its decoded byte segments instead.
    let mut fallback = rxing::qrcode::QRCodeReader;
    fallback
        .decode_with_hints(&mut bitmap, &hints)
        .ok()
        .map(|result| decoded_payload(&result))
}

#[cfg(test)]
fn decode_symbol(plane: &[u8], width: u32, height: u32) -> Option<Zeroizing<Vec<u8>>> {
    decode_symbol_with_scratch(plane, width, height, &mut Vec::new())
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct DecodeJob {
    frame_no: usize,
    plane: Zeroizing<Vec<u8>>,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct DecodeOutcome {
    pub(super) frame_no: usize,
    pub(super) payload: Option<Zeroizing<Vec<u8>>>,
    pub(super) decode_ms: u128,
}

#[derive(Debug)]
#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct WorkerStopped;

#[cfg_attr(not(test), allow(dead_code))]
struct WorkerAnswer {
    plane: Zeroizing<Vec<u8>>,
    outcome: DecodeOutcome,
}

#[cfg_attr(not(test), allow(dead_code))]
pub(super) struct DecodeWorker {
    jobs: Option<SyncSender<DecodeJob>>,
    answers: Receiver<WorkerAnswer>,
    free: Option<Zeroizing<Vec<u8>>>,
    join: Option<JoinHandle<()>>,
}

#[cfg_attr(not(test), allow(dead_code))]
const DECODE_STACK_BYTES: usize = 512 * 1024;

#[cfg_attr(not(test), allow(dead_code))]
impl DecodeWorker {
    pub(super) fn new(width: u32, height: u32) -> io::Result<Self> {
        Self::with_decoder(width, height, |plane, width, height, scratch| {
            decode_symbol_with_scratch(plane, width, height, scratch)
        })
    }

    fn with_decoder<F>(width: u32, height: u32, decoder: F) -> io::Result<Self>
    where
        F: Fn(&[u8], u32, u32, &mut Vec<u8>) -> Option<Zeroizing<Vec<u8>>> + Send + 'static,
    {
        let plane_len = width.checked_mul(height).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "decode geometry overflows u32")
        })?;
        if plane_len == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "decode geometry must be nonzero",
            ));
        }
        let plane_len = usize::try_from(plane_len).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "decode geometry does not fit in usize",
            )
        })?;
        let free = Some(Zeroizing::new(vec![0; plane_len]));
        let (job_tx, job_rx) = mpsc::sync_channel::<DecodeJob>(1);
        let (answer_tx, answer_rx) = mpsc::sync_channel::<WorkerAnswer>(1);
        let join = thread::Builder::new()
            .name("qr-decode".to_string())
            .stack_size(DECODE_STACK_BYTES)
            .spawn(move || {
                let mut scratch = Zeroizing::new(Vec::new());
                for job in job_rx {
                    let started = Instant::now();
                    let payload = decoder(&job.plane, width, height, &mut scratch);
                    let decode_ms = started.elapsed().as_millis();
                    let answer = WorkerAnswer {
                        plane: job.plane,
                        outcome: DecodeOutcome {
                            frame_no: job.frame_no,
                            payload,
                            decode_ms,
                        },
                    };
                    if answer_tx.send(answer).is_err() {
                        break;
                    }
                }
            })?;
        Ok(Self {
            jobs: Some(job_tx),
            answers: answer_rx,
            free,
            join: Some(join),
        })
    }

    pub(super) fn submit_latest(&mut self, frame_no: usize, plane: &[u8]) -> bool {
        let Some(mut buffer) = self.free.take() else {
            return false;
        };
        if buffer.len() != plane.len() {
            self.free = Some(buffer);
            return false;
        }
        buffer.copy_from_slice(plane);
        let Some(jobs) = &self.jobs else {
            self.free = Some(buffer);
            return false;
        };
        match jobs.try_send(DecodeJob {
            frame_no,
            plane: buffer,
        }) {
            Ok(()) => true,
            Err(TrySendError::Full(job)) | Err(TrySendError::Disconnected(job)) => {
                self.free = Some(job.plane);
                false
            }
        }
    }

    pub(super) fn poll(&mut self) -> Result<Option<DecodeOutcome>, WorkerStopped> {
        match self.answers.try_recv() {
            Ok(answer) => {
                self.free = Some(answer.plane);
                Ok(Some(answer.outcome))
            }
            Err(TryRecvError::Empty) => Ok(None),
            Err(TryRecvError::Disconnected) => Err(WorkerStopped),
        }
    }
}

impl Drop for DecodeWorker {
    fn drop(&mut self) {
        if let Some(jobs) = self.jobs.take() {
            drop(jobs);
        }
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

    fn await_outcome(worker: &mut DecodeWorker) -> DecodeOutcome {
        let deadline = std::time::Instant::now() + TEST_TIMEOUT;
        loop {
            if let Some(outcome) = worker.poll().expect("decode worker stays connected") {
                return outcome;
            }
            assert!(std::time::Instant::now() < deadline, "worker timed out");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn drop_disconnects_and_joins_after_inflight_decode_finishes() {
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let decoder = move |_: &[u8], _: u32, _: u32, _: &mut Vec<u8>| {
            started_tx.send(()).expect("decoder start signal");
            release_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("decoder release signal");
            Some(Zeroizing::new(b"payload".to_vec()))
        };
        let mut worker = DecodeWorker::with_decoder(4, 4, decoder).unwrap();
        assert!(worker.submit_latest(1, &[0; 16]));
        started_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("decoder starts");

        let (drop_entered_tx, drop_entered_rx) = std::sync::mpsc::sync_channel(1);
        let (drop_done_tx, drop_done_rx) = std::sync::mpsc::sync_channel(1);
        let drop_thread = std::thread::spawn(move || {
            drop_entered_tx.send(()).expect("drop entry signal");
            drop(worker);
            drop_done_tx.send(()).expect("drop completion signal");
        });
        drop_entered_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("drop enters");
        assert!(
            matches!(
                drop_done_rx.recv_timeout(std::time::Duration::from_millis(50)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout)
            ),
            "drop must wait for the in-flight decode"
        );
        release_tx.send(()).expect("release decoder");
        drop_done_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("drop completes");
        drop_thread.join().expect("drop thread finishes");
    }

    #[test]
    fn submit_latest_reuses_returned_plane_without_allocating_in_capture_path() {
        let (pointer_tx, pointer_rx) = std::sync::mpsc::channel();
        let decoder = move |plane: &[u8], _: u32, _: u32, _: &mut Vec<u8>| {
            pointer_tx
                .send(plane.as_ptr() as usize)
                .expect("decoder pointer signal");
            Some(Zeroizing::new(vec![plane[0]]))
        };
        let mut worker = DecodeWorker::with_decoder(4, 4, decoder).unwrap();

        assert!(worker.submit_latest(1, &[1; 16]));
        let first = await_outcome(&mut worker);
        assert_eq!(first.frame_no, 1);
        assert_eq!(first.payload.as_deref().map(Vec::as_slice), Some(&[1][..]));
        assert!(worker.submit_latest(2, &[2; 16]));
        let second = await_outcome(&mut worker);
        assert_eq!(second.frame_no, 2);
        assert_eq!(second.payload.as_deref().map(Vec::as_slice), Some(&[2][..]));

        let first_pointer = pointer_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("first pointer");
        let second_pointer = pointer_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("second pointer");
        assert_eq!(first_pointer, second_pointer, "capture buffer is reused");
    }

    #[test]
    fn submit_latest_returns_false_while_busy_and_preserves_the_only_buffer() {
        let (started_tx, started_rx) = std::sync::mpsc::sync_channel(1);
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let decoder = move |plane: &[u8], _: u32, _: u32, _: &mut Vec<u8>| {
            started_tx.send(()).expect("decoder start signal");
            release_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("decoder release signal");
            Some(Zeroizing::new(vec![plane[0]]))
        };
        let mut worker = DecodeWorker::with_decoder(4, 4, decoder).unwrap();

        assert!(worker.submit_latest(1, &[1; 16]));
        started_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("first decode starts");
        assert!(!worker.submit_latest(2, &[2; 16]));
        release_tx.send(()).expect("release first decode");
        let first = await_outcome(&mut worker);
        assert_eq!(first.frame_no, 1);
        assert_eq!(first.payload.as_deref().map(Vec::as_slice), Some(&[1][..]));

        assert!(worker.submit_latest(2, &[2; 16]));
        started_rx
            .recv_timeout(TEST_TIMEOUT)
            .expect("second decode starts");
        release_tx.send(()).expect("release second decode");
        let second = await_outcome(&mut worker);
        assert_eq!(second.frame_no, 2);
        assert_eq!(second.payload.as_deref().map(Vec::as_slice), Some(&[2][..]));
    }

    #[test]
    fn submit_latest_rejects_wrong_plane_length_without_consuming_buffer() {
        assert!(DecodeWorker::new(0, 4).is_err());
        assert!(DecodeWorker::new(4, 0).is_err());
        assert!(DecodeWorker::new(u32::MAX, 2).is_err());

        let mut worker = DecodeWorker::with_decoder(4, 4, |_, _, _, _| None).unwrap();
        assert!(!worker.submit_latest(1, &[0; 3]));
        assert!(worker.submit_latest(2, &[0; 16]));
        assert_eq!(await_outcome(&mut worker).frame_no, 2);
    }

    #[test]
    fn poll_returns_none_while_busy_then_the_outcome_with_frame_timing_and_payload() {
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
        let decoder = move |_: &[u8], _: u32, _: u32, _: &mut Vec<u8>| {
            release_rx
                .recv_timeout(TEST_TIMEOUT)
                .expect("decoder release signal");
            std::thread::sleep(std::time::Duration::from_millis(20));
            Some(Zeroizing::new(b"done".to_vec()))
        };
        let mut worker = DecodeWorker::with_decoder(4, 4, decoder).unwrap();

        assert!(worker.submit_latest(7, &[0; 16]));
        assert!(matches!(worker.poll(), Ok(None)));
        release_tx.send(()).expect("release decoder");
        let outcome = await_outcome(&mut worker);
        assert_eq!(outcome.frame_no, 7);
        assert_eq!(
            outcome.payload.as_deref().map(Vec::as_slice),
            Some(&b"done"[..])
        );
        assert!(outcome.decode_ms >= 20);
    }

    #[test]
    fn worker_panic_is_observed_as_worker_stopped() {
        let mut worker =
            DecodeWorker::with_decoder(4, 4, |_, _, _, _| panic!("decoder panic")).unwrap();
        assert!(worker.submit_latest(1, &[0; 16]));

        let deadline = std::time::Instant::now() + TEST_TIMEOUT;
        loop {
            match worker.poll() {
                Err(WorkerStopped) => break,
                Ok(None) => {}
                Ok(Some(_)) => panic!("panicking decoder returned an outcome"),
            }
            assert!(std::time::Instant::now() < deadline, "worker timed out");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[test]
    fn worker_new_decodes_a_synthetic_qr_and_reuses_the_snapshot() {
        let entropy = [
            0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2,
            0x29, 0x16,
        ];
        let (plane, width, height) = binary_qr_y_plane(&entropy);
        let mut worker = DecodeWorker::new(width, height).unwrap();

        assert!(worker.submit_latest(1, &plane));
        let first = await_outcome(&mut worker);
        assert_eq!(first.frame_no, 1);
        assert_eq!(
            first.payload.as_deref().map(Vec::as_slice),
            Some(&entropy[..])
        );
        let free_pointer = worker
            .free
            .as_ref()
            .expect("first snapshot is free")
            .as_ptr();
        let free_capacity = worker
            .free
            .as_ref()
            .expect("first snapshot is free")
            .capacity();

        assert!(worker.submit_latest(2, &plane));
        let second = await_outcome(&mut worker);
        assert_eq!(second.frame_no, 2);
        assert_eq!(
            second.payload.as_deref().map(Vec::as_slice),
            Some(&entropy[..])
        );
        let free = worker.free.as_ref().expect("second snapshot is free");
        assert_eq!(free.as_ptr(), free_pointer);
        assert_eq!(free.capacity(), free_capacity);
    }

    /// Render a binary QR payload into a grayscale camera-like Y plane.
    fn binary_qr_y_plane(payload: &[u8]) -> (Vec<u8>, u32, u32) {
        use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};

        let mut data = vec![0u8; Version::MAX.buffer_len()];
        data[..payload.len()].copy_from_slice(payload);
        let mut modules = vec![0u8; Version::MAX.buffer_len()];
        let symbol = QrCode::encode_binary(
            &mut data,
            payload.len(),
            &mut modules,
            QrCodeEcc::Low,
            Version::MIN,
            Version::MAX,
            None,
            false,
        )
        .expect("binary QR encodes");

        const QUIET: i32 = 4;
        const SCALE: i32 = 4;
        let width = (symbol.size() + QUIET * 2) * SCALE;
        let height = width;
        let mut plane = vec![255u8; (width * height) as usize];
        for y in 0..symbol.size() {
            for x in 0..symbol.size() {
                if !symbol.get_module(x, y) {
                    continue;
                }
                for dy in 0..SCALE {
                    for dx in 0..SCALE {
                        let px = (QUIET + x) * SCALE + dx;
                        let py = (QUIET + y) * SCALE + dy;
                        plane[(py * width + px) as usize] = 0;
                    }
                }
            }
        }
        (plane, width as u32, height as u32)
    }

    #[test]
    fn decode_symbol_round_trips_binary_compact_seed_qr_bytes() {
        let entropy = [
            0xf2, 0x84, 0xfb, 0x6c, 0xa9, 0xf4, 0xd5, 0x83, 0x54, 0x55, 0xbe, 0x65, 0xe4, 0xb2,
            0x29, 0x16,
        ];
        let (plane, width, height) = binary_qr_y_plane(&entropy);
        let decoded = decode_symbol(&plane, width, height).expect("binary QR decodes");
        assert_eq!(decoded.as_slice(), &entropy[..]);
    }

    #[test]
    fn downsample2_average_matches_known_answers_and_reuses_scratch() {
        let first = [
            0, 10, 20, 30, 40, 50, 60, 70, 80, 90, 100, 110, 120, 130, 140, 150,
        ];
        let second = [4, 8, 12, 16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56, 60, 64];
        let mut scratch = vec![0xa5; 7];

        downsample2_average(&first, 4, 4, &mut scratch);
        assert_eq!(scratch.as_slice(), &[25, 45, 105, 125]);
        assert_eq!(scratch.len(), 4);
        let capacity = scratch.capacity();

        downsample2_average(&second, 4, 4, &mut scratch);
        assert_eq!(scratch.as_slice(), &[14, 22, 46, 54]);
        assert_eq!(scratch.len(), 4);
        assert_eq!(scratch.capacity(), capacity);
    }

    /// A real phone-screen frame from the LuckyFox camera. The global Otsu threshold loses this
    /// symbol even though ZXing-C++ and rxing's local Hybrid threshold both read it; the product
    /// decoder must therefore keep the local threshold and its full-field downsample rather than
    /// regress to a global one.
    #[test]
    fn decode_symbol_reads_a_real_phone_frame_with_local_thresholding() {
        let frame = include_bytes!("../tests/fixtures/qr-phone-gain174-1920x1080.raw");
        let decoded = decode_symbol(frame, 1920, 1080).expect("real phone QR decodes");
        assert_eq!(decoded.len(), 316, "the captured xmr-output frame length");
        assert!(
            decoded.starts_with(b"ur:xmr-output/"),
            "the captured frame is the pairing output leg"
        );
    }

    #[test]
    fn decode_symbol_keeps_the_full_camera_field_of_view() {
        let payload = b"ur:xmr-output/1-128/"
            .iter()
            .copied()
            .chain([b'A'; 280])
            .collect::<Vec<_>>();
        let (symbol, symbol_width, symbol_height) = binary_qr_y_plane(&payload);
        let width = 1920u32;
        let height = 1080u32;
        let mut frame = vec![255u8; (width * height) as usize];
        for y in 0..symbol_height {
            let source = (y * symbol_width) as usize;
            let target = (y * width) as usize;
            frame[target..target + symbol_width as usize]
                .copy_from_slice(&symbol[source..source + symbol_width as usize]);
        }
        let mut scratch = Vec::new();
        let decoded = decode_symbol_with_scratch(&frame, width, height, &mut scratch)
            .expect("top-left QR decodes");
        assert_eq!(decoded.as_slice(), payload.as_slice());
        assert_eq!(scratch.len(), 960 * 540, "the full field is downsampled 2x");
    }

    #[test]
    fn decode_symbol_keeps_the_bottom_right_camera_field_of_view() {
        let payload = [
            0x00, 0xff, 0x80, 0xc3, 0x28, 0x7f, 0x13, 0xaa, 0x55, 0xee, 0x01, 0xfe,
        ];
        let (symbol, symbol_width, symbol_height) = binary_qr_y_plane(&payload);
        let width = 1920u32;
        let height = 1080u32;
        let x_offset = width - symbol_width;
        let y_offset = height - symbol_height;
        let mut frame = vec![255u8; (width * height) as usize];
        for y in 0..symbol_height {
            let source = (y * symbol_width) as usize;
            let target = ((y_offset + y) * width + x_offset) as usize;
            frame[target..target + symbol_width as usize]
                .copy_from_slice(&symbol[source..source + symbol_width as usize]);
        }
        let mut scratch = Vec::new();
        let decoded = decode_symbol_with_scratch(&frame, width, height, &mut scratch)
            .expect("bottom-right QR decodes");
        assert_eq!(decoded.as_slice(), payload.as_slice());
        assert_eq!(scratch.len(), 960 * 540, "the full field is downsampled 2x");
    }

    #[test]
    fn decode_symbol_skips_downsample_for_odd_frame_dimensions() {
        let payload = [
            0x00, 0xff, 0x80, 0xc3, 0x28, 0x7f, 0x13, 0xaa, 0x55, 0xee, 0x01, 0xfe,
        ];
        let (symbol, symbol_width, symbol_height) = binary_qr_y_plane(&payload);
        for (width, height) in [(1281u32, 721u32), (1281u32, 720u32), (1280u32, 721u32)] {
            let mut frame = vec![255u8; (width * height) as usize];
            for y in 0..symbol_height {
                let source = (y * symbol_width) as usize;
                let target = (y * width) as usize;
                frame[target..target + symbol_width as usize]
                    .copy_from_slice(&symbol[source..source + symbol_width as usize]);
            }
            let mut scratch = Vec::new();
            let decoded = decode_symbol_with_scratch(&frame, width, height, &mut scratch)
                .unwrap_or_else(|| panic!("{width}x{height} full-resolution QR decodes"));
            assert_eq!(decoded.as_slice(), payload.as_slice(), "{width}x{height}");
            assert!(
                scratch.is_empty(),
                "{width}x{height} must use full-resolution decode"
            );
        }
    }

    #[test]
    fn decode_symbol_rejects_truncated_large_plane_without_touching_scratch() {
        let width = 1280u32;
        let height = 720u32;
        let plane = vec![255u8; (width * height) as usize - 1];
        let sentinel = [0xa5; 7];
        let mut scratch = sentinel.to_vec();

        assert_eq!(
            decode_symbol_with_scratch(&plane, width, height, &mut scratch),
            None
        );
        assert_eq!(scratch, sentinel);
    }

    /// The inbound decoder, on a symbol whose text is known: this host test proves the rxing wiring
    /// (`Luma8Source` over a borrowed plane, Hybrid, `TryHarder`, QR only) actually reads a symbol
    /// back. Large even-sized frames first take a full-field 2x downsample, pinned by the FOV tests.
    ///
    /// The symbol comes from the same encoder the outbound carousel draws with, painted onto a
    /// detached panel and then sampled into a luma plane with a bright background and dark
    /// modules — i.e. what the camera sees when the board is pointed at another phone's screen.
    /// A plane whose dimensions do not match the buffer is `None`, not a panic: the decoder checks
    /// the length before constructing rxing's source.
    #[test]
    fn a_symbol_in_a_frame_decodes_back_to_its_text() {
        let text = "ur:crypto-psbt/1-2/lpadaocsoncydktam";
        let frame = crate::qr::QrFrame::encode(text).expect("the fixture fits the glass");
        let mut panel = Panel::detached();
        frame.blit(&mut panel);

        // 4 px/module: the field's symbol is decimetres away at 8+ px/module, and a synthetic
        // image has no optics to soften it, so this is the conservative direction.
        const SCALE: usize = 4;
        let (w, h) = (128 * SCALE, 128 * SCALE);
        let mut plane = vec![0u8; w * h];
        for y in 0..h {
            for x in 0..w {
                let lit = panel.pixel((x / SCALE) as i32, (y / SCALE) as i32);
                plane[y * w + x] = if lit { 235 } else { 25 };
            }
        }
        assert_eq!(
            decode_symbol(&plane, w as u32, h as u32)
                .as_deref()
                .map(Vec::as_slice),
            Some(text.as_bytes()),
            "the glass's own symbol must survive the round trip"
        );

        // A frame with no symbol in it is `None`, never text: the flat plane is a lens cap.
        let flat = vec![128u8; w * h];
        assert_eq!(decode_symbol(&flat, w as u32, h as u32), None);
        // A buffer that is not the geometry it claims is rejected before source construction.
        assert_eq!(decode_symbol(&plane[..w], w as u32, h as u32), None);
    }
}
