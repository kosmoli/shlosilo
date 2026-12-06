//! This carrier's file transport: a file of `ur:` frames, decoded with forms' zero-heap
//! fountain decoder over pools the carrier owns.
//!
//! M3 wired the camera for the product flow; `--in <path>` remains the way to replay a
//! recorded capture, in exactly the format `flux/desktop` reads: one frame per line, a
//! comment or a blank line ignored, either one single-frame URI (`ur:<type>/<body>`) or a
//! whole multi-frame set (`ur:<type>/<seq>-<total>/<body>`, any order — a fountain decoder
//! is order-free and tolerates duplicates, and peer wallets do emit both shapes).
//!
//! # Where the assembly lives
//!
//! In [`crate::scan::assemble`]. A file is one [`Frames`] implementation and a camera is
//! another; a second assembler here would let the two drift on which frames form a message
//! and which words a failure gets. What stays in this file is what only a file can do: read
//! it, and refuse the shapes a file can be checked for *before* any decoding starts (no `ur:`
//! line at all).
//!
//! # Why `with_ws` and not `ur_decode_ws_place`
//!
//! Both are forms' device paths: no allocation inside the decoder, pools provided by the
//! caller. `ur_decode_ws_place` carves the handle *and* its pools out of one `&mut [u8]` and
//! hands back a raw pointer, which every caller today dereferences in an `unsafe` block
//! (`flux/desktop`, `flux/pico2`'s console). `UrMultipartDecoder::with_ws` is the same
//! construction over *typed, caller-owned* pools — the shape the fuzz target calls "the
//! production shape" — and it is safe. This crate carries no `unsafe` of its own (`panel.rs`'s
//! spidev ioctls are the only ones in the tree): the pools live in [`Pools`], allocated once
//! at start-up and reused.
//!
//! The one thing that comes from forms' layout rather than from a constant here: the pool
//! *sizes*. [`Pools::new`] reads them out of `UrDecodeWsLayout`, the layout forms publishes
//! for its own placement, so a profile change moves both carves together — a second home for
//! a size is how a capacity check and a carve drift apart.
//!
//! # One message per `take`, one session per run
//!
//! A file is a **stream of messages**, not one message: the XMR flow needs an exchange leg
//! and then a signing leg, and replaying it against a recorded capture means the same file
//! holds both (design 2026-11-30 §3.1/§3.3). [`RequestSource::take`] therefore hands over one
//! assembled message per call and [`None`] when the file has no more — the shell's session
//! loop is what decides how many of them it reads (one signature per session, so a second
//! signing request in the same file is never read).
//!
//! Where one message ends is `scan::assemble`'s answer, not this file's: it returns as soon
//! as a message completes, and the frames after it stay unread for the next `take`. Each
//! message starts a *fresh* decoder (`with_ws` clears the pools), so a torn tail cannot
//! corrupt the message that preceded it — and a torn tail still says so, with forms' fixed
//! words, on the `take` that reaches it.

use std::fs;
use std::path::PathBuf;

use shlosilo::error::ShlosiloErrorKind;

use crate::scan::{self, Frames, Outcome, Pools, Progress, Step};

/// Where a request comes from.
pub struct RequestSource {
    /// `None` in modes that hand the shell no request (the bring-up pages).
    path: Option<PathBuf>,
    pools: Pools,
    /// The file's `ur:` lines, read once on the first [`RequestSource::take`].
    frames: Option<Vec<String>>,
    /// Index of the first frame the next message starts at.
    next: usize,
    /// Assembler counts for the most recent [`RequestSource::take`].
    progress: Progress,
    /// The message [`RequestSource::take`] is currently lending.
    staged: Option<(String, Vec<u8>)>,
    /// Set once the file is exhausted or its next message could not be assembled: every
    /// later call answers [`None`] without touching the file again.
    done: bool,
}

impl RequestSource {
    /// A transport with nothing behind it: `take` answers `None`.
    pub fn none() -> RequestSource {
        RequestSource {
            path: None,
            pools: Pools::new(),
            frames: None,
            next: 0,
            progress: Progress::default(),
            staged: None,
            done: false,
        }
    }

    /// A transport reading `path` (one `ur:` frame per line; one or more messages).
    pub fn file(path: impl Into<PathBuf>) -> RequestSource {
        RequestSource {
            path: Some(path.into()),
            pools: Pools::new(),
            frames: None,
            next: 0,
            progress: Progress::default(),
            staged: None,
            done: false,
        }
    }

    /// Bytes the decode pools hold.
    pub fn pool_bytes(&self) -> usize {
        self.pools.total_bytes()
    }

    /// Assembler counts for the most recent [`RequestSource::take`].
    pub fn progress(&self) -> Progress {
        self.progress
    }

    /// Hand out the file's next message; [`None`] when there is none left to assemble.
    ///
    /// A transport failure prints one ASCII line on stderr naming the file and forms' fixed
    /// words for the class, and answers `None` — the shell reads that as "nothing more to
    /// review", which is the honest outcome of a message that never assembled. No payload
    /// byte and no error code reaches the message (`failure_text`'s split-code red line).
    pub fn take(&mut self) -> Option<(&str, &[u8])> {
        self.progress = Progress::default();
        if self.done || self.path.is_none() {
            self.done = true;
            return None;
        }
        if self.frames.is_none() {
            match self.read_frames() {
                Ok(frames) => self.frames = Some(frames),
                Err(message) => {
                    eprintln!("{message}");
                    self.done = true;
                    return None;
                }
            }
        }
        // Take the frames out for the duration of the assemble call: `Lines` borrows them
        // while `assemble` borrows the pools, and both are fields of this struct.
        let frames = self.frames.take().unwrap_or_default();
        // The set this message starts in (a single-frame message has none).
        let start = self.next;
        let group = frames
            .get(start)
            .and_then(|frame| scan::set_header(frame))
            .map(|(type_name, _seq, total)| (type_name.to_ascii_lowercase(), total.to_owned()));
        let outcome = {
            let mut lines = Lines {
                frames: &frames,
                next: start,
                progress: Progress::default(),
            };
            let outcome = scan::assemble(&mut self.pools, &mut lines);
            self.next = lines.next;
            self.progress = lines.progress;
            outcome
        };

        let message = match outcome {
            Outcome::Assembled {
                type_name,
                payload,
                from_multipart,
            } => {
                // A completed set's remaining frames are its sender's redundancy: a 60-frame
                // recording of a two-fragment message would otherwise hand the same request
                // over thirty times. A **repeated fragment index** is the exception — that is
                // a sender restarting its set (a second copy in the same recording), i.e. the
                // next message. A single-frame supersession did not complete the set it
                // interrupted, so its following frames are not redundancy.
                if from_multipart {
                    if let Some((want_type, want_total)) = group.as_ref() {
                        let mut consumed: Vec<&str> = Vec::new();
                        for frame in frames.iter().take(self.next).skip(start) {
                            if let Some((_t, seq, _n)) = scan::set_header(frame) {
                                if !consumed.contains(&seq) {
                                    consumed.push(seq);
                                }
                            }
                        }
                        while let Some((type_name, seq, total)) =
                            frames.get(self.next).and_then(|f| scan::set_header(f))
                        {
                            let same_set =
                                type_name.eq_ignore_ascii_case(want_type) && total == want_total;
                            if !same_set || consumed.contains(&seq) {
                                break;
                            }
                            self.next += 1;
                        }
                    }
                }
                Some((type_name, payload))
            }
            // The frames ran out before the message completed: either there was nothing
            // left at all (a session that ends quietly) or the last message is torn. Both
            // end this transport; only the torn one has words to say.
            Outcome::Cancelled | Outcome::Stopped => {
                if self.next < frames.len() {
                    eprintln!(
                        "{}: {}",
                        self.path_display(),
                        scan::words(ShlosiloErrorKind::UrPayloadInvalidCbor)
                    );
                }
                None
            }
            Outcome::Failed { words } => {
                eprintln!("{}: {words}", self.path_display());
                None
            }
        };
        self.frames = Some(frames);
        self.staged = message;
        self.done = self.staged.is_none();
        self.staged
            .as_ref()
            .map(|(type_name, payload)| (type_name.as_str(), payload.as_slice()))
    }

    /// The path as a printable string (a transport line never carries payload text, but it
    /// does name the file the operator asked for).
    fn path_display(&self) -> String {
        match &self.path {
            Some(path) => path.display().to_string(),
            None => String::from("no request path (--in)"),
        }
    }

    /// Read the file's `ur:` lines once.
    ///
    /// Trimming and case-insensitivity are the transport's job: QR alphanumeric mode carries
    /// no lowercase, so a photographed dump may be upper-cased (the fixture from Sparrow is).
    /// The one shape a file can be refused for before any decoding is having no frame at all:
    /// how many messages those frames hold is [`scan::assemble`]'s answer, message by
    /// message.
    fn read_frames(&self) -> Result<Vec<String>, String> {
        let path = self
            .path
            .clone()
            .ok_or_else(|| String::from("no request path (--in)"))?;
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let frames: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.len() > 3 && line[..3].eq_ignore_ascii_case("ur:"))
            .map(str::to_owned)
            .collect();
        if frames.is_empty() {
            return Err(format!("{}: no ur: line", path.display()));
        }
        Ok(frames)
    }
}

/// A file's lines, as the assembler's [`Frames`] seam.
///
/// Running out of lines is this transport's "no more captures": it reports itself cancelled,
/// and the caller decides whether that is a torn message or simply the end of the file. It
/// cannot be a real operator cancel — there is no operator.
struct Lines<'a> {
    frames: &'a [String],
    next: usize,
    progress: Progress,
}

impl Frames for Lines<'_> {
    fn next_bytes(&mut self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let frame = self.frames.get(self.next)?;
        self.next += 1;
        Some(zeroize::Zeroizing::new(frame.as_bytes().to_vec()))
    }

    fn cancelled(&mut self) -> bool {
        self.next >= self.frames.len()
    }

    /// Retain the assembler's counts for the dry-run scan receipt.
    fn progress(&mut self, progress: &Progress, _step: Option<Step>) {
        self.progress = *progress;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transport_with_no_file_hands_over_nothing() {
        let mut source = RequestSource::none();
        assert!(source.take().is_none());
        // Still nothing on the second call: an empty transport is not a latch that invents a
        // request either.
        assert!(source.take().is_none());
    }

    #[test]
    fn the_file_transport_reads_the_recorded_set_in_full() {
        // The same set the scan module assembles from a camera frames; the file path is only
        // a different `Frames`, so it must reach the same request.
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sparrow_frames.txt"
        );
        let mut source = RequestSource::file(path);
        let (type_name, payload) = source.take().expect("the recorded set assembles");
        assert_eq!(type_name, "crypto-psbt");
        assert!(
            payload.starts_with(b"psbt\xff"),
            "a PSBT magic leads the payload"
        );
        // One message in the file, so the session gets one request and then the end of it.
        assert!(source.take().is_none(), "one message, one request");
    }

    #[test]
    fn single_frame_supersession_does_not_skip_the_next_multipart_set() {
        let fixture = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/sparrow_frames.txt"
        );
        let mut original = RequestSource::file(fixture);
        let (_, clean_payload) = original.take().expect("the recorded set assembles");
        let single = shlosilo::ur::ur_encode::encode(
            shlosilo::ur::ur_encode::UrTypeTag::CryptoPsbt,
            b"psbt\xffsingle-frame",
        )
        .expect("the complete payload encodes as one frame");
        let frames: Vec<String> = include_str!("../../../tests/fixtures/sparrow_frames.txt")
            .lines()
            .map(str::trim)
            .filter(|line| line.len() > 3 && line[..3].eq_ignore_ascii_case("ur:"))
            .map(str::to_owned)
            .collect();
        assert_eq!(scan::set_header(&frames[0]).unwrap().2, "2");
        assert_eq!(scan::set_header(&frames[1]).unwrap().2, "2");
        assert_ne!(
            scan::set_header(&frames[0]).unwrap().1,
            scan::set_header(&frames[1]).unwrap().1
        );
        let lines = [
            frames[1].clone(),
            single.as_str().to_owned(),
            frames[0].clone(),
            frames[1].clone(),
        ];
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "shlosilo-luckyfox-request-supersession-{}-{nonce}.txt",
            std::process::id()
        ));
        std::fs::write(&path, lines.join("\n")).expect("write the request recording");
        let mut source = RequestSource::file(&path);

        let (type_name, payload) = source.take().expect("the single frame supersedes seq2");
        assert_eq!(type_name, "crypto-psbt");
        assert_eq!(payload, b"psbt\xffsingle-frame");

        let (type_name, payload) = source
            .take()
            .expect("the following complete Sparrow set still assembles");
        assert_eq!(type_name, "crypto-psbt");
        assert_eq!(payload, clean_payload);
        assert!(source.take().is_none());
        std::fs::remove_file(path).expect("remove the temporary request recording");
    }

    #[test]
    fn progress_tracks_each_assembled_message_and_resets_per_take() {
        let mut lines: Vec<String> = include_str!("../../../tests/fixtures/sparrow_frames.txt")
            .lines()
            .map(str::trim)
            .filter(|line| line.len() > 3 && line[..3].eq_ignore_ascii_case("ur:"))
            .map(str::to_owned)
            .collect();
        lines.insert(1, lines[0].clone());
        let next =
            shlosilo::ur::ur_encode::encode(shlosilo::ur::ur_encode::UrTypeTag::Bytes, b"next")
                .expect("the next message encodes");
        lines.push(next.as_str().to_owned());
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "shlosilo-luckyfox-request-progress-{}-{nonce}.txt",
            std::process::id()
        ));
        std::fs::write(&path, lines.join("\n")).expect("write the request recording");
        let mut source = RequestSource::file(&path);
        assert_eq!(source.progress(), Progress::default());

        source.take().expect("the duplicated Sparrow set assembles");
        assert_eq!(
            source.progress(),
            Progress {
                seen: 3,
                accepted: 2,
                solved: 2,
                duplicates: 1,
                ignored: 0,
                total: Some(2),
            },
            "the receipt counts come from the assembler, including the repeated frame"
        );

        let (type_name, payload) = source.take().expect("the second message assembles");
        assert_eq!(type_name, "bytes");
        assert_eq!(payload, b"next");
        assert_eq!(
            source.progress(),
            Progress {
                seen: 1,
                accepted: 1,
                solved: 1,
                duplicates: 0,
                ignored: 0,
                total: Some(1),
            },
            "the second take must not inherit the first message's counts"
        );

        assert!(source.take().is_none());
        assert_eq!(source.progress(), Progress::default());
        std::fs::remove_file(path).expect("remove the temporary request recording");
    }

    #[test]
    fn shapes_are_routed_by_the_second_slash() {
        assert!(!scan::is_multipart("ur:psbt/flow-ur-cat"));
        assert!(scan::is_multipart("ur:crypto-psbt/1-2/lpadaocsoncydktam"));
        assert!(!scan::is_multipart("ur:scrypt"));
        assert!(!scan::is_multipart("http://example.com/x"));
    }
}
