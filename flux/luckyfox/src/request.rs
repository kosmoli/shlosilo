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
//! line at all, several single-frame lines where one request was expected, mixed shapes).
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
//! # One request per run
//!
//! [`RequestSource::take`] answers the staged request once and `None` after that. The shell
//! calls `next_request` once per run (one run signs one request), so the second answer is
//! never reached by the flow; it exists because `None` is what the seam means by "there is
//! nothing to hand over", and a transport that kept returning the same bytes would let a
//! future loop sign one request twice.

use std::fs;
use std::path::PathBuf;

use shlosilo::error::ShlosiloErrorKind;

use crate::scan::{self, Frames, Outcome, Pools, Progress, Step};

/// Where a request comes from.
pub struct RequestSource {
    /// `None` in modes that hand the shell no request (the bring-up pages).
    path: Option<PathBuf>,
    pools: Pools,
    staged: Option<(String, Vec<u8>)>,
    taken: bool,
}

impl RequestSource {
    /// A transport with nothing behind it: `take` answers `None`.
    pub fn none() -> RequestSource {
        RequestSource {
            path: None,
            pools: Pools::new(),
            staged: None,
            taken: false,
        }
    }

    /// A transport reading `path` (one `ur:` frame per line).
    pub fn file(path: impl Into<PathBuf>) -> RequestSource {
        RequestSource {
            path: Some(path.into()),
            pools: Pools::new(),
            staged: None,
            taken: false,
        }
    }

    /// Bytes the decode pools hold.
    pub fn pool_bytes(&self) -> usize {
        self.pools.total_bytes()
    }

    /// Hand out the request once; `None` afterwards (and when the file does not decode).
    ///
    /// A transport failure prints one ASCII line on stderr naming the file and forms' fixed
    /// words for the class, and answers `None` — the shell reads that as "nothing to review",
    /// which is the honest outcome of a request that never assembled. No payload byte and no
    /// error code reaches the message (`failure_text`'s split-code red line).
    pub fn take(&mut self) -> Option<(&str, &[u8])> {
        if self.taken || self.path.is_none() {
            self.taken = true;
            return None;
        }
        self.taken = true;
        match self.decode() {
            Ok(staged) => self.staged = Some(staged),
            Err(message) => {
                eprintln!("{message}");
                return None;
            }
        }
        self.staged
            .as_ref()
            .map(|(type_name, payload)| (type_name.as_str(), payload.as_slice()))
    }

    /// Read the file and decode it into (type name, payload).
    fn decode(&mut self) -> Result<(String, Vec<u8>), String> {
        let path = self
            .path
            .clone()
            .ok_or_else(|| String::from("no request path (--in)"))?;
        let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        // Every `ur:` line is a frame. Trimming and case-insensitivity are the transport's
        // job: QR alphanumeric mode carries no lowercase, so a photographed dump may be
        // upper-cased (the fixture from Sparrow is).
        let frames: Vec<String> = text
            .lines()
            .map(str::trim)
            .filter(|line| line.len() > 3 && line[..3].eq_ignore_ascii_case("ur:"))
            .map(str::to_owned)
            .collect();
        if frames.is_empty() {
            return Err(format!("{}: no ur: line", path.display()));
        }

        // File-only shape checks. A camera cannot run these (it does not know how many frames
        // the operator will scan), and each one is worth a sentence that names the file.
        if frames.iter().any(|frame| scan::is_multipart(frame)) {
            if let Some(odd) = frames.iter().find(|frame| !scan::is_multipart(frame)) {
                return Err(format!(
                    "{}: mixed shapes -- single-frame {odd:?} next to multi-frame frames",
                    path.display()
                ));
            }
        } else if frames.len() > 1 {
            return Err(format!(
                "{}: {} single-frame ur: lines; one request is one line (or a multi-frame set)",
                path.display(),
                frames.len()
            ));
        }

        let mut lines = Lines { frames, next: 0 };
        match scan::assemble(&mut self.pools, &mut lines) {
            Outcome::Assembled { type_name, payload } => Ok((type_name, payload)),
            // A file that runs out before the set completes is a torn container: forms' word
            // for it is the "re-scan the request" one, which is the operator's next move.
            Outcome::Cancelled => Err(format!(
                "{}: {}",
                path.display(),
                scan::words(ShlosiloErrorKind::UrPayloadInvalidCbor)
            )),
            Outcome::Failed { words } => Err(format!("{}: {words}", path.display())),
        }
    }
}

/// A file's lines, as the assembler's [`Frames`] seam.
///
/// Running out of lines is this transport's "no more captures": it reports itself cancelled,
/// and the caller turns that into the torn-container words above. It cannot be a real
/// operator cancel — there is no operator.
struct Lines {
    frames: Vec<String>,
    next: usize,
}

impl Frames for Lines {
    fn next_text(&mut self) -> Option<String> {
        let frame = self.frames.get(self.next)?.clone();
        self.next += 1;
        Some(frame)
    }

    fn cancelled(&mut self) -> bool {
        self.next >= self.frames.len()
    }

    /// A file has no glass: the counts the camera path shows are simply dropped here.
    fn progress(&mut self, _progress: &Progress, _step: Option<Step>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_transport_with_no_file_hands_over_nothing() {
        let mut source = RequestSource::none();
        assert!(source.take().is_none());
        // Still nothing on the second call: "one request per run" is not a latch that
        // invents a request.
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
        assert!(source.take().is_none(), "one request per run");
    }

    #[test]
    fn shapes_are_routed_by_the_second_slash() {
        assert!(!scan::is_multipart("ur:psbt/flow-ur-cat"));
        assert!(scan::is_multipart("ur:crypto-psbt/1-2/lpadaocsoncydktam"));
        assert!(!scan::is_multipart("ur:scrypt"));
        assert!(!scan::is_multipart("http://example.com/x"));
    }
}
