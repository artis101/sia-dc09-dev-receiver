//! Extraction of `LF … CR` delimited frames from a byte stream.

use crate::frame::{CR, LF};

/// Maximum bytes buffered while waiting for a complete frame. The DC-09
/// length field (`0LLL`) cannot describe more than 4095 bytes and real
/// frames are well under 1 KiB, so anything larger is not a frame. Keeping
/// this small bounds memory per connection and the size of every log entry.
pub const MAX_BUFFER: usize = 8 * 1024;

/// Something found in the byte stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chunk {
    /// Bytes between an LF and the following CR (delimiters removed).
    Frame(Vec<u8>),
    /// Bytes that were not part of any frame.
    Garbage(Vec<u8>),
}

/// Incremental deframer for one direction of one connection.
#[derive(Debug, Default)]
pub struct Deframer {
    buf: Vec<u8>,
    /// Bytes at the front already known to contain no LF/CR, so that data
    /// trickling in one byte at a time is not rescanned from the start
    /// (which would make buffering quadratic).
    scanned: usize,
}

impl Deframer {
    pub fn new() -> Deframer {
        Deframer::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn buffered(&self) -> usize {
        self.buf.len()
    }

    /// Next complete chunk, if any. Call repeatedly until it returns `None`.
    ///
    /// Written as a loop (no recursion) so that no input, however crafted,
    /// can grow the stack.
    pub fn next_chunk(&mut self) -> Option<Chunk> {
        loop {
            if self.buf.first() != Some(&LF) {
                // Skip to the first LF; anything before it is not a frame.
                let from = self.scanned.min(self.buf.len());
                let tail = &self.buf[from..];
                let cut = match tail.iter().position(|&b| b == LF) {
                    Some(p) => from + p,
                    // No frame start at all: flush once none can form.
                    None if self.buf.len() > MAX_BUFFER || tail.contains(&CR) => self.buf.len(),
                    None => {
                        self.scanned = self.buf.len();
                        return None;
                    }
                };
                match self.take_garbage(cut) {
                    Some(garbage) => return Some(garbage),
                    None => continue,
                }
            }
            // buf[0] is LF: look for the closing CR in the unscanned part.
            let from = self.scanned.max(1).min(self.buf.len());
            let Some(p) = self.buf[from..].iter().position(|&b| b == CR) else {
                if self.buf.len() > MAX_BUFFER {
                    let n = self.buf.len();
                    match self.take_garbage(n) {
                        Some(garbage) => return Some(garbage),
                        None => continue,
                    }
                }
                self.scanned = self.buf.len();
                return None;
            };
            let cr = from + p;
            // Resynchronise on the *last* LF before the CR so that a
            // truncated frame followed by a good one loses only the bad one.
            let start = self.buf[..cr].iter().rposition(|&b| b == LF).unwrap_or(0);
            if start > 0 {
                match self.take_garbage(start) {
                    Some(garbage) => return Some(garbage),
                    None => continue,
                }
            }
            let frame = self.buf[1..cr].to_vec();
            self.buf.drain(..=cr);
            self.scanned = 0;
            // "LF CR" with nothing in between is line noise, not a frame.
            if !frame.is_empty() {
                return Some(Chunk::Frame(frame));
            }
        }
    }

    /// Remove `n` leading bytes; report them unless they are only line
    /// noise (stray delimiters, spaces, NULs), in which case `None`.
    fn take_garbage(&mut self, n: usize) -> Option<Chunk> {
        let bytes: Vec<u8> = self.buf.drain(..n).collect();
        self.scanned = 0;
        if bytes.iter().all(|b| matches!(b, b'\r' | b'\n' | b' ' | 0)) {
            return None;
        }
        Some(Chunk::Garbage(bytes))
    }
}

/// Strip an optional leading LF and trailing CR/LF from text supplied by a
/// human (command line, log file) so it can be passed to `parse_frame`.
pub fn trim_delimiters(mut bytes: &[u8]) -> &[u8] {
    while let [b'\n' | b'\r' | b' ' | b'\t', rest @ ..] = bytes {
        bytes = rest;
    }
    while let [rest @ .., b'\n' | b'\r' | b' ' | b'\t'] = bytes {
        bytes = rest;
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    fn drain(d: &mut Deframer) -> Vec<Chunk> {
        std::iter::from_fn(|| d.next_chunk()).collect()
    }

    #[test]
    fn splits_frames_across_reads() {
        let mut d = Deframer::new();
        d.push(b"\nABC");
        assert_eq!(drain(&mut d), vec![]);
        d.push(b"D\r\nEF\r\nG");
        assert_eq!(
            drain(&mut d),
            vec![Chunk::Frame(b"ABCD".to_vec()), Chunk::Frame(b"EF".to_vec())]
        );
        d.push(b"\r");
        assert_eq!(drain(&mut d), vec![Chunk::Frame(b"G".to_vec())]);
        assert_eq!(d.buffered(), 0);
    }

    #[test]
    fn reports_garbage_and_resyncs() {
        let mut d = Deframer::new();
        d.push(b"junk\nGOOD\r\r\n \ntrunc\nNEXT\rtail\r");
        assert_eq!(
            drain(&mut d),
            vec![
                Chunk::Garbage(b"junk".to_vec()),
                Chunk::Frame(b"GOOD".to_vec()),
                Chunk::Garbage(b"\n \ntrunc".to_vec()),
                Chunk::Frame(b"NEXT".to_vec()),
                Chunk::Garbage(b"tail\r".to_vec()),
            ]
        );
    }

    #[test]
    fn caps_buffer() {
        let mut d = Deframer::new();
        d.push(b"\n");
        d.push(&vec![b'x'; MAX_BUFFER + 10]);
        assert!(matches!(d.next_chunk(), Some(Chunk::Garbage(g)) if g.len() == MAX_BUFFER + 11));
        assert_eq!(d.buffered(), 0);

        let mut d = Deframer::new();
        d.push(&vec![b'x'; MAX_BUFFER + 1]);
        assert!(matches!(d.next_chunk(), Some(Chunk::Garbage(_))));
    }

    #[test]
    fn byte_at_a_time_matches_bulk_and_stays_linear() {
        let input = b"x\r\n\n \nAB\rjunk\nCD\r\r\r\nE\nF\r\n";
        let mut bulk = Deframer::new();
        bulk.push(input);
        let expected = drain(&mut bulk);
        let mut slow = Deframer::new();
        let mut got = Vec::new();
        for b in input {
            slow.push(&[*b]);
            got.extend(drain(&mut slow));
        }
        assert_eq!(got, expected);
        assert!(expected.contains(&Chunk::Frame(b"AB".to_vec())));
        assert!(expected.contains(&Chunk::Frame(b"F".to_vec())));

        // A full buffer fed one byte at a time must not be rescanned each
        // time; with quadratic behaviour this takes many seconds.
        let started = std::time::Instant::now();
        let mut d = Deframer::new();
        d.push(b"\n");
        for _ in 0..MAX_BUFFER - 1 {
            d.push(b"x");
            assert_eq!(d.next_chunk(), None);
        }
        d.push(b"x");
        assert!(matches!(d.next_chunk(), Some(Chunk::Garbage(_))));
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[test]
    fn noise_only_input_does_not_recurse_deeply() {
        let mut d = Deframer::new();
        d.push(&b"\r\n".repeat(30_000));
        assert_eq!(drain(&mut d), vec![]);
        let mut d = Deframer::new();
        d.push(&b"\n".repeat(60_000));
        d.push(b"A\r");
        assert_eq!(drain(&mut d), vec![Chunk::Frame(b"A".to_vec())]);
    }

    #[test]
    fn trims_human_input() {
        assert_eq!(trim_delimiters(b"\n1234\r\n"), b"1234");
        assert_eq!(trim_delimiters(b"  1234"), b"1234");
        assert_eq!(trim_delimiters(b"\r\n"), b"");
    }
}
