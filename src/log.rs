//! Output handling shared by the receiver, sender and proxy: human-readable
//! or JSON-lines event log plus an optional raw capture file.

use crate::json;
use crate::timestamp::Timestamp;
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Text,
    Json,
}

/// Direction of a captured frame relative to this tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Rx,
    Tx,
}

impl Dir {
    pub fn as_str(self) -> &'static str {
        match self {
            Dir::Rx => "rx",
            Dir::Tx => "tx",
        }
    }
}

/// Thread-safe log sink. Each call writes one complete block so output from
/// concurrent connections never interleaves mid-message.
pub struct Output {
    pub format: Format,
    pub verbose: bool,
    sink: Mutex<Box<dyn Write + Send>>,
    capture: Option<Mutex<File>>,
}

impl Output {
    pub fn new(format: Format, verbose: bool, sink: Box<dyn Write + Send>) -> Output {
        Output {
            format,
            verbose,
            sink: Mutex::new(sink),
            capture: None,
        }
    }

    pub fn stdout(format: Format, verbose: bool) -> Output {
        Output::new(format, verbose, Box::new(io::stdout()))
    }

    /// Append raw frames to `path` as JSON lines. The file is created with
    /// owner-only permissions because captures contain alarm traffic.
    pub fn with_capture(mut self, path: &Path) -> io::Result<Output> {
        self.capture = Some(Mutex::new(open_private_append(path)?));
        Ok(self)
    }

    /// Write a block of text verbatim (text mode) — ignored in JSON mode.
    pub fn text(&self, block: &str) {
        if self.format == Format::Text {
            self.write(block);
        }
    }

    /// Write one JSON line (JSON mode) — ignored in text mode.
    pub fn json(&self, line: &str) {
        if self.format == Format::Json {
            self.write(&format!("{line}\n"));
        }
    }

    /// Status message: plain line in text mode, `{"event":"status",…}` in JSON.
    pub fn status(&self, message: &str) {
        match self.format {
            Format::Text => self.write(&format!("{} {message}\n", clock())),
            Format::Json => self.write(&format!(
                "{}\n",
                json::Object::new()
                    .str("time", &Timestamp::now().iso())
                    .str("event", "status")
                    .str("message", message)
                    .finish()
            )),
        }
    }

    fn write(&self, s: &str) {
        let mut sink = self.sink.lock().unwrap_or_else(|e| e.into_inner());
        let _ = sink.write_all(s.as_bytes());
        let _ = sink.flush();
    }

    /// Record a raw frame (including LF/CR) in the capture file, if enabled.
    pub fn capture(&self, dir: Dir, transport: &str, peer: &str, bytes: &[u8]) {
        if let Some(file) = &self.capture {
            let line = json::Object::new()
                .str("time", &Timestamp::now().iso())
                .str("dir", dir.as_str())
                .str("transport", transport)
                .str("peer", peer)
                .str("hex", &hex::encode_upper(bytes))
                .finish();
            let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(file, "{line}");
        }
    }
}

/// `[HH:MM:SSZ]` prefix for text log lines.
pub fn clock() -> String {
    let t = Timestamp::now();
    format!("[{:02}:{:02}:{:02}Z]", t.hour, t.minute, t.second)
}

/// Open a file for appending, creating it readable by the owner only and
/// refusing to follow a symlink at the final path component.
pub fn open_private_append(path: &Path) -> io::Result<File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    // The mode above only applies when the file is created. If it already
    // existed with wider permissions, tighten it — or refuse to write
    // alarm traffic somewhere others can read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = file.metadata()?;
        if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "file is accessible to other users and cannot be made private: {e}"
                        ),
                    )
                })?;
        }
    }
    Ok(file)
}

/// A capture line read back from a file written by [`Output::capture`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Captured {
    pub dir: String,
    pub peer: String,
    pub bytes: Vec<u8>,
}

/// Parse one capture line; `None` for blank or foreign lines.
pub fn parse_capture_line(line: &str) -> Option<Captured> {
    let bytes = hex::decode(json::get_str(line, "hex")?).ok()?;
    Some(Captured {
        dir: json::get_str(line, "dir")?,
        peer: json::get_str(line, "peer").unwrap_or_default(),
        bytes,
    })
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use std::sync::Arc;

    /// An in-memory sink for asserting on log output.
    #[derive(Clone, Default)]
    pub struct Buffer(pub Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl Buffer {
        pub fn contents(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    pub fn output(format: Format) -> (Output, Buffer) {
        let buf = Buffer::default();
        (Output::new(format, false, Box::new(buf.clone())), buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_roundtrip_and_permissions() {
        let path =
            std::env::temp_dir().join(format!("sia-capture-test-{}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let out = Output::new(Format::Text, false, Box::new(io::sink()))
            .with_capture(&path)
            .unwrap();
        out.capture(Dir::Rx, "tcp", "127.0.0.1:5", b"\nABC\r");
        out.capture(Dir::Tx, "tcp", "127.0.0.1:5", b"\nDEF\r");
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<Captured> = text.lines().filter_map(parse_capture_line).collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (lines[0].dir.as_str(), lines[0].bytes.as_slice()),
            ("rx", &b"\nABC\r"[..])
        );
        assert_eq!(lines[1].dir, "tx");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // A pre-existing, world-readable file is tightened on open.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            drop(open_private_append(&path).unwrap());
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(parse_capture_line("not json"), None);
    }
}
