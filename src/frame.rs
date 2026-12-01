//! DC-09 frame parsing and building.
//!
//! Wire layout: `<LF><CRC:4 hex><0LLL:4 hex>"<id>"<seq><Rrcvr><Lpref>#<acct>[<data>]<[xdata]…><_timestamp><CR>`
//!
//! The parser is deliberately tolerant: anything that can be understood is
//! parsed, and every deviation from the standard is recorded as a
//! [`Diag`] so a developer can see exactly what a device does wrong.

use crate::crc::crc16;
use crate::crypto;
use std::fmt;

pub const LF: u8 = 0x0A;
pub const CR: u8 = 0x0D;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational note.
    Note,
    /// Deviates from the standard but could be understood.
    Warning,
    /// A compliant receiver would reject the frame.
    Error,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Note => "note",
            Severity::Warning => "warning",
            Severity::Error => "error",
        })
    }
}

/// One finding about a frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diag {
    pub severity: Severity,
    /// Stable machine-readable identifier, e.g. `crc-mismatch`.
    pub code: &'static str,
    pub message: String,
}

impl Diag {
    pub fn new(severity: Severity, code: &'static str, message: impl Into<String>) -> Diag {
        Diag {
            severity,
            code,
            message: message.into(),
        }
    }
    pub fn error(code: &'static str, message: impl Into<String>) -> Diag {
        Diag::new(Severity::Error, code, message)
    }
    pub fn warning(code: &'static str, message: impl Into<String>) -> Diag {
        Diag::new(Severity::Warning, code, message)
    }
    pub fn note(code: &'static str, message: impl Into<String>) -> Diag {
        Diag::new(Severity::Note, code, message)
    }
}

/// The data portion of a message once it is available in clear text.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Data {
    /// Content of the first `[...]` block, e.g. `#1234|Nri1/BA1001`.
    pub body: String,
    /// Extended data blocks (content between the brackets, identifier first).
    pub xdata: Vec<String>,
    /// Raw timestamp text after `_`, if present.
    pub timestamp: Option<String>,
}

/// What follows the header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Unencrypted data block.
    Plain(Data),
    /// Hex-encoded ciphertext (ID token starts with `*`).
    Encrypted {
        hex: String,
        /// Anything found after the ciphertext (non-standard).
        trailer: String,
    },
    /// No `[` found at all.
    Missing,
}

/// A parsed frame. All text fields are stored without their marker letters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub crc_field: String,
    pub crc_calc: u16,
    pub crc_ok: bool,
    pub len_field: String,
    pub len_declared: Option<usize>,
    pub len_actual: usize,
    pub len_ok: bool,
    /// ID token without the `*` encryption flag, e.g. `SIA-DCS`.
    pub id: String,
    pub encrypted: bool,
    pub seq: String,
    pub receiver: Option<String>,
    pub prefix: Option<String>,
    pub account: Option<String>,
    pub content: Content,
    pub diags: Vec<Diag>,
}

impl Frame {
    /// Is this one of the receiver-to-sender reply tokens?
    pub fn is_reply(&self) -> bool {
        matches!(self.id.as_str(), "ACK" | "NAK" | "DUH" | "RSP")
    }
}

/// Bytes are mapped 1:1 to chars (Latin-1) so that any input can be parsed
/// and displayed without panicking on invalid UTF-8.
pub fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Split `s` after its leading run of ASCII hex digits.
fn take_hex(s: &str) -> (&str, &str) {
    let n = s.bytes().take_while(u8::is_ascii_hexdigit).count();
    s.split_at(n)
}

/// Parse the part after an opening `[` of a clear-text data block:
/// `body]` then any number of `[xdata]` blocks, then an optional `_timestamp`.
pub fn parse_data(s: &str, diags: &mut Vec<Diag>) -> Data {
    let mut data = Data::default();
    let rest = match s.find(']') {
        Some(end) => {
            data.body = s[..end].to_string();
            &s[end + 1..]
        }
        None => {
            diags.push(Diag::error(
                "missing-bracket",
                "data block is not terminated by ']'",
            ));
            data.body = s.to_string();
            ""
        }
    };
    let mut rest = rest;
    while let Some(inner) = rest.strip_prefix('[') {
        match inner.find(']') {
            Some(end) => {
                data.xdata.push(inner[..end].to_string());
                rest = &inner[end + 1..];
            }
            None => {
                diags.push(Diag::error(
                    "missing-bracket",
                    "extended data block is not terminated by ']'",
                ));
                data.xdata.push(inner.to_string());
                rest = "";
            }
        }
    }
    if let Some(ts) = rest.strip_prefix('_') {
        let trimmed = ts.trim_end_matches(|c: char| c.is_whitespace() || c == '\0');
        if trimmed.len() != ts.len() {
            diags.push(Diag::warning(
                "timestamp-trailing",
                "whitespace/NUL characters after the timestamp",
            ));
        }
        data.timestamp = Some(trimmed.to_string());
    } else if !rest.is_empty() {
        diags.push(Diag::warning(
            "trailing-data",
            format!("unexpected text after the data block: {rest:?}"),
        ));
    }
    data
}

/// A frame that could not be parsed far enough to identify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameError(pub String);

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FrameError {}

/// Parse the bytes found between (not including) the leading LF and trailing CR.
pub fn parse_frame(raw: &[u8]) -> Result<Frame, FrameError> {
    let mut diags = Vec::new();
    if raw.len() < 8 {
        return Err(FrameError(format!(
            "frame too short ({} bytes; need at least CRC and length fields)",
            raw.len()
        )));
    }
    if raw.iter().any(|&b| b >= 0x80) {
        diags.push(Diag::warning(
            "non-ascii",
            "frame contains non-ASCII bytes (shown as Latin-1)",
        ));
    }
    let crc_field = latin1(&raw[..4]);
    let len_field = latin1(&raw[4..8]);
    let middle_bytes = &raw[8..];
    let middle = latin1(middle_bytes);

    let crc_calc = crc16(middle_bytes);
    let crc_ok = match u16::from_str_radix(&crc_field, 16) {
        Ok(v) if is_hex(&crc_field) => {
            if crc_field.bytes().any(|b| b.is_ascii_lowercase()) {
                diags.push(Diag::warning(
                    "crc-lowercase",
                    "CRC field uses lowercase hex (standard is uppercase)",
                ));
            }
            v == crc_calc
        }
        _ => false,
    };
    if !crc_ok {
        diags.push(Diag::error(
            "crc-mismatch",
            format!("CRC field is {crc_field:?} but the calculated CRC is {crc_calc:04X}"),
        ));
    }

    let len_declared = is_hex(&len_field)
        .then(|| usize::from_str_radix(&len_field, 16).ok())
        .flatten();
    let len_ok = len_declared == Some(middle_bytes.len());
    match len_declared {
        None => diags.push(Diag::error(
            "length-invalid",
            format!("length field {len_field:?} is not 4 hex digits"),
        )),
        Some(n) => {
            if !len_ok && len_field.parse::<usize>().ok() == Some(middle_bytes.len()) {
                diags.push(Diag::error(
                    "length-decimal",
                    format!(
                        "length field {len_field:?} is the message length in decimal; the standard requires hex ({:04X})",
                        middle_bytes.len()
                    ),
                ));
            } else if !len_ok {
                diags.push(Diag::error(
                    "length-mismatch",
                    format!(
                        "length field says {n} bytes (0x{n:X}) but the message is {} bytes (0x{:X})",
                        middle_bytes.len(),
                        middle_bytes.len()
                    ),
                ));
            }
            if !len_field.starts_with('0') {
                diags.push(Diag::warning(
                    "length-format",
                    "length field should be '0' followed by 3 hex digits",
                ));
            }
        }
    }

    // ID token
    let Some(after_quote) = middle.strip_prefix('"') else {
        return Err(FrameError(format!(
            "no ID token: expected '\"' after the length field, found {:?}",
            middle.chars().take(12).collect::<String>()
        )));
    };
    let Some(id_end) = after_quote.find('"') else {
        return Err(FrameError("ID token has no closing quote".into()));
    };
    let token = &after_quote[..id_end];
    let rest = &after_quote[id_end + 1..];
    let (encrypted, id) = match token.strip_prefix('*') {
        Some(id) => (true, id),
        None => (false, token),
    };
    if !matches!(
        id,
        "SIA-DCS" | "ADM-CID" | "NULL" | "ACK" | "NAK" | "DUH" | "RSP"
    ) {
        diags.push(Diag::note(
            "id-unknown",
            format!("ID token {id:?} is not one this tool decodes in detail"),
        ));
    }

    // Sequence number
    let seq_len = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (seq, rest) = rest.split_at(seq_len.min(4));
    if seq.len() != 4 {
        diags.push(Diag::error(
            "seq-invalid",
            format!("sequence number must be 4 digits, found {seq:?}"),
        ));
    }

    // Header up to the data block
    let (header, data_part) = match rest.find('[') {
        Some(p) => (&rest[..p], Some(&rest[p + 1..])),
        None => (rest, None),
    };
    let (routing, account) = match header.split_once('#') {
        Some((r, a)) => (r, Some(a.to_string())),
        None => (header, None),
    };
    let mut routing = routing;
    let mut receiver = None;
    let mut prefix = None;
    if let Some(r) = routing.strip_prefix('R') {
        let (digits, tail) = take_hex(r);
        if digits.is_empty() || digits.len() > 6 {
            diags.push(Diag::warning(
                "receiver-format",
                format!("receiver number should be 1-6 hex digits, found {digits:?}"),
            ));
        }
        receiver = Some(digits.to_string());
        routing = tail;
    }
    if let Some(l) = routing.strip_prefix('L') {
        let (digits, tail) = take_hex(l);
        let mut digits = digits;
        // NAK is specified as "NAK"0000R0L0A0[]: the "A0" is a separate field
        // that would otherwise be swallowed as hex digits of the prefix.
        if id == "NAK" && digits.len() > 2 && digits.ends_with("A0") {
            digits = &digits[..digits.len() - 2];
        }
        if digits.is_empty() || digits.len() > 6 {
            diags.push(Diag::warning(
                "prefix-format",
                format!("account prefix should be 1-6 hex digits, found {digits:?}"),
            ));
        }
        prefix = Some(digits.to_string());
        routing = tail;
    } else {
        diags.push(Diag::warning(
            "prefix-missing",
            "account prefix (Lpref) is missing; the standard requires it (use L0)",
        ));
    }
    if !routing.is_empty() {
        diags.push(Diag::warning(
            "header-garbage",
            format!("unexpected text in header: {routing:?}"),
        ));
    }
    match &account {
        Some(a) if !is_hex(a) || !(3..=16).contains(&a.len()) => diags.push(Diag::warning(
            "account-format",
            format!("account number should be 3-16 hex digits, found {a:?}"),
        )),
        None if !matches!(id, "NAK" | "DUH") => diags.push(Diag::warning(
            "account-missing",
            "no #account in the header",
        )),
        _ => {}
    }

    let content = match data_part {
        None => {
            diags.push(Diag::error("data-missing", "no '[' data block found"));
            Content::Missing
        }
        Some(data) if encrypted => {
            let (hex, trailer) = match data.find(']') {
                Some(p) => {
                    diags.push(Diag::warning(
                        "encrypted-bracket",
                        "ciphertext is followed by ']' — in the standard the closing bracket is inside the encrypted region",
                    ));
                    (&data[..p], &data[p + 1..])
                }
                None => (data, ""),
            };
            if !is_hex(hex) {
                diags.push(Diag::error(
                    "ciphertext-invalid",
                    "encrypted data is not hex-encoded",
                ));
            } else if hex.len() % 32 != 0 {
                diags.push(Diag::error(
                    "ciphertext-length",
                    format!(
                        "ciphertext is {} hex digits; must be a multiple of 32 (16-byte AES blocks)",
                        hex.len()
                    ),
                ));
            }
            Content::Encrypted {
                hex: hex.to_string(),
                trailer: trailer.to_string(),
            }
        }
        Some(data) => Content::Plain(parse_data(data, &mut diags)),
    };

    Ok(Frame {
        crc_field,
        crc_calc,
        crc_ok,
        len_field,
        len_declared,
        len_actual: middle_bytes.len(),
        len_ok,
        id: id.to_string(),
        encrypted,
        seq: seq.to_string(),
        receiver,
        prefix,
        account,
        content,
        diags,
    })
}

/// Deliberate defects to inject when building a frame (for testing how the
/// other side copes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Corrupt {
    #[default]
    None,
    /// Wrong CRC field.
    Crc,
    /// Wrong length field.
    Length,
}

/// Wrap a message (everything from the opening quote of the ID token) into a
/// complete `LF crc len … CR` frame.
pub fn wrap(middle: &[u8], corrupt: Corrupt) -> Vec<u8> {
    let mut crc = crc16(middle);
    let mut len = middle.len();
    match corrupt {
        Corrupt::None => {}
        Corrupt::Crc => crc ^= 0x5A5A,
        Corrupt::Length => len += 1,
    }
    let mut frame = Vec::with_capacity(middle.len() + 10);
    frame.push(LF);
    frame.extend_from_slice(format!("{crc:04X}{:04X}", len & 0xFFFF).as_bytes());
    frame.extend_from_slice(middle);
    frame.push(CR);
    frame
}

/// How to encrypt an outgoing message.
#[derive(Debug, Clone)]
pub struct Encryption<'a> {
    pub key: &'a [u8],
    /// Fixed pad characters (tests); random when `None`. Truncated or
    /// extended to the required length.
    pub pad: Option<&'a str>,
}

/// A message to be encoded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Message {
    /// ID token without `*`, e.g. `SIA-DCS`, `ADM-CID`, `NULL`, `ACK`.
    pub id: String,
    pub seq: String,
    pub receiver: Option<String>,
    pub prefix: Option<String>,
    pub account: Option<String>,
    pub data: Data,
}

impl Message {
    /// Header text: `"id"seqRrcvrLpref#acct[`
    fn header(&self, encrypted: bool) -> String {
        let mut s = format!(
            "\"{}{}\"{}",
            if encrypted { "*" } else { "" },
            self.id,
            self.seq
        );
        if let Some(r) = &self.receiver {
            s.push('R');
            s.push_str(r);
        }
        if let Some(l) = &self.prefix {
            s.push('L');
            s.push_str(l);
        }
        if let Some(a) = &self.account {
            s.push('#');
            s.push_str(a);
        }
        s.push('[');
        s
    }

    /// `body]` `[xdata]…` `_timestamp`
    fn tail(&self) -> String {
        let mut s = format!("{}]", self.data.body);
        for x in &self.data.xdata {
            s.push('[');
            s.push_str(x);
            s.push(']');
        }
        if let Some(ts) = &self.data.timestamp {
            s.push('_');
            s.push_str(ts);
        }
        s
    }

    /// The message text without CRC/length framing.
    pub fn encode_middle(&self, enc: Option<&Encryption>) -> Vec<u8> {
        let mut out = self.header(enc.is_some()).into_bytes();
        let tail = format!("|{}", self.tail());
        match enc {
            None => out.extend_from_slice(&tail.as_bytes()[1..]),
            Some(enc) => {
                let need = crypto::pad_len(tail.len());
                let mut pad: String = match enc.pad {
                    Some(p) => p
                        .chars()
                        .cycle()
                        .take(if p.is_empty() { 0 } else { need })
                        .collect(),
                    None => crypto::random_pad(need),
                };
                while pad.len() < need {
                    pad.push('0');
                }
                let plain = format!("{pad}{tail}");
                let ct = crypto::cbc_encrypt(enc.key, &crypto::ZERO_IV, plain.as_bytes())
                    .unwrap_or_default();
                out.extend_from_slice(hex::encode_upper(ct).as_bytes());
            }
        }
        out
    }

    /// Complete frame including LF, CRC, length and CR.
    pub fn encode(&self, enc: Option<&Encryption>, corrupt: Corrupt) -> Vec<u8> {
        wrap(&self.encode_middle(enc), corrupt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Frame {
        parse_frame(text.as_bytes()).unwrap()
    }

    fn codes(frame: &Frame) -> Vec<&'static str> {
        frame.diags.iter().map(|d| d.code).collect()
    }

    #[test]
    fn parses_real_world_plain_frame() {
        let f = parse(r#"E5D50078"SIA-DCS"6002L0#AAA[|Nri1/CL501]_14:12:04,09-25-2019"#);
        assert_eq!(f.id, "SIA-DCS");
        assert!(!f.encrypted);
        assert_eq!(f.seq, "6002");
        assert_eq!(f.receiver, None);
        assert_eq!(f.prefix.as_deref(), Some("0"));
        assert_eq!(f.account.as_deref(), Some("AAA"));
        let Content::Plain(data) = &f.content else {
            panic!()
        };
        assert_eq!(data.body, "|Nri1/CL501");
        assert_eq!(data.timestamp.as_deref(), Some("14:12:04,09-25-2019"));
        // This published sample carries a bogus length field.
        assert!(codes(&f).contains(&"length-mismatch"));
    }

    #[test]
    fn parses_receiver_prefix_and_xdata() {
        let middle = r#""ADM-CID"9876R579BDFL789ABC#12345A[#12345A|1110 00 129][M0026B9E4268B][V1]_14:12:04,09-25-2019"#;
        let frame = wrap(middle.as_bytes(), Corrupt::None);
        let f = parse_frame(&frame[1..frame.len() - 1]).unwrap();
        assert!(f.crc_ok && f.len_ok, "{:?}", f.diags);
        assert!(f.diags.is_empty(), "{:?}", f.diags);
        assert_eq!(f.receiver.as_deref(), Some("579BDF"));
        assert_eq!(f.prefix.as_deref(), Some("789ABC"));
        assert_eq!(f.account.as_deref(), Some("12345A"));
        let Content::Plain(data) = &f.content else {
            panic!()
        };
        assert_eq!(data.body, "#12345A|1110 00 129");
        assert_eq!(data.xdata, vec!["M0026B9E4268B", "V1"]);
    }

    #[test]
    fn parses_encrypted_frame() {
        let f = parse(
            r#"76D80055"*NULL"0000R0L0#AAAB[B4BC8B40D0E6D959D6BEA78E88CC0B2155741A3C44FBB96D476A3E557CAD64D9"#,
        );
        assert!(f.encrypted);
        assert_eq!(f.id, "NULL");
        assert_eq!(f.receiver.as_deref(), Some("0"));
        assert!(
            matches!(&f.content, Content::Encrypted { hex, trailer } if hex.len() == 64 && trailer.is_empty())
        );
    }

    #[test]
    fn parses_nak_with_a0_field() {
        let frame = wrap(br#""NAK"0000R0L0A0[]_14:12:04,09-25-2019"#, Corrupt::None);
        let f = parse_frame(&frame[1..frame.len() - 1]).unwrap();
        assert_eq!(f.prefix.as_deref(), Some("0"));
        assert!(f.diags.is_empty(), "{:?}", f.diags);
    }

    #[test]
    fn reports_deviations_without_failing() {
        let middle = r#""SIA-DCS"12#zz[#1|NBA"#;
        let mut frame = wrap(middle.as_bytes(), Corrupt::Crc);
        frame[1..5].make_ascii_lowercase();
        let f = parse_frame(&frame[1..frame.len() - 1]).unwrap();
        let c = codes(&f);
        for expected in [
            "crc-mismatch",
            "seq-invalid",
            "prefix-missing",
            "account-format",
            "missing-bracket",
        ] {
            assert!(c.contains(&expected), "missing {expected} in {c:?}");
        }
        assert_eq!(f.seq, "12");
    }

    #[test]
    fn rejects_unidentifiable_frames() {
        assert!(parse_frame(b"1234").is_err());
        assert!(parse_frame(b"00000004ABCD").is_err());
        assert!(parse_frame(b"00000004\"ABC").is_err());
    }

    #[test]
    fn never_panics_on_arbitrary_bytes() {
        // Multi-byte UTF-8 and binary junk at every position.
        let seeds: [&[u8]; 4] = [
            "E5D50078\"SIA-DCS\"6002L0#AAA[|Nri1/CL501]_14:12:04,09-25-2019".as_bytes(),
            "é€😀é€😀\"é\"1😀R€L€#€[€]_€".as_bytes(),
            b"\xff\xfe\xfd\xfc\xfb\xfa\xf9\xf8\"\xff\"0000R\xffL\xff#\xff[\xff][\xff",
            b"00000000\"*SIA-DCS\"0000L0#123[zz]zz",
        ];
        for seed in seeds {
            for cut in 0..=seed.len() {
                let _ = parse_frame(&seed[..cut]);
                let _ = parse_frame(&seed[cut..]);
            }
        }
    }

    #[test]
    fn encode_plain_roundtrip() {
        let msg = Message {
            id: "SIA-DCS".into(),
            seq: "0001".into(),
            receiver: Some("1".into()),
            prefix: Some("0".into()),
            account: Some("1234".into()),
            data: Data {
                body: "#1234|Nri1/BA1001".into(),
                xdata: vec!["M0026B9E4268B".into()],
                timestamp: Some("12:00:00,01-02-2026".into()),
            },
        };
        let frame = msg.encode(None, Corrupt::None);
        assert_eq!(frame[0], LF);
        assert_eq!(*frame.last().unwrap(), CR);
        let f = parse_frame(&frame[1..frame.len() - 1]).unwrap();
        assert!(f.diags.is_empty(), "{:?}", f.diags);
        assert_eq!(f.content, Content::Plain(msg.data.clone()));
        assert_eq!(
            latin1(&frame[9..frame.len() - 1]),
            r#""SIA-DCS"0001R1L0#1234[#1234|Nri1/BA1001][M0026B9E4268B]_12:00:00,01-02-2026"#
        );
    }

    #[test]
    fn encode_corruptions() {
        let msg = Message {
            id: "NULL".into(),
            seq: "0001".into(),
            prefix: Some("0".into()),
            account: Some("1234".into()),
            ..Default::default()
        };
        let bad_crc = msg.encode(None, Corrupt::Crc);
        let f = parse_frame(&bad_crc[1..bad_crc.len() - 1]).unwrap();
        assert!(!f.crc_ok && f.len_ok);
        let bad_len = msg.encode(None, Corrupt::Length);
        let f = parse_frame(&bad_len[1..bad_len.len() - 1]).unwrap();
        assert!(f.crc_ok && !f.len_ok);
    }

    #[test]
    fn encode_encrypted_is_block_aligned_with_pad() {
        let key = b"AAAAAAAAAAAAAAAA";
        let msg = Message {
            id: "NULL".into(),
            seq: "0007".into(),
            prefix: Some("0".into()),
            account: Some("AAA".into()),
            data: Data {
                timestamp: Some("12:00:00,01-02-2026".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        let enc = Encryption {
            key,
            pad: Some("x"),
        };
        let frame = msg.encode(Some(&enc), Corrupt::None);
        let f = parse_frame(&frame[1..frame.len() - 1]).unwrap();
        assert!(f.diags.is_empty(), "{:?}", f.diags);
        let Content::Encrypted { hex, .. } = &f.content else {
            panic!()
        };
        let pt = crypto::cbc_decrypt(key, &crypto::ZERO_IV, &hex::decode(hex).unwrap()).unwrap();
        // "|]_12:00:00,01-02-2026" is 22 bytes -> 10 pad characters.
        assert_eq!(latin1(&pt), "xxxxxxxxxx|]_12:00:00,01-02-2026");
    }
}
