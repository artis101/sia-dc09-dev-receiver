//! Full analysis of a frame: parsing, decryption, payload interpretation,
//! timestamp checks, and rendering as text or JSON.

use crate::codes;
use crate::crypto::{self, Key, Scheme};
use crate::frame::{self, Content, Corrupt, Data, Diag, Encryption, Frame, FrameError, Message};
use crate::json;
use crate::payload::{self, Event, Payload};
use crate::timestamp::Timestamp;
use std::fmt::Write as _;

/// Keys to try when a message is encrypted.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    /// Keys tried for every account.
    pub keys: Vec<Key>,
    /// Keys tried first for a specific account number.
    pub accounts: Vec<(String, Key)>,
    /// IV to try in addition to the standard all-zero IV.
    pub iv: [u8; 16],
    /// Accept only the standard encryption layout (no PKCS#7 / custom-IV
    /// fallbacks). Use for anything other than debugging: every extra
    /// accepted layout widens what a forged ciphertext can get away with.
    pub standard_only: bool,
    /// With `standard_only`: also accept pad bytes that are not printable
    /// characters. Some panels pad with random bytes; accepting them makes
    /// certain messages forgeable without the key (see
    /// [`crypto::decrypt_standard`]).
    pub binary_pad: bool,
}

impl KeyRing {
    /// Candidate keys for an account: account-specific keys first.
    pub fn candidates<'a>(&'a self, account: Option<&str>) -> Vec<&'a Key> {
        let mut out: Vec<&Key> = Vec::new();
        if let Some(acct) = account {
            out.extend(
                self.accounts
                    .iter()
                    .filter(|(a, _)| a.eq_ignore_ascii_case(acct))
                    .map(|(_, k)| k),
            );
        }
        out.extend(self.keys.iter());
        out
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty() && self.accounts.is_empty()
    }
}

/// Accepted difference between a message timestamp and the receiver clock.
/// DC-09 specifies +20 / -40 seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// How many seconds in the past a timestamp may be.
    pub past: i64,
    /// How many seconds in the future a timestamp may be.
    pub future: i64,
}

impl Default for Window {
    fn default() -> Window {
        Window {
            past: 40,
            future: 20,
        }
    }
}

/// How an encrypted message was successfully decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decryption {
    pub key: Key,
    pub scheme: Scheme,
    /// The pad characters found before the first `|`.
    pub pad: String,
}

/// Everything this tool can say about one frame.
#[derive(Debug, Clone)]
pub struct Decoded {
    pub frame: Frame,
    pub decryption: Option<Decryption>,
    /// Encrypted but none of the available keys worked.
    pub undecryptable: bool,
    /// Clear-text data (directly from the frame, or after decryption).
    pub data: Option<Data>,
    pub payload: Option<Payload>,
    pub timestamp: Option<Timestamp>,
    /// Message time minus local time, in seconds.
    pub skew: Option<i64>,
    /// `Some(false)` if the timestamp is outside the accepted window.
    pub timestamp_ok: Option<bool>,
    /// Frame-level and content-level findings, in discovery order.
    pub diags: Vec<Diag>,
}

/// Maximum findings reported for one frame.
pub const MAX_DIAGS: usize = 16;

/// Longest value printed for a single field of a text log entry.
const MAX_FIELD: usize = 400;

/// Final safety net for text that is about to be printed: removes anything
/// a terminal would interpret (C0/C1 controls, DEL, line separators) while
/// leaving ordinary Unicode alone, and bounds the length.
pub fn printable_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len().min(MAX_FIELD));
    for (n, c) in s.chars().enumerate() {
        if n >= MAX_FIELD {
            out.push('…');
            break;
        }
        if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
            let _ = write!(out, "\\x{:02X}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

/// Render untrusted wire text safely for a terminal or log: control and
/// non-ASCII characters become `\xNN` escapes.
pub fn show(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c == ' ' || c.is_ascii_graphic() {
            out.push(c);
        } else if (c as u32) <= 0xFF {
            let _ = write!(out, "\\x{:02X}", c as u32);
        } else {
            let _ = write!(out, "\\u{{{:X}}}", c as u32);
        }
    }
    out
}

/// Render raw frame bytes as readable text (`<LF>`/`<CR>` markers, escapes).
pub fn show_bytes(bytes: &[u8]) -> String {
    let mut out = String::new();
    for &b in bytes {
        match b {
            frame::LF => out.push_str("<LF>"),
            frame::CR => out.push_str("<CR>"),
            0x20..=0x7E => out.push(b as char),
            _ => {
                let _ = write!(out, "\\x{b:02X}");
            }
        }
    }
    out
}

fn skew_hint(skew: i64) -> String {
    let hours = (skew as f64 / 3600.0).round() as i64;
    let remainder = (skew - hours * 3600).abs();
    if hours != 0 && remainder <= 90 {
        format!(
            " — this is almost exactly {hours:+} h, so the sender is probably using local time instead of UTC"
        )
    } else if skew.abs() > 365 * 86400 {
        " — the sender's clock looks unset".to_string()
    } else {
        " — check the sender's clock / NTP".to_string()
    }
}

fn decrypt_content(
    frame: &Frame,
    hex_ct: &str,
    trailer: &str,
    keys: &KeyRing,
    diags: &mut Vec<Diag>,
) -> Option<(Decryption, Data)> {
    let ct = hex::decode(hex_ct).ok()?;
    let candidates = keys.candidates(frame.account.as_deref());
    if candidates.is_empty() {
        diags.push(Diag::error(
            "no-key",
            "message is encrypted but no key was supplied (use --key)",
        ));
        return None;
    }
    for key in &candidates {
        let attempt = if keys.standard_only {
            crypto::decrypt_standard(&ct, &key.bytes, keys.binary_pad)
                .map(|pt| (pt, Scheme::Standard))
        } else {
            crypto::decrypt_auto(&ct, &key.bytes, &keys.iv)
        };
        let Some((pt, scheme)) = attempt else {
            if let Some(tail) = crypto::iv_mismatch_tail(&ct, &key.bytes) {
                diags.push(Diag::error(
                    "iv-mismatch",
                    format!(
                        "{} decrypts everything except the first block (…{}): the key is right but the sender uses a different IV than {} — supply it with --iv",
                        key.describe(),
                        show(&tail),
                        if keys.iv == crypto::ZERO_IV { "the standard all-zero one".to_string() } else { "the one given".to_string() }
                    ),
                ));
            }
            continue;
        };
        let text = frame::latin1(&pt);
        let (pad, data) = match scheme {
            Scheme::Standard | Scheme::StandardCustomIv => {
                let (pad, rest) = match text.split_once('|') {
                    // A pad never legitimately starts with '#': that means
                    // the sender put no pad at all and the first '|' is the
                    // account separator.
                    Some((pad, _)) if pad.starts_with('#') => {
                        diags.push(Diag::warning(
                            "pad-missing",
                            "decrypted data has no pad/'|' prefix before the account",
                        ));
                        ("", text.as_str())
                    }
                    Some((pad, rest)) => {
                        if pad.is_empty() {
                            diags.push(Diag::warning(
                                "pad-empty",
                                "no pad characters before '|' (an aligned message must still carry 16)",
                            ));
                        }
                        (pad, rest)
                    }
                    // "pad]_timestamp" with no separator at all.
                    None => {
                        diags.push(Diag::warning(
                            "pad-no-separator",
                            "no '|' between the pad and the data block (non-standard, seen on some panels)",
                        ));
                        let split = text.find(']').unwrap_or(0);
                        text.split_at(split)
                    }
                };
                (pad.to_string(), frame::parse_data(rest, diags))
            }
            Scheme::Pkcs7 | Scheme::Pkcs7CustomIv => {
                let data = if text.contains(']') {
                    frame::parse_data(text.strip_prefix('[').unwrap_or(&text), diags)
                } else {
                    Data {
                        body: text.clone(),
                        xdata: Vec::new(),
                        timestamp: trailer.strip_prefix('_').map(|t| t.trim().to_string()),
                    }
                };
                (String::new(), data)
            }
        };
        if !scheme.is_standard() {
            diags.push(Diag::warning(
                "encryption-nonstandard",
                format!("decrypted using a non-standard layout: {scheme}"),
            ));
        }
        if !trailer.is_empty() && scheme.is_standard() {
            diags.push(Diag::warning(
                "trailing-data",
                format!("unexpected clear text after the ciphertext: {trailer:?}"),
            ));
        }
        return Some((
            Decryption {
                key: (*key).clone(),
                scheme,
                pad,
            },
            data,
        ));
    }
    diags.push(Diag::error(
        "decrypt-failed",
        format!(
            "could not decrypt with any of the {} candidate key(s) — wrong key, or key entered as hex vs ASCII on one side?",
            candidates.len()
        ),
    ));
    None
}

/// Analyse the bytes between LF and CR. `now` (Unix seconds) enables the
/// timestamp window check.
pub fn decode(
    raw: &[u8],
    keys: &KeyRing,
    now: Option<i64>,
    window: Window,
) -> Result<Decoded, FrameError> {
    let frame = frame::parse_frame(raw)?;
    let mut diags = frame.diags.clone();
    let mut decryption = None;
    let mut undecryptable = false;

    let data = match &frame.content {
        Content::Plain(data) => Some(data.clone()),
        Content::Missing => None,
        Content::Encrypted { hex, trailer } => {
            match decrypt_content(&frame, hex, trailer, keys, &mut diags) {
                Some((d, data)) => {
                    decryption = Some(d);
                    Some(data)
                }
                None => {
                    undecryptable = true;
                    None
                }
            }
        }
    };

    let payload = data
        .as_ref()
        .map(|d| payload::parse_payload(&frame.id, &d.body, &mut diags));
    if let (Some(header), Some(inner)) = (
        frame.account.as_deref(),
        payload.as_ref().and_then(|p| p.account.as_deref()),
    ) {
        if !header.eq_ignore_ascii_case(inner) {
            diags.push(Diag::warning(
                "account-mismatch",
                format!(
                    "header account #{} differs from data block account #{}",
                    show(header),
                    show(inner)
                ),
            ));
        }
    }

    let mut timestamp = None;
    let mut skew = None;
    let mut timestamp_ok = None;
    if let Some(data) = &data {
        match data.timestamp.as_deref() {
            Some(text) => match Timestamp::parse(text) {
                Some(ts) => {
                    timestamp = Some(ts);
                    if let Some(now) = now {
                        let s = ts.to_unix() - now;
                        let ok = s >= -window.past && s <= window.future;
                        skew = Some(s);
                        timestamp_ok = Some(ok);
                        if !ok {
                            diags.push(Diag::error(
                                "timestamp-skew",
                                format!(
                                    "timestamp is {s:+} s from the local clock (allowed -{}..+{} s){}",
                                    window.past,
                                    window.future,
                                    skew_hint(s)
                                ),
                            ));
                        }
                    }
                }
                None => {
                    timestamp_ok = Some(false);
                    diags.push(Diag::error(
                        "timestamp-format",
                        format!("timestamp {text:?} is not in HH:MM:SS,MM-DD-YYYY form"),
                    ));
                }
            },
            None if frame.encrypted => {
                timestamp_ok = Some(false);
                diags.push(Diag::error(
                    "timestamp-missing",
                    "encrypted messages must carry a timestamp",
                ));
            }
            None => {}
        }
    }

    // A hostile frame can be built to trip a diagnostic per element; keep
    // the list (and so every log entry) bounded.
    if diags.len() > MAX_DIAGS {
        let extra = diags.len() - MAX_DIAGS;
        diags.truncate(MAX_DIAGS);
        diags.push(Diag::warning(
            "diagnostics-truncated",
            format!("{extra} further finding(s) not shown"),
        ));
    }

    Ok(Decoded {
        frame,
        decryption,
        undecryptable,
        data,
        payload,
        timestamp,
        skew,
        timestamp_ok,
        diags,
    })
}

impl Decoded {
    /// Account number from the header, falling back to the data block.
    pub fn account(&self) -> Option<&str> {
        self.frame
            .account
            .as_deref()
            .or(self.payload.as_ref().and_then(|p| p.account.as_deref()))
    }

    pub fn has_errors(&self) -> bool {
        self.diags
            .iter()
            .any(|d| d.severity == frame::Severity::Error)
    }

    /// Short description of the event(s) carried, for one-line summaries.
    pub fn event_summary(&self) -> String {
        let Some(payload) = &self.payload else {
            return if self.undecryptable {
                "(undecryptable)".into()
            } else {
                String::new()
            };
        };
        match &payload.event {
            Event::Empty => match self.frame.id.as_str() {
                "NULL" => "supervision heartbeat".into(),
                _ => String::new(),
            },
            Event::Sia(sia) => sia
                .events
                .iter()
                .map(|e| {
                    format!(
                        "{}{}{} {}",
                        show(&e.code),
                        if e.address.is_empty() { "" } else { " " },
                        show(&e.address),
                        e.description.unwrap_or("(unknown code)")
                    )
                })
                .collect::<Vec<_>>()
                .join("; "),
            Event::Cid(cid) => format!(
                "{} (group {}, {} {})",
                cid.summary(),
                show(&cid.group),
                if cid.address_is_user() {
                    "user"
                } else {
                    "zone"
                },
                show(&cid.zone)
            ),
            Event::Unknown(text) => show(text),
        }
    }

    /// One-line header: `SIA-DCS seq=0001 acct=1234 (encrypted)`.
    pub fn headline(&self) -> String {
        let f = &self.frame;
        let mut s = format!("{} seq={}", show(&f.id), show(&f.seq));
        if let Some(a) = self.account() {
            let _ = write!(s, " acct={}", show(a));
        }
        if f.encrypted {
            s.push_str(" (encrypted)");
        }
        let ev = self.event_summary();
        if !ev.is_empty() {
            let _ = write!(s, " — {ev}");
        }
        printable_line(&s)
    }

    /// Multi-line human-readable description, each line prefixed by `indent`.
    pub fn render_text(&self, indent: &str, verbose: bool) -> String {
        let f = &self.frame;
        let mut out = String::new();
        let mut line = |label: &str, value: String| {
            let _ = writeln!(out, "{indent}{label:<10}: {}", printable_line(&value));
        };
        if verbose {
            line(
                "CRC",
                format!(
                    "{} ({})",
                    show(&f.crc_field),
                    if f.crc_ok {
                        "ok".to_string()
                    } else {
                        format!("BAD, expected {:04X}", f.crc_calc)
                    }
                ),
            );
            line(
                "Length",
                format!(
                    "{} ({})",
                    show(&f.len_field),
                    if f.len_ok {
                        format!("ok, {} bytes", f.len_actual)
                    } else {
                        format!("BAD, actual {} = 0x{:04X}", f.len_actual, f.len_actual)
                    }
                ),
            );
            line(
                "ID",
                format!(
                    "{}{}",
                    show(&f.id),
                    if f.encrypted { " (encrypted)" } else { "" }
                ),
            );
            line("Sequence", show(&f.seq));
        }
        if verbose || f.receiver.is_some() {
            line("Receiver", f.receiver.as_deref().map_or("-".into(), show));
        }
        if verbose {
            line("Prefix", f.prefix.as_deref().map_or("-".into(), show));
        }
        if let Some(a) = self.account() {
            line("Account", show(a));
        }
        if let Some(d) = &self.decryption {
            line("Decrypted", format!("{}; {}", d.key.describe(), d.scheme));
            if verbose && !d.pad.is_empty() {
                line(
                    "Pad",
                    format!("{} ({} chars)", show(&d.pad), d.pad.chars().count()),
                );
            }
        } else if let Content::Encrypted { hex, .. } = &f.content {
            line("Ciphertext", show(hex));
        }
        if let Some(data) = &self.data {
            if verbose || self.decryption.is_some() {
                line("Data", format!("[{}]", show(&data.body)));
            }
        }
        if let Some(p) = &self.payload {
            match &p.event {
                Event::Empty => {
                    if f.id == "NULL" {
                        line("Type", "NULL (link supervision heartbeat)".into());
                    }
                }
                Event::Sia(sia) => {
                    if let Some(k) = sia.kind {
                        line(
                            "Kind",
                            match k {
                                'N' => "N (new event)".into(),
                                'O' => "O (old / buffered event)".into(),
                                other => other.to_string(),
                            },
                        );
                    }
                    for (m, v) in &sia.modifiers {
                        line(
                            "Modifier",
                            format!(
                                "{} = {} ({})",
                                show(m),
                                show(v),
                                payload::modifier_name(m).unwrap_or("unknown modifier")
                            ),
                        );
                    }
                    for e in &sia.events {
                        line(
                            "Event",
                            format!(
                                "{} — {}{}",
                                show(&e.code),
                                e.description.unwrap_or("unknown code"),
                                if e.address.is_empty() {
                                    String::new()
                                } else {
                                    format!(" (zone/user {})", show(&e.address))
                                }
                            ),
                        );
                    }
                    for t in &sia.text {
                        line("Text", show(t));
                    }
                }
                Event::Cid(cid) => {
                    line("Event", cid.summary());
                    line(
                        "Qualifier",
                        format!(
                            "{} ({})",
                            cid.qualifier,
                            codes::cid_qualifier(cid.qualifier).unwrap_or("non-standard")
                        ),
                    );
                    line("Group", show(&cid.group));
                    line(
                        if cid.address_is_user() {
                            "User"
                        } else {
                            "Zone"
                        },
                        show(&cid.zone),
                    );
                    if cid.layout != crate::payload::CidLayout::Spaced {
                        line("Layout", cid.layout.name().to_string());
                    }
                }
                Event::Unknown(text) => line("Data", show(text)),
            }
        }
        if let Some(data) = &self.data {
            for x in &data.xdata {
                let (id, name, value) = payload::parse_xdata(x);
                line(
                    "Extended",
                    format!(
                        "{} ({}) = {}",
                        show(&id.to_string()),
                        name.unwrap_or("unknown"),
                        show(value)
                    ),
                );
            }
            if let Some(raw) = &data.timestamp {
                let detail = match (self.timestamp, self.skew) {
                    (Some(ts), Some(skew)) => format!(
                        "{} = {} (skew {skew:+} s{})",
                        show(raw),
                        ts.iso(),
                        if self.timestamp_ok == Some(false) {
                            ", OUT OF WINDOW"
                        } else {
                            ""
                        }
                    ),
                    (Some(ts), None) => format!("{} = {}", show(raw), ts.iso()),
                    _ => format!("{} (unparseable)", show(raw)),
                };
                line("Timestamp", detail);
            }
        }
        for d in &self.diags {
            let _ = writeln!(
                out,
                "{indent}! {}: {} [{}]",
                d.severity,
                printable_line(&d.message),
                d.code
            );
        }
        out
    }

    /// Machine-readable description (one JSON object).
    pub fn to_json(&self) -> String {
        let f = &self.frame;
        let mut o = json::Object::new()
            .str("id", &f.id)
            .bool("encrypted", f.encrypted)
            .str("seq", &f.seq)
            .opt_str("receiver", f.receiver.as_deref())
            .opt_str("prefix", f.prefix.as_deref())
            .opt_str("account", self.account())
            .bool("crc_ok", f.crc_ok)
            .bool("length_ok", f.len_ok);
        if let Some(d) = &self.decryption {
            o = o.raw(
                "decryption",
                &json::Object::new()
                    .num("key_bits", d.key.bits() as i64)
                    .str("key_encoding", d.key.encoding)
                    .str("scheme", &d.scheme.to_string())
                    .bool("standard", d.scheme.is_standard())
                    .finish(),
            );
        } else if f.encrypted {
            o = o.raw("decryption", "null");
        }
        if let Some(data) = &self.data {
            o = o.str("data", &data.body);
        }
        if let Some(p) = &self.payload {
            match &p.event {
                Event::Empty => {}
                Event::Sia(sia) => {
                    if let Some(k) = sia.kind {
                        o = o.str("kind", &k.to_string());
                    }
                    let mods = sia
                        .modifiers
                        .iter()
                        .fold(json::Object::new(), |m, (k, v)| m.str(k, v));
                    o = o.raw("modifiers", &mods.finish());
                    o = o.raw(
                        "events",
                        &json::array(sia.events.iter().map(|e| {
                            json::Object::new()
                                .str("code", &e.code)
                                .str("address", &e.address)
                                .opt_str("description", e.description)
                                .finish()
                        })),
                    );
                    if !sia.text.is_empty() {
                        o = o.raw(
                            "text",
                            &json::array(sia.text.iter().map(|t| json::string(t))),
                        );
                    }
                }
                Event::Cid(cid) => {
                    o = o.raw(
                        "contact_id",
                        &json::Object::new()
                            .str("qualifier", &cid.qualifier.to_string())
                            .str("event", &cid.event)
                            .str("group", &cid.group)
                            .str("zone", &cid.zone)
                            .opt_str("description", cid.description)
                            .str("summary", &cid.summary())
                            .str(
                                "address",
                                if cid.address_is_user() {
                                    "user"
                                } else {
                                    "zone"
                                },
                            )
                            .str("layout", cid.layout.name())
                            .finish(),
                    );
                }
                Event::Unknown(text) => o = o.str("unparsed", text),
            }
        }
        if let Some(data) = &self.data {
            if !data.xdata.is_empty() {
                o = o.raw(
                    "xdata",
                    &json::array(data.xdata.iter().map(|x| {
                        let (id, name, value) = payload::parse_xdata(x);
                        json::Object::new()
                            .str("id", &id.to_string())
                            .opt_str("name", name)
                            .str("value", value)
                            .finish()
                    })),
                );
            }
            o = o.opt_str("timestamp_raw", data.timestamp.as_deref());
        }
        if let Some(ts) = self.timestamp {
            o = o.str("timestamp", &ts.iso());
        }
        if let Some(skew) = self.skew {
            o = o.num("skew_seconds", skew);
        }
        if let Some(ok) = self.timestamp_ok {
            o = o.bool("timestamp_ok", ok);
        }
        o.raw(
            "diagnostics",
            &json::array(self.diags.iter().map(|d| {
                json::Object::new()
                    .str("severity", &d.severity.to_string())
                    .str("code", d.code)
                    .str("message", &d.message)
                    .finish()
            })),
        )
        .finish()
    }
}

/// The receiver's possible answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyKind {
    Ack,
    Nak,
    Duh,
}

impl ReplyKind {
    pub fn token(self) -> &'static str {
        match self {
            ReplyKind::Ack => "ACK",
            ReplyKind::Nak => "NAK",
            ReplyKind::Duh => "DUH",
        }
    }
}

/// What a standard-conforming receiver would answer to this frame;
/// `None` means stay silent (the sender will time out and retry).
pub fn standard_reply(decoded: &Decoded) -> Option<ReplyKind> {
    let f = &decoded.frame;
    if !f.crc_ok || !f.len_ok {
        return None;
    }
    if decoded.undecryptable || !matches!(f.id.as_str(), "SIA-DCS" | "ADM-CID" | "NULL") {
        return Some(ReplyKind::Duh);
    }
    if decoded.timestamp_ok == Some(false) {
        return Some(ReplyKind::Nak);
    }
    if decoded
        .diags
        .iter()
        .any(|d| matches!(d.code, "seq-invalid" | "data-missing" | "cid-format"))
    {
        return Some(ReplyKind::Duh);
    }
    Some(ReplyKind::Ack)
}

fn echoable(field: &str, max: usize) -> bool {
    !field.is_empty() && field.len() <= max && field.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Build a reply frame.
///
/// * ACK / DUH echo the sequence number, receiver, prefix and account of the
///   message being answered. If `key` is given the reply is encrypted and
///   carries a timestamp, as required when the incoming message was encrypted.
/// * NAK always has the fixed form `"NAK"0000R0L0A0[]_timestamp`.
/// * With no `frame` (the incoming data was unintelligible) a generic
///   `"DUH"0000L0[]` style reply is produced.
pub fn build_reply(
    kind: ReplyKind,
    frame: Option<&Frame>,
    key: Option<&[u8]>,
    now: Timestamp,
    corrupt: Corrupt,
) -> Vec<u8> {
    let msg = match (kind, frame) {
        (ReplyKind::Nak, _) => Message {
            id: "NAK".into(),
            seq: "0000".into(),
            receiver: Some("0".into()),
            prefix: Some("0A0".into()),
            account: None,
            data: Data {
                timestamp: Some(now.to_string()),
                ..Data::default()
            },
        },
        // Only well-formed header fields are echoed, so a hostile sender
        // cannot make the receiver emit arbitrary bytes.
        (_, Some(f)) => Message {
            id: kind.token().into(),
            seq: if f.seq.len() == 4 && f.seq.bytes().all(|b| b.is_ascii_digit()) {
                f.seq.clone()
            } else {
                "0000".into()
            },
            receiver: f.receiver.clone().filter(|r| echoable(r, 6)),
            prefix: Some(
                f.prefix
                    .clone()
                    .filter(|p| echoable(p, 6))
                    .unwrap_or_else(|| "0".into()),
            ),
            account: f.account.clone().filter(|a| echoable(a, 16)),
            data: Data {
                timestamp: key.map(|_| now.to_string()),
                ..Data::default()
            },
        },
        (_, None) => Message {
            id: kind.token().into(),
            seq: "0000".into(),
            prefix: Some("0".into()),
            ..Message::default()
        },
    };
    let enc = match (kind, frame, key) {
        (ReplyKind::Ack | ReplyKind::Duh, Some(_), Some(key)) => {
            Some(Encryption { key, pad: None })
        }
        _ => None,
    };
    msg.encode(enc.as_ref(), corrupt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::wrap;

    fn ring(key: &str) -> KeyRing {
        KeyRing {
            keys: crypto::key_candidates(key).unwrap(),
            ..KeyRing::default()
        }
    }

    fn body(frame: &[u8]) -> &[u8] {
        &frame[1..frame.len() - 1]
    }

    /// Encrypted frames published in the pysiaalarm test-suite (key is the
    /// 16 ASCII characters "AAAAAAAAAAAAAAAA"); CRC/length there are dummies.
    #[test]
    fn decrypts_reference_implementation_vectors() {
        let keys = ring("AAAAAAAAAAAAAAAA");
        let text = r#"76D80055"*NULL"0000R0L0#AAAB[B4BC8B40D0E6D959D6BEA78E88CC0B2155741A3C44FBB96D476A3E557CAD64D9"#;
        let d = decode(text.as_bytes(), &keys, None, Window::default()).unwrap();
        let dec = d
            .decryption
            .as_ref()
            .unwrap_or_else(|| panic!("{:?}", d.diags));
        assert_eq!(dec.scheme, Scheme::Standard);
        assert_eq!(dec.pad, "ppppppppppp");
        assert_eq!(d.timestamp.unwrap().iso(), "2020-07-05T18:24:52Z");
        assert_eq!(d.payload.as_ref().unwrap().event, Event::Empty);
        assert!(d.diags.iter().any(|x| x.code == "pad-no-separator"));

        // Same test-suite: this one only decrypts past its first block,
        // which the tool reports as an IV problem rather than a wrong key.
        let text = r#"68370130"*NULL"6327L0#AAA[9F719719F36B05547CD730D4615FE0A4B5BB7A27A9F500741A07C3F7328FC7A1"#;
        let d = decode(text.as_bytes(), &keys, None, Window::default()).unwrap();
        assert!(d.undecryptable);
        assert!(
            d.diags.iter().any(|x| x.code == "iv-mismatch"),
            "{:?}",
            d.diags
        );
    }

    fn encrypted_event(key: &[u8], ts: &str) -> Vec<u8> {
        Message {
            id: "SIA-DCS".into(),
            seq: "0042".into(),
            receiver: Some("1".into()),
            prefix: Some("0".into()),
            account: Some("1234".into()),
            data: Data {
                body: "#1234|Nri1/BA1001".into(),
                xdata: vec!["M0026B9E4268B".into()],
                timestamp: Some(ts.into()),
            },
        }
        .encode(Some(&Encryption { key, pad: None }), Corrupt::None)
    }

    #[test]
    fn full_decode_of_encrypted_event() {
        let key = hex::decode("DEADBEEFCAFEBABEDEADBEEFCAFEBABE").unwrap();
        let ts = Timestamp::parse("12:00:00,01-02-2026").unwrap();
        let frame = encrypted_event(&key, &ts.to_string());
        let d = decode(
            body(&frame),
            &ring("DEADBEEFCAFEBABEDEADBEEFCAFEBABE"),
            Some(ts.to_unix() + 5),
            Window::default(),
        )
        .unwrap();
        assert!(d.diags.is_empty(), "{:?}", d.diags);
        assert_eq!(d.skew, Some(-5));
        assert_eq!(d.timestamp_ok, Some(true));
        assert_eq!(d.decryption.as_ref().unwrap().key.encoding, "hex");
        assert_eq!(
            d.headline(),
            "SIA-DCS seq=0042 acct=1234 (encrypted) — BA 1001 Burglary Alarm"
        );
        let text = d.render_text("  ", true);
        assert!(text.contains("MAC address"), "{text}");
        let json = d.to_json();
        assert!(
            json.contains(
                r#""events":[{"code":"BA","address":"1001","description":"Burglary Alarm"}]"#
            ),
            "{json}"
        );
        assert!(json.contains(r#""skew_seconds":-5"#));
        assert_eq!(standard_reply(&d), Some(ReplyKind::Ack));
    }

    #[test]
    fn ascii_reading_of_hex_looking_key_is_discovered() {
        // The panel uses the 32 characters as an AES-256 key; the user passes
        // the same string, which parses as 16 hex bytes first.
        let text_key = "0123456789ABCDEF0123456789ABCDEF";
        let frame = encrypted_event(text_key.as_bytes(), "12:00:00,01-02-2026");
        let d = decode(body(&frame), &ring(text_key), None, Window::default()).unwrap();
        let dec = d.decryption.unwrap();
        assert_eq!((dec.key.encoding, dec.key.bits()), ("ascii", 256));
    }

    #[test]
    fn wrong_key_and_missing_key() {
        let frame = encrypted_event(b"AAAAAAAAAAAAAAAA", "12:00:00,01-02-2026");
        let d = decode(
            body(&frame),
            &ring("BBBBBBBBBBBBBBBB"),
            None,
            Window::default(),
        )
        .unwrap();
        assert!(d.undecryptable);
        assert!(d.diags.iter().any(|x| x.code == "decrypt-failed"));
        assert_eq!(standard_reply(&d), Some(ReplyKind::Duh));
        let d = decode(body(&frame), &KeyRing::default(), None, Window::default()).unwrap();
        assert!(d.diags.iter().any(|x| x.code == "no-key"));
    }

    #[test]
    fn per_account_key_takes_priority() {
        let frame = encrypted_event(b"AAAAAAAAAAAAAAAA", "12:00:00,01-02-2026");
        let keys = KeyRing {
            keys: crypto::key_candidates("BBBBBBBBBBBBBBBB").unwrap(),
            accounts: vec![(
                "1234".into(),
                crypto::parse_key("AAAAAAAAAAAAAAAA").unwrap(),
            )],
            ..KeyRing::default()
        };
        let d = decode(body(&frame), &keys, None, Window::default()).unwrap();
        assert!(d.decryption.is_some());
    }

    #[test]
    fn legacy_pkcs7_layout_still_decrypts() {
        // Layout used by 0.1.x of this tool: PKCS#7 ciphertext inside brackets,
        // timestamp outside.
        let key = hex::decode("DEADBEEFCAFEBABEDEADBEEFCAFEBABE").unwrap();
        let iv = [0x11u8; 16];
        let ct = crypto::cbc_encrypt_pkcs7(&key, &iv, b"#1234|Nri1/BA1").unwrap();
        let middle = format!(
            "\"*SIA-DCS\"0001L0#1234[{}]_12:00:00,01-02-2026",
            hex::encode_upper(ct)
        );
        let frame = wrap(middle.as_bytes(), Corrupt::None);
        let mut keys = ring("DEADBEEFCAFEBABEDEADBEEFCAFEBABE");
        keys.iv = iv;
        let d = decode(body(&frame), &keys, None, Window::default()).unwrap();
        assert_eq!(d.decryption.as_ref().unwrap().scheme, Scheme::Pkcs7CustomIv);
        assert_eq!(d.data.as_ref().unwrap().body, "#1234|Nri1/BA1");
        assert!(d.timestamp.is_some());
        assert!(d.diags.iter().any(|x| x.code == "encryption-nonstandard"));
        keys.standard_only = true;
        let d = decode(body(&frame), &keys, None, Window::default()).unwrap();
        assert!(d.undecryptable);
    }

    #[test]
    fn timestamp_window_and_timezone_hint() {
        let ts = Timestamp::parse("12:00:00,01-02-2026").unwrap();
        let middle = format!("\"NULL\"0001L0#1234[]_{ts}");
        let frame = wrap(middle.as_bytes(), Corrupt::None);
        let check = |now: i64| {
            decode(
                body(&frame),
                &KeyRing::default(),
                Some(now),
                Window::default(),
            )
            .unwrap()
        };
        assert_eq!(check(ts.to_unix() + 40).timestamp_ok, Some(true));
        assert_eq!(check(ts.to_unix() - 20).timestamp_ok, Some(true));
        assert_eq!(check(ts.to_unix() + 41).timestamp_ok, Some(false));
        assert_eq!(check(ts.to_unix() - 21).timestamp_ok, Some(false));
        let d = check(ts.to_unix() - 7200 + 3);
        assert_eq!(standard_reply(&d), Some(ReplyKind::Nak));
        let msg = &d
            .diags
            .iter()
            .find(|x| x.code == "timestamp-skew")
            .unwrap()
            .message;
        assert!(msg.contains("+2 h"), "{msg}");
    }

    #[test]
    fn standard_reply_is_silent_on_crc_error() {
        let frame = wrap(br#""NULL"0001L0#1234[]"#, Corrupt::Crc);
        let d = decode(body(&frame), &KeyRing::default(), None, Window::default()).unwrap();
        assert_eq!(standard_reply(&d), None);
    }

    #[test]
    fn replies_have_standard_shape() {
        let now = Timestamp::parse("12:00:00,01-02-2026").unwrap();
        let incoming = wrap(br#""SIA-DCS"0007R12L3#ABCD[#ABCD|NBA1]"#, Corrupt::None);
        let f = frame::parse_frame(body(&incoming)).unwrap();

        let ack = build_reply(ReplyKind::Ack, Some(&f), None, now, Corrupt::None);
        assert_eq!(frame::latin1(&body(&ack)[8..]), r#""ACK"0007R12L3#ABCD[]"#);
        let parsed = frame::parse_frame(body(&ack)).unwrap();
        assert!(parsed.diags.is_empty(), "{:?}", parsed.diags);

        let nak = build_reply(ReplyKind::Nak, Some(&f), None, now, Corrupt::None);
        assert_eq!(
            frame::latin1(&body(&nak)[8..]),
            r#""NAK"0000R0L0A0[]_12:00:00,01-02-2026"#
        );

        let duh = build_reply(ReplyKind::Duh, None, None, now, Corrupt::None);
        assert_eq!(frame::latin1(&body(&duh)[8..]), r#""DUH"0000L0[]"#);

        // Encrypted ACK decodes with the same key and carries a timestamp.
        let key = b"AAAAAAAAAAAAAAAA";
        let ack = build_reply(ReplyKind::Ack, Some(&f), Some(key), now, Corrupt::None);
        let d = decode(
            body(&ack),
            &ring("AAAAAAAAAAAAAAAA"),
            Some(now.to_unix()),
            Window::default(),
        )
        .unwrap();
        assert!(d.frame.encrypted && d.frame.id == "ACK");
        assert!(d.diags.is_empty(), "{:?}", d.diags);
        assert_eq!(d.data.unwrap().body, "");
        assert_eq!(d.timestamp, Some(now));
    }

    #[test]
    fn replies_never_echo_malformed_header_fields() {
        let now = Timestamp::parse("12:00:00,01-02-2026").unwrap();
        let incoming = wrap(b"\"SIA-DCS\"12R\x1b[2JL#\xff\x00evil[x]", Corrupt::None);
        let f = frame::parse_frame(body(&incoming)).unwrap();
        let reply = build_reply(ReplyKind::Ack, Some(&f), None, now, Corrupt::None);
        assert_eq!(frame::latin1(&body(&reply)[8..]), r#""ACK"0000L0[]"#);
    }

    /// Deterministic mutation fuzzing: the release binary is built with
    /// panic=abort, so a panic anywhere in decoding would be a remote crash.
    #[test]
    fn fuzz_decode_render_and_reply_never_panic() {
        let key = b"AAAAAAAAAAAAAAAA";
        let seeds: Vec<Vec<u8>> = vec![
            encrypted_event(key, "12:00:00,01-02-2026"),
            wrap(br#""ADM-CID"9876R579BDFL789ABC#12345A[#12345A|1110 00 129][M0026B9E4268B]_14:12:04,09-25-2019"#, Corrupt::None),
            wrap(br#""SIA-DCS"8070L0#123456[#123456|Nri0KR1^TAST. 001 ^]_13:49:12,04-13-2021"#, Corrupt::None),
            wrap(br#""*NULL"0000R0L0#AAAB[B4BC8B40D0E6D959D6BEA78E88CC0B2155741A3C44FBB96D476A3E557CAD64D9"#, Corrupt::None),
            wrap(br#""NAK"0000R0L0A0[]_14:12:04,09-25-2019"#, Corrupt::None),
        ];
        let mut keys = ring("AAAAAAAAAAAAAAAA");
        keys.iv = [3; 16];
        let now = Timestamp::parse("12:00:00,01-02-2026").unwrap();
        let mut state = 0x2545F4914F6CDD1Du64;
        let mut rnd = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        const INTERESTING: &[u8] = b"\"*[]|#_^/,:-RLNO \n\r\x00\xff\xc3\xa9";
        for round in 0..20_000 {
            let mut input = seeds[round % seeds.len()][1..].to_vec();
            input.pop();
            for _ in 0..(rnd() % 4 + 1) {
                if input.is_empty() {
                    break;
                }
                let pos = (rnd() % input.len() as u64) as usize;
                match rnd() % 5 {
                    0 => input[pos] = rnd() as u8,
                    1 => input[pos] = INTERESTING[(rnd() % INTERESTING.len() as u64) as usize],
                    2 => {
                        input.remove(pos);
                    }
                    3 => input.insert(
                        pos,
                        INTERESTING[(rnd() % INTERESTING.len() as u64) as usize],
                    ),
                    _ => input.truncate(pos),
                }
            }
            if round % 3 == 0 {
                // Re-wrap so mutations also get past the CRC/length checks.
                input = wrap(&input[input.len().min(8)..], Corrupt::None);
                input.remove(0);
                input.pop();
            }
            if let Ok(d) = decode(&input, &keys, Some(now.to_unix()), Window::default()) {
                let _ = d.render_text("  ", true);
                let _ = d.to_json();
                let _ = d.headline();
                let kind = standard_reply(&d).unwrap_or(ReplyKind::Duh);
                let reply = build_reply(kind, Some(&d.frame), Some(key), now, Corrupt::None);
                // Whatever came in, what goes out is a clean ASCII frame.
                assert!(
                    reply[1..reply.len() - 1]
                        .iter()
                        .all(|b| (0x20..0x7F).contains(b))
                );
                let parsed = frame::parse_frame(&reply[1..reply.len() - 1]).unwrap();
                assert!(parsed.crc_ok && parsed.len_ok);
            }
        }
    }

    #[test]
    fn hostile_account_cannot_inject_terminal_escapes_into_text_output() {
        let middle = b"\"SIA-DCS\"0001L0#12\x1bc\x1b]0;pwned\x07\x9b31mFAKE[#99|NBA1]";
        let f = wrap(middle, Corrupt::None);
        let d = decode(body(&f), &KeyRing::default(), None, Window::default()).unwrap();
        assert!(d.diags.iter().any(|x| x.code == "account-mismatch"));
        let text = format!("{}\n{}", d.headline(), d.render_text("  ", true));
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "control characters reached the log: {text:?}"
        );
        assert!(!d.to_json().chars().any(|c| c.is_control()));
    }

    #[test]
    fn diagnostics_per_frame_are_bounded() {
        let middle = format!("\"SIA-DCS\"0001L0#1234[#1234|N{}]", "/a".repeat(1500));
        let f = wrap(middle.as_bytes(), Corrupt::None);
        let d = decode(body(&f), &KeyRing::default(), None, Window::default()).unwrap();
        assert_eq!(d.diags.len(), MAX_DIAGS + 1);
        assert!(d.render_text("", true).len() < 8_000);
    }

    #[test]
    fn show_escapes_terminal_control_sequences() {
        assert_eq!(show("a\u{1b}[31m\u{e9}"), "a\\x1B[31m\\xE9");
        assert_eq!(show_bytes(b"\nA\x00\r"), "<LF>A\\x00<CR>");
    }
}
