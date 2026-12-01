//! AES-CBC handling for encrypted DC-09 messages.
//!
//! The standard scheme encrypts everything after the opening `[` of the data
//! block (pad bytes, `|`, data, `]`, extended data and the timestamp) with
//! AES-CBC, an all-zero IV and *no* block padding — the message is aligned to
//! 16 bytes by the leading pad characters instead. Some non-standard senders
//! use PKCS#7 padding and/or a custom IV; those are tried as a fallback so the
//! tool can tell you what a device actually does.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use std::fmt;

pub const ZERO_IV: [u8; 16] = [0u8; 16];

/// An AES key plus a note of how it was specified. The key bytes are never
/// printed: `Debug` redacts them and logs identify keys by label only.
#[derive(Clone, PartialEq, Eq)]
pub struct Key {
    pub bytes: Vec<u8>,
    /// How the key text was interpreted: `hex` or `ascii`.
    pub encoding: &'static str,
    /// Where the key came from, e.g. `key 1` or `account 1234`.
    pub label: String,
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key({}, <redacted>)", self.describe())
    }
}

impl Key {
    fn new(bytes: Vec<u8>, encoding: &'static str) -> Key {
        Key {
            bytes,
            encoding,
            label: String::new(),
        }
    }

    pub fn bits(&self) -> usize {
        self.bytes.len() * 8
    }

    fn checked(bytes: Vec<u8>, encoding: &'static str) -> Result<Key, String> {
        match bytes.len() {
            16 | 24 | 32 => Ok(Key::new(bytes, encoding)),
            n => Err(format!(
                "AES key must be 16, 24 or 32 bytes (got {n} bytes from {encoding} input)"
            )),
        }
    }

    pub fn with_label(mut self, label: impl Into<String>) -> Key {
        self.label = label.into();
        self
    }

    /// Identifies the key in logs without revealing anything about its value.
    pub fn describe(&self) -> String {
        let label = if self.label.is_empty() {
            "key"
        } else {
            &self.label
        };
        format!("{label} (AES-{}, read as {})", self.bits(), self.encoding)
    }
}

fn hex_decode_key(s: &str) -> Option<Vec<u8>> {
    let clean = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    hex::decode(clean).ok()
}

/// Parse a key given on the command line.
///
/// * `hex:…` / `0x…` or a bare string of 32/48/64 hex digits → hex key
/// * `ascii:…` or a bare string of 16/24 non-hex characters → the characters
///   themselves are the key bytes (how e.g. Ajax and Home Assistant take keys)
pub fn parse_key(s: &str) -> Result<Key, String> {
    if let Some(rest) = s.strip_prefix("ascii:") {
        return Key::checked(rest.as_bytes().to_vec(), "ascii");
    }
    if let Some(rest) = s.strip_prefix("hex:") {
        let bytes = hex_decode_key(rest).ok_or("invalid hex in key")?;
        return Key::checked(bytes, "hex");
    }
    if let Some(bytes) = hex_decode_key(s) {
        if matches!(bytes.len(), 16 | 24 | 32) {
            return Ok(Key::new(bytes, "hex"));
        }
    }
    if matches!(s.len(), 16 | 24) {
        return Ok(Key::new(s.as_bytes().to_vec(), "ascii"));
    }
    Err(format!(
        "cannot interpret key ({} characters): expected 32/48/64 hex digits, or 16/24/32 characters with an 'ascii:' prefix",
        s.len()
    ))
}

/// All plausible interpretations of a key string. A 32-character string of
/// hex digits is ambiguous: it is an AES-128 key if read as hex but an
/// AES-256 key if the panel uses the characters as-is. Both are returned so
/// decryption can discover which one the device really uses.
pub fn key_candidates(s: &str) -> Result<Vec<Key>, String> {
    let primary = parse_key(s)?;
    let mut keys = vec![primary];
    if !s.contains(':') && matches!(s.len(), 16 | 24 | 32) {
        let ascii = Key::new(s.as_bytes().to_vec(), "ascii");
        if keys[0].bytes != ascii.bytes {
            keys.push(ascii);
        }
    }
    Ok(keys)
}

/// Parse a 16-byte IV given as 32 hex digits.
pub fn parse_iv(s: &str) -> Result<[u8; 16], String> {
    let bytes = hex_decode_key(s).ok_or("invalid hex in IV")?;
    let n = bytes.len();
    bytes
        .try_into()
        .map_err(|_| format!("AES IV must be exactly 16 bytes / 32 hex digits (got {n} bytes)"))
}

macro_rules! by_key_len {
    ($key:expr, $dir:ident, |$c:ident| $body:expr) => {
        match $key.len() {
            16 => {
                let $c = cbc::$dir::<aes::Aes128>::new_from_slices($key, &[0u8; 16]);
                $body
            }
            24 => {
                let $c = cbc::$dir::<aes::Aes192>::new_from_slices($key, &[0u8; 16]);
                $body
            }
            32 => {
                let $c = cbc::$dir::<aes::Aes256>::new_from_slices($key, &[0u8; 16]);
                $body
            }
            _ => None,
        }
    };
}

fn xor_first_block(data: &mut [u8], iv: &[u8; 16]) {
    for (b, i) in data.iter_mut().zip(iv) {
        *b ^= i;
    }
}

/// Raw AES-CBC decryption without removing any padding.
pub fn cbc_decrypt(key: &[u8], iv: &[u8; 16], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.is_empty() || ct.len() % 16 != 0 {
        return None;
    }
    // Decrypt with a zero IV and fold the real IV in afterwards; this keeps
    // the size-generic macro simple.
    let mut pt = by_key_len!(key, Decryptor, |c| c
        .ok()?
        .decrypt_padded_vec_mut::<NoPadding>(ct)
        .ok())?;
    xor_first_block(&mut pt, iv);
    Some(pt)
}

/// Raw AES-CBC encryption; `pt` must already be a multiple of 16 bytes.
pub fn cbc_encrypt(key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Option<Vec<u8>> {
    if pt.is_empty() || pt.len() % 16 != 0 {
        return None;
    }
    let mut buf = pt.to_vec();
    xor_first_block(&mut buf, iv);
    by_key_len!(key, Encryptor, |c| Some(
        c.ok()?.encrypt_padded_vec_mut::<NoPadding>(&buf)
    ))
}

/// AES-CBC with PKCS#7 padding (non-standard for DC-09; kept for devices and
/// earlier versions of this tool that use it).
pub fn cbc_encrypt_pkcs7(key: &[u8], iv: &[u8; 16], pt: &[u8]) -> Option<Vec<u8>> {
    let mut buf = pt.to_vec();
    let pad = 16 - buf.len() % 16;
    buf.extend(std::iter::repeat_n(pad as u8, pad));
    cbc_encrypt(key, iv, &buf)
}

fn pkcs7_unpad(pt: &[u8]) -> Option<&[u8]> {
    let pad = *pt.last()? as usize;
    if pad == 0 || pad > 16 || pad > pt.len() {
        return None;
    }
    let (body, tail) = pt.split_at(pt.len() - pad);
    tail.iter().all(|&b| b as usize == pad).then_some(body)
}

/// Which encryption layout produced a believable plaintext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    /// DC-09 standard: zero IV, pad characters before the first `|`.
    Standard,
    /// Standard layout but with the user-supplied (non-zero) IV.
    StandardCustomIv,
    /// PKCS#7-padded plaintext, zero IV.
    Pkcs7,
    /// PKCS#7-padded plaintext, user-supplied IV.
    Pkcs7CustomIv,
}

impl Scheme {
    pub fn is_standard(self) -> bool {
        self == Scheme::Standard
    }
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Scheme::Standard => "DC-09 standard (zero IV, leading pad)",
            Scheme::StandardCustomIv => "leading pad with custom IV (non-standard)",
            Scheme::Pkcs7 => "PKCS#7 padding with zero IV (non-standard)",
            Scheme::Pkcs7CustomIv => "PKCS#7 padding with custom IV (non-standard)",
        })
    }
}

fn printable(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| (0x20..0x7F).contains(&b))
}

/// Does `tail` start with `_HH:MM:SS,MM-DD-YYYY`-shaped text?
fn timestamp_shaped(tail: &[u8]) -> bool {
    tail.len() >= 20
        && tail[0] == b'_'
        && tail[1..20]
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b':' | b',' | b'-'))
}

/// Does `pt` look like a decrypted DC-09 data block?
///
/// Standard form is `pad|data]…_timestamp`: the pad may be arbitrary bytes,
/// everything after the first `|` must be printable and contain the closing
/// bracket. Some panels omit the `|` in NULL messages (`pad]_timestamp`);
/// that is accepted when a timestamp directly follows the bracket.
fn plausible_standard(pt: &[u8]) -> bool {
    match pt.iter().position(|&b| b == b'|') {
        // The pad is 1..=16 bytes, so the separator sits in the first 17.
        Some(p) if p <= 16 => {
            let rest = &pt[p + 1..];
            printable(rest) && rest.contains(&b']')
        }
        Some(_) => false,
        None => match pt.iter().position(|&b| b == b']') {
            Some(p) => {
                let rest = &pt[p + 1..];
                printable(rest) && timestamp_shaped(rest)
            }
            None => false,
        },
    }
}

/// Detect "right key, wrong IV": with CBC a wrong IV only garbles the first
/// block, so the remaining blocks still read as the end of a DC-09 message.
/// Returns the readable tail.
pub fn iv_mismatch_tail(ct: &[u8], key: &[u8]) -> Option<String> {
    let pt = cbc_decrypt(key, &ZERO_IV, ct)?;
    let tail = pt.get(16..)?;
    let ts_chars = |b: &u8| b.is_ascii_digit() || matches!(b, b':' | b',' | b'-');
    let looks_right =
        tail.contains(&b']') || tail[tail.len().saturating_sub(16)..].iter().all(ts_chars);
    (tail.len() >= 16 && printable(tail) && looks_right)
        .then(|| String::from_utf8_lossy(tail).into_owned())
}

/// Decrypt accepting only the standard DC-09 layout (zero IV, leading pad).
///
/// Unless `binary_pad` is set, the pad must also consist of printable
/// characters. This matters for integrity: CBC has no authentication, and
/// flipping bits in one ciphertext block edits the next plaintext block at
/// the price of turning the flipped block into random bytes. If the pad
/// could be anything, a full block of pad would absorb that damage and let
/// someone without the key rewrite the event that follows it. Requiring a
/// printable pad makes such a forgery fail except with negligible
/// probability (about 1 in 10 million per attempt for a 16-byte pad).
pub fn decrypt_standard(ct: &[u8], key: &[u8], binary_pad: bool) -> Option<Vec<u8>> {
    cbc_decrypt(key, &ZERO_IV, ct).filter(|pt| {
        plausible_standard(pt)
            && (binary_pad || {
                let end = pt.iter().position(|&b| b == b'|' || b == b']').unwrap_or(0);
                printable(&pt[..end]) && !pt[..end].contains(&b'[')
            })
    })
}

/// Try to decrypt `ct` with one key, trying the standard layout first and the
/// non-standard variants after. Returns the plaintext bytes (still including
/// any leading pad) and the scheme that worked.
pub fn decrypt_auto(ct: &[u8], key: &[u8], iv: &[u8; 16]) -> Option<(Vec<u8>, Scheme)> {
    let custom_iv = *iv != ZERO_IV;
    let zero = cbc_decrypt(key, &ZERO_IV, ct)?;
    if plausible_standard(&zero) {
        return Some((zero, Scheme::Standard));
    }
    let custom = if custom_iv {
        cbc_decrypt(key, iv, ct)
    } else {
        None
    };
    if let Some(pt) = &custom {
        if plausible_standard(pt) {
            return Some((pt.clone(), Scheme::StandardCustomIv));
        }
    }
    let pkcs7 = |pt: &[u8]| {
        pkcs7_unpad(pt)
            .filter(|body| !body.is_empty() && printable(body))
            .map(<[u8]>::to_vec)
    };
    if let Some(body) = pkcs7(&zero) {
        return Some((body, Scheme::Pkcs7));
    }
    if let Some(body) = custom.as_deref().and_then(pkcs7) {
        return Some((body, Scheme::Pkcs7CustomIv));
    }
    None
}

/// Number of pad characters DC-09 requires in front of `|data…` so the
/// encrypted region is a multiple of 16 bytes. `rest_len` is the length of
/// everything after the pad, starting at the `|`. Always 1..=16: an already
/// aligned message still gets a full block of padding.
pub fn pad_len(rest_len: usize) -> usize {
    16 - rest_len % 16
}

/// Generate pad characters (never `|`, `[` or `]`).
pub fn random_pad(len: usize) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut state = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E37_79B9)
        | 1;
    (0..len)
        .map(|_| {
            // xorshift64 — padding only needs to vary, not be unpredictable.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            ALPHABET[(state % ALPHABET.len() as u64) as usize] as char
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8] = b"AAAAAAAAAAAAAAAA";

    #[test]
    fn parse_key_variants() {
        assert_eq!(
            parse_key("DEADBEEFCAFEBABEDEADBEEFCAFEBABE")
                .unwrap()
                .bits(),
            128
        );
        assert_eq!(
            parse_key("0xDEADBEEFCAFEBABEDEADBEEFCAFEBABE")
                .unwrap()
                .encoding,
            "hex"
        );
        let k = parse_key("AAAAAAAAAAAAAAAA").unwrap();
        assert_eq!((k.encoding, k.bytes.as_slice()), ("ascii", KEY));
        assert_eq!(
            parse_key("ascii:0123456789ABCDEF0123456789ABCDEF")
                .unwrap()
                .bits(),
            256
        );
        assert!(parse_key("abc").is_err());
        assert!(parse_key("hex:00").is_err());
        let shown = format!("{:?}", k.clone().with_label("key 1"));
        assert_eq!(shown, "Key(key 1 (AES-128, read as ascii), <redacted>)");
    }

    #[test]
    fn ambiguous_key_yields_both_readings() {
        let keys = key_candidates("0123456789ABCDEF0123456789ABCDEF").unwrap();
        assert_eq!(keys.len(), 2);
        assert_eq!((keys[0].encoding, keys[0].bits()), ("hex", 128));
        assert_eq!((keys[1].encoding, keys[1].bits()), ("ascii", 256));
        assert_eq!(key_candidates("AAAAAAAAAAAAAAAA").unwrap().len(), 1);
    }

    #[test]
    fn roundtrip_all_key_sizes() {
        for len in [16, 24, 32] {
            let key = vec![7u8; len];
            let iv = [9u8; 16];
            let pt = b"0123456789abcdef0123456789abcdef";
            let ct = cbc_encrypt(&key, &iv, pt).unwrap();
            assert_ne!(&ct[..], &pt[..]);
            assert_eq!(cbc_decrypt(&key, &iv, &ct).unwrap(), pt);
        }
    }

    #[test]
    fn detects_standard_scheme() {
        let pt = b"abcdefghijk|#1234|NBA1]_12:00:00,01-01-2026....."; // 48 bytes
        assert_eq!(pt.len() % 16, 0);
        let ct = cbc_encrypt(KEY, &ZERO_IV, pt).unwrap();
        let (out, scheme) = decrypt_auto(&ct, KEY, &ZERO_IV).unwrap();
        assert_eq!(out, pt);
        assert_eq!(scheme, Scheme::Standard);
        assert!(decrypt_auto(&ct, b"BBBBBBBBBBBBBBBB", &ZERO_IV).is_none());
    }

    #[test]
    fn accepts_null_without_separator() {
        // Seen in the wild: "ppppppppppp]_18:24:52,07-05-2020".
        let pt = b"ppppppppppp]_18:24:52,07-05-2020";
        let ct = cbc_encrypt(KEY, &ZERO_IV, pt).unwrap();
        assert_eq!(
            decrypt_auto(&ct, KEY, &ZERO_IV).unwrap().1,
            Scheme::Standard
        );
        // ...but a stray ']' in random-looking data is not enough.
        let ct = cbc_encrypt(KEY, &ZERO_IV, b"ppppppppppp]pppppppppppppppppppp").unwrap();
        assert!(decrypt_auto(&ct, KEY, &ZERO_IV).is_none());
    }

    #[test]
    fn strict_decrypt_rejects_bit_flipped_pad_block() {
        // 16 pad bytes + "|#1234|Nri1/BA1]" + timestamp: block 1 is all pad.
        let pt = b"PPPPPPPPPPPPPPPP|#1234|Nri1/BA1]_12:00:00,01-01-2026............";
        assert_eq!(pt.len() % 16, 0);
        let mut ct = cbc_encrypt(KEY, &ZERO_IV, pt).unwrap();
        assert!(decrypt_standard(&ct, KEY, false).is_some());
        // Attacker without the key turns "BA" into "CL" in block 2 by
        // XORing the corresponding bytes of ciphertext block 1.
        ct[12] ^= b'B' ^ b'C';
        ct[13] ^= b'A' ^ b'L';
        let forged = cbc_decrypt(KEY, &ZERO_IV, &ct).unwrap();
        assert_eq!(&forged[16..32], b"|#1234|Nri1/CL1]");
        assert!(
            decrypt_standard(&ct, KEY, true).is_some(),
            "lenient mode is fooled"
        );
        assert!(
            decrypt_standard(&ct, KEY, false).is_none(),
            "strict mode is not"
        );
    }

    #[test]
    fn spots_right_key_with_wrong_iv() {
        let pt = b"abcdefghijk|#1234|NBA1]_12:00:00,01-01-2026....."; // 48 bytes
        let ct = cbc_encrypt(KEY, &[0x55; 16], pt).unwrap();
        assert!(decrypt_auto(&ct, KEY, &ZERO_IV).is_none());
        assert_eq!(
            iv_mismatch_tail(&ct, KEY).as_deref(),
            Some("4|NBA1]_12:00:00,01-01-2026.....")
        );
        assert_eq!(iv_mismatch_tail(&ct, b"BBBBBBBBBBBBBBBB"), None);
    }

    #[test]
    fn detects_pkcs7_and_custom_iv() {
        let iv = [0x42u8; 16];
        let ct = cbc_encrypt_pkcs7(KEY, &iv, b"#1234|Nri1/BA1").unwrap();
        let (out, scheme) = decrypt_auto(&ct, KEY, &iv).unwrap();
        assert_eq!(out, b"#1234|Nri1/BA1");
        assert_eq!(scheme, Scheme::Pkcs7CustomIv);
        assert!(decrypt_auto(&ct, KEY, &ZERO_IV).is_none());

        let ct = cbc_encrypt_pkcs7(KEY, &ZERO_IV, b"#1234|Nri1/BA1").unwrap();
        assert_eq!(decrypt_auto(&ct, KEY, &ZERO_IV).unwrap().1, Scheme::Pkcs7);
    }

    #[test]
    fn pad_is_one_to_sixteen() {
        assert_eq!(pad_len(15), 1);
        assert_eq!(pad_len(16), 16);
        assert_eq!(pad_len(17), 15);
        let pad = random_pad(16);
        assert_eq!(pad.len(), 16);
        assert!(!pad.contains(['|', '[', ']']));
    }
}
