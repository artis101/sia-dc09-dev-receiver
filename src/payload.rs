//! Decoding of the data block contents: SIA DC-03 events (`SIA-DCS`),
//! Ademco Contact ID (`ADM-CID`) and extended data blocks.

use crate::codes;
use crate::frame::Diag;

/// One SIA event inside a data block, e.g. `BA1001`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiaEvent {
    pub code: String,
    /// Zone / user / address digits following the code (may be empty).
    pub address: String,
    pub description: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SiaPayload {
    /// `N` (new event) or `O` (old/buffered event), if present.
    pub kind: Option<char>,
    /// Modifier blocks such as `ri1` (area), `id5` (user), `ti10:23` (time).
    pub modifiers: Vec<(String, String)>,
    pub events: Vec<SiaEvent>,
    /// ASCII text given between `^` markers.
    pub text: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CidPayload {
    pub qualifier: char,
    pub event: String,
    /// Group / partition number.
    pub group: String,
    /// Zone or user number.
    pub zone: String,
    pub description: Option<&'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Empty data block (link supervision / heartbeat, or a reply).
    Empty,
    Sia(SiaPayload),
    Cid(CidPayload),
    /// Content that could not be interpreted.
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payload {
    /// Account number given inside the data block (`#acct|`).
    pub account: Option<String>,
    pub event: Event,
}

/// Human-readable meaning of a SIA modifier.
pub fn modifier_name(m: &str) -> Option<&'static str> {
    Some(match m {
        "ri" => "area/partition",
        "id" => "user",
        "pi" => "peripheral",
        "ti" => "time",
        "da" => "date",
        "ai" => "automation id",
        "ph" => "phone number",
        "lv" => "level",
        "va" => "value",
        "pt" => "path",
        "rt" => "route group",
        "st" => "sub-subscriber",
        _ => return None,
    })
}

fn parse_sia(s: &str, diags: &mut Vec<Diag>) -> SiaPayload {
    let mut p = SiaPayload::default();
    let b = s.as_bytes();
    let two = |i: usize, f: fn(&u8) -> bool| i + 1 < b.len() && f(&b[i]) && f(&b[i + 1]);
    let mut i = 0;
    // Leading N/O flag — only if what follows still looks like a block, so a
    // bare "OP1" is not misread as an old "P1".
    if !b.is_empty() && (b[0] == b'N' || b[0] == b'O') {
        let next_ok = b.len() == 1
            || b[1] == b'/'
            || b[1] == b'^'
            || two(1, u8::is_ascii_lowercase)
            || two(1, u8::is_ascii_uppercase);
        if next_ok {
            p.kind = Some(b[0] as char);
            i = 1;
        }
    }
    if p.kind.is_none() && !b.is_empty() {
        diags.push(Diag::warning(
            "sia-no-kind",
            "SIA data does not start with N (new) or O (old)",
        ));
    }
    while i < b.len() {
        match b[i] {
            b'/' => i += 1,
            b'^' => {
                let start = i + 1;
                let end = b[start..]
                    .iter()
                    .position(|&c| c == b'^')
                    .map_or(b.len(), |e| start + e);
                if end == b.len() {
                    diags.push(Diag::warning(
                        "sia-text-unterminated",
                        "text block is missing its closing '^'",
                    ));
                }
                p.text.push(s[start..end].trim().to_string());
                i = (end + 1).min(b.len());
            }
            _ if two(i, u8::is_ascii_lowercase) => {
                let start = i + 2;
                let end = b[start..]
                    .iter()
                    .position(|&c| c == b'/' || c == b'^' || c.is_ascii_uppercase())
                    .map_or(b.len(), |e| start + e);
                p.modifiers
                    .push((s[i..start].to_string(), s[start..end].to_string()));
                i = end;
            }
            _ if two(i, u8::is_ascii_uppercase) => {
                let start = i + 2;
                let end = b[start..]
                    .iter()
                    .position(|&c| c == b'/' || c == b'^')
                    .map_or(b.len(), |e| start + e);
                let code = &s[i..start];
                let description = codes::sia_code(code);
                if description.is_none() {
                    diags.push(Diag::warning(
                        "sia-code-unknown",
                        format!("event code {code:?} is not a known SIA DC-03 code"),
                    ));
                }
                p.events.push(SiaEvent {
                    code: code.to_string(),
                    address: s[start..end].to_string(),
                    description,
                });
                i = end;
            }
            _ => {
                let end = b[i..]
                    .iter()
                    .position(|&c| c == b'/' || c == b'^')
                    .map_or(b.len(), |e| i + e);
                diags.push(Diag::warning(
                    "sia-unparsed",
                    format!("could not interpret SIA data element {:?}", &s[i..end]),
                ));
                i = end.max(i + 1);
            }
        }
    }
    p
}

fn parse_cid(s: &str, diags: &mut Vec<Diag>) -> Option<CidPayload> {
    let digits = |t: &str, n: usize| t.len() == n && t.bytes().all(|b| b.is_ascii_hexdigit());
    let mut parts = s.split_whitespace();
    let (qe, group, zone) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || !digits(qe, 4) || !digits(group, 2) || !digits(zone, 3) {
        return None;
    }
    let qualifier = qe.chars().next()?;
    let event = &qe[1..];
    if codes::cid_qualifier(qualifier).is_none() {
        diags.push(Diag::warning(
            "cid-qualifier",
            format!("Contact ID qualifier {qualifier:?} is not 1, 3 or 6"),
        ));
    }
    let description = codes::cid_code(event);
    if description.is_none() {
        diags.push(Diag::warning(
            "cid-code-unknown",
            format!("Contact ID event {event:?} is not in the built-in table"),
        ));
    }
    Some(CidPayload {
        qualifier,
        event: event.to_string(),
        group: group.to_string(),
        zone: zone.to_string(),
        description,
    })
}

/// Interpret the content of the first data block for the given ID token.
pub fn parse_payload(id: &str, body: &str, diags: &mut Vec<Diag>) -> Payload {
    // Optional "#acct" up to the '|' separator.
    let (account, rest) = match body.strip_prefix('#') {
        Some(after) => match after.split_once('|') {
            Some((acct, rest)) => (Some(acct.to_string()), rest),
            None => (Some(after.to_string()), ""),
        },
        None => (None, body.strip_prefix('|').unwrap_or(body)),
    };
    let event = if rest.is_empty() {
        Event::Empty
    } else {
        match id {
            "SIA-DCS" => Event::Sia(parse_sia(rest, diags)),
            "ADM-CID" => match parse_cid(rest, diags) {
                Some(cid) => Event::Cid(cid),
                None => {
                    diags.push(Diag::error(
                        "cid-format",
                        format!("Contact ID data {rest:?} is not in 'QEEE GG ZZZ' form"),
                    ));
                    Event::Unknown(rest.to_string())
                }
            },
            // Some panels send Contact ID style filler in NULL messages.
            "NULL" => {
                diags.push(Diag::note(
                    "null-with-data",
                    "NULL (supervision) message carries data; the standard uses an empty block",
                ));
                Event::Unknown(rest.to_string())
            }
            _ => Event::Unknown(rest.to_string()),
        }
    };
    if matches!(id, "SIA-DCS" | "ADM-CID") && event == Event::Empty {
        diags.push(Diag::warning(
            "event-empty",
            format!("{id} message carries no event data"),
        ));
    }
    Payload { account, event }
}

/// Split an extended data block into identifier, name and value.
pub fn parse_xdata(block: &str) -> (char, Option<&'static str>, &str) {
    let mut chars = block.chars();
    match chars.next() {
        Some(id) => (id, codes::xdata_name(id), chars.as_str()),
        None => (' ', None, ""),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sia(body: &str) -> (Option<String>, SiaPayload, Vec<Diag>) {
        let mut diags = Vec::new();
        let p = parse_payload("SIA-DCS", body, &mut diags);
        match p.event {
            Event::Sia(s) => (p.account, s, diags),
            other => panic!("not SIA: {other:?}"),
        }
    }

    #[test]
    fn sia_basic() {
        let (acct, p, diags) = sia("#1234|Nri1/BA1001");
        assert_eq!(acct.as_deref(), Some("1234"));
        assert_eq!(p.kind, Some('N'));
        assert_eq!(p.modifiers, vec![("ri".into(), "1".into())]);
        assert_eq!(p.events[0].code, "BA");
        assert_eq!(p.events[0].address, "1001");
        assert_eq!(p.events[0].description, Some("Burglary Alarm"));
        assert!(diags.is_empty());
    }

    #[test]
    fn sia_real_world_variants() {
        // account omitted, leading '|'
        let (acct, p, _) = sia("|Nri1/CL501");
        assert_eq!(acct, None);
        assert_eq!(
            (p.events[0].code.as_str(), p.events[0].address.as_str()),
            ("CL", "501")
        );

        // modifiers with time, user, area and an event without address
        let (_, p, _) = sia("#3080|Nti19:44/id1/ri4/RP");
        assert_eq!(
            p.modifiers,
            vec![
                ("ti".to_string(), "19:44".to_string()),
                ("id".to_string(), "1".to_string()),
                ("ri".to_string(), "4".to_string())
            ]
        );
        assert_eq!(p.events[0].code, "RP");

        // no slash between modifier and code, plus text
        let (_, p, diags) = sia("#123456|Nri1CL0^VX FRONTE ^");
        assert_eq!(p.modifiers, vec![("ri".into(), "1".into())]);
        assert_eq!(
            (p.events[0].code.as_str(), p.events[0].address.as_str()),
            ("CL", "0")
        );
        assert_eq!(p.text, vec!["VX FRONTE"]);
        assert!(diags.is_empty(), "{diags:?}");
    }

    #[test]
    fn sia_kind_heuristics() {
        let (_, p, diags) = sia("|OP1");
        assert_eq!(p.kind, None);
        assert_eq!(p.events[0].code, "OP");
        assert!(diags.iter().any(|d| d.code == "sia-no-kind"));

        let (_, p, _) = sia("|NOP1");
        assert_eq!(p.kind, Some('N'));
        assert_eq!(p.events[0].code, "OP");

        let (_, p, _) = sia("|OBA1/BR1");
        assert_eq!(p.kind, Some('O'));
        assert_eq!(p.events.len(), 2);
    }

    #[test]
    fn sia_garbage_is_reported_not_fatal() {
        let (_, p, diags) = sia("|N??/ZZ9/é");
        assert_eq!(p.events.len(), 1);
        assert!(diags.iter().any(|d| d.code == "sia-unparsed"));
        assert!(diags.iter().any(|d| d.code == "sia-code-unknown"));
    }

    #[test]
    fn cid_basic() {
        let mut diags = Vec::new();
        let p = parse_payload("ADM-CID", "#12345A|1110 00 129", &mut diags);
        assert_eq!(p.account.as_deref(), Some("12345A"));
        let Event::Cid(c) = p.event else { panic!() };
        assert_eq!(
            (
                c.qualifier,
                c.event.as_str(),
                c.group.as_str(),
                c.zone.as_str()
            ),
            ('1', "110", "00", "129")
        );
        assert_eq!(c.description, Some("Fire alarm"));
        assert!(diags.is_empty());
    }

    #[test]
    fn cid_malformed() {
        let mut diags = Vec::new();
        let p = parse_payload("ADM-CID", "#1234|1110 0 129", &mut diags);
        assert!(matches!(p.event, Event::Unknown(_)));
        assert!(diags.iter().any(|d| d.code == "cid-format"));
    }

    #[test]
    fn null_and_empty() {
        let mut diags = Vec::new();
        assert_eq!(parse_payload("NULL", "", &mut diags).event, Event::Empty);
        assert!(diags.is_empty());
        let p = parse_payload("NULL", "#0000|0000 00 000", &mut diags);
        assert!(matches!(p.event, Event::Unknown(_)));
        let mut diags = Vec::new();
        parse_payload("SIA-DCS", "#1234|", &mut diags);
        assert!(diags.iter().any(|d| d.code == "event-empty"));
    }

    #[test]
    fn xdata() {
        assert_eq!(
            parse_xdata("M0026B9E4268B"),
            ('M', Some("MAC address"), "0026B9E4268B")
        );
        assert_eq!(parse_xdata("?x"), ('?', None, "x"));
        assert_eq!(parse_xdata(""), (' ', None, ""));
    }
}
