//! DC-09 timestamps: `_HH:MM:SS,MM-DD-YYYY`, always GMT/UTC.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// A DC-09 timestamp (UTC wall-clock fields).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timestamp {
    pub year: i64,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub minute: u32,
    pub second: u32,
}

/// Current time as seconds since the Unix epoch.
pub fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl Timestamp {
    /// Parse `HH:MM:SS,MM-DD-YYYY` (without the leading underscore).
    pub fn parse(s: &str) -> Option<Timestamp> {
        let (time, date) = s.split_once(',')?;
        let mut t = time.split(':');
        let mut d = date.split('-');
        let num = |p: Option<&str>, len: usize| -> Option<u32> {
            let p = p?;
            if p.len() != len || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            p.parse().ok()
        };
        let hour = num(t.next(), 2)?;
        let minute = num(t.next(), 2)?;
        let second = num(t.next(), 2)?;
        let month = num(d.next(), 2)?;
        let day = num(d.next(), 2)?;
        let year = num(d.next(), 4)? as i64;
        if t.next().is_some() || d.next().is_some() {
            return None;
        }
        if hour > 23 || minute > 59 || second > 59 || !(1..=12).contains(&month) {
            return None;
        }
        if day == 0 || day > 31 {
            return None;
        }
        Some(Timestamp {
            year,
            month,
            day,
            hour,
            minute,
            second,
        })
    }

    pub fn from_unix(secs: i64) -> Timestamp {
        let days = secs.div_euclid(86400);
        let rem = secs.rem_euclid(86400) as u32;
        let (year, month, day) = civil_from_days(days);
        Timestamp {
            year,
            month,
            day,
            hour: rem / 3600,
            minute: rem % 3600 / 60,
            second: rem % 60,
        }
    }

    pub fn now() -> Timestamp {
        Timestamp::from_unix(now_unix())
    }

    pub fn to_unix(&self) -> i64 {
        days_from_civil(self.year, self.month, self.day) * 86400
            + self.hour as i64 * 3600
            + self.minute as i64 * 60
            + self.second as i64
    }

    /// ISO-8601 rendering, e.g. `2026-12-01T14:30:00Z`.
    pub fn iso(&self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

/// Formats in DC-09 wire form without the leading underscore.
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02}:{:02}:{:02},{:02}-{:02}-{:04}",
            self.hour, self.minute, self.second, self.month, self.day, self.year
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_roundtrip() {
        let ts = Timestamp::parse("14:12:04,09-25-2019").unwrap();
        assert_eq!(ts.to_unix(), 1569420724);
        assert_eq!(Timestamp::from_unix(1569420724), ts);
        assert_eq!(ts.to_string(), "14:12:04,09-25-2019");
        assert_eq!(ts.iso(), "2019-09-25T14:12:04Z");
    }

    #[test]
    fn epoch_and_leap_day() {
        assert_eq!(Timestamp::from_unix(0).iso(), "1970-01-01T00:00:00Z");
        let leap = Timestamp::parse("23:59:59,02-29-2024").unwrap();
        assert_eq!(
            Timestamp::from_unix(leap.to_unix() + 1).iso(),
            "2024-03-01T00:00:00Z"
        );
    }

    #[test]
    fn rejects_malformed() {
        for bad in [
            "",
            "14:12:04",
            "14:12:04,09-25-201",
            "25:00:00,01-01-2020",
            "1:2:3,1-1-2020",
            "14:12:04,13-01-2020",
        ] {
            assert_eq!(Timestamp::parse(bad), None, "{bad}");
        }
    }
}
