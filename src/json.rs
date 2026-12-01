//! Minimal JSON writer (keeps the binary small for router-class targets).

/// Escape and quote a string as a JSON string literal.
pub fn string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // C0 and C1 controls (the latter act as terminal escape
            // introducers) and the Unicode line separators.
            c if (c as u32) < 0x20
                || (0x7f..=0x9f).contains(&(c as u32))
                || c == '\u{2028}'
                || c == '\u{2029}' =>
            {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Builder for a JSON object; values are appended in call order.
#[derive(Default)]
pub struct Object {
    buf: String,
}

impl Object {
    pub fn new() -> Object {
        Object::default()
    }

    /// Insert an already-serialized JSON value.
    pub fn raw(mut self, key: &str, value: &str) -> Object {
        if !self.buf.is_empty() {
            self.buf.push(',');
        }
        self.buf.push_str(&string(key));
        self.buf.push(':');
        self.buf.push_str(value);
        self
    }

    pub fn str(self, key: &str, value: &str) -> Object {
        let v = string(value);
        self.raw(key, &v)
    }

    pub fn opt_str(self, key: &str, value: Option<&str>) -> Object {
        match value {
            Some(v) => self.str(key, v),
            None => self.raw(key, "null"),
        }
    }

    pub fn num(self, key: &str, value: i64) -> Object {
        self.raw(key, &value.to_string())
    }

    pub fn bool(self, key: &str, value: bool) -> Object {
        self.raw(key, if value { "true" } else { "false" })
    }

    pub fn finish(self) -> String {
        format!("{{{}}}", self.buf)
    }
}

/// Serialize an iterator of already-serialized values as a JSON array.
pub fn array<I: IntoIterator<Item = String>>(items: I) -> String {
    format!("[{}]", items.into_iter().collect::<Vec<_>>().join(","))
}

/// Extract a top-level string field from a single-line JSON object written
/// by this module. Only handles the simple escapes produced by [`string`].
pub fn get_str(line: &str, key: &str) -> Option<String> {
    let needle = format!("{}:\"", string(key));
    let start = line.find(&needle)? + needle.len();
    let mut out = String::new();
    let mut chars = line[start..].chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let code: String = chars.by_ref().take(4).collect();
                    out.push(char::from_u32(u32::from_str_radix(&code, 16).ok()?)?);
                }
                other => out.push(other),
            },
            c => out.push(c),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_reads_back() {
        let json = Object::new()
            .str("dir", "rx")
            .str("text", "a\"b\\c\n\u{1}")
            .num("n", -3)
            .bool("ok", true)
            .opt_str("none", None)
            .raw("list", &array(vec![string("x"), "1".to_string()]))
            .finish();
        assert_eq!(
            json,
            r#"{"dir":"rx","text":"a\"b\\c\n\u0001","n":-3,"ok":true,"none":null,"list":["x",1]}"#
        );
        assert_eq!(get_str(&json, "dir").as_deref(), Some("rx"));
        assert_eq!(get_str(&json, "text").as_deref(), Some("a\"b\\c\n\u{1}"));
        assert_eq!(get_str(&json, "missing"), None);
        assert_eq!(string("\u{9b}31m\u{2028}"), r#""\u009b31m\u2028""#);
    }
}
