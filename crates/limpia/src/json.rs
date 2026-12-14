//! Order-preserving JSON value, parser and Python-compatible serializer.
//!
//! The parser and writer live here in pure std so that document metadata keeps
//! its original key order through a read/process/write cycle. Serialization
//! mirrors Python's `json.dumps(..., ensure_ascii=False)`.

/// A JSON value. Object entries preserve insertion order; duplicate keys from
/// parsing update the first occurrence in place, matching Python `dict`.
#[derive(Clone, Debug, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    /// Return the string payload if this is a JSON string.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Return the boolean payload if this is a JSON boolean.
    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    /// Return the integer payload if this is a JSON integer.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            JsonValue::Int(i) => Some(*i),
            _ => None,
        }
    }

    /// Return any numeric value as `f64`.
    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Int(i) => Some(*i as f64),
            JsonValue::Float(f) => Some(*f),
            _ => None,
        }
    }

    /// Return the elements if this is a JSON array.
    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Return the entries if this is a JSON object.
    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Return the ordered entries if this is a JSON object.
    pub fn as_object_mut(&mut self) -> Option<&mut Vec<(String, JsonValue)>> {
        match self {
            JsonValue::Object(o) => Some(o),
            _ => None,
        }
    }

    /// Look up a key on a JSON object, returning `None` for non-objects or a
    /// missing key.
    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(o) => o.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Set a key on a JSON object, replacing an existing value in place or
    /// appending a new entry. Returns `false` if `self` is not an object.
    pub fn set(&mut self, key: &str, value: JsonValue) -> bool {
        match self {
            JsonValue::Object(o) => {
                if let Some(slot) = o.iter_mut().find(|(k, _)| k == key) {
                    slot.1 = value;
                } else {
                    o.push((key.to_string(), value));
                }
                true
            }
            _ => false,
        }
    }

    /// True if this is JSON null.
    pub fn is_null(&self) -> bool {
        matches!(self, JsonValue::Null)
    }

    /// Name of the JSON type, useful in error messages.
    pub fn type_name(&self) -> &'static str {
        match self {
            JsonValue::Null => "null",
            JsonValue::Bool(_) => "bool",
            JsonValue::Int(_) => "int",
            JsonValue::Float(_) => "float",
            JsonValue::Str(_) => "string",
            JsonValue::Array(_) => "array",
            JsonValue::Object(_) => "object",
        }
    }

    /// Construct an object from ordered entries.
    pub fn object(entries: Vec<(String, JsonValue)>) -> JsonValue {
        JsonValue::Object(entries)
    }
}

impl From<bool> for JsonValue {
    fn from(v: bool) -> Self {
        JsonValue::Bool(v)
    }
}
impl From<i64> for JsonValue {
    fn from(v: i64) -> Self {
        JsonValue::Int(v)
    }
}
impl From<i32> for JsonValue {
    fn from(v: i32) -> Self {
        JsonValue::Int(v as i64)
    }
}
impl From<usize> for JsonValue {
    fn from(v: usize) -> Self {
        JsonValue::Int(v as i64)
    }
}
impl From<f64> for JsonValue {
    fn from(v: f64) -> Self {
        JsonValue::Float(v)
    }
}
impl From<String> for JsonValue {
    fn from(v: String) -> Self {
        JsonValue::Str(v)
    }
}
impl From<&str> for JsonValue {
    fn from(v: &str) -> Self {
        JsonValue::Str(v.to_string())
    }
}
impl From<Vec<JsonValue>> for JsonValue {
    fn from(v: Vec<JsonValue>) -> Self {
        JsonValue::Array(v)
    }
}
impl From<Vec<(String, JsonValue)>> for JsonValue {
    fn from(v: Vec<(String, JsonValue)>) -> Self {
        JsonValue::Object(v)
    }
}

/// Parse a JSON document from `text`.
///
/// Integers without a fraction or exponent are parsed as `JsonValue::Int`;
/// values outside `i64` fall back to `Float`. Object key order is preserved,
/// with duplicate keys updating the first position in place.
pub fn parse_json(text: &str) -> Result<JsonValue, String> {
    let mut parser = Parser {
        input: text,
        pos: 0,
    };
    parser.skip_ws();
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.input.len() {
        return Err(parser.error("trailing characters after value"));
    }
    Ok(value)
}

struct Parser<'a> {
    input: &'a str,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn error(&self, msg: &str) -> String {
        format!("{msg} at byte {}", self.pos)
    }

    fn peek(&self) -> Option<u8> {
        self.input.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, String> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| self.error("unexpected end of input"))?;
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::Str),
            b't' => self.expect_keyword("true", JsonValue::Bool(true)),
            b'f' => self.expect_keyword("false", JsonValue::Bool(false)),
            b'n' => self.expect_keyword("null", JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => {
                let ch = self.input[self.pos..].chars().next().unwrap();
                Err(self.error(&format!("unexpected character {ch:?}")))
            }
        }
    }

    fn expect_keyword(&mut self, word: &str, value: JsonValue) -> Result<JsonValue, String> {
        if self.input[self.pos..].starts_with(word) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.error("invalid literal"))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '{'
        let mut entries: Vec<(String, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.error("expected a string key"));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.error("expected ':'"));
            }
            self.pos += 1;
            let value = self.parse_value()?;
            if let Some(slot) = entries.iter_mut().find(|(k, _)| *k == key) {
                slot.1 = value;
            } else {
                entries.push((key, value));
            }
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => return Err(self.error("expected ',' or '}'")),
            }
        }
    }

    fn parse_array(&mut self) -> Result<JsonValue, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(self.error("expected ',' or ']'")),
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.pos += 1; // opening quote
        let bytes = self.input.as_bytes();
        let len = bytes.len();
        let mut out = String::new();
        loop {
            let start = self.pos;
            while self.pos < len {
                let b = bytes[self.pos];
                if b == b'"' || b == b'\\' || b < 0x20 {
                    break;
                }
                self.pos += 1;
            }
            out.push_str(&self.input[start..self.pos]);
            let b = self
                .peek()
                .ok_or_else(|| self.error("unterminated string"))?;
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    self.parse_escape(&mut out)?;
                }
                _ => {
                    return Err(self.error("unescaped control character in string"));
                }
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u16, String> {
        let bytes = self.input.as_bytes();
        if self.pos + 4 > bytes.len() {
            return Err(self.error("incomplete \\u escape"));
        }
        let mut value: u16 = 0;
        for i in 0..4 {
            let b = bytes[self.pos + i];
            let digit = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                b'A'..=b'F' => b - b'A' + 10,
                _ => return Err(self.error("invalid \\u escape")),
            };
            value = (value << 4) | digit as u16;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_escape(&mut self, out: &mut String) -> Result<(), String> {
        let b = self.peek().ok_or_else(|| self.error("incomplete escape"))?;
        self.pos += 1;
        match b {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{08}'),
            b'f' => out.push('\u{0c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.parse_hex4()?;
                let code_point: u32 = if (0xD800..=0xDBFF).contains(&first) {
                    if self.input.as_bytes().get(self.pos..self.pos + 2) != Some(b"\\u") {
                        return Err(self.error("high surrogate without a low surrogate"));
                    }
                    self.pos += 2;
                    let second = self.parse_hex4()?;
                    if !(0xDC00..=0xDFFF).contains(&second) {
                        return Err(self.error("invalid low surrogate"));
                    }
                    0x10000 + (((first as u32) - 0xD800) << 10) + ((second as u32) - 0xDC00)
                } else if (0xDC00..=0xDFFF).contains(&first) {
                    return Err(self.error("unexpected low surrogate"));
                } else {
                    first as u32
                };
                let ch = char::from_u32(code_point)
                    .ok_or_else(|| self.error("invalid unicode code point"))?;
                out.push(ch);
            }
            _ => return Err(self.error("invalid escape sequence")),
        }
        Ok(())
    }

    fn parse_number(&mut self) -> Result<JsonValue, String> {
        let bytes = self.input.as_bytes();
        let start = self.pos;
        let len = bytes.len();
        let mut is_float = false;

        if self.pos < len && bytes[self.pos] == b'-' {
            self.pos += 1;
        }
        if self.pos >= len {
            return Err(self.error("incomplete number"));
        }
        match bytes[self.pos] {
            b'0' => {
                self.pos += 1;
                if self.pos < len && bytes[self.pos].is_ascii_digit() {
                    return Err(self.error("leading zeros are not allowed"));
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while self.pos < len && bytes[self.pos].is_ascii_digit() {
                    self.pos += 1;
                }
            }
            _ => return Err(self.error("invalid number")),
        }
        if self.pos < len && bytes[self.pos] == b'.' {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < len && bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(self.error("expected digits after decimal point"));
            }
        }
        if self.pos < len && matches!(bytes[self.pos], b'e' | b'E') {
            is_float = true;
            self.pos += 1;
            if self.pos < len && matches!(bytes[self.pos], b'+' | b'-') {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < len && bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(self.error("expected digits in exponent"));
            }
        }

        let raw = &self.input[start..self.pos];
        if !is_float {
            if let Ok(i) = raw.parse::<i64>() {
                return Ok(JsonValue::Int(i));
            }
        }
        let f = raw
            .parse::<f64>()
            .map_err(|_| self.error("invalid number"))?;
        Ok(JsonValue::Float(f))
    }
}

fn write_json_string(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    let bytes = s.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let escape: Option<&str> = match b {
            b'"' => Some("\\\""),
            b'\\' => Some("\\\\"),
            0x08 => Some("\\b"),
            0x0c => Some("\\f"),
            b'\n' => Some("\\n"),
            b'\r' => Some("\\r"),
            b'\t' => Some("\\t"),
            0x00..=0x1f => {
                out.push_str(&s[start..i]);
                out.push_str("\\u00");
                out.push(HEX[(b >> 4) as usize] as char);
                out.push(HEX[(b & 0xf) as usize] as char);
                i += 1;
                start = i;
                continue;
            }
            _ => {
                i += 1;
                continue;
            }
        };
        out.push_str(&s[start..i]);
        if let Some(esc) = escape {
            out.push_str(esc);
        }
        i += 1;
        start = i;
    }
    out.push_str(&s[start..]);
    out.push('"');
}

/// Format an `f64` the way Python's `json` encoder does (`float.__repr__`).
///
/// Rust's `Debug` formatting already emits a shortest round-tripping decimal
/// with `.0` for integral values; exponents are normalized to Python's
/// `e+NN` / `e-NN` form. Non-finite values are emitted as `NaN`, `Infinity`
/// and `-Infinity`, matching Python's default `allow_nan=True`.
pub fn format_json_float(value: f64) -> String {
    if value.is_nan() {
        return "NaN".to_string();
    }
    if value.is_infinite() {
        return if value.is_sign_positive() {
            "Infinity".to_string()
        } else {
            "-Infinity".to_string()
        };
    }
    let s = format!("{value:?}");
    if let Some(idx) = s.find(['e', 'E']) {
        let (mantissa, exp_part) = s.split_at(idx);
        let exp: i32 = exp_part[1..].parse().unwrap_or(0);
        let sign = if exp < 0 { '-' } else { '+' };
        format!("{mantissa}e{sign}{:02}", exp.abs())
    } else {
        s
    }
}

fn write_compact(value: &JsonValue, out: &mut String) {
    match value {
        JsonValue::Null => out.push_str("null"),
        JsonValue::Bool(true) => out.push_str("true"),
        JsonValue::Bool(false) => out.push_str("false"),
        JsonValue::Int(i) => out.push_str(&i.to_string()),
        JsonValue::Float(f) => out.push_str(&format_json_float(*f)),
        JsonValue::Str(s) => write_json_string(s, out),
        JsonValue::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_compact(item, out);
            }
            out.push(']');
        }
        JsonValue::Object(entries) => {
            out.push('{');
            for (i, (key, val)) in entries.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                write_json_string(key, out);
                out.push_str(": ");
                write_compact(val, out);
            }
            out.push('}');
        }
    }
}

/// Serialize with Python `json.dumps` default separators `", "` and `": "`,
/// `ensure_ascii=False`, and insertion order preserved.
pub fn to_json_string(value: &JsonValue) -> String {
    let mut out = String::new();
    write_compact(value, &mut out);
    out
}

fn write_pretty(value: &JsonValue, depth: usize, out: &mut String) {
    match value {
        JsonValue::Null
        | JsonValue::Bool(_)
        | JsonValue::Int(_)
        | JsonValue::Float(_)
        | JsonValue::Str(_) => write_compact(value, out),
        JsonValue::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push_str("[\n");
            let child_indent = "  ".repeat(depth + 1);
            for (i, item) in items.iter().enumerate() {
                out.push_str(&child_indent);
                write_pretty(item, depth + 1, out);
                if i + 1 < items.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(depth));
            out.push(']');
        }
        JsonValue::Object(entries) => {
            if entries.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut sorted: Vec<&(String, JsonValue)> = entries.iter().collect();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            out.push_str("{\n");
            let child_indent = "  ".repeat(depth + 1);
            for (i, (key, val)) in sorted.iter().enumerate() {
                out.push_str(&child_indent);
                write_json_string(key, out);
                out.push_str(": ");
                write_pretty(val, depth + 1, out);
                if i + 1 < sorted.len() {
                    out.push(',');
                }
                out.push('\n');
            }
            out.push_str(&"  ".repeat(depth));
            out.push('}');
        }
    }
}

/// Serialize like Python `json.dumps(obj, indent=2, sort_keys=True,
/// ensure_ascii=False)`.
///
/// Empty objects and arrays are written inline as `{}` and `[]`. Object keys
/// are sorted by Unicode code point (Rust string ordering). No trailing
/// newline is appended; callers that write files should add one if desired.
pub fn to_json_pretty_sorted(value: &JsonValue) -> String {
    let mut out = String::new();
    write_pretty(value, 0, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_scalars_and_preserves_object_order() {
        let text = r#"{"z": 1, "a": [true, false, null, -2.5e2, "ñ"], "z": 3}"#;
        let value = parse_json(text).unwrap();
        let obj = value.as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert_eq!(obj[0].0, "z");
        assert_eq!(obj[0].1, JsonValue::Int(3));
        assert_eq!(obj[1].0, "a");
        assert_eq!(
            obj[1].1.as_array().unwrap(),
            &[
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Null,
                JsonValue::Float(-250.0),
                JsonValue::Str("ñ".to_string()),
            ]
        );
    }

    #[test]
    fn parses_escapes_and_surrogate_pairs() {
        let value = parse_json(r#""hola\n\u00f1 \ud83d\ude00 \u0041""#).unwrap();
        assert_eq!(value, JsonValue::Str("hola\nñ 😀 A".to_string()));
        assert!(parse_json(r#""\ud83d""#).is_err());
        assert!(parse_json("01").is_err());
        assert!(parse_json("[1,]").is_err());
        assert!(parse_json("{\"a\":1} extra").is_err());
    }

    #[test]
    fn compact_matches_python_dumps_default_separators() {
        let value = JsonValue::Object(vec![
            ("a".into(), JsonValue::Int(1)),
            ("b".into(), JsonValue::Str("ñ\n\"\\\t".into())),
        ]);
        assert_eq!(
            to_json_string(&value),
            "{\"a\": 1, \"b\": \"ñ\\n\\\"\\\\\\t\"}"
        );
        let control = JsonValue::Str("\u{00}\u{01}\u{1f}\u{7f}\u{2028}".into());
        assert_eq!(
            to_json_string(&control),
            "\"\\u0000\\u0001\\u001f\u{7f}\u{2028}\""
        );
    }

    #[test]
    fn pretty_sorted_matches_python() {
        let value = parse_json(r#"{"a":[1,2,{}],"b":{"z":1,"a":2},"c":[]}"#).unwrap();
        let expected = "{\n  \"a\": [\n    1,\n    2,\n    {}\n  ],\n  \"b\": {\n    \"a\": 2,\n    \"z\": 1\n  },\n  \"c\": []\n}";
        assert_eq!(to_json_pretty_sorted(&value), expected);
    }

    #[test]
    fn roundtrip_preserves_unicode_and_order() {
        let original = JsonValue::Object(vec![
            ("id".into(), JsonValue::Str("ñandú-1".into())),
            (
                "text".into(),
                JsonValue::Str("¿Cómo está?\r\n¡Bien!".into()),
            ),
            (
                "meta".into(),
                JsonValue::Array(vec![JsonValue::Float(1.5), JsonValue::Null]),
            ),
        ]);
        let roundtrip = parse_json(&to_json_string(&original)).unwrap();
        assert_eq!(roundtrip, original);
    }

    #[test]
    fn float_formatting_matches_common_python_cases() {
        assert_eq!(format_json_float(1.0), "1.0");
        assert_eq!(format_json_float(0.5), "0.5");
        assert_eq!(format_json_float(-0.0), "-0.0");
        assert_eq!(format_json_float(1e20), "1e+20");
        assert_eq!(format_json_float(1e-7), "1e-07");
        assert_eq!(format_json_float(f64::NAN), "NaN");
        assert_eq!(format_json_float(f64::INFINITY), "Infinity");
    }
}
