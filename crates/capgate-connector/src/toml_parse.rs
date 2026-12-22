//! Closed, zero-dependency, strict TOML subset parser for connector files (`Spec 0034 §3.1`).
//!
//! Rejects duplicate keys, duplicate table headers, trailing tokens, and malformed escapes
//! fail-closed without executing or guessing ambiguous syntax.

use crate::error::{ConnectorError, MAX_CONNECTOR_FILE_BYTES};
use std::collections::BTreeMap;

/// Parsed TOML value with explicit variant separation (no implicit coercions).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TomlValue {
    String(String),
    Integer(u64),
    Bool(bool),
    Array(Vec<TomlValue>),
    Table(BTreeMap<String, TomlValue>),
}

impl TomlValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Integer(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[TomlValue]> {
        match self {
            Self::Array(a) => Some(a),
            _ => None,
        }
    }

    pub fn as_table(&self) -> Option<&BTreeMap<String, TomlValue>> {
        match self {
            Self::Table(t) => Some(t),
            _ => None,
        }
    }
}

/// Parse UTF-8 connector TOML bytes into a root table, failing closed on duplicates or syntax errors.
pub fn parse_toml(raw: &[u8]) -> Result<BTreeMap<String, TomlValue>, ConnectorError> {
    if raw.len() > MAX_CONNECTOR_FILE_BYTES {
        return Err(ConnectorError::Schema(format!(
            "connector file exceeds {MAX_CONNECTOR_FILE_BYTES} bytes"
        )));
    }
    let text = std::str::from_utf8(raw).map_err(|_| ConnectorError::Parse {
        line: 1,
        message: "file must be valid UTF-8".into(),
    })?;
    let mut root: BTreeMap<String, TomlValue> = BTreeMap::new();
    let mut current_path: Vec<String> = Vec::new();
    let mut defined_headers: Vec<Vec<String>> = Vec::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            let path = parse_table_header(line, line_no)?;
            if defined_headers.contains(&path) {
                return Err(parse_err(line_no, "duplicate table header"));
            }
            defined_headers.push(path.clone());
            ensure_table_path(&mut root, &path, line_no)?;
            current_path = path;
        } else {
            let (key, val) = parse_key_value_line(line, line_no)?;
            let target = table_at_mut(&mut root, &current_path, line_no)?;
            if target.contains_key(&key) {
                return Err(parse_err(line_no, &format!("duplicate key '{key}'")));
            }
            target.insert(key, val);
        }
    }
    Ok(root)
}

fn parse_err(line: usize, msg: &str) -> ConnectorError {
    ConnectorError::Parse {
        line,
        message: msg.to_owned(),
    }
}

fn strip_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (i, &b) in bytes.iter().enumerate() {
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                in_single = false;
            }
        } else if b == b'"' {
            in_double = true;
        } else if b == b'\'' {
            in_single = true;
        } else if b == b'#' {
            return &line[..i];
        }
    }
    line
}

fn parse_table_header(line: &str, line_no: usize) -> Result<Vec<String>, ConnectorError> {
    if line.starts_with("[[") || !line.ends_with(']') {
        return Err(parse_err(line_no, "expected standard [table] header"));
    }
    let inner = &line[1..line.len() - 1];
    let mut cur = Cursor::new(inner, line_no);
    let mut parts = Vec::new();
    loop {
        cur.skip_ws();
        parts.push(cur.parse_key()?);
        cur.skip_ws();
        if cur.eof() {
            break;
        }
        cur.expect_byte(b'.')?;
    }
    if parts.is_empty() {
        return Err(parse_err(line_no, "empty table header"));
    }
    Ok(parts)
}

fn ensure_table_path(
    root: &mut BTreeMap<String, TomlValue>,
    path: &[String],
    line_no: usize,
) -> Result<(), ConnectorError> {
    let mut current = root;
    for seg in path {
        let entry = current
            .entry(seg.clone())
            .or_insert_with(|| TomlValue::Table(BTreeMap::new()));
        current = match entry {
            TomlValue::Table(map) => map,
            _ => return Err(parse_err(line_no, &format!("'{seg}' is not a table"))),
        };
    }
    Ok(())
}

fn table_at_mut<'a>(
    root: &'a mut BTreeMap<String, TomlValue>,
    path: &[String],
    line_no: usize,
) -> Result<&'a mut BTreeMap<String, TomlValue>, ConnectorError> {
    let mut current = root;
    for seg in path {
        current = match current.get_mut(seg) {
            Some(TomlValue::Table(map)) => map,
            _ => return Err(parse_err(line_no, &format!("missing table '{seg}'"))),
        };
    }
    Ok(current)
}

fn parse_key_value_line(line: &str, line_no: usize) -> Result<(String, TomlValue), ConnectorError> {
    let mut cur = Cursor::new(line, line_no);
    cur.skip_ws();
    let key = cur.parse_key()?;
    cur.skip_ws();
    cur.expect_byte(b'=')?;
    cur.skip_ws();
    let value = cur.parse_value()?;
    cur.skip_ws();
    if !cur.eof() {
        return Err(parse_err(line_no, "unexpected trailing characters"));
    }
    Ok((key, value))
}

struct Cursor<'a> {
    src: &'a str,
    pos: usize,
    line: usize,
}

impl<'a> Cursor<'a> {
    fn new(src: &'a str, line: usize) -> Self {
        Self { src, pos: 0, line }
    }

    fn eof(&self) -> bool {
        self.pos >= self.src.len()
    }

    fn peek(&self) -> Option<u8> {
        self.src.as_bytes().get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.pos += 1;
        }
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), ConnectorError> {
        match self.peek() {
            Some(b) if b == expected => {
                self.pos += 1;
                Ok(())
            }
            _ => Err(parse_err(
                self.line,
                &format!("expected '{}'", expected as char),
            )),
        }
    }

    fn parse_key(&mut self) -> Result<String, ConnectorError> {
        match self.peek() {
            Some(b'"') => self.parse_basic_string(),
            Some(b'\'') => self.parse_literal_string(),
            Some(_) => self.parse_bare_key(),
            None => Err(parse_err(self.line, "expected key")),
        }
    }

    fn parse_bare_key(&mut self) -> Result<String, ConnectorError> {
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b.is_ascii_alphanumeric() || b == b'_' || b == b'-' {
                self.pos += 1;
            } else {
                break;
            }
        }
        if self.pos == start {
            return Err(parse_err(self.line, "invalid bare key"));
        }
        Ok(self.src[start..self.pos].to_owned())
    }

    fn parse_value(&mut self) -> Result<TomlValue, ConnectorError> {
        match self.peek() {
            Some(b'"') => Ok(TomlValue::String(self.parse_basic_string()?)),
            Some(b'\'') => Ok(TomlValue::String(self.parse_literal_string()?)),
            Some(b'[') => self.parse_array(),
            Some(b'{') => self.parse_inline_table(),
            Some(b'0'..=b'9') => self.parse_integer(),
            Some(b't' | b'f') => self.parse_bool(),
            _ => Err(parse_err(self.line, "unexpected value token")),
        }
    }

    fn parse_basic_string(&mut self) -> Result<String, ConnectorError> {
        self.expect_byte(b'"')?;
        let mut out = String::new();
        while let Some(ch) = self.src[self.pos..].chars().next() {
            self.pos += ch.len_utf8();
            if ch == '"' {
                return Ok(out);
            }
            if ch == '\\' {
                let esc = self.src[self.pos..]
                    .chars()
                    .next()
                    .ok_or_else(|| parse_err(self.line, "unterminated escape"))?;
                self.pos += esc.len_utf8();
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    _ => return Err(parse_err(self.line, "unsupported string escape")),
                }
            } else {
                out.push(ch);
            }
        }
        Err(parse_err(self.line, "unterminated basic string"))
    }

    fn parse_literal_string(&mut self) -> Result<String, ConnectorError> {
        self.expect_byte(b'\'')?;
        let start = self.pos;
        while let Some(b) = self.peek() {
            if b == b'\'' {
                let s = self.src[start..self.pos].to_owned();
                self.pos += 1;
                return Ok(s);
            }
            self.pos += 1;
        }
        Err(parse_err(self.line, "unterminated literal string"))
    }

    fn parse_integer(&mut self) -> Result<TomlValue, ConnectorError> {
        let start = self.pos;
        while matches!(self.peek(), Some(b'0'..=b'9' | b'_')) {
            self.pos += 1;
        }
        let raw = &self.src[start..self.pos];
        if raw.starts_with('_') || raw.ends_with('_') || raw.contains("__") {
            return Err(parse_err(self.line, "malformed integer"));
        }
        let cleaned = raw.replace('_', "");
        let n = cleaned
            .parse::<u64>()
            .map_err(|_| parse_err(self.line, "integer out of u64 range"))?;
        Ok(TomlValue::Integer(n))
    }

    fn parse_bool(&mut self) -> Result<TomlValue, ConnectorError> {
        if self.src[self.pos..].starts_with("true") {
            self.pos += 4;
            return Ok(TomlValue::Bool(true));
        }
        if self.src[self.pos..].starts_with("false") {
            self.pos += 5;
            return Ok(TomlValue::Bool(false));
        }
        Err(parse_err(self.line, "invalid boolean literal"))
    }

    fn parse_array(&mut self) -> Result<TomlValue, ConnectorError> {
        self.expect_byte(b'[')?;
        let mut items = Vec::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(TomlValue::Array(items));
            }
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(TomlValue::Array(items));
                }
                _ => return Err(parse_err(self.line, "expected ',' or ']' in array")),
            }
        }
    }

    fn parse_inline_table(&mut self) -> Result<TomlValue, ConnectorError> {
        self.expect_byte(b'{')?;
        let mut map = BTreeMap::new();
        loop {
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(TomlValue::Table(map));
            }
            let key = self.parse_key()?;
            self.skip_ws();
            self.expect_byte(b'=')?;
            self.skip_ws();
            let val = self.parse_value()?;
            if map.contains_key(&key) {
                return Err(parse_err(
                    self.line,
                    &format!("duplicate key '{key}' in inline table"),
                ));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(TomlValue::Table(map));
                }
                _ => return Err(parse_err(self.line, "expected ',' or '}' in inline table")),
            }
        }
    }
}
