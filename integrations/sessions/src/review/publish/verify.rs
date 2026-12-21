//! Check the operator-visible transcript against the frozen manifest and raw
//! objects. Keep decoding independent from every display formatter.
use super::{Error, Object, Result, Review, TestRun, to_hex};
use sha2::{Digest, Sha512};

fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(Error::Changed)
}

fn hex(input: Option<u8>) -> Result<u8> {
    match input {
        Some(b @ b'0'..=b'9') => Ok(b - b'0'),
        Some(b @ b'a'..=b'f') => Ok(b - b'a' + 10),
        _ => Err(Error::Changed),
    }
}

/// Reject alternate spellings (including raw controls) as well as missing bytes.
/// Decode directly against the frozen file so previews need no second content buffer.
fn content(display: &str, expected: &[u8]) -> Result<()> {
    let mut input = display.bytes();
    for &want in expected {
        let byte = match input.next() {
            Some(b'\\') => match input.next() {
                Some(b't') => b'\t',
                Some(b'r') => b'\r',
                Some(b'n') => b'\n',
                Some(c @ (b'\\' | b'"' | b'\'')) => c,
                Some(b'x') => {
                    let value = hex(input.next())? * 16 + hex(input.next())?;
                    require(!matches!(value, b'\t' | b'\r' | b'\n' | 32..=126))?;
                    value
                }
                _ => return Err(Error::Changed),
            },
            Some(b'"' | b'\'') => return Err(Error::Changed),
            Some(c @ 32..=126) => c,
            _ => return Err(Error::Changed),
        };
        require(byte == want)?;
    }
    require(input.next().is_none())
}

fn object<'a>(
    lines: &mut impl Iterator<Item = &'a str>,
    prefix: &str,
    identity: &str,
    frozen: Option<&Object>,
) -> Result<()> {
    let displayed = lines.next().and_then(|s| s.strip_prefix(prefix));
    require(displayed == Some(identity))?;
    let Some(obj) = frozen else {
        return require(identity == "-");
    };
    let mut fields = identity.split(' ');
    let kind = if obj.directory { "directory" } else { "file" };
    require(fields.next() == Some(kind))?;
    require(fields.next() == Some(&format!("{:04o}", obj.mode)))?;
    require(fields.next() == Some(&obj.data.len().to_string()))?;
    require(fields.next() == Some(&to_hex(&Sha512::digest(&obj.data))))?;
    require(fields.next().is_none())?;
    if !obj.directory {
        let escaped = lines
            .next()
            .and_then(|s| s.strip_prefix("    "))
            .ok_or(Error::Changed)?;
        content(escaped, &obj.data)?;
    }
    Ok(())
}

fn test_result(line: &str, run: &TestRun) -> Result<()> {
    let mut fields = line.split(' ');
    require(fields.next().and_then(|t| t.strip_prefix("operator_test=")) == Some(&run.run))?;
    require(fields.next().and_then(|t| t.strip_prefix("plan=")) == Some(&run.plan))?;
    match run.exit_code {
        None => require(fields.next() == Some("unconfirmed"))?,
        Some(code) => {
            require(fields.next() == Some(if code == 0 { "passed" } else { "failed" }))?;
            require(
                fields.next().and_then(|t| t.strip_prefix("exit=")) == Some(&code.to_string()),
            )?;
        }
    }
    require(fields.next().is_none())
}

impl Review {
    /// Parse each displayed change exactly once, in manifest order.
    pub fn check_rendered(&self, rendered: &str) -> Result<()> {
        require(to_hex(&Sha512::digest(self.manifest.as_bytes())) == self.id)?;
        let mut manifest = self
            .manifest
            .strip_suffix('\n')
            .ok_or(Error::Changed)?
            .split('\n');
        let mut lines = rendered
            .strip_suffix('\n')
            .ok_or(Error::Changed)?
            .split('\n');
        require(lines.next() == manifest.next())?;
        for change in &self.changes {
            let row = manifest.next().ok_or(Error::Changed)?;
            let heading = lines.next().ok_or(Error::Changed)?;
            let identities = row.strip_prefix(heading).ok_or(Error::Changed)?;
            let operation = match (&change.old, &change.new) {
                (None, Some(_)) => "A",
                (Some(_), None) => "D",
                (Some(_), Some(_)) => "M",
                (None, None) => return Err(Error::Changed),
            };
            require(heading.split_once(' ') == Some((operation, change.name.as_str())))?;
            let (old, new) = identities
                .strip_prefix(' ')
                .and_then(|s| s.split_once(" | "))
                .ok_or(Error::Changed)?;
            object(&mut lines, "  before ", old, change.old.as_ref())?;
            object(&mut lines, "  after ", new, change.new.as_ref())?;
        }
        require(manifest.next().is_none())?;
        for run in &self.reports {
            test_result(lines.next().ok_or(Error::Changed)?, run)?;
        }
        let mut footer = lines.next().ok_or(Error::Changed)?.split(' ');
        require(footer.next().and_then(|t| t.strip_prefix("review=")) == Some(&self.id))?;
        require(
            footer.next().and_then(|t| t.strip_prefix("changed="))
                == Some(&self.changes.len().to_string()),
        )?;
        require(footer.next() == Some("agent_reports=unverified"))?;
        require(footer.next().is_none() && lines.next().is_none())
    }
}
