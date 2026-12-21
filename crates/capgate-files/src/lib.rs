//! File primitives shared by the caller and gateway without linking either to the other.
use std::fs::{File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::path::Path;

pub const MAX_INPUT_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum InputError {
    Io(io::Error),
    Invalid(&'static str),
}

impl From<io::Error> for InputError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl std::fmt::Display for InputError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for InputError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Invalid(_) => None,
        }
    }
}

/// Read-only evidence may be multiply linked. Writable destinations and keys
/// require a single name. Never follow the final symlink or block opening a FIFO on Unix.
pub fn open_regular(path: &Path) -> Result<File, InputError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(InputError::Invalid(
            "input must be an ordinary non-symlink regular file",
        ));
    }
    Ok(file)
}

/// Check the descriptor or a no-follow pathname snapshot before publication.
pub fn check_single_link(meta: &Metadata, private: bool) -> Result<(), &'static str> {
    if !meta.is_file() {
        return Err("must be a regular non-symlink file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() != 1 {
            return Err("must not have multiple hard links");
        }
        if private && meta.mode() & 0o777 != 0o600 {
            return Err("must have exact mode 0600");
        }
    }
    #[cfg(not(unix))]
    let _ = private;
    Ok(())
}

/// Bound the read even if the file grows after the metadata check.
pub fn read_bounded(file: File, limit: u64) -> Result<Vec<u8>, InputError> {
    let too_large = InputError::Invalid("input exceeds size limit");
    if file.metadata()?.len() > limit {
        return Err(too_large);
    }
    let mut bytes = Vec::new();
    file.take(limit.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(too_large);
    }
    Ok(bytes)
}

/// Return `true` iff the calling process runs under an unprivileged effective UID (`euid != 0`).
pub fn is_unprivileged_euid() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid` has no preconditions and reads the calling process effective UID.
        unsafe { libc::geteuid() != 0 }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

/// Return `true` iff `path` exists as a direct character-device node without following symlinks.
pub fn is_char_device_no_follow(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        std::fs::symlink_metadata(path)
            .map(|m| m.file_type().is_char_device())
            .unwrap_or(false)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_input_accepts_exact_size_and_rejects_overflow_and_directories() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let contents = include_bytes!("../Cargo.toml");
        let len = contents.len() as u64;
        assert_eq!(
            read_bounded(open_regular(&path).unwrap(), len).unwrap(),
            contents
        );
        assert!(matches!(
            read_bounded(open_regular(&path).unwrap(), len - 1),
            Err(InputError::Invalid(_))
        ));
        assert!(open_regular(path.parent().unwrap()).is_err());
        assert!(!is_char_device_no_follow(&path));
        assert!(!is_char_device_no_follow(path.parent().unwrap()));
        #[cfg(unix)]
        {
            assert!(is_char_device_no_follow(Path::new("/dev/null")));
            let link = std::env::temp_dir().join(format!("cg-devnull-link-{}", std::process::id()));
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink("/dev/null", &link).unwrap();
            assert!(!is_char_device_no_follow(&link));
            let _ = std::fs::remove_file(&link);
        }
    }
}
