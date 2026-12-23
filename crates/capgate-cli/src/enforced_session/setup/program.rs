//! Program directories a session can see, and where its command really is (`Spec 0031 §3.5`).

use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// System directories every enforced session sees, read-only.
pub(crate) const SYSTEM_DIRS: [&str; 7] = [
    "/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32",
];

#[cfg(target_os = "macos")]
const MACOS_SYSTEM_DIRS: [&str; 5] = [
    "/System",
    "/Library",
    "/usr/local",
    "/Applications/Xcode.app",
    "/Applications/Xcode-beta.app",
];

fn is_system_dir(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        SYSTEM_DIRS.iter().any(|dir| path.starts_with(dir))
            || MACOS_SYSTEM_DIRS.iter().any(|dir| path.starts_with(dir))
    }
    #[cfg(not(target_os = "macos"))]
    {
        SYSTEM_DIRS.iter().any(|dir| path.starts_with(dir))
    }
}

/// Places the session fills itself. A program directory there would be hidden or would replace
/// part of the session.
pub(crate) const SESSION_DIRS: &[&str] = &[
    "/workspace",
    "/scratch",
    "/tmp",
    "/run",
    "/dev",
    "/proc",
    "/sys",
    "/etc",
];

/// Directories that `--program` must not expose.
pub(crate) struct ProtectedDirs {
    /// Neither these nor any directory above them. Directories inside are allowed.
    pub homes: Vec<PathBuf>,
    /// Neither these, nor anything above or inside them.
    pub private: Vec<PathBuf>,
    /// Places the session fills itself, normally [`SESSION_DIRS`].
    pub session: &'static [&'static str],
}

/// One existing directory, by its real path, that a session may read and run programs from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProgramDir {
    path: PathBuf,
    /// Device and inode, to notice a directory that is swapped after this check.
    id: (u64, u64),
}

#[derive(Debug)]
pub(crate) enum ProgramDirError {
    NotAbsolute,
    Unreadable(io::Error),
    NotADirectory,
    Home,
    Private(PathBuf),
    SessionOwned(&'static str),
    WrongOwner,
    WritableByOthers,
    ParentWritableByOthers(PathBuf),
}

impl fmt::Display for ProgramDirError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotAbsolute => f.write_str("the path must start with /"),
            Self::Unreadable(err) => write!(f, "{err}"),
            Self::NotADirectory => f.write_str("it is not a directory"),
            Self::Home => f.write_str("it contains your whole home directory"),
            Self::Private(dir) => write!(
                f,
                "it overlaps '{}', which holds your project or Capgate's own files",
                dir.display()
            ),
            Self::SessionOwned(dir) => write!(f, "the session uses {dir} for itself"),
            Self::WrongOwner => f.write_str("it must belong to you or to root"),
            Self::WritableByOthers => f.write_str("other accounts can change it"),
            Self::ParentWritableByOthers(dir) => write!(
                f,
                "other accounts can replace it, because they can change '{}'",
                dir.display()
            ),
        }
    }
}

impl std::error::Error for ProgramDirError {}

impl ProgramDir {
    pub fn verify(raw: &Path, protected: &ProtectedDirs) -> Result<Self, ProgramDirError> {
        if !raw.is_absolute() {
            return Err(ProgramDirError::NotAbsolute);
        }
        let real = raw.canonicalize().map_err(ProgramDirError::Unreadable)?;
        let meta = real.metadata().map_err(ProgramDirError::Unreadable)?;
        if !meta.is_dir() {
            return Err(ProgramDirError::NotADirectory);
        }
        if protected
            .homes
            .iter()
            .any(|home| real_path(home).starts_with(&real))
        {
            return Err(ProgramDirError::Home);
        }
        for dir in protected.private.iter().map(|dir| real_path(dir)) {
            if dir.starts_with(&real) || real.starts_with(&dir) {
                return Err(ProgramDirError::Private(dir));
            }
        }
        if let Some(dir) = protected
            .session
            .iter()
            .find(|dir| real.starts_with(dir) || Path::new(dir).starts_with(&real))
        {
            return Err(ProgramDirError::SessionOwned(dir));
        }
        let root = Path::new("/")
            .metadata()
            .map_err(ProgramDirError::Unreadable)?;
        let trusted = |uid| uid == 0 || uid == root.uid() || uid == capgate_files::effective_uid();
        if !trusted(meta.uid()) {
            return Err(ProgramDirError::WrongOwner);
        }
        if others_can_write(meta.mode(), meta.uid(), meta.gid()) {
            return Err(ProgramDirError::WritableByOthers);
        }
        for parent in real.ancestors().skip(1) {
            let meta = parent.metadata().map_err(ProgramDirError::Unreadable)?;
            // In a sticky directory such as /tmp, only the owner of an entry can replace it.
            let sticky = meta.mode() & 0o1000 != 0;
            let open = others_can_write(meta.mode(), meta.uid(), meta.gid()) && !sticky;
            if open || !trusted(meta.uid()) {
                return Err(ProgramDirError::ParentWritableByOthers(parent.to_owned()));
            }
        }
        let id = (meta.dev(), meta.ino());
        Ok(Self { path: real, id })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    #[cfg(any(target_os = "linux", test))]
    pub fn is_same_dir(&self, meta: &std::fs::Metadata) -> bool {
        self.id == (meta.dev(), meta.ino())
    }
}

/// Many systems give each account a group of its own with the same number, and let that group
/// write by default. Only the account itself is in it.
fn others_can_write(mode: u32, uid: u32, gid: u32) -> bool {
    mode & 0o002 != 0 || (mode & 0o020 != 0 && uid != gid)
}

fn real_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

/// `/opt/<name>` directories that the command or its search path use. Sessions see these too.
pub(crate) fn opt_dirs(command: Option<&str>, search_path: &str) -> BTreeSet<String> {
    command
        .into_iter()
        .chain(search_path.split(':'))
        .filter_map(|raw| raw.strip_prefix("/opt/")?.split('/').next())
        .filter(|name| !matches!(*name, "" | "." | ".."))
        .map(|name| format!("/opt/{name}"))
        .collect()
}

#[derive(Debug)]
pub(crate) enum CommandError {
    NotFound,
    /// The program's real directory, which the session cannot see.
    Hidden(PathBuf),
}

/// Find the program that `command` names and return the name to start it by inside a session that
/// sees `programs`. A link from a hidden directory is replaced by the file it leads to.
pub(crate) fn resolve_command(
    command: &str,
    search_path: &str,
    programs: &[ProgramDir],
) -> Result<String, CommandError> {
    let found = if command.starts_with('/') {
        PathBuf::from(command)
    } else if command.contains('/') {
        // Relative to the workspace, which only the session can resolve.
        return Ok(command.to_owned());
    } else {
        search_path
            .split(':')
            .filter(|dir| dir.starts_with('/'))
            .map(|dir| Path::new(dir).join(command))
            .find(|candidate| is_program(candidate))
            .ok_or(CommandError::NotFound)?
    };
    let real = found.canonicalize().map_err(|_| CommandError::NotFound)?;
    let opt = opt_dirs(Some(command), search_path);
    let visible = |path: &Path| {
        is_system_dir(path)
            || opt.iter().any(|dir| path.starts_with(dir))
            || programs.iter().any(|dir| path.starts_with(dir.path()))
    };
    if !visible(&real) {
        let dir = real.parent().unwrap_or(Path::new("/"));
        return Err(CommandError::Hidden(dir.to_path_buf()));
    }
    if visible(&found) {
        return Ok(command.to_owned());
    }
    match real.into_os_string().into_string() {
        Ok(path) => Ok(path),
        Err(_) => Err(CommandError::NotFound),
    }
}

fn is_program(path: &Path) -> bool {
    path.metadata()
        .is_ok_and(|meta| meta.is_file() && meta.mode() & 0o111 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enforced_session::tests::TempHarnessDir;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A stand-in home. It may be under `/tmp`, so only `/dev` counts as the session's here.
    struct Home {
        _dir: TempHarnessDir,
        root: PathBuf,
        protected: ProtectedDirs,
    }

    impl Home {
        fn new(tag: &str) -> Self {
            let dir = TempHarnessDir::new(tag);
            let root = dir.path().canonicalize().unwrap();
            for sub in ["tool/bin", "links", "project/src", ".capgate/projects"] {
                fs::create_dir_all(root.join(sub)).unwrap();
            }
            for sub in ["tool", "tool/bin", "links", "project"] {
                chmod(&root.join(sub), 0o755);
            }
            fs::write(root.join("tool/bin/agent"), "#!/bin/sh\n").unwrap();
            chmod(&root.join("tool/bin/agent"), 0o755);
            symlink(root.join("tool/bin/agent"), root.join("links/agent")).unwrap();
            symlink("/bin/sh", root.join("links/shell")).unwrap();
            let protected = ProtectedDirs {
                homes: vec![root.clone()],
                private: vec![root.join("project"), root.join(".capgate")],
                session: &["/dev"],
            };
            Self {
                _dir: dir,
                root,
                protected,
            }
        }

        fn verify(&self, sub: &str) -> Result<ProgramDir, ProgramDirError> {
            ProgramDir::verify(&self.root.join(sub), &self.protected)
        }
    }

    #[test]
    fn a_program_directory_must_be_safe_to_show() {
        let home = Home::new("prog-dir");
        assert_eq!(home.verify("tool").unwrap().path(), home.root.join("tool"));
        for (sub, what) in [("", "home"), ("..", "above home")] {
            let got = home.verify(sub);
            assert!(matches!(got, Err(ProgramDirError::Home)), "{what}: {got:?}");
        }
        let root = ProgramDir::verify(Path::new("/"), &home.protected);
        assert!(matches!(root, Err(ProgramDirError::Home)));
        for sub in ["project", "project/src", ".capgate", ".capgate/projects"] {
            let got = home.verify(sub);
            assert!(
                matches!(got, Err(ProgramDirError::Private(_))),
                "{sub}: {got:?}"
            );
        }
        let relative = ProgramDir::verify(Path::new("tool"), &home.protected);
        assert!(matches!(relative, Err(ProgramDirError::NotAbsolute)));
        assert!(matches!(
            home.verify("missing"),
            Err(ProgramDirError::Unreadable(_))
        ));
        assert!(matches!(
            home.verify("tool/bin/agent"),
            Err(ProgramDirError::NotADirectory)
        ));
        let device = ProgramDir::verify(Path::new("/dev"), &home.protected);
        assert!(matches!(device, Err(ProgramDirError::SessionOwned("/dev"))));
        let session = ProtectedDirs {
            homes: Vec::new(),
            private: Vec::new(),
            session: SESSION_DIRS,
        };
        // Skip names that this system lacks, or that lead elsewhere on macOS.
        let is_real = |dir: &&&str| {
            Path::new(dir)
                .canonicalize()
                .is_ok_and(|p| p == Path::new(dir))
        };
        let real: Vec<_> = SESSION_DIRS.iter().filter(is_real).collect();
        assert!(!real.is_empty());
        for dir in real {
            assert!(
                ProgramDir::verify(Path::new(dir), &session).is_err(),
                "{dir}"
            );
        }
        chmod(&home.root.join("tool"), 0o757);
        assert!(matches!(
            home.verify("tool"),
            Err(ProgramDirError::WritableByOthers)
        ));
        assert!(matches!(
            home.verify("tool/bin"),
            Err(ProgramDirError::ParentWritableByOthers(dir)) if dir == home.root.join("tool")
        ));
        chmod(&home.root.join("tool"), 0o1757);
        assert!(home.verify("tool/bin").is_ok());
    }

    #[test]
    fn only_a_private_group_may_write() {
        assert!(!others_can_write(0o755, 1000, 1000));
        assert!(!others_can_write(0o775, 1000, 1000));
        assert!(others_can_write(0o775, 501, 20));
        assert!(others_can_write(0o757, 1000, 1000));
    }

    #[test]
    fn a_swapped_program_directory_is_noticed() {
        let home = Home::new("prog-swap");
        let checked = home.verify("tool/bin").unwrap();
        let bin = home.root.join("tool/bin");
        assert!(checked.is_same_dir(&bin.metadata().unwrap()));
        fs::rename(&bin, home.root.join("tool/old")).unwrap();
        symlink(home.root.join("project"), &bin).unwrap();
        assert!(!checked.is_same_dir(&bin.metadata().unwrap()));
    }

    #[test]
    fn a_link_cannot_hide_what_a_program_directory_is() {
        let home = Home::new("prog-link");
        symlink(home.root.join("project"), home.root.join("links/dir")).unwrap();
        assert!(matches!(
            home.verify("links/dir"),
            Err(ProgramDirError::Private(_))
        ));
    }

    #[test]
    fn a_hidden_command_names_the_directory_to_add() {
        let home = Home::new("prog-cmd");
        let path = format!("{}:/usr/bin:/bin", home.root.join("links").display());
        // Visible already, so nothing changes.
        assert_eq!(resolve_command("sh", &path, &[]).unwrap(), "sh");
        assert_eq!(resolve_command("./x", &path, &[]).unwrap(), "./x");
        let Err(CommandError::Hidden(dir)) = resolve_command("agent", &path, &[]) else {
            panic!("a hidden program was accepted");
        };
        assert_eq!(dir, home.root.join("tool/bin"));
        // Adding that directory is enough, although the link that was found stays hidden.
        let programs = [ProgramDir::verify(&dir, &home.protected).unwrap()];
        let real = home.root.join("tool/bin/agent");
        assert_eq!(
            resolve_command("agent", &path, &programs).unwrap(),
            real.to_str().unwrap()
        );
        let shell = resolve_command("shell", &path, &[]).unwrap();
        assert_eq!(
            PathBuf::from(shell),
            Path::new("/bin/sh").canonicalize().unwrap()
        );
        assert!(matches!(
            resolve_command("no-such-program", &path, &programs),
            Err(CommandError::NotFound)
        ));
    }

    #[test]
    fn only_named_opt_directories_are_shown() {
        let dirs = opt_dirs(Some("/opt/a/bin/x"), "/usr/bin:/opt/b/bin:/opt/..:/opt/");
        assert_eq!(Vec::from_iter(dirs), ["/opt/a", "/opt/b"]);
    }
}
