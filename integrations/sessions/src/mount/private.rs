//! Private edits use the managed store and a distinct mount. A read-only v1 grant
//! cannot be promoted to an editing session.
use super::*;
use crate::review::{Edit, Editor, Entry, Error, Result};
use fuser::{
    Mode, Owner, RenameFlags, ReplyCreate, ReplyWrite, SecurityContext, SetAttr, WriteFlags,
};

struct Private {
    editor: Mutex<Editor>,
    root: i64,
}

fn errno(e: Error) -> Errno {
    match e {
        Error::Missing => Errno::ENOENT,
        Error::Exists => Errno::EEXIST,
        Error::IsDirectory => Errno::EISDIR,
        Error::NonEmpty => Errno::ENOTEMPTY,
        Error::Storage(db) if db.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull) => {
            Errno::ENOSPC
        }
        Error::Limit => Errno::ENOSPC,
        Error::Stale => Errno::ESTALE,
        Error::Frozen | Error::Revoked | Error::Expired | Error::Denied | Error::Conflict => {
            Errno::EACCES
        }
        Error::Invalid => Errno::EINVAL,
        _ => Errno::EIO,
    }
}

// Clamp while the kernel offset still has its full width. Converting first
// can turn an offset beyond EOF into a valid index on 32-bit clients.
fn bounded_index(offset: u64, len: usize) -> usize {
    offset.min(len as u64) as usize
}

fn read_slice(data: &[u8], offset: u64, size: u32) -> &[u8] {
    let start = bounded_index(offset, data.len());
    let end = bounded_index(offset.saturating_add(u64::from(size)), data.len());
    &data[start..end]
}

fn name(value: &OsStr) -> Result<&str> {
    value.to_str().ok_or(Error::Invalid)
}
fn kind(dir: bool) -> Kind {
    if dir { Kind::Directory } else { Kind::File }
}

impl Private {
    fn inode(&self, number: INodeNo) -> i64 {
        if number.0 == 1 {
            self.root
        } else {
            number.0 as i64
        }
    }
    fn attr(&self, entry: &Entry) -> FileAttr {
        let number = if entry.inode == self.root {
            1
        } else {
            entry.inode as u64
        };
        let mut attr = attr(INodeNo(number), kind(entry.directory), entry.size as u64);
        attr.perm |= 0o200;
        attr
    }
    fn with<T>(
        &self,
        req: &Request,
        f: impl FnOnce(&mut Editor) -> Result<T>,
    ) -> std::result::Result<T, Errno> {
        if req.uid() != Some(CLIENT) {
            return Err(Errno::EACCES);
        }
        let mut editor = self.editor.lock().map_err(|_| Errno::EIO)?;
        f(&mut editor).map_err(errno)
    }
    fn remove(
        &self,
        req: &Request,
        dir: INodeNo,
        entry: &OsStr,
        directory: bool,
        reply: ReplyEmpty,
    ) {
        match self.with(req, |e| e.remove(self.inode(dir), name(entry)?, directory)) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(err),
        }
    }
}

impl Filesystem for Private {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        no_cache(config)
    }
    fn lookup(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEntry) {
        match self.with(req, |e| e.lookup(self.inode(dir), name(entry)?)) {
            Ok(node) => reply.entry(&Duration::ZERO, &self.attr(&node), Generation(1)),
            Err(err) => reply.error(err),
        }
    }
    fn getattr(&self, req: &Request, ino: INodeNo, _: Option<FileHandle>, reply: ReplyAttr) {
        match self.with(req, |e| e.stat(self.inode(ino))) {
            Ok(node) => reply.attr(&Duration::ZERO, &self.attr(&node)),
            Err(err) => reply.error(err),
        }
    }
    fn opendir(&self, req: &Request, ino: INodeNo, _: OpenFlags, reply: ReplyOpen) {
        match self.with(req, |e| e.stat(self.inode(ino))) {
            Ok(node) if node.directory => reply.opened(FileHandle(ino.0), FopenFlags::empty()),
            Ok(_) => reply.error(Errno::ENOTDIR),
            Err(err) => reply.error(err),
        }
    }
    fn readdir(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        mut reply: ReplyDirectory,
    ) {
        if ino.0 != fh.0 {
            return reply.error(Errno::ESTALE);
        }
        match self.with(req, |e| e.list(self.inode(ino))) {
            Ok(items) => {
                let start = bounded_index(offset, items.len());
                for (ix, item) in items.into_iter().enumerate().skip(start) {
                    if reply.add(
                        INodeNo(item.inode as u64),
                        ix as u64 + 1,
                        file_type(kind(item.directory)),
                        item.name,
                    ) {
                        break;
                    }
                }
                reply.ok()
            }
            Err(err) => reply.error(err),
        }
    }
    fn open(&self, req: &Request, ino: INodeNo, _: OpenFlags, _: bool, reply: ReplyOpen) {
        match self.with(req, |e| e.stat(self.inode(ino))) {
            Ok(node) if !node.directory => {
                reply.opened(FileHandle(ino.0), FopenFlags::FOPEN_DIRECT_IO)
            }
            Ok(_) => reply.error(Errno::EISDIR),
            Err(err) => reply.error(err),
        }
    }
    fn read(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        size: u32,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyData,
    ) {
        if ino.0 != fh.0 {
            return reply.error(Errno::ESTALE);
        }
        match self.with(req, |e| e.read(self.inode(ino))) {
            Ok(data) => reply.data(read_slice(&data, offset, size)),
            Err(err) => reply.error(err),
        }
    }
    fn create(
        &self,
        req: &Request,
        dir: INodeNo,
        entry: &OsStr,
        _: Mode,
        _: Mode,
        _: OpenFlags,
        _: bool,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        match self.with(req, |e| e.create(self.inode(dir), name(entry)?, false)) {
            Ok(node) => reply.created(
                &Duration::ZERO,
                &self.attr(&node),
                Generation(1),
                FileHandle(node.inode as u64),
                FopenFlags::FOPEN_DIRECT_IO,
            ),
            Err(err) => reply.error(err),
        }
    }
    fn mkdir(
        &self,
        req: &Request,
        dir: INodeNo,
        entry: &OsStr,
        _: Mode,
        _: Mode,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyEntry,
    ) {
        match self.with(req, |e| e.create(self.inode(dir), name(entry)?, true)) {
            Ok(node) => reply.entry(&Duration::ZERO, &self.attr(&node), Generation(1)),
            Err(err) => reply.error(err),
        }
    }
    fn unlink(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEmpty) {
        self.remove(req, dir, entry, false, reply)
    }
    fn rmdir(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEmpty) {
        self.remove(req, dir, entry, true, reply)
    }
    fn rename(
        &self,
        req: &Request,
        parent: INodeNo,
        from: &OsStr,
        newparent: INodeNo,
        to: &OsStr,
        flags: RenameFlags,
        _: Option<Owner>,
        reply: ReplyEmpty,
    ) {
        if parent != newparent {
            return reply.error(Errno::EXDEV);
        }
        if !RenameFlags::RENAME_NOREPLACE.contains(flags) {
            return reply.error(Errno::EOPNOTSUPP);
        }
        match self.with(req, |e| {
            e.rename(
                self.inode(parent),
                name(from)?,
                name(to)?,
                !flags.is_empty(),
            )
        }) {
            Ok(()) => reply.ok(),
            Err(err) => reply.error(err),
        }
    }
    fn setattr(
        &self,
        req: &Request,
        ino: INodeNo,
        changes: SetAttr,
        fh: Option<FileHandle>,
        _: bool,
        reply: ReplyAttr,
    ) {
        if fh.is_some_and(|f| f.0 != ino.0) {
            return reply.error(Errno::ESTALE);
        }
        if changes.mode.is_some()
            || changes.uid.is_some()
            || changes.gid.is_some()
            || changes.atime.is_some()
            || changes.mtime.is_some()
            || changes.ctime.is_some()
            || changes.flags.is_some()
        {
            return reply.error(Errno::EOPNOTSUPP);
        }
        let Some(n) = changes.size else {
            return reply.error(Errno::EOPNOTSUPP);
        };
        match self.with(req, |e| e.edit(self.inode(ino), Edit::Truncate(n))) {
            Ok(node) => reply.attr(&Duration::ZERO, &self.attr(&node)),
            Err(err) => reply.error(err),
        }
    }
    fn write(
        &self,
        req: &Request,
        ino: INodeNo,
        fh: FileHandle,
        offset: u64,
        data: &[u8],
        _: WriteFlags,
        _: OpenFlags,
        _: Option<LockOwner>,
        reply: ReplyWrite,
    ) {
        if ino.0 != fh.0 {
            return reply.error(Errno::ESTALE);
        }
        match self.with(req, |e| {
            e.edit(
                self.inode(ino),
                Edit::Write {
                    offset,
                    bytes: data,
                },
            )
        }) {
            Ok(_) => reply.written(data.len() as u32),
            Err(err) => reply.error(err),
        }
    }
    // Every write is already a FULL-synchronous SQLite transaction.
    fn flush(&self, _: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        reply.ok()
    }
    fn fsync(&self, _: &Request, _: INodeNo, _: FileHandle, _: bool, reply: ReplyEmpty) {
        reply.ok()
    }
}

pub fn serve_private(editor: Editor, fd: File) -> io::Result<()> {
    let root = editor.root();
    Session::from_fd(
        Private {
            editor: Mutex::new(editor),
            root,
        },
        fd.into(),
        SessionACL::All,
        Config::default(),
    )?
    .run()
}

#[cfg(test)]
mod tests {
    use super::{bounded_index, read_slice};

    #[test]
    fn large_offsets_never_wrap_back_into_private_data() {
        let data = b"some bytes";
        assert_eq!(read_slice(data, 2, 2), b"me");
        assert_eq!(read_slice(data, 5, u32::MAX), b"bytes");
        for offset in [data.len() as u64, 1_u64 << 32, (1_u64 << 32) + 2, u64::MAX] {
            assert_eq!(bounded_index(offset, 5), 5);
            assert!(read_slice(data, offset, u32::MAX).is_empty());
        }
    }
}
