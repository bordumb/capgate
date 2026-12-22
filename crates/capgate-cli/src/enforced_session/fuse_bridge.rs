//! Thin Linux `fuser::Filesystem` adapter bridging `/dev/fuse` requests to [`EnforcedVfsEngine`]
//! with `FOPEN_DIRECT_IO`, `Duration::ZERO` attribute/entry TTLs, disabled kernel page/writeback
//! caches, and strict caller UID matching (`Spec 0005 §6`, `Spec 0026 §3.1–3.3`).

use super::types::{VfsAttr, VfsFault, VfsNodeKind};
use super::vfs::EnforcedVfsEngine;
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    InitFlags, KernelConfig, LockOwner, Mode, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, Request, SecurityContext, Session, SessionACL, SetAttr, WriteFlags,
};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

pub(crate) struct LinuxFuseBridge {
    engine: Arc<Mutex<EnforcedVfsEngine>>,
    expected_uid: u32,
    expected_gid: u32,
}

impl LinuxFuseBridge {
    pub fn serve_fd(
        engine: Arc<Mutex<EnforcedVfsEngine>>,
        fuse_fd: File,
        expected_uid: u32,
        expected_gid: u32,
    ) -> io::Result<()> {
        Session::from_fd(
            Self {
                engine,
                expected_uid,
                expected_gid,
            },
            fuse_fd.into(),
            SessionACL::Owner,
            Config::default(),
        )?
        .run()
    }

    fn with_engine<T>(
        &self,
        req: &Request,
        f: impl FnOnce(&mut EnforcedVfsEngine) -> Result<(T, u64), VfsFault>,
    ) -> Result<(T, u64), Errno> {
        if req.uid() != Some(self.expected_uid) {
            return Err(Errno::EACCES);
        }
        let mut guard = self.engine.lock().map_err(|_| Errno::EIO)?;
        f(&mut guard).map_err(map_vfs_errno)
    }

    fn to_fuse_attr(&self, a: VfsAttr) -> FileAttr {
        FileAttr {
            ino: INodeNo(a.ino),
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: UNIX_EPOCH,
            mtime: UNIX_EPOCH,
            ctime: UNIX_EPOCH,
            crtime: UNIX_EPOCH,
            kind: map_file_type(a.kind),
            perm: a.perm,
            nlink: 1,
            uid: self.expected_uid,
            gid: self.expected_gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn finish_handle(&self, ino: INodeNo, fh: FileHandle, reply: ReplyEmpty) {
        let res = self
            .engine
            .lock()
            .map_err(|_| VfsFault::Unavailable)
            .and_then(|mut g| g.release(ino.0, fh.0));
        match res {
            Ok(()) => reply.ok(),
            Err(f) => reply.error(map_vfs_errno(f)),
        }
    }
}

impl Filesystem for LinuxFuseBridge {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        configure_uncached_kernel(config)
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let res = self.with_engine(req, |g| {
            let s = name.to_str().ok_or(VfsFault::Denied)?;
            let attr = g.lookup(parent.0, s)?;
            Ok((attr, g.generation()))
        });
        match res {
            Ok((attr, generation)) => {
                reply.entry(
                    &Duration::ZERO,
                    &self.to_fuse_attr(attr),
                    Generation(generation),
                );
            }
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&self, req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        let res = self.with_engine(req, |g| {
            let attr = g.getattr(ino.0, fh.map(|h| h.0))?;
            Ok((attr, g.generation()))
        });
        match res {
            Ok((attr, _)) => reply.attr(&Duration::ZERO, &self.to_fuse_attr(attr)),
            Err(e) => reply.error(e),
        }
    }

    fn open(&self, req: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
        let acc = flags.0 & libc::O_ACCMODE;
        if acc != libc::O_RDONLY && acc != libc::O_WRONLY && acc != libc::O_RDWR {
            return reply.error(Errno::EINVAL);
        }
        let writable = acc == libc::O_WRONLY || acc == libc::O_RDWR;
        let truncate = (flags.0 & libc::O_TRUNC) != 0;
        let append = (flags.0 & libc::O_APPEND) != 0;
        let res = self.with_engine(req, |g| {
            let fh = g.open(ino.0, writable, truncate, append)?;
            Ok((fh, g.generation()))
        });
        match res {
            Ok((fh, _)) => reply.opened(FileHandle(fh), FopenFlags::FOPEN_DIRECT_IO),
            Err(e) => reply.error(e),
        }
    }

    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        if (flags.0 & libc::O_ACCMODE) != libc::O_RDONLY {
            return reply.error(Errno::EROFS);
        }
        let res = self.with_engine(req, |g| {
            let fh = g.opendir(ino.0)?;
            Ok((fh, g.generation()))
        });
        match res {
            Ok((fh, _)) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Err(e) => reply.error(e),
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
        let res = self.with_engine(req, |g| {
            let data = g.read(ino.0, fh.0, offset, size)?;
            Ok((data, g.generation()))
        });
        match res {
            Ok((bytes, _)) => reply.data(&bytes),
            Err(e) => reply.error(e),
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
        let res = self.with_engine(req, |g| {
            let entries = g.readdir(ino.0, fh.0, offset)?;
            Ok((entries, g.generation()))
        });
        match res {
            Ok((entries, _)) => {
                for (idx, item) in entries.into_iter().enumerate() {
                    if reply.add(
                        INodeNo(item.ino),
                        offset + (idx as u64) + 1,
                        map_file_type(item.kind),
                        item.name,
                    ) {
                        break;
                    }
                }
                reply.ok();
            }
            Err(e) => reply.error(e),
        }
    }

    fn create(
        &self,
        req: &Request,
        dir: INodeNo,
        entry: &OsStr,
        mode: Mode,
        _: Mode,
        flags: OpenFlags,
        _: bool,
        _: Owner,
        _: &[SecurityContext<'_>],
        reply: ReplyCreate,
    ) {
        let append = (flags.0 & libc::O_APPEND) != 0;
        let res = self.with_engine(req, |g| {
            let s = entry.to_str().ok_or(VfsFault::Invalid)?;
            let (attr, fh) = g.create(dir.0, s, u32::from(mode.bits()), append)?;
            Ok(((attr, fh), g.generation()))
        });
        match res {
            Ok(((attr, fh), generation)) => reply.created(
                &Duration::ZERO,
                &self.to_fuse_attr(attr),
                Generation(generation),
                FileHandle(fh),
                FopenFlags::FOPEN_DIRECT_IO,
            ),
            Err(e) => reply.error(e),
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
        let res = self.with_engine(req, |g| {
            let s = entry.to_str().ok_or(VfsFault::Invalid)?;
            let attr = g.mkdir(dir.0, s)?;
            Ok((attr, g.generation()))
        });
        match res {
            Ok((attr, generation)) => {
                reply.entry(
                    &Duration::ZERO,
                    &self.to_fuse_attr(attr),
                    Generation(generation),
                );
            }
            Err(e) => reply.error(e),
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
        let res = self.with_engine(req, |g| {
            let written = g.write(ino.0, fh.0, offset, data)?;
            Ok((written, g.generation()))
        });
        match res {
            Ok((written, _)) => reply.written(written),
            Err(e) => reply.error(e),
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
        if changes.uid.is_some() || changes.gid.is_some() || changes.flags.is_some() {
            return reply.error(Errno::EOPNOTSUPP);
        }
        let res = self.with_engine(req, |g| apply_setattr_changes(g, ino.0, fh, &changes));
        match res {
            Ok((attr, _)) => reply.attr(&Duration::ZERO, &self.to_fuse_attr(attr)),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEmpty) {
        let res = self.with_engine(req, |g| {
            let s = entry.to_str().ok_or(VfsFault::Invalid)?;
            g.unlink(dir.0, s)?;
            Ok(((), g.generation()))
        });
        match res {
            Ok(((), _)) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEmpty) {
        let res = self.with_engine(req, |g| {
            let s = entry.to_str().ok_or(VfsFault::Invalid)?;
            g.rmdir(dir.0, s)?;
            Ok(((), g.generation()))
        });
        match res {
            Ok(((), _)) => reply.ok(),
            Err(e) => reply.error(e),
        }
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
        if !RenameFlags::RENAME_NOREPLACE.contains(flags) {
            return reply.error(Errno::EOPNOTSUPP);
        }
        let no_replace = flags.contains(RenameFlags::RENAME_NOREPLACE);
        let res = self.with_engine(req, |g| {
            let src = from.to_str().ok_or(VfsFault::Invalid)?;
            let dst = to.to_str().ok_or(VfsFault::Invalid)?;
            g.rename(parent.0, src, newparent.0, dst, no_replace)?;
            Ok(((), g.generation()))
        });
        match res {
            Ok(((), _)) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&self, req: &Request, _: INodeNo, _: FileHandle, _: LockOwner, reply: ReplyEmpty) {
        if req.uid() != Some(self.expected_uid) {
            return reply.error(Errno::EACCES);
        }
        reply.ok();
    }

    fn fsync(&self, req: &Request, ino: INodeNo, fh: FileHandle, _: bool, reply: ReplyEmpty) {
        let res = self.with_engine(req, |g| {
            g.fsync(ino.0, fh.0)?;
            Ok(((), g.generation()))
        });
        match res {
            Ok(((), _)) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _: OpenFlags,
        _: Option<LockOwner>,
        _: bool,
        reply: ReplyEmpty,
    ) {
        self.finish_handle(ino, fh, reply);
    }

    fn releasedir(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.finish_handle(ino, fh, reply);
    }

    fn statfs(&self, req: &Request, _: INodeNo, reply: ReplyStatfs) {
        if req.uid() != Some(self.expected_uid) {
            return reply.error(Errno::EACCES);
        }
        reply.statfs(0, 0, 0, 0, 0, 4096, 255, 4096);
    }
}

fn apply_setattr_changes(
    engine: &mut EnforcedVfsEngine,
    ino: u64,
    fh: Option<FileHandle>,
    changes: &SetAttr,
) -> Result<(VfsAttr, u64), VfsFault> {
    if !engine.is_writable_mount() {
        return Err(VfsFault::ReadOnlyFs);
    }
    let mut latest = None;
    if let Some(size) = changes.size {
        latest = Some(engine.truncate(ino, fh.map(|h| h.0), size)?);
    }
    if let Some(mode) = changes.mode {
        latest = Some(engine.chmod(ino, u32::from(mode.bits()))?);
    }
    let attr = match latest {
        Some(a) => a,
        None => engine.getattr(ino, fh.map(|h| h.0))?,
    };
    Ok((attr, engine.generation()))
}

const fn map_file_type(kind: VfsNodeKind) -> FileType {
    match kind {
        VfsNodeKind::Directory => FileType::Directory,
        VfsNodeKind::File => FileType::RegularFile,
    }
}

const fn map_vfs_errno(fault: VfsFault) -> Errno {
    match fault {
        VfsFault::Denied | VfsFault::Frozen => Errno::EACCES,
        VfsFault::Missing => Errno::ENOENT,
        VfsFault::Exists => Errno::EEXIST,
        VfsFault::IsDirectory => Errno::EISDIR,
        VfsFault::NotDirectory => Errno::ENOTDIR,
        VfsFault::NonEmpty => Errno::ENOTEMPTY,
        VfsFault::ReadOnlyFs => Errno::EROFS,
        VfsFault::NoSpace => Errno::ENOSPC,
        VfsFault::Stale => Errno::ESTALE,
        VfsFault::Invalid => Errno::EINVAL,
        VfsFault::Limit => Errno::EOVERFLOW,
        VfsFault::Unavailable => Errno::ENOTCONN,
        VfsFault::Uncertain | VfsFault::ExecutionFailed => Errno::EIO,
    }
}

fn configure_uncached_kernel(config: &mut KernelConfig) -> io::Result<()> {
    config.remove_capabilities(
        InitFlags::FUSE_ASYNC_READ
            | InitFlags::FUSE_ASYNC_DIO
            | InitFlags::FUSE_WRITEBACK_CACHE
            | InitFlags::FUSE_DIRECT_IO_ALLOW_MMAP
            | InitFlags::FUSE_DO_READDIRPLUS
            | InitFlags::FUSE_READDIRPLUS_AUTO,
    );
    config
        .set_max_readahead(1)
        .map_err(|_| io::Error::other("set_max_readahead failed"))?;
    config
        .set_max_background(2)
        .map_err(|_| io::Error::other("set_max_background failed"))?;
    Ok(())
}
