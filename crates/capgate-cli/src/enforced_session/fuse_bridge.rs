//! Thin Linux `fuser::Filesystem` adapter bridging `/dev/fuse` requests to any
//! [`FileOpTransport`] (`SessionDeliveryPort` locally on Linux or `LinkFileClient` inside a
//! guest helper) with `FOPEN_DIRECT_IO`, `Duration::ZERO` attribute/entry TTLs, disabled kernel
//! page/writeback caches, and strict caller UID matching (`Spec 0005 §6`, `Spec 0026 §3.1–3.3`,
//! `Spec 0033 §3.1`).

use super::link::wire::MAX_LINK_FILE_IO_BYTES;
use super::port::{FileMutation, FileOpReply, FileOpRequest, FileOpTransport};
use super::types::{VfsAttr, VfsFault, VfsNodeKind};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    InitFlags, KernelConfig, LockOwner, Mode, OpenFlags, Owner, RenameFlags, ReplyAttr,
    ReplyCreate, ReplyData, ReplyDirectory, ReplyEmpty, ReplyEntry, ReplyOpen, ReplyStatfs,
    ReplyWrite, Request, SecurityContext, Session, SessionACL, SetAttr, WriteFlags,
};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::time::{Duration, UNIX_EPOCH};

pub(crate) struct LinuxFuseBridge<T: FileOpTransport> {
    transport: T,
    expected_uid: u32,
    expected_gid: u32,
}

impl<T: FileOpTransport + 'static> LinuxFuseBridge<T> {
    pub fn serve_fd(
        transport: T,
        fuse_fd: File,
        expected_uid: u32,
        expected_gid: u32,
    ) -> io::Result<()> {
        Session::from_fd(
            Self {
                transport,
                expected_uid,
                expected_gid,
            },
            fuse_fd.into(),
            SessionACL::Owner,
            Config::default(),
        )?
        .run()
    }

    fn exec(&self, req: &Request, op: FileOpRequest) -> Result<FileOpReply, Errno> {
        if req.uid() != Some(self.expected_uid) {
            return Err(Errno::EACCES);
        }
        self.transport.execute_file_op(op).map_err(map_vfs_errno)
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
        match self.transport.execute_file_op(FileOpRequest::Release {
            ino: ino.0,
            fh: fh.0,
        }) {
            Ok(_) => reply.ok(),
            Err(f) => reply.error(map_vfs_errno(f)),
        }
    }
}

impl<T: FileOpTransport + 'static> Filesystem for LinuxFuseBridge<T> {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        configure_uncached_kernel(config)
    }

    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        let Some(name) = name.to_str() else {
            return reply.error(Errno::EACCES);
        };
        match self.exec(
            req,
            FileOpRequest::Lookup {
                parent_ino: parent.0,
                name: name.to_owned(),
            },
        ) {
            Ok(FileOpReply::Entry { attr, generation }) => {
                reply.entry(
                    &Duration::ZERO,
                    &self.to_fuse_attr(attr),
                    Generation(generation),
                );
            }
            Ok(_) => reply.error(Errno::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&self, req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.exec(
            req,
            FileOpRequest::GetAttr {
                ino: ino.0,
                fh: fh.map(|h| h.0),
            },
        ) {
            Ok(FileOpReply::Attr { attr }) => reply.attr(&Duration::ZERO, &self.to_fuse_attr(attr)),
            Ok(_) => reply.error(Errno::EIO),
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
        match self.exec(
            req,
            FileOpRequest::Open {
                ino: ino.0,
                writable,
                truncate,
                append,
            },
        ) {
            Ok(FileOpReply::Opened { fh }) => {
                reply.opened(FileHandle(fh), FopenFlags::FOPEN_DIRECT_IO);
            }
            Ok(_) => reply.error(Errno::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        if (flags.0 & libc::O_ACCMODE) != libc::O_RDONLY {
            return reply.error(Errno::EROFS);
        }
        match self.exec(req, FileOpRequest::OpenDir { ino: ino.0 }) {
            Ok(FileOpReply::Opened { fh }) => reply.opened(FileHandle(fh), FopenFlags::empty()),
            Ok(_) => reply.error(Errno::EIO),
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
        match self.exec(
            req,
            FileOpRequest::Read {
                ino: ino.0,
                fh: fh.0,
                offset,
                size,
            },
        ) {
            Ok(FileOpReply::Data { bytes }) => reply.data(&bytes),
            Ok(_) => reply.error(Errno::EIO),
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
        match self.exec(
            req,
            FileOpRequest::ReadDir {
                ino: ino.0,
                fh: fh.0,
                offset,
            },
        ) {
            Ok(FileOpReply::DirEntries { entries }) => {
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
            Ok(_) => reply.error(Errno::EIO),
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
        let Some(name) = entry.to_str() else {
            return reply.error(Errno::EINVAL);
        };
        let append = (flags.0 & libc::O_APPEND) != 0;
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::Create {
                parent_ino: dir.0,
                name: name.to_owned(),
                mode: u32::from(mode.bits()),
                append,
            }),
        ) {
            Ok(FileOpReply::Created {
                attr,
                fh,
                generation,
            }) => reply.created(
                &Duration::ZERO,
                &self.to_fuse_attr(attr),
                Generation(generation),
                FileHandle(fh),
                FopenFlags::FOPEN_DIRECT_IO,
            ),
            Ok(_) => reply.error(Errno::EIO),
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
        let Some(name) = entry.to_str() else {
            return reply.error(Errno::EINVAL);
        };
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::Mkdir {
                parent_ino: dir.0,
                name: name.to_owned(),
            }),
        ) {
            Ok(FileOpReply::Entry { attr, generation }) => {
                reply.entry(
                    &Duration::ZERO,
                    &self.to_fuse_attr(attr),
                    Generation(generation),
                );
            }
            Ok(_) => reply.error(Errno::EIO),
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
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::Write {
                ino: ino.0,
                fh: fh.0,
                offset,
                data: data.to_vec(),
            }),
        ) {
            Ok(FileOpReply::Written { count }) => reply.written(count),
            Ok(_) => reply.error(Errno::EIO),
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
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::SetAttr {
                ino: ino.0,
                fh: fh.map(|h| h.0),
                size: changes.size,
                mode: changes.mode.map(|m| u32::from(m.bits())),
            }),
        ) {
            Ok(FileOpReply::Attr { attr }) => reply.attr(&Duration::ZERO, &self.to_fuse_attr(attr)),
            Ok(_) => reply.error(Errno::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEmpty) {
        let Some(name) = entry.to_str() else {
            return reply.error(Errno::EINVAL);
        };
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::Unlink {
                parent_ino: dir.0,
                name: name.to_owned(),
            }),
        ) {
            Ok(FileOpReply::Empty) => reply.ok(),
            Ok(_) => reply.error(Errno::EIO),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, req: &Request, dir: INodeNo, entry: &OsStr, reply: ReplyEmpty) {
        let Some(name) = entry.to_str() else {
            return reply.error(Errno::EINVAL);
        };
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::Rmdir {
                parent_ino: dir.0,
                name: name.to_owned(),
            }),
        ) {
            Ok(FileOpReply::Empty) => reply.ok(),
            Ok(_) => reply.error(Errno::EIO),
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
        let (Some(src), Some(dst)) = (from.to_str(), to.to_str()) else {
            return reply.error(Errno::EINVAL);
        };
        match self.exec(
            req,
            FileOpRequest::Mutate(FileMutation::Rename {
                parent_ino: parent.0,
                name: src.to_owned(),
                new_parent_ino: newparent.0,
                new_name: dst.to_owned(),
                no_replace,
            }),
        ) {
            Ok(FileOpReply::Empty) => reply.ok(),
            Ok(_) => reply.error(Errno::EIO),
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
        match self.exec(
            req,
            FileOpRequest::Fsync {
                ino: ino.0,
                fh: fh.0,
            },
        ) {
            Ok(FileOpReply::Empty) => reply.ok(),
            Ok(_) => reply.error(Errno::EIO),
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
        .set_max_write(MAX_LINK_FILE_IO_BYTES as u32)
        .map_err(|_| io::Error::other("set_max_write failed"))?;
    config
        .set_max_readahead(1)
        .map_err(|_| io::Error::other("set_max_readahead failed"))?;
    config
        .set_max_background(2)
        .map_err(|_| io::Error::other("set_max_background failed"))?;
    Ok(())
}
