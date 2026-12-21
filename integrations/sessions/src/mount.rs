//! FUSE bridge for the disposable Linux session. The signed view is always read-only.
mod private;
use crate::gateway::Adapter;
use crate::view::{Fault, Kind, View};
use fuser::{
    Config, Errno, FileAttr, FileHandle, FileType, Filesystem, FopenFlags, Generation, INodeNo,
    InitFlags, KernelConfig, LockOwner, OpenFlags, ReplyAttr, ReplyData, ReplyDirectory,
    ReplyEmpty, ReplyEntry, ReplyOpen, Request, Session, SessionACL,
};
pub use private::serve_private;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

pub use crate::review::EDITOR as CLIENT;

/// The disposable VM reserves two distinct reader identities. A reader
/// cannot select another UID through a request to the mounted filesystem.
#[derive(Copy, Clone)]
#[repr(u32)]
pub enum Reader {
    Primary = CLIENT,
    Peer = 24003,
}

struct Bridge {
    view: Mutex<View<Adapter>>,
    reader: Reader,
}

fn errno(error: Fault) -> Errno {
    match error {
        Fault::Denied => Errno::EACCES,
        Fault::Missing => Errno::ENOENT,
        Fault::Invalid | Fault::Uncertain | Fault::ExecutionFailed => Errno::EIO,
        Fault::Unavailable => Errno::ENOTCONN,
        Fault::Limit => Errno::EOVERFLOW,
        Fault::Stale => Errno::ESTALE,
    }
}

fn file_type(kind: Kind) -> FileType {
    match kind {
        Kind::File => FileType::RegularFile,
        Kind::Directory => FileType::Directory,
    }
}

fn attributes(view: &mut View<Adapter>, ino: INodeNo, reader: Reader) -> Result<FileAttr, Fault> {
    let (kind, size) = view.attributes(ino.0)?;
    Ok(FileAttr {
        uid: reader as u32,
        gid: reader as u32,
        ..attr(ino, kind, size)
    })
}
fn attr(ino: INodeNo, kind: Kind, size: u64) -> FileAttr {
    FileAttr {
        ino,
        size,
        blocks: size.div_ceil(512),
        atime: UNIX_EPOCH,
        mtime: UNIX_EPOCH,
        ctime: UNIX_EPOCH,
        crtime: UNIX_EPOCH,
        kind: file_type(kind),
        perm: if kind == Kind::Directory {
            0o500
        } else {
            0o400
        },
        nlink: 1,
        uid: CLIENT,
        gid: CLIENT,
        rdev: 0,
        blksize: 4096,
        flags: 0,
    }
}

impl Bridge {
    fn with<T>(
        &self,
        req: &Request,
        f: impl FnOnce(&mut View<Adapter>) -> Result<T, Fault>,
    ) -> Result<T, Errno> {
        if req.uid() != Some(self.reader as u32) {
            return Err(Errno::EACCES);
        }
        let mut view = self.view.lock().map_err(|_| Errno::EIO)?;
        let start = std::time::Instant::now();
        let res = f(&mut view);
        eprintln!(
            "mount request={:?} result={:?} micros={}",
            req.request_id(),
            res.as_ref().map(|_| ()),
            start.elapsed().as_micros()
        );
        res.map_err(errno)
    }
    fn start(&self, req: &Request, ino: INodeNo, flags: OpenFlags, kind: Kind, reply: ReplyOpen) {
        if flags.0 & (libc::O_ACCMODE | libc::O_TRUNC | libc::O_CREAT) != libc::O_RDONLY {
            return reply.error(Errno::EROFS);
        }
        match self.with(req, |v| v.open(ino.0, kind)) {
            Ok(handle) => reply.opened(
                FileHandle(handle),
                if kind == Kind::File {
                    FopenFlags::FOPEN_DIRECT_IO
                } else {
                    FopenFlags::empty()
                },
            ),
            Err(e) => reply.error(e),
        }
    }
    fn finish(&self, ino: INodeNo, fh: FileHandle, reply: ReplyEmpty) {
        // Kernel releases may arrive with no submitting process identity.
        match self
            .view
            .lock()
            .map_err(|_| Fault::Unavailable)
            .and_then(|mut v| v.release(ino.0, fh.0))
        {
            Ok(()) => reply.ok(),
            Err(error) => reply.error(errno(error)),
        }
    }
}

impl Filesystem for Bridge {
    fn init(&mut self, _: &Request, config: &mut KernelConfig) -> io::Result<()> {
        no_cache(config)
    }
    fn lookup(&self, req: &Request, parent: INodeNo, name: &OsStr, reply: ReplyEntry) {
        match self.with(req, |v| {
            let ino = v.lookup(parent.0, name.to_str().ok_or(Fault::Denied)?)?;
            attributes(v, INodeNo(ino), self.reader)
        }) {
            Ok(attr) => reply.entry(&Duration::ZERO, &attr, Generation(1)),
            Err(e) => reply.error(e),
        }
    }
    fn getattr(&self, req: &Request, ino: INodeNo, fh: Option<FileHandle>, reply: ReplyAttr) {
        match self.with(req, |v| {
            if let Some(h) = fh {
                v.check_handle(ino.0, h.0)?;
            }
            attributes(v, ino, self.reader)
        }) {
            Ok(attr) => reply.attr(&Duration::ZERO, &attr),
            Err(e) => reply.error(e),
        }
    }
    fn open(&self, req: &Request, ino: INodeNo, flags: OpenFlags, _: bool, reply: ReplyOpen) {
        self.start(req, ino, flags, Kind::File, reply)
    }
    fn opendir(&self, req: &Request, ino: INodeNo, flags: OpenFlags, reply: ReplyOpen) {
        self.start(req, ino, flags, Kind::Directory, reply)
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
        match self.with(req, |v| v.read(ino.0, fh.0, offset, size)) {
            Ok(bytes) => reply.data(&bytes),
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
        match self.with(req, |v| v.list(ino.0, fh.0, offset)) {
            Ok(entries) => {
                for (index, entry) in entries.iter().enumerate() {
                    if reply.add(
                        INodeNo(entry.inode),
                        offset + index as u64 + 1,
                        file_type(entry.kind),
                        &entry.name,
                    ) {
                        break;
                    }
                }
                reply.ok()
            }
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
        self.finish(ino, fh, reply)
    }
    fn releasedir(
        &self,
        _: &Request,
        ino: INodeNo,
        fh: FileHandle,
        _: OpenFlags,
        reply: ReplyEmpty,
    ) {
        self.finish(ino, fh, reply)
    }
    fn statfs(&self, _: &Request, _: INodeNo, reply: fuser::ReplyStatfs) {
        reply.error(Errno::EOPNOTSUPP)
    }
}

pub fn serve(view: View<Adapter>, fd: File, reader: Reader) -> io::Result<()> {
    Session::from_fd(
        Bridge {
            view: Mutex::new(view),
            reader,
        },
        fd.into(),
        SessionACL::All,
        Config::default(),
    )?
    .run()
}

fn no_cache(config: &mut KernelConfig) -> io::Result<()> {
    config.remove_capabilities(
        InitFlags::FUSE_ASYNC_READ
            | InitFlags::FUSE_ASYNC_DIO
            | InitFlags::FUSE_WRITEBACK_CACHE
            | InitFlags::FUSE_DIRECT_IO_ALLOW_MMAP
            | InitFlags::FUSE_DO_READDIRPLUS
            | InitFlags::FUSE_READDIRPLUS_AUTO,
    );
    // Linux converts the byte count to pages, rounding down.
    config
        .set_max_readahead(1)
        .map_err(|_| io::Error::other("readahead"))?;
    config
        .set_max_background(2)
        .map_err(|_| io::Error::other("queue depth"))?;
    Ok(())
}
