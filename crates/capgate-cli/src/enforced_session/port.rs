//! Shared, OS-independent session delivery port (`Spec 0033 §3.1, §5`).
//!
//! Both the Linux direct FUSE adapter and the two-process / macOS IPC link adapter drive this
//! exact port against one shared [`EnforcedVfsEngine`] and one shared outbound channel endpoint,
//! keeping all grant checks, open-handle revocation cutoffs, keyring hot-reload, review staging,
//! and outbound host policy OS-independent with zero `target_os` branches.

use super::types::{VfsAttr, VfsDirEntry, VfsFault};
use super::vfs::EnforcedVfsEngine;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

/// Maximum single-operation file read/write payload across the delivery port (256 KiB).
pub(crate) const MAX_PORT_FILE_IO_BYTES: usize = 256 * 1024;

/// Closed set of typed filesystem mutations against a writable review overlay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileMutation {
    Create {
        parent_ino: u64,
        name: String,
        mode: u32,
        append: bool,
    },
    Mkdir {
        parent_ino: u64,
        name: String,
    },
    Write {
        ino: u64,
        fh: u64,
        offset: u64,
        data: Vec<u8>,
    },
    SetAttr {
        ino: u64,
        fh: Option<u64>,
        size: Option<u64>,
        mode: Option<u32>,
    },
    Unlink {
        parent_ino: u64,
        name: String,
    },
    Rmdir {
        parent_ino: u64,
        name: String,
    },
    Rename {
        parent_ino: u64,
        name: String,
        new_parent_ino: u64,
        new_name: String,
        no_replace: bool,
    },
}

/// Closed set of typed filesystem operations accepted by the shared session delivery port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileOpRequest {
    Lookup {
        parent_ino: u64,
        name: String,
    },
    GetAttr {
        ino: u64,
        fh: Option<u64>,
    },
    Open {
        ino: u64,
        writable: bool,
        truncate: bool,
        append: bool,
    },
    OpenDir {
        ino: u64,
    },
    Read {
        ino: u64,
        fh: u64,
        offset: u64,
        size: u32,
    },
    ReadDir {
        ino: u64,
        fh: u64,
        offset: u64,
    },
    Fsync {
        ino: u64,
        fh: u64,
    },
    Release {
        ino: u64,
        fh: u64,
    },
    Mutate(FileMutation),
}

/// Typed reply produced by [`FileOpTransport::execute_file_op`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum FileOpReply {
    Entry {
        attr: VfsAttr,
        generation: u64,
    },
    Attr {
        attr: VfsAttr,
    },
    Opened {
        fh: u64,
    },
    Created {
        attr: VfsAttr,
        fh: u64,
        generation: u64,
    },
    Data {
        bytes: Vec<u8>,
    },
    DirEntries {
        entries: Vec<VfsDirEntry>,
    },
    Written {
        count: u32,
    },
    Empty,
}

/// Transport-neutral boundary for executing typed session filesystem operations.
///
/// Implemented directly by [`SessionDeliveryPort`] for Linux in-process FUSE and tests,
/// and by the guest link client for two-process Linux and macOS sessions.
pub(crate) trait FileOpTransport: Send + Sync {
    fn execute_file_op(&self, req: FileOpRequest) -> Result<FileOpReply, VfsFault>;
}

/// Single OS-independent host delivery port shared by local Linux FUSE, two-process links,
/// future macOS adapters, and in-memory conformance tests.
#[derive(Clone)]
pub(crate) struct SessionDeliveryPort {
    engine: Arc<Mutex<EnforcedVfsEngine>>,
    outbound_endpoint: Option<SocketAddr>,
}

impl SessionDeliveryPort {
    pub fn new(
        engine: Arc<Mutex<EnforcedVfsEngine>>,
        outbound_endpoint: Option<SocketAddr>,
    ) -> Self {
        Self {
            engine,
            outbound_endpoint,
        }
    }

    pub fn outbound_endpoint(&self) -> Option<SocketAddr> {
        self.outbound_endpoint
    }
}

impl FileOpTransport for SessionDeliveryPort {
    fn execute_file_op(&self, req: FileOpRequest) -> Result<FileOpReply, VfsFault> {
        let mut engine = self.engine.lock().map_err(|_| VfsFault::Unavailable)?;
        dispatch_file_op(&mut engine, req)
    }
}

fn dispatch_file_op(
    engine: &mut EnforcedVfsEngine,
    req: FileOpRequest,
) -> Result<FileOpReply, VfsFault> {
    match req {
        FileOpRequest::Lookup { parent_ino, name } => {
            dispatch_entry(engine.lookup(parent_ino, &name)?, engine)
        }
        FileOpRequest::GetAttr { ino, fh } => Ok(FileOpReply::Attr {
            attr: engine.getattr(ino, fh)?,
        }),
        FileOpRequest::Open {
            ino,
            writable,
            truncate,
            append,
        } => Ok(FileOpReply::Opened {
            fh: engine.open(ino, writable, truncate, append)?,
        }),
        FileOpRequest::OpenDir { ino } => Ok(FileOpReply::Opened {
            fh: engine.opendir(ino)?,
        }),
        FileOpRequest::Read {
            ino,
            fh,
            offset,
            size,
        } => {
            let capped = size.min(MAX_PORT_FILE_IO_BYTES as u32);
            Ok(FileOpReply::Data {
                bytes: engine.read(ino, fh, offset, capped)?,
            })
        }
        FileOpRequest::ReadDir { ino, fh, offset } => Ok(FileOpReply::DirEntries {
            entries: engine.readdir(ino, fh, offset)?,
        }),
        FileOpRequest::Fsync { ino, fh } => engine.fsync(ino, fh).map(|()| FileOpReply::Empty),
        FileOpRequest::Release { ino, fh } => engine.release(ino, fh).map(|()| FileOpReply::Empty),
        FileOpRequest::Mutate(mutation) => dispatch_mutation(engine, mutation),
    }
}

fn dispatch_mutation(
    engine: &mut EnforcedVfsEngine,
    mutation: FileMutation,
) -> Result<FileOpReply, VfsFault> {
    match mutation {
        FileMutation::Create {
            parent_ino,
            name,
            mode,
            append,
        } => {
            let (attr, fh) = engine.create(parent_ino, &name, mode, append)?;
            Ok(FileOpReply::Created {
                attr,
                fh,
                generation: engine.generation(),
            })
        }
        FileMutation::Mkdir { parent_ino, name } => {
            dispatch_entry(engine.mkdir(parent_ino, &name)?, engine)
        }
        FileMutation::Write {
            ino,
            fh,
            offset,
            data,
        } => Ok(FileOpReply::Written {
            count: engine.write(ino, fh, offset, &data)?,
        }),
        FileMutation::SetAttr {
            ino,
            fh,
            size,
            mode,
        } => dispatch_setattr(engine, ino, fh, size, mode),
        FileMutation::Unlink { parent_ino, name } => engine
            .unlink(parent_ino, &name)
            .map(|()| FileOpReply::Empty),
        FileMutation::Rmdir { parent_ino, name } => {
            engine.rmdir(parent_ino, &name).map(|()| FileOpReply::Empty)
        }
        FileMutation::Rename {
            parent_ino,
            name,
            new_parent_ino,
            new_name,
            no_replace,
        } => engine
            .rename(parent_ino, &name, new_parent_ino, &new_name, no_replace)
            .map(|()| FileOpReply::Empty),
    }
}

fn dispatch_entry(attr: VfsAttr, engine: &EnforcedVfsEngine) -> Result<FileOpReply, VfsFault> {
    Ok(FileOpReply::Entry {
        attr,
        generation: engine.generation(),
    })
}

fn dispatch_setattr(
    engine: &mut EnforcedVfsEngine,
    ino: u64,
    fh: Option<u64>,
    size: Option<u64>,
    mode: Option<u32>,
) -> Result<FileOpReply, VfsFault> {
    if !engine.is_writable_mount() {
        return Err(VfsFault::ReadOnlyFs);
    }
    let mut latest = None;
    if let Some(new_size) = size {
        latest = Some(engine.truncate(ino, fh, new_size)?);
    }
    if let Some(new_mode) = mode {
        latest = Some(engine.chmod(ino, new_mode)?);
    }
    let attr = match latest {
        Some(a) => a,
        None => engine.getattr(ino, fh)?,
    };
    Ok(FileOpReply::Attr { attr })
}
