//! Strict, bounded, fail-closed binary wire codec (`CGLK` v1) for the host-guest session link
//! (`Spec 0033 §3.1.5`).
//!
//! Treats every incoming byte from the guest as hostile: validates frame magic, tag, fixed length
//! ceilings, UTF-8, enum discriminants, and exact consumed byte counts before allocating or
//! dispatching.

use super::super::port::{FileMutation, FileOpReply, FileOpRequest, MAX_PORT_FILE_IO_BYTES};
use super::super::types::{VfsAttr, VfsDirEntry, VfsFault, VfsNodeKind};
use std::fmt;
use std::io::{self, Read, Write};

pub(crate) const LINK_MAGIC: &[u8; 5] = b"CGLK\x01";
pub(crate) const LINK_PROTOCOL_VERSION: u16 = 1;
pub(crate) const LINK_HEADER_BYTES: usize = 18;

/// Maximum file read/write payload per single session-link frame (256 KiB).
pub(crate) const MAX_LINK_FILE_IO_BYTES: usize = MAX_PORT_FILE_IO_BYTES;
/// Hard frame payload ceiling (256 KiB file payload + 4 KiB framing/metadata headroom).
pub(crate) const MAX_LINK_FRAME_BYTES: usize = MAX_LINK_FILE_IO_BYTES + 4_096;
/// Maximum concurrent in-flight file operations accepted from the guest.
#[cfg(target_os = "linux")]
pub(crate) const MAX_IN_FLIGHT_REQUESTS: usize = 64;
/// Maximum concurrent outbound channel streams multiplexed over the session link.
/// Exceeds `RunningEndpoint`'s 32-connection cap so excess connections reach the host policy
/// endpoint and receive an explicit `HTTP/1.1 403 limit reached` refusal rather than a silent drop.
pub(crate) const MAX_ACTIVE_STREAMS: usize = 64;
/// Maximum bytes per `StreamData` frame.
pub(crate) const MAX_STREAM_CHUNK_BYTES: usize = 16_384;
/// Maximum UTF-8 string length for any single path, env key/value, or argv entry.
pub(crate) const MAX_LINK_STRING_BYTES: usize = 4_096;
/// Maximum argument count in `SessionStart::command` (still bounded by `MAX_LINK_FRAME_BYTES`).
pub(crate) const MAX_LINK_ARGV_COUNT: usize = 4_096;
/// Maximum environment variable entries in `SessionStart`.
pub(crate) const MAX_LINK_ENV_COUNT: usize = 128;
/// Maximum directory entries returned in one `FileOpReply::DirEntries` frame.
pub(crate) const MAX_LINK_DIR_ENTRIES: usize = 10_000;

const TAG_GUEST_READY: u8 = 0x01;
const TAG_SESSION_START: u8 = 0x02;
const TAG_FILE_REQUEST: u8 = 0x10;
const TAG_FILE_REPLY: u8 = 0x11;
const TAG_STREAM_OPEN: u8 = 0x20;
const TAG_STREAM_OPENED: u8 = 0x21;
const TAG_STREAM_DATA: u8 = 0x22;
const TAG_STREAM_HALF_CLOSE: u8 = 0x23;
const TAG_STREAM_RESET: u8 = 0x24;
const TAG_GUEST_EXITED: u8 = 0x40;
const TAG_HOST_SHUTDOWN: u8 = 0x41;

const OP_LOOKUP: u8 = 0x01;
const OP_GETATTR: u8 = 0x02;
const OP_OPEN: u8 = 0x03;
const OP_OPENDIR: u8 = 0x04;
const OP_READ: u8 = 0x05;
const OP_READDIR: u8 = 0x06;
const OP_CREATE: u8 = 0x07;
const OP_MKDIR: u8 = 0x08;
const OP_WRITE: u8 = 0x09;
const OP_SETATTR: u8 = 0x0A;
const OP_UNLINK: u8 = 0x0B;
const OP_RMDIR: u8 = 0x0C;
const OP_RENAME: u8 = 0x0D;
const OP_FSYNC: u8 = 0x0E;
const OP_RELEASE: u8 = 0x0F;

const REPLY_ENTRY: u8 = 0x01;
const REPLY_ATTR: u8 = 0x02;
const REPLY_OPENED: u8 = 0x03;
const REPLY_CREATED: u8 = 0x04;
const REPLY_DATA: u8 = 0x05;
const REPLY_DIR_ENTRIES: u8 = 0x06;
const REPLY_WRITTEN: u8 = 0x07;
const REPLY_EMPTY: u8 = 0x08;

/// Launch parameters sent once from host to guest after `GuestReady`.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct GuestSessionStart {
    pub read_only_mount: bool,
    pub with_endpoint: bool,
    pub with_terminal: bool,
    pub install_git_refusal_shim: bool,
    pub env_pairs: Vec<(String, String)>,
    pub passed_env: Vec<(String, String)>,
    pub program_dirs: Vec<String>,
    pub command: Vec<String>,
}

impl fmt::Debug for GuestSessionStart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuestSessionStart")
            .field("read_only_mount", &self.read_only_mount)
            .field("with_endpoint", &self.with_endpoint)
            .field("with_terminal", &self.with_terminal)
            .field("install_git_refusal_shim", &self.install_git_refusal_shim)
            .field("env_pairs_len", &self.env_pairs.len())
            .field("passed_env_len", &self.passed_env.len())
            .field("program_dirs", &self.program_dirs)
            .field("command_len", &self.command.len())
            .finish()
    }
}

/// Explicit bidirectional half-close state for one multiplexed outbound channel stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StreamPhase {
    Open,
    PeerClosed,
    LocalClosed,
    Closed,
}

impl StreamPhase {
    pub const fn on_peer_half_close(self) -> Self {
        match self {
            Self::Open | Self::PeerClosed => Self::PeerClosed,
            Self::LocalClosed | Self::Closed => Self::Closed,
        }
    }

    pub const fn on_local_half_close(self) -> Self {
        match self {
            Self::Open | Self::LocalClosed => Self::LocalClosed,
            Self::PeerClosed | Self::Closed => Self::Closed,
        }
    }
}

/// Closed set of frames exchanged on the host-guest session link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum LinkFrame {
    GuestReady {
        protocol_version: u16,
        helper_uid: u32,
        helper_gid: u32,
    },
    SessionStart(GuestSessionStart),
    FileRequest(FileOpRequest),
    FileReply(Result<FileOpReply, VfsFault>),
    StreamOpen {
        stream_id: u32,
    },
    StreamOpened {
        stream_id: u32,
    },
    StreamData {
        stream_id: u32,
        data: Vec<u8>,
    },
    StreamHalfClose {
        stream_id: u32,
    },
    StreamReset {
        stream_id: u32,
    },
    GuestExited {
        exit_code: i32,
        degraded_detach: bool,
        ran_startup_check: bool,
    },
    HostShutdown,
}

#[derive(Debug)]
pub(crate) enum LinkError {
    Io(io::Error),
    UnexpectedEof,
    InvalidMagic,
    FrameTooLarge(usize),
    UnknownTag(u8),
    MalformedPayload(&'static str),
    TrailingBytes,
    ProtocolViolation(&'static str),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "session link I/O error: {err}"),
            Self::UnexpectedEof => f.write_str("session link closed unexpectedly"),
            Self::InvalidMagic => f.write_str("session link frame has invalid magic"),
            Self::FrameTooLarge(len) => {
                write!(f, "session link frame payload {len} exceeds maximum limit")
            }
            Self::UnknownTag(tag) => write!(f, "session link frame has unknown tag 0x{tag:02x}"),
            Self::MalformedPayload(msg) => write!(f, "malformed session link payload: {msg}"),
            Self::TrailingBytes => f.write_str("session link frame contains trailing bytes"),
            Self::ProtocolViolation(msg) => write!(f, "session link protocol violation: {msg}"),
        }
    }
}

impl std::error::Error for LinkError {}

impl From<io::Error> for LinkError {
    fn from(err: io::Error) -> Self {
        if err.kind() == io::ErrorKind::UnexpectedEof {
            Self::UnexpectedEof
        } else {
            Self::Io(err)
        }
    }
}

pub(crate) fn write_frame<W: Write>(
    writer: &mut W,
    request_id: u64,
    frame: &LinkFrame,
) -> Result<(), LinkError> {
    let (tag, payload) = encode_frame_payload(frame)?;
    if payload.len() > MAX_LINK_FRAME_BYTES {
        return Err(LinkError::FrameTooLarge(payload.len()));
    }
    let len = u32::try_from(payload.len()).map_err(|_| LinkError::FrameTooLarge(payload.len()))?;
    let mut header = [0u8; LINK_HEADER_BYTES];
    header[..5].copy_from_slice(LINK_MAGIC);
    header[5] = tag;
    header[6..14].copy_from_slice(&request_id.to_le_bytes());
    header[14..18].copy_from_slice(&len.to_le_bytes());
    writer.write_all(&header)?;
    if !payload.is_empty() {
        writer.write_all(&payload)?;
    }
    writer.flush()?;
    Ok(())
}

pub(crate) fn read_frame<R: Read>(reader: &mut R) -> Result<(u64, LinkFrame), LinkError> {
    let mut header = [0u8; LINK_HEADER_BYTES];
    reader.read_exact(&mut header)?;
    if &header[..5] != LINK_MAGIC {
        return Err(LinkError::InvalidMagic);
    }
    let tag = header[5];
    let request_id = u64::from_le_bytes(header[6..14].try_into().unwrap());
    let len = u32::from_le_bytes(header[14..18].try_into().unwrap()) as usize;
    if len > MAX_LINK_FRAME_BYTES {
        return Err(LinkError::FrameTooLarge(len));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        reader.read_exact(&mut payload)?;
    }
    let frame = decode_frame_payload(tag, &payload)?;
    Ok((request_id, frame))
}

fn encode_frame_payload(frame: &LinkFrame) -> Result<(u8, Vec<u8>), LinkError> {
    let mut buf = Vec::new();
    let tag = match frame {
        LinkFrame::GuestReady {
            protocol_version,
            helper_uid,
            helper_gid,
        } => {
            buf.extend_from_slice(&protocol_version.to_le_bytes());
            buf.extend_from_slice(&helper_uid.to_le_bytes());
            buf.extend_from_slice(&helper_gid.to_le_bytes());
            TAG_GUEST_READY
        }
        LinkFrame::SessionStart(spec) => {
            encode_session_start(&mut buf, spec)?;
            TAG_SESSION_START
        }
        LinkFrame::FileRequest(req) => {
            encode_file_request(&mut buf, req)?;
            TAG_FILE_REQUEST
        }
        LinkFrame::FileReply(reply) => {
            encode_file_reply(&mut buf, reply)?;
            TAG_FILE_REPLY
        }
        LinkFrame::GuestExited {
            exit_code,
            degraded_detach,
            ran_startup_check,
        } => {
            buf.extend_from_slice(&exit_code.to_le_bytes());
            buf.push(u8::from(*degraded_detach));
            buf.push(u8::from(*ran_startup_check));
            TAG_GUEST_EXITED
        }
        LinkFrame::HostShutdown => TAG_HOST_SHUTDOWN,
        LinkFrame::StreamOpen { .. }
        | LinkFrame::StreamOpened { .. }
        | LinkFrame::StreamData { .. }
        | LinkFrame::StreamHalfClose { .. }
        | LinkFrame::StreamReset { .. } => encode_stream_frame(&mut buf, frame)?,
    };
    Ok((tag, buf))
}

fn encode_stream_frame(buf: &mut Vec<u8>, frame: &LinkFrame) -> Result<u8, LinkError> {
    match frame {
        LinkFrame::StreamOpen { stream_id } => {
            buf.extend_from_slice(&stream_id.to_le_bytes());
            Ok(TAG_STREAM_OPEN)
        }
        LinkFrame::StreamOpened { stream_id } => {
            buf.extend_from_slice(&stream_id.to_le_bytes());
            Ok(TAG_STREAM_OPENED)
        }
        LinkFrame::StreamData { stream_id, data } => {
            if data.len() > MAX_STREAM_CHUNK_BYTES {
                return Err(LinkError::FrameTooLarge(data.len()));
            }
            buf.extend_from_slice(&stream_id.to_le_bytes());
            put_bytes(buf, data)?;
            Ok(TAG_STREAM_DATA)
        }
        LinkFrame::StreamHalfClose { stream_id } => {
            buf.extend_from_slice(&stream_id.to_le_bytes());
            Ok(TAG_STREAM_HALF_CLOSE)
        }
        LinkFrame::StreamReset { stream_id } => {
            buf.extend_from_slice(&stream_id.to_le_bytes());
            Ok(TAG_STREAM_RESET)
        }
        LinkFrame::GuestReady { .. }
        | LinkFrame::SessionStart(_)
        | LinkFrame::FileRequest(_)
        | LinkFrame::FileReply(_)
        | LinkFrame::GuestExited { .. }
        | LinkFrame::HostShutdown => Err(LinkError::ProtocolViolation("non-stream frame")),
    }
}

fn decode_frame_payload(tag: u8, payload: &[u8]) -> Result<LinkFrame, LinkError> {
    let mut rd = Cursor::new(payload);
    let frame = match tag {
        TAG_GUEST_READY => {
            let protocol_version = rd.u16()?;
            let helper_uid = rd.u32()?;
            let helper_gid = rd.u32()?;
            LinkFrame::GuestReady {
                protocol_version,
                helper_uid,
                helper_gid,
            }
        }
        TAG_SESSION_START => LinkFrame::SessionStart(decode_session_start(&mut rd)?),
        TAG_FILE_REQUEST => LinkFrame::FileRequest(decode_file_request(&mut rd)?),
        TAG_FILE_REPLY => LinkFrame::FileReply(decode_file_reply(&mut rd)?),
        TAG_STREAM_OPEN => LinkFrame::StreamOpen {
            stream_id: rd.u32()?,
        },
        TAG_STREAM_OPENED => LinkFrame::StreamOpened {
            stream_id: rd.u32()?,
        },
        TAG_STREAM_DATA => {
            let stream_id = rd.u32()?;
            let data = rd.bytes(MAX_STREAM_CHUNK_BYTES)?;
            LinkFrame::StreamData { stream_id, data }
        }
        TAG_STREAM_HALF_CLOSE => LinkFrame::StreamHalfClose {
            stream_id: rd.u32()?,
        },
        TAG_STREAM_RESET => LinkFrame::StreamReset {
            stream_id: rd.u32()?,
        },
        TAG_GUEST_EXITED => {
            let exit_code = rd.i32()?;
            let degraded_detach = rd.bool()?;
            let ran_startup_check = rd.bool()?;
            LinkFrame::GuestExited {
                exit_code,
                degraded_detach,
                ran_startup_check,
            }
        }
        TAG_HOST_SHUTDOWN => LinkFrame::HostShutdown,
        other => return Err(LinkError::UnknownTag(other)),
    };
    rd.ensure_eof()?;
    Ok(frame)
}

fn encode_session_start(buf: &mut Vec<u8>, spec: &GuestSessionStart) -> Result<(), LinkError> {
    buf.push(u8::from(spec.read_only_mount));
    buf.push(u8::from(spec.with_endpoint));
    buf.push(u8::from(spec.with_terminal));
    buf.push(u8::from(spec.install_git_refusal_shim));
    put_pairs(buf, &spec.env_pairs, MAX_LINK_ENV_COUNT)?;
    put_pairs(buf, &spec.passed_env, MAX_LINK_ENV_COUNT)?;
    put_strings(buf, &spec.program_dirs, MAX_LINK_ENV_COUNT)?;
    put_strings(buf, &spec.command, MAX_LINK_ARGV_COUNT)?;
    Ok(())
}

fn decode_session_start(rd: &mut Cursor<'_>) -> Result<GuestSessionStart, LinkError> {
    let read_only_mount = rd.bool()?;
    let with_endpoint = rd.bool()?;
    let with_terminal = rd.bool()?;
    let install_git_refusal_shim = rd.bool()?;
    let env_pairs = rd.pairs(MAX_LINK_ENV_COUNT)?;
    let passed_env = rd.pairs(MAX_LINK_ENV_COUNT)?;
    let program_dirs = rd.strings(MAX_LINK_ENV_COUNT)?;
    let command = rd.strings(MAX_LINK_ARGV_COUNT)?;
    if command.is_empty() {
        return Err(LinkError::MalformedPayload("empty guest command"));
    }
    Ok(GuestSessionStart {
        read_only_mount,
        with_endpoint,
        with_terminal,
        install_git_refusal_shim,
        env_pairs,
        passed_env,
        program_dirs,
        command,
    })
}

fn encode_file_request(buf: &mut Vec<u8>, req: &FileOpRequest) -> Result<(), LinkError> {
    match req {
        FileOpRequest::Lookup { parent_ino, name } => {
            put_op_u64_str(buf, OP_LOOKUP, *parent_ino, name)
        }
        FileOpRequest::GetAttr { ino, fh } => {
            buf.push(OP_GETATTR);
            buf.extend_from_slice(&ino.to_le_bytes());
            put_opt_u64(buf, *fh);
            Ok(())
        }
        FileOpRequest::Open {
            ino,
            writable,
            truncate,
            append,
        } => put_open_op(buf, *ino, *writable, *truncate, *append),
        FileOpRequest::OpenDir { ino } => {
            buf.push(OP_OPENDIR);
            buf.extend_from_slice(&ino.to_le_bytes());
            Ok(())
        }
        FileOpRequest::Read {
            ino,
            fh,
            offset,
            size,
        } => put_read_op(buf, *ino, *fh, *offset, *size),
        FileOpRequest::ReadDir { ino, fh, offset } => {
            buf.push(OP_READDIR);
            put_u64_triple(buf, *ino, *fh, *offset);
            Ok(())
        }
        FileOpRequest::Fsync { ino, fh } => {
            buf.push(OP_FSYNC);
            put_u64_pair(buf, *ino, *fh);
            Ok(())
        }
        FileOpRequest::Release { ino, fh } => {
            buf.push(OP_RELEASE);
            put_u64_pair(buf, *ino, *fh);
            Ok(())
        }
        FileOpRequest::Mutate(mutation) => encode_mutation_request(buf, mutation),
    }
}

fn encode_mutation_request(buf: &mut Vec<u8>, mutation: &FileMutation) -> Result<(), LinkError> {
    match mutation {
        FileMutation::Create {
            parent_ino,
            name,
            mode,
            append,
        } => put_create_op(buf, *parent_ino, name, *mode, *append),
        FileMutation::Mkdir { parent_ino, name } => {
            put_op_u64_str(buf, OP_MKDIR, *parent_ino, name)
        }
        FileMutation::Write {
            ino,
            fh,
            offset,
            data,
        } => {
            if data.len() > MAX_LINK_FILE_IO_BYTES {
                return Err(LinkError::FrameTooLarge(data.len()));
            }
            buf.push(OP_WRITE);
            put_u64_triple(buf, *ino, *fh, *offset);
            put_bytes(buf, data)
        }
        FileMutation::SetAttr {
            ino,
            fh,
            size,
            mode,
        } => put_setattr_op(buf, *ino, *fh, *size, *mode),
        FileMutation::Unlink { parent_ino, name } => {
            put_op_u64_str(buf, OP_UNLINK, *parent_ino, name)
        }
        FileMutation::Rmdir { parent_ino, name } => {
            put_op_u64_str(buf, OP_RMDIR, *parent_ino, name)
        }
        FileMutation::Rename {
            parent_ino,
            name,
            new_parent_ino,
            new_name,
            no_replace,
        } => put_rename_op(
            buf,
            *parent_ino,
            name,
            *new_parent_ino,
            new_name,
            *no_replace,
        ),
    }
}

fn put_open_op(
    buf: &mut Vec<u8>,
    ino: u64,
    writable: bool,
    truncate: bool,
    append: bool,
) -> Result<(), LinkError> {
    buf.push(OP_OPEN);
    buf.extend_from_slice(&ino.to_le_bytes());
    buf.extend_from_slice(&[u8::from(writable), u8::from(truncate), u8::from(append)]);
    Ok(())
}

fn put_read_op(
    buf: &mut Vec<u8>,
    ino: u64,
    fh: u64,
    offset: u64,
    size: u32,
) -> Result<(), LinkError> {
    buf.push(OP_READ);
    put_u64_triple(buf, ino, fh, offset);
    buf.extend_from_slice(&size.to_le_bytes());
    Ok(())
}

fn put_create_op(
    buf: &mut Vec<u8>,
    parent_ino: u64,
    name: &str,
    mode: u32,
    append: bool,
) -> Result<(), LinkError> {
    put_op_u64_str(buf, OP_CREATE, parent_ino, name)?;
    buf.extend_from_slice(&mode.to_le_bytes());
    buf.push(u8::from(append));
    Ok(())
}

fn put_setattr_op(
    buf: &mut Vec<u8>,
    ino: u64,
    fh: Option<u64>,
    size: Option<u64>,
    mode: Option<u32>,
) -> Result<(), LinkError> {
    buf.push(OP_SETATTR);
    buf.extend_from_slice(&ino.to_le_bytes());
    put_opt_u64(buf, fh);
    put_opt_u64(buf, size);
    put_opt_u32(buf, mode);
    Ok(())
}

fn put_rename_op(
    buf: &mut Vec<u8>,
    parent_ino: u64,
    name: &str,
    new_parent_ino: u64,
    new_name: &str,
    no_replace: bool,
) -> Result<(), LinkError> {
    put_op_u64_str(buf, OP_RENAME, parent_ino, name)?;
    buf.extend_from_slice(&new_parent_ino.to_le_bytes());
    put_str(buf, new_name)?;
    buf.push(u8::from(no_replace));
    Ok(())
}

fn put_op_u64_str(buf: &mut Vec<u8>, op: u8, id: u64, name: &str) -> Result<(), LinkError> {
    buf.push(op);
    buf.extend_from_slice(&id.to_le_bytes());
    put_str(buf, name)
}

fn decode_file_request(rd: &mut Cursor<'_>) -> Result<FileOpRequest, LinkError> {
    let op = rd.u8()?;
    match op {
        OP_LOOKUP => Ok(FileOpRequest::Lookup {
            parent_ino: rd.u64()?,
            name: rd.string()?,
        }),
        OP_GETATTR => Ok(FileOpRequest::GetAttr {
            ino: rd.u64()?,
            fh: rd.opt_u64()?,
        }),
        OP_OPEN => Ok(FileOpRequest::Open {
            ino: rd.u64()?,
            writable: rd.bool()?,
            truncate: rd.bool()?,
            append: rd.bool()?,
        }),
        OP_OPENDIR => Ok(FileOpRequest::OpenDir { ino: rd.u64()? }),
        OP_READ => Ok(FileOpRequest::Read {
            ino: rd.u64()?,
            fh: rd.u64()?,
            offset: rd.u64()?,
            size: rd.u32()?,
        }),
        OP_READDIR => Ok(FileOpRequest::ReadDir {
            ino: rd.u64()?,
            fh: rd.u64()?,
            offset: rd.u64()?,
        }),
        OP_FSYNC => Ok(FileOpRequest::Fsync {
            ino: rd.u64()?,
            fh: rd.u64()?,
        }),
        OP_RELEASE => Ok(FileOpRequest::Release {
            ino: rd.u64()?,
            fh: rd.u64()?,
        }),
        other => decode_write_file_request(other, rd),
    }
}

fn decode_write_file_request(op: u8, rd: &mut Cursor<'_>) -> Result<FileOpRequest, LinkError> {
    let mutation = match op {
        OP_CREATE => FileMutation::Create {
            parent_ino: rd.u64()?,
            name: rd.string()?,
            mode: rd.u32()?,
            append: rd.bool()?,
        },
        OP_MKDIR => FileMutation::Mkdir {
            parent_ino: rd.u64()?,
            name: rd.string()?,
        },
        OP_WRITE => FileMutation::Write {
            ino: rd.u64()?,
            fh: rd.u64()?,
            offset: rd.u64()?,
            data: rd.bytes(MAX_LINK_FILE_IO_BYTES)?,
        },
        OP_SETATTR => FileMutation::SetAttr {
            ino: rd.u64()?,
            fh: rd.opt_u64()?,
            size: rd.opt_u64()?,
            mode: rd.opt_u32()?,
        },
        OP_UNLINK => FileMutation::Unlink {
            parent_ino: rd.u64()?,
            name: rd.string()?,
        },
        OP_RMDIR => FileMutation::Rmdir {
            parent_ino: rd.u64()?,
            name: rd.string()?,
        },
        OP_RENAME => FileMutation::Rename {
            parent_ino: rd.u64()?,
            name: rd.string()?,
            new_parent_ino: rd.u64()?,
            new_name: rd.string()?,
            no_replace: rd.bool()?,
        },
        _ => return Err(LinkError::MalformedPayload("unknown file op code")),
    };
    Ok(FileOpRequest::Mutate(mutation))
}

fn encode_file_reply(
    buf: &mut Vec<u8>,
    reply: &Result<FileOpReply, VfsFault>,
) -> Result<(), LinkError> {
    match reply {
        Ok(ok) => {
            buf.push(0);
            encode_ok_file_reply(buf, ok)
        }
        Err(fault) => {
            buf.push(1);
            buf.push(encode_fault(*fault));
            Ok(())
        }
    }
}

fn encode_ok_file_reply(buf: &mut Vec<u8>, ok: &FileOpReply) -> Result<(), LinkError> {
    match ok {
        FileOpReply::Entry { attr, generation } => {
            buf.push(REPLY_ENTRY);
            put_attr(buf, *attr);
            buf.extend_from_slice(&generation.to_le_bytes());
        }
        FileOpReply::Attr { attr } => {
            buf.push(REPLY_ATTR);
            put_attr(buf, *attr);
        }
        FileOpReply::Opened { fh } => {
            buf.push(REPLY_OPENED);
            buf.extend_from_slice(&fh.to_le_bytes());
        }
        FileOpReply::Created {
            attr,
            fh,
            generation,
        } => {
            buf.push(REPLY_CREATED);
            put_attr(buf, *attr);
            put_u64_pair(buf, *fh, *generation);
        }
        FileOpReply::Data { bytes } => {
            buf.push(REPLY_DATA);
            put_bytes(buf, bytes)?;
        }
        FileOpReply::DirEntries { entries } => encode_dir_entries_reply(buf, entries)?,
        FileOpReply::Written { count } => {
            buf.push(REPLY_WRITTEN);
            buf.extend_from_slice(&count.to_le_bytes());
        }
        FileOpReply::Empty => buf.push(REPLY_EMPTY),
    }
    Ok(())
}

fn encode_dir_entries_reply(buf: &mut Vec<u8>, entries: &[VfsDirEntry]) -> Result<(), LinkError> {
    buf.push(REPLY_DIR_ENTRIES);
    if entries.len() > MAX_LINK_DIR_ENTRIES {
        return Err(LinkError::FrameTooLarge(entries.len()));
    }
    buf.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        put_str(buf, &entry.name)?;
        buf.extend_from_slice(&entry.ino.to_le_bytes());
        buf.push(encode_node_kind(entry.kind));
    }
    Ok(())
}

fn put_u64_pair(buf: &mut Vec<u8>, a: u64, b: u64) {
    buf.extend_from_slice(&a.to_le_bytes());
    buf.extend_from_slice(&b.to_le_bytes());
}

fn put_u64_triple(buf: &mut Vec<u8>, a: u64, b: u64, c: u64) {
    put_u64_pair(buf, a, b);
    buf.extend_from_slice(&c.to_le_bytes());
}

fn decode_file_reply(rd: &mut Cursor<'_>) -> Result<Result<FileOpReply, VfsFault>, LinkError> {
    let status = rd.u8()?;
    match status {
        0 => {
            let kind = rd.u8()?;
            let ok = match kind {
                REPLY_ENTRY => FileOpReply::Entry {
                    attr: rd.attr()?,
                    generation: rd.u64()?,
                },
                REPLY_ATTR => FileOpReply::Attr { attr: rd.attr()? },
                REPLY_OPENED => FileOpReply::Opened { fh: rd.u64()? },
                REPLY_CREATED => FileOpReply::Created {
                    attr: rd.attr()?,
                    fh: rd.u64()?,
                    generation: rd.u64()?,
                },
                REPLY_DATA => FileOpReply::Data {
                    bytes: rd.bytes(MAX_LINK_FILE_IO_BYTES)?,
                },
                REPLY_DIR_ENTRIES => {
                    let count = rd.u32()? as usize;
                    if count > MAX_LINK_DIR_ENTRIES {
                        return Err(LinkError::FrameTooLarge(count));
                    }
                    let mut entries = Vec::with_capacity(count.min(256));
                    for _ in 0..count {
                        let name = rd.string()?;
                        let ino = rd.u64()?;
                        let kind = decode_node_kind(rd.u8()?)?;
                        entries.push(VfsDirEntry { name, ino, kind });
                    }
                    FileOpReply::DirEntries { entries }
                }
                REPLY_WRITTEN => FileOpReply::Written { count: rd.u32()? },
                REPLY_EMPTY => FileOpReply::Empty,
                _ => return Err(LinkError::MalformedPayload("unknown file reply kind")),
            };
            Ok(Ok(ok))
        }
        1 => Ok(Err(decode_fault(rd.u8()?)?)),
        _ => Err(LinkError::MalformedPayload("invalid file reply status")),
    }
}

const fn encode_node_kind(kind: VfsNodeKind) -> u8 {
    match kind {
        VfsNodeKind::Directory => 1,
        VfsNodeKind::File => 2,
    }
}

fn decode_node_kind(raw: u8) -> Result<VfsNodeKind, LinkError> {
    match raw {
        1 => Ok(VfsNodeKind::Directory),
        2 => Ok(VfsNodeKind::File),
        _ => Err(LinkError::MalformedPayload("invalid VfsNodeKind")),
    }
}

const fn encode_fault(fault: VfsFault) -> u8 {
    match fault {
        VfsFault::Denied => 1,
        VfsFault::Missing => 2,
        VfsFault::Exists => 3,
        VfsFault::IsDirectory => 4,
        VfsFault::NotDirectory => 5,
        VfsFault::NonEmpty => 6,
        VfsFault::ReadOnlyFs => 7,
        VfsFault::Frozen => 8,
        VfsFault::NoSpace => 9,
        VfsFault::Stale => 10,
        VfsFault::Invalid => 11,
        VfsFault::Limit => 12,
        VfsFault::Unavailable => 13,
        VfsFault::Uncertain => 14,
        VfsFault::ExecutionFailed => 15,
    }
}

fn decode_fault(raw: u8) -> Result<VfsFault, LinkError> {
    match raw {
        1 => Ok(VfsFault::Denied),
        2 => Ok(VfsFault::Missing),
        3 => Ok(VfsFault::Exists),
        4 => Ok(VfsFault::IsDirectory),
        5 => Ok(VfsFault::NotDirectory),
        6 => Ok(VfsFault::NonEmpty),
        7 => Ok(VfsFault::ReadOnlyFs),
        8 => Ok(VfsFault::Frozen),
        9 => Ok(VfsFault::NoSpace),
        10 => Ok(VfsFault::Stale),
        11 => Ok(VfsFault::Invalid),
        12 => Ok(VfsFault::Limit),
        13 => Ok(VfsFault::Unavailable),
        14 => Ok(VfsFault::Uncertain),
        15 => Ok(VfsFault::ExecutionFailed),
        _ => Err(LinkError::MalformedPayload("invalid VfsFault code")),
    }
}

fn put_attr(buf: &mut Vec<u8>, attr: VfsAttr) {
    buf.extend_from_slice(&attr.ino.to_le_bytes());
    buf.push(encode_node_kind(attr.kind));
    buf.extend_from_slice(&attr.size.to_le_bytes());
    buf.extend_from_slice(&attr.perm.to_le_bytes());
}

fn put_opt_u64(buf: &mut Vec<u8>, value: Option<u64>) {
    match value {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        None => buf.push(0),
    }
}

fn put_opt_u32(buf: &mut Vec<u8>, value: Option<u32>) {
    match value {
        Some(v) => {
            buf.push(1);
            buf.extend_from_slice(&v.to_le_bytes());
        }
        None => buf.push(0),
    }
}

fn put_bytes(buf: &mut Vec<u8>, data: &[u8]) -> Result<(), LinkError> {
    if data.len() > MAX_LINK_FRAME_BYTES {
        return Err(LinkError::FrameTooLarge(data.len()));
    }
    let len = u32::try_from(data.len()).map_err(|_| LinkError::FrameTooLarge(data.len()))?;
    buf.extend_from_slice(&len.to_le_bytes());
    buf.extend_from_slice(data);
    Ok(())
}

fn put_str(buf: &mut Vec<u8>, s: &str) -> Result<(), LinkError> {
    if s.len() > MAX_LINK_STRING_BYTES {
        return Err(LinkError::FrameTooLarge(s.len()));
    }
    put_bytes(buf, s.as_bytes())
}

fn put_strings(buf: &mut Vec<u8>, items: &[String], max_count: usize) -> Result<(), LinkError> {
    if items.len() > max_count {
        return Err(LinkError::FrameTooLarge(items.len()));
    }
    buf.extend_from_slice(&(items.len() as u32).to_le_bytes());
    for item in items {
        put_str(buf, item)?;
    }
    Ok(())
}

fn put_pairs(
    buf: &mut Vec<u8>,
    pairs: &[(String, String)],
    max_count: usize,
) -> Result<(), LinkError> {
    if pairs.len() > max_count {
        return Err(LinkError::FrameTooLarge(pairs.len()));
    }
    buf.extend_from_slice(&(pairs.len() as u32).to_le_bytes());
    for (k, v) in pairs {
        put_str(buf, k)?;
        put_str(buf, v)?;
    }
    Ok(())
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], LinkError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(LinkError::MalformedPayload("length overflow"))?;
        if end > self.buf.len() {
            return Err(LinkError::MalformedPayload("truncated payload"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn ensure_eof(&self) -> Result<(), LinkError> {
        if self.pos != self.buf.len() {
            return Err(LinkError::TrailingBytes);
        }
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, LinkError> {
        Ok(self.take(1)?[0])
    }

    fn bool(&mut self) -> Result<bool, LinkError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(LinkError::MalformedPayload("invalid boolean byte")),
        }
    }

    fn u16(&mut self) -> Result<u16, LinkError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, LinkError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn i32(&mut self) -> Result<i32, LinkError> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn u64(&mut self) -> Result<u64, LinkError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }

    fn opt_u64(&mut self) -> Result<Option<u64>, LinkError> {
        if self.bool()? {
            Ok(Some(self.u64()?))
        } else {
            Ok(None)
        }
    }

    fn opt_u32(&mut self) -> Result<Option<u32>, LinkError> {
        if self.bool()? {
            Ok(Some(self.u32()?))
        } else {
            Ok(None)
        }
    }

    fn bytes(&mut self, max_len: usize) -> Result<Vec<u8>, LinkError> {
        let len = self.u32()? as usize;
        if len > max_len {
            return Err(LinkError::FrameTooLarge(len));
        }
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self) -> Result<String, LinkError> {
        let raw = self.bytes(MAX_LINK_STRING_BYTES)?;
        String::from_utf8(raw).map_err(|_| LinkError::MalformedPayload("invalid UTF-8 string"))
    }

    fn strings(&mut self, max_count: usize) -> Result<Vec<String>, LinkError> {
        let count = self.u32()? as usize;
        if count > max_count {
            return Err(LinkError::FrameTooLarge(count));
        }
        let mut out = Vec::with_capacity(count.min(32));
        for _ in 0..count {
            out.push(self.string()?);
        }
        Ok(out)
    }

    fn pairs(&mut self, max_count: usize) -> Result<Vec<(String, String)>, LinkError> {
        let count = self.u32()? as usize;
        if count > max_count {
            return Err(LinkError::FrameTooLarge(count));
        }
        let mut out = Vec::with_capacity(count.min(32));
        for _ in 0..count {
            let k = self.string()?;
            let v = self.string()?;
            out.push((k, v));
        }
        Ok(out)
    }

    fn attr(&mut self) -> Result<VfsAttr, LinkError> {
        Ok(VfsAttr {
            ino: self.u64()?,
            kind: decode_node_kind(self.u8()?)?,
            size: self.u64()?,
            perm: self.u16()?,
        })
    }
}
