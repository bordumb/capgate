import Foundation
import Darwin

let cglkMagic: [UInt8] = [0x43, 0x47, 0x4C, 0x4B, 0x01] // "CGLK\x01"
let cglkProtocolVersion: UInt16 = 1
let cglkHeaderBytes = 18
let cglkMaxFileIoBytes = 256 * 1024
let cglkMaxFrameBytes = cglkMaxFileIoBytes + 4096

let tagGuestReady: UInt8 = 0x01
let tagSessionStart: UInt8 = 0x02
let tagFileRequest: UInt8 = 0x10
let tagFileReply: UInt8 = 0x11
let tagGuestExited: UInt8 = 0x40
let tagHostShutdown: UInt8 = 0x41

let opLookup: UInt8 = 0x01
let opGetAttr: UInt8 = 0x02
let opOpen: UInt8 = 0x03
let opOpenDir: UInt8 = 0x04
let opRead: UInt8 = 0x05
let opReadDir: UInt8 = 0x06
let opCreate: UInt8 = 0x07
let opMkdir: UInt8 = 0x08
let opWrite: UInt8 = 0x09
let opSetAttr: UInt8 = 0x0A
let opUnlink: UInt8 = 0x0B
let opRmdir: UInt8 = 0x0C
let opRename: UInt8 = 0x0D
let opFsync: UInt8 = 0x0E
let opRelease: UInt8 = 0x0F

let replyEntry: UInt8 = 0x01
let replyAttr: UInt8 = 0x02
let replyOpened: UInt8 = 0x03
let replyCreated: UInt8 = 0x04
let replyData: UInt8 = 0x05
let replyDirEntries: UInt8 = 0x06
let replyWritten: UInt8 = 0x07
let replyEmpty: UInt8 = 0x08

struct CglkAttr {
    let ino: UInt64
    let isDir: Bool
    let size: UInt64
    let perm: UInt16
}

struct CglkDirEntry {
    let name: String
    let ino: UInt64
    let isDir: Bool
}

enum CglkError: Error {
    case posix(Int32)
    case transport(String)

    var posixCode: Int32 {
        switch self {
        case .posix(let code): return code
        case .transport: return EIO
        }
    }
}

private func mapVfsFaultToPosix(_ raw: UInt8) -> Int32 {
    switch raw {
    case 1: return EACCES    // Denied
    case 2: return ENOENT    // Missing
    case 3: return EEXIST    // Exists
    case 4: return EISDIR    // IsDirectory
    case 5: return ENOTDIR   // NotDirectory
    case 6: return ENOTEMPTY // NonEmpty
    case 7: return EROFS     // ReadOnlyFs
    case 8: return EROFS     // Frozen
    case 9: return ENOSPC    // NoSpace
    case 10: return ESTALE   // Stale
    case 11: return EINVAL   // Invalid
    case 12: return EFBIG    // Limit
    default: return EIO      // Unavailable / Uncertain / ExecutionFailed
    }
}

private struct ByteWriter {
    var data = Data()

    mutating func u8(_ v: UInt8) { data.append(v) }
    mutating func bool(_ v: Bool) { data.append(v ? 1 : 0) }
    mutating func u16(_ v: UInt16) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
    mutating func u32(_ v: UInt32) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
    mutating func i32(_ v: Int32) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
    mutating func u64(_ v: UInt64) {
        var le = v.littleEndian
        withUnsafeBytes(of: &le) { data.append(contentsOf: $0) }
    }
    mutating func optU64(_ v: UInt64?) {
        if let val = v {
            u8(1)
            u64(val)
        } else {
            u8(0)
        }
    }
    mutating func optU32(_ v: UInt32?) {
        if let val = v {
            u8(1)
            u32(val)
        } else {
            u8(0)
        }
    }
    mutating func bytes(_ b: Data) {
        u32(UInt32(b.count))
        data.append(b)
    }
    mutating func string(_ s: String) {
        bytes(Data(s.utf8))
    }
}

private struct ByteReader {
    let data: Data
    var offset: Int = 0

    mutating func take(_ n: Int) throws -> Data {
        guard n >= 0, offset + n <= data.count else {
            throw CglkError.transport("truncated CGLK payload")
        }
        let slice = data.subdata(in: offset..<(offset + n))
        offset += n
        return slice
    }

    mutating func u8() throws -> UInt8 {
        let b = try take(1)
        return b[0]
    }

    mutating func u16() throws -> UInt16 {
        let b = try take(2)
        return UInt16(b[0]) | (UInt16(b[1]) << 8)
    }

    mutating func u32() throws -> UInt32 {
        let b = try take(4)
        return UInt32(b[0])
            | (UInt32(b[1]) << 8)
            | (UInt32(b[2]) << 16)
            | (UInt32(b[3]) << 24)
    }

    mutating func u64() throws -> UInt64 {
        let lo = UInt64(try u32())
        let hi = UInt64(try u32())
        return lo | (hi << 32)
    }

    mutating func bytes() throws -> Data {
        let len = Int(try u32())
        guard len <= cglkMaxFrameBytes else {
            throw CglkError.transport("oversized bytes field")
        }
        return try take(len)
    }

    mutating func string() throws -> String {
        let raw = try bytes()
        guard let str = String(data: raw, encoding: .utf8) else {
            throw CglkError.transport("invalid UTF-8 string")
        }
        return str
    }

    mutating func attr() throws -> CglkAttr {
        let ino = try u64()
        let kind = try u8()
        let size = try u64()
        let perm = try u16()
        guard kind == 1 || kind == 2 else {
            throw CglkError.transport("invalid VfsNodeKind \(kind)")
        }
        return CglkAttr(ino: ino, isDir: kind == 1, size: size, perm: perm)
    }

    func ensureEof() throws {
        if offset != data.count {
            throw CglkError.transport("trailing bytes in CGLK reply")
        }
    }
}

/// Thread-safe synchronous client for one host `SingleAcceptLinkServer` Unix socket.
final class CglkClient {
    private let lock = NSLock()
    private var fd: Int32
    private var nextReqId: UInt64 = 1
    let readOnlyMount: Bool

    init(loopbackPort: UInt16, authToken: Data) throws {
        guard authToken.count == 32 else {
            throw CglkError.transport("auth token must be 32 bytes")
        }
        let sfd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard sfd >= 0 else {
            throw CglkError.posix(errno)
        }
        var one: Int32 = 1
        _ = setsockopt(sfd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = setsockopt(sfd, IPPROTO_TCP, TCP_NODELAY, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = loopbackPort.bigEndian
        addr.sin_addr = in_addr(s_addr: UInt32(0x7F00_0001).bigEndian)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(sfd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard rc == 0 else {
            let err = errno
            Darwin.close(sfd)
            throw CglkError.posix(err)
        }
        self.fd = sfd

        // Authenticate with the per-session 256-bit host token before sending GuestReady.
        try Self.writeAll(fd: sfd, data: authToken)

        // Send GuestReady and receive SessionStart.
        var ready = ByteWriter()
        ready.u16(cglkProtocolVersion)
        ready.u32(getuid())
        ready.u32(getgid())
        try Self.writeFrame(fd: sfd, tag: tagGuestReady, reqId: 0, payload: ready.data)

        let (_, tag, payload) = try Self.readFrame(fd: sfd)
        guard tag == tagSessionStart, !payload.isEmpty else {
            Darwin.close(sfd)
            throw CglkError.transport("expected SessionStart after GuestReady")
        }
        self.readOnlyMount = payload[0] != 0
    }

    deinit {
        closeClean(sendExited: false)
    }

    func closeClean(sendExited: Bool) {
        lock.lock()
        let cur = fd
        fd = -1
        if cur >= 0 {
            if sendExited {
                var w = ByteWriter()
                w.i32(0)
                w.bool(false) // degraded_detach
                w.bool(false) // ran_startup_check
                try? Self.writeFrame(fd: cur, tag: tagGuestExited, reqId: 0, payload: w.data)
            }
            Darwin.close(cur)
        }
        lock.unlock()
    }

    private func sendFileOp(_ payload: Data) throws -> ByteReader {
        lock.lock()
        defer { lock.unlock() }
        guard fd >= 0 else {
            throw CglkError.posix(EIO)
        }
        let reqId = nextReqId
        nextReqId += 1
        try Self.writeFrame(fd: fd, tag: tagFileRequest, reqId: reqId, payload: payload)
        while true {
            let (gotId, tag, body) = try Self.readFrame(fd: fd)
            if tag == tagHostShutdown {
                continue
            }
            guard tag == tagFileReply, gotId == reqId else {
                throw CglkError.transport("unexpected reply tag=\(tag) id=\(gotId) expected=\(reqId)")
            }
            var rd = ByteReader(data: body)
            let status = try rd.u8()
            if status == 1 {
                let fault = try rd.u8()
                try rd.ensureEof()
                throw CglkError.posix(mapVfsFaultToPosix(fault))
            }
            guard status == 0 else {
                throw CglkError.transport("invalid file reply status \(status)")
            }
            return rd
        }
    }

    func lookup(parentIno: UInt64, name: String) throws -> CglkAttr {
        var w = ByteWriter()
        w.u8(opLookup)
        w.u64(parentIno)
        w.string(name)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEntry else { throw CglkError.transport("expected REPLY_ENTRY") }
        let attr = try rd.attr()
        _ = try rd.u64() // generation
        try rd.ensureEof()
        return attr
    }

    func getattr(ino: UInt64, fh: UInt64? = nil) throws -> CglkAttr {
        var w = ByteWriter()
        w.u8(opGetAttr)
        w.u64(ino)
        w.optU64(fh)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyAttr else { throw CglkError.transport("expected REPLY_ATTR") }
        let attr = try rd.attr()
        try rd.ensureEof()
        return attr
    }

    func open(ino: UInt64, writable: Bool, truncate: Bool = false, append: Bool = false) throws -> UInt64 {
        var w = ByteWriter()
        w.u8(opOpen)
        w.u64(ino)
        w.bool(writable)
        w.bool(truncate)
        w.bool(append)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyOpened else { throw CglkError.transport("expected REPLY_OPENED") }
        let fh = try rd.u64()
        try rd.ensureEof()
        return fh
    }

    func openDir(ino: UInt64) throws -> UInt64 {
        var w = ByteWriter()
        w.u8(opOpenDir)
        w.u64(ino)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyOpened else { throw CglkError.transport("expected REPLY_OPENED") }
        let fh = try rd.u64()
        try rd.ensureEof()
        return fh
    }

    func read(ino: UInt64, fh: UInt64, offset: UInt64, size: UInt32) throws -> Data {
        var w = ByteWriter()
        w.u8(opRead)
        w.u64(ino)
        w.u64(fh)
        w.u64(offset)
        w.u32(min(size, UInt32(cglkMaxFileIoBytes)))
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyData else { throw CglkError.transport("expected REPLY_DATA") }
        let data = try rd.bytes()
        try rd.ensureEof()
        return data
    }

    func readDir(ino: UInt64, fh: UInt64, offset: UInt64) throws -> [CglkDirEntry] {
        var w = ByteWriter()
        w.u8(opReadDir)
        w.u64(ino)
        w.u64(fh)
        w.u64(offset)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyDirEntries else { throw CglkError.transport("expected REPLY_DIR_ENTRIES") }
        let count = Int(try rd.u32())
        var out: [CglkDirEntry] = []
        out.reserveCapacity(min(count, 256))
        for _ in 0..<count {
            let name = try rd.string()
            let childIno = try rd.u64()
            let kind = try rd.u8()
            out.append(CglkDirEntry(name: name, ino: childIno, isDir: kind == 1))
        }
        try rd.ensureEof()
        return out
    }

    func createFile(parentIno: UInt64, name: String, mode: UInt32) throws -> (CglkAttr, UInt64) {
        var w = ByteWriter()
        w.u8(opCreate)
        w.u64(parentIno)
        w.string(name)
        w.u32(mode)
        w.bool(false)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyCreated else { throw CglkError.transport("expected REPLY_CREATED") }
        let attr = try rd.attr()
        let fh = try rd.u64()
        _ = try rd.u64() // generation
        try rd.ensureEof()
        return (attr, fh)
    }

    func mkdir(parentIno: UInt64, name: String) throws -> CglkAttr {
        var w = ByteWriter()
        w.u8(opMkdir)
        w.u64(parentIno)
        w.string(name)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEntry else { throw CglkError.transport("expected REPLY_ENTRY") }
        let attr = try rd.attr()
        _ = try rd.u64()
        try rd.ensureEof()
        return attr
    }

    func write(ino: UInt64, fh: UInt64, offset: UInt64, data: Data) throws -> UInt32 {
        var w = ByteWriter()
        w.u8(opWrite)
        w.u64(ino)
        w.u64(fh)
        w.u64(offset)
        w.bytes(data)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyWritten else { throw CglkError.transport("expected REPLY_WRITTEN") }
        let count = try rd.u32()
        try rd.ensureEof()
        return count
    }

    func setattr(ino: UInt64, fh: UInt64?, size: UInt64?, mode: UInt32?) throws -> CglkAttr {
        var w = ByteWriter()
        w.u8(opSetAttr)
        w.u64(ino)
        w.optU64(fh)
        w.optU64(size)
        w.optU32(mode)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyAttr else { throw CglkError.transport("expected REPLY_ATTR") }
        let attr = try rd.attr()
        try rd.ensureEof()
        return attr
    }

    func unlink(parentIno: UInt64, name: String) throws {
        var w = ByteWriter()
        w.u8(opUnlink)
        w.u64(parentIno)
        w.string(name)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEmpty else { throw CglkError.transport("expected REPLY_EMPTY") }
        try rd.ensureEof()
    }

    func rmdir(parentIno: UInt64, name: String) throws {
        var w = ByteWriter()
        w.u8(opRmdir)
        w.u64(parentIno)
        w.string(name)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEmpty else { throw CglkError.transport("expected REPLY_EMPTY") }
        try rd.ensureEof()
    }

    func rename(parentIno: UInt64, name: String, newParentIno: UInt64, newName: String) throws {
        var w = ByteWriter()
        w.u8(opRename)
        w.u64(parentIno)
        w.string(name)
        w.u64(newParentIno)
        w.string(newName)
        w.bool(false)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEmpty else { throw CglkError.transport("expected REPLY_EMPTY") }
        try rd.ensureEof()
    }

    func fsync(ino: UInt64, fh: UInt64) throws {
        var w = ByteWriter()
        w.u8(opFsync)
        w.u64(ino)
        w.u64(fh)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEmpty else { throw CglkError.transport("expected REPLY_EMPTY") }
        try rd.ensureEof()
    }

    func release(ino: UInt64, fh: UInt64) throws {
        var w = ByteWriter()
        w.u8(opRelease)
        w.u64(ino)
        w.u64(fh)
        var rd = try sendFileOp(w.data)
        guard try rd.u8() == replyEmpty else { throw CglkError.transport("expected REPLY_EMPTY") }
        try rd.ensureEof()
    }

    private static func writeAll(fd: Int32, data: Data) throws {
        try data.withUnsafeBytes { raw in
            guard let base = raw.baseAddress else { return }
            var sent = 0
            while sent < data.count {
                let n = Darwin.write(fd, base.advanced(by: sent), data.count - sent)
                if n > 0 {
                    sent += n
                } else if n < 0 && errno == EINTR {
                    continue
                } else {
                    throw CglkError.posix(n < 0 ? errno : EIO)
                }
            }
        }
    }

    private static func readExact(fd: Int32, count: Int) throws -> Data {
        if count == 0 { return Data() }
        var buf = Data(count: count)
        try buf.withUnsafeMutableBytes { raw in
            guard let base = raw.baseAddress else { return }
            var got = 0
            while got < count {
                let n = Darwin.read(fd, base.advanced(by: got), count - got)
                if n > 0 {
                    got += n
                } else if n == 0 {
                    throw CglkError.transport("unexpected EOF on CGLK socket")
                } else if errno == EINTR {
                    continue
                } else {
                    throw CglkError.posix(errno)
                }
            }
        }
        return buf
    }

    private static func writeFrame(fd: Int32, tag: UInt8, reqId: UInt64, payload: Data) throws {
        guard payload.count <= cglkMaxFrameBytes else {
            throw CglkError.transport("outbound frame exceeds limit")
        }
        var hdr = ByteWriter()
        hdr.data.append(contentsOf: cglkMagic)
        hdr.u8(tag)
        hdr.u64(reqId)
        hdr.u32(UInt32(payload.count))
        try writeAll(fd: fd, data: hdr.data)
        if !payload.isEmpty {
            try writeAll(fd: fd, data: payload)
        }
    }

    private static func readFrame(fd: Int32) throws -> (UInt64, UInt8, Data) {
        let hdrData = try readExact(fd: fd, count: cglkHeaderBytes)
        for i in 0..<5 {
            guard hdrData[i] == cglkMagic[i] else {
                throw CglkError.transport("invalid CGLK magic")
            }
        }
        let tag = hdrData[5]
        var rd = ByteReader(data: hdrData.subdata(in: 6..<18))
        let reqId = try rd.u64()
        let len = Int(try rd.u32())
        guard len <= cglkMaxFrameBytes else {
            throw CglkError.transport("frame length \(len) exceeds limit")
        }
        let payload = try readExact(fd: fd, count: len)
        return (reqId, tag, payload)
    }
}
