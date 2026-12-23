import Foundation
import FSKit
import ExtensionFoundation
import os.log

private let fsLog = OSLog(subsystem: "dev.capgate.fs", category: "fskit")

/// Maps `EnforcedVfsEngine` inodes (`INO_ROOT = 1`) into FSKit `FSItem.Identifier`
/// (`rootDirectory = 2`, avoiding `.invalid = 0` and `.parentOfRoot = 1`).
private func fsItemId(forVfsIno ino: UInt64) -> FSItem.Identifier {
    if ino <= 1 {
        return .rootDirectory
    }
    return FSItem.Identifier(rawValue: ino + 1) ?? .rootDirectory
}

private struct OpenHandleSlot {
    let fh: UInt64
    let writable: Bool
}

final class CapgateItem: FSItem {
    let vfsIno: UInt64
    let isDir: Bool
    private let stateLock = NSLock()
    private var parentVfsInoStorage: UInt64
    private var openHandles: [OpenHandleSlot] = []
    private var pendingCreateFh: UInt64?

    init(vfsIno: UInt64, parentVfsIno: UInt64, isDir: Bool, createdFh: UInt64? = nil) {
        self.vfsIno = vfsIno
        self.parentVfsInoStorage = parentVfsIno
        self.isDir = isDir
        self.pendingCreateFh = createdFh
        super.init()
    }

    var parentVfsIno: UInt64 {
        get {
            stateLock.lock()
            defer { stateLock.unlock() }
            return parentVfsInoStorage
        }
        set {
            stateLock.lock()
            parentVfsInoStorage = newValue
            stateLock.unlock()
        }
    }

    func adoptCreatedHandleIfWritable(_ writable: Bool) -> UInt64? {
        stateLock.lock()
        defer { stateLock.unlock() }
        guard writable, let fh = pendingCreateFh else { return nil }
        pendingCreateFh = nil
        openHandles.append(OpenHandleSlot(fh: fh, writable: true))
        return fh
    }

    func pushOpenHandle(_ fh: UInt64, writable: Bool) {
        stateLock.lock()
        openHandles.append(OpenHandleSlot(fh: fh, writable: writable))
        stateLock.unlock()
    }

    func activeHandle(preferWritable: Bool) -> UInt64? {
        stateLock.lock()
        defer { stateLock.unlock() }
        if preferWritable {
            if let slot = openHandles.last(where: { $0.writable }) {
                return slot.fh
            }
            return pendingCreateFh
        }
        return openHandles.last?.fh ?? pendingCreateFh
    }

    func popHandleForClose() -> UInt64? {
        stateLock.lock()
        defer { stateLock.unlock() }
        if !openHandles.isEmpty {
            return openHandles.removeLast().fh
        }
        if let fh = pendingCreateFh {
            pendingCreateFh = nil
            return fh
        }
        return nil
    }

    func drainAllHandles() -> [UInt64] {
        stateLock.lock()
        defer { stateLock.unlock() }
        var all = openHandles.map { $0.fh }
        openHandles.removeAll()
        if let fh = pendingCreateFh {
            all.append(fh)
            pendingCreateFh = nil
        }
        return all
    }
}

final class CapgateVolume: FSVolume, FSVolume.Handler, FSVolume.ReadWriteHandler, FSVolume.DataCacheHandler, FSVolume.XattrHandler {
    private let client: CglkClient
    private let itemsLock = NSLock()
    private var items: [UInt64: CapgateItem] = [:]
    private let rootItem: CapgateItem

    init(volumeID: FSVolume.Identifier, volumeName: FSFileName, client: CglkClient) {
        self.client = client
        let root = CapgateItem(vfsIno: 1, parentVfsIno: 1, isDir: true)
        self.rootItem = root
        self.items[1] = root
        super.init(volumeID: volumeID, volumeName: volumeName)
    }

    private func itemFor(attr: CglkAttr, parentVfsIno: UInt64, createdFh: UInt64? = nil) -> CapgateItem {
        itemsLock.lock()
        defer { itemsLock.unlock() }
        if let existing = items[attr.ino], existing.isDir == attr.isDir {
            existing.parentVfsIno = parentVfsIno
            if let fh = createdFh {
                existing.pushOpenHandle(fh, writable: true)
            }
            return existing
        }
        let item = CapgateItem(
            vfsIno: attr.ino,
            parentVfsIno: parentVfsIno,
            isDir: attr.isDir,
            createdFh: createdFh
        )
        items[attr.ino] = item
        return item
    }

    private func makeAttrs(for attr: CglkAttr, parentVfsIno: UInt64) -> FSItem.Attributes {
        let a = FSItem.Attributes()
        a.fileID = fsItemId(forVfsIno: attr.ino)
        a.parentID = attr.ino <= 1 ? .parentOfRoot : fsItemId(forVfsIno: parentVfsIno)
        a.type = attr.isDir ? .directory : .file
        let typeBits: UInt32 = attr.isDir ? UInt32(S_IFDIR) : UInt32(S_IFREG)
        a.mode = typeBits | UInt32(attr.perm & 0o7777)
        a.linkCount = attr.isDir ? 2 : 1
        a.uid = getuid()
        a.gid = getgid()
        a.size = attr.isDir ? 0 : attr.size
        a.allocSize = a.size
        let now = timespec(tv_sec: Int(Date().timeIntervalSince1970), tv_nsec: 0)
        a.accessTime = now
        a.modifyTime = now
        a.changeTime = now
        a.birthTime = now
        return a
    }

    private func releaseHandles(_ handles: [UInt64], ino: UInt64) {
        for fh in handles {
            try? client.release(ino: ino, fh: fh)
        }
    }

    var maximumLinkCount: Int { 1 }
    var maximumNameLength: Int { 255 }
    var restrictsOwnershipChanges: Bool { true }
    var truncatesLongNames: Bool { false }
    var maximumFileSize: UInt64 { 64 * 1024 * 1024 }

    var supportedVolumeCapabilities: FSVolume.SupportedCapabilities {
        let c = FSVolume.SupportedCapabilities()
        c.supportsPersistentObjectIDs = true
        c.supportsSymbolicLinks = false
        c.supportsHardLinks = false
        c.caseFormat = .sensitive
        c.supports64BitObjectIDs = true
        return c
    }

    var volumeStatistics: FSStatFSResult {
        let s = FSStatFSResult(fileSystemTypeName: "capgate")
        s.blockSize = 4096
        s.ioSize = 65536
        s.totalBlocks = 65536
        s.availableBlocks = client.readOnlyMount ? 0 : 32768
        s.freeBlocks = client.readOnlyMount ? 0 : 32768
        s.usedBlocks = 32768
        s.totalFiles = 65536
        s.freeFiles = client.readOnlyMount ? 0 : 32768
        return s
    }

    // macOS 27.4 FSKit runtime selector bridges.
    @objc(activateVolumeWithOptions:replyHandler:)
    func activateVolume(options: FSTaskOptions, replyHandler: @escaping (FSActivateResult?, Error?) -> Void) {
        activate(options: options, replyHandler: replyHandler)
    }

    @objc(deactivateVolumeWithOptions:replyHandler:)
    func deactivateVolume(options: FSDeactivateOptions, replyHandler: @escaping (Error?) -> Void) {
        deactivate(options: options, replyHandler: replyHandler)
    }

    func activate(options: FSTaskOptions, replyHandler: @escaping (FSActivateResult?, Error?) -> Void) {
        replyHandler(FSActivateResult(rootItem: rootItem), nil)
    }

    func deactivate(options: FSDeactivateOptions, replyHandler: @escaping (Error?) -> Void) {
        replyHandler(nil)
    }

    func mount(options: FSTaskOptions, replyHandler: @escaping (Error?) -> Void) {
        replyHandler(nil)
    }

    func unmount(replyHandler: @escaping () -> Void) {
        itemsLock.lock()
        let snapshot = Array(items.values)
        items.removeAll()
        itemsLock.unlock()
        for item in snapshot {
            releaseHandles(item.drainAllHandles(), ino: item.vfsIno)
        }
        client.closeClean(sendExited: true)
        replyHandler()
    }

    func synchronize(flags: FSSyncFlags, replyHandler: @escaping (Error?) -> Void) {
        replyHandler(nil)
    }

    func lookupItem(
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSLookupItemResult?, Error?) -> Void
    ) {
        guard let dir = directory as? CapgateItem, let nameStr = name.string else {
            replyHandler(nil, fs_errorForPOSIXError(ENOENT))
            return
        }
        do {
            let attr = try client.lookup(parentIno: dir.vfsIno, name: nameStr)
            let item = itemFor(attr: attr, parentVfsIno: dir.vfsIno)
            let attrs = makeAttrs(for: attr, parentVfsIno: dir.vfsIno)
            replyHandler(
                FSLookupItemResult(
                    foundItem: item,
                    itemName: FSFileName(string: nameStr),
                    itemAttributes: attrs
                ),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func reclaimItem(_ item: FSItem, replyHandler: @escaping (Error?) -> Void) {
        if let ci = item as? CapgateItem {
            releaseHandles(ci.drainAllHandles(), ino: ci.vfsIno)
            if ci.vfsIno != 1 {
                itemsLock.lock()
                items.removeValue(forKey: ci.vfsIno)
                itemsLock.unlock()
            }
        }
        _ = item.tryReclaim { }
        replyHandler(nil)
    }

    private func dirAttrs(_ dir: CapgateItem) -> FSItem.Attributes {
        if let attr = try? client.getattr(ino: dir.vfsIno) {
            return makeAttrs(for: attr, parentVfsIno: dir.parentVfsIno)
        }
        return makeAttrs(
            for: CglkAttr(ino: dir.vfsIno, isDir: true, size: 0, perm: 0o755),
            parentVfsIno: dir.parentVfsIno
        )
    }

    func createItem(
        named name: FSFileName,
        type: FSItem.ItemType,
        in directory: FSItem,
        attributes: FSItem.SetAttributesRequest,
        context: FSContext,
        replyHandler: @escaping (FSCreateItemResult?, Error?) -> Void
    ) {
        guard let dir = directory as? CapgateItem, let nameStr = name.string else {
            replyHandler(nil, fs_errorForPOSIXError(EINVAL))
            return
        }
        do {
            switch type {
            case .file:
                let mode: UInt32 = attributes.isValid(.mode) ? (attributes.mode & 0o7777) : 0o644
                let (attr, fh) = try client.createFile(parentIno: dir.vfsIno, name: nameStr, mode: mode)
                let item = itemFor(attr: attr, parentVfsIno: dir.vfsIno, createdFh: fh)
                let attrs = makeAttrs(for: attr, parentVfsIno: dir.vfsIno)
                replyHandler(
                    FSCreateItemResult(
                        newItem: item,
                        newItemName: FSFileName(string: nameStr),
                        newItemAttributes: attrs,
                        directoryAttributes: dirAttrs(dir),
                        freeSpace: nil
                    ),
                    nil
                )
            case .directory:
                let attr = try client.mkdir(parentIno: dir.vfsIno, name: nameStr)
                let item = itemFor(attr: attr, parentVfsIno: dir.vfsIno)
                let attrs = makeAttrs(for: attr, parentVfsIno: dir.vfsIno)
                replyHandler(
                    FSCreateItemResult(
                        newItem: item,
                        newItemName: FSFileName(string: nameStr),
                        newItemAttributes: attrs,
                        directoryAttributes: dirAttrs(dir),
                        freeSpace: nil
                    ),
                    nil
                )
            default:
                replyHandler(nil, fs_errorForPOSIXError(ENOTSUP))
            }
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func createSymbolicLink(
        named name: FSFileName,
        in directory: FSItem,
        attributes: FSItem.SetAttributesRequest,
        linkContents: FSFileName,
        context: FSContext,
        replyHandler: @escaping (FSCreateSymlinkResult?, Error?) -> Void
    ) {
        replyHandler(nil, fs_errorForPOSIXError(ENOTSUP))
    }

    func createLink(
        to item: FSItem,
        named name: FSFileName,
        in directory: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSCreateLinkResult?, Error?) -> Void
    ) {
        replyHandler(nil, fs_errorForPOSIXError(ENOTSUP))
    }

    func renameItem(
        _ item: FSItem,
        inDirectory sourceDirectory: FSItem,
        named sourceName: FSFileName,
        to destinationName: FSFileName,
        inDirectory destinationDirectory: FSItem,
        overItem: FSItem?,
        context: FSContext,
        replyHandler: @escaping (FSRenameItemResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem,
              let srcDir = sourceDirectory as? CapgateItem,
              let dstDir = destinationDirectory as? CapgateItem,
              let srcStr = sourceName.string,
              let dstStr = destinationName.string
        else {
            replyHandler(nil, fs_errorForPOSIXError(EINVAL))
            return
        }
        do {
            var overAttrs: FSItem.Attributes? = nil
            if let ov = overItem as? CapgateItem {
                if let ovAttr = try? client.getattr(ino: ov.vfsIno) {
                    let a = makeAttrs(for: ovAttr, parentVfsIno: dstDir.vfsIno)
                    a.linkCount = 0
                    overAttrs = a
                }
            }
            try client.rename(
                parentIno: srcDir.vfsIno,
                name: srcStr,
                newParentIno: dstDir.vfsIno,
                newName: dstStr
            )
            ci.parentVfsIno = dstDir.vfsIno
            let renamedAttr = (try? client.getattr(ino: ci.vfsIno)) ?? CglkAttr(
                ino: ci.vfsIno,
                isDir: ci.isDir,
                size: 0,
                perm: ci.isDir ? 0o755 : 0o644
            )
            replyHandler(
                FSRenameItemResult(
                    newName: FSFileName(string: dstStr),
                    renamedItemAttributes: makeAttrs(for: renamedAttr, parentVfsIno: dstDir.vfsIno),
                    sourceDirectoryAttributes: dirAttrs(srcDir),
                    destinationDirectoryAttributes: dirAttrs(dstDir),
                    overItemAttributes: overAttrs,
                    freeSpace: nil
                ),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func removeItem(
        _ item: FSItem,
        named name: FSFileName,
        from directory: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSRemoveItemResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem,
              let dir = directory as? CapgateItem,
              let nameStr = name.string
        else {
            replyHandler(nil, fs_errorForPOSIXError(EINVAL))
            return
        }
        do {
            let preAttr = (try? client.getattr(ino: ci.vfsIno)) ?? CglkAttr(
                ino: ci.vfsIno,
                isDir: ci.isDir,
                size: 0,
                perm: ci.isDir ? 0o755 : 0o644
            )
            if ci.isDir {
                try client.rmdir(parentIno: dir.vfsIno, name: nameStr)
            } else {
                try client.unlink(parentIno: dir.vfsIno, name: nameStr)
            }
            let removedAttrs = makeAttrs(for: preAttr, parentVfsIno: dir.vfsIno)
            removedAttrs.linkCount = 0
            replyHandler(
                FSRemoveItemResult(
                    itemAttributes: removedAttrs,
                    directoryAttributes: dirAttrs(dir),
                    freeSpace: nil
                ),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func getAttributes(
        _ desiredAttributes: FSItem.GetAttributesRequest,
        of item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSGetAttributesResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem else {
            replyHandler(nil, fs_errorForPOSIXError(ENOENT))
            return
        }
        do {
            let attr = try client.getattr(ino: ci.vfsIno, fh: ci.activeHandle(preferWritable: false))
            replyHandler(
                FSGetAttributesResult(attributes: makeAttrs(for: attr, parentVfsIno: ci.parentVfsIno)),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func setAttributes(
        _ newAttributes: FSItem.SetAttributesRequest,
        on item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSSetAttributesResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem else {
            replyHandler(nil, fs_errorForPOSIXError(ENOENT))
            return
        }
        let reqSize: UInt64? = newAttributes.isValid(.size) ? newAttributes.size : nil
        let reqMode: UInt32? = newAttributes.isValid(.mode) ? (newAttributes.mode & 0o7777) : nil
        do {
            let attr: CglkAttr
            if reqSize == nil && reqMode == nil {
                attr = try client.getattr(ino: ci.vfsIno, fh: ci.activeHandle(preferWritable: false))
            } else {
                attr = try client.setattr(
                    ino: ci.vfsIno,
                    fh: ci.activeHandle(preferWritable: true),
                    size: reqSize,
                    mode: reqMode
                )
            }
            replyHandler(
                FSSetAttributesResult(
                    attributes: makeAttrs(for: attr, parentVfsIno: ci.parentVfsIno),
                    freeSpace: nil
                ),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func enumerateDirectory(
        _ directory: FSItem,
        startingAt cookie: FSDirectoryCookie,
        verifier: FSDirectoryVerifier,
        attributes: FSItem.GetAttributesRequest?,
        packer: FSDirectoryEntryPacker,
        context: FSContext,
        replyHandler: @escaping (FSEnumerateDirectoryResult?, Error?) -> Void
    ) {
        guard let dir = directory as? CapgateItem else {
            replyHandler(nil, fs_errorForPOSIXError(ENOTDIR))
            return
        }
        do {
            let dirFh = try client.openDir(ino: dir.vfsIno)
            defer { try? client.release(ino: dir.vfsIno, fh: dirFh) }

            let includeDots = (attributes == nil)
            let rawCookie = cookie.rawValue
            let vfsOffset: UInt64
            if includeDots {
                if rawCookie == 0 {
                    if !packer.packEntry(
                        name: FSFileName(string: "."),
                        itemType: .directory,
                        itemID: fsItemId(forVfsIno: dir.vfsIno),
                        nextCookie: FSDirectoryCookie(1),
                        attributes: nil
                    ) {
                        replyHandler(FSEnumerateDirectoryResult(verifier: 1), nil)
                        return
                    }
                }
                if rawCookie <= 1 {
                    let parentId = dir.vfsIno <= 1 ? FSItem.Identifier.rootDirectory : fsItemId(forVfsIno: dir.parentVfsIno)
                    if !packer.packEntry(
                        name: FSFileName(string: ".."),
                        itemType: .directory,
                        itemID: parentId,
                        nextCookie: FSDirectoryCookie(2),
                        attributes: nil
                    ) {
                        replyHandler(FSEnumerateDirectoryResult(verifier: 1), nil)
                        return
                    }
                }
                vfsOffset = rawCookie >= 2 ? (rawCookie - 2) : 0
            } else {
                vfsOffset = rawCookie
            }

            let entries = try client.readDir(ino: dir.vfsIno, fh: dirFh, offset: vfsOffset)
            let baseCookie: UInt64 = includeDots ? (2 + vfsOffset) : vfsOffset
            for (idx, entry) in entries.enumerated() {
                var entryAttrs: FSItem.Attributes? = nil
                if attributes != nil {
                    if let attr = try? client.getattr(ino: entry.ino) {
                        entryAttrs = makeAttrs(for: attr, parentVfsIno: dir.vfsIno)
                    }
                }
                let ok = packer.packEntry(
                    name: FSFileName(string: entry.name),
                    itemType: entry.isDir ? .directory : .file,
                    itemID: fsItemId(forVfsIno: entry.ino),
                    nextCookie: FSDirectoryCookie(baseCookie + UInt64(idx) + 1),
                    attributes: entryAttrs
                )
                if !ok {
                    break
                }
            }
            replyHandler(FSEnumerateDirectoryResult(verifier: 1), nil)
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func readSymbolicLink(
        _ item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSReadSymlinkResult?, Error?) -> Void
    ) {
        replyHandler(nil, fs_errorForPOSIXError(ENOTSUP))
    }

    // MARK: - FSVolume.XattrHandler (prevents macOS from synthesizing `._*` AppleDouble sidecars)

    func getXattr(
        named name: FSFileName,
        of item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSGetXattrResult?, Error?) -> Void
    ) {
        replyHandler(nil, fs_errorForPOSIXError(ENOATTR))
    }

    func setXattr(
        named name: FSFileName,
        to value: Data?,
        on item: FSItem,
        policy: FSVolume.SetXattrPolicy,
        context: FSContext,
        replyHandler: @escaping (FSSetXattrResult?, Error?) -> Void
    ) {
        replyHandler(nil, fs_errorForPOSIXError(ENOTSUP))
    }

    func listXattrs(
        of item: FSItem,
        context: FSContext,
        replyHandler: @escaping (FSListXattrsResult?, Error?) -> Void
    ) {
        replyHandler(FSListXattrsResult(xattrNames: []), nil)
    }

    // MARK: - FSVolume.DataCacheHandler (always `.noCache` for zero-window revocation cutoff)

    func open(
        _ item: FSItem,
        modes: FSVolume.OpenModes,
        cacheMode: FSVolume.DataCacheMode,
        context: FSContext,
        replyHandler: @escaping (FSOpenItemResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem else {
            replyHandler(nil, fs_errorForPOSIXError(ENOENT))
            return
        }
        if ci.isDir {
            replyHandler(FSOpenItemResult(grantedCoherency: .noCache), nil)
            return
        }
        let writable = modes.contains(.write)
        if ci.adoptCreatedHandleIfWritable(writable) != nil {
            replyHandler(FSOpenItemResult(grantedCoherency: .noCache), nil)
            return
        }
        do {
            let fh = try client.open(ino: ci.vfsIno, writable: writable)
            ci.pushOpenHandle(fh, writable: writable)
            replyHandler(FSOpenItemResult(grantedCoherency: .noCache), nil)
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func close(
        _ item: FSItem,
        context: FSContext,
        replyHandler: @escaping () -> Void
    ) {
        if let ci = item as? CapgateItem, !ci.isDir, let fh = ci.popHandleForClose() {
            try? client.release(ino: ci.vfsIno, fh: fh)
        }
        replyHandler()
    }

    func upgrade(
        _ item: FSItem,
        cacheMode: FSVolume.DataCacheMode,
        context: FSContext,
        replyHandler: @escaping (FSUpgradeItemResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem else {
            replyHandler(nil, fs_errorForPOSIXError(ENOENT))
            return
        }
        do {
            _ = try client.getattr(ino: ci.vfsIno, fh: ci.activeHandle(preferWritable: false))
            replyHandler(FSUpgradeItemResult(grantedCoherency: .noCache), nil)
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    // MARK: - FSVolume.ReadWriteHandler

    func read(
        from item: FSItem,
        at offset: off_t,
        length: Int,
        into buffer: FSMutableFileDataBuffer,
        replyHandler: @escaping (FSReadFileResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem, offset >= 0 else {
            replyHandler(nil, fs_errorForPOSIXError(EINVAL))
            return
        }
        let want = min(length, buffer.length)
        var tempFh: UInt64? = nil
        do {
            let fh: UInt64
            if let existing = ci.activeHandle(preferWritable: false) {
                fh = existing
            } else {
                let opened = try client.open(ino: ci.vfsIno, writable: false)
                tempFh = opened
                fh = opened
            }
            defer {
                if let opened = tempFh {
                    try? client.release(ino: ci.vfsIno, fh: opened)
                }
            }

            var totalRead = 0
            var curOff = UInt64(offset)
            while totalRead < want {
                let chunkWant = UInt32(min(want - totalRead, cglkMaxFileIoBytes))
                let chunk = try client.read(ino: ci.vfsIno, fh: fh, offset: curOff, size: chunkWant)
                if chunk.isEmpty {
                    break
                }
                let copyLen = min(chunk.count, want - totalRead)
                buffer.withUnsafeMutableBytes { dst in
                    chunk.withUnsafeBytes { src in
                        if copyLen > 0, let d = dst.baseAddress, let s = src.baseAddress {
                            memcpy(d.advanced(by: totalRead), s, copyLen)
                        }
                    }
                }
                totalRead += copyLen
                curOff += UInt64(copyLen)
                if chunk.count < Int(chunkWant) {
                    break
                }
            }
            let attr = try client.getattr(ino: ci.vfsIno, fh: fh)
            replyHandler(
                FSReadFileResult(
                    bytesRead: totalRead,
                    itemAttributes: makeAttrs(for: attr, parentVfsIno: ci.parentVfsIno)
                ),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func write(
        contents: Data,
        to item: FSItem,
        at offset: off_t,
        replyHandler: @escaping (FSWriteFileResult?, Error?) -> Void
    ) {
        guard let ci = item as? CapgateItem, offset >= 0 else {
            replyHandler(nil, fs_errorForPOSIXError(EINVAL))
            return
        }
        var tempFh: UInt64? = nil
        do {
            let fh: UInt64
            if let existing = ci.activeHandle(preferWritable: true) {
                fh = existing
            } else {
                let opened = try client.open(ino: ci.vfsIno, writable: true)
                tempFh = opened
                fh = opened
            }
            defer {
                if let opened = tempFh {
                    try? client.release(ino: ci.vfsIno, fh: opened)
                }
            }

            var writtenTotal = 0
            var curOff = UInt64(offset)
            while writtenTotal < contents.count {
                let end = min(writtenTotal + cglkMaxFileIoBytes, contents.count)
                let slice = contents.subdata(in: writtenTotal..<end)
                let n = Int(try client.write(ino: ci.vfsIno, fh: fh, offset: curOff, data: slice))
                writtenTotal += n
                curOff += UInt64(n)
                if n < slice.count {
                    break
                }
            }
            let attr = try client.getattr(ino: ci.vfsIno, fh: fh)
            replyHandler(
                FSWriteFileResult(
                    bytesWritten: writtenTotal,
                    itemAttributes: makeAttrs(for: attr, parentVfsIno: ci.parentVfsIno),
                    freeSpace: nil
                ),
                nil
            )
        } catch let err as CglkError {
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }
}

final class CapgateFileSystem: FSUnaryFileSystem, FSUnaryFileSystemOperations {
    private var activeClient: CglkClient?

    private static func decodeHex32(_ hex: String) -> Data? {
        let chars = Array(hex.utf8)
        guard chars.count == 64 else { return nil }
        var out = Data(capacity: 32)
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: return c - 48
            case 97...102: return c - 87
            case 65...70: return c - 55
            default: return nil
            }
        }
        var i = 0
        while i < 64 {
            guard let hi = nibble(chars[i]), let lo = nibble(chars[i + 1]) else { return nil }
            out.append((hi << 4) | lo)
            i += 2
        }
        return out
    }

    private static func extractLinkEndpoint(from resource: FSResource) -> (UInt16, Data)? {
        guard let urlRes = resource as? FSGenericURLResource,
              urlRes.url.scheme?.lowercased() == "capgate",
              let comps = URLComponents(url: urlRes.url, resolvingAgainstBaseURL: false),
              let portStr = comps.queryItems?.first(where: { $0.name == "port" })?.value,
              let port = UInt16(portStr),
              port > 0,
              let tokStr = comps.queryItems?.first(where: { $0.name == "token" })?.value,
              let token = decodeHex32(tokStr)
        else {
            return nil
        }
        return (port, token)
    }

    func probeResource(resource: FSResource, replyHandler: @escaping (FSProbeResult?, Error?) -> Void) {
        if Self.extractLinkEndpoint(from: resource) != nil {
            replyHandler(
                FSProbeResult.usable(name: "capgate", containerID: FSContainerIdentifier(uuid: UUID())),
                nil
            )
        } else {
            replyHandler(FSProbeResult.notRecognized, nil)
        }
    }

    func loadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler: @escaping (FSVolume?, Error?) -> Void
    ) {
        guard let (port, token) = Self.extractLinkEndpoint(from: resource) else {
            replyHandler(nil, fs_errorForPOSIXError(EINVAL))
            return
        }
        do {
            let client = try CglkClient(loopbackPort: port, authToken: token)
            self.activeClient = client
            self.containerStatus = FSContainerStatus.ready
            let vol = CapgateVolume(
                volumeID: FSVolume.Identifier(uuid: UUID()),
                volumeName: FSFileName(string: "capgate"),
                client: client
            )
            replyHandler(vol, nil)
        } catch let err as CglkError {
            os_log("CapgateFS loadResource failed: %{public}@", log: fsLog, type: .error, "\(err)")
            replyHandler(nil, fs_errorForPOSIXError(err.posixCode))
        } catch {
            replyHandler(nil, fs_errorForPOSIXError(EIO))
        }
    }

    func unloadResource(
        resource: FSResource,
        options: FSTaskOptions,
        replyHandler: @escaping (Error?) -> Void
    ) {
        activeClient?.closeClean(sendExited: true)
        activeClient = nil
        self.containerStatus = FSContainerStatus.ready
        replyHandler(nil)
    }
}

@main
struct CapgateFSExtension: UnaryFileSystemExtension {
    var fileSystem: CapgateFileSystem { CapgateFileSystem() }
}
