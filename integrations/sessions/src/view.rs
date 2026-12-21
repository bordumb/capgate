//! A frozen, name-only index. Neither a handle nor an inode is a capability.
use capgate_protocol::{
    CallOperation, MAX_READ_SLICE_BYTES, MatchMode, ReadSlice, Reader, ResourceScope,
};
use std::collections::BTreeMap;

pub const MAX_NODES: usize = 100_000;
const MAX_ENTRIES: usize = 10_000;
const MAX_HANDLES: usize = 1024;
const MAX_BYTES: usize = 16 << 20;

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Fault {
    Denied,
    Missing,
    Stale,
    Invalid,
    Limit,
    Unavailable,
    Uncertain,
    ExecutionFailed,
}

#[derive(Debug, PartialEq, Eq, Copy, Clone)]
pub enum Kind {
    Directory,
    File,
}

pub trait Source {
    /// Always perform a fresh call. Do not cache results or automatically retry.
    fn fetch(
        &mut self,
        operation: CallOperation,
        resource: ResourceScope,
    ) -> Result<Vec<u8>, Fault>;

    /// Fetch an authorized file byte slice along with total regular-file byte length.
    /// Schema-v2 adapters execute a bounded range read; schema-v1 sources fall back to
    /// a fresh whole-file read and slice locally.
    fn fetch_range(
        &mut self,
        resource: ResourceScope,
        slice: ReadSlice,
    ) -> Result<(u64, Vec<u8>), Fault> {
        let bytes = self.fetch(CallOperation::ReadFile, resource)?;
        if bytes.len() > MAX_BYTES {
            return Err(Fault::Limit);
        }
        let total = bytes.len() as u64;
        let want = slice.expected_len(total);
        if want == 0 {
            return Ok((total, Vec::new()));
        }
        let start = slice.offset() as usize;
        Ok((total, bytes[start..start + want].to_vec()))
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub name: String,
    pub inode: u64,
    pub kind: Kind,
}

struct Node {
    resource: Option<ResourceScope>,
    kind: Kind,
    // Direct children arrive in name order from the sorted snapshot.
    children: Vec<Entry>,
}

impl Node {
    fn child(&self, name: &str) -> Option<u64> {
        let index = self
            .children
            .binary_search_by(|e| e.name.as_str().cmp(name))
            .ok()?;
        Some(self.children[index].inode)
    }
}

pub struct View<S> {
    source: S,
    nodes: Vec<Node>,
    handles: BTreeMap<u64, u64>,
    next_handle: u64,
}

impl<S: Source> View<S> {
    /// Index paths must be strictly ordered, starting with each parent before children.
    /// Synthetic ancestors are the only visible nodes outside the delegated scope.
    pub fn new(
        source: S,
        scope: &ResourceScope,
        index: BTreeMap<String, Kind>,
    ) -> Result<Self, Fault> {
        if index.len() > MAX_NODES {
            return Err(Fault::Limit);
        }
        let root = std::str::from_utf8(scope.path_bytes()).map_err(|_| Fault::Invalid)?;
        match (scope.match_mode(), index.get(root)) {
            (MatchMode::Exact, Some(Kind::File))
            | (MatchMode::PrefixSubtree, Some(Kind::Directory)) => {}
            _ => return Err(Fault::Invalid),
        }
        let mut nodes = vec![Node {
            resource: None,
            kind: Kind::Directory,
            children: Vec::new(),
        }];
        let mut paths = BTreeMap::from([(String::new(), 1)]);
        for (path, kind) in index {
            let resource =
                ResourceScope::parse_fs(MatchMode::Exact, &path).map_err(|_| Fault::Invalid)?;
            let resource = if scope.contains(&resource) {
                Some(resource)
            } else if root.strip_prefix(&path).is_some_and(|s| s.starts_with('/'))
                && kind == Kind::Directory
            {
                None
            } else {
                continue;
            };
            let (parent, name) = path.rsplit_once('/').unwrap_or(("", &path));
            let parent = *paths.get(parent).ok_or(Fault::Invalid)?;
            let inode = nodes.len() as u64 + 1;
            let directory = &mut nodes[parent as usize - 1];
            if directory.kind != Kind::Directory || directory.children.len() >= MAX_ENTRIES {
                return Err(Fault::Invalid);
            }
            directory.children.push(Entry {
                name: name.into(),
                inode,
                kind,
            });
            nodes.push(Node {
                resource,
                kind,
                children: Vec::new(),
            });
            paths.insert(path, inode);
        }
        Ok(Self {
            source,
            nodes,
            handles: BTreeMap::new(),
            next_handle: 1,
        })
    }
    fn node(&self, inode: u64) -> Result<&Node, Fault> {
        self.nodes
            .get(inode.checked_sub(1).ok_or(Fault::Stale)? as usize)
            .ok_or(Fault::Stale)
    }
    pub fn lookup(&mut self, parent: u64, name: &str) -> Result<u64, Fault> {
        let dir = self.node(parent)?;
        let Some(directory) = dir.resource else {
            // Virtual ancestors disclose only the next component of the grant.
            return dir.child(name).ok_or(Fault::Denied);
        };
        if dir.kind != Kind::Directory
            || name.contains('/')
            || name.len() > capgate_protocol::MAX_SCOPE_LEN
        {
            return Err(Fault::Denied);
        }
        let path = format!("{}/{name}", directory.path_str());
        ResourceScope::parse_fs(MatchMode::Exact, &path).map_err(|_| Fault::Denied)?;
        // Consult the same fresh authorized listing for hits and misses. A
        // positive index entry alone must never reveal a child after revoke.
        self.check_listing(parent)?;
        self.node(parent)?.child(name).ok_or(Fault::Missing)
    }
    fn check_listing(&mut self, inode: u64) -> Result<(), Fault> {
        let dir = self.node(inode)?;
        if dir.kind != Kind::Directory {
            return Err(Fault::Invalid);
        }
        let Some(scope) = dir.resource else {
            return Ok(());
        };
        let bytes = self.source.fetch(CallOperation::ListDirectory, scope)?;
        if bytes.len() > MAX_BYTES {
            return Err(Fault::Limit);
        }
        let mut reader = Reader::new(&bytes);
        let names = &self.node(inode)?.children;
        if reader.read_u32().map_err(|_| Fault::Invalid)? as usize != names.len() {
            return Err(Fault::Invalid);
        }
        for entry in names {
            if reader.read_blob(255, "entry").map_err(|_| Fault::Invalid)? != entry.name.as_bytes()
            {
                return Err(Fault::Invalid);
            }
        }
        reader.finish().map_err(|_| Fault::Invalid)
    }
    fn file_range(&mut self, inode: u64, slice: ReadSlice) -> Result<(u64, Vec<u8>), Fault> {
        let node = self.node(inode)?;
        if node.kind != Kind::File {
            return Err(Fault::Invalid);
        }
        let resource = node.resource.ok_or(Fault::Invalid)?;
        let (total_size, bytes) = self.source.fetch_range(resource, slice)?;
        if total_size > MAX_BYTES as u64 {
            return Err(Fault::Limit);
        }
        if bytes.len() != slice.expected_len(total_size) {
            return Err(Fault::Invalid);
        }
        Ok((total_size, bytes))
    }
    pub fn attributes(&mut self, inode: u64) -> Result<(Kind, u64), Fault> {
        let kind = self.node(inode)?.kind;
        let size = match kind {
            Kind::File => {
                let probe = ReadSlice::new(0, 0).map_err(|_| Fault::Invalid)?;
                self.file_range(inode, probe)?.0
            }
            Kind::Directory => {
                self.check_listing(inode)?;
                0
            }
        };
        Ok((kind, size))
    }
    pub fn open(&mut self, inode: u64, kind: Kind) -> Result<u64, Fault> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(Fault::Limit);
        }
        if self.attributes(inode)?.0 != kind {
            return Err(Fault::Invalid);
        }
        let handle = self.next_handle;
        self.next_handle = handle.checked_add(1).ok_or(Fault::Limit)?;
        self.handles.insert(handle, inode);
        Ok(handle)
    }
    pub fn check_handle(&self, inode: u64, handle: u64) -> Result<(), Fault> {
        if self.handles.get(&handle) != Some(&inode) {
            return Err(Fault::Stale);
        }
        Ok(())
    }
    pub fn release(&mut self, inode: u64, handle: u64) -> Result<(), Fault> {
        self.check_handle(inode, handle)?;
        self.handles.remove(&handle);
        Ok(())
    }
    pub fn read(
        &mut self,
        inode: u64,
        handle: u64,
        offset: u64,
        size: u32,
    ) -> Result<Vec<u8>, Fault> {
        self.check_handle(inode, handle)?;
        offset.checked_add(size.into()).ok_or(Fault::Invalid)?;
        let capped = size.min(MAX_READ_SLICE_BYTES);
        let slice = ReadSlice::new(offset, capped).map_err(|_| Fault::Invalid)?;
        Ok(self.file_range(inode, slice)?.1)
    }
    /// Borrow the snapshot for this single authorized page. The FUSE bridge
    /// stops consuming at its reply buffer limit. No suffix is copied or cached.
    pub fn list(&mut self, inode: u64, handle: u64, offset: u64) -> Result<&[Entry], Fault> {
        self.check_handle(inode, handle)?;
        self.check_listing(inode)?;
        let offset = usize::try_from(offset).map_err(|_| Fault::Invalid)?;
        self.node(inode)?
            .children
            .get(offset..)
            .ok_or(Fault::Invalid)
    }
}
