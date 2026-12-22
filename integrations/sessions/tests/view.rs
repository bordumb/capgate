use capgate_protocol::{CallOperation, MatchMode, ReadSlice, ResourceScope};
use capgate_session::view::{Fault, Kind, Source, View};
use std::collections::{BTreeMap, VecDeque};

type Answer = (CallOperation, &'static str, Result<Vec<u8>, Fault>);
struct Answers(VecDeque<Answer>);
impl Source for Answers {
    fn fetch(
        &mut self,
        operation: CallOperation,
        resource: ResourceScope,
    ) -> Result<Vec<u8>, Fault> {
        let (op, path, answer) = self.0.pop_front().expect("unexpected gateway call");
        assert_eq!(op, operation);
        assert_eq!(path, resource.path_str());
        assert_eq!(resource.match_mode(), MatchMode::Exact);
        answer
    }
}

const FILE: &str = "src/auth/login.rs";
fn index() -> BTreeMap<String, Kind> {
    BTreeMap::from([
        ("src".into(), Kind::Directory),
        ("src/auth".into(), Kind::Directory),
        ("src/auth/.hidden".into(), Kind::File),
        (FILE.into(), Kind::File),
        ("src/author".into(), Kind::File),
    ])
}

fn exact(answers: Vec<Result<Vec<u8>, Fault>>) -> View<Answers> {
    let responses = answers
        .into_iter()
        .map(|data| (CallOperation::ReadFile, FILE, data))
        .collect();
    View::new(
        Answers(responses),
        &ResourceScope::parse_fs(MatchMode::Exact, FILE).unwrap(),
        index(),
    )
    .unwrap()
}

#[test]
fn exact_listing_is_synthetic_and_does_not_disclose_siblings() {
    let mut view = exact(vec![]);
    let src = view.lookup(1, "src").unwrap();
    let auth = view.lookup(src, "auth").unwrap();
    let handle = view.open(auth, Kind::Directory).unwrap();
    let children = view.list(auth, handle, 0).unwrap();
    assert_eq!(children.len(), 1);
    assert_eq!(children[0].name, "login.rs");
    let child = children[0].inode;
    assert_eq!(view.lookup(auth, "login.rs"), Ok(child));
    assert_eq!(view.lookup(auth, ".hidden"), Err(Fault::Denied));
    assert_eq!(view.lookup(auth, "absent"), Err(Fault::Denied));
    assert_eq!(view.lookup(src, "author"), Err(Fault::Denied));
    assert_eq!(view.lookup(src, "../private"), Err(Fault::Denied));
    assert!(matches!(view.list(src, handle, 0), Err(Fault::Stale)));
}

#[test]
fn each_page_and_missing_name_rechecks_directory_authority() {
    let listing = Ok(capgate_crypto::encode_directory_output(vec![
        b"login.rs".to_vec(),
        b".hidden".to_vec(),
    ])
    .unwrap());
    let answers = [
        listing.clone(),
        listing.clone(),
        listing,
        Ok(vec![0; 4]),
        Err(Fault::Denied),
    ]
    .into_iter()
    .map(|data| (CallOperation::ListDirectory, "src/auth", data))
    .collect();
    let mut v = View::new(
        Answers(answers),
        &ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap(),
        index(),
    )
    .unwrap();
    let src = v.lookup(1, "src").unwrap();
    let auth = v.lookup(src, "auth").unwrap();
    assert_eq!(v.lookup(src, "author"), Err(Fault::Denied));
    let handle = v.open(auth, Kind::Directory).unwrap();
    assert_eq!(v.list(auth, handle, 1).unwrap()[0].name, "login.rs");
    assert_eq!(v.lookup(auth, "absent"), Err(Fault::Missing));
    assert!(matches!(v.list(auth, handle, 0), Err(Fault::Invalid)));
    assert_eq!(v.lookup(auth, "absent"), Err(Fault::Denied));
}

#[test]
fn handles_cannot_reuse_prior_bytes_even_at_eof() {
    let mut v = exact(vec![
        Ok(vec![]),
        Ok(vec![0, 255, 1]),
        Ok(vec![0, 255, 1]),
        Err(Fault::Denied),
    ]);
    let file = v.lookup(3, "login.rs").unwrap();
    let h = v.open(file, Kind::File).unwrap();
    assert_eq!(v.read(file, h, 1, 99).unwrap(), vec![255, 1]);
    assert_eq!(v.read(file, h, 3, 1).unwrap(), vec![]);
    assert_eq!(v.read(file, h, u64::MAX, 1), Err(Fault::Invalid));
    assert_eq!(v.read(file, h, 3, 1), Err(Fault::Denied));
    v.release(file, h).unwrap();
    assert_eq!(v.read(file, h, 0, 1), Err(Fault::Stale));
}

#[test]
fn file_bound_is_inclusive_and_oversize_returns_no_prefix() {
    let mut v = exact(vec![
        Ok(vec![]),
        Ok(vec![42; 16 << 20]),
        Ok(vec![42; (16 << 20) + 1]),
    ]);
    let file = v.lookup(3, "login.rs").unwrap();
    let h = v.open(file, Kind::File).unwrap();
    assert_eq!(v.read(file, h, (16 << 20) - 1, 9).unwrap(), vec![42]);
    assert_eq!(v.read(file, h, 0, 1), Err(Fault::Limit));
}

#[test]
fn invalid_or_overfull_snapshots_reject_instead_of_hiding_entries() {
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let mut bad = index();
    bad.insert("src/auth/a\\b".into(), Kind::File);
    assert!(matches!(
        View::new(Answers(VecDeque::new()), &scope, bad),
        Err(Fault::Invalid)
    ));
    let mut large = index();
    for n in 0..9998 {
        large.insert(format!("src/auth/n{n}"), Kind::File);
    }
    assert!(View::new(Answers(VecDeque::new()), &scope, large.clone()).is_ok());
    large.insert("src/auth/over".into(), Kind::File);
    assert!(matches!(
        View::new(Answers(VecDeque::new()), &scope, large),
        Err(Fault::Invalid)
    ));
}

#[test]
fn positive_lookup_requires_a_current_matching_directory_listing() {
    let listing =
        capgate_crypto::encode_directory_output(vec![b".hidden".to_vec(), b"login.rs".to_vec()])
            .unwrap();
    let calls = [
        Ok(listing),
        Err(Fault::Denied),
        Ok(vec![0; 4]),
        Err(Fault::Unavailable),
    ]
    .into_iter()
    .map(|response| (CallOperation::ListDirectory, "src/auth", response))
    .collect();
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "src/auth").unwrap();
    let mut view = View::new(Answers(calls), &scope, index()).unwrap();
    let src = view.lookup(1, "src").unwrap();
    let auth = view.lookup(src, "auth").unwrap();
    assert!(view.lookup(auth, "login.rs").is_ok());
    assert_eq!(view.lookup(auth, "login.rs"), Err(Fault::Denied));
    assert_eq!(view.lookup(auth, "login.rs"), Err(Fault::Invalid));
    assert_eq!(view.lookup(auth, "login.rs"), Err(Fault::Unavailable));
}

#[test]
fn range_aware_source_transfers_only_requested_slices_and_observes_revocation() {
    use std::cell::Cell;
    use std::rc::Rc;

    struct SlicedFile {
        total_size: u64,
        revoked: Rc<Cell<bool>>,
        calls: Rc<Cell<usize>>,
        payload_bytes_transferred: Rc<Cell<usize>>,
    }
    impl Source for SlicedFile {
        fn fetch(&mut self, _: CallOperation, _: ResourceScope) -> Result<Vec<u8>, Fault> {
            panic!("range-aware source must use fetch_range instead of whole-file fetch");
        }
        fn fetch_range(
            &mut self,
            resource: ResourceScope,
            slice: ReadSlice,
        ) -> Result<(u64, Vec<u8>), Fault> {
            assert_eq!(resource.path_str(), FILE);
            assert_eq!(resource.match_mode(), MatchMode::Exact);
            self.calls.set(self.calls.get() + 1);
            if self.revoked.get() {
                return Err(Fault::Denied);
            }
            let len = slice.expected_len(self.total_size);
            let mut out = Vec::with_capacity(len);
            for idx in 0..len {
                out.push(((slice.offset() + idx as u64) & 0xff) as u8);
            }
            self.payload_bytes_transferred
                .set(self.payload_bytes_transferred.get() + out.len());
            Ok((self.total_size, out))
        }
    }

    let total_size: u64 = 16 << 20;
    let revoked = Rc::new(Cell::new(false));
    let calls = Rc::new(Cell::new(0));
    let transferred = Rc::new(Cell::new(0));
    let source = SlicedFile {
        total_size,
        revoked: Rc::clone(&revoked),
        calls: Rc::clone(&calls),
        payload_bytes_transferred: Rc::clone(&transferred),
    };
    let mut view = View::new(
        source,
        &ResourceScope::parse_fs(MatchMode::Exact, FILE).unwrap(),
        index(),
    )
    .unwrap();
    let file = view.lookup(3, "login.rs").unwrap();
    let (_, size) = view.attributes(file).unwrap();
    assert_eq!(size, total_size);
    let handle = view.open(file, Kind::File).unwrap();
    // attributes + open used 0-byte stat probes without fetching 16 MiB.
    assert_eq!(transferred.get(), 0);
    assert_eq!(calls.get(), 2);

    // Sequential 128 KiB reads over all 16 MiB transfer exactly 16 MiB of payload (O(N), not O(N^2)).
    let chunk: u32 = 128 * 1024;
    let mut offset: u64 = 0;
    while offset < total_size {
        let data = view.read(file, handle, offset, chunk).unwrap();
        assert_eq!(data.len(), chunk as usize);
        assert_eq!(data[0], (offset & 0xff) as u8);
        assert_eq!(
            data[data.len() - 1],
            ((offset + u64::from(chunk) - 1) & 0xff) as u8
        );
        offset += u64::from(chunk);
    }
    assert_eq!(transferred.get(), total_size as usize);
    assert_eq!(
        view.read(file, handle, total_size - 3, 16).unwrap().len(),
        3
    );
    assert!(view.read(file, handle, total_size, 16).unwrap().is_empty());

    // Live revocation immediately denies subsequent slice reads on the already-open handle.
    revoked.set(true);
    assert_eq!(view.read(file, handle, 0, 4), Err(Fault::Denied));
}
