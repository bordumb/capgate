//! Exercise the page boundary without attributing gateway time to the view.
use capgate_protocol::{CallOperation, MatchMode, ResourceScope};
use capgate_session::view::{Fault, Kind, Source, View};
use std::collections::BTreeMap;
use std::time::Instant;

const COUNT: usize = 10_000;
const PAGE: usize = 64;
struct Directory {
    bytes: Vec<u8>,
    remaining: usize,
}
impl Source for Directory {
    fn fetch(
        &mut self,
        operation: CallOperation,
        resource: ResourceScope,
    ) -> Result<Vec<u8>, Fault> {
        assert_eq!(operation, CallOperation::ListDirectory);
        assert_eq!(resource.path_str(), "dir");
        self.remaining = self.remaining.checked_sub(1).ok_or(Fault::Denied)?;
        Ok(self.bytes.clone())
    }
}

fn setup(remaining: usize) -> (View<Directory>, u64, u64) {
    let mut files = BTreeMap::from([("dir".into(), Kind::Directory)]);
    let names = (0..COUNT)
        .map(|n| {
            let name = format!("file{n:05}");
            files.insert(format!("dir/{name}"), Kind::File);
            name.into_bytes()
        })
        .collect();
    let source = Directory {
        bytes: capgate_crypto::encode_directory_output(names).unwrap(),
        remaining,
    };
    let scope = ResourceScope::parse_fs(MatchMode::PrefixSubtree, "dir").unwrap();
    let mut view = View::new(source, &scope, files).unwrap();
    let dir = view.lookup(1, "dir").unwrap();
    let handle = view.open(dir, Kind::Directory).unwrap();
    (view, dir, handle)
}

#[test]
fn continuation_and_eof_both_require_new_authority() {
    let (mut view, dir, handle) = setup(5);
    let page = view.list(dir, handle, 0).unwrap();
    assert_eq!(page[PAGE - 1].name, "file00063");
    let page = view.list(dir, handle, PAGE as u64).unwrap();
    assert_eq!(page[0].name, "file00064");
    assert_eq!(page.last().unwrap().name, "file09999");
    assert!(view.list(dir, handle, COUNT as u64).unwrap().is_empty());
    assert!(matches!(
        view.list(dir, handle, u64::MAX),
        Err(Fault::Invalid)
    ));
    assert!(matches!(
        view.list(dir, handle, COUNT as u64),
        Err(Fault::Denied)
    ));
    assert!(matches!(
        view.list(dir, handle, PAGE as u64),
        Err(Fault::Denied)
    ));
}

#[test]
#[ignore = "manual release-mode view measurement"]
fn paginated_cost() {
    let (mut view, dir, handle) = setup(usize::MAX);
    let mut samples = [0u128; 10];
    for sample in &mut samples {
        let start = Instant::now();
        let mut n = 0;
        while n < COUNT {
            let page = view.list(dir, handle, n as u64).unwrap();
            for entry in page.iter().take(PAGE) {
                std::hint::black_box(&entry.name);
                n += 1;
            }
        }
        *sample = start.elapsed().as_micros();
        assert_eq!(n, COUNT);
    }
    samples.sort_unstable();
    println!("10k entries, 64 per reply, 10 runs, micros {samples:?}");
}
