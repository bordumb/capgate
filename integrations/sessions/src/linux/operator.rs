//! Trusted operator commands for a managed private workspace in the test VM.
use super::{Result, restrict, snapshot};
use capgate_session::{
    review::{Decision, DecisionIntent, MAX_ENTRIES, MAX_FILE, MAX_TOTAL, Object, Rights, Store},
    view::Kind,
};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

pub(super) const REVIEWER: u32 = 24002;
pub(super) const STORE: &str = "operator";

fn bounded_bytes(input: impl Read, limit: usize) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    input.take(limit as u64 + 1).read_to_end(&mut data)?;
    if data.len() > limit {
        return Err("private import byte limit".into());
    }
    Ok(data)
}

// The snapshot index requires a frozen tmpfs. Still check the descriptor we
// actually read and enforce both byte limits even if a reported length is stale.
fn import_entry(file: &Path, kind: Kind, remaining: &mut usize) -> Result<Object> {
    let expected = file.symlink_metadata()?;
    match kind {
        Kind::Directory if expected.is_dir() => Ok(Object::directory(expected.mode() & 0o7777)?),
        Kind::File if expected.is_file() => {
            let mut fd = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(file)?;
            let meta = fd.metadata()?;
            if !meta.is_file()
                || meta.nlink() != 1
                || (meta.dev(), meta.ino()) != (expected.dev(), expected.ino())
            {
                return Err("private import file changed".into());
            }
            let limit = MAX_FILE.min(*remaining);
            if meta.len() > limit as u64 {
                return Err("private import byte limit".into());
            }
            let data = bounded_bytes(&mut fd, limit)?;
            let after = fd.metadata()?;
            if data.len() as u64 != meta.len()
                || after.len() != meta.len()
                || after.nlink() != 1
                || after.mode() != meta.mode()
            {
                return Err("private import file changed".into());
            }
            let object = Object::file(meta.mode() & 0o7777, data)?;
            *remaining = remaining
                .checked_sub(object.bytes().len())
                .ok_or("private import byte limit")?;
            Ok(object)
        }
        _ => Err("private import entry type changed".into()),
    }
}

fn import() -> Result<()> {
    let root = Path::new("gw/ws");
    let mut objects = BTreeMap::new();
    let mut remaining = MAX_TOTAL;
    let entries = snapshot::index(root)?;
    if entries.len() > MAX_ENTRIES {
        return Err("workspace entry limit".into());
    }
    for (name, kind) in entries {
        let obj = import_entry(&root.join(&name), kind, &mut remaining)?;
        objects.insert(name, obj);
    }
    // The fixture supervisor owns this key outside the mount, operator UID and jail.
    let reviewer = capgate_crypto::KeyPair::generate(capgate_protocol::SuiteId::Ed25519Compat)?;
    capgate_sdk::save_keypair_exclusive(
        Path::new("reviewer.key"),
        Path::new("reviewer.pub"),
        &reviewer,
    )?;
    let public = reviewer.public_key();
    drop(reviewer);
    restrict(REVIEWER)?;
    Store::create(Path::new(STORE), objects, &public)?;
    Ok(())
}

pub(super) fn command(args: &[OsString]) -> Result<()> {
    let args = args
        .iter()
        .map(|a| a.to_str().ok_or("invalid operator argument"))
        .collect::<std::result::Result<Vec<_>, _>>()?;
    if args == ["init"] {
        return import();
    }
    let intent = |op, id, review, request| {
        let operation = match op {
            "apply" => Decision::Apply,
            "discard" => Decision::Discard,
            _ => return Err(capgate_session::review::Error::Invalid),
        };
        DecisionIntent::new(id, review, request, operation)
    };
    if let [verb @ ("sign" | "verify"), op, id, review, request] = args.as_slice() {
        let choice = intent(*op, *id, *review, *request)?;
        if *verb == "sign" {
            let key = capgate_sdk::load_secret_key(Path::new("reviewer.key"))?;
            std::io::stdout().write_all(&choice.sign(&key)?)?;
        } else {
            let pinned = capgate_sdk::load_public_key(Path::new("reviewer.pub"))?;
            choice.verify(&pinned, &bounded_bytes(std::io::stdin(), 8192)?)?;
        }
        return Ok(());
    }
    // A store owner cannot redirect the supervisor's trust to a different reviewer.
    let pinned = capgate_sdk::load_public_key(Path::new("reviewer.pub"))?;
    restrict(REVIEWER)?;
    let mut store = Store::open(Path::new(STORE))?;
    match args.as_slice() {
        ["start", scope, duration] => {
            let id = store.start(scope, Rights::EDIT, duration.parse()?)?;
            println!("{id}");
        }
        ["head"] => println!("{}", store.head()?),
        ["published", revision, path] => {
            let object = store.published(revision.parse()?, path)?;
            std::io::stdout().write_all(object.bytes())?;
        }
        ["diff", id] => {
            let review = store.freeze(id)?;
            let report = review.render();
            review.check_rendered(&report)?;
            std::io::stdout().write_all(report.as_bytes())?;
        }
        ["apply" | "discard", id, review, request] => {
            let choice = intent(args[0], id, review, request)?;
            let signature = bounded_bytes(std::io::stdin(), 8192)?;
            choice.verify(&pinned, &signature)?;
            println!("head={}", store.commit_decision(&choice, &signature)?);
        }
        ["revoke", id] => store.revoke(id)?,
        ["abandon", id] => store.abandon(id)?,
        ["status", id] => {
            for event in store.history(id)? {
                println!("{event:?}");
            }
        }
        _ => return Err("expected init, start, head, published, diff, sign, verify, apply, discard, revoke, abandon or status".into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn growth_stops_at_one_byte_beyond_the_import_budget() {
        let mut source = &b"abcdef"[..];
        assert!(bounded_bytes(&mut source, 3).is_err());
        assert_eq!(source, b"ef");
        assert_eq!(bounded_bytes(source, 2).unwrap(), b"ef");
        assert!(bounded_bytes(source, 0).is_err());
    }

    #[test]
    fn import_checks_kind_links_and_remaining_bytes_on_the_open_descriptor() {
        let mut buf = [0; 16];
        getrandom::fill(&mut buf).unwrap();
        let dir = std::env::temp_dir().join(capgate_protocol::to_hex(&buf));
        fs::create_dir(&dir).unwrap();
        let file = dir.join("file");
        let alias = dir.join("alias");
        fs::write(&file, b"data").unwrap();
        let mut remaining = 5;
        assert!(import_entry(&file, Kind::Directory, &mut remaining).is_err());
        assert!(import_entry(&dir, Kind::File, &mut remaining).is_err());
        std::os::unix::fs::symlink(&file, &alias).unwrap();
        assert!(import_entry(&alias, Kind::File, &mut remaining).is_err());
        fs::remove_file(&alias).unwrap();
        fs::hard_link(&file, &alias).unwrap();
        assert!(import_entry(&file, Kind::File, &mut remaining).is_err());
        fs::remove_file(&alias).unwrap();
        assert_eq!(remaining, 5);
        assert_eq!(
            import_entry(&file, Kind::File, &mut remaining)
                .unwrap()
                .bytes(),
            b"data"
        );
        assert_eq!(remaining, 1);
        assert!(import_entry(&file, Kind::File, &mut remaining).is_err());
        assert_eq!(remaining, 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
