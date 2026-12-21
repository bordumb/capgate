//! Trusted operator commands for a managed private workspace in the test VM.
use super::{Result, restrict, snapshot};
use capgate_session::{
    review::{Decision, MAX_ENTRIES, MAX_FILE, MAX_TOTAL, Object, Rights, Store},
    view::Kind,
};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

pub(super) const REVIEWER: u32 = 24002;
pub(super) const STORE: &str = "operator";

fn import() -> Result<()> {
    let root = Path::new("gw/ws");
    let mut objects = BTreeMap::new();
    let mut remaining = MAX_TOTAL;
    let entries = snapshot::index(root)?;
    if entries.len() > MAX_ENTRIES {
        return Err("workspace entry limit".into());
    }
    for (name, kind) in entries {
        let file = root.join(&name);
        let meta = file.symlink_metadata()?;
        let mode = meta.mode() & 0o7777;
        let obj = match kind {
            Kind::Directory => Object::directory(mode)?,
            Kind::File => {
                if meta.len() > MAX_FILE.min(remaining) as u64 {
                    return Err("private import byte limit".into());
                }
                let data = fs::read(&file)?;
                remaining -= data.len();
                Object::file(mode, data)?
            }
        };
        objects.insert(name, obj);
    }
    restrict(REVIEWER)?;
    Store::create(Path::new(STORE), objects)?;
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
    restrict(REVIEWER)?;
    let mut store = Store::open(Path::new(STORE))?;
    match args.as_slice(){
        ["start",scope,duration]=>println!("{}",store.start(scope,Rights::EDIT,duration.parse()?)?),
        ["head"]=>println!("{}",store.head()?),
        ["published",revision,path]=>std::io::stdout().write_all(store.published(revision.parse()?,path)?.bytes())?,
        ["diff",id]=>{
            let review=store.freeze(id)?;
            let report=review.render();
            review.check_rendered(&report)?;
            std::io::stdout().write_all(report.as_bytes())?;
        }
        ["apply"|"discard",id,review,request]=>{
            let op=if args[0]=="apply" {Decision::Apply}else{Decision::Discard};
            println!("head={}",store.decide(id,review,request,op)?);
        }
        ["revoke",id]=>store.revoke(id)?,
        ["abandon",id]=>store.abandon(id)?,
        ["status",id]=>for event in store.history(id)? {println!("{event:?}");},
        _=>return Err("expected init, start, head, published, diff, apply, discard, revoke, abandon or status".into())
    }
    Ok(())
}
