#![allow(dead_code)]
use capgate_broker_lab::{
    adapters::{Fixture, Publication, TypedCall},
    pilot::*,
    *,
};
use capgate_crypto::random_object_id;
use capgate_protocol::to_hex;
use std::{cell::Cell, path::PathBuf, rc::Rc};

pub type Pilot = Broker<TypedCall>;
pub struct Temp(pub PathBuf);
impl Temp {
    pub fn new() -> Self {
        let path = std::env::temp_dir().join(to_hex(random_object_id().unwrap().as_bytes()));
        new_directory(&path).unwrap();
        Self(path.canonicalize().unwrap())
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub struct Lab {
    pub keys: Keys,
    pub reviewer: capgate_crypto::KeyPair,
    pub target: Publication,
    pub root: Temp,
    pub at: Rc<Cell<u64>>,
}
impl Lab {
    pub fn new() -> Self {
        let keys = Keys::generate().unwrap();
        let root = Temp::new();
        let managed = root.0.join("managed");
        let reviewer =
            capgate_crypto::KeyPair::generate(capgate_protocol::SuiteId::Ed25519Compat).unwrap();
        create_demo_workspace(&managed, &reviewer).unwrap();
        let target =
            Publication::bind(&managed, DEMO_APPLY, DEMO_HEAD, keys.key("publisher")).unwrap();
        Self {
            keys,
            reviewer,
            root,
            target,
            at: Rc::new(Cell::new(1000)),
        }
    }
    pub fn draft(&self) -> TypedCall {
        draft(&self.target)
    }
    pub fn order(&self, b: &Pilot, target: Revocation) -> RevokeOrder {
        RevokeOrder::sign(
            b.policy(),
            self.keys.key("revoker"),
            target,
            random_object_id().unwrap(),
            self.at.get(),
        )
        .unwrap()
    }
    pub fn config(&self) -> Config {
        self.keys.config(1000, &self.target).unwrap()
    }
    pub fn open(&self, init: bool) -> Pilot {
        self.with(self.config(), init).unwrap()
    }
    pub fn with(&self, config: Config, init: bool) -> Result<Pilot> {
        let at = self.at.clone();
        Pilot::open(
            &self.root.0.join("broker.db"),
            Policy::new(config)?,
            self.keys.copy("host")?,
            move || at.get(),
            init,
        )
    }
    pub fn service(&self) -> Fixture {
        Fixture::provision(
            &self.root.0.join("provider.db"),
            self.keys.copy("service").unwrap(),
            &self.target,
            &self.root.0.join("managed"),
            &Policy::new(self.config()).unwrap(),
        )
        .unwrap()
    }
    pub fn request(&self, b: &mut Pilot, session: &str, id: &str, call: &TypedCall) -> Intent {
        let i = b.policy().intent(session, 1500, call).unwrap();
        let caller = self.keys.key(b.policy().requester(session).unwrap());
        let r = i
            .clone()
            .request(id, "Review the exact operation", caller)
            .unwrap();
        assert_eq!(b.request(r).unwrap(), format!("{session}:{id}"));
        i
    }
    pub fn vote(&self, b: &Pilot, id: &str, role: &str, d: Decision) -> Vote {
        b.inspect(id)
            .unwrap()
            .decide(role, self.keys.key(role), d)
            .unwrap()
    }
    pub fn install(&self, b: &mut Pilot, id: &str) {
        assert_eq!(b.advance(id).unwrap(), ReviewStatus::Issuing);
        let key = self.keys.key(
            b.policy()
                .issuer(b.inspect(id).unwrap().intent().session())
                .unwrap(),
        );
        assert_eq!(b.issue(id, key).unwrap(), ReviewStatus::Issued);
        assert_eq!(b.advance(id).unwrap(), ReviewStatus::Active);
    }
    pub fn approve(&self, b: &mut Pilot, session: &str, id: &str, call: &TypedCall) -> Intent {
        let i = self.request(b, session, id, call);
        for role in ["owner", "lead"] {
            if b.decide(self.vote(b, id, role, Decision::Approve)).unwrap()
                == ReviewStatus::Approved
            {
                break;
            }
        }
        self.install(b, id);
        i
    }
    pub fn sign(&self, i: &Intent, id: &str, seq: u64, approval: Option<&str>) -> Submission {
        i.clone()
            .submit(id, seq, approval, self.keys.key("alice"))
            .unwrap()
    }
    pub fn direct(
        &self,
        b: &Pilot,
        session: &str,
        id: &str,
        seq: u64,
        call: TypedCall,
    ) -> Submission {
        let i = b.policy().intent(session, 1500, &call).unwrap();
        i.submit(
            id,
            seq,
            None,
            self.keys.key(b.policy().requester(session).unwrap()),
        )
        .unwrap()
    }
}
pub fn replay(b: &Pilot) -> Report {
    audit::<TypedCall>(
        b.policy(),
        &b.evidence().unwrap(),
        Some(&b.anchor().unwrap()),
        true,
    )
    .unwrap()
}
