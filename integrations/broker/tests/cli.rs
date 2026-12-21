mod common;
use common::Temp;
use serde_json::Value;
use std::process::Command;

fn invoke(t: &Temp, args: &[&str], success: bool) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_capgate-broker-lab"))
        .args(args)
        .current_dir(&t.0)
        .env_clear()
        .output()
        .unwrap();
    assert_eq!(result.status.success(), success, "{args:?} {result:?}");
    if result.stdout.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn synthetic_demo_verifies_offline_without_operator_state() {
    let t = Temp::new();
    let demo = invoke(&t, &["demo", "lab"], true);
    assert_eq!(demo["fresh_read"], "Succeeded");
    assert_eq!(demo["query"], "Unknown");
    for item in ["roles", "broker.db", "provider.db"] {
        std::fs::rename(t.0.join("lab").join(item), t.0.join(item)).unwrap();
    }
    let report = invoke(
        &t,
        &[
            "audit",
            "lab/evidence.jsonl",
            "lab/policy.json",
            "lab/anchor.json",
            "--require-final-anchor",
        ],
        true,
    );
    assert_eq!(report["totals"]["rows"]["unresolved"], 150);
    assert_eq!(report["unresolved"][0], "analytics:unresolved");
    let unanchored = invoke(
        &t,
        &["audit", "lab/evidence.jsonl", "lab/policy.json"],
        true,
    );
    assert!(unanchored["totals"].is_null());
    invoke(
        &t,
        &[
            "audit",
            "lab/evidence.jsonl",
            "lab/policy.json",
            "--require-final-anchor",
        ],
        false,
    );
}

#[test]
fn separate_keys_sign_the_exact_reviewed_draft_across_terminals() {
    let t = Temp::new();
    invoke(&t, &["init", "lab"], true);
    for role in ["alice", "owner"] {
        std::fs::rename(t.0.join("lab/roles").join(role), t.0.join(role)).unwrap();
    }
    invoke(
        &t,
        &[
            "client",
            "propose",
            "lab/policy.json",
            "draft",
            "alice",
            "q91",
            "lab/draft.json",
            "Compare callbacks",
            "request",
        ],
        true,
    );
    let received = invoke(&t, &["receive", "lab", "request", "request"], true);
    let review = invoke(
        &t,
        &["client", "review", "lab/policy.json", "request"],
        true,
    );
    assert_eq!(received, review);
    assert_eq!(review["requester"], "alice");
    assert_eq!(review["issuer"], "issuer");
    assert_eq!(
        review["operation"]["OpenDraft"]["target"]["principal"],
        "payments-review"
    );
    assert_eq!(
        review["operation"]["OpenDraft"]["body"],
        "Compare the callback with the login flow."
    );
    let digest = review["review_digest"].as_str().unwrap();
    invoke(
        &t,
        &[
            "client",
            "decide",
            "lab/policy.json",
            "request",
            "owner",
            "owner",
            "approve",
            "wrong",
            "decision",
        ],
        false,
    );
    invoke(
        &t,
        &[
            "client",
            "decide",
            "lab/policy.json",
            "request",
            "owner",
            "owner",
            "approve",
            digest,
            "decision",
        ],
        true,
    );
    assert_eq!(
        invoke(&t, &["receive", "lab", "decision", "decision"], true),
        "Approved"
    );
    assert_eq!(invoke(&t, &["install", "lab", "q91"], true), "Active");
    invoke(
        &t,
        &[
            "client",
            "sign-use",
            "lab/policy.json",
            "request",
            "alice",
            "publish",
            "1",
            "action",
        ],
        true,
    );
    let response = invoke(&t, &["receive", "lab", "action", "action"], true);
    assert_eq!(response["reply"]["status"], "Succeeded");
    assert!(response["output"].as_str().unwrap().contains("opened"));
    let retry = invoke(&t, &["receive", "lab", "action", "action"], true);
    assert_eq!(retry["reply"], response["reply"]);
    assert!(retry["output"].is_null());
    let db = rusqlite::Connection::open(t.0.join("lab/provider.db")).unwrap();
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM effects WHERE accepted=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    let posted: Vec<u8> = db
        .query_row("SELECT request FROM effects WHERE accepted=1", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(count, 1);
    assert_eq!(posted, std::fs::read(t.0.join("lab/draft.json")).unwrap());
}

#[test]
fn explicit_request_install_fresh_read_and_session_revocation() {
    let t = Temp::new();
    invoke(&t, &["init", "lab"], true);
    let denied = invoke(
        &t,
        &["submit", "lab", "s17", "first", "1", "lab/payments.json"],
        false,
    );
    assert_eq!(denied["reply"]["status"]["Denied"], "Scope");
    let response = invoke(
        &t,
        &[
            "request",
            "lab",
            "s17",
            "q",
            "lab/payments.json",
            "Please review",
        ],
        true,
    );
    let review = invoke(&t, &["inspect", "lab", "q"], true);
    assert_eq!(response["request_id"], "s17:q");
    for field in [
        "session",
        "requester",
        "operation",
        "deadline_unix_s",
        "untrusted_note",
        "review_digest",
    ] {
        assert_eq!(response[field], review[field]);
    }
    let digest = review["review_digest"].as_str().unwrap();
    assert_eq!(
        review["operation"]["Read"]["path"],
        "src/payments/stripe.rs"
    );
    invoke(&t, &["vote", "lab", "q", "owner", "approve", digest], true);
    invoke(&t, &["install", "lab", "q"], true);
    let fresh = invoke(&t, &["use", "lab", "q", "fresh", "1"], true);
    assert_eq!(fresh["output"], "pub fn callback() {}");
    invoke(&t, &["revoke", "lab", "s17"], true);
    let after = invoke(&t, &["use", "lab", "q", "later", "2"], false);
    assert_eq!(after["reply"]["status"]["Denied"], "Revoked");
}

#[test]
fn lost_response_reconciles_in_an_independent_process() {
    let t = Temp::new();
    invoke(&t, &["init", "lab"], true);
    invoke(
        &t,
        &[
            "request",
            "lab",
            "draft",
            "q91",
            "lab/draft.json",
            "For review",
        ],
        true,
    );
    let review = invoke(&t, &["inspect", "lab", "q91"], true);
    let digest = review["review_digest"].as_str().unwrap();
    invoke(
        &t,
        &["vote", "lab", "q91", "owner", "approve", digest],
        true,
    );
    invoke(&t, &["install", "lab", "q91"], true);
    let unknown = invoke(
        &t,
        &["use", "lab", "q91", "post", "1", "--drop-reply"],
        false,
    );
    assert_eq!(unknown["code"], -32006);
    assert_eq!(
        invoke(&t, &["status", "lab", "post"], true)["status"],
        "Unknown"
    );
    assert_eq!(
        invoke(&t, &["reconcile", "lab", "post"], true)["status"],
        "Succeeded"
    );
    invoke(&t, &["export", "lab", "output"], true);
    let r = invoke(
        &t,
        &[
            "audit",
            "output/evidence.jsonl",
            "lab/policy.json",
            "output/anchor.json",
            "--require-final-anchor",
        ],
        true,
    );
    assert_eq!(r["unresolved"], serde_json::json!([]));
}

#[test]
fn simultaneous_cancellation_and_approval_leave_no_installable_permission() {
    use std::sync::Barrier;
    let t = Temp::new();
    invoke(&t, &["init", "lab"], true);
    invoke(
        &t,
        &[
            "request",
            "lab",
            "s17",
            "r82",
            "lab/payments.json",
            "Review",
        ],
        true,
    );
    let view = invoke(&t, &["inspect", "lab", "r82"], true);
    let digest = view["review_digest"].as_str().unwrap();
    let barrier = Barrier::new(2);
    // Separate CLI processes can race to be the sole writer. If one
    // loses the lock, resubmit that same decision after both have exited.
    let vote = |role, choice| {
        Command::new(env!("CARGO_BIN_EXE_capgate-broker-lab"))
            .args(["vote", "lab", "r82", role, choice, digest])
            .current_dir(&t.0)
            .env_clear()
            .output()
            .unwrap()
    };
    let contenders = [("alice", "cancel"), ("owner", "approve")];
    let results = std::thread::scope(|scope| {
        let jobs = contenders.map(|(role, choice)| {
            scope.spawn({
                let barrier = &barrier;
                let vote = &vote;
                move || {
                    barrier.wait();
                    vote(role, choice)
                }
            })
        });
        jobs.map(|job| job.join().unwrap())
    });
    assert!(results.iter().any(|r| r.status.success()));
    for ((role, choice), mut r) in contenders.into_iter().zip(results) {
        if r.stderr == b"Busy\n" {
            r = vote(role, choice);
        }
        if choice == "cancel" {
            assert!(r.status.success(), "{r:?}");
            assert_eq!(
                serde_json::from_slice::<Value>(&r.stdout).unwrap(),
                "Cancelled"
            );
        } else if !r.status.success() {
            assert_eq!(r.stderr, b"Conflict\n");
        }
    }
    assert_eq!(
        invoke(&t, &["inspect", "lab", "r82"], true)["status"],
        "Cancelled"
    );
    invoke(&t, &["install", "lab", "r82"], false);
    invoke(&t, &["export", "lab", "bundle"], true);
    let replay = invoke(
        &t,
        &[
            "audit",
            "bundle/evidence.jsonl",
            "lab/policy.json",
            "bundle/anchor.json",
            "--require-final-anchor",
        ],
        true,
    );
    assert_eq!(replay["reviews_at_log_end"]["s17:r82"], "Cancelled");
}

#[test]
fn inspection_and_status_never_recover_or_require_the_host_signing_key() {
    use capgate_broker_lab::{adapters::TypedCall, pilot::*, *};
    use std::time::{SystemTime, UNIX_EPOCH};
    let t = Temp::new();
    invoke(&t, &["init", "lab"], true);
    let root = t.0.join("lab");
    let open = || {
        let policy = Policy::decode(&load(&root.join("policy.json")).unwrap()).unwrap();
        Broker::<TypedCall>::open(
            &root.join("broker.db"),
            policy,
            load_key(&root, "host").unwrap(),
            || {
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
            },
            false,
        )
        .unwrap()
    };
    let mut b = open();
    let alice = load_key(&root, "alice").unwrap();
    let deadline = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 600;
    let req = b
        .policy()
        .intent("s17", deadline, &read("src/payments/stripe.rs"))
        .unwrap()
        .request("q", "", &alice)
        .unwrap();
    b.request(req).unwrap();
    let call = b
        .policy()
        .intent("analytics", deadline, &query(10))
        .unwrap()
        .submit("pending", 1, None, &alice)
        .unwrap();
    assert_eq!(b.authorize(call).unwrap().status, Status::Pending);
    let before = b.evidence().unwrap();
    std::fs::rename(root.join("roles/host"), t.0.join("away")).unwrap();
    for _ in 0..2 {
        assert_eq!(
            invoke(&t, &["status", "lab", "pending"], true)["status"],
            "Pending"
        );
        assert_eq!(
            invoke(&t, &["inspect", "lab", "q"], true)["status"],
            "Pending"
        );
        assert_eq!(b.evidence().unwrap(), before);
    }
    drop(b);
    assert_eq!(
        invoke(&t, &["status", "lab", "pending"], true)["status"],
        "Pending"
    );
    std::fs::rename(t.0.join("away"), root.join("roles/host")).unwrap();
    assert_eq!(open().reply("pending").unwrap().status, Status::NotExecuted);
}

#[test]
fn lost_metered_reply_returns_structured_code_and_blocks_sibling_overdraft() {
    let t = Temp::new();
    invoke(&t, &["init", "lab"], true);
    let args = [
        "submit",
        "lab",
        "analytics",
        "request",
        "1",
        "lab/query.json",
        "--drop-reply",
    ];
    let unknown = invoke(&t, &args, false);
    assert_eq!(unknown["code"], -32006);
    assert_eq!(unknown["reply"]["status"], "Unknown");
    assert_eq!(invoke(&t, &args, false), unknown);
    let sibling = serde_json::to_vec(&capgate_broker_lab::pilot::query(100)).unwrap();
    std::fs::write(t.0.join("sibling.json"), sibling).unwrap();
    let reply = invoke(
        &t,
        &["submit", "lab", "secondary", "second", "1", "sibling.json"],
        false,
    );
    assert_eq!(reply["reply"]["status"]["Denied"], "QuotaExceeded");
    let settled = invoke(&t, &["reconcile", "lab", "analytics:request"], true);
    assert_eq!(settled["status"], "Succeeded");
    let db = rusqlite::Connection::open(t.0.join("lab/provider.db")).unwrap();
    let count: i64 = db
        .query_row("SELECT COUNT(*) FROM effects", [], |r| r.get(0))
        .unwrap();
    assert_eq!(count, 1);
}

#[test]
fn synthetic_provider_key_stays_out_of_session_files_reports_and_diagnostics() {
    let t = Temp::new();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_capgate-broker-lab"))
            .args(args)
            .current_dir(&t.0)
            .env_clear()
            .output()
            .unwrap()
    };
    let demo = run(&["demo", "lab"]);
    assert!(demo.status.success());
    let key = std::fs::read(t.0.join("lab/roles/service")).unwrap();
    assert!(!key.is_empty());
    let markers = [
        key.clone(),
        capgate_protocol::to_hex(&key).into_bytes(),
        serde_json::to_vec(&key).unwrap(),
        format!("{key:?}").into_bytes(),
    ];
    let exposes_key = |bytes: &[u8]| {
        markers
            .iter()
            .any(|m| bytes.windows(m.len()).any(|window| window == m))
    };
    assert!(exposes_key(&key));
    let denied = run(&[
        "submit",
        "lab",
        "analytics",
        "second",
        "2",
        "lab/query.json",
    ]);
    assert!(!denied.status.success());
    assert!(!denied.stderr.is_empty());
    assert_eq!(
        serde_json::from_slice::<Value>(&denied.stdout).unwrap()["reply"]["status"]["Denied"],
        "Unresolved"
    );
    let unresolved = run(&["status", "lab", "unresolved"]);
    assert!(unresolved.status.success());
    let audit = run(&[
        "audit",
        "lab/evidence.jsonl",
        "lab/policy.json",
        "lab/anchor.json",
        "--require-final-anchor",
    ]);
    assert!(audit.status.success());
    for process in [demo, denied, unresolved, audit] {
        assert!(!exposes_key(&process.stdout));
        assert!(!exposes_key(&process.stderr));
    }
    for file in [
        "draft.json",
        "policy.json",
        "evidence.jsonl",
        "anchor.json",
        "query.json",
        "restart.json",
        "login.json",
        "payments.json",
    ] {
        let bytes = std::fs::read(t.0.join("lab").join(file)).unwrap();
        assert!(!exposes_key(&bytes), "sensitive bytes in {file}");
    }
}
