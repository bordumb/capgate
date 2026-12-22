//! Acceptance tests and negative controls for Spec 0031
//! (`docs/specs/0031_outbound_channels_for_enforced_sessions.md`) on a real enforced Linux host.
#![cfg(target_os = "linux")]

use capgate_protocol::{
    DispatchRecordBody, ExecOutcome, ExecRecordBody, ParsedRecord, RecordDomain, parse_lower_hex,
};
use serde_json::{Value, json};
use std::fs;
use std::io::ErrorKind;
use std::net::TcpListener;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixListener};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn capgate(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_capgate"))
        .args(args)
        .stdin(Stdio::null())
        .env_remove("CAPGATE_SESSION_ID")
        .output()
        .expect("spawn capgate")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The command's own output comes first, then Capgate's session summary.
fn assert_first_line(out: &Output, expected: &str) {
    assert_eq!(
        text(&out.stdout).lines().next(),
        Some(expected),
        "{}",
        text(&out.stderr)
    );
}

fn capgate_ok(args: &[&str]) -> String {
    let out = capgate(args);
    assert!(out.status.success(), "{args:?}: {}", text(&out.stderr));
    text(&out.stdout)
}

fn enforced_ready() -> bool {
    let caps = capgate_files::HostContainmentCapabilities::probe();
    let required = std::env::var("CAPGATE_REQUIRE_LINUX_ENFORCED").as_deref() == Ok("1");
    assert!(
        caps.enforced_ready() || !required,
        "missing enforced prerequisites: {:?}",
        caps.missing_enforced_prerequisites()
    );
    caps.enforced_ready()
}

fn python() -> &'static str {
    if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    }
}

/// Enforced deployment home with one read grant on `src`.
struct EnforcedHome {
    dir: PathBuf,
}

impl EnforcedHome {
    fn new(tag: &str) -> Self {
        let id = capgate_runtime::random_object_id().expect("random id");
        let short = &capgate_protocol::to_hex(id.as_bytes())[..12];
        let home = Self {
            dir: std::env::temp_dir().join(format!("cg-s31-{tag}-{short}")),
        };
        let ws = home.path("ws");
        fs::create_dir_all(ws.join("src")).expect("workspace");
        fs::write(ws.join("src/app.txt"), "v1\n").expect("app");
        capgate_ok(&[
            "init",
            "--home",
            &home.arg("home"),
            "--workspace-dir",
            &home.arg("ws"),
            "--mode",
            "enforced",
            "--profile",
            "ed25519",
        ]);
        capgate_ok(&[
            "keygen",
            "--suite",
            "ed25519",
            "--out-key",
            &home.arg("leaf.key"),
            "--out-pub",
            &home.arg("leaf.pub"),
        ]);
        capgate_ok(&[
            "grant",
            "--home",
            &home.arg("home"),
            "--child-pub",
            &home.arg("leaf.pub"),
            "--match",
            "prefix",
            "--scope",
            "src",
            "--ops",
            "read_file,list_directory",
            "--ttl",
            "1h",
            "--out",
            &home.arg("work.cap"),
        ]);
        home
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn arg(&self, name: &str) -> String {
        self.path(name).to_str().expect("UTF-8 path").to_owned()
    }

    fn run_python(&self, script: &str) -> Output {
        capgate(&[
            "run",
            "--home",
            &self.arg("home"),
            "--grant",
            &self.arg("work.cap"),
            "--leaf-key",
            &self.arg("leaf.key"),
            "--mode",
            "enforced",
            "--",
            python(),
            "-c",
            script,
        ])
    }
}

impl Drop for EnforcedHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// The filter refuses with `EPERM`. A kernel that merely lacks a family answers `EAFNOSUPPORT`,
/// so this proves the rule itself, on hosts with and without VM sockets.
#[test]
fn sec7_session_may_only_create_local_and_ip_sockets() {
    if !enforced_ready() {
        return;
    }
    let home = EnforcedHome::new("families");
    let out = home.run_python(
        r#"
import ctypes, errno
libc = ctypes.CDLL(None, use_errno=True)
STREAM, DGRAM = 1, 2
def attempt(call, *args):
    ctypes.set_errno(0)
    return 0 if call(*args) >= 0 else ctypes.get_errno()
pair = (ctypes.c_int * 2)()
UNIX, INET, INET6, NETLINK, PACKET, ALG, VSOCK = 1, 2, 10, 16, 17, 38, 40
for family in (UNIX, INET, INET6, NETLINK):
    got = attempt(libc.socket, family, 3 if family == NETLINK else STREAM, 0)
    assert got in (0, errno.EAFNOSUPPORT), f"family {family}: {errno.errorcode[got]}"
assert attempt(libc.socketpair, UNIX, STREAM, 0, pair) == 0
for family in (VSOCK, ALG, PACKET, *range(0, 64)):
    if family in (UNIX, INET, INET6, NETLINK):
        continue
    for kind in (STREAM, DGRAM, 5):
        got = attempt(libc.socket, family, kind, 0)
        assert got == errno.EPERM, f"socket family {family}: {errno.errorcode.get(got, got)}"
        got = attempt(libc.socketpair, family, kind, 0, pair)
        assert got == errno.EPERM, f"pair family {family}: {errno.errorcode.get(got, got)}"
# The kernel reads the family as a 32-bit int, so high bits must not hide it.
nr = {"aarch64": 198, "x86_64": 41}[__import__("os").uname().machine]
wide = ctypes.c_ulong((1 << 32) | VSOCK)
assert attempt(libc.syscall, ctypes.c_long(nr), wide, STREAM, 0) == errno.EPERM
print("FAMILIES_OK")
"#,
    );
    assert_first_line(&out, "FAMILIES_OK");
}

#[test]
fn sec7_session_without_a_channel_reaches_no_host_listener() {
    if !enforced_ready() {
        return;
    }
    let home = EnforcedHome::new("no-way-out");
    let v4 = TcpListener::bind("127.0.0.1:0").expect("IPv4 listener");
    let v6 = TcpListener::bind("[::1]:0").ok();
    let name = home.dir.file_name().unwrap().as_encoded_bytes().to_vec();
    let abstract_addr = SocketAddr::from_abstract_name(&name).expect("abstract name");
    let local = UnixListener::bind_addr(&abstract_addr).expect("abstract listener");
    let probe = format!(
        r#"
import socket
def closed(family, address):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.settimeout(3)
    try:
        s.connect(address)
    except OSError:
        return True
    return False
assert closed(socket.AF_INET, ("127.0.0.1", {v4}))
assert closed(socket.AF_INET, ("169.254.169.254", 80))
assert closed(socket.AF_INET, ("192.0.2.1", 443))
assert closed(socket.AF_INET6, ("::1", {v6}))
assert closed(socket.AF_INET6, ("2001:db8::1", 443))
assert closed(socket.AF_UNIX, "\0{name}")
try:
    socket.getaddrinfo("ungranted.example", 443)
    raise SystemExit("a name resolved inside the session")
except socket.gaierror:
    pass
print("CLOSED")
"#,
        v4 = v4.local_addr().unwrap().port(),
        v6 = v6.as_ref().map_or(1, |l| l.local_addr().unwrap().port()),
        name = text(&name),
    );
    let out = home.run_python(&probe);
    assert_first_line(&out, "CLOSED");

    v4.set_nonblocking(true).unwrap();
    assert_eq!(v4.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    if let Some(v6) = v6 {
        v6.set_nonblocking(true).unwrap();
        assert_eq!(v6.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    }
    local.set_nonblocking(true).unwrap();
    assert_eq!(local.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    // Negative control: the same probe outside a session must find the listeners.
    let outside = Command::new(python())
        .args(["-c", &probe])
        .output()
        .expect("probe outside");
    assert!(!outside.status.success());
    assert!(local.accept().is_ok() || v4.accept().is_ok());
}

/// Run one scenario of the private end-to-end stage and return its report.
fn stage(scenario: &str) -> Option<Value> {
    if !enforced_ready() {
        return None;
    }
    let dir = StageDir::new(scenario);
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/support/outbound_stage.py"
    );
    let out = Command::new(python())
        .args([script, env!("CARGO_BIN_EXE_capgate")])
        .arg(&dir.0)
        .arg(scenario)
        .stdin(Stdio::null())
        .env_remove("CAPGATE_SESSION_ID")
        .output()
        .expect("run stage");
    assert!(out.status.success(), "{}", text(&out.stderr));
    Some(serde_json::from_slice(&out.stdout).expect("stage report"))
}

struct StageDir(PathBuf);

impl StageDir {
    fn new(tag: &str) -> Self {
        let id = capgate_runtime::random_object_id().expect("random id");
        let short = &capgate_protocol::to_hex(id.as_bytes())[..12];
        let dir = std::env::temp_dir().join(format!("cg-stage-{tag}-{short}"));
        fs::create_dir(&dir).expect("stage directory");
        Self(dir)
    }
}

impl Drop for StageDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn assert_closed_within_a_second(report: &Value) {
    let delay = report["close_delay"].as_f64();
    assert!(delay.is_some_and(|s| s < 1.0), "{report:#}");
}

const PUBLIC: &str = "11.22.33.44";

#[test]
fn sec7_a_session_reaches_only_its_granted_host_and_capgate_never_sees_the_contents() {
    let Some(report) = stage("exchange") else {
        return;
    };
    // The client verified the server's own certificate, so nothing in between opened the pipe.
    let expected = [
        "HTTP/1.1 200 Connection established",
        "hello from the server",
        "HTTP/1.1 403 host not granted",
        "HTTP/1.1 403 host not granted",
        "HTTP/1.1 403 host not granted",
        "blocked blocked",
        "v1",
    ];
    assert_eq!(report["out"], json!(expected), "{report:#}");
    assert_eq!(report["accepted"], json!([PUBLIC]), "{report:#}");
    assert_eq!(report["server_got_secret"], true, "{report:#}");
    assert_eq!(report["secret_found_in"], json!([]), "{report:#}");
    assert_eq!(report["secret_printed"], false, "{report:#}");
    assert_eq!(report["search_works"], true, "{report:#}");
    let err = report["err"].as_str().unwrap();
    for line in [
        "connection=api.example.com:443: the command can reach only this host",
        "connection=api.example.com:443 opened=1 ",
        "refused 3: host not granted",
    ] {
        assert!(err.contains(line), "missing {line:?} in {err}");
    }
}

#[test]
fn sec7_a_granted_name_with_a_private_address_is_never_contacted() {
    let Some(report) = stage("private-address") else {
        return;
    };
    assert_eq!(
        report["out"],
        json!(["HTTP/1.1 502 host unreachable"]),
        "{report:#}"
    );
    let footer = report["err"].as_str().unwrap().lines().last().unwrap();
    let footer: Value = serde_json::from_str(footer).expect("one JSON summary");
    let connection = &footer["connection"];
    assert_eq!(connection["host"], "api.example.com:443", "{footer:#}");
    assert_eq!(connection["opened"], 0, "{footer:#}");
    assert_eq!(connection["refused"], json!({"host unreachable": 1}));
    assert_eq!(report["accepted"], json!([]), "{report:#}");
}

#[test]
fn sec7_revoking_only_the_connection_cuts_the_answer_and_keeps_file_access() {
    let Some(report) = stage("revoke-connection") else {
        return;
    };
    assert_eq!(report["revoke_code"], 0, "{report:#}");
    assert_closed_within_a_second(&report);
    assert_eq!(
        report["out"],
        json!(["cut", "HTTP/1.1 403 revoked", "v1"]),
        "{report:#}"
    );
}

#[test]
fn sec7_revoking_the_session_cuts_the_answer_and_file_access() {
    let Some(report) = stage("revoke-session") else {
        return;
    };
    assert_eq!(report["revoke_code"], 0, "{report:#}");
    assert_closed_within_a_second(&report);
    assert_eq!(
        report["out"],
        json!(["cut", "HTTP/1.1 403 revoked", "read denied"]),
        "{report:#}"
    );
}

#[test]
fn sec7_expiry_cuts_the_answer() {
    let Some(report) = stage("expire") else {
        return;
    };
    assert_eq!(
        report["out"],
        json!(["cut", "HTTP/1.1 403 expired", "read denied"]),
        "{report:#}"
    );
}

#[test]
fn sec7_a_killed_supervisor_takes_its_connection_with_it() {
    let Some(report) = stage("killed") else {
        return;
    };
    assert_closed_within_a_second(&report);
    // The next session starts on the same state, which held a finished open.
    assert_eq!(report["code"], 0, "{report:#}");
    assert_eq!(report["out"], json!(["v1"]), "{report:#}");
}

fn lines(value: &Value) -> Vec<&str> {
    let lines = value.as_array().expect("list of lines");
    lines.iter().map(|line| line.as_str().unwrap()).collect()
}

fn assert_contains(report: &Value, field: &str, wanted: &[&str]) {
    let text = report[field].as_str().unwrap();
    for part in wanted {
        assert!(text.contains(part), "missing {part:?} in {text}");
    }
}

#[test]
fn sec7_revoking_one_session_leaves_a_separately_granted_one_connected() {
    let Some(report) = stage("separate") else {
        return;
    };
    assert_eq!(report["revoke_code"], 0, "{report:#}");
    assert_closed_within_a_second(&report);
    assert_eq!(lines(&report["out"])[1], "HTTP/1.1 403 revoked");
    let connected = "HTTP/1.1 200 Connection established";
    assert_eq!(report["other"], json!(["open", connected, "v1"]));
    assert_eq!(report["other_code"], 0, "{report:#}");
}

#[test]
fn sec7_the_most_open_connections_do_not_delay_reads_or_revocation() {
    let Some(report) = stage("busy") else {
        return;
    };
    assert_eq!(report["over"], "HTTP/1.1 403 limit reached", "{report:#}");
    assert_eq!(report["revoke_codes"], json!([0, 0]), "{report:#}");
    assert_eq!(report["out"], json!(["32"]), "all must close: {report:#}");
    // Three times this run's own quiet time, plus room for pauses of a shared computer. A gateway
    // that waited for the streams would never finish, because they do not end by themselves.
    for (quiet, busy, room) in [
        ("quiet_read", "busy_read", 2.0),
        ("quiet_revoke", "busy_revoke", 5.0),
    ] {
        let seconds = |name: &str| report[name].as_f64().unwrap();
        assert!(
            seconds(busy) <= 3.0 * seconds(quiet) + room,
            "{busy}: {report:#}"
        );
    }
}

/// How the log says each opening ended.
fn logged_opens(report: &Value) -> (usize, Vec<ExecOutcome>) {
    let (mut dispatched, mut outcomes) = (0, Vec::new());
    for record in lines(&report["log"]) {
        let raw = parse_lower_hex(record).unwrap();
        let (domain, body, _) = ParsedRecord::peek_header(&raw).unwrap();
        match domain {
            RecordDomain::Dispatch => {
                let body = DispatchRecordBody::decode_exact(&body).unwrap();
                dispatched += usize::from(body.executor_id.as_str() == "outbound-connection");
            }
            RecordDomain::Exec => {
                let body = ExecRecordBody::decode_exact(&body).unwrap();
                if body.executor_id.as_str() == "outbound-connection" {
                    outcomes.push(body.outcome);
                }
            }
            _ => {}
        }
    }
    (dispatched, outcomes)
}

#[test]
fn sec7_after_any_crash_the_log_accounts_for_every_connection_the_server_saw() {
    let Some(report) = stage("records") else {
        return;
    };
    // The next session starts on the recovered state, and the whole log verifies offline.
    assert_eq!(report["code"], 0, "{report:#}");
    assert_eq!(report["verify_code"], 0, "{report:#}");
    assert_eq!(
        report["counts"],
        json!({"connecting": 0, "before": 0, "on_accept": 1, "flowing": 1})
    );
    let seen = usize::try_from(report["seen"].as_u64().unwrap()).unwrap();
    let (dispatched, outcomes) = logged_opens(&report);
    let count = |wanted| outcomes.iter().filter(|got| **got == wanted).count();
    let (succeeded, unknown) = (count(ExecOutcome::Succeeded), count(ExecOutcome::Unknown));
    let summary = format!("seen={seen} dispatched={dispatched} {outcomes:?}");
    assert_eq!(dispatched, outcomes.len(), "unsettled: {summary}");
    assert_eq!(succeeded + unknown, outcomes.len(), "{summary}");
    // Dispatch is on disk before the server sees anything. A recorded success was really seen.
    assert!(dispatched > seen && seen >= succeeded, "{summary}");
    // The first kill came while the connection was still being made, so nobody can say how that
    // opening ended. One kill came after data flowed.
    assert!(unknown >= 1 && succeeded >= 1, "{summary}");
}

#[test]
fn sec7_an_unmodified_package_installer_uses_the_same_connection() {
    let Some(report) = stage("mirror") else {
        return;
    };
    let names: Vec<String> = (0..12).map(|n| format!("demo{n}")).collect();
    assert_eq!(
        report["out"],
        json!([names.join(" "), "HTTP/1.1 403 host not granted"]),
        "{report:#}"
    );
    let connection = &report["connection"];
    assert_eq!(connection["host"], "pkg.example.com:443");
    let opened = connection["opened"].as_u64().unwrap();
    assert!(opened >= 12, "{connection:#}");
    assert_eq!(report["accepted"].as_array().unwrap().len() as u64, opened);
}

#[test]
fn sec3_5_a_hidden_program_names_its_option_and_only_that_directory_is_shown() {
    let Some(report) = stage("program") else {
        return;
    };
    let hidden = &report["hidden"];
    assert_eq!(hidden["code"], 125, "{hidden:#}");
    let missing = "the session cannot see the program 'agent'";
    assert_contains(hidden, "err", &[missing, "--program /srv/tool/bin\n"]);
    assert_eq!(report["shown"]["code"], 0, "{report:#}");
    // Found through a hidden link, read-only, with no neighbours, saved settings or home.
    // The owner's socket and pipe in it lead nowhere, and a crash cannot save its memory.
    let expected = [
        "hi",
        "OSError30",
        "['tool'] ['bin']",
        "[] False",
        "ConnectionRefusedError111 OSError6",
        "True",
    ];
    assert_eq!(report["shown"]["out"], json!(expected), "{report:#}");
    for (name, why) in [
        ("home", "contains your whole home directory"),
        ("keys", "Capgate's own files"),
        ("workspace", "your project"),
        ("missing", "cannot find 'no-such-program'"),
    ] {
        assert_eq!(report[name]["code"], 125, "{name}");
        assert_contains(&report[name], "err", &[why]);
    }
}

#[test]
fn sec3_5_an_interactive_session_gets_its_own_terminal() {
    let Some(report) = stage("terminal") else {
        return;
    };
    let shown = lines(&report["text"]);
    for wanted in [
        "tty [True, True, True] /dev/pts/0 ['0', 'ptmx']",
        "size 33 101",
        "own terminal",
        "typed hello",
        "size 40 120",
        // It can read its own memory, but not the parent's, which holds Capgate's keys.
        "self 8 parent -1 1 [False, False, False]",
    ] {
        assert!(shown.contains(&wanted), "missing {wanted:?} in {shown:#?}");
    }
    // Ctrl-C reached the command, and the owner's terminal works as before.
    assert_eq!(report["code"], 130, "{report:#}");
    assert!(report["ended_after"].as_f64().unwrap() < 5.0, "{report:#}");
    assert_eq!(report["raw_during"], true, "{report:#}");
    assert_eq!(report["restored"], true, "{report:#}");
    assert_eq!(report["typed_for_owner"], "", "{report:#}");
}

#[test]
fn sec3_5_stopping_a_session_from_outside_restores_the_terminal() {
    let Some(report) = stage("hang-up") else {
        return;
    };
    let changed_then_restored = json!([true, true]);
    for signal in ["SIGTERM", "SIGHUP", "SIGQUIT"] {
        assert_eq!(
            report[signal], changed_then_restored,
            "{signal}: {report:#}"
        );
    }
}

#[test]
fn sec7_a_passed_value_reaches_the_command_and_nothing_that_capgate_keeps() {
    let Some(report) = stage("pass-env") else {
        return;
    };
    assert_eq!(report["unset"]["code"], 125, "{report:#}");
    assert_contains(&report["unset"], "err", &["AGENT_TOKEN", "not set"]);
    assert_eq!(report["run"]["out"], json!(["21"]), "{report:#}");
    assert_contains(&report["run"], "err", &["passed=AGENT_TOKEN"]);
    let held_back = "src/copy.txt contains the value of AGENT_TOKEN";
    assert_eq!(report["held_back"], json!([held_back]), "{report:#}");
    assert_eq!(report["stored_in"], json!([]), "{report:#}");
    assert_eq!(report["printed"], false, "{report:#}");
    assert_eq!(report["search_works"], true, "{report:#}");
    // The other changes can still be reviewed, and the owner is told what is missing.
    assert_eq!(report["changed"], 2, "{report:#}");
    let kept = ["M  src/app.txt", "A  src/encoded.txt", held_back];
    assert_contains(&report, "review", &kept);
    // The stated limit: an encoded copy is not found.
    assert_eq!(report["encoded_stored"], true, "{report:#}");
}
