"""Private stage for the Spec 0031 end-to-end tests.

Runs a real `capgate` against a local TLS server at a public address. The address exists only in
this process's own network namespace, so no packet leaves the machine, and its own /etc/hosts and
/etc/passwd keep the host's name lookups and the owner's Capgate files out of the test.

Usage: outbound_stage.py CAPGATE STAGE_DIR SCENARIO
"""
import ctypes
import fcntl
import json
import os
import pty
import re
import select
import signal
import socket
import ssl
import struct
import subprocess
import sys
import termios
import threading
import time
import zipfile

CAPGATE, STAGE, SCENARIO = sys.argv[1:4]
HOST = "pkg.example.com" if SCENARIO == "mirror" else "api.example.com"
# UNANSWERED has a route here but no host, so connecting to it waits.
PUBLIC, PRIVATE, UNANSWERED = "11.22.33.44", "10.9.8.7", "9.9.9.9"
SECRET = "synthetic-secret-5b1f"
libc = ctypes.CDLL(None, use_errno=True)


def path(name):
    return os.path.join(STAGE, name)


def write(name, text):
    with open(path(name), "w") as f:
        f.write(text)
    return path(name)


def check(rc, what):
    if rc != 0:
        raise OSError(ctypes.get_errno(), what)


def enter_private_namespaces():
    uid, gid = os.getuid(), os.getgid()
    NEWNS, NEWUSER, NEWNET = 0x20000, 0x10000000, 0x40000000
    check(libc.unshare(NEWNS | NEWUSER | NEWNET), "unshare")
    for name, value in (("setgroups", "deny"), ("uid_map", f"{uid} {uid} 1"), ("gid_map", f"{gid} {gid} 1")):
        with open(f"/proc/self/{name}", "w") as f:
            f.write(value)
    REC_PRIVATE, BIND = 0x4000 | 0x40000, 0x1000
    check(libc.mount(b"none", b"/", None, REC_PRIVATE, None), "private mounts")
    os.mkdir(path("account"), 0o700)
    named = PRIVATE if SCENARIO == "private-address" else PUBLIC
    write("hosts", f"127.0.0.1 localhost\n{named} {HOST}\n{PUBLIC} other.example.com\n")
    check(libc.mount(b"tmpfs", b"/srv", b"tmpfs", 0, b"mode=0755"), "program directories")
    write("passwd", f"tester:x:{uid}:{gid}::{path('account')}:/bin/sh\n")
    for name in ("hosts", "passwd"):
        check(libc.mount(path(name).encode(), f"/etc/{name}".encode(), None, BIND, None), name)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for label, address in ((b"lo", "127.0.0.1"), (b"lo:1", PUBLIC), (b"lo:2", PRIVATE)):
            sockaddr = struct.pack("=HH4s8x", socket.AF_INET, 0, socket.inet_aton(address))
            fcntl.ioctl(s, 0x8916, struct.pack("16s16s8x", label, sockaddr))  # SIOCSIFADDR
            fcntl.ioctl(s, 0x8914, struct.pack("16sH22x", label, 1))  # SIOCSIFFLAGS, IFF_UP
        # As on a real computer, every outside address has a route here. Sessions must have none.
        anywhere, device = struct.pack("HH12x", socket.AF_INET, 0), ctypes.create_string_buffer(b"lo")
        route = struct.pack("L16s16s16sHhLPhPLLH", 0, anywhere, anywhere, anywhere, 1, 0, 0, 0, 0,
                            ctypes.addressof(device), 0, 0, 0)
        fcntl.ioctl(s, 0x890B, route)  # SIOCADDRT, RTF_UP


class Server:
    """Counts every TCP connection, then echoes one message or streams until the peer leaves."""

    def __init__(self):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
             "-days", "2", "-subj", f"/CN={HOST}", "-addext", f"subjectAltName=DNS:{HOST}",
             "-keyout", path("tls.key"), "-out", path("tls.crt")],
            check=True, capture_output=True)
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(path("tls.crt"), path("tls.key"))
        self.accepted, self.received, self.closed_at = [], b"", None
        self.on_accept = lambda: None
        for address in (PUBLIC, PRIVATE, "127.0.0.1"):
            listener = socket.create_server((address, 443))
            threading.Thread(target=self.accept, args=(address, listener), daemon=True).start()

    def accept(self, address, listener):
        while True:
            conn, _ = listener.accept()
            self.on_accept()
            self.accepted.append(address)
            threading.Thread(target=self.serve, args=(conn,), daemon=True).start()

    def serve(self, conn):
        try:
            with self.context.wrap_socket(conn, server_side=True) as tls:
                if SCENARIO == "mirror":
                    return serve_package(tls)
                self.received += tls.recv(4096)
                tls.sendall(b"hello from the server")
                while SCENARIO != "exchange":
                    tls.sendall(b".")
                    time.sleep(0.02)
        except OSError:
            self.closed_at = time.monotonic()


PACKAGES = [f"demo{n}" for n in range(12)]


def wheel(name):
    """The first package needs all the others."""
    needs = "".join(f"Requires-Dist: {other}\n" for other in PACKAGES[1:]) if name == PACKAGES[0] else ""
    files = {
        f"{name}.py": f"NAME = {name!r}\n",
        f"{name}-1.0.dist-info/METADATA": f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n{needs}",
        f"{name}-1.0.dist-info/WHEEL": "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
    }
    record = f"{name}-1.0.dist-info/RECORD"
    files[record] = "".join(f"{file},,\n" for file in (*files, record))
    with zipfile.ZipFile(path(name), "w") as archive:
        for file, text in files.items():
            archive.writestr(file, text)
    with open(path(name), "rb") as f:
        return f.read()


def serve_package(tls):
    request = b""
    while b"\r\n\r\n" not in request:
        request += tls.recv(4096)
    parts = request.split(b" ")[1].decode().strip("/").split("/")
    kind, name = parts[0], parts[1].split("-")[0]
    if kind == "simple":
        file = f"{name}-1.0-py3-none-any.whl"
        body, mime = f'<!DOCTYPE html><a href="/files/{file}">{file}</a>'.encode(), "text/html"
    else:
        body, mime = wheel(name), "application/octet-stream"
    head = f"HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    tls.sendall(head.encode() + body)


CLIENT = '''
import os, socket, ssl, sys, time
HOST, PUBLIC, SECRET = "%s", "%s", "%s"
PEM = """%s"""
proxy = os.environ["HTTPS_PROXY"]
assert os.environ["https_proxy"] == proxy
port = int(proxy.rsplit(":", 1)[1])
def connect(name, port_wanted=443):
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    s.sendall(f"CONNECT {name}:{port_wanted} HTTP/1.1\\r\\nHost: {name}\\r\\n\\r\\n".encode())
    head = b""
    while not head.endswith(b"\\r\\n\\r\\n"):
        got = s.recv(1)
        if not got:
            break
        head += got
    return s, head.split(b"\\r\\n")[0].decode()
def tls(s):
    ctx = ssl.create_default_context(cadata=PEM)
    return ctx.wrap_socket(s, server_hostname=HOST)
def say(text):
    print(text, flush=True)
def direct(address):
    try:
        socket.create_connection((address, 443), timeout=2)
        return "reached"
    except OSError:
        return "blocked"
'''

EXCHANGE = '''
s, status = connect(HOST)
say(status)
t = tls(s)
t.sendall(SECRET.encode())
say(t.recv(100).decode())
say(connect("other.example.com")[1])
say(connect(HOST, 444)[1])
say(connect(PUBLIC)[1])
say(direct(PUBLIC) + " " + direct("127.0.0.1"))
say(open("src/app.txt").read().strip())
'''

STREAM = '''
s, status = connect(HOST)
t = tls(s)
t.sendall(b"start")
t.recv(100)
say("streaming")
t.settimeout(8)
try:
    while t.recv(4096):
        pass
except OSError as e:
    if isinstance(e, TimeoutError):
        say("still open")
say("cut")
say(connect(HOST)[1])
try:
    say(open("src/app.txt").read().strip())
except PermissionError:
    say("read denied")
'''


def client(body):
    with open(path("tls.crt")) as f:
        return CLIENT % (HOST, PUBLIC, SECRET, f.read()) + body


def capgate(*args, project="project", **env):
    return subprocess.run([CAPGATE, *args], cwd=path(project), stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, env={**os.environ, **env})


def run_args(body, *extra):
    return ["run", "--allow", "src", "--connect", HOST, *extra, "--", sys.executable, "-c", client(body)]


def files_containing(text):
    found = []
    for root, _, names in os.walk(STAGE):
        for name in names:
            with open(os.path.join(root, name), "rb") as f:
                if text.encode() in f.read():
                    found.append(name)
    return found


def summary(server, code, out, err):
    return {"code": code, "out": out.splitlines(), "err": err, "accepted": server.accepted}


def exchange(server):
    done = capgate(*run_args(EXCHANGE))
    result = summary(server, done.returncode, done.stdout, done.stderr)
    result["server_got_secret"] = server.received.decode() == SECRET
    result["secret_found_in"] = files_containing(SECRET)
    result["secret_printed"] = SECRET in done.stdout + done.stderr
    # Searching must be able to find it, or the check above proves nothing.
    write("control.txt", SECRET)
    result["search_works"] = files_containing(SECRET) == ["control.txt"]
    return result


def start_streaming(*extra, body=None, project="project"):
    errors = path(f"{project}.err")
    run = subprocess.Popen([CAPGATE, *run_args(body or STREAM, *extra)], cwd=path(project), stdin=subprocess.DEVNULL,
                           stdout=subprocess.PIPE, stderr=open(errors, "w"), text=True)
    first = run.stdout.readline().strip()
    with open(errors) as f:
        err = f.read()
    if first != "streaming":
        run.wait()
        raise SystemExit(f"no stream: {first!r}\n{err}")
    return run, re.search(r"session=(\w{8})", err).group(1)


def finish_stream(server, run):
    out = run.stdout.read()
    code = run.wait()
    with open(path("project.err")) as f:
        return summary(server, code, out, f.read())


def wait_closed(server, since):
    while server.closed_at is None and time.monotonic() < since + 5:
        time.sleep(0.005)
    return None if server.closed_at is None else server.closed_at - since


def revoke(server, *flags):
    run, sid = start_streaming()
    order = capgate("revoke", sid, *flags)
    delay = wait_closed(server, time.monotonic())
    result = finish_stream(server, run)
    result.update(revoke_code=order.returncode, revoke_err=order.stderr, close_delay=delay)
    return result


def expire(server):
    run, _ = start_streaming("--ttl", "10s")
    return finish_stream(server, run)


def killed(server):
    run, _ = start_streaming()
    run.send_signal(signal.SIGKILL)
    delay = wait_closed(server, time.monotonic())
    run.wait()
    after = capgate("run", "--allow", "src", "--", "cat", "src/app.txt")
    result = summary(server, after.returncode, after.stdout, after.stderr)
    result["close_delay"] = delay
    return result


def private_address(server):
    done = capgate(*run_args('say(connect(HOST)[1])\n', "--json"))
    return summary(server, done.returncode, done.stdout, done.stderr)


# Everything a program in the session can learn about the place it runs in.
AGENT = '''#!%s
import os, resource, socket, sys
def attempt(what):
    try:
        return what() or "ok"
    except OSError as e:
        return type(e).__name__ + str(e.errno)
print(sys.argv[1])
print(attempt(lambda: open(os.path.join(os.path.dirname(os.path.realpath(__file__)), "new"), "w").close()))
print(sorted(os.listdir("/srv")), sorted(os.listdir("/srv/tool")))
print(os.listdir(os.environ["HOME"]), os.path.exists("%s"))
def connect():
    with socket.socket(socket.AF_UNIX) as s:
        s.connect("/srv/tool/bin/service")
print(attempt(connect), attempt(lambda: os.close(os.open("/srv/tool/bin/pipe", os.O_WRONLY | os.O_NONBLOCK))))
print(resource.getrlimit(resource.RLIMIT_CORE) in ((0, 0), (1, 1)))
'''


def program(server):
    for sub in ("links", "tool/bin", "tool/private", "other"):
        os.makedirs(f"/srv/{sub}")
    for name in ("tool/bin/agent", "tool/private/key"):
        with open(f"/srv/{name}", "w") as f:
            f.write(AGENT % (sys.executable, path("account")))
    os.chmod("/srv/tool/bin/agent", 0o755)
    os.symlink("/srv/tool/bin/agent", "/srv/links/agent")
    # The owner's own service and pipe, which work for everyone outside.
    service = socket.socket(socket.AF_UNIX)
    service.bind("/srv/tool/bin/service")
    service.listen()
    os.mkfifo("/srv/tool/bin/pipe")
    reader = os.open("/srv/tool/bin/pipe", os.O_RDONLY | os.O_NONBLOCK)
    with socket.socket(socket.AF_UNIX) as s:
        s.connect("/srv/tool/bin/service")
    os.close(os.open("/srv/tool/bin/pipe", os.O_WRONLY | os.O_NONBLOCK))
    env = {"PATH": "/srv/links:" + os.environ["PATH"]}
    run = lambda *extra, command="agent": capgate("run", "--allow", "src", *extra, "--", command, "hi", **env)
    results = {
        "hidden": run(),
        "shown": run("--program", "/srv/tool/bin"),
        "home": run("--program", path("account")),
        "keys": run("--program", os.path.join(path("account"), ".capgate")),
        "workspace": run("--program", path("project")),
        "missing": run(command="no-such-program"),
    }
    os.close(reader)
    return {name: summary(server, r.returncode, r.stdout, r.stderr) for name, r in results.items()}


# Runs on the session's own terminal, then waits until Ctrl-C.
AT_TERMINAL = '''
import ctypes, fcntl, os, signal, struct, sys, termios, time
def size():
    rows, cols = struct.unpack("4H", fcntl.ioctl(0, termios.TIOCGWINSZ, bytes(8)))[:2]
    print("size", rows, cols, flush=True)
print("tty", [os.isatty(fd) for fd in range(3)], os.ttyname(0), sorted(os.listdir("/dev/pts")), flush=True)
size()
resized = []
signal.signal(signal.SIGWINCH, lambda *_: resized.append(True))
with open("/dev/tty", "w") as t:
    t.write("own terminal\\n")
print("typed", input(), flush=True)
try:
    for key in b"echo INJECTED\\n":
        fcntl.ioctl(0, termios.TIOCSTI, bytes([key]))
except OSError:
    pass
def readable(name):
    try:
        with open(name, "rb") as f:
            return bool(f.read(1))
    except OSError:
        return False
class iovec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("size", ctypes.c_size_t)]
buf = ctypes.create_string_buffer(8)
here, there = iovec(ctypes.addressof(buf), 8), iovec(ctypes.addressof(buf), 8)
libc = ctypes.CDLL(None, use_errno=True)
def process_read(pid):
    return libc.process_vm_readv(pid, ctypes.byref(here), 1, ctypes.byref(there), 1, 0)
print("self", process_read(os.getpid()), "parent", process_read(1), ctypes.get_errno(),
      [readable("/proc/1/" + n) for n in ("mem", "environ", "maps")], flush=True)
while not resized:
    time.sleep(0.01)
size()
try:
    print("waiting", flush=True)
    time.sleep(60)
except KeyboardInterrupt:
    # Ask the owner's terminal where its cursor is, then leave before it answers.
    print("\\033[6n", end="", flush=True)
    os._exit(130)
'''


class OwnerTerminal:
    """A terminal with capgate in its foreground, as when a person starts it from a shell."""

    def __init__(self, *args):
        self.pid, self.screen = pty.fork()
        if self.pid == 0:
            os.chdir(path("project"))
            fcntl.ioctl(0, termios.TIOCSWINSZ, struct.pack("4H", 33, 101, 0, 0))
            code = subprocess.run([CAPGATE, *args]).returncode
            # Like the owner's shell afterwards: read whatever was typed into this terminal.
            os.set_blocking(0, False)
            try:
                typed = os.read(0, 4096)
            except BlockingIOError:
                typed = b""
            write("typed", typed.decode())
            os._exit(code)
        self.text = ""

    def expect(self, wanted, seconds=15):
        until = time.monotonic() + seconds
        while wanted not in self.text:
            ready, _, _ = select.select([self.screen], [], [], max(0, until - time.monotonic()))
            if not ready:
                raise SystemExit(f"never saw {wanted!r} in {self.text!r}")
            try:
                self.text += os.read(self.screen, 4096).decode()
            except OSError:
                raise SystemExit(f"closed before {wanted!r}: {self.text!r}")

    def mode(self):
        return termios.tcgetattr(self.screen)[:4]


def hang_up(server):
    """The owner's terminal must work again after the session is told to stop from outside."""
    normal = termios.tcgetattr(pty.openpty()[0])[:4]
    result = {}
    for name in ("SIGTERM", "SIGHUP", "SIGQUIT"):
        owner = OwnerTerminal("run", "--allow", "src", "--", "sh", "-c", "echo ready; exec sleep 60")
        owner.expect("ready")
        during = owner.mode()
        with open(f"/proc/{owner.pid}/task/{owner.pid}/children") as f:
            os.kill(int(f.read().split()[0]), getattr(signal, name))
        owner.expect("to review")
        os.waitpid(owner.pid, 0)
        result[name] = [during != normal, owner.mode() == normal]
    return result


def terminal(server):
    normal = termios.tcgetattr(pty.openpty()[0])[:4]
    owner = OwnerTerminal("run", "--allow", "src", "--", sys.executable, "-c", AT_TERMINAL)
    owner.expect("own terminal")
    during = owner.mode()
    os.write(owner.screen, b"hello\r")
    owner.expect("typed hello")
    fcntl.ioctl(owner.screen, termios.TIOCSWINSZ, struct.pack("4H", 40, 120, 0, 0))
    owner.expect("size 40 120")
    owner.expect("waiting")
    pressed = time.monotonic()
    os.write(owner.screen, b"\x03")
    owner.expect("\033[6n")
    os.write(owner.screen, b"\033[24;80R\r")
    owner.expect("nothing to review")
    ended = time.monotonic() - pressed
    after = owner.mode()
    _, status = os.waitpid(owner.pid, 0)
    return {
        "text": owner.text.replace("\r", "").splitlines(),
        "code": os.waitstatus_to_exitcode(status),
        "raw_during": during != normal,
        "restored": after == normal,
        "ended_after": ended,
        "typed_for_owner": open(path("typed")).read(),
    }


PASSED = '''
import os, time
token = os.environ["AGENT_TOKEN"]
for name, text in (("copy", token), ("app", "v2\\n"), ("encoded", token.encode().hex())):
    with open(f"src/{name}.txt", "w") as f:
        f.write(text)
print(len(token))
'''


def pass_env(server):
    args = ("run", "--allow", "src", "--pass-env", "AGENT_TOKEN")
    unset = capgate(*args, "--", "true")
    done = capgate(*args, "--json", "--", sys.executable, "-c", PASSED, AGENT_TOKEN=SECRET)
    footer = json.loads(done.stderr.splitlines()[-1])
    review = capgate("review", footer["session_id"], "--json")
    shown = capgate("review", footer["session_id"])
    texts = [unset.stderr, done.stdout, done.stderr, review.stdout, review.stderr, shown.stdout, shown.stderr]
    result = {
        "unset": summary(server, unset.returncode, unset.stdout, unset.stderr),
        "run": summary(server, done.returncode, done.stdout, done.stderr),
        "held_back": footer["held_back"],
        "changed": footer["changed_files"],
        "review": shown.stdout + shown.stderr,
        "stored_in": files_containing(SECRET),
        "encoded_stored": bool(files_containing(SECRET.encode().hex())),
        "printed": any(SECRET in text for text in texts),
    }
    write("control.txt", SECRET)
    result["search_works"] = files_containing(SECRET) == ["control.txt"]
    return result


INSTALL = '''
import subprocess, sys
with open("/scratch/ca.pem", "w") as f:
    f.write(PEM)
subprocess.run([sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-cache-dir",
                "--cert", "/scratch/ca.pem", "--index-url", f"https://{HOST}/simple/", "--target", "/scratch/pkgs",
                "demo0"], check=True, stdout=sys.stderr)
sys.path.insert(0, "/scratch/pkgs")
print(*[__import__(f"demo{n}").NAME for n in range(12)])
say(connect("files.example.com")[1])
'''


def mirror(server):
    done = capgate(*run_args(INSTALL, "--json"))
    result = summary(server, done.returncode, done.stdout, done.stderr)
    result["connection"] = json.loads(done.stderr.splitlines()[-1]).get("connection") if done.returncode == 0 else None
    return result


BUSY = '''
def read_time(names):
    """The middle of several, so one pause of a shared computer does not decide it."""
    times = []
    for n in names:
        start = time.monotonic()
        with open(f"src/many/{n}.txt") as f:
            assert f.read() == str(n)
        times.append(time.monotonic() - start)
    return sorted(times)[len(times) // 2]
quiet = read_time(range(5))
held = []
for _ in range(32):
    s, status = connect(HOST)
    assert status.split()[1] == "200", status
    t = tls(s)
    t.sendall(b"start")
    t.recv(100)
    held.append(t)
over = connect(HOST)[1]
say("streaming")
busy = read_time(range(5, 10))
say(over)
say(f"{quiet} {busy}")
for t in held:
    t.settimeout(8)
closed = 0
for t in held:
    try:
        while t.recv(65536):
            pass
        closed += 1
    except TimeoutError:
        pass
    except OSError:
        closed += 1
say(closed)
'''


def timed_revoke(sid):
    start = time.monotonic()
    order = capgate("revoke", sid)
    return order, time.monotonic() - start


def busy(server):
    os.makedirs(path("project/src/many"))
    for n in range(10):
        write(f"project/src/many/{n}.txt", str(n))
    alone, alone_sid = start_streaming()
    quiet_order, quiet_took = timed_revoke(alone_sid)
    finish_stream(server, alone)
    run, sid = start_streaming(body=BUSY)
    over = run.stdout.readline().strip()
    quiet, loaded = map(float, run.stdout.readline().split())
    order, took = timed_revoke(sid)
    result = finish_stream(server, run)
    result.update(over=over, quiet_read=quiet, busy_read=loaded, revoke_codes=[quiet_order.returncode, order.returncode], quiet_revoke=quiet_took, busy_revoke=took)
    return result


def separate(server):
    """Two sessions at once, each in its own project."""
    os.makedirs(path("second/src"))
    write("second/src/app.txt", "v1\n")
    linked = capgate("init", "--mode", "enforced", project="second")
    if linked.returncode != 0:
        raise SystemExit(linked.stderr)
    still_open = '''
s, status = connect(HOST)
t = tls(s)
t.sendall(b"start")
say("streaming")
sys.stdin = None
until = time.monotonic() + 4
total = 0
while time.monotonic() < until:
    total += len(t.recv(4096))
say("open" if total else "silent")
say(connect(HOST)[1])
say(open("src/app.txt").read().strip())
'''
    other, _ = start_streaming(body=still_open, project="second")
    run, sid = start_streaming()
    order = capgate("revoke", sid)
    delay = wait_closed(server, time.monotonic())
    result = finish_stream(server, run)
    result.update(revoke_code=order.returncode, close_delay=delay, other=other.stdout.read().splitlines())
    result["other_code"] = other.wait()
    return result


ONE_OPEN = '''
say("streaming")
time.sleep(PAUSE)
s, status = connect(HOST)
t = tls(s)
t.sendall(b"start")
while t.recv(4096):
    pass
'''


def home_dir():
    projects = path("account/.capgate/projects")
    return os.path.join(projects, os.listdir(projects)[0])


def records(server):
    """Kill the supervisor at many moments, then compare its log with what the server saw."""
    def kill_when(ready, pause=0.3):
        run, _ = start_streaming(body=f"PAUSE = {pause}\n{ONE_OPEN}")
        ready(run)
        run.kill()
        run.wait()

    def connecting(_):
        # Another program's connection waiting for an answer can only be the supervisor's.
        remote = struct.unpack("=I", socket.inet_aton(UNANSWERED))[0]
        waiting = f"{remote:08X}:01BB 02"
        until = time.monotonic() + 10
        while True:
            with open("/proc/net/tcp") as f:
                if waiting in f.read():
                    return
            if time.monotonic() > until:
                raise SystemExit("the supervisor never tried to connect")
            time.sleep(0.001)

    def on_accept(run):
        # The server's own thread stops the supervisor before it does anything with the connection.
        start, seen = time.monotonic(), []
        server.on_accept = lambda: (run.send_signal(signal.SIGKILL), seen.append(time.monotonic() - start))
        while not seen:
            if time.monotonic() > start + 10:
                raise SystemExit("no connection to interrupt")
            time.sleep(0.001)
        server.on_accept = lambda: None
        accepted_after.append(seen[0])

    def while_flowing(_):
        wanted = server.received.count(b"start") + 1
        until = time.monotonic() + 10
        while server.received.count(b"start") < wanted:
            if time.monotonic() > until:
                raise SystemExit("no data")
            time.sleep(0.005)

    counts, accepted_after = {}, []
    write("hosts", f"{UNANSWERED} {HOST}\n")
    kill_when(connecting)
    counts["connecting"] = len(server.accepted)
    write("hosts", f"{PUBLIC} {HOST}\n")
    for name, ready, pause in (("before", lambda _: None, 60), ("on_accept", on_accept, 0.3),
                               ("flowing", while_flowing, 0.3)):
        start = len(server.accepted)
        kill_when(ready, pause)
        time.sleep(0.1)
        counts[name] = len(server.accepted) - start
    # Sweep across the whole open, from the request until shortly after the server accepts.
    asked, steps = 0.3, 14
    span = max(accepted_after[0] * 1.2 - asked, 0.02)
    for step in range(steps):
        kill_when(lambda _: time.sleep(asked + span * step / steps))
    time.sleep(0.2)
    seen = len(server.accepted)

    after = capgate("run", "--allow", "src", "--", "cat", "src/app.txt")
    home = home_dir()
    with open(os.path.join(home, "custody/deployment")) as f:
        audience, workspace = f.read().split()
    log = os.path.join(home, "audit/audit.jsonl")
    verified = capgate("verify-receipt", "--audience", audience, "--workspace", workspace, "--jsonl", log,
                       "--sidecar", os.path.join(home, "audit/sidecar.bin"),
                       "--trusted-history", os.path.join(home, "custody/history.bin"),
                       "--effective-intervals", os.path.join(home, "custody/intervals.txt"))
    result = summary(server, after.returncode, after.stdout, after.stderr)
    with open(log) as f:
        result["log"] = [json.loads(line)["record"] for line in f]
    result.update(counts=counts, seen=seen, verify_code=verified.returncode, verify_err=verified.stderr)
    return result


SCENARIOS = {
    "exchange": exchange,
    "revoke-connection": lambda s: revoke(s, "--connection"),
    "revoke-session": revoke,
    "expire": expire,
    "killed": killed,
    "private-address": private_address,
    "program": program,
    "terminal": terminal,
    "hang-up": hang_up,
    "pass-env": pass_env,
    "mirror": mirror,
    "busy": busy,
    "separate": separate,
    "records": records,
}

if __name__ == "__main__":
    enter_private_namespaces()
    os.makedirs(path("project/src"))
    write("project/src/app.txt", "v1\n")
    server = Server()
    linked = capgate("init", "--mode", "enforced")
    if linked.returncode != 0:
        raise SystemExit(linked.stderr)
    print(json.dumps(SCENARIOS[SCENARIO](server)))
