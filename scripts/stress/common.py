#!/usr/bin/env python3
"""Shared black-box CLI helpers, metadata capture, and table formatting for scripts/stress/."""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import platform
import pwd
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterator

REPO_ROOT = Path(__file__).resolve().parents[2]


def find_capgate_bin(explicit: str | None = None) -> Path:
    """Locate the real compiled `capgate` binary without adding test hooks."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_bin = os.environ.get("CAPGATE_BIN")
    if env_bin:
        candidates.append(Path(env_bin))
    candidates.extend(
        [
            REPO_ROOT / "target" / "release" / "capgate",
            REPO_ROOT / "target" / "debug" / "capgate",
        ]
    )
    for cand in candidates:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand.resolve()
    which = shutil.which("capgate")
    if which:
        return Path(which).resolve()
    raise FileNotFoundError(
        "could not locate compiled `capgate` binary; build with "
        "`cargo build --locked -p capgate-cli` or set CAPGATE_BIN"
    )


@dataclass
class CmdResult:
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: float
    peak_rss_kib: int


def run_cmd(
    argv: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    stdin_data: str | None = None,
    timeout: float = 120.0,
    preexec_fn: Any = None,
) -> CmdResult:
    """Run an external command and measure wall time and child peak RSS."""
    run_env = os.environ.copy()
    run_env.pop("CAPGATE_SESSION_ID", None)
    if env:
        run_env.update(env)

    t0 = time.perf_counter()
    before_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    try:
        proc = subprocess.Popen(
            argv,
            cwd=str(cwd) if cwd else None,
            env=run_env,
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=preexec_fn,
        )
    except FileNotFoundError as exc:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return CmdResult(argv, 127, "", f"command not found: {exc}", elapsed_ms, 0)
    try:
        stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        stdout, stderr = proc.communicate()
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return CmdResult(argv, -9, stdout, f"TIMEOUT after {timeout}s\n{stderr}", elapsed_ms, 0)

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    after_rss = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    # macOS reports ru_maxrss in bytes; Linux reports KiB.
    raw_rss = max(after_rss, before_rss)
    peak_kib = raw_rss // 1024 if sys.platform == "darwin" else raw_rss
    return CmdResult(argv, proc.returncode, stdout, stderr, elapsed_ms, int(peak_kib))


def run_capgate(
    bin_path: Path,
    args: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    stdin_data: str | None = None,
    timeout: float = 120.0,
    preexec_fn: Any = None,
) -> CmdResult:
    return run_cmd(
        [str(bin_path), *args],
        cwd=cwd,
        env=env,
        stdin_data=stdin_data,
        timeout=timeout,
        preexec_fn=preexec_fn,
    )


def resolve_session_python(host_mode: str) -> tuple[str, list[str]]:
    """Return `(python_bin, extra_capgate_run_flags)` visible inside a protected session.

    On Linux Enforced hosts, `/usr` and `/bin` are visible by default while venvs or
    `/opt/hostedtoolcache` are not; prefer `/usr/bin/python3` when available, else
    mount the interpreter directory read-only via `--program`.
    """
    if host_mode != "Enforced":
        return sys.executable, []
    resolved = Path(sys.executable).resolve()
    if str(resolved).startswith(("/usr/bin/", "/bin/")):
        return str(resolved), []
    sys_py = Path("/usr/bin/python3")
    if sys_py.is_file() and os.access(sys_py, os.X_OK):
        return str(sys_py), []
    return str(resolved), ["--program", str(resolved.parent)]


def resolve_session_command(cmd: list[str], host_mode: str) -> tuple[list[str], list[str]]:
    """Resolve `cmd[0]` on Linux Enforced hosts and return `(resolved_cmd, --program flags)`.

    Tools installed under non-system paths (such as `/mnt/hostedtoolcache` on GitHub Actions)
    require explicit `--program <dir>` mounting in enforced sessions.
    """
    if host_mode != "Enforced" or not cmd:
        return list(cmd), []
    prog = cmd[0]
    found = prog if prog.startswith("/") else shutil.which(prog)
    if not found:
        return list(cmd), []
    real = Path(found).resolve()
    # Resolve rustup proxy wrappers (`~/.cargo/bin/cargo`) to the underlying toolchain binary
    # so enforced sessions mount the real toolchain directory without needing `$HOME/.rustup`.
    if prog in ("cargo", "rustc") and ("/.cargo/" in str(real) or real.name == "rustup"):
        ru = subprocess.run(
            ["rustup", "which", prog],
            capture_output=True,
            text=True,
            timeout=10.0,
            check=False,
        )
        if ru.returncode == 0 and ru.stdout.strip().startswith("/"):
            real = Path(ru.stdout.strip()).resolve()
    if str(real).startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/")):
        return [str(real), *cmd[1:]], []
    prog_dir = (
        real.parent.parent
        if real.parent.name == "bin" and len(real.parent.parent.parts) > 2
        else real.parent
    )
    return [str(real), *cmd[1:]], ["--program", str(prog_dir)]


def detect_host_mode(bin_path: Path) -> str:
    """Query `capgate session check --json` to determine Enforced vs Cooperative support."""
    res = run_capgate(bin_path, ["session", "check", "--json"], timeout=15.0)
    if res.returncode == 0:
        try:
            doc = json.loads(res.stdout)
            if (
                doc.get("enforced_ready")
                or doc.get("enforced_supported")
                or doc.get("mode") == "enforced"
            ):
                return "Enforced"
        except json.JSONDecodeError:
            pass
    res2 = run_capgate(bin_path, ["session", "check", "--require-enforced"], timeout=15.0)
    if res2.returncode == 0:
        return "Enforced"
    return "Cooperative"


def _cmd_version(argv: list[str]) -> str:
    try:
        res = subprocess.run(argv, capture_output=True, text=True, timeout=5.0, check=False)
        line = (res.stdout or res.stderr).strip().splitlines()
        return line[0] if line else "unavailable"
    except Exception:
        return "unavailable"


def capture_environment(bin_path: Path, seed: int, size: str) -> dict[str, Any]:
    """Record revision, OS, mode, tool versions, and seed for repeatability."""
    rev = _cmd_version(["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"])
    dirty = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    ).stdout.strip()
    return {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "revision": rev,
        "working_tree_clean": not bool(dirty),
        "os": platform.system(),
        "os_release": platform.release(),
        "arch": platform.machine(),
        "host_mode": detect_host_mode(bin_path),
        "capgate_bin": str(bin_path),
        "capgate_version": _cmd_version([str(bin_path), "--version"]),
        "python_version": platform.python_version(),
        "git_version": _cmd_version(["git", "--version"]),
        "openssl_version": _cmd_version(["openssl", "version"]),
        "node_version": _cmd_version(["node", "--version"]),
        "seed": seed,
        "size": size,
    }


def _account_home_dir() -> Path:
    return Path(pwd.getpwuid(os.geteuid()).pw_dir)


def cleanup_project_link(project_path: Path) -> None:
    """Remove a disposable stress-test project's link and home under ~/.capgate."""
    try:
        canon = project_path.resolve()
    except OSError:
        canon = project_path
    reg_root = _account_home_dir() / ".capgate"
    reg_path = reg_root / "projects.json"
    lock_path = reg_root / "projects.lock"
    if not reg_path.exists():
        return
    try:
        with open(lock_path, "a+") as lock_fd:
            fcntl.flock(lock_fd.fileno(), fcntl.LOCK_EX)
            try:
                raw = reg_path.read_text(encoding="utf-8")
                doc = json.loads(raw)
                items = doc.get("projects", [])
                kept = []
                for item in items:
                    p = item.get("project_path", "")
                    if Path(p) == canon:
                        home_dir = item.get("home_dir")
                        if home_dir:
                            shutil.rmtree(home_dir, ignore_errors=True)
                    else:
                        kept.append(item)
                if len(kept) != len(items):
                    doc["projects"] = kept
                    tmp = reg_root / f".projects.{os.getpid()}.tmp"
                    tmp.write_text(json.dumps(doc, indent=2), encoding="utf-8")
                    os.chmod(tmp, 0o600)
                    os.replace(tmp, reg_path)
            finally:
                fcntl.flock(lock_fd.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


@contextlib.contextmanager
def disposable_dir(prefix: str = "cg-stress-") -> Iterator[Path]:
    """Create a private temporary directory and clean up project links on exit."""
    path = Path(tempfile.mkdtemp(prefix=prefix)).resolve()
    os.chmod(path, 0o700)
    tracked_links: list[Path] = []
    try:
        yield path
    finally:
        for child in path.iterdir() if path.exists() else []:
            if child.is_dir():
                tracked_links.append(child)
        tracked_links.append(path)
        for p in tracked_links:
            cleanup_project_link(p)
        # Restore writable bits before removal in case a fault test chmodded a dir read-only.
        for root, dirs, files in os.walk(path, topdown=True):
            try:
                os.chmod(root, 0o700)
            except OSError:
                pass
            for d in dirs:
                try:
                    os.chmod(os.path.join(root, d), 0o700)
                except OSError:
                    pass
            for f in files:
                try:
                    os.chmod(os.path.join(root, f), 0o600)
                except OSError:
                    pass
        shutil.rmtree(path, ignore_errors=True)


def render_table(headers: list[str], rows: list[list[str]]) -> str:
    """Format a compact stranger-readable ASCII table."""
    widths = [len(h) for h in headers]
    for row in rows:
        for idx, cell in enumerate(row):
            if idx < len(widths):
                widths[idx] = max(widths[idx], len(cell))
    lines = ["  ".join(h.ljust(widths[i]) for i, h in enumerate(headers))]
    lines.append("  ".join("-" * w for w in widths))
    for row in rows:
        lines.append("  ".join(str(cell).ljust(widths[i]) for i, cell in enumerate(row)))
    return "\n".join(lines)


def init_expert_home(bin_path: Path, home: Path, workspace: Path, mode: str = "cooperative") -> dict[str, Any]:
    """Initialize an expert deployment home via the real CLI and return metadata."""
    res = run_capgate(
        bin_path,
        [
            "init",
            "--home",
            str(home),
            "--workspace-dir",
            str(workspace),
            "--mode",
            mode,
            "--json",
        ],
    )
    if res.returncode != 0:
        raise RuntimeError(f"capgate init --home failed: {res.stderr or res.stdout}")
    return json.loads(res.stdout)


def wait_for_socket(sock_path: Path, proc: subprocess.Popen[str], timeout: float = 15.0) -> None:
    """Wait until `capgate serve` creates and chmods (`0600`/`0660`) its Unix domain socket."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            st = sock_path.stat()
            if (st.st_mode & 0o077) == 0 or (st.st_mode & 0o777) == 0o660:
                return
        except OSError:
            pass
        if proc.poll() is not None:
            stderr = proc.stderr.read() if proc.stderr else ""
            stdout = proc.stdout.read() if proc.stdout else ""
            raise RuntimeError(
                f"capgate serve exited early (rc={proc.returncode}): {stderr or stdout}"
            )
        time.sleep(0.05)
    raise TimeoutError(f"timed out waiting for gateway socket {sock_path}")


@dataclass
class TrialOutcome:
    name: str
    passed: bool
    mode: str
    summary: str
    table: str
    details: dict[str, Any] = field(default_factory=dict)
    negative_controls: list[dict[str, Any]] = field(default_factory=list)
