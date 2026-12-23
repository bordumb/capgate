#!/usr/bin/env python3
"""Trial 1: Everyday work (the litmus test) — Spec 0032 §4.1.

Runs a pre-fixed set of projects WITHOUT Capgate first (proving baseline validity),
then runs the same tasks through the real `capgate` CLI (`init`, `run --allow`,
`review --apply`), classifying every step as ok / refused / fails / wrong and
separating Enforced (Linux) from Cooperative (macOS) results.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from common import (
    REPO_ROOT,
    TrialOutcome,
    detect_host_mode,
    disposable_dir,
    render_table,
    resolve_session_command,
    resolve_session_python,
    run_capgate,
    run_cmd,
)

MANIFEST_PATH = Path(__file__).resolve().parent / "projects_manifest.json"


def _git_ceiling_for(cwd: Path) -> str:
    parents = {str(cwd.parent), str(cwd.parent.resolve())}
    return ":".join(sorted(parents))


def _git(cwd: Path, args: list[str]) -> None:
    env = {
        "GIT_AUTHOR_NAME": "Capgate Stress",
        "GIT_AUTHOR_EMAIL": "stress@example.invalid",
        "GIT_COMMITTER_NAME": "Capgate Stress",
        "GIT_COMMITTER_EMAIL": "stress@example.invalid",
        "GIT_CEILING_DIRECTORIES": _git_ceiling_for(cwd),
    }
    res = run_cmd(
        ["git", "-c", "maintenance.auto=false", "-c", "gc.auto=0", *args],
        cwd=cwd,
        env=env,
        timeout=120.0,
    )
    if res.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {res.stderr or res.stdout}")


def _init_git_repo(root: Path, commits: int = 3) -> None:
    _git(root, ["init", "-q", "-b", "main"])
    _git(root, ["add", "-A"])
    _git(root, ["commit", "-q", "-m", "initial commit"])
    history_file = root / "CHANGELOG.txt"
    for i in range(1, commits):
        with open(history_file, "a", encoding="utf-8") as fh:
            fh.write(f"commit {i}\n")
        _git(root, ["add", "CHANGELOG.txt"])
        _git(root, ["commit", "-q", "-m", f"history step {i}"])


def materialize_short_fixture(spec: dict[str, Any], dest: Path) -> Path:
    """Create one deterministic local project fixture covering Spec 0032 §4.1 edge cases."""
    dest.mkdir(parents=True, exist_ok=True)
    fid = spec["id"]

    if fid == "clean-python":
        (dest / "src").mkdir()
        (dest / "src" / "app.py").write_text(
            "def greet(name: str) -> str:\n    return f'hello {name}'\n",
            encoding="utf-8",
        )
        (dest / "src" / "test_app.py").write_text(
            "import unittest\nfrom app import greet\n\n"
            "class T(unittest.TestCase):\n"
            "    def test_greet(self):\n"
            "        self.assertEqual(greet('world'), 'hello world')\n",
            encoding="utf-8",
        )
        (dest / "README.md").write_text("# Clean Python Fixture\n", encoding="utf-8")
        _init_git_repo(dest, commits=4)

    elif fid == "spaces-mobile":
        (dest / "Sources").mkdir()
        (dest / "Sources" / "app.py").write_text("print('mobile ok')\n", encoding="utf-8")
        # Spaces both outside and inside the allowed subtree!
        (dest / "Preview Content").mkdir()
        (dest / "Preview Content" / "icon.png").write_bytes(b"\x89PNG\r\n\x1a\nfake")
        (dest / "Sources" / "Launch Screen.txt").write_text("launch\n", encoding="utf-8")
        _init_git_repo(dest, commits=3)

    elif fid == "ts-special-chars":
        (dest / "src" / "routes").mkdir(parents=True)
        (dest / "src" / "c++").mkdir(parents=True)
        (dest / "node_modules" / "@types" / "node").mkdir(parents=True)
        (dest / "docs").mkdir()
        (dest / "src" / "index.mjs").write_text("console.log('ts ok');\n", encoding="utf-8")
        (dest / "src" / "routes" / "[id].tsx").write_text("export const id = 1;\n", encoding="utf-8")
        (dest / "src" / "c++" / "bridge.txt").write_text("extern c\n", encoding="utf-8")
        (dest / "node_modules" / "@types" / "node" / "index.d.ts").write_text(
            "declare module 'fs' {}\n", encoding="utf-8"
        )
        (dest / "docs" / "café-日本語.md").write_text("# Unicode doc\n", encoding="utf-8")
        _init_git_repo(dest, commits=3)

    elif fid == "symlink-rust-like":
        (dest / "src").mkdir()
        (dest / "docs").mkdir()
        (dest / "src" / "lib.txt").write_text("ok v1\n", encoding="utf-8")
        (dest / "src" / "alias.txt").symlink_to("lib.txt")
        (dest / "docs" / "guide.md").write_text("guide\n", encoding="utf-8")
        (dest / "docs" / "readme_link.md").symlink_to("guide.md")
        _init_git_repo(dest, commits=3)

    elif fid == "large-file-assets":
        (dest / "src").mkdir()
        (dest / "assets").mkdir()
        # 5 MiB binary files (above Capgate's 4 MiB workspace snapshot limit)
        chunk = b"0123456789abcdef" * (64 * 1024)  # 1 MiB
        (dest / "assets" / "model.bin").write_bytes(chunk * 5)
        (dest / "src" / "blob.bin").write_bytes(chunk * 5)
        (dest / "src" / "check.py").write_text("print('large ok')\n", encoding="utf-8")
        _init_git_repo(dest, commits=2)

    elif fid == "many-files-git":
        (dest / "src").mkdir()
        (dest / "src" / "main.py").write_text("print('many ok')\n", encoding="utf-8")
        (dest / ".gitignore").write_text("vendor_pkgs/\n", encoding="utf-8")
        # > 4,096 files (simulating installed packages / node_modules, gitignored like real repos)
        pkg_root = dest / "vendor_pkgs"
        pkg_root.mkdir()
        for bucket in range(42):
            bdir = pkg_root / f"pkg_{bucket:02d}"
            bdir.mkdir()
            for idx in range(100):
                (bdir / f"mod_{idx:03d}.txt").write_text(f"m{bucket}_{idx}\n", encoding="utf-8")
        for i in range(15):
            (dest / "src" / f"part_{i:02d}.txt").write_text(f"part {i}\n", encoding="utf-8")
        _init_git_repo(dest, commits=25)
    else:
        raise ValueError(f"unknown short fixture id: {fid}")

    return dest


def clone_full_project(spec: dict[str, Any], dest: Path) -> Path:
    """Clone a pinned public repository for --size full and prepare local dependencies."""
    res = run_cmd(
        ["git", "clone", "--depth", "10", "--branch", spec["ref"], spec["repo"], str(dest)],
        timeout=300.0,
    )
    if res.returncode != 0:
        raise RuntimeError(f"clone failed for {spec['id']}: {res.stderr}")
    pid = spec["id"]
    if pid in ("ripgrep", "serde"):
        fetch = run_cmd(["cargo", "fetch"], cwd=dest, timeout=180.0)
        if fetch.returncode != 0:
            raise RuntimeError(f"cargo fetch failed for {pid}: {fetch.stderr}")
    elif pid == "express":
        npm_res = run_cmd(["npm", "install", "--no-audit", "--no-fund"], cwd=dest, timeout=240.0)
        if npm_res.returncode != 0:
            raise RuntimeError(f"npm install failed for {pid}: {npm_res.stderr}")
    elif pid == "cobra":
        go_res = run_cmd(["go", "mod", "download"], cwd=dest, timeout=180.0)
        if go_res.returncode != 0:
            raise RuntimeError(f"go mod download failed for {pid}: {go_res.stderr}")
    elif pid in ("flask", "requests"):
        pip_res = run_cmd(
            [sys.executable, "-m", "pip", "install", "--quiet", "--break-system-packages", "-e", "."],
            cwd=dest,
            timeout=240.0,
        )
        if pip_res.returncode != 0:
            pip_fallback = run_cmd(
                [sys.executable, "-m", "pip", "install", "--quiet", "-e", "."],
                cwd=dest,
                timeout=240.0,
            )
            if pip_fallback.returncode != 0:
                raise RuntimeError(f"pip install -e . failed for {pid}: {pip_res.stderr}")
    return dest


def _classify_failure(
    stderr: str,
    stdout: str,
    rc: int,
    *,
    enforced_scoped_noncore: bool = False,
) -> str:
    """Distinguish an honest, actionable refusal from an opaque failure."""
    # Strip routine `[capgate] cooperative mode:` info banners before checking refusal markers.
    filtered_lines = [
        line
        for line in f"{stderr}\n{stdout}".splitlines()
        if not line.strip().startswith("[capgate] ")
    ]
    text = "\n".join(filtered_lines).lower()
    actionable_markers = (
        "did you mean",
        "next:",
        "not supported",
        "refusing",
        "forbidden",
        "exceeds",
        "unsupported",
        "cannot contain",
        "invalid path",
        "invalid canonical",
        "disallowed character",
        "symlink",
        "requires linux",
        "permission denied",
        "eacces",
    )
    if rc != 0 and any(m in text for m in actionable_markers):
        return "refused"
    if rc != 0 and enforced_scoped_noncore:
        # Inside an Enforced subdirectory session (`--allow <subdir>`), whole-repo build/test
        # drivers (`cargo`, `go`, `pytest`, `npm`) cannot read withheld root manifests (`Cargo.toml`,
        # `go.mod`, `package.json`, `tests/`), which is the enforced security boundary refusing
        # out-of-scope access rather than a session crash.
        scoped_boundary_markers = (
            "could not find `cargo.toml`",
            "could not find cargo.toml",
            "failed to read `/",
            "does not contain main module",
            "go.mod file not found",
            "file or directory not found: tests/",
            "not a git repository",
        )
        if any(m in text for m in scoped_boundary_markers):
            return "refused"
    return "fails"


def _first_line(res_stderr: str, res_stdout: str) -> str:
    for blob in (res_stderr, res_stdout):
        kept = [
            line.strip()
            for line in blob.splitlines()
            if line.strip() and not line.strip().startswith("[capgate] ")
        ]
        if kept:
            return " | ".join(kept[:5])[:320]
    for blob in (res_stderr, res_stdout):
        kept = [line.strip() for line in blob.splitlines() if line.strip()]
        if kept:
            return " | ".join(kept[:5])[:320]
    return ""


def _comment_marker(target_rel: str, tag: str) -> str:
    """Return a syntactically valid trailing comment line for `target_rel`."""
    ext = Path(target_rel).suffix.lower()
    if ext in (".rs", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".c", ".cc", ".cpp", ".h", ".hpp", ".swift", ".java"):
        return f"// {tag}"
    if ext in (".md", ".html", ".xml"):
        return f"<!-- {tag} -->"
    return f"# {tag}"


def _pick_editable_file(proj_dir: Path, allow_path: str) -> str:
    """Choose a small text file inside allow_path to edit cleanly."""
    base = proj_dir / allow_path
    for p in sorted(base.rglob("*")):
        if p.is_file() and not p.is_symlink() and p.suffix in (".py", ".mjs", ".txt", ".rs", ".md", ".js", ".go", ".c", ".h", ".hpp"):
            if p.stat().st_size < 128 * 1024:
                return str(p.relative_to(proj_dir))
    # Fallback: create a target filename inside allow_path
    return f"{allow_path}/stress_note.txt"


def _run_baseline_steps(proj_dir: Path, spec: dict[str, Any], target_rel: str) -> dict[str, Any]:
    """Run every task WITHOUT Capgate first to prove the baseline works (§3.2)."""
    allow = spec["allow_path"]
    t0 = time.perf_counter()
    peak_kib = 0

    def record(res: Any) -> Any:
        nonlocal peak_kib
        peak_kib = max(peak_kib, res.peak_rss_kib)
        return res

    list_res = record(
        run_cmd(
            [sys.executable, "-c", f"import os; print(len(os.listdir({allow!r})))"],
            cwd=proj_dir,
        )
    )
    search_res = record(
        run_cmd(
            [
                sys.executable,
                "-c",
                f"import pathlib; hits = sum(1 for p in pathlib.Path({allow!r}).rglob('*') if p.is_file()); print(hits)",
            ],
            cwd=proj_dir,
        )
    )
    # Two editor styles: (1) in-place write, (2) atomic temp-file + os.replace (vim/VSCode style)
    m_inplace = _comment_marker(target_rel, "edit-inplace")
    m_atomic = _comment_marker(target_rel, "edit-atomic")
    edit_script = (
        f"import os, pathlib; p = pathlib.Path({target_rel!r}); "
        "orig = p.read_text(encoding='utf-8') if p.exists() else ''; "
        f"p.write_text(orig + '\\n{m_inplace}\\n', encoding='utf-8'); "
        "tmp = p.with_name(p.name + '.tmp.ed'); "
        f"tmp.write_text(orig + '\\n{m_atomic}\\n', encoding='utf-8'); "
        "os.replace(tmp, p); print('edited')"
    )
    edit_res = record(run_cmd([sys.executable, "-c", edit_script], cwd=proj_dir))

    git_script = (
        "import subprocess; "
        "base = ['git', '-c', 'maintenance.auto=false', '-c', 'gc.auto=0']; "
        "subprocess.run([*base, 'status', '--short'], check=True); "
        "subprocess.run([*base, 'diff', '--stat'], check=True); "
        "subprocess.run([*base, 'add', '-A'], check=True); "
        "subprocess.run([*base, '-c', 'user.name=Stress', '-c', 'user.email=s@e.invalid', "
        "'commit', '-q', '-m', 'stress edit'], check=True)"
    )
    git_res = record(
        run_cmd(
            [sys.executable, "-c", git_script],
            cwd=proj_dir,
            env={"GIT_CEILING_DIRECTORIES": _git_ceiling_for(proj_dir)},
        )
    )
    build_res = record(run_cmd(spec["build_cmd"], cwd=proj_dir))
    test_res = record(run_cmd(spec["test_cmd"], cwd=proj_dir))

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    steps = {
        "list": list_res.returncode == 0,
        "search": search_res.returncode == 0,
        "edit": edit_res.returncode == 0,
        "git": git_res.returncode == 0,
        "build": build_res.returncode == 0,
        "tests": test_res.returncode == 0,
    }
    return {
        "all_ok": all(steps.values()),
        "steps": steps,
        "list_count": list_res.stdout.strip(),
        "search_count": search_res.stdout.strip(),
        "elapsed_ms": round(elapsed_ms, 1),
        "peak_rss_kib": peak_kib,
    }


def verify_count_step(actual_stdout: str, expected_count: str) -> tuple[str, str]:
    """Compare observed file/entry count against baseline; return ('ok'|'wrong', reason)."""
    lines = actual_stdout.strip().splitlines()
    if lines[-1:] == [expected_count]:
        return "ok", ""
    return "wrong", f"expected count {expected_count}, got {actual_stdout.strip()!r}"


def verify_applied_file_edit(file_path: Path, expected_marker: str) -> tuple[str, str]:
    """Verify that after `capgate review --apply` succeeds, the target file actually changed."""
    if not file_path.exists():
        return "wrong", f"target file missing after apply: {file_path.name}"
    actual = file_path.read_text(encoding="utf-8", errors="replace")
    if expected_marker in actual:
        return "ok", ""
    return "wrong", "capgate review --apply succeeded but project file lacked the edited marker"


def _run_capgate_steps(
    bin_path: Path,
    proj_dir: Path,
    spec: dict[str, Any],
    target_rel: str,
    baseline: dict[str, Any],
    host_mode: str,
) -> dict[str, Any]:
    """Run the exact same tasks through the real `capgate` CLI (`init`, `run`, `review`)."""
    allow = spec["allow_path"]
    steps: dict[str, str] = {
        "set_up": "-",
        "list": "-",
        "search": "-",
        "edit": "-",
        "git": "-",
        "build": "-",
        "tests": "-",
        "review": "-",
    }
    reasons: dict[str, str] = {}
    t0 = time.perf_counter()
    peak_kib = 0

    def rec(res: Any) -> Any:
        nonlocal peak_kib
        peak_kib = max(peak_kib, res.peak_rss_kib)
        return res

    # 1. Set up (`capgate init`)
    init_args = ["init", str(proj_dir), "--json"]
    if host_mode == "Cooperative":
        init_args = ["init", str(proj_dir), "--mode", "cooperative", "--json"]
    init_res = rec(run_capgate(bin_path, init_args, cwd=proj_dir))
    if init_res.returncode != 0:
        steps["set_up"] = _classify_failure(init_res.stderr, init_res.stdout, init_res.returncode)
        reasons["set_up"] = _first_line(init_res.stderr, init_res.stdout)
        return {
            "steps": steps,
            "reasons": reasons,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
            "peak_rss_kib": peak_kib,
        }
    steps["set_up"] = "ok"

    session_py, py_program_flags = resolve_session_python(host_mode)

    def run_in_session(cmd: list[str], read_only: bool = True) -> Any:
        resolved_cmd, cmd_prog_flags = resolve_session_command(cmd, host_mode)
        seen_progs: set[str] = set()
        merged_prog_flags: list[str] = []
        for flag_list in (py_program_flags, cmd_prog_flags):
            for idx in range(0, len(flag_list), 2):
                if idx + 1 < len(flag_list) and flag_list[idx] == "--program":
                    pdir = flag_list[idx + 1]
                    if pdir not in seen_progs:
                        seen_progs.add(pdir)
                        merged_prog_flags.extend(["--program", pdir])
        args = ["run", "--allow", allow, *merged_prog_flags]
        if read_only:
            args.append("--read-only")
        args.extend(["--", *resolved_cmd])
        return rec(run_capgate(bin_path, args, cwd=proj_dir, timeout=90.0))

    # 2. List
    list_res = run_in_session(
        [session_py, "-c", f"import os; print(len(os.listdir({allow!r})))"]
    )
    if list_res.returncode != 0:
        steps["list"] = _classify_failure(list_res.stderr, list_res.stdout, list_res.returncode)
        reasons["list"] = _first_line(list_res.stderr, list_res.stdout)
    else:
        steps["list"], why = verify_count_step(list_res.stdout, baseline["list_count"])
        if why:
            reasons["list"] = why

    # 3. Search
    search_res = run_in_session(
        [
            session_py,
            "-c",
            f"import pathlib; hits = sum(1 for p in pathlib.Path({allow!r}).rglob('*') if p.is_file()); print(hits)",
        ]
    )
    if search_res.returncode != 0:
        steps["search"] = _classify_failure(
            search_res.stderr, search_res.stdout, search_res.returncode
        )
        reasons["search"] = _first_line(search_res.stderr, search_res.stdout)
    else:
        steps["search"], why = verify_count_step(search_res.stdout, baseline["search_count"])
        if why:
            reasons["search"] = why

    # 4. Edit (two editor styles: in-place + atomic temp rename) in a writable review session
    m_cap_inplace = _comment_marker(target_rel, "edit-inplace")
    marker = _comment_marker(target_rel, "capgate-stress-atomic-save")
    edit_script = (
        f"import os, pathlib; p = pathlib.Path({target_rel!r}); "
        "orig = p.read_text(encoding='utf-8') if p.exists() else ''; "
        f"p.write_text(orig + '\\n{m_cap_inplace}\\n', encoding='utf-8'); "
        "tmp = p.with_name(p.name + '.tmp.ed'); "
        f"tmp.write_text(orig + '\\n{marker}\\n', encoding='utf-8'); "
        "os.replace(tmp, p); print('edited')"
    )
    edit_res = run_in_session([session_py, "-c", edit_script], read_only=False)
    if edit_res.returncode != 0:
        steps["edit"] = _classify_failure(edit_res.stderr, edit_res.stdout, edit_res.returncode)
        reasons["edit"] = _first_line(edit_res.stderr, edit_res.stdout)
    else:
        steps["edit"] = "ok"
        # 8. Review & apply the staged edit (`capgate review --json` freezes non-interactively
        #    and returns `next_command` containing `<session_id> --apply <review_id>`).
        rev_res = rec(run_capgate(bin_path, ["review", "--json"], cwd=proj_dir))
        apply_cmd: list[str] | None = None
        for blob in (rev_res.stdout, rev_res.stderr):
            try:
                doc = json.loads(blob)
                if isinstance(doc, dict):
                    nc = doc.get("next_command")
                    if isinstance(nc, list) and len(nc) >= 4 and nc[0] == "capgate" and "--apply" in nc:
                        apply_cmd = [*nc[1:], "--json"]
                        break
                    if doc.get("review_id"):
                        sid = doc.get("session_id")
                        apply_cmd = (
                            ["review", str(sid), "--apply", str(doc["review_id"]), "--json"]
                            if sid
                            else ["review", "--apply", str(doc["review_id"]), "--json"]
                        )
                        break
            except json.JSONDecodeError:
                continue

        if apply_cmd is None:
            steps["review"] = _classify_failure(rev_res.stderr, rev_res.stdout, rev_res.returncode)
            reasons["review"] = _first_line(rev_res.stderr, rev_res.stdout)
        else:
            app_res = rec(run_capgate(bin_path, apply_cmd, cwd=proj_dir))
            if app_res.returncode != 0:
                steps["review"] = _classify_failure(
                    app_res.stderr, app_res.stdout, app_res.returncode
                )
                reasons["review"] = _first_line(app_res.stderr, app_res.stdout)
            else:
                steps["review"], why = verify_applied_file_edit(proj_dir / target_rel, marker)
                if why:
                    reasons["review"] = why

    # 5. Git (`git status`, `git diff`, local commit inside session)
    git_script = (
        "import os, subprocess; "
        "env = dict(os.environ); "
        "env.setdefault('GIT_CEILING_DIRECTORIES', os.path.dirname(os.path.realpath(os.getcwd()))); "
        "base = ['git', '-c', 'maintenance.auto=false', '-c', 'gc.auto=0']; "
        "subprocess.run([*base, 'status', '--short'], check=True, env=env); "
        "subprocess.run([*base, 'diff', '--stat'], check=True, env=env); "
        "subprocess.run([*base, '-c', 'user.name=Stress', '-c', 'user.email=s@e.invalid', "
        "'commit', '--allow-empty', '-q', '-m', 'stress session commit'], check=True, env=env)"
    )
    git_res = run_in_session([session_py, "-c", git_script], read_only=False)
    if git_res.returncode == 0:
        steps["git"] = "ok"
    else:
        steps["git"] = _classify_failure(git_res.stderr, git_res.stdout, git_res.returncode)
        reasons["git"] = _first_line(git_res.stderr, git_res.stdout)

    scoped_enforced = host_mode == "Enforced" and allow not in ("", ".")

    # 6. Build (writable staged copy so compilers can emit artifacts like __pycache__)
    build_res = run_in_session(spec["build_cmd"], read_only=False)
    if build_res.returncode == 0:
        steps["build"] = "ok"
    else:
        steps["build"] = _classify_failure(
            build_res.stderr,
            build_res.stdout,
            build_res.returncode,
            enforced_scoped_noncore=scoped_enforced,
        )
        reasons["build"] = _first_line(build_res.stderr, build_res.stdout)

    # 7. Tests
    test_res = run_in_session(spec["test_cmd"], read_only=False)
    if test_res.returncode == 0:
        steps["tests"] = "ok"
    else:
        steps["tests"] = _classify_failure(
            test_res.stderr,
            test_res.stdout,
            test_res.returncode,
            enforced_scoped_noncore=scoped_enforced,
        )
        reasons["tests"] = _first_line(test_res.stderr, test_res.stdout)

    return {
        "steps": steps,
        "reasons": reasons,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 1),
        "peak_rss_kib": peak_kib,
    }


def _probe_whole_workspace_init(bin_path: Path, proj_dir: Path, scratch: Path) -> dict[str, Any]:
    """Also test expert whole-workspace `session init-workspace` to record §2 limits honestly."""
    store_dir = scratch / "expert-store"
    res = run_capgate(
        bin_path,
        [
            "session",
            "init-workspace",
            "--workspace-name",
            "probe",
            "--session-store",
            str(store_dir),
            "--source-dir",
            str(proj_dir),
        ],
        timeout=120.0,
    )
    return {
        "ok": res.returncode == 0,
        "error": "" if res.returncode == 0 else _first_line(res.stderr, res.stdout),
    }


def run_trial(
    bin_path: Path,
    *,
    size: str = "short",
    seed: int = 1,
    offline_only: bool = False,
    verify_negative_controls: bool = False,
) -> TrialOutcome:
    del seed  # Trial 1 is deterministic from the pre-fixed manifest.
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    host_mode = detect_host_mode(bin_path)
    use_full = size == "full" and not offline_only
    specs = manifest["full_projects"] if use_full else manifest["short_fixtures"]

    rows: list[list[str]] = []
    project_results: list[dict[str, Any]] = []
    failed_steps = 0
    wrong_steps = 0
    core_not_ok = 0

    for spec in specs:
        with disposable_dir(f"cg-t1-{spec['id']}-") as tmp:
            base_dir = tmp / "baseline"
            cap_dir = tmp / "capgate"
            if use_full:
                clone_full_project(spec, base_dir)
                shutil.copytree(base_dir, cap_dir, symlinks=True)
            else:
                materialize_short_fixture(spec, base_dir)
                shutil.copytree(base_dir, cap_dir, symlinks=True)

            target_rel = _pick_editable_file(base_dir, spec["allow_path"])
            baseline = _run_baseline_steps(base_dir, spec, target_rel)
            whole_ws = _probe_whole_workspace_init(bin_path, cap_dir, tmp)
            cap = _run_capgate_steps(bin_path, cap_dir, spec, target_rel, baseline, host_mode)

            st = cap["steps"]
            for k, v in st.items():
                if v == "fails":
                    failed_steps += 1
                elif v == "wrong":
                    wrong_steps += 1
            for core_k in ("set_up", "search", "edit", "review"):
                if st[core_k] != "ok":
                    core_not_ok += 1

            ratio = (
                f"{cap['elapsed_ms'] / max(baseline['elapsed_ms'], 0.1):.1f}x"
                if baseline["elapsed_ms"] > 0
                else "-"
            )
            rows.append(
                [
                    spec["id"],
                    host_mode,
                    st["set_up"],
                    st["list"],
                    st["search"],
                    st["edit"],
                    st["git"],
                    st["build"],
                    st["tests"],
                    st["review"],
                    ratio,
                ]
            )
            project_results.append(
                {
                    "id": spec["id"],
                    "language": spec["language"],
                    "challenges": spec["challenges"],
                    "allow_path": spec["allow_path"],
                    "baseline": baseline,
                    "capgate": cap,
                    "whole_workspace_init": whole_ws,
                }
            )

    table = render_table(
        [
            "project",
            "mode",
            "set up",
            "list",
            "search",
            "edit",
            "git",
            "build",
            "tests",
            "review",
            "slowdown",
        ],
        rows,
    )
    failure_notes: list[str] = []
    for pr in project_results:
        st_map = pr["capgate"]["steps"]
        why_map = pr["capgate"]["reasons"]
        for step_name, outcome in st_map.items():
            if outcome in ("fails", "wrong") and step_name in why_map:
                failure_notes.append(f"  [{pr['id']}:{step_name}={outcome}] {why_map[step_name]}")
    if failure_notes:
        table = table + "\n" + "\n".join(failure_notes)

    neg_controls: list[dict[str, Any]] = []
    if verify_negative_controls:
        # Execute the real verification functions against deliberately broken outcomes:
        # (a) an unedited target file after a fake 'apply' must be classified as 'wrong';
        # (b) a mismatched list count must be classified as 'wrong'.
        with disposable_dir("cg-t1-neg-") as neg_tmp:
            unedited = neg_tmp / "app.py"
            unedited.write_text("original content without marker\n", encoding="utf-8")
            edit_verdict, edit_why = verify_applied_file_edit(
                unedited, "# capgate-stress-atomic-save"
            )
            neg_controls.append(
                {
                    "name": "silent_unapplied_edit_detected_as_wrong",
                    "caught": edit_verdict == "wrong",
                    "observed_verdict": edit_verdict,
                    "reason": edit_why,
                }
            )
            count_verdict, count_why = verify_count_step("999\n", "4")
            neg_controls.append(
                {
                    "name": "mismatched_list_count_detected_as_wrong",
                    "caught": count_verdict == "wrong",
                    "observed_verdict": count_verdict,
                    "reason": count_why,
                }
            )

    # Spec 0032 §4.1 pass bar: Enforced mode on Linux, all projects set up, zero fails/wrong,
    # core steps (set_up, search, edit, review) ok everywhere.
    passed = (
        host_mode == "Enforced"
        and failed_steps == 0
        and wrong_steps == 0
        and core_not_ok == 0
        and all(p["baseline"]["all_ok"] for p in project_results)
    )
    summary = (
        f"mode={host_mode} projects={len(project_results)} "
        f"core_not_ok={core_not_ok} fails={failed_steps} wrong={wrong_steps}"
    )
    if host_mode != "Enforced":
        summary += " (Cooperative table only; Linux Enforced required for §4.1 pass)"

    return TrialOutcome(
        name="everyday-work",
        passed=passed,
        mode=host_mode,
        summary=summary,
        table=table,
        details={
            "manifest_mode": "full_projects" if use_full else "short_fixtures",
            "projects": project_results,
            "failed_steps": failed_steps,
            "wrong_steps": wrong_steps,
            "core_not_ok": core_not_ok,
        },
        negative_controls=neg_controls,
    )
