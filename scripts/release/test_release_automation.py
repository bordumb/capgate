#!/usr/bin/env python3
"""Unit tests for automated release bundle verification and manifest synchronization."""

import hashlib
import io
import os
import platform
import re
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bootstrap_npm_packages
import prepare_release
import require_ci
import verify_release_bundle as vrb


class ReleaseAutomationTests(unittest.TestCase):
    def test_manifests_are_synchronized(self):
        version = prepare_release.check_sync()
        self.assertRegex(version, r"^[0-9]+\.[0-9]+\.[0-9]+")

    def test_lockfile_version_guard_rejects_stale_local_crate_version(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            lock = root / "Cargo.lock"
            lock.write_text(
                'version = 4\n\n[[package]]\nname = "capgate-protocol"\nversion = "0.1.0"\n'
            )
            orig_root = prepare_release.ROOT
            try:
                prepare_release.ROOT = root
                prepare_release.check_lockfile_versions(Path("Cargo.lock"), "0.1.0")
                with self.assertRaises(ValueError):
                    prepare_release.check_lockfile_versions(Path("Cargo.lock"), "0.1.1")
            finally:
                prepare_release.ROOT = orig_root

    def test_leak_scanner_rejects_private_docs_keys_and_tokens(self):
        cases = [
            ("pkg/docs/private/vision.md", b"confidential"),
            ("pkg/ee/crates/capgate-ee-postgres/src/lib.rs", b"proprietary"),
            ("ee/LICENSE", b"proprietary"),
            ("pkg/caller.key", b"raw-key-bytes"),
            ("pkg/state.db", b"sqlite"),
            ("pkg/README.md", b"token ghp_" + b"a" * 36),
            ("pkg/cert.txt", b"-----BEGIN PRIVATE KEY-----\nabc"),
        ]
        for member_name, payload in cases:
            with self.subTest(member=member_name), tempfile.TemporaryDirectory() as tmp:
                archive = Path(tmp) / "bad.tar.gz"
                with tarfile.open(archive, "w:gz") as tf:
                    info = tarfile.TarInfo(member_name)
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                with self.assertRaises(ValueError):
                    vrb.scan_archive_for_leaks(archive)
        with self.assertRaises(ValueError):
            vrb.build_cyclonedx_sbom(
                {"version": "0.1.1", "binary_sha256": "0" * 64},
                [
                    {
                        "name": "capgate-ee-postgres",
                        "version": "0.1.1",
                        "sha256": "1" * 64,
                        "selected": "Proprietary",
                    }
                ],
                {"version": "3.49.1", "sqlite3_c_sha256": "2" * 64},
            )

    def test_leak_scanner_accepts_clean_regular_files_including_private_rs_module(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "clean.tar.gz"
            payload = b"pub fn serve_private() {}\n"
            with tarfile.open(archive, "w:gz") as tf:
                info = tarfile.TarInfo("capgate-0.1.0/src/mount/private.rs")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            self.assertEqual(vrb.scan_archive_for_leaks(archive), 1)

    def test_checksum_manifest_rejects_unlisted_or_tampered_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            f = d / "artifact.tar.gz"
            f.write_bytes(b"clean-bytes")
            sha = hashlib.sha256(b"clean-bytes").hexdigest()
            (d / "SHA256SUMS").write_text(f"{sha}  artifact.tar.gz\n")
            self.assertEqual(
                vrb.verify_checksum_manifest(d), {"artifact.tar.gz": sha}
            )
            (d / "extra.tgz").write_bytes(b"unlisted")
            with self.assertRaises(ValueError):
                vrb.verify_checksum_manifest(d)
            (d / "extra.tgz").unlink()
            f.write_bytes(b"tampered")
            with self.assertRaises(ValueError):
                vrb.verify_checksum_manifest(d)

    def test_mcp_wrapper_prioritizes_bundled_binary_over_ambient_capgate_bin(self):
        os_map = {"Darwin": "darwin", "Linux": "linux"}
        cpu_map = {"arm64": "arm64", "aarch64": "arm64", "x86_64": "x64", "amd64": "x64"}
        npm_os = os_map.get(platform.system())
        npm_cpu = cpu_map.get(platform.machine().lower())
        if not npm_os or not npm_cpu:
            self.skipTest("unsupported host platform for npm binary layout test")

        repo_root = Path(__file__).resolve().parents[2]
        cli_src = repo_root / "packages/mcp-proxy/src/cli.mjs"

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mcp_dir = root / "node_modules/@capgate/mcp/src"
            pkg_dir = root / f"node_modules/@capgate/cli-{npm_os}-{npm_cpu}/bin"
            mcp_dir.mkdir(parents=True)
            pkg_dir.mkdir(parents=True)
            shutil.copyfile(cli_src, mcp_dir / "cli.mjs")
            (root / "node_modules/@capgate/mcp/package.json").write_text(
                '{"name":"@capgate/mcp","type":"module"}\n'
            )
            (pkg_dir.parent / "package.json").write_text(
                f'{{"name":"@capgate/cli-{npm_os}-{npm_cpu}"}}\n'
            )

            bundled = pkg_dir / "capgate"
            bundled.write_text("#!/bin/sh\necho BUNDLED:$*\n")
            bundled.chmod(0o755)

            explicit = root / "explicit-capgate"
            explicit.write_text("#!/bin/sh\necho EXPLICIT:$*\n")
            explicit.chmod(0o755)

            fallback = root / "fallback-capgate"
            fallback.write_text("#!/bin/sh\necho FALLBACK:$*\n")
            fallback.chmod(0o755)

            # 1. Bundled npm binary wins even when ambient CAPGATE_BIN is set.
            r1 = subprocess.run(
                ["node", str(mcp_dir / "cli.mjs"), "--socket", "s.sock"],
                env={**os.environ, "CAPGATE_BIN": str(fallback)},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r1.stdout.strip(), "BUNDLED:mcp-proxy --socket s.sock")

            # 2. Explicit CAPGATE_MCP_BIN overrides bundled binary when intentionally set.
            r2 = subprocess.run(
                ["node", str(mcp_dir / "cli.mjs"), "--socket", "s.sock"],
                env={
                    **os.environ,
                    "CAPGATE_BIN": str(fallback),
                    "CAPGATE_MCP_BIN": str(explicit),
                },
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r2.stdout.strip(), "EXPLICIT:mcp-proxy --socket s.sock")

            # 3. Empty CAPGATE_MCP_BIN fails closed with exit 2.
            r_empty = subprocess.run(
                ["node", str(mcp_dir / "cli.mjs")],
                env={**os.environ, "CAPGATE_MCP_BIN": "   "},
                capture_output=True,
                text=True,
            )
            self.assertEqual(r_empty.returncode, 2)

            # 4. Source checkout without bundled @capgate/cli-* still falls back to CAPGATE_BIN.
            shutil.rmtree(pkg_dir.parent)
            r3 = subprocess.run(
                ["node", str(mcp_dir / "cli.mjs"), "--socket", "s.sock"],
                env={**os.environ, "CAPGATE_BIN": str(fallback)},
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertEqual(r3.stdout.strip(), "FALLBACK:mcp-proxy --socket s.sock")

    def test_wasm_binary_inspector_enforces_zero_imports_and_size_ceiling(self):
        minimal_zero_import = b"\x00asm\x01\x00\x00\x00\x00\x02\x00\x00"
        info = vrb.inspect_wasm_binary(minimal_zero_import, "ok.wasm")
        self.assertEqual(info["imports"], 0)
        self.assertEqual(info["size_bytes"], len(minimal_zero_import))

        # Non-empty import section (id=2, len=2, count=1, dummy byte) must fail closed.
        with_import = b"\x00asm\x01\x00\x00\x00\x02\x02\x01\x00"
        with self.assertRaises(ValueError):
            vrb.inspect_wasm_binary(with_import, "imp.wasm")

        # Oversize binary (> 1.5 MiB) must fail closed.
        oversize = b"\x00asm\x01\x00\x00\x00" + b"\x00" * vrb.MAX_WASM_BINARY_BYTES
        with self.assertRaises(ValueError):
            vrb.inspect_wasm_binary(oversize, "big.wasm")

        # Malformed header must fail closed.
        with self.assertRaises(ValueError):
            vrb.inspect_wasm_binary(b"not-a-wasm", "bad.wasm")

    def test_prepare_release_handles_optional_ee_workspace_manifest_and_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.2.0"\n')
            (root / "Cargo.lock").write_text(
                'version = 4\n\n[[package]]\nname = "capgate-protocol"\nversion = "0.2.0"\n'
            )
            for rel in ("integrations/sessions", "integrations/broker"):
                (root / rel).mkdir(parents=True)
                (root / rel / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.2.0"\n')
                (root / rel / "Cargo.lock").write_text(
                    'version = 4\n\n[[package]]\nname = "capgate-protocol"\nversion = "0.2.0"\n'
                )
            for rel, body in (
                ("packages/mcp-proxy/package.json", '{"version":"0.2.0","optionalDependencies":{"@capgate/cli-linux-x64":"0.2.0"}}\n'),
                ("packages/sdk/package.json", '{"version":"0.2.0"}\n'),
            ):
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(body)

            orig_root = prepare_release.ROOT
            try:
                prepare_release.ROOT = root
                # Absent optional ee/ directory passes cleanly (pure OSS checkout).
                self.assertEqual(prepare_release.check_sync("0.2.0"), "0.2.0")

                # Stale ee/Cargo.toml fails closed when ee/ is present.
                (root / "ee").mkdir()
                (root / "ee/Cargo.toml").write_text('[workspace.package]\nversion = "0.1.1"\n')
                (root / "ee/Cargo.lock").write_text(
                    'version = 4\n\n[[package]]\nname = "capgate-ee-postgres"\nversion = "0.2.0"\n'
                )
                with self.assertRaises(ValueError):
                    prepare_release.check_sync("0.2.0")

                # Stale ee/Cargo.lock fails closed even when ee/Cargo.toml matches.
                (root / "ee/Cargo.toml").write_text('[workspace.package]\nversion = "0.2.0"\n')
                (root / "ee/Cargo.lock").write_text(
                    'version = 4\n\n[[package]]\nname = "capgate-ee-postgres"\nversion = "0.1.1"\n'
                )
                with self.assertRaises(ValueError):
                    prepare_release.check_sync("0.2.0")

                # Synchronized ee/Cargo.toml and ee/Cargo.lock pass cleanly.
                (root / "ee/Cargo.lock").write_text(
                    'version = 4\n\n[[package]]\nname = "capgate-ee-postgres"\nversion = "0.2.0"\n'
                )
                self.assertEqual(prepare_release.check_sync("0.2.0"), "0.2.0")
            finally:
                prepare_release.ROOT = orig_root

    def test_set_version_updates_manifests_and_optional_ee_workspace(self):
        for include_ee in (False, True):
            with self.subTest(include_ee=include_ee), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                (root / "Cargo.toml").write_text('[workspace.package]\nversion = "0.1.1"\n')
                (root / "Cargo.lock").write_text(
                    'version = 4\n\n[[package]]\nname = "capgate-protocol"\nversion = "0.1.1"\n'
                )
                (root / "crates/capgate-sdk").mkdir(parents=True)
                (root / "crates/capgate-sdk/Cargo.toml").write_text(
                    'capgate-protocol = { version = "0.1.1", path = "../capgate-protocol" }\n'
                )
                for rel in ("integrations/sessions", "integrations/broker", "integrations/capgate-wasm"):
                    (root / rel).mkdir(parents=True)
                    (root / rel / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.1"\n')
                    (root / rel / "Cargo.lock").write_text(
                        'version = 4\n\n[[package]]\nname = "capgate-protocol"\nversion = "0.1.1"\n'
                    )
                for rel, body in (
                    ("packages/mcp-proxy/package.json", '{"version":"0.1.1","optionalDependencies":{"@capgate/cli-linux-x64":"0.1.1"}}\n'),
                    ("packages/sdk/package.json", '{"version":"0.1.1"}\n'),
                    ("packages/verifier-wasm/package.json", '{"version":"0.1.1"}\n'),
                ):
                    (root / rel).parent.mkdir(parents=True, exist_ok=True)
                    (root / rel).write_text(body)
                if include_ee:
                    (root / "ee").mkdir()
                    (root / "ee/Cargo.toml").write_text('[workspace.package]\nversion = "0.1.1"\n')
                    (root / "ee/Cargo.lock").write_text(
                        'version = 4\n\n[[package]]\nname = "capgate-ee-postgres"\nversion = "0.1.1"\n'
                    )

                updated_cwds: list[Path] = []

                def fake_cargo_update(cmd, cwd, check):
                    self.assertEqual(cmd, ["cargo", "update", "-w", "--offline"])
                    self.assertTrue(check)
                    updated_cwds.append(Path(cwd))
                    lock_path = Path(cwd) / "Cargo.lock"
                    lock_path.write_text(lock_path.read_text().replace('"0.1.1"', '"0.2.0"'))
                    return subprocess.CompletedProcess(cmd, 0)

                orig_root = prepare_release.ROOT
                try:
                    prepare_release.ROOT = root
                    with mock.patch.object(prepare_release.subprocess, "run", side_effect=fake_cargo_update):
                        prepare_release.set_version("0.2.0")
                    self.assertEqual(prepare_release.check_sync("0.2.0"), "0.2.0")
                    self.assertEqual((root / "ee") in updated_cwds, include_ee)
                    if include_ee:
                        self.assertIn('version = "0.2.0"', (root / "ee/Cargo.toml").read_text())
                finally:
                    prepare_release.ROOT = orig_root

    def test_bootstrap_npm_package_selection_is_closed(self):
        selected = bootstrap_npm_packages.select_packages(["@capgate/verifier-wasm"])
        self.assertEqual([name for name, _ in selected], ["@capgate/verifier-wasm"])
        with self.assertRaises(ValueError):
            bootstrap_npm_packages.select_packages(["@capgate/nonexistent"])


SHA = "a" * 40


def ci_run(number=1, **changes):
    run = {
        "head_sha": SHA,
        "event": "push",
        "head_branch": "main",
        "status": "completed",
        "conclusion": "success",
        "run_number": number,
        "html_url": f"https://example.invalid/{number}",
    }
    return {**run, **changes}


class ReleaseCiGateTests(unittest.TestCase):
    def verdict(self, *runs):
        return require_ci.decide(runs, SHA)[0]

    def wait(self, *responses, timeout=100, grace=30):
        """Replay API responses, repeating the last one, on a fake clock."""
        now = [0]
        pending = list(responses)

        def fetch():
            response = pending.pop(0) if len(pending) > 1 else pending[0]
            if isinstance(response, Exception):
                raise response
            return response

        def sleep(seconds):
            now[0] += seconds

        return require_ci.wait_for_ci(
            fetch, SHA, timeout, grace, 10, clock=lambda: now[0], sleep=sleep
        )

    def test_accepts_main_and_manual_runs_of_the_exact_commit(self):
        self.assertIs(self.verdict(ci_run()), require_ci.Verdict.PASSED)
        manual = ci_run(event="workflow_dispatch", head_branch="v0.2.0")
        self.assertIs(self.verdict(manual), require_ci.Verdict.PASSED)

    def test_ignores_runs_that_did_not_test_the_release_commit(self):
        for changes in (
            {"head_sha": "b" * 40},
            {"event": "pull_request", "head_branch": "feature"},
            {"head_branch": "feature"},
            {"conclusion": "cancelled"},
        ):
            with self.subTest(changes=changes):
                self.assertIs(self.verdict(ci_run(**changes)), require_ci.Verdict.MISSING)

    def test_only_success_passes(self):
        for conclusion in ("failure", "timed_out", "skipped", "neutral", "startup_failure", None):
            with self.subTest(conclusion=conclusion):
                self.assertIs(self.verdict(ci_run(conclusion=conclusion)), require_ci.Verdict.FAILED)

    def test_newest_usable_run_decides(self):
        failed = {"conclusion": "failure"}
        self.assertIs(self.verdict(ci_run(1, **failed), ci_run(2)), require_ci.Verdict.PASSED)
        self.assertIs(self.verdict(ci_run(1), ci_run(2, **failed)), require_ci.Verdict.FAILED)
        running = ci_run(2, status="in_progress", conclusion=None)
        self.assertIs(self.verdict(ci_run(1), running), require_ci.Verdict.RUNNING)

    def test_waits_for_a_run_then_passes_or_fails(self):
        running = [ci_run(status="in_progress", conclusion=None)]
        self.assertTrue(self.wait([], running, [ci_run()]))
        self.assertFalse(self.wait([], running, [ci_run(conclusion="failure")]))

    def test_missing_stuck_or_unreadable_ci_fails_closed(self):
        self.assertFalse(self.wait([]))
        self.assertFalse(self.wait([ci_run(status="queued", conclusion=None)]))
        error = subprocess.CalledProcessError(1, "gh")
        self.assertFalse(self.wait(error))
        self.assertTrue(self.wait(error, [ci_run()]))

    def test_every_publishing_job_waits_for_ci(self):
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/release.yml"
        jobs = re.split(r"^  (?=[\w-]+:$)", workflow.read_text().split("\njobs:\n")[1], flags=re.M)
        publishing = [job for job in jobs if "\n    environment: release\n" in job]
        self.assertEqual(len(publishing), 3)
        for job in publishing:
            with self.subTest(job=job.split(":")[0]):
                self.assertRegex(job, r"\n    needs: \[.*\bci-passed\b.*\]\n")
                self.assertNotIn("always()", job)
        for job in jobs:
            if re.search(r"(contents|id-token): write", job):
                self.assertIn(job, publishing)


if __name__ == "__main__":
    unittest.main()
