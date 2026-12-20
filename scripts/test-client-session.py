"""Check policy selection, actual issuance and native preflight without client accounts."""

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from client_session import LOGIN, PRIVATE, ClientSession, check_cat, prepare
from demo import ROOT, Grant, serve
from grant_policy import DEFAULT_POLICY, load_grants

BINARY = Path(os.getenv("CAPGATE_BIN", ROOT / "target/debug/capgate")).resolve()


class ClientSessionTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="cg-", dir="/tmp")
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def test_missing_file_and_broken_shell_do_not_count_as_isolation(self):
        with self.assertRaises(RuntimeError):
            check_cat(LOGIN, False, 1, "", f"cat: {LOGIN}: No such file or directory")
        with self.assertRaises(RuntimeError):
            check_cat(LOGIN, False, 0, "readable", "")
        with self.assertRaises(RuntimeError):
            check_cat(
                "control.txt", True, 71, "", "sandbox_apply: Operation not permitted"
            )
        with patch("client_session.sys.platform", "unsupported"):
            with self.assertRaises(RuntimeError):
                ClientSession(self.base, {}).command("claude")

    def test_malformed_or_ambiguous_hierarchy(self):
        for subject in ["company", "auth_team", "missing"]:
            with self.assertRaises(ValueError):
                load_grants(DEFAULT_POLICY, subject)
        path = self.base / "policy.toml"
        for invalid in [
            'parent="typo"',
            'parent="team"',
            "allow_all=true",
            'operations=["read_file","read_file"]',
            'operations=["shell"]',
            "operations=[]",
            'match="glob"',
        ]:
            fields = ['scope="src"', 'match="prefix"', 'operations=["read_file"]']
            rule = [f for f in fields if f.split("=")[0] != invalid.split("=")[0]]
            path.write_text(
                "\n".join(
                    [
                        "[grants.user]",
                        *fields,
                        'parent="team"',
                        "[grants.team]",
                        *rule,
                        invalid,
                    ]
                )
            )
            with self.subTest(rule=invalid), self.assertRaises(ValueError):
                load_grants(path, "user")

    def test_eight_hop_limit(self):
        path = self.base / "policy.toml"
        rules = []
        for i in range(9):
            parent = f'parent="p{i - 1}"' if i else ""
            rules.append(
                f'[grants.p{i}]\nscope="src"\nmatch="prefix"\noperations=["read_file"]\n{parent}\n'
            )
        path.write_text("".join(rules[:8]))
        self.assertEqual(len(load_grants(path, "p7")), 8)
        path.write_text("".join(rules))
        with self.assertRaisesRegex(ValueError, "eight hops"):
            load_grants(path, "p8")

    def test_sdk_rejects_widening_before_launch(self):
        for i, child in enumerate([Grant("src"), Grant("src/auth", mask=7)]):
            root = self.base / str(i)
            root.mkdir()
            with (
                self.subTest(child=child),
                self.assertRaises(subprocess.CalledProcessError) as error,
            ):
                prepare(root, BINARY, [Grant("src/auth"), child])
            self.assertEqual(error.exception.cmd[1], "attenuate")
            self.assertFalse((root / "caller/leaf.key").exists())

    def test_reviewer(self):
        policy = load_grants(DEFAULT_POLICY, "reviewer")
        self.assertEqual(len(policy), 4)
        self.assertEqual(policy[-1], Grant(LOGIN, "exact", 1))
        session, gateway, revoke, verify = prepare(self.base, BINARY, policy)
        home = self.base / "client"
        session.workspace(home)
        self.assertTrue((home / LOGIN).is_file())
        self.assertTrue((home / PRIVATE).is_file())
        self.assertEqual(
            {p.name for p in (self.base / "caller").iterdir()},
            {"leaf.key", "leaf.cap", "gateway.pub"},
        )
        self.assertNotIn(str(session.protected), str(session.server))

        def call(tool, **args):
            messages = [
                dict(
                    id=1,
                    method="initialize",
                    params=dict(
                        protocolVersion="2025-03-26",
                        capabilities={},
                        clientInfo=dict(name="test", version="1"),
                    ),
                ),
                dict(method="notifications/initialized"),
                dict(id=2, method="tools/call", params=dict(name=tool, arguments=args)),
            ]
            lines = "".join(
                json.dumps(dict(jsonrpc="2.0", **m)) + "\n" for m in messages
            )
            result = subprocess.run(
                [session.server["command"], *session.server["args"]],
                cwd=home,
                input=lines,
                text=True,
                stdout=subprocess.PIPE,
                check=True,
                timeout=15,
            )
            return json.loads(result.stdout.splitlines()[-1])

        with serve(session.protected, BINARY, gateway):
            if sys.platform == "darwin" or os.getenv("CAPGATE_TEST_BWRAP") == "1":
                session.preflight("claude", home, session.command("claude"))
            self.assertIn(
                "pub fn login()",
                call("read_file", path=LOGIN)["result"]["content"][0]["text"],
            )
            self.assertIn(
                "CapDenied",
                call("write_file", path=LOGIN, content="new")["error"]["message"],
            )
            self.assertIn(
                "ResourceDenied",
                call("read_file", path="src/auth/other.rs")["error"]["message"],
            )
            self.assertEqual((home / LOGIN).read_text(), "pub fn login() {}\n")
            revoke()
            self.assertIn("Revoked", call("read_file", path=LOGIN)["error"]["message"])
        summary = verify()
        self.assertTrue(
            {"VERIFIED", "succeeded=1", "denied=3", "revoked=1", "anchored=true"}
            <= set(summary.split())
        )


if __name__ == "__main__":
    unittest.main()
