"""Exercise model selection without starting Codex or reading account settings."""

import unittest
from pathlib import Path
from unittest.mock import patch

import tomllib
from client_session import ClientSession
from codex_session import select_model


class SelectionTest(unittest.TestCase):
    models = [
        {"model": "unlisted", "hidden": True},
        {"model": "preferred"},
        {"model": "fallback", "isDefault": True},
    ]

    def test_keeps_available_preference(self):
        self.assertEqual(select_model(self.models, "preferred"), "preferred")

    def test_uses_visible_default_for_unavailable_or_missing_model(self):
        for configured in ["obsolete", "unlisted", None]:
            with self.subTest(configured=configured):
                self.assertEqual(select_model(self.models, configured), "fallback")

    def test_never_invents_an_unlisted_model(self):
        with self.assertRaises(ValueError):
            select_model(
                [{"model": "unknown", "hidden": True, "isDefault": True}], "unknown"
            )

    def test_mcp_approval_does_not_enable_sandbox_escalation(self):
        command = ClientSession(Path("/tmp/example/gateway"), {}).command("codex")
        self.assertNotIn("-a", command)
        settings = tomllib.loads(
            "\n".join(command[i + 1] for i, arg in enumerate(command) if arg == "-c")
        )
        granular = settings["approval_policy"]["granular"]
        self.assertEqual({k for k, v in granular.items() if v}, {"mcp_elicitations"})
        server = settings["mcp_servers"]["capgate"]
        self.assertNotIn("default_tools_approval_mode", server)
        self.assertEqual(
            {k: v["approval_mode"] for k, v in server["tools"].items()},
            {
                "read_file": "approve",
                "list_directory": "approve",
                "write_file": "prompt",
            },
        )

    def test_model_override_is_session_only(self):
        model = select_model(self.models, "obsolete")
        session = ClientSession(Path("/tmp/example/gateway"), {})
        args = session.command("codex", model)
        self.assertIn('model="fallback"', args)
        self.assertIn("--no-daemon", args)
        self.assertIn('default_permissions="capgate_demo"', args)
        self.assertTrue(any('"/tmp/example/gateway"="deny"' in flag for flag in args))
        with patch.object(ClientSession, "claude_boundary", return_value=["sandbox"]):
            cmd = session.command("claude", model)
            self.assertEqual(cmd[-2:], ["--model", model])
            self.assertNotIn("--tools", cmd)
            self.assertNotIn("--model", session.command("claude"))


if __name__ == "__main__":
    unittest.main()
