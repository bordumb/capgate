"""Exercise model selection without starting Codex or reading account settings."""

import unittest
from codex_session import select_model
from demo import client_command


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

    def test_model_override_is_session_only(self):
        model = select_model(self.models, "obsolete")
        args = client_command("codex", {}, model)
        self.assertEqual(args[1:3], ["-c", 'model="fallback"'])
        self.assertEqual(client_command("claude", {}, model)[-2:], ["--model", model])
        self.assertNotIn("--model", client_command("claude", {}))


if __name__ == "__main__":
    unittest.main()
