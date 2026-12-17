import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import accounts as a
import core as c
import manager as m
import guard
import guide


class Help(unittest.TestCase):
    def test_legacy(self):
        for item in ["wlan", "dns", "all", "vpn", "user", "route", "version"]:
            self.assertIn(item, guide.helptext("legacy"))

    def test_visible(self):
        text = guide.helptext()
        for cmd in [
            "user delete",
            "user enable",
            "vpn connect",
            "route repair",
            "dns",
            "cleanup",
            "watch safe",
        ]:
            self.assertIn(cmd, text)
        for cmd in ["_route", "_undo", "_tick"]:
            self.assertNotIn(cmd, text)

    def test_alias(self):
        self.assertEqual(guide.resolve(["u", "del"], False), ["user", "delete"])
        self.assertEqual(guide.resolve(["v", "-d"], False), ["vpn", "disconnect"])

    def test_help_no_root(self):
        with contextlib.redirect_stdout(io.StringIO()) as s:
            self.assertIsNone(guide.resolve(["u", "--help"], False))
        self.assertIn("user delete", s.getvalue())
        self.assertNotIn("watch rescue", s.getvalue())

    def test_old_wifi_does_not_dial(self):
        with contextlib.redirect_stdout(io.StringIO()), self.assertRaises(c.Error):
            guide.resolve(["a", "-c"], False)

    def test_masked(self):
        self.assertEqual(
            a.label(b"name someone123\npassword ExampleOnly\n"), "so****23"
        )
        self.assertEqual(a.label(b"name demo\n"), "****")
        with self.assertRaises(c.Error):
            a.label(b"name a\nname b\n")


class Account(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.base = Path(t.name)

        def mock(obj, key, val):
            p = patch.object(obj, key, val)
            self.addCleanup(p.stop)
            return p.start()

        mock(c, "ROOT", self.base)
        self.p = dict(kind="adopt", config_hash="mock")
        self.f = self.base / "ppp.cred"
        self.f.write_bytes(b"name demo12345\npassword ExampleOnly\n")
        self.run = mock(c, "run", Mock())
        mock(c, "note", Mock())
        mock(c, "get", Mock(side_effect=["enabled"] + [""] * 12))
        mock(c, "readj", lambda path: __import__("json").loads(path.read_text()))
        mock(c, "secure", lambda f, *args: f.read_bytes())
        mock(c, "service", lambda k: "inactive")
        mock(c, "pids", lambda p: ())
        mock(c, "ppp_addresses", lambda p: [])
        mock(m, "match", lambda p: self.f)
        mock(m, "crypt", lambda op, data: data)
        mock(m, "prompt", lambda: b"name NewUser\npassword NewSecret\n")
        mock(m, "write_cred", lambda f, raw: f.write_bytes(raw))
        mock(m, "wait", Mock())
        mock(a, "target", lambda p: self.f)
        stream = contextlib.redirect_stdout(io.StringIO())
        self.out = stream.__enter__()
        self.addCleanup(stream.__exit__, None, None, None)

    def test_preview_never_stops(self):
        for cmd in ("list", "disable", "delete", "edit"):
            a.handle(self.p, cmd, False)
        self.run.assert_not_called()
        self.assertTrue(self.f.exists())
        self.assertFalse(a.marker().exists())
        self.assertNotIn("demo12345", self.out.getvalue())
        self.assertNotIn("ExampleOnly", self.out.getvalue())

    def test_disable_enable(self):
        original = self.f.read_bytes()
        a.handle(self.p, "disable", True)
        self.assertEqual(guard.inspect({"ppp": "ppp0"}), "paused")
        self.assertEqual(original, self.f.read_bytes())
        a.handle(self.p, "enable", True)
        self.assertFalse(a.marker().exists())
        self.run.assert_any_call("systemctl", "enable", c.UNIT)

    def test_all_types_delete_and_readd(self):
        for kind in ["init", "adopt", "migrate"]:
            self.p["kind"] = kind
            a.handle(self.p, "delete", True)
            self.assertFalse(self.f.exists())
            self.assertTrue(a.marker().exists())
            a.handle(self.p, "add", True)
            self.assertIn(b"NewUser", self.f.read_bytes())
            self.assertFalse(a.marker().exists())

    def test_foreign_session(self):
        with patch.object(c, "pids", return_value=(1, 2)), self.assertRaises(c.Error):
            a.handle(self.p, "delete", True)
        self.run.assert_not_called()
        self.assertTrue(self.f.exists())

    def test_stop_failure(self):
        with (
            patch.object(c, "service", return_value="active"),
            self.assertRaises(c.Error),
        ):
            a.handle(self.p, "delete", True)
        self.assertTrue(self.f.exists())

    def test_readd_failed_auth(self):
        a.handle(self.p, "delete", True)
        with (
            patch.object(m, "wait", side_effect=c.Error("failed")),
            self.assertRaises(c.Error),
        ):
            a.handle(self.p, "add", True)
        self.assertFalse(self.f.exists())
        self.assertTrue(a.marker().exists())

    def test_menu_default_preview(self):
        with (
            patch.object(c, "managed", return_value=self.p),
            patch.object(guide.os, "geteuid", return_value=0),
            patch("builtins.input", side_effect=["6", ""]),
        ):
            self.assertEqual(guide.menu("user"), ["user", "delete"])
        self.run.assert_not_called()

    def test_password_never_passed(self):
        a.handle(self.p, "delete", True)
        self.assertNotIn("ExampleOnly", str(self.run.call_args_list))
        self.assertNotIn("demo12345", str(self.run.call_args_list))


if __name__ == "__main__":
    unittest.main()
