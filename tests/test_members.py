from contextlib import ExitStack
import unittest, tempfile, sys, socket
from pathlib import Path
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import core as c
import members as b
import manager as m
import guide


def key(uid, login=None, shell="/bin/bash", duplicates=1):
    return b.subject(
        uid,
        uid if login is None else login,
        [["sample", "x", str(uid), "100", "", "/home/demo", shell]] * duplicates,
        ["/bin/bash", "/usr/sbin/nologin"],
        1000,
        60000,
    )


class Identity(unittest.TestCase):
    def test_login_match(self):
        self.assertNotEqual(key(1001), key(1002))

    def test_ineligible(self):
        for kwargs in [
            dict(uid=0),
            dict(uid=999),
            dict(uid=65534),
            dict(uid=1000, login=1001),
            dict(uid=1002, duplicates=2),
            dict(uid=1003, shell="/usr/sbin/nologin"),
        ]:
            with self.assertRaises(c.Error):
                key(**kwargs)

    def test_personal_help(self):
        with patch.object(guide.os, "geteuid", return_value=1001):
            self.assertIn("user list --full", guide.helptext("user"))
            self.assertIn("vpn connect --apply", guide.helptext("vpn"))

    def test_max_size(self):
        s, t = socket.socketpair()
        with s, t:
            s.sendall(b"a" * 2048)
            with self.assertRaises(c.Error):
                b.read(t)


class Access(unittest.TestCase):
    def setUp(self):
        exitstack = ExitStack()
        self.addCleanup(exitstack.close)

        def sub(obj, k, v):
            return exitstack.enter_context(patch.object(obj, k, v))

        d = Path(exitstack.enter_context(tempfile.TemporaryDirectory()))
        sub(c, "ROOT", d)
        sub(b.h, "RUN", d / "job")
        sub(b.h, "SELECT", d / "choice")
        sub(c, "STATE", d)
        sub(b, "BASE", d / "members")
        sub(b, "LEASE", d / "lease")
        sub(c, "managed", lambda: {"ppp": "ppp0", "lan": "dummy", "lns": "192.0.2.9"})
        sub(c, "folder", lambda f: f.mkdir(exist_ok=True))
        sub(c, "secure", lambda f: f.read_bytes())
        sub(m, "crypt", lambda op, data, *unused: data[::-1])
        sub(m, "PENDING", d / "transaction")
        sub(b, "guest_state", lambda: False)
        self.r = sub(c, "run", Mock())
        self.a = key(1001)
        self.b = key(1002)
        self.data = m.options(b"owner1111", b"TestOnly123").decode()
        b.operate(self.a, {"op": "add", "raw": self.data})

    def test_private(self):
        self.assertNotIn("owner1111", b.operate(self.a, {"op": "list"}))
        self.assertIn("owner1111", b.operate(self.a, {"op": "show"}))
        self.assertNotIn("owner", b.operate(self.b, {"op": "show"}))
        with self.assertRaises(c.Error):
            b.operate(self.b, {"op": "delete"})
        with self.assertRaises(c.Error):
            b.operate(self.b, {"op": "edit", "raw": self.data})
        self.assertIn("owner1111", b.operate(self.a, {"op": "show"}))

    def test_delete_is_scoped(self):
        b.operate(
            self.b, {"op": "add", "raw": self.data.replace("owner1111", "other2222")}
        )
        b.operate(self.a, {"op": "delete"})
        self.assertIn("other2222", b.operate(self.b, {"op": "show"}))

    def test_forgery_blocked(self):
        for req in [
            {"op": "list", "uid": 1001},
            {"op": "delete", "owner": self.a},
            {"op": "connect", "lns": "other"},
            {"op": "add", "raw": self.data + "debug\n"},
            {"op": "rollback"},
        ]:
            with self.assertRaises(c.Error):
                b.operate(self.b, req)
        self.r.assert_not_called()

    def test_admin_occupied(self):
        with patch.object(c, "service", return_value="active"):
            with self.assertRaises(c.Error):
                b.operate(self.a, {"op": "connect"})
            with self.assertRaises(c.Error):
                b.operate(self.a, {"op": "disconnect"})
        self.r.assert_not_called()

    def test_busy_recovery(self):
        with patch.object(c, "service", return_value="activating"):
            self.assertFalse(b.idle())

    def test_cannot_steal(self):
        c.dump(b.LEASE, {"owner": self.a})
        with patch.object(b, "guest_state", return_value=True):
            with self.assertRaises(c.Error):
                b.operate(self.b, {"op": "disconnect"})
            with self.assertRaises(c.Error):
                b.operate(self.a, {"op": "delete"})
            self.assertEqual("本人会话", b.operate(self.a, {"op": "session"}))
        self.r.assert_not_called()

    def test_no_idle_message_if_paused(self):
        with (
            patch.object(b, "idle", return_value=True),
            patch.object(b.h, "enabled", return_value=False),
            patch.object(b.h, "status", return_value="已暂停"),
        ):
            self.assertEqual(b.operate(self.a, {"op": "session"}), "已暂停")

    def test_only_owner_stops_guest(self):
        c.dump(b.LEASE, {"owner": self.a})
        with patch.object(b, "guest_state", side_effect=[True, True, False]):
            b.operate(self.a, {"op": "disconnect"})
        self.r.assert_called_once_with("systemctl", "stop", b.GUEST, timeout=35)
        self.assertFalse(b.LEASE.exists())

    def test_personal_disabled(self):
        b.operate(self.a, {"op": "disable"})
        with self.assertRaises(c.Error):
            b.operate(self.a, {"op": "connect"})
        b.operate(self.a, {"op": "enable"})
        self.assertIn("启用", b.operate(self.a, {"op": "list"}))

    def test_free_launch(self):
        with (
            patch.object(b, "idle", return_value=True),
            patch.object(b.h, "enqueue", return_value="queued") as submit,
        ):
            self.assertEqual(b.operate(self.a, {"op": "connect"}), "queued")
            self.assertEqual(submit.call_args.args[1:], (self.a, "idle"))

    def test_switch_needs_evidence(self):
        with (
            patch.object(b.h, "qualify", side_effect=c.Error("healthy")),
            patch.object(b.h, "enqueue") as submit,
        ):
            with self.assertRaises(c.Error):
                b.operate(self.a, {"op": "switch"})
            submit.assert_not_called()

    def test_active_owner_protected(self):
        with (
            patch.object(b.h, "choice", return_value=self.a),
            patch.object(b.h, "enqueue", return_value="queued") as submit,
        ):
            for op in ["edit", "delete", "disable"]:
                args = {"op": op}
                if op == "edit":
                    args["raw"] = self.data
                with self.assertRaises(c.Error):
                    b.operate(self.a, args)
            with self.assertRaises(c.Error):
                b.operate(self.b, {"op": "disconnect"})
            self.assertEqual(b.operate(self.a, {"op": "disconnect"}), "queued")
            self.assertEqual(submit.call_args.args[1:], (None, "release"))


if __name__ == "__main__":
    unittest.main()
