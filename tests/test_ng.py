import unittest, tempfile, sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import core as c
import guard as g
import manager as m
import legacy as l
import cli

LNS = "192.0.2.9"
RAW = b"noauth\nlinkname zju-l2tp-demo\nlogfile /tmp/zju-l2tp-log-demo\nname demo\npassword Mock123\nmtu 1428\n"


def cfg(path):
    return (
        m.lac(LNS)
        .replace(b"zju-l2tp-campus", b"zju-l2tp-demo")
        .replace(c.RUNTIME.encode(), str(path).encode())
        .replace(b"redial = yes", b"redial = no")
    )


class Policy(unittest.TestCase):
    def ticks(self, status, n):
        d = {}
        actions = []
        for i in range(n):
            a, d = g.decide(status, d, i * 60 + 100)
            actions.append(a)
        return actions

    def test_dead_link_and_backoff(self):
        a = self.ticks("offline", 20)
        self.assertEqual([i for i, v in enumerate(a) if v == "recover"], [3, 8, 18])

    def test_no_disrupt(self):
        for s in (
            "paused",
            "conflict",
            "negotiating",
            "online",
            "probe-failed",
            "foreign-policy",
            "check-lan",
            "dns",
            "disabled",
            "unmanaged",
        ):
            self.assertEqual(set(self.ticks(s, 40)), {"wait"})

    def test_route(self):
        self.assertEqual(self.ticks("missing-route", 2), ["wait", "add-route"])

    def test_stall(self):
        self.assertEqual(self.ticks("stalled", 7), ["wait"] * 6 + ["cycle"])

    def test_spaced(self):
        d = {}
        for t in range(100, 130):
            action, d = g.decide("offline", d, t)
            self.assertEqual(action, "wait")

    def test_reboot(self):
        self.assertEqual(
            g.decide("offline", {"last": 900, "count": 5, "status": "offline"}, 10)[1][
                "count"
            ],
            1,
        )

    def test_single_site(self):
        self.assertTrue(c.ok([0, 200]))
        self.assertFalse(c.ok([0, 503]))

    def test_read_only(self):
        with (
            patch.object(g, "inspect", return_value="offline"),
            patch.object(c, "readj", return_value={}),
            patch.object(c, "run") as cmd,
            patch.object(c, "dump") as dump,
        ):
            g.tick({"mode": "safe"})
            cmd.assert_not_called()
            dump.assert_not_called()

    def test_observe(self):
        with (
            patch.object(g, "inspect", return_value="offline"),
            patch.object(c, "readj", return_value={}),
            patch.object(g, "decide", return_value=("recover", {})),
            patch.object(c, "run") as cmd,
            patch.object(c, "dump"),
            patch.object(c, "note"),
        ):
            g.tick({"mode": "observe"}, True)
            cmd.assert_not_called()

    def test_race(self):
        with (
            patch("handover.sample"),
            patch("handover.busy", return_value=False),
            patch.object(g, "inspect", side_effect=["offline", "online"]),
            patch.object(c, "readj", return_value={}),
            patch.object(g, "decide", return_value=("recover", {})),
            patch.object(c, "run") as cmd,
            patch.object(c, "dump"),
            patch.object(c, "note"),
        ):
            g.tick({"mode": "safe"}, True)
            cmd.assert_not_called()

    def test_alias(self):
        with (
            patch.object(sys, "argv", ["zjunet-ng", "v", "-c"]),
            patch.object(cli, "dispatch") as d,
        ):
            cli.main()
            a = d.call_args.args[0]
            self.assertEqual((a.verb, a.action), ("vpn", "connect"))

    def test_reject_other(self):
        with self.assertRaises(c.Error):
            m.oldpeer(cfg("/etc/shadow"))
        with self.assertRaises(c.Error):
            m.parse(cfg("/x") + b"[lac another]\n")

    def test_no_password_in_args(self):
        with patch.object(c, "run", return_value=b"x") as r:
            m.crypt("encrypt", RAW)
            self.assertNotIn("Mock123", repr(r.call_args.args))
            self.assertEqual(r.call_args.kwargs["data"], RAW)

    def test_migration(self):
        config = cfg(c.PEERS / "zju-l2tp-demo")
        new = m.convert(config, RAW)
        self.assertIn(b"password Mock123", new)
        self.assertNotIn(b"logfile", new)
        self.assertIn(b"refuse-pap", new)
        with self.assertRaises(c.Error):
            m.convert(config, RAW + b"debug\n")
        with self.assertRaises(c.Error):
            m.convert(config, RAW.replace(b"Mock123", b'bad "arg'))

    def test_symbols(self):
        config = cfg(c.PEERS / "zju-l2tp-demo")
        pw = b"Test!@$%^&*()_-+=/?.:,;[]{}|~"
        self.assertEqual(
            m.convert(config, RAW.replace(b"Mock123", pw)), m.options(b"demo", pw)
        )
        self.assertIn(
            b"password a#b\n", m.convert(config, RAW.replace(b"Mock123", b"a#b"))
        )
        self.assertRaises(c.Error, m.options, b"demo", b"a#b")

    def test_ambiguous_word(self):
        config = cfg(c.PEERS / "zju-l2tp-demo")
        for bad in [
            b"bad debug",
            b"#",
            b"bad\\",
            b"\nfile abc",
            b"x\x00",
            b'"debug"',
            b"x'",
            b"tab\there",
            b"",
        ]:
            self.assertRaises(c.Error, m.convert, config, RAW.replace(b"Mock123", bad))
        self.assertRaises(
            c.Error, m.convert, config, RAW.replace(b"name demo", b"name wrong")
        )

    def test_refuse_modified_package(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "bad"
            f.write_bytes(b"bad")
            with self.assertRaises(c.Error):
                l.check_package(f)

    def test_unapproved_disconnect(self):
        with patch.object(c, "run") as run:
            with self.assertRaises(c.Error):
                cli.control({}, "disconnect", False)
            run.assert_not_called()

    def test_secure_file(self):
        with tempfile.TemporaryDirectory() as t:
            f = Path(t) / "test"
            f.write_bytes(b"fake")
            f.chmod(0o644)
            with self.assertRaises(c.Error):
                c.secure(f)
            f2 = Path(t) / "link"
            f2.symlink_to(f)
            with self.assertRaises(c.Error):
                c.secure(f2)


class Migration(unittest.TestCase):
    """Real filesystem, simulated encryption and mocked service manager."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)

        def mock(obj, k, v):
            p = patch.object(obj, k, v)
            p.start()
            self.addCleanup(p.stop)

        for k in ["ROOT", "STATE", "PEERS", "HOOKS", "DROP"]:
            f = d / k
            f.mkdir()
            mock(c, k, f)
        mock(c, "CONF", d / "conf")
        for k, f in dict(
            ENC=c.ROOT / "ppp.cred",
            PROFILE=c.ROOT / "profile.json",
            PENDING=c.ROOT / "transaction",
            OVERRIDE=c.DROP / "drop.conf",
            HOOK=c.HOOKS / "90-zjunet-ng",
        ).items():
            mock(m, k, f)
        self.peer = c.PEERS / "zju-l2tp-demo"
        self.peer.write_bytes(RAW)
        self.cfg = cfg(self.peer)
        c.CONF.write_bytes(self.cfg)
        mock(c, "secure", lambda f, *a: f.read_bytes())
        mock(m, "crypt", lambda op, b, name="ppp": b[::-1])
        mock(c, "run", lambda *a, **kw: b"")
        mock(c, "get", lambda *a: "enabled")
        mock(
            c,
            "capture",
            lambda x: dict(
                lns=x,
                ppp="ppp0",
                nets=["192.0.2.0/24"],
                gw="192.0.2.1",
                lan="eth1",
                uuid="fake",
            ),
        )
        mock(c, "pids", lambda name: (1,))
        mock(c, "ppp_addresses", lambda dev: ["198.51.100.5"])
        mock(c, "probe", lambda dev: [200, 0])
        mock(c, "service", lambda name: "")
        mock(c, "missing", lambda p: [])
        mock(c, "wired", lambda p: True)
        mock(m, "fix", lambda p: None)
        mock(m, "wait", lambda p: None)
        mock(m, "cycle", lambda: None)

    def test_credential_restore_preserves_mode(self):
        m.deploy("migrate", LNS, [], True)
        p = c.managed()
        with patch.object(m, "match", return_value=m.ENC):
            m.backup(p)
            c.dump(m.PROFILE, dict(p, mode="safe"))
            m.restore_previous()
            self.assertEqual(c.managed()["mode"], "safe")
            c.dump(m.PROFILE, dict(p, kind="adopt"))
            self.assertRaises(c.Error, m.restore_previous)

    def test_rollback_rejects_before_writing_peer(self):
        m.deploy("migrate", LNS, [], True)
        m.HOOK.write_bytes(b"external")
        self.assertRaises(c.Error, m.revert)
        self.assertFalse(self.peer.exists())
        self.assertTrue(m.PROFILE.exists())

    def test_roundtrip(self):
        m.deploy("migrate", LNS, [], True)
        self.assertFalse(self.peer.exists())
        self.assertNotIn(b"Mock123", m.ENC.read_bytes())
        self.assertNotIn(b"demo", c.CONF.read_bytes())
        self.assertEqual(c.managed()["credential"], str(m.ENC))
        self.assertIn(str(m.ENC).encode(), m.OVERRIDE.read_bytes())
        with self.assertRaises(c.Error):
            m.source()  # fixture lives outside /etc
        previous = m.OVERRIDE.read_bytes()
        m.OVERRIDE.write_bytes(
            previous.replace(str(m.ENC).encode(), b"/etc/native-1/ppp.cred")
        )
        self.assertEqual(m.source()[1], Path("/etc/native-1/ppp.cred"))
        m.OVERRIDE.write_bytes(previous)
        m.revert()
        self.assertEqual(self.peer.read_bytes(), RAW)
        self.assertEqual(c.CONF.read_bytes(), self.cfg)
        self.assertFalse(m.HOOK.exists() or m.OVERRIDE.exists())

    def test_failed_cutover(self):
        with (
            patch.object(m, "wait", side_effect=c.Error("fail")),
            self.assertRaises(c.Error),
        ):
            m.deploy("migrate", LNS, [], True)
        self.assertEqual(c.CONF.read_bytes(), self.cfg)
        self.assertEqual(self.peer.read_bytes(), RAW)
        self.assertFalse(m.PENDING.exists())

    def test_plan_only(self):
        m.deploy("migrate", LNS, [], False)
        self.assertEqual(c.CONF.read_bytes(), self.cfg)
        self.assertFalse(m.ENC.exists())

    def test_adopt_never_cycles(self):
        with (
            patch.object(m, "source", return_value=(LNS, Path("test"), "a")),
            patch.object(m, "verify"),
            patch.object(c, "snapshot", return_value={"ppp": 1}),
            patch.object(m, "cycle") as cycle,
        ):
            m.adopt(True)
            m.adopt(True)
            cycle.assert_not_called()
        self.assertEqual(c.CONF.read_bytes(), self.cfg)
        self.assertEqual(c.managed()["mode"], "observe")


if __name__ == "__main__":
    unittest.main()
