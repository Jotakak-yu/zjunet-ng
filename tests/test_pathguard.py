import sys, unittest
from unittest.mock import patch
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import pathguard as pg
import core as c
import guard as g

P = dict(
    backend="networkd",
    lan="eth1",
    gw="192.0.2.1",
    lns="203.0.113.1",
    ppp="ppp0",
    nets=["203.0.113.0/24"],
    metric=600,
    mode="safe",
)
PIN = dict(dst=P["lns"], dev=P["lan"], gateway=P["gw"], metric=10, protocol="static")
BLOCK = dict(dst=P["lns"], type="unreachable", metric=32760, protocol="static")
GW = dict(dst="default", gateway=P["gw"], metric=600, dev=P["lan"])
LAN = dict(dst=P["nets"][0], dev=P["lan"], gateway=P["gw"])


class PathGuard(unittest.TestCase):
    def test_unverified_default_never_removed(self):
        import tempfile

        old = dict(GW, metric=0, protocol="static", flags=[])
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(c, "ROOT", Path(d)),
            patch.object(c, "secure", lambda f: f.read_bytes()),
        ):
            p = dict(P, had_fallback=False, old_network_hash="not-the-backup")
            self.assertIsNone(pg.stale_default(p, [old]))
            (Path(d) / "network.before").write_bytes(b"unverified")
            self.assertIsNone(pg.stale_default(p, [old]))
            for x in [
                dict(old, dev="tun0"),
                dict(old, protocol="dhcp"),
                dict(old, prefsrc="192.0.2.2"),
                dict(old, gateway="192.0.2.99"),
            ]:
                self.assertIsNone(pg.stale_default(p, [x]))
                self.assertRaises(c.Error, pg.plan, p, [x])

    def test_metric_restore_race(self):
        old = dict(GW, metric=0, protocol="static")
        with (
            patch.object(c, "routes", return_value=[old]),
            patch.object(pg, "stale_default", return_value=old),
            patch.object(c, "run") as run,
        ):
            self.assertRaises(c.Error, pg.restore_metric, P, old)
            run.assert_not_called()

    def test_timer_lock(self):
        import cli

        with (
            patch.object(
                cli.fcntl, "flock", side_effect=[BlockingIOError(), None]
            ) as lock,
            patch.object(cli.time, "sleep") as wait,
        ):
            cli.acquire(0, "_tick")
            self.assertEqual(lock.call_count, 2)
            wait.assert_called_once()
        with (
            patch.object(cli.fcntl, "flock", side_effect=BlockingIOError()),
            patch.object(cli.time, "sleep") as wait,
        ):
            self.assertRaises(BlockingIOError, cli.acquire, 0, "verify")
            wait.assert_not_called()
            self.assertRaises(BlockingIOError, cli.acquire, 0, "_tick")
            self.assertEqual(wait.call_count, 30)

    def test_exact_pair(self):
        self.assertEqual(pg.identify(P, [PIN, BLOCK]), {True, False})
        self.assertEqual(pg.identify(P, [BLOCK]), {True})

    def test_foreign(self):
        for row in [
            dict(PIN, dev="tun0"),
            dict(BLOCK, type="blackhole"),
            dict(PIN, metric=20),
            dict(PIN, protocol="boot"),
        ]:
            self.assertRaises(c.Error, pg.identify, P, [row])

    def test_missing(self):
        self.assertEqual(pg.plan(P, [GW, LAN]), ([], False))
        self.assertEqual(pg.plan(P, [GW]), (P["nets"], False))
        self.assertEqual(pg.plan(P, [LAN]), ([], True))

    def test_conflicting(self):
        for row in [
            dict(GW, metric=0),
            dict(GW, dev="br0"),
            dict(LAN, gateway="192.0.2.9"),
        ]:
            self.assertRaises(c.Error, pg.plan, P, [row])

    def test_carrier_down(self):
        with (
            patch.object(pg, "check"),
            patch.object(pg, "pins", return_value=set()),
            patch.object(c, "get", return_value="0"),
            patch.object(pg, "add") as a,
        ):
            self.assertEqual(pg.reconcile(P), "carrier-down")
            a.assert_called_once_with(*pg.pin(P, True))

    def test_dry(self):
        with (
            patch.object(pg, "enabled", return_value=True),
            patch.object(g, "inspect", return_value="check-lan"),
            patch.object(c, "readj", return_value={}),
            patch.object(pg, "reconcile") as r,
        ):
            g.tick(P)
            r.assert_not_called()

    def test_watch_warn_and_no_cycle(self):
        import manager as m, handover as h

        with (
            patch.object(pg, "enabled", return_value=True),
            patch.object(m, "match"),
            patch.object(m, "cycle") as cycle,
            patch.object(h, "sample"),
            patch.object(h, "busy", return_value=False),
            patch.object(pg, "recent", return_value="recursion"),
            patch.object(pg, "reconcile", side_effect=c.Error("conflict")),
            patch.object(c, "readj", return_value={}),
            patch.object(c, "note") as log,
            patch.object(c, "dump") as state,
            patch.object(c, "ROOT", Path("/nonexistent")),
        ):
            g.tick(P, True)
            self.assertEqual(state.call_args.args[1]["reason"], "conflict")
            self.assertEqual(log.call_count, 2)
            cycle.assert_not_called()
