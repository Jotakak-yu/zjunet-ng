"""Synthetic accounts and temporary drop-ins. Never call the host manager."""

import sys, tempfile, unittest
from pathlib import Path
from contextlib import ExitStack
from unittest.mock import patch, Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import core as c
import manager as m
import handover as h
import guard as g
import members as b


class Evidence(unittest.TestCase):
    def samples(self, n=6):
        hist = {}
        for i in range(n):
            hist = h.trend(hist, 60 * i, "boot", "link-down", [])
        return hist

    def test_threshold(self):
        self.assertLess(h.age(self.samples(5), 300, "boot"), h.MIN_DOWN)
        self.assertEqual(h.age(self.samples(), 300, "boot"), h.MIN_DOWN)
        self.assertEqual(h.age(self.samples(11), 600, "boot"), h.FALLBACK)

    def test_stale_or_reboot(self):
        hist = self.samples()
        self.assertEqual(h.age(hist, 451, "boot"), 0)
        self.assertEqual(h.age(hist, 302, "reboot"), 0)
        self.assertEqual(h.trend(hist, 510, "boot", "link-down", [])["count"], 1)

    def test_frequent_client_calls(self):
        hist = self.samples(1)
        for i in range(42):
            hist = h.trend(hist, i, "boot", "link-down", [])
        self.assertEqual(1, hist["count"])

    def test_recovery_resets(self):
        self.assertFalse(h.trend(self.samples(), 360, "boot", None, None))

    def test_input_traffic_veto(self):
        hist = h.trend({}, 1, "boot", "stalled", ["100", [51]])
        for fresh in (["101", [51]], ["100", [52]]):
            self.assertEqual(1, h.trend(hist, 61, "boot", "stalled", fresh)["count"])

    def test_noneligible_states(self):
        for status in [
            "paused",
            "disabled",
            "check-lan",
            "online",
            "dns",
            "probe-failed",
            "missing-route",
            "negotiating",
            "foreign-policy",
            "conflict",
            "unmanaged",
        ]:
            self.assertEqual(h.condition({}, status), (None, None))

    def test_healthy_recheck(self):
        with (
            patch.object(h, "enabled", return_value=True),
            patch.object(h, "cooldown", return_value=0),
            patch.object(c, "readj", return_value=self.samples()),
            patch.object(h, "age", return_value=300),
            patch.object(g, "inspect", return_value="online"),
        ):
            with self.assertRaises(c.Error):
                h.qualify({}, 300)

    def test_cooldown(self):
        with (
            patch.object(h, "enabled", return_value=True),
            patch.object(h, "cooldown", return_value=90),
            self.assertRaises(c.Error),
        ):
            h.qualify({}, 300)

    def test_no_user_trigger_for_auto(self):
        with (
            patch.object(g, "inspect", return_value="offline"),
            patch.object(c, "readj", return_value={}),
            patch.object(h, "sample") as sample,
        ):
            g.tick({"mode": "safe"}, False)
            sample.assert_not_called()


class Transfer(unittest.TestCase):
    def setUp(self):
        ctx = ExitStack()
        self.addCleanup(ctx.close)

        def mock(obj, k, v):
            return ctx.enter_context(patch.object(obj, k, v))

        d = Path(ctx.enter_context(tempfile.TemporaryDirectory()))
        mock(c, "ROOT", d)
        mock(c, "STATE", d)
        mock(h, "SELECT", d / "selected")
        mock(h, "TRIAL", d / "trial")
        mock(h, "RUN", d / "run")
        mock(c, "secure", lambda f, *args: f.read_bytes())
        mock(c, "folder", lambda f: f.mkdir(exist_ok=True))
        mock(c, "note", Mock())
        mock(m, "PENDING", d / "transaction")
        mock(
            c,
            "managed",
            lambda: dict(
                mode="safe",
                ppp="ppp0",
                lan="eth9",
                lns="192.0.2.9",
                credential=str(self.base),
                config_hash="known",
            ),
        )
        self.run = mock(c, "run", Mock(return_value=b""))
        self.cycle = mock(m, "cycle", Mock())
        mock(c, "wired", lambda p: True)
        mock(c, "missing", lambda p: [])
        mock(c, "get", lambda *args: "1")

        def service(prop):
            if prop == "ActiveState":
                return "inactive"
            if prop == "DropInPaths":
                return "base.conf " + " ".join(
                    str(f) for f in [h.TRIAL, h.SELECT] if f.exists()
                )
            return "ppp"

        mock(c, "service", service)
        mock(c, "pids", lambda name: ())
        mock(c, "ppp_addresses", lambda dev: [])
        mock(b, "guest_state", lambda: False)
        self.check = mock(h, "qualify", Mock())
        self.verify = mock(h, "verify", Mock())
        mock(m, "crypt", lambda op, val: val)
        self.base = d / "base"
        self.base.write_bytes(b"name first\npassword sample\n")
        mock(m, "match", lambda p: self.base)
        mock(m, "source", lambda: ("192.0.2.9", self.base, "known"))
        self.a = "a" * 64
        self.b = "b" * 64
        (d / "members").mkdir()
        h.keyfile(self.a).write_bytes(b"name second\npassword sample\n")
        h.keyfile(self.b).write_bytes(b"name third\npassword sample\n")

    def submit(self, key, kind="switch"):
        h.enqueue(c.managed(), key, kind)

    def test_commit_after_test(self):
        self.submit(self.a)
        self.assertIsNone(h.choice())

        def verify(p, f):
            self.assertEqual(f, h.keyfile(self.a))
            self.assertIsNone(h.choice())
            self.assertEqual(h.TRIAL.read_bytes(), h.override(self.a))

        self.verify.side_effect = verify
        h.worker()
        self.assertEqual(h.choice(), self.a)
        self.assertFalse(h.TRIAL.exists() or h.busy())
        self.assertIn(b"name first", self.base.read_bytes())
        # A reboot discards /run, selection under /etc must survive.
        with patch.object(h, "RUN", c.ROOT / "reboot"):
            self.assertEqual(h.choice(), self.a)
            self.assertEqual(h.elapsed(), 0)

    def test_failed_switch_keeps_verified(self):
        h.SELECT.write_bytes(h.override(self.b))
        self.submit(self.a)
        self.verify.side_effect = c.Error("no network")
        with self.assertRaises(c.Error):
            h.worker()
        self.assertEqual(h.choice(), self.b)
        self.assertEqual(self.cycle.call_count, 2)
        self.assertFalse(h.TRIAL.exists() or h.busy())

    def test_failed_first_switch(self):
        self.submit(self.a)
        self.verify.side_effect = c.Error("auth")
        with self.assertRaises(c.Error):
            h.worker()
        self.assertIsNone(h.choice())
        self.assertFalse(h.busy())

    def test_late_recovery_keeps_link(self):
        self.check.side_effect = [None, None, None, c.Error("now online")]
        self.submit(self.a)
        with self.assertRaises(c.Error):
            h.worker()
        self.cycle.assert_not_called()
        self.assertFalse(h.busy() or h.TRIAL.exists())

    def test_auto_fallback(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "fallback")
        h.worker()
        self.assertIsNone(h.choice())
        self.assertTrue(h.keyfile(self.a).exists())
        self.verify.assert_called_with(c.managed(), self.base)

    def test_failed_auto_fallback_keeps_user(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "fallback")
        self.verify.side_effect = c.Error("bad")
        with self.assertRaises(c.Error):
            h.worker()
        self.assertEqual(self.a, h.choice())

    def test_owner_can_withdraw(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "release")
        h.worker()
        self.assertIsNone(h.choice())
        self.check.assert_not_called()
        self.verify.assert_called_once_with(c.managed(), self.base)
        self.run.assert_any_call("systemctl", "stop", c.UNIT, timeout=40)
        self.run.assert_any_call("systemctl", "start", c.UNIT, timeout=35)

    def test_idle_respects_pause(self):
        pause = c.ROOT / "paused"
        with (
            patch.object(b, "idle", return_value=True),
            patch.object(c, "get", side_effect=self.get_ready),
        ):
            pause.touch()
            with self.assertRaises(c.Error):
                self.submit(self.a, "idle")
            self.assertFalse(h.busy())
            pause.unlink()
            self.submit(self.a, "idle")
            pause.touch()
            with self.assertRaises(c.Error):
                h.worker()
        self.assertTrue(pause.exists())
        self.assertFalse(h.busy() or h.choice() or h.TRIAL.exists())
        self.cycle.assert_not_called()

    @staticmethod
    def get_ready(*args):
        return {"is-enabled": "enabled", "is-active": "active"}.get(args[1], "1")

    def test_idle_when_enabled(self):
        with (
            patch.object(b, "idle", return_value=True),
            patch.object(c, "get", side_effect=self.get_ready),
        ):
            self.submit(self.a, "idle")
            h.worker()
        self.assertEqual(h.choice(), self.a)

    def test_release_without_wired_link(self):
        h.SELECT.write_bytes(h.override(self.a))
        with patch.object(c, "wired", return_value=False):
            self.submit(None, "release")
            h.worker()
        self.assertFalse(h.choice() or h.busy())
        self.run.assert_any_call("systemctl", "stop", c.UNIT, timeout=40)
        self.assertFalse(
            any(
                x.args[:3] == ("systemctl", "start", c.UNIT)
                for x in self.run.call_args_list
            )
        )
        self.cycle.assert_not_called()
        self.verify.assert_not_called()
        self.assertIn("已撤销", c.readj(h.RUN / "result")["state"])

    def test_release_missing_base_credential(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.base.unlink()
        with patch.object(m, "match", side_effect=FileNotFoundError):
            self.submit(None, "release")
            with self.assertRaises(FileNotFoundError):
                h.worker()
        self.assertFalse(h.choice() or h.busy())
        self.assertTrue(h.keyfile(self.a).exists())
        self.cycle.assert_not_called()
        self.verify.assert_not_called()
        self.assertIn("已撤销", c.readj(h.RUN / "result")["state"])

    def test_release_keeps_pause_and_reports_result(self):
        h.SELECT.write_bytes(h.override(self.a))
        pause = c.ROOT / "paused"
        pause.touch()
        self.submit(None, "release")
        h.worker()
        self.assertTrue(pause.exists())
        self.assertFalse(h.choice() or h.busy())
        self.verify.assert_not_called()
        self.assertIn("已撤销", h.status(self.a))
        self.assertIn("已暂停", h.status(self.a))

    def test_release_failed_verification_never_reselects(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "release")
        self.verify.side_effect = c.Error("auth")
        with self.assertRaises(c.Error):
            h.worker()
        self.assertFalse(h.choice() or h.busy())
        self.cycle.assert_not_called()
        self.assertIn("尚未通过", c.readj(h.RUN / "result")["state"])

    def test_release_stale_dropin_prevents_restart(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "release")
        with (
            patch.object(
                c,
                "service",
                side_effect=lambda prop: (
                    "inactive" if prop == "ActiveState" else str(h.SELECT)
                ),
            ),
            self.assertRaises(c.Error),
        ):
            h.worker()
        self.assertFalse(h.choice() or h.busy())
        self.assertFalse(
            any(
                x.args[:3] == ("systemctl", "start", c.UNIT)
                for x in self.run.call_args_list
            )
        )
        self.cycle.assert_not_called()
        self.verify.assert_not_called()

    def test_interrupted_release(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "release")
        (h.RUN / "request").replace(h.RUN / "pending")
        h.recover()
        self.assertFalse(h.choice() or h.busy())
        self.cycle.assert_not_called()
        self.run.assert_any_call("systemctl", "stop", c.UNIT, timeout=40)

    def test_release_rejects_foreign_session_or_config(self):
        h.SELECT.write_bytes(h.override(self.a))
        with patch.object(c, "pids", return_value=(1, 2)), self.assertRaises(c.Error):
            self.submit(None, "release")
        with (
            patch.object(
                m, "source", return_value=("192.0.2.9", self.base, "different")
            ),
            self.assertRaises(c.Error),
        ):
            self.submit(None, "release")
        self.run.assert_not_called()
        self.assertEqual(h.choice(), self.a)

    def test_release_stop_failure_keeps_owner(self):
        h.SELECT.write_bytes(h.override(self.a))
        self.submit(None, "release")
        with (
            patch.object(c, "service", return_value="active"),
            self.assertRaises(c.Error),
        ):
            h.worker()
        self.assertEqual(h.choice(), self.a)
        self.assertFalse(h.busy())
        self.cycle.assert_not_called()
        self.verify.assert_not_called()

    def test_untrusted_change(self):
        self.submit(self.a)
        h.keyfile(self.a).write_bytes(b"changed")
        with self.assertRaises(c.Error):
            h.worker()
        self.cycle.assert_not_called()

    def test_exclusive_requests(self):
        self.submit(self.a)
        with self.assertRaises(c.Error):
            self.submit(self.b)

    def test_disabled(self):
        h.keyfile(self.a).with_suffix(".disabled").touch()
        with self.assertRaises(c.Error):
            self.submit(self.a)

    def test_reject_duplicate_account(self):
        h.keyfile(self.a).write_bytes(self.base.read_bytes())
        with self.assertRaises(c.Error):
            self.submit(self.a)

    def test_corrupt_selector(self):
        h.SELECT.write_bytes(b"conflict")
        with self.assertRaises(c.Error):
            h.choice()

    def test_fallback_delay(self):
        h.SELECT.write_bytes(h.override(self.a))
        with (
            patch.object(h, "condition", return_value=("link-down", [])),
            patch.object(h, "enabled", return_value=True),
            patch.object(h, "boot", return_value="test"),
            patch.object(h, "enqueue") as enqueue,
        ):
            for i in range(11):
                with patch.object(h.time, "monotonic", return_value=60 * i):
                    h.sample(c.managed(), "offline")
                self.assertEqual(enqueue.call_count, int(i >= 10))
            enqueue.assert_called_with(c.managed(), None, "fallback")


if __name__ == "__main__":
    unittest.main()
