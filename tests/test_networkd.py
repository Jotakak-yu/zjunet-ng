import sys, unittest, tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
import networkd as n
import core as c
import legacy as l

BASE = b"[Match]\nName=eth0\n\n[Network]\nAddress=192.0.2.11/24\nGateway=192.0.2.1\nDNS=192.0.2.2\n"
NETS = ["198.51.100.0/24", "203.0.113.0/24"]


class Static(unittest.TestCase):
    def test_existing(self):
        data = n.propose(BASE, NETS)
        self.assertEqual(n.static(data)["metric"], 600)
        self.assertEqual(n.propose(data, NETS[::-1]), data)
        self.assertIn(b"DNS=192.0.2.2\n", data)
        self.assertRaises(c.Error, n.propose, data, NETS[:1])

    def test_unsafe(self):
        for raw in (
            BASE + b"DHCP=yes\n",
            BASE + b"Gateway =192.0.2.1\n",
            BASE.replace(b"eth0", b"*"),
            BASE + b"[Bridge]\n",
        ):
            self.assertRaises(c.Error, n.propose, raw, NETS)
        self.assertRaises(c.Error, n.propose, BASE, ["0.0.0.0/0"])

    def test_rollback(self):
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(c, "ROOT", Path(td)),
            patch.object(n, "file_data", lambda f: f.read_bytes()),
            patch.object(c, "secure", lambda f: f.read_bytes()),
            patch.object(c, "run") as run,
            patch.object(c, "physical", return_value=[]),
            patch.object(c, "via", return_value="ppp0"),
        ):
            f = Path(td) / "test.network"
            f.write_bytes(BASE)
            new = n.propose(BASE, NETS)
            p = dict(
                n.static(new),
                network_file=str(f),
                network_hash=c.digest(new),
                old_network_hash=c.digest(BASE),
                network_mode=0o644,
                ppp="ppp0",
                had_fallback=False,
            )
            n.update(p, True)
            self.assertEqual(f.read_bytes(), new)
            f.write_bytes(new + b"#changed\n")
            self.assertRaises(c.Error, n.update, p, False)
            f.write_bytes(new)
            n.update(p, False)
            self.assertEqual(f.read_bytes(), BASE)
            self.assertEqual([a.args[3] for a in run.call_args_list], ["add", "del"])

    def test_retain_only_inactive(self):
        with (
            tempfile.TemporaryDirectory() as td,
            patch.object(c, "PEERS", Path(td)),
            patch.object(c, "secure", return_value=b"x"),
            patch.object(l.m, "crypt", return_value=b"x"),
            patch.object(l.m, "oldpeer", return_value=Path(td) / "zju-l2tp-main"),
        ):
            f = Path(td) / "zju-l2tp-spare"
            f.write_bytes(b"x")
            p = dict(kind="migrate")
            self.assertRaises(c.Error, l.check_peers, p, False)
            l.check_peers(p, True)
            self.assertTrue(f.exists())
            f.rename(Path(td) / "zju-l2tp-main")
            self.assertRaises(c.Error, l.check_peers, p, True)
