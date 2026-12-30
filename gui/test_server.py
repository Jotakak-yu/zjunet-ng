# SPDX-License-Identifier: GPL-3.0-or-later
"""Use loopback, a fake SSH process and fake Unix sockets. No remote changes."""

import argparse
import contextlib
import http.client
import io
import json
import os
import shlex
import socket
import struct
import subprocess
import sys
import threading
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

if __package__:
    from . import server
else:
    import server


HOSTS = [("主机一", "lab-a"), ("主机二", "lab-b")]
LNS = "192.0.2.100"


class StartupTest(unittest.TestCase):
    @patch.object(server.Panel, "run")
    @patch.object(server.webbrowser, "open", return_value=True)
    def test_fragment_only(self, browser, run):
        args = [
            "server.py",
            "--host",
            "示例=lab-a",
            "--port",
            "0",
            "--idle-minutes",
            "5",
        ]
        output = io.StringIO()
        with patch.object(sys, "argv", args), contextlib.redirect_stdout(output):
            server.main()
        run.assert_called_once_with(5)
        pattern = r"^http://127\.0\.0\.1:[0-9]+/#token=[a-zA-Z0-9_-]{43}$"
        self.assertRegex(browser.call_args.args[0], pattern)
        self.assertNotIn("token", output.getvalue())
        output = io.StringIO()
        with (
            patch.object(sys, "argv", [*args, "--no-browser"]),
            contextlib.redirect_stdout(output),
        ):
            server.main()
        browser.assert_called_once()
        self.assertRegex(output.getvalue().splitlines()[0], pattern)


class WebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.panel = server.Panel(HOSTS, LNS, 0)
        thread = threading.Thread(target=cls.panel.serve_forever, args=(0.05,))
        thread.start()
        cls.addClassCleanup(cls.panel.server_close)
        cls.addClassCleanup(thread.join)
        cls.addClassCleanup(cls.panel.shutdown)

    def request(self, path="/api/hosts", body=None, headers=None, method=None):
        conn = http.client.HTTPConnection(
            "127.0.0.1", self.panel.server_port, timeout=3
        )
        defaults = {"X-Session-Token": self.panel.token}
        if body is not None:
            defaults.update(
                {"Origin": self.panel.origin, "Content-Type": "application/json"}
            )
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
        try:
            conn.request(
                method or ("GET" if body is None else "POST"),
                path,
                body,
                {**defaults, **(headers or {})},
            )
            resp = conn.getresponse()
            content = resp.read()
            self.assertIn("no-store", resp.getheader("Cache-Control"))
            self.assertIn(
                "frame-ancestors 'none'", resp.getheader("Content-Security-Policy")
            )
            self.assertIsNone(resp.getheader("Access-Control-Allow-Origin"))
            return resp.status, content
        finally:
            conn.close()

    def test_loopback_files_hosts(self):
        self.assertEqual(self.panel.server_address[0], "127.0.0.1")
        for path in server.FILES:
            code, content = self.request(path, headers={"X-Session-Token": ""})
            self.assertEqual(code, 200)
            self.assertNotIn(self.panel.token.encode(), content)
        for path in [
            "/.git/config",
            "/../server.py",
            "/%2e%2e/src/core.py",
            "/server.py",
            "/api/hosts?x=1",
        ]:
            self.assertEqual(self.request(path)[0], 404)
        self.assertEqual(self.request("/favicon.ico")[0], 204)
        code, data = self.request()
        self.assertEqual(code, 200)
        self.assertEqual(
            json.loads(data),
            {
                "hosts": [
                    {"name": name, "id": str(i)} for i, (name, _) in enumerate(HOSTS)
                ]
            },
        )

    @patch.object(server.subprocess, "run")
    def test_block_cross_origin_and_malformed(self, run):
        for headers in (
            {"Host": "example.invalid"},
            {"Origin": "null"},
            {"Sec-Fetch-Site": "cross-site"},
            {"X-Session-Token": ""},
        ):
            self.assertEqual(self.request(headers=headers)[0], 403)
        self.assertEqual(self.request("/api/action", method="POST")[0], 403)
        self.assertEqual(
            self.request("/api/action", {}, {"Origin": "https://example.invalid"})[0],
            403,
        )
        self.assertEqual(
            self.request("/api/action", {}, {"Content-Type": "text/plain"})[0], 400
        )
        self.assertEqual(self.request("/api/action", b"x" * 4097)[0], 400)
        self.assertEqual(self.request("/api/action", b"\xff")[0], 400)
        self.assertEqual(self.request("/api/action", method="OPTIONS")[0], 501)
        run.assert_not_called()

    @patch.object(server.subprocess, "run")
    def test_reject_scope_and_invalid_secrets(self, run):
        for name in (
            "lab",
            "=-bad",
            "lab=user@host",
            "lab=a b",
            "lab=host;date",
            "lab=h\n",
        ):
            with self.assertRaises(argparse.ArgumentTypeError):
                server.host_pair(name)
        self.assertEqual(server.host_pair("主机一=lab-a"), HOSTS[0])
        base = {"id": "0", "action": "list"}
        changes = [
            {"action": "show"},
            {"action": "restore"},
            {"command": "id"},
            {"id": "lab-a"},
            {"id": []},
            {"lns": LNS},
        ]
        for pw in (
            "",
            "#bad",
            "x#y",
            "x'y",
            'x"y',
            "x\\y",
            "a b",
            "\n",
            "字",
            "x" * 129,
        ):
            changes.append({"action": "add", "username": "test", "password": pw})
        for change in changes:
            code, content = self.request("/api/action", {**base, **change})
            self.assertFalse(json.loads(content)["ok"])
            self.assertEqual(code, 200)
        run.assert_not_called()

    @patch.object(server.subprocess, "run")
    def test_fixed_command_stdin_and_redaction(self, run):
        secret = "private!$();&*123"
        run.return_value = subprocess.CompletedProcess(
            [], 0, json.dumps([True, secret]).encode()
        )
        request = {
            "action": "edit",
            "id": "1",
            "username": "test.example",
            "password": secret,
        }
        code, content = self.request("/api/action", request)
        self.assertEqual(code, 200)
        self.assertTrue(json.loads(content)["ok"])
        self.assertNotIn(secret.encode(), content)
        args = run.call_args.args[0]
        self.assertEqual(args[-3:], ["--", "lab-b", server.COMMAND])
        self.assertNotIn(secret, repr(args))
        self.assertNotIn(request["username"], repr(args))
        self.assertIn("-oStrictHostKeyChecking=yes", args)
        self.assertEqual(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        self.assertEqual(
            json.loads(run.call_args.kwargs["input"]),
            {"username": request["username"], "op": "edit", "password": secret},
        )
        for response in (
            b"invalid",
            json.dumps([False, secret]).encode(),
            json.dumps([True, secret]).encode(),
        ):
            run.return_value.stdout = response
            _, content = self.request("/api/action", {"action": "list", "id": "0"})
            self.assertFalse(json.loads(content)["ok"])
            self.assertNotIn(secret.encode(), content)
        for err in (OSError(secret), subprocess.TimeoutExpired(secret, 5)):
            run.side_effect = err
            _, content = self.request("/api/action", request)
            self.assertNotIn(secret.encode(), content)

    def test_idle_and_mask(self):
        with server.Panel(HOSTS, LNS, 0) as panel:
            self.assertNotEqual(panel.token, self.panel.token)
            panel.last_api -= 65
            with patch.object(panel, "handle_request") as handle:
                panel.run(1)
                handle.assert_not_called()
        for value, name, enabled in [
            ("未保存个人账号", "", False),
            ("ab****yz  ·  启用  ·  未拨号", "ab****yz", True),
            ("****  ·  已停用  ·  未拨号", "****", False),
        ]:
            self.assertEqual(
                server.result("list", [True, value])["data"],
                {
                    "account": name,
                    "exists": bool(name),
                    "enabled": enabled,
                    "description": value,
                },
            )


class RemoteTest(unittest.TestCase):
    """Exercise the actual script and package codecs without SSH or Linux."""

    def setUp(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(
            patch.dict(
                sys.modules, resource=MagicMock(), fcntl=MagicMock(), pwd=MagicMock()
            )
        )
        stack.enter_context(
            patch.object(
                sys,
                "path",
                [str(Path(__file__).resolve().parents[1] / "src"), *sys.path],
            )
        )
        import core
        import manager
        import members
        import pathguard

        self.manager = manager
        self.members = members
        self.assertIsNotNone(pathguard.identify)
        self.euid = stack.enter_context(
            patch.object(os, "geteuid", return_value=1000, create=True)
        )
        self.conn = stack.enter_context(
            patch.object(socket, "socket")
        ).return_value.__enter__.return_value
        stack.enter_context(patch.object(socket, "SO_PEERCRED", 17, create=True))
        stack.enter_context(patch.object(socket, "AF_UNIX", 1, create=True))
        self.conn.getsockopt.return_value = struct.pack("3i", 10, 0, 0)
        self.routes = stack.enter_context(patch.object(core, "routes"))
        self.report = stack.enter_context(patch.object(core, "report"))
        stack.enter_context(patch.object(core, "via", return_value="eth0"))
        stack.enter_context(patch.object(Path, "read_text", return_value="4096\n"))

    def execute(self, op, **extra):
        data = json.dumps({"op": op, **extra}).encode()
        stdout = io.StringIO()
        stdin = MagicMock(buffer=io.BytesIO(data))
        with patch.object(sys, "stdin", stdin), contextlib.redirect_stdout(stdout):
            args = shlex.split(server.COMMAND)
            self.assertEqual(args[:3], ["/usr/bin/python3", "-IB", "-c"])
            self.assertEqual(len(args), 4)
            exec(args[3], {})  # noqa: S102 - exercise the constant program sent to SSH
        return json.loads(stdout.getvalue())

    def test_personal_protocol(self):
        for op in server.ACTIONS - {"status", "doctor"}:
            self.conn.recv.side_effect = [b'[true, "done"]', b""]
            creds = (
                {"username": "example", "password": "secret!123"}
                if op in ("add", "edit")
                else {}
            )
            self.assertEqual(self.execute(op, **creds), [True, "done"])
            self.conn.connect.assert_called_with(self.members.SOCK)
            frame = {"op": op}
            if creds:
                frame["raw"] = self.manager.options(b"example", b"secret!123").decode()
            self.assertEqual(json.loads(self.conn.sendall.call_args.args[0]), frame)
            self.conn.shutdown.assert_called_with(socket.SHUT_WR)

    @patch("time.sleep")
    def test_contention_only_repeats_reads(self, sleep):
        busy = [False, "服务忙，稍后重试"]
        msg = json.dumps(busy).encode()
        self.conn.recv.side_effect = [msg, b"", b'[true,"done"]', b""]
        self.assertEqual(self.execute("list"), [True, "done"])
        sleep.assert_called_once()
        self.conn.recv.side_effect = [msg, b""]
        self.assertEqual(self.execute("delete"), busy)
        sleep.assert_called_once()

    def test_refuse_wrong_peer_or_root(self):
        self.conn.getsockopt.return_value = struct.pack("3i", 10, 1000, 0)
        self.assertEqual(
            self.execute("add", username="test", password="fixture"),
            [False, "untrusted"],
        )
        self.euid.return_value = 0
        with self.assertRaises(SystemExit):
            self.execute("list")
        self.conn.sendall.assert_not_called()

    def test_diagnosis_and_pins(self):
        route = {
            "dev": "eth0",
            "gateway": "192.0.2.1",
            "metric": 10,
            "protocol": "static",
            "dst": LNS,
        }
        backup = {
            "type": "unreachable",
            "metric": 32760,
            "protocol": "static",
            "dst": LNS,
        }
        for pins, expected in [
            ([], None),
            ([route], False),
            ([route, backup], True),
            ([route, {**backup, "metric": 2}], False),
        ]:
            self.routes.side_effect = [
                [
                    route,
                    {**route, "dst": "192.0.2.0/24"},
                    {"dst": "default", "dev": "ppp0"},
                ],
                pins,
            ]
            self.report.return_value = {
                "version": "0.3.4",
                "interface": "ppp0",
                "ipv4": [],
                "https": [0, 0],
                "junk": "private",
            }
            session = "原有拨号账号 · 故障证据 0/300 秒，未开放换号 · 最近操作 个人首选已撤销，原有拨号账号已恢复"
            self.conn.recv.side_effect = [json.dumps([True, session]).encode(), b""]
            data = server.result("doctor", self.execute("doctor", lns=LNS))["data"]
            self.report.assert_called_with(test=True)
            self.assertIs(data["lns_guard"], expected)
            self.assertEqual(data["session"], session)
            self.assertEqual(data["defaults"], ["ppp0"])
            self.assertEqual(data["routes"], 1)
            self.assertEqual(data["tx_bytes"], 4096)
            self.assertEqual(data["https"], [0, 0])
            self.assertNotIn("junk", data)


if __name__ == "__main__":
    unittest.main()
