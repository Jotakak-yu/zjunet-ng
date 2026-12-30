# SPDX-License-Identifier: GPL-3.0-or-later
"""Loopback-only Windows client for the zjunet-ng Debian package."""

import argparse
import ipaddress
import json
import os
import re
import secrets
import shlex
import socket
import subprocess
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

# This program is constant. All request data travels through stdin, never argv.
# Use the installed package's report, PPP formatter and bounded socket reader.
REMOTE = r"""
import json, os, resource, socket, struct, sys, time
from pathlib import Path
resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
if not os.geteuid():
    sys.exit(2)
sys.path.insert(0, "/usr/lib/zjunet-ng")
import core, manager, members, pathguard

def rpc(req):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            conn.settimeout(115)
            conn.connect(members.SOCK)
            peer = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            if struct.unpack("3i", peer)[1] != 0:
                return [False, "untrusted"]
            conn.sendall(json.dumps(req).encode())
            conn.shutdown(socket.SHUT_WR)
            return members.read(conn)
    except (OSError, ValueError, core.Error):
        return [False, "unavailable"]

def personal(req):
    reply = rpc(req)
    # A scheduled connectivity check shares the same advisory lock.
    # Only repeat explicitly rejected reads. Never retry a write.
    if req["op"] in ("list","session"):
        for delay in (0.4,1.0,2.0,2.0):
            if reply != [False,"服务忙，稍后重试"]:
                break
            time.sleep(delay)
            reply = rpc(req)
    return reply

def report(doctor, lns):
    info = core.report(test=doctor)
    dev = info["interface"]
    for name in ("rx_bytes", "tx_bytes"):
        try:
            info[name] = int((Path("/sys/class/net") / dev / "statistics" / name).read_text())
        except (OSError, ValueError):
            info[name] = None
    info.update(lan=None, routes=None, defaults=[], lns_guard=None)
    try:
        rows = core.routes("show")
        info["defaults"] = [r["dev"] for r in rows if r.get("dst") == "default" and r.get("dev")]
        lan = info["lan"] = core.via(lns)
        if lan and lan != dev:
            info["routes"] = sum(1 for r in rows if r.get("dev") == lan and r.get("gateway")
                                 and r.get("dst") not in ("default", lns, lns + "/32"))
        pins = core.routes("show", "exact", lns + "/32")
        if pins:
            info["lns_guard"] = False
            gateway = next((r["gateway"] for r in pins if r.get("gateway")), None)
            if lan and lan != dev and gateway and core.via(gateway) == lan:
                profile = {"lan": lan, "gw": gateway}
                info["lns_guard"] = pathguard.identify(profile, pins) == {False, True}
    except (core.Error, ValueError):
        pass
    info["session"] = personal({"op": "session"})
    return info

req = json.loads(sys.stdin.buffer.read(2048))
op = req["op"]
if op in ("status", "doctor"):
    result = report(op == "doctor", req["lns"])
elif op in members.ACTIONS - {"show", "session"}:
    frame = {"op": op}
    if op in ("add", "edit"):
        frame["raw"] = manager.options(req["username"].encode(), req["password"].encode()).decode()
    result = personal(frame)
else:
    sys.exit(2)
print(json.dumps(result))
"""
COMMAND = "/usr/bin/python3 -IB -c " + shlex.quote(REMOTE)
FILES = {
    "/": ("index.html", "text/html"),
    "/index.html": ("index.html", "text/html"),
    "/app.js": ("app.js", "text/javascript"),
    "/style.css": ("style.css", "text/css"),
}
MESSAGES = {
    "add": "已保存个人加密账号，未拨号",
    "edit": "已更新个人加密账号，未拨号",
    "enable": "本人账号已启用，未拨号",
    "disable": "本人账号已停用",
    "delete": "已从该主机删除本人的个人账号",
    "connect": "已提交拨号申请，联网验证成功后生效",
    "switch": "已提交换号申请，联网验证成功后生效",
    "disconnect": "已提交退出申请，请稍后查看共享会话状态",
}
ACTIONS = {"status", "doctor", "list", *MESSAGES}
SAFE_ERRORS = {
    "正在维护",
    "服务忙，稍后重试",
    "正在处理换号，稍后再试",
    "请先断开本人的共享会话",
    "请先添加本人的校园网账号",
    "本人账号已停用",
    "请先添加并启用自己的账号",
    "只能断开由本人发起的共享会话",
    "只能退出本人提供的共享连接",
    "个人拨号尚未停止",
    "无法退出共享",
    "配置已被外部修改，请重新核查",
    "存在其他 PPP 会话，拒绝中断",
    "换号冷却中，请稍后再试",
    "未达到持续故障门槛，当前出口保持不变",
    "需开启原生自启和安全巡检，且不能处于暂停或维护状态",
    "出口已恢复或证据已变化，取消切换",
    "已有切换请求",
    "拨号状态已改变",
    "物理网卡或校内路由未就绪",
    "该账号已是首选",
    "个人账号已变更",
    "账号与现有出口或回退账号重复",
    "出口不可用或处于冷却期",
    "没有可回退的个人会话",
    "仅限使用独立 UID 直接登录的本机普通用户",
    "不接受系统服务账号",
}
SESSION = re.compile(
    r"本人会话|空闲，可申请整机共享拨号|共享出口占用中或正在恢复|正在验证换号或回退，请稍后查询|"
    r"(?:本人共享账号|个人提供的共享账号|原有拨号账号) · "
    r"(?:正在验证或回退|自动恢复未启用或已暂停|冷却剩余 [0-9]+ 秒|持续故障，可申请换号|"
    r"故障证据 [0-9]+/[0-9]+ 秒，未开放换号)"
    r"(?: · 最近操作 (?:超时请求已取消|已取消，没有停止当前连接|未通过验证，已恢复空闲|"
    r"已重新启动上次配置，待复核网络|新账号已验证并设为开机首选|原有拨号账号已恢复|"
    r"个人首选已撤销，暂不具备恢复原有拨号的条件|个人首选已撤销，原有拨号账号已恢复|"
    r"退出未完成，个人首选仍保留，请核查后重试|个人首选已撤销，原有拨号账号尚未通过联网验证|"
    r"切换已取消，未更换出口))?"
)
LABEL = re.compile(
    r"(\*{4}|[a-zA-Z0-9_.@-]{2}\*{4}[a-zA-Z0-9_.@-]{2})  ·  (启用|已停用)  ·  (本人会话|未拨号)"
)


def failure(message):
    return {"ok": False, "message": message}


def denied(message):
    if message in SAFE_ERRORS:
        return message
    return {
        "unavailable": "个人服务不可用或请求超时，请刷新状态或联系管理员",
        "untrusted": "无法验证个人服务身份，已停止",
        "已有个人账号，请用 user edit": "已有个人账号，请选择编辑",
        "共享出口已占用。仅持续故障时可用 vpn switch --apply": "共享出口已占用，仅持续故障时可申请换号",
    }.get(message, "个人操作未完成，请刷新状态或联系管理员")


def status_data(info):
    # Project only the public report fields. Never forward arbitrary CLI text.
    if not isinstance(info, dict):
        raise TypeError
    data = {}
    for key in (
        "version",
        "service",
        "boot",
        "timer",
        "interface",
        "default",
        "mark1",
        "ssh",
        "lan",
    ):
        value = info.get(key)
        if value is not None and not re.fullmatch(r"[a-zA-Z0-9_.:@+-]{0,32}", value):
            raise ValueError
        data[key] = value
    if not data["version"] or not data["interface"]:
        raise ValueError
    for key in ("override", "legacy", "credential_path", "lns_guard"):
        value = info.get(key)
        if value is not None and type(value) is not bool:
            raise ValueError
        data[key] = value
    for key in ("rx_bytes", "tx_bytes", "routes"):
        value = info.get(key)
        if value is not None and (type(value) is not int or value < 0):
            raise ValueError
        data[key] = value
    for key in ("daemon", "pppd", "https"):
        if key in info:
            if not isinstance(info[key], list) or any(
                type(n) is not int for n in info[key]
            ):
                raise ValueError
            data[key] = info[key]
    data["ipv4"] = [str(ipaddress.IPv4Address(a)) for a in info["ipv4"]]
    data["defaults"] = [
        d for d in info["defaults"] if re.fullmatch(r"[a-zA-Z0-9_.:@-]{1,15}", d)
    ]
    ok, text = info["session"]
    data["session"] = text if ok is True and SESSION.fullmatch(text) else denied(text)
    return data


def result(op, reply):
    if op in ("status", "doctor"):
        data = status_data(reply)
        message = "已刷新状态"
        if op == "doctor":
            message = (
                "外网探测通过"
                if any(200 <= n < 400 for n in data["https"])
                else "未验证外网，未触发重拨"
            )
    else:
        if (
            not isinstance(reply, list)
            or len(reply) != 2
            or not isinstance(reply[1], str)
        ):
            raise ValueError
        ok, text = reply
        if ok is not True:
            return failure(denied(text))
        if op == "list":
            match = LABEL.fullmatch(text)
            if not match and text != "未保存个人账号":
                raise ValueError
            data = {
                "exists": bool(match),
                "enabled": bool(match and match[2] == "启用"),
                "account": match[1] if match else "",
                "description": text,
            }
            message = "已刷新个人账号"
        else:
            data, message = {}, MESSAGES[op]
    return {"ok": True, "data": data, "message": message}


def action(hosts, lns, body):
    if not isinstance(body, dict) or not all(isinstance(v, str) for v in body.values()):
        return failure("请求格式错误")
    op = body.get("action")
    if body.get("id") not in hosts or op not in ACTIONS:
        return failure("未知主机或操作")
    fields = {"id", "action"}
    payload = {"op": op}
    if op in ("add", "edit"):
        fields.update(("username", "password"))
        user, password = body.get("username", ""), body.get("password", "")
        if not re.fullmatch(r"[a-zA-Z0-9_.@-]{1,100}", user):
            return failure("账号需为 1 至 100 个英文字母、数字或 _ . @ -")
        if not re.fullmatch(r"[!-~]{1,128}", password) or any(
            c in password for c in "'\"\\#"
        ):
            return failure(
                "密码需为 1 至 128 个可见 ASCII 字符，不能含空格、引号、反斜杠或 #"
            )
        payload.update(username=user, password=password)
    if set(body) != fields:
        return failure("请求字段错误")
    if op in ("status", "doctor"):
        payload["lns"] = lns
    _, alias = hosts[body["id"]]
    ssh = "ssh"
    if os.name == "nt":
        ssh = str(Path(os.environ["SystemRoot"]) / "System32/OpenSSH/ssh.exe")
    args = [
        ssh,
        "-T",
        "-a",
        "-x",
        "-oBatchMode=yes",
        "-oStrictHostKeyChecking=yes",
        "-oConnectTimeout=8",
        "-oClearAllForwardings=yes",
        "-oPermitLocalCommand=no",
        "-oControlMaster=no",
        "-oControlPath=none",
        "--",
        alias,
        COMMAND,
    ]
    try:
        proc = subprocess.run(
            args,
            check=False,
            input=json.dumps(payload).encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=135,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if proc.returncode or len(proc.stdout) > 16384:
            return failure(
                "SSH 或远端程序运行失败，请检查别名、主机密钥、普通用户登录及软件安装"
            )
        return result(op, json.loads(proc.stdout))
    except subprocess.TimeoutExpired:
        return failure("请求超时，请先刷新状态确认结果")
    except OSError:
        return failure("无法运行 OpenSSH，请检查本机客户端")
    except (TypeError, ValueError, KeyError, RecursionError):
        return failure("远端响应格式异常，请核对软件版本")


class Handler(BaseHTTPRequestHandler):
    timeout = 8

    def log_message(self, *args):
        pass

    def respond(self, status, body, mime="application/json"):
        if not isinstance(body, bytes):
            body = json.dumps(body, ensure_ascii=False).encode()
        self.send_response_only(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, max-age=0")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
            "base-uri 'none'; form-action 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def send_error(self, code, *args, **kwargs):
        self.respond(code, failure("请求无效或会话已过期，请重新启动面板"))

    def valid(self, api=False):
        origins = self.headers.get_all("Origin", [])
        if self.headers.get_all("Host") != [self.server.host]:
            return False
        if (origins or self.command == "POST") and origins != [self.server.origin]:
            return False
        if self.headers.get("Sec-Fetch-Site", "none") not in ("none", "same-origin"):
            return False
        if api:
            tokens = self.headers.get_all("X-Session-Token", [])
            if len(tokens) != 1 or not secrets.compare_digest(
                tokens[0].encode(), self.server.token.encode()
            ):
                return False
            self.server.last_api = time.monotonic()
        return True

    def do_GET(self):
        if not self.valid(api=self.path == "/api/hosts"):
            return self.send_error(403)
        if self.path == "/api/hosts":
            hosts = [{"id": k, "name": v[0]} for k, v in self.server.hosts.items()]
            return self.respond(200, {"hosts": hosts})
        if self.path == "/favicon.ico":
            return self.respond(204, b"")
        if self.path not in FILES:
            return self.send_error(404)
        filename, mime = FILES[self.path]
        try:
            content = Path(__file__).with_name(filename).read_bytes()
        except OSError:
            return self.send_error(404)
        self.respond(200, content, mime)

    def do_POST(self):
        if self.path != "/api/action" or not self.valid(api=True):
            return self.send_error(403)
        lengths = self.headers.get_all("Content-Length", [])
        if (
            "Transfer-Encoding" in self.headers
            or self.headers.get_content_type() != "application/json"
            or len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,4}", lengths[0])
            or not 0 < int(lengths[0]) <= 4096
        ):
            return self.send_error(400)
        try:
            raw = self.rfile.read(int(lengths[0]))
            if len(raw) != int(lengths[0]):
                return self.send_error(400)
            body = json.loads(raw.decode())
        except (ValueError, RecursionError):
            return self.send_error(400)
        response = action(self.server.hosts, self.server.lns, body)
        self.server.last_api = time.monotonic()
        self.respond(200, response)


class Panel(ThreadingHTTPServer):
    allow_reuse_address = False
    timeout = 1

    def __init__(self, hosts, lns, port):
        super().__init__(("127.0.0.1", port), Handler)
        self.hosts = {str(i): pair for i, pair in enumerate(hosts)}
        self.lns = lns
        self.host = f"127.0.0.1:{self.server_port}"
        self.origin = "http://" + self.host
        self.token = secrets.token_urlsafe(32)
        self.last_api = time.monotonic()

    def server_bind(self):
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()

    def handle_error(self, *args):
        # Never print request details or tracebacks from a failed connection.
        pass

    def run(self, minutes):
        while time.monotonic() - self.last_api < minutes * 60:
            self.handle_request()


def host_pair(value):
    name, _, alias = value.partition("=")
    if (
        not name.strip()
        or not name.isprintable()
        or len(name) > 60
        or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}", alias)
    ):
        raise argparse.ArgumentTypeError("请使用 显示名=SSH别名")
    return name.strip(), alias


def main():
    parser = argparse.ArgumentParser(description="ZJUNET NG 本机管理面板")
    parser.add_argument(
        "--host",
        action="append",
        type=host_pair,
        required=True,
        metavar="显示名=SSH别名",
    )
    parser.add_argument(
        "--lns",
        type=ipaddress.IPv4Address,
        default="10.5.1.9",
        help="只用于查询 LNS 路由",
    )
    parser.add_argument("--port", type=int, default=0, help="默认随机分配")
    parser.add_argument(
        "--idle-minutes",
        type=int,
        default=15,
        help="无 API 请求时自动退出，默认 15 分钟",
    )
    parser.add_argument(
        "--no-browser", action="store_true", help="在本地终端输出临时访问链接"
    )
    args = parser.parse_args()
    if args.idle_minutes < 1 or not 0 <= args.port <= 65535:
        parser.error("请检查闲置分钟数和端口")
    if len({name for name, _ in args.host}) != len(args.host):
        parser.error("显示名不能重复")
    try:
        with Panel(args.host, str(args.lns), args.port) as panel:
            url = panel.origin + "/#token=" + panel.token
            if args.no_browser:
                print(url, flush=True)
            elif not webbrowser.open(url):
                parser.exit(1, "请加 --no-browser 重新启动并手动打开链接。\n")
            print("面板已启动，按 Ctrl+C 退出。", flush=True)
            panel.run(args.idle_minutes)
    except KeyboardInterrupt:
        pass
    except OSError:
        parser.exit(1, "无法启动本地面板，请检查端口和默认浏览器。\n")


if __name__ == "__main__":
    main()
