# SPDX-License-Identifier: GPL-3.0-or-later
"""Small local RPC boundary. No caller-provided command, UID, pathname or unit."""

import fcntl, hashlib, json, pwd, re, socket, struct
from pathlib import Path
import core as c
import manager as m
import accounts as a
import handover as h

SOCK = "/run/zjunet-ng-members.sock"
GUEST = "zjunet-ng-guest.service"
LEASE = Path("/run/zjunet-ng-lease.json")
BASE = c.ROOT / "members"
ACTIONS = {
    "list",
    "show",
    "add",
    "edit",
    "delete",
    "disable",
    "enable",
    "connect",
    "disconnect",
    "session",
    "switch",
}


def subject(uid, loginuid, rows, shells, lo, hi):
    rows = [r for r in rows if len(r) == 7 and r[2].isdigit() and int(r[2]) == uid]
    c.require(
        uid == loginuid
        and lo <= uid <= hi
        and uid not in (0, 65534)
        and len(rows) == 1,
        "仅限使用独立 UID 直接登录的本机普通用户",
    )
    row = rows[0]
    c.require(
        row[6] in shells
        and Path(row[6]).name not in ("false", "nologin")
        and row[5] not in ("", "/", "/nonexistent"),
        "不接受系统服务账号",
    )
    return hashlib.sha256(
        (str(uid) + "\0" + row[0] + "\0" + row[5]).encode()
    ).hexdigest()


def caller(conn):
    pid, uid, _ = struct.unpack(
        "3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
    )
    login = int(Path("/proc", str(pid), "loginuid").read_text())
    rows = [s.split(":") for s in Path("/etc/passwd").read_text().splitlines()]
    bounds = dict(
        re.findall(
            r"(?m)^(UID_MIN|UID_MAX)\s+(\d+)", Path("/etc/login.defs").read_text()
        )
    )
    key = subject(
        uid,
        login,
        rows,
        Path("/etc/shells").read_text().splitlines(),
        int(bounds["UID_MIN"]),
        int(bounds["UID_MAX"]),
    )
    c.require(
        pwd.getpwuid(uid).pw_name
        == next(r[0] for r in rows if len(r) == 7 and r[2] == str(uid)),
        "UID 映射冲突",
    )
    return key


def guest_state():
    result = c.run("systemctl", "show", GUEST, "-p", "ActiveState", "--value").strip()
    return result not in (b"inactive", b"failed")


def lease():
    return c.readj(LEASE).get("owner") if LEASE.exists() else None


def owner():
    return lease() if guest_state() else None


def idle():
    return (
        not m.PENDING.exists()
        and c.service("ActiveState") == "inactive"
        and not c.pids("pppd")
        and not c.pids("xl2tpd")
        and not Path("/sys/class/net/ppp0").exists()
        and not guest_state()
    )


def mine(key):
    c.require(key == lease() and guest_state(), "只能断开由本人发起的共享会话")


def disconnect(key):
    mine(key)
    c.run("systemctl", "stop", GUEST, timeout=35)
    c.require(not guest_state(), "个人拨号尚未停止")
    LEASE.unlink(missing_ok=True)


def operate(key, req):
    c.require(
        type(req) == dict and type(req.get("op")) == str and req["op"] in ACTIONS,
        "无效操作",
    )
    op = req["op"]
    c.require(
        set(req) == ({"op", "raw"} if op in ("add", "edit") else {"op"}), "拒绝额外参数"
    )
    c.require(re.fullmatch("[a-f0-9]{64}", key), "无效身份")
    p = c.managed()
    c.require(not m.PENDING.exists(), "正在维护")
    c.folder(BASE)
    f = BASE / (key + ".cred")
    off = BASE / (key + ".disabled")
    selected = h.choice()
    active = selected == key or owner() == key
    if op == "session":
        if active and not selected and not h.busy():
            return "本人会话"
        if (
            not selected
            and not h.busy()
            and idle()
            and h.enabled(p)
            and not h.cooldown()
            and not (h.RUN / "result").exists()
        ):
            return "空闲，可申请整机共享拨号"
        return h.status(key)
    if op == "disconnect":
        if selected:
            c.require(selected == key, "只能退出本人提供的共享连接")
            return h.enqueue(p, None, "release")
        disconnect(key)
        return "已断开本人的共享拨号"
    if op in ("list", "show"):
        if not f.exists():
            return "未保存个人账号"
        value = m.crypt("decrypt", c.secure(f))
        name = a.label(value)
        if op == "show":
            name = re.search(rb"(?m)^name ([a-zA-Z0-9_.@-]+)$", value)[1].decode()
        return (
            name
            + "  ·  "
            + ("已停用" if off.exists() else "启用")
            + "  ·  "
            + ("本人会话" if active else "未拨号")
        )
    c.require(not h.busy(), "正在处理换号，稍后再试")
    c.require(not active, "请先断开本人的共享会话")
    if op == "add":
        c.require(not f.exists(), "已有个人账号，请用 user edit")
    else:
        c.require(f.exists(), "请先添加本人的校园网账号")
    if op in ("add", "edit"):
        c.require(type(req["raw"]) == str and len(req["raw"]) < 512, "格式错误")
        raw = req["raw"].encode()
        parts = raw.splitlines()
        c.require(
            len(parts) == 9 and m.options(parts[2][5:], parts[3][9:]) == raw,
            "账号格式错误",
        )
        c.save(f, m.sealed(raw))
        return "已保存个人加密账号，未拨号"
    if op == "delete":
        c.secure(f)
        f.unlink()
        off.unlink(missing_ok=True)
        return "本人的本机账号已删除"
    if op == "disable":
        off.touch()
        return "本人账号已停用"
    if op == "enable":
        off.unlink(missing_ok=True)
        return "本人账号已启用，未拨号"
    c.require(op in ("connect", "switch") and not off.exists(), "本人账号已停用")
    c.secure(f)
    if op == "switch":
        h.qualify(p, h.MIN_DOWN)
        return h.enqueue(p, key, "switch")
    c.require(idle(), "共享出口已占用。仅持续故障时可用 vpn switch --apply")
    return h.enqueue(p, key, "idle")


def read(conn):
    blob = b""
    while len(blob) < 2048:
        chunk = conn.recv(2048 - len(blob))
        if not chunk:
            break
        blob += chunk
    c.require(0 < len(blob) < 2048, "消息长度异常")
    return json.loads(blob)


def serve():
    c.root()
    with socket.socket(fileno=0) as conn:
        conn.settimeout(6)
        try:
            try:
                key = caller(conn)
            finally:
                # Consume one bounded frame even when denying the peer. An unread
                # request would reset the stream before the client sees the denial.
                req = read(conn)
            c.folder(c.STATE)
            if type(req) == dict and req == {"op": "session"} and h.busy():
                conn.sendall(
                    json.dumps([True, "正在验证换号或回退，请稍后查询"]).encode()
                )
                return
            with (c.STATE / "lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                result = operate(key, req)
            response = [True, result]
        except c.Error as exc:
            response = [False, str(exc)]
        except BlockingIOError:
            response = [False, "服务忙，稍后重试"]
        except Exception:
            response = [False, "请求失败，未输出敏感参数"]
        conn.sendall(json.dumps(response, ensure_ascii=False).encode())


def client(op, apply=False, full=False):
    c.require(
        op in ACTIONS - {"show"},
        "普通用户只能管理个人账号或本人会话，管理员命令请用 sudo",
    )
    if op == "list" and full:
        op = "show"
    if op not in ("list", "show", "session") and not apply:
        print("仅预览。使用 --apply 确认个人操作。")
        if op == "connect":
            print("仅在空闲时为全机拨号。验证成功后持续使用本人额度，重启后仍优先。")
        if op == "switch":
            print("持续故障至少 5 分钟后才能切到本人账号。整机共享额度，重启仍优先。")
            return client("session")
        if op == "disconnect":
            print("退出本人的共享拨号并尝试恢复原有账号，可能中断整机外网。")
        if op == "delete":
            print("仅移除本人的本机账号，不影响其他人。")
        return
    req = {"op": op}
    if op in ("add", "edit"):
        c.require(Path(SOCK).is_socket(), "个人服务尚未启用")
        req["raw"] = m.prompt().decode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(115)
        try:
            s.connect(SOCK)
        except OSError:
            raise c.Error("个人服务未启动，请联系管理员")
        c.require(
            struct.unpack(
                "3i", s.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
            )[1]
            == 0,
            "拒绝非系统服务",
        )
        s.sendall(json.dumps(req).encode())
        s.shutdown(socket.SHUT_WR)
        ok, msg = read(s)
        c.require(ok, msg)
        print(msg)
