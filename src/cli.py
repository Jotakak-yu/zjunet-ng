#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
# 2026 Python adaptation of QSCTech/zjunet's command dispatcher.
# Original CLI by Zeno Zeng (2014) and Azuk 443 (2023).
import argparse
import fcntl
import os
import resource
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core as c
import guard
import legacy
import manager as m


def show(d):
    print("ZJUNET NG   /   " + c.VERSION + "    ·    Debian L2TP")
    for k, t in [
        ("service", "原生服务"),
        ("boot", "启动设置"),
        ("ipv4", "PPP 地址"),
        ("default", "默认出口"),
        ("mark1", "标记 1"),
        ("ssh", "管理路径"),
        ("credential_path", "凭据路径"),
        ("override", "凭据指令"),
        ("legacy", "旧包在机"),
        ("timer", "巡检定时"),
        ("managed", "已接管"),
        ("mode", "巡检策略"),
        ("paused", "手动暂停"),
        ("wired", "校内路径"),
        ("routes", "校内路由"),
        ("unsaved", "未持久化"),
        ("https", "HTTPS 响应"),
    ]:
        if k in d:
            v = d[k]
            if isinstance(v, bool):
                v = "是" if v else "否"
            elif isinstance(v, (list, tuple)):
                v = ", ".join(map(str, v)) or "—"
            print("  " + t + "  " + str(v))


def menu():
    items = [
        ("查看状态", "status"),
        ("连通性诊断", "doctor"),
        ("路由检查", "route"),
        ("校验接管条件", "adopt"),
        ("查看巡检", "watch status"),
        ("检查旧版迁移", "migrate"),
        ("加密账号信息", "user list"),
        ("最近管理日志", "logs"),
        ("检查备份", "backup"),
        ("连接", "vpn connect"),
        ("重拨", "vpn reconnect"),
        ("暂停", "vpn disconnect"),
        ("修改账号", "user edit"),
    ]
    print("ZJUNET NG   ·   有线校园网\n")
    for i, (name, cmd) in enumerate(items, 1):
        print(f"{i:>2}   {name}   {cmd}")
    ans = input("\n输入序号，回车退出  ")
    if not ans:
        sys.exit()
    c.require(ans.isdecimal() and 1 <= int(ans) <= len(items), "无效序号")
    cmd = items[int(ans) - 1][1].split()
    if cmd[0] in ["vpn", "user"] and cmd[-1] not in ["list", "connect"]:
        if input("此操作可能中断外网。输入 YES 确认  ") != "YES":
            sys.exit()
        cmd += ["--apply"]
    return cmd


def parser():
    q = argparse.ArgumentParser(
        prog="zjunet-ng",
        description="Debian 有线校园网 · 默认预检，修改操作使用 sudo",
        epilog="vpn connect|disconnect|reconnect   user add|edit|list|delete   watch status|observe|safe|rescue|off|check   auto on|off   rollback credentials|migration|legacy|adopt",
    )
    q.add_argument(
        "verb",
        choices=[
            "status",
            "doctor",
            "route",
            "adopt",
            "init",
            "migrate",
            "verify",
            "vpn",
            "user",
            "watch",
            "auto",
            "logs",
            "backup",
            "rollback",
            "cleanup",
            "version",
            "_tick",
            "_route",
            "_undo",
        ],
    )
    q.add_argument("action", nargs="?")
    q.add_argument(
        "--apply", action="store_true", help="确认部署、清理、回滚或中断操作"
    )
    q.add_argument("--json", action="store_true")
    q.add_argument("--deb", type=Path)
    q.add_argument("--lns", default="10.5.1.9")
    q.add_argument("--campus-route", action="append", default=[])
    return q


def control(p, what, apply):
    c.require(
        what in ("connect", "disconnect", "reconnect"),
        "请指定 connect、disconnect 或 reconnect",
    )
    pause = c.ROOT / "paused"
    if what == "disconnect":
        c.require(apply, "这会中断外网，请在维护窗口加 --apply")
        pause.touch()
        c.run("systemctl", "stop", c.UNIT, timeout=40)
        c.note("已手动停止，巡检不再重拨")
        return
    m.match(p)
    if what == "connect" and c.healthy(p):
        pause.unlink(missing_ok=True)
        print("已经在线")
        return
    if what == "reconnect":
        c.require(apply, "这会中断外网，请在维护窗口加 --apply")
        m.cycle()
    else:
        c.run("systemctl", "start", c.UNIT)
    pause.unlink(missing_ok=True)
    m.wait(p)
    c.note("PPP 和凭据已验证")


def watch(p, what):
    if what in (None, "status"):
        print(
            p["mode"],
            c.get("systemctl", "is-active", c.TIMER) or "off",
            c.readj(c.STATE / "health.json"),
        )
        return
    if what == "check":
        guard.tick(p)
        return
    c.require(what in ("safe", "observe", "off", "rescue"), "未知巡检模式")
    if what == "off":
        c.run("systemctl", "disable", "--now", c.TIMER)
    else:
        m.verify(p)
        c.run("systemctl", "daemon-reload")
    p["mode"] = what
    c.dump(m.PROFILE, p)
    (c.STATE / "health.json").unlink(missing_ok=True)
    if what != "off":
        c.run("systemctl", "enable", "--now", c.TIMER)
    c.note("watch " + what)


def dispatch(a):
    v, w = a.verb, a.action
    if v == "version":
        print(c.VERSION)
        return
    if v in ("status", "doctor", "route"):
        import json

        info = c.report(test=v == "doctor")
        if v == "route":
            info.update(default_routes=c.routes("show", "default"))
        if a.json or v == "route":
            print(json.dumps(info, ensure_ascii=False, indent=2))
        else:
            show(info)
        if v == "doctor" and not c.ok(info["https"]):
            raise c.Error("未验证外网，未触发重拨")
        return
    c.root()
    if v == "_route":
        p = c.managed()
        if p["kind"] in ["init", "migrate"]:
            m.fix(p)
        return
    c.folder(c.ROOT)
    c.folder(c.STATE)
    lock = (c.STATE / "lock").open("a")
    fcntl.flock(lock, fcntl.LOCK_EX if v == "_undo" else fcntl.LOCK_EX | fcntl.LOCK_NB)
    if v == "_undo":
        if m.PENDING.exists():
            if c.secure(m.PENDING) == b"edit":
                m.restore_previous()
                m.disarm()
            else:
                m.revert()
        return
    if v == "logs":
        f = c.STATE / "events"
        print(
            "\n".join(c.secure(f).decode().splitlines()[-25:])
            if f.exists()
            else "无记录"
        )
        return
    if v == "rollback":
        c.require(a.apply, "请指定回滚类型并加 --apply")
        if w == "legacy":
            legacy.restore()
        elif w == "credentials":
            m.restore_previous()
        elif w == "migration":
            c.run("systemctl", "disable", "--now", c.TIMER, strict=False)
            m.revert()
        elif w == "adopt":
            p = c.managed()
            c.require(p["kind"] == "adopt", "不是外部接管配置")
            watch(p, "off")
            m.PROFILE.unlink()
            c.note("已解除接管，未改变 PPP")
        else:
            raise c.Error("指定 credentials、migration、legacy 或 adopt")
        return
    c.require(not m.PENDING.exists(), "等待事务完成或恢复")
    if v == "adopt":
        m.adopt(a.apply)
        return
    if v in ("init", "migrate") or (v == "user" and w == "add"):
        m.deploy(
            "migrate" if v == "migrate" else "init", a.lns, a.campus_route, a.apply
        )
        return
    p = c.managed()
    if v == "_tick":
        if p["mode"] in ("observe", "safe", "rescue"):
            guard.tick(p, True)
    elif v == "verify":
        m.verify(p)
        print("PASS · 实际凭据、PPP、路由和 HTTPS")
    elif v == "vpn":
        control(p, w, a.apply)
    elif v == "user":
        if w == "list":
            print("单账号 · 已加密" if m.match(p) else "未配置")
        elif w == "edit" and a.apply:
            m.edit(p)
        elif w == "delete" and a.apply:
            c.require(
                p["kind"] == "init" and not c.pids("pppd") and not c.pids("xl2tpd"),
                "仅限 NG 新建且已停止的配置，外部账号请先解除接管",
            )
            m.revert()
            for f in [m.ENC, c.ROOT / "previous.cred"]:
                f.unlink(missing_ok=True)
            c.note("已移除新建账号的密文")
        else:
            raise c.Error("请指定 list 或 edit/delete --apply")
    elif v == "auto":
        c.require(w in ("on", "off"), "请指定 on/off")
        c.run("systemctl", "enable" if w == "on" else "disable", c.UNIT)
        c.note("开机启动 " + w)
    elif v == "watch":
        c.require(
            w != "rescue" or a.apply, "此模式可能重拨已建立的连接，确认请加 --apply"
        )
        watch(p, w)
    elif v == "backup":
        m.backup(p)
    elif v == "cleanup":
        legacy.cleanup(p, a.deb, a.apply)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    args = sys.argv[1:] or (menu() if sys.stdin.isatty() else ["status"])
    args[0] = {
        "u": "user",
        "v": "vpn",
        "r": "route",
        "-v": "version",
        "--version": "version",
        "usage": "--help",
    }.get(args[0], args[0])
    if args[0] == "vpn" and len(args) > 1:
        args[1] = {"-c": "connect", "-d": "disconnect"}.get(args[1], args[1])
    dispatch(parser().parse_args(args))


if __name__ == "__main__":
    try:
        main()
    except c.Error as e:
        sys.exit("停止 · " + str(e))
    except BlockingIOError:
        sys.exit("已有操作进行中")
    except (KeyboardInterrupt, EOFError):
        sys.exit("已取消")
    except Exception as e:
        sys.exit("操作失败 · " + type(e).__name__ + "，未输出敏感参数")
