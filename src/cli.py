#!/usr/bin/python3 -IB
# SPDX-License-Identifier: GPL-3.0-or-later
# 2026 Python adaptation of QSCTech/zjunet's command dispatcher.
# Original CLI by Zeno Zeng (2014) and Azuk 443 (2023).
import argparse
import fcntl
import os
import resource
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import core as c
import guard
import pathguard as pg
import accounts
import guide
import members
import handover as h
from ipaddress import IPv4Address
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
        ("account_off", "账号停用"),
        ("wired", "校内路径"),
        ("lns_path", "LNS 出口"),
        ("lns_guard", "LNS 路由保护"),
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


def parser():
    q = argparse.ArgumentParser(
        prog="zjunet-ng",
        description="Debian 有线校园网 · 默认预检，修改操作使用 sudo",
        epilog="vpn status|connect|disconnect|switch|reconnect|restore   user add|edit|list|delete   watch status|observe|safe|rescue|off|check   auto on|off   rollback credentials|migration|legacy|adopt",
    )
    q.add_argument(
        "verb",
        choices=[
            "status",
            "dns",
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
            "_path",
            "_undo",
            "_member",
            "_switch",
            "_recover",
        ],
    )
    q.add_argument("action", nargs="?")
    q.add_argument(
        "--apply", action="store_true", help="确认部署、清理、回滚或中断操作"
    )
    q.add_argument("--json", action="store_true")
    q.add_argument("--full", action="store_true")
    q.add_argument("--deb", type=Path)
    q.add_argument(
        "--keep-inactive",
        action="store_true",
        help="清理旧包时保留非活动的 root 私有 peer 原文件",
    )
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


def acquire(lock, verb):
    if verb in ("_undo", "_switch", "_recover"):
        return fcntl.flock(lock, fcntl.LOCK_EX)
    # A read-only admin check can be waiting on an HTTPS probe when the
    # timer fires. Retry only the scheduled job, never run two writers.
    retries = 30 if verb == "_tick" else 0
    for attempt in range(retries + 1):
        try:
            return fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            if attempt == retries:
                raise
            time.sleep(0.2)


def dispatch(a):
    v, w = a.verb, a.action
    if v == "_member":
        members.serve()
        return
    if a.full:
        c.require(
            v == "user" and w == "list" and os.geteuid() != 0,
            "--full 仅用于本人 user list",
        )
    if os.geteuid() != 0 and v in ("user", "vpn"):
        c.require(not a.lns or a.lns == "10.5.1.9", "个人操作不接受自定义 LNS")
        c.require(not a.campus_route and not a.deb, "个人操作不接受系统配置")
        if v == "user":
            c.require(
                w in ("list", "add", "edit", "delete", "disable", "enable"),
                "查看 zjunet-ng user --help",
            )
        else:
            c.require(
                w in ("connect", "disconnect", "status", "switch"),
                "个人会话请用 vpn status、connect、switch 或 disconnect",
            )
            if w == "status":
                w = "session"
        members.client(w, a.apply, a.full)
        return
    if v == "vpn" and w == "status":
        show(c.report())
        print(h.status(None))
        return
    if v == "dns":
        c.require(not a.apply, "dns 仅查询，不更改系统 DNS")
        if w:
            addr = str(IPv4Address(w))
            answer = c.get(
                "dig",
                "+short",
                "+time=3",
                "+tries=1",
                "@" + addr,
                "www.debian.org",
                "A",
            )
        else:
            answer = c.get("getent", "ahostsv4", "www.debian.org")
        c.require(answer, "未解析到结果。指定 DNS 需要安装 dnsutils。")
        print("DNS 解析成功，未修改系统设置")
        return
    if v == "version":
        print(c.VERSION)
        return
    if v in ("status", "doctor", "route") and not w:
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
    if v in ("_route", "_path"):
        p = c.managed()
        if pg.enabled():
            result = pg.reconcile(p, p["mode"] in ("safe", "rescue"))
            if result != "ready":
                c.note("LNS 等待有线恢复 " + result)
                return
        if v == "_path":
            return
        if p["kind"] in ["init", "migrate"]:
            m.fix(p)
        return
    c.folder(c.ROOT)
    c.folder(c.STATE)
    lock = (c.STATE / "lock").open("a")
    acquire(lock, v)
    if v == "_switch":
        h.worker()
        return
    if v == "_recover":
        h.recover()
        return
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
    if h.busy():
        if v == "_tick":
            h.repair_job()
            return
        raise c.Error("换号事务尚未结束")
    if h.choice():
        if v == "vpn" and w == "restore":
            c.require(a.apply, "切回原有拨号账号将影响整机联网，确认加 --apply")
            print(h.enqueue(c.managed(), None, "release"))
            return
        c.require(
            v in ("_tick", "verify")
            or (v == "watch" and w in (None, "status", "check"))
            or (v == "user" and w == "list"),
            "个人账号正在提供整机出口。如需改动基础配置，先执行 sudo zjunet-ng vpn restore --apply",
        )
    elif v == "vpn" and w == "restore":
        print("当前已使用原有拨号账号")
        return
    if members.LEASE.exists() and members.guest_state():
        if v == "_tick":
            return
        c.require(
            (v == "user" and w == "list") or (v == "watch" and w in ("status", None)),
            "个人会话正在使用共享出口，请由本人先断开",
        )
    if (
        accounts.marker().exists()
        and v not in ("user", "_tick", "logs")
        and not (v == "watch" and w in (None, "off", "status", "check"))
    ):
        raise c.Error(
            "账号已停用或删除，请用 user list 查看，使用 user enable 或 user add 恢复"
        )
    if v == "rollback":
        c.require(a.apply, "请指定回滚类型并加 --apply")
        if w == "legacy":
            legacy.restore()
        elif w == "credentials":
            c.require(
                not m.PENDING.exists() or c.secure(m.PENDING) == b"edit",
                "正在处理其他迁移事务",
            )
            m.restore_previous()
            if m.PENDING.exists():
                m.disarm()
        elif w == "migration":
            c.require(not pg.enabled(), "先执行 route unprotect --apply")
            original, _ = m.rollback_plan()
            p = c.managed()
            c.require(
                p["kind"] in ("init", "migrate")
                and all(
                    p.get(k) == original.get(k)
                    for k in ("kind", "lns", "config_hash", "lan", "credential")
                ),
                "迁移快照与当前配置不一致",
            )
            if p.get("backend") == "networkd":
                import networkd

                networkd.check_file(p)
            # Revert already holds the exclusive lock. Disable monitoring
            # only once the rollback has removed the managed profile.
            m.revert()
            c.run("systemctl", "disable", "--now", c.TIMER)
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
    if v in ("init", "migrate") or (
        v == "user" and w == "add" and not m.PROFILE.exists()
    ):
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
        accounts.handle(p, w, a.apply)
    elif v == "route" and w in ("protect", "unprotect"):
        m.match(p)
        pg.configure(p, w == "protect", a.apply)
    elif v == "route" and w == "repair":
        result = guard.inspect(p)
        if result != "missing-route":
            print("无需修复或不满足条件", result)
            return
        if not a.apply:
            print("缺少 PPP 默认路由，加 --apply 补回")
            return
        m.match(p)
        if guard.inspect(p) == "missing-route":
            m.fix(p)
        c.require(c.via("1.1.1.1") == p["ppp"], "路由未恢复")
        print("默认出口已恢复")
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
        legacy.cleanup(p, a.deb, a.apply, a.keep_inactive)


def main():
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    args = guide.resolve(sys.argv[1:], sys.stdin.isatty())
    if args is None:
        return
    a = parser().parse_args(args)
    c.require(
        not a.keep_inactive or a.verb == "cleanup", "--keep-inactive 仅用于 cleanup"
    )
    if a.verb not in ("user", "vpn", "watch", "auto", "rollback", "dns"):
        c.require(
            not a.action
            or (a.verb == "route" and a.action in ("repair", "protect", "unprotect")),
            "多余参数，请使用分组 --help",
        )
    dispatch(a)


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
