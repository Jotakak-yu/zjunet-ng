# SPDX-License-Identifier: GPL-3.0-or-later
"""Opt-in networkd LNS pin. Changes are additive, no link reconfiguration."""

import re
from pathlib import Path
from ipaddress import IPv4Address, IPv4Network
import core as c
import networkd as n

UNIT = "zjunet-ng-path.service"


def marker():
    return c.ROOT / "path.json"


def enabled():
    return marker().exists()


def drop(p):
    return Path(p["network_file"] + ".d") / n.CARRIER_NAME


def pin(p, block):
    target = p["lns"] + "/32"
    return (
        ("unreachable", target) if block else (target, "via", p["gw"], "dev", p["lan"])
    ) + ("proto", "static", "metric", "32760" if block else "10")


def identify(p, rows):
    found = set()
    for row in rows:
        kind = row.get("type", "unicast")
        block = kind == "unreachable"
        c.require(
            row.get("protocol") == "static"
            and block not in found
            and (
                row.get("metric") == 32760
                if block
                else kind == "unicast"
                and row.get("metric") == 10
                and row.get("dev") == p["lan"]
                and row.get("gateway") == p["gw"]
            ),
            "LNS 已有冲突的主机路由，保留现场",
        )
        found.add(block)
    return found


def pins(p):
    return identify(p, c.routes("show", "exact", p["lns"] + "/32"))


def config(p):
    c.require(
        p.get("backend") == "networkd" and p.get("kind") == "migrate",
        "仅支持已迁移的静态 networkd 主机",
    )
    cfg = n.check_file(p)
    c.require(
        all(cfg[k] == p[k] for k in cfg)
        and any(IPv4Address(p["lns"]) in IPv4Network(x) for x in cfg["nets"])
        and p["lns"] + "/32" not in cfg["nets"],
        "有线配置或 LNS 网段不一致",
    )
    return {
        k: p[k] for k in ("network_hash", "network_file", "lan", "gw", "lns", "cidr")
    }


def check(p):
    state = c.readj(marker())
    c.require(state.get("identity") == config(p), "防回送配置已变化")
    if state.get("carrier"):
        c.require(c.secure(drop(p), False) == n.CARRIER, "载波设置不一致")
    return state


def plan(p, rows):
    missing = set(p["nets"])
    default = False
    for r in rows:
        d = r.get("dst")
        if d == "default" and r.get("dev") == p["ppp"]:
            c.require(not r.get("gateway") and not r.get("metric"), "PPP 默认路由异常")
            continue
        if d != "default" and d not in p["nets"]:
            continue
        c.require(
            r.get("dev") == p["lan"]
            and r.get("gateway") == p["gw"]
            and r.get("type", "unicast") == "unicast",
            "检测到其他有线出口或校内路由冲突",
        )
        if d == "default":
            c.require(
                r.get("metric") == p["metric"] and not default, "备用路由优先级冲突"
            )
            default = True
        missing.discard(d)
    return sorted(missing), not default


def add(*args):
    c.run("ip", "-4", "route", "add", *args)


def stale_default(p, rows):
    """Recognize only the exact pre-migration networkd Gateway= route."""
    defaults = [
        r for r in rows if r.get("dst") == "default" and r.get("dev") != p["ppp"]
    ]
    low = [r for r in defaults if r.get("metric", 0) == 0]
    if not low or p.get("had_fallback") is not False or p.get("metric") != 600:
        return None
    old = low[0]
    if (
        len(low) != 1
        or old.get("dev") != p["lan"]
        or old.get("gateway") != p["gw"]
        or old.get("protocol") != "static"
        or old.get("flags")
        or set(old) - {"dst", "dev", "gateway", "protocol", "flags", "metric"}
    ):
        return None
    # Both the original file and the current managed plan must be intact.
    snapshot = c.ROOT / "network.before"
    if not snapshot.exists():
        return None
    data = c.secure(snapshot)
    if c.digest(data) != p.get("old_network_hash"):
        return None
    cfg = n.static(data)
    if (
        cfg["metric"] != 0
        or cfg["nets"]
        or any(cfg[k] != p[k] for k in ("gw", "lan", "cidr"))
    ):
        return None
    if c.digest(n.propose(data, p["nets"])) != p["network_hash"]:
        return None
    return old


def restore_metric(p, old):
    # Keep the wired SSH return path available throughout. Never replace
    # the default route wholesale or delete a route on a different device.
    rows = c.routes("show")
    original = stale_default(p, rows)
    c.require(original == old, "恢复过程中备用路由变化")
    c.require(
        plan(p, [r for r in rows if r is not original]) == ([], False)
        and c.via(p["gw"]) == p["lan"]
        and c.via(p["lns"]) == p["lan"]
        and n.wired(p)
        and c.get("cat", "/sys/class/net/" + p["lan"] + "/carrier") == "1",
        "备用路由或有线状态未确认，保留原路由",
    )
    c.run(
        "ip",
        "-4",
        "route",
        "del",
        "default",
        "via",
        p["gw"],
        "dev",
        p["lan"],
        "proto",
        "static",
        "metric",
        "0",
    )
    c.note("检测到旧版网关配置，已恢复有线备用路由的优先级")


def reconcile(p, repair=True):
    check(p)
    have = pins(p)
    up = c.get("cat", "/sys/class/net/" + p["lan"] + "/carrier") == "1"
    ready = up and n.wired(p) and c.via(p["gw"]) == p["lan"]
    # A /32 via LAN outranks the unreachable sentinel. Never install the
    # sentinel first on a healthy live uplink.
    if not ready:
        if True not in have and (not up or c.via(p["lns"]) == p["ppp"]):
            add(*pin(p, True))
        return "carrier-down" if not up else "address-or-gateway"
    rows = c.routes("show")
    old = stale_default(p, rows) if repair else None
    missing, default = plan(p, [r for r in rows if r is not old])
    if False not in have:
        add(*pin(p, False))
        c.note("LNS 有线主机路由已补回")
    if True not in have:
        add(*pin(p, True))
        c.note("LNS 防回送路由已补回")
    c.require(c.via(p["lns"]) == p["lan"] and pins(p) == {True, False}, "LNS 选路异常")
    if missing or default:
        if not repair:
            return "missing-lan-routes"
        for net in missing:
            add(net, "via", p["gw"], "dev", p["lan"], "proto", "static")
        if default:
            add(
                "default",
                "via",
                p["gw"],
                "dev",
                p["lan"],
                "proto",
                "static",
                "metric",
                str(p["metric"]),
            )
        c.note(f"补回校内路由 {len(missing)} 条，备用默认路由 {int(default)} 条")
    if old is not None:
        restore_metric(p, old)
    return "ready" if c.wired(p) else "lan-incomplete"


def protected(p):
    if not enabled():
        return True
    check(p)
    return pins(p) == {False, True} and c.via(p["lns"]) == p["lan"]


def disable(p):
    st = check(p)
    have = pins(p)
    c.require(c.wired(p), "有线路由不完整，拒绝撤销保护")
    c.run("systemctl", "disable", UNIT)
    for block in [True, False]:
        if block in have:
            c.run("ip", "-4", "route", "del", *pin(p, block))
    if st["carrier"]:
        path = drop(p)
        path.unlink()
        if st.get("created_dir") and not any(path.parent.iterdir()):
            path.parent.rmdir()
    marker().unlink()
    c.note("已撤销 LNS 保护，未重载网络服务")


def configure(p, on, apply):
    identity = config(p)
    if not on:
        check(p)
        if apply:
            disable(p)
        else:
            print("将撤销专用路由、启动任务和本工具创建的载波设置")
        return
    if enabled():
        check(p)
        if apply:
            c.require(reconcile(p) == "ready", "请检查有线网络")
            c.run("systemctl", "enable", UNIT)
        print("已登记防回送保护")
        return
    c.require(
        c.wired(p) and not c.routes("show", "exact", p["lns"] + "/32"),
        "有线路由不完整或已有 LNS 主机路由",
    )
    plan(p, c.routes("show"))
    f = drop(p)
    carrier = not re.search(
        rb"(?m)^\s*IgnoreCarrierLoss\s*=", n.file_data(Path(p["network_file"]))
    )
    c.require(
        not f.exists() and not f.is_symlink() and not f.parent.is_symlink(),
        "已有载波设置文件",
    )
    print(
        "仅新增 LNS 有线 /32 和不可达后备路由。保留现有默认出口。载波设置将在 networkd 下次加载时生效。"
    )
    if not apply:
        return
    created = not f.parent.exists()
    if carrier:
        if created:
            f.parent.mkdir(mode=0o755)
            f.parent.chmod(0o755)
        n.safe_dir(f.parent)
        c.save(f, n.CARRIER, 0o644)
    try:
        c.dump(marker(), dict(identity=identity, carrier=carrier, created_dir=created))
        c.require(reconcile(p, False) == "ready", "启用保护失败")
        c.run("systemctl", "enable", UNIT)
    except BaseException:
        if enabled():
            disable(p)
        elif carrier:
            f.unlink()
        raise
    c.note("已启用 LNS 防回送保护")


def recent():
    return c.get(
        "journalctl",
        "-q",
        "-b",
        "-k",
        "--no-pager",
        "--since=-150s",
        "-n",
        "1",
        "-o",
        "short-monotonic",
        "-g",
        "^ppp0: recursion detected",
    )
