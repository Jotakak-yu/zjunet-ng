# SPDX-License-Identifier: GPL-3.0-or-later
"""Single-LAC lifecycle. No PPP or credential changes during adopt."""

import getpass
import re
import time
import warnings
from ipaddress import IPv4Network
from pathlib import Path

import core as c

OVERRIDE = c.DROP / "50-zjunet-ng.conf"
HOOK = c.HOOKS / "90-zjunet-ng"
ENC = c.ROOT / "ppp.cred"
PROFILE = c.ROOT / "profile.json"
PENDING = c.ROOT / "transaction"
UNDO = "zjunet-ng-undo"


def parse(cfg):
    headers = re.findall(rb"(?m)^\s*\[([^\]\n]+)\]", cfg)
    c.require(
        len(headers) == 1 and headers[0].startswith(b"lac zju-l2tp-"),
        "仅支持单个 zjunet LAC",
    )

    def value(key):
        matches = re.findall(rb"(?m)^[ \t]*" + key + rb"[ \t]*=[ \t]*([^;\n#]+)", cfg)
        c.require(len(matches) == 1, "缺少或重复配置项")
        return matches[0].strip().decode()

    return value(b"lns"), value(b"pppoptfile")


def crypt(op, raw, name="ppp"):
    return c.run(
        "systemd-creds",
        op,
        "--name=" + name,
        *(["--with-key=host"] if op == "encrypt" else []),
        "-",
        "-",
        data=raw,
    )


def sealed(raw, name="ppp"):
    enc = crypt("encrypt", raw, name)
    c.require(crypt("decrypt", enc, name) == raw, "密文校验失败")
    return enc


def options(user, pw, *, existing=False):
    # One unquoted PPP word. Preserve an existing active token byte-for-byte.
    # Do not introduce a comment delimiter when accepting a new password.
    c.require(
        re.fullmatch(rb"[a-zA-Z0-9_.@-]{1,100}", user),
        "账号格式不支持",
    )
    c.require(
        re.fullmatch(rb"[!-~]{1,128}", pw)
        and not any(b in pw for b in b"'\"\\")
        and not pw.startswith(b"#")
        and (existing or b"#" not in pw),
        "密码需要单个可见 ASCII 字段，请避开空白、引号、反斜杠和注释符",
    )
    return (
        b"noauth\nlinkname zju-l2tp-campus\nname "
        + user
        + b"\npassword "
        + pw
        + b"\nmtu 1428\nrefuse-pap\nhide-password\nlcp-echo-interval 30\nlcp-echo-failure 4\n"
    )


def prompt():
    warnings.simplefilter("error", getpass.GetPassWarning)
    user = getpass.getpass("网络账号（隐藏） ")
    pw = getpass.getpass("网络密码（隐藏） ")
    c.require(pw == getpass.getpass("再次输入密码 "), "密码不一致")
    return options(user.encode(), pw.encode())


def oldpeer(cfg):
    _, s = parse(cfg)
    path = Path(s)
    c.require(
        path.parent == c.PEERS and re.fullmatch("zju-l2tp-[a-zA-Z0-9_.@-]+", path.name),
        "未知 peer，拒绝操作",
    )
    return path


def convert(cfg, raw):
    path = oldpeer(cfg)
    lines = raw.splitlines()
    c.require(
        [x.split(b" ", 1)[0] for x in lines]
        == [b"noauth", b"linkname", b"logfile", b"name", b"password", b"mtu"]
        and lines[1] == b"linkname " + path.name.encode()
        and lines[-1] == b"mtu 1428",
        "旧版配置含自定义项，请人工合并",
    )
    c.require(
        lines[3] == b"name " + path.name.removeprefix("zju-l2tp-").encode()
        and lines[4].startswith(b"password "),
        "账号与活动 peer 不一致或密码字段异常",
    )
    return options(lines[3][5:], lines[4][9:], existing=True)


def source():
    cfg = c.secure(c.CONF, False)
    lns, path = parse(cfg)
    c.require(
        path == c.RUNTIME
        and re.search(rb"(?m)^redial\s*=\s*yes\s*$", cfg)
        and re.search(rb"(?m)^autodial\s*=\s*yes\s*$", cfg),
        "请先完成原生加密和重拨配置",
    )
    refs = []
    for f in c.DROP.glob("*.conf"):
        if f.name == "98-zjunet-ng-selected.conf":
            continue
        raw = c.secure(f, False)
        refs.extend(
            re.findall(
                rb"(?m)^LoadCredentialEncrypted=ppp:(/etc/[-a-zA-Z0-9_./]+)$", raw
            )
        )
    c.require(len(refs) == 1 and b".." not in refs[0], "未找到唯一的 systemd 密文引用")
    return lns, Path(refs[0].decode()), c.digest(cfg)


def match(p):
    lns, f, sha = source()
    c.require(
        (lns, str(f), sha) == (p["lns"], p["credential"], p["config_hash"]),
        "配置已被外部修改，请重新核查",
    )
    c.secure(f)
    return f


def verify(p, expected=None):
    import handover as h

    f = match(p)
    selected = h.choice()
    if expected is not None:
        f = expected
    elif selected:
        f = h.keyfile(selected)
    c.require(c.healthy(p), "未通过 PPP、物理路径或 HTTPS 验证")
    pid = c.pids("pppd")[0]
    runtime = Path("/proc", str(pid), "root") / c.RUNTIME.lstrip("/")
    c.require(
        c.secure(runtime) == crypt("decrypt", c.secure(f)), "运行凭据与密文不一致"
    )


def adopt(apply):
    lns, f, sha = source()
    p = c.capture(lns)
    p.update(credential=str(f), config_hash=sha, mode="observe", kind="adopt")
    before = c.snapshot()
    verify(p)
    c.require(not c.missing(p), "仍有校内路由未持久化")
    c.require(before == c.snapshot(), "网络发生变化，请稍后再试")
    if apply:
        if PROFILE.exists():
            prior = c.managed()
            c.require(prior["config_hash"] == sha, "已有不同的接管配置")
            verify(prior)
        else:
            c.dump(PROFILE, p)
        c.note("adopt verified · 原服务、PPP 进程和路由未变")
    else:
        print("检查通过。加 --apply 登记当前配置，不重启服务。")


def write_cred(f, raw):
    enc = sealed(raw)
    c.save(f, enc)
    c.run(
        "systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        "--unit=zjunet-ng-compare",
        "-p",
        "LoadCredentialEncrypted=ppp:" + str(f),
        "/usr/bin/cmp",
        "-s",
        "/run/credentials/zjunet-ng-compare.service/ppp",
        "-",
        data=raw,
    )


def cycle():
    c.run("systemctl", "stop", c.UNIT, timeout=35)
    for _ in range(35):
        if (
            not c.pids("pppd")
            and not c.pids("xl2tpd")
            and not Path("/sys/class/net/ppp0").exists()
        ):
            time.sleep(2)
            c.run("systemctl", "start", c.UNIT, timeout=35)
            return
        time.sleep(1)
    c.run("systemctl", "start", c.UNIT, strict=False)
    raise c.Error("旧进程未完全退出")


def wait(p):
    end = time.monotonic() + 120
    while time.monotonic() < end:
        if c.healthy(p):
            verify(p)
            return
        time.sleep(3)
    raise c.Error("120 秒未恢复外网")


def backup(p):
    f = match(p)
    c.save(c.ROOT / "previous.cred", c.secure(f))
    c.save(c.ROOT / "previous.json", c.secure(PROFILE))
    c.save(c.ROOT / "previous.conf", c.secure(c.CONF, False))
    c.note("已保存本机密文、管理配置和 LAC 快照")


def arm(tag):
    c.require(not PENDING.exists(), "有未完成事务")
    c.run(
        "systemd-run",
        "--quiet",
        "--unit=" + UNDO,
        "--on-active=6min",
        "--timer-property=AccuracySec=1s",
        "/usr/bin/zjunet-ng",
        "_undo",
    )
    c.run("systemctl", "is-active", "--quiet", UNDO + ".timer")
    c.save(PENDING, tag.encode())


def disarm():
    PENDING.unlink(missing_ok=True)
    c.run("systemctl", "stop", UNDO + ".timer", strict=False)


def restore_previous():
    prior = c.readj(c.ROOT / "previous.json")
    c.require(prior, "无凭据备份")
    p = c.managed()
    c.require(
        all(
            p.get(k) == prior.get(k)
            for k in ("kind", "lns", "credential", "config_hash", "lan")
        ),
        "备份与当前管理配置不一致",
    )
    f = match(p)
    val = c.secure(c.ROOT / "previous.cred")
    crypt("decrypt", val)
    c.save(f, val)
    cycle()
    wait(p)


def edit(p):
    raw = prompt()
    verify(p)
    backup(p)
    arm("edit")
    try:
        write_cred(match(p), raw)
        cycle()
        wait(p)
    except BaseException:
        restore_previous()
        disarm()
        raise
    disarm()
    c.note("新凭据已实际拨号验证")


def override():
    return (
        "[Service]\nLoadCredentialEncrypted=ppp:"
        + str(ENC)
        + "\nLimitCORE=0\nUMask=0077\n"
    ).encode()


def lac(lns):
    return (
        "[lac zju-l2tp-campus]\nlns = "
        + lns
        + "\nautodial = yes\nredial = yes\nredial timeout = 30\nrequire chap = yes\nrequire authentication = no\nrequire pap = no\nppp debug = no\npppoptfile = "
        + c.RUNTIME
        + "\n"
    ).encode()


def hook():
    return b'#!/bin/sh\n[ "$LINKNAME" = zju-l2tp-campus ] && [ "$PPP_IFACE" = ppp0 ] || exit 0\nexec /usr/bin/zjunet-ng _route\n'


def fix(p):
    import pathguard as pg

    if (
        c.wired(p)
        and pg.protected(p)
        and c.ppp_addresses(p["ppp"])
        and len(c.routes("show", "default")) == 1
    ):
        c.run("ip", "-4", "route", "add", "default", "dev", p["ppp"])


def set_routes(p, add):
    if p.get("backend") == "networkd":
        import networkd

        return networkd.update(p, add)
    if not p["extra"]:
        return
    rows = ",".join(n + " " + p["gw"] for n in p["extra"])
    c.run(
        "nmcli",
        "con",
        "modify",
        "uuid",
        p["uuid"],
        ("+" if add else "-") + "ipv4.routes",
        rows,
    )


def plan(kind, lns, extra):
    cfg = c.secure(c.CONF, False) if c.CONF.exists() else b""
    c.require(not PROFILE.exists() and not PENDING.exists(), "已接管或存在未结束事务")
    if kind == "migrate":
        lns, _ = parse(cfg)
        raw = c.secure(oldpeer(cfg))
        new = convert(cfg, raw)
        c.require(
            len(c.pids("pppd")) == 1
            and len(c.pids("xl2tpd")) == 1
            and c.ppp_addresses("ppp0")
            and c.ok(c.probe("ppp0")),
            "原版 PPP 尚未联网",
        )
    else:
        c.require(
            not c.pids("pppd")
            and not c.pids("xl2tpd")
            and not re.search(rb"(?m)^\s*[^;#\s]", cfg),
            "初始化只支持无活动服务且无已配置 LAC 的主机",
        )
        raw = new = None
    p = c.capture(lns)
    networkd = p.get("backend") == "networkd"
    if networkd:
        c.require(
            kind == "migrate" and not extra, "networkd 仅支持从在线原版迁移当前网段"
        )
    p["nets"] = sorted(set(p["nets"]) | {str(IPv4Network(n)) for n in extra})
    c.require(
        p["nets"] and all(IPv4Network(n).prefixlen > 0 for n in p["nets"]),
        "需指定校内网段，禁止默认网段",
    )
    c.require(
        any(
            __import__("ipaddress").IPv4Address(lns) in IPv4Network(n)
            for n in p["nets"]
        ),
        "须显式包含 LNS 的有线网段",
    )
    p.update(
        kind=kind,
        mode="observe",
        credential=str(ENC),
        config_hash=c.digest(lac(p["lns"])),
        extra=[] if networkd else c.missing(p),
        original_enabled=c.get("systemctl", "is-enabled", c.UNIT) == "enabled",
        had_conf=c.CONF.exists(),
    )
    return p, cfg, raw, new


def deploy(kind, lns, extra, apply):
    p, cfg, raw, new = plan(kind, lns, extra)
    print(
        "有线网卡",
        p["lan"],
        "路由后端",
        p.get("backend", "NetworkManager"),
        "管理网段数",
        len(p["nets"]),
        "需保存网段",
        ",".join(
            p["nets"]
            if p.get("network_hash") != p.get("old_network_hash")
            else p["extra"]
        )
        or "无",
    )
    print("仅在维护窗口使用 --apply，切换需要重拨。")
    if not apply:
        return
    c.require(
        not any(
            x.exists() or x.is_symlink()
            for x in [ENC, HOOK, OVERRIDE, c.ROOT / "restore.json"]
        )
        and not c.service("DropInPaths"),
        "发现现有管理配置或备份，停止",
    )
    c.require(not Path("/etc/ppp/ip-up.local").exists(), "已有自定义 PPP 上线逻辑")
    if new is None:
        new = prompt()
    c.save(c.ROOT / "prior.conf", sealed(b"1" + cfg, "lac"))
    if raw:
        c.save(c.ROOT / "prior.cred", sealed(raw, "peer"))
    c.dump(c.ROOT / "restore.json", p)
    arm("deploy")
    try:
        write_cred(ENC, new)
        set_routes(p, True)
        c.require(not c.missing(p), "校内路由保存失败")
        for net in p["extra"]:
            if not c.get("ip", "-4", "route", "show", "exact", net):
                c.run(
                    "ip",
                    "-4",
                    "route",
                    "add",
                    net,
                    "via",
                    p["gw"],
                    "dev",
                    p["lan"],
                    "proto",
                    "static",
                    "metric",
                    str(p["metric"]),
                )
                with (c.ROOT / "added").open("a") as f:
                    print(net, file=f)
        c.require(c.wired(p), "现有网络不满足有线出口条件")
        c.DROP.mkdir(exist_ok=True, mode=0o755)
        c.save(OVERRIDE, override(), 0o644)
        c.save(HOOK, hook(), 0o755)
        c.save(c.CONF, lac(p["lns"]))
        c.dump(PROFILE, p)
        c.run("systemctl", "daemon-reload")
        c.run("systemctl", "enable", c.UNIT)
        (c.ROOT / "switching").touch()
        cycle()
        for _ in range(45):
            if c.ppp_addresses(p["ppp"]):
                fix(p)
                break
            time.sleep(1)
        wait(p)
        if raw:
            old = oldpeer(cfg)
            c.require(
                c.secure(old) == raw
                and crypt("decrypt", c.secure(c.ROOT / "prior.cred"), "peer") == raw,
                "原始文件变化",
            )
            old.unlink()
        disarm()
    except BaseException:
        revert()
        raise
    c.note("原生接入验证成功，旧软件包清理需单独确认")


def rollback_plan():
    p = c.readj(c.ROOT / "restore.json")
    c.require(p, "无原始迁移快照")
    cfg = crypt("decrypt", c.secure(c.ROOT / "prior.conf"), "lac")[1:]
    if c.CONF.exists():
        c.require(
            c.secure(c.CONF, False) in (cfg, lac(p["lns"])), "LAC 变化，请人工合并"
        )
    if p["kind"] == "migrate":
        old = oldpeer(cfg)
        raw = crypt("decrypt", c.secure(c.ROOT / "prior.cred"), "peer")
        if old.exists():
            c.require(c.secure(old) == raw, "已有其他凭据")
    for f, expected in [(HOOK, hook()), (OVERRIDE, override())]:
        if f.exists():
            c.require(c.secure(f, False) == expected, "配置被外部修改")
    return p, cfg


def revert():
    p, cfg = rollback_plan()
    if p["kind"] == "migrate":
        old = oldpeer(cfg)
        if not old.exists():
            c.save(old, crypt("decrypt", c.secure(c.ROOT / "prior.cred"), "peer"))
    for f, expected in [(HOOK, hook()), (OVERRIDE, override())]:
        if f.exists():
            c.require(c.secure(f, False) == expected, "配置被外部修改")
            f.unlink()
    if p["had_conf"]:
        c.save(c.CONF, cfg)
    else:
        c.CONF.unlink(missing_ok=True)
    c.run("systemctl", "daemon-reload")
    if (c.ROOT / "switching").exists():
        if p["kind"] == "migrate":
            cycle()
            for _ in range(55):
                if c.ppp_addresses(p["ppp"]):
                    fix(p)
                    if c.ok(c.probe(p["ppp"])):
                        break
                time.sleep(2)
            else:
                raise c.Error("旧配置已还原，需核对外网")
        else:
            c.run("systemctl", "stop", c.UNIT)
    if not p["original_enabled"]:
        c.run("systemctl", "disable", c.UNIT)
    added = c.ROOT / "added"
    if added.exists():
        for net in c.secure(added).decode().splitlines():
            c.run(
                "ip",
                "-4",
                "route",
                "del",
                net,
                "via",
                p["gw"],
                "dev",
                p["lan"],
                "proto",
                "static",
                "metric",
                str(p["metric"]),
                strict=False,
            )
    if p.get("backend") != "networkd":
        p["extra"] = [n for n in p["extra"] if (n, p["gw"]) in c.saved_routes(p)]
    set_routes(p, False)
    PROFILE.unlink(missing_ok=True)
    disarm()
    c.note("已恢复原网络配置，保留受限备份和加密材料")
