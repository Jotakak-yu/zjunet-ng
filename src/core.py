# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux observations. No raw command output is included in error messages."""

import hashlib
import json
import os
import re
import stat
import subprocess as sp
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from ipaddress import IPv4Address, IPv4Network
from pathlib import Path

ROOT = Path("/etc/zjunet-ng")
STATE = Path("/var/lib/zjunet-ng")
CONF = Path("/etc/xl2tpd/xl2tpd.conf")
DROP = Path("/etc/systemd/system/xl2tpd.service.d")
PEERS = Path("/etc/ppp/peers")
HOOKS = Path("/etc/ppp/ip-up.d")
RUNTIME = "/run/credentials/xl2tpd.service/ppp"
UNIT = "xl2tpd.service"
TIMER = "zjunet-ng.timer"
VERSION = "0.3.4"


class Error(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Error(reason)


def run(*args, data=None, timeout=18, strict=True):
    try:
        proc = sp.run(
            args,
            input=data,
            stdout=sp.PIPE,
            stderr=sp.DEVNULL,
            timeout=timeout,
            env={
                "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
                "LC_ALL": "C",
                "HOME": "/nonexistent",
                "SYSTEMD_PAGER": "cat",
            },
        )
        if proc.returncode == 0:
            return proc.stdout
    except (OSError, sp.TimeoutExpired):
        pass
    if strict:
        raise Error(str(args[0]) + " 执行失败或超时")
    return b""


def get(*args):
    return run(*args, strict=False).decode(errors="replace").strip()


def routes(*a):
    return json.loads(run("ip", "-j", "-4", "route", *a))


def via(addr, *more):
    r = get("ip", "-j", "-4", "route", "get", addr, *more)
    return json.loads(r)[0].get("dev") if r else None


def pids(name):
    return tuple(int(x) for x in get("pgrep", "-x", name).split())


def cmdfile(pid):
    try:
        return RUNTIME.encode() in Path(
            "/proc", str(pid), "cmdline"
        ).read_bytes().split(b"\0")
    except OSError:
        return False


def secure(f, private=True):
    st = f.lstat()
    require(
        stat.S_ISREG(st.st_mode)
        and st.st_uid == 0
        and st.st_nlink == 1
        and not st.st_mode & (0o077 if private else 0o022),
        "文件属主或权限异常",
    )
    return f.read_bytes()


def folder(p):
    if not p.exists():
        p.mkdir(mode=0o700)
    st = p.lstat()
    require(
        stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o077,
        "管理目录权限异常",
    )


def save(f, data, mode=0o600):
    with tempfile.NamedTemporaryFile(dir=f.parent, prefix=".ng-", delete=False) as t:
        t.write(data)
        t.flush()
        os.fchmod(t.fileno(), mode)
        os.fsync(t.fileno())
    os.replace(t.name, f)


def readj(f):
    return json.loads(secure(f)) if f.exists() else {}


def dump(f, v):
    save(f, json.dumps(v, sort_keys=True).encode())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def root():
    require(os.geteuid() == 0, "这项操作需要 sudo")


def managed():
    p = readj(ROOT / "profile.json")
    require(p, "请先 adopt、init 或 migrate")
    return p


def service(prop):
    return get("systemctl", "show", UNIT, "-p", prop, "--value")


def ppp_addresses(dev):
    r = get("ip", "-j", "-4", "addr", "show", "dev", dev)
    return [
        a["local"]
        for d in json.loads(r or "[]")
        for a in d.get("addr_info", [])
        if a.get("family") == "inet"
    ]


def physical(dev):
    return [r for r in routes("show", "default") if r.get("dev") != dev]


def capture(lns, ppp="ppp0"):
    lns = str(IPv4Address(lns))
    defaults = physical(ppp)
    lan = via(lns)
    if lan and get("systemctl", "is-active", "systemd-networkd") == "active":
        import networkd

        path = networkd.active(lan)
        if path and get("nmcli", "-g", "GENERAL.CON-UUID", "dev", "show", lan) in (
            "",
            "--",
        ):
            return networkd.capture(lns, ppp, lan, path, defaults)
    require(
        len(defaults) == 1
        and defaults[0].get("gateway")
        and defaults[0].get("metric", 0) > 0,
        "需要唯一、有网关且 metric > 0 的物理默认路由",
    )
    lan = defaults[0]["dev"]
    require(
        re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}", lan)
        and not lan.startswith(("ppp", "tun", "docker", "br-", "wg")),
        "不支持当前物理网卡",
    )
    gw = str(IPv4Address(defaults[0]["gateway"]))
    uid = get("nmcli", "-g", "GENERAL.CON-UUID", "dev", "show", lan)
    require(re.fullmatch(r"[a-f0-9-]{36}", uid), "未找到 NetworkManager 活动配置")
    nets = sorted(
        str(IPv4Network(r["dst"]))
        for r in routes("show", "dev", lan)
        if r.get("gateway") == gw and r["dst"] != "default"
    )
    require(via(lns) == lan, "LNS 路径不在当前有线网卡")
    return dict(
        lan=lan,
        ppp=ppp,
        lns=lns,
        gw=gw,
        uuid=uid,
        nets=nets,
        metric=defaults[0]["metric"],
    )


def saved_routes(p):
    if p.get("backend") == "networkd":
        import networkd

        cfg = networkd.check_file(p)
        return {(n, cfg["gw"]) for n in cfg["nets"]}
    rows = get("nmcli", "-g", "ipv4.routes", "con", "show", "uuid", p["uuid"])
    return {tuple(row.strip().split()[:2]) for row in rows.split(",")}


def missing(p):
    saved = saved_routes(p)
    return [n for n in p["nets"] if (n, p["gw"]) not in saved]


def wired(p):
    ds = physical(p["ppp"])
    if len(ds) != 1 or any(
        ds[0].get(k) != p[v]
        for k, v in [("dev", "lan"), ("gateway", "gw"), ("metric", "metric")]
    ):
        return False
    if via(p["lns"]) != p["lan"]:
        return False
    if p.get("backend") == "networkd":
        import networkd

        if not networkd.wired(p):
            return False
    elif get("nmcli", "-g", "GENERAL.CON-UUID", "dev", "show", p["lan"]) != p["uuid"]:
        return False
    found = {
        r["dst"] for r in routes("show", "dev", p["lan"]) if r.get("gateway") == p["gw"]
    }
    return bool(p["nets"]) and set(p["nets"]) <= found


def snapshot():
    return dict(
        x=pids("xl2tpd"),
        p=pids("pppd"),
        main=routes("show"),
        rules=json.loads(run("ip", "-j", "-4", "rule")),
        marked=via("1.1.1.1", "mark", "1"),
    )


def probe(dev):
    def one(host):
        raw = get(
            "curl",
            "-q",
            "--interface",
            dev,
            "--noproxy",
            "*",
            "-4",
            "--max-time",
            "5",
            "-s",
            "-I",
            "-o",
            "/dev/null",
            "-w",
            "%{http_code}",
            "https://" + host + "/",
        )
        return int(raw) if raw.isdecimal() else 0

    with ThreadPoolExecutor(max_workers=2) as ex:
        return list(ex.map(one, ["www.debian.org", "www.baidu.com"]))


def ok(codes):
    return any(200 <= n < 400 for n in codes)


def report(dev="ppp0", test=False):
    p = pids("pppd")
    info = dict(
        version=VERSION,
        service=service("ActiveState"),
        boot=get("systemctl", "is-enabled", UNIT),
        daemon=pids("xl2tpd"),
        pppd=p,
        interface=dev,
        ipv4=ppp_addresses(dev),
        default=via("1.1.1.1"),
        mark1=via("1.1.1.1", "mark", "1"),
        credential_path=len(p) == 1 and cmdfile(p[0]),
        override=bool(service("LoadCredentialEncrypted")),
        timer=get("systemctl", "is-active", TIMER) or "off",
        legacy=get("dpkg-query", "-W", "-f=" + "$" + "{db:Status-Status}", "zjunet")
        == "installed",
    )
    if os.environ.get("SSH_CONNECTION"):
        info["ssh"] = via(os.environ["SSH_CONNECTION"].split()[0])
    if os.geteuid() == 0:
        prof = readj(ROOT / "profile.json")
        info["managed"] = bool(prof)
        if prof:
            import pathguard as pg

            info.update(
                lns_path=via(prof["lns"]),
                lns_guard=pg.protected(prof) if pg.enabled() else None,
                mode=prof["mode"],
                wired=wired(prof),
                routes=len(prof["nets"]),
                unsaved=len(missing(prof)),
                paused=(ROOT / "paused").exists(),
                account_off=(ROOT / "account-off.json").exists(),
            )
    if test:
        info["https"] = probe(dev) if info["ipv4"] else []
    return info


def healthy(p):
    import pathguard as pg

    dev = p["ppp"]
    ids = pids("pppd")
    return (
        len(ids) == 1
        and len(pids("xl2tpd")) == 1
        and cmdfile(ids[0])
        and service("ActiveState") == "active"
        and wired(p)
        and pg.protected(p)
        and bool(ppp_addresses(dev))
        and via("1.1.1.1") == dev
        and ok(probe(dev))
    )


def note(msg):
    print(msg, flush=True)
    f = STATE / "events"
    if f.exists() and f.stat().st_size > 128000:
        os.replace(f, STATE / "events.old")
    with f.open("a") as h:
        print(time.strftime("%Y-%m-%dT%H:%M:%S%z"), msg, file=h)
