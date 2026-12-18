# SPDX-License-Identifier: GPL-3.0-or-later
"""Read and validate the simple, single-interface static networkd backend."""

import json, re
from pathlib import Path
from ipaddress import IPv4Address, IPv4Interface, IPv4Network
import core as c
import stat

CARRIER_NAME = "90-zjunet-ng.conf"
CARRIER = b"[Network]\nIgnoreCarrierLoss=15s\n"


def safe_dir(d):
    st = d.lstat()
    c.require(
        stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
        "networkd 附加目录权限异常",
    )


def active(lan):
    raw = c.get("networkctl", "--no-pager", "--json=short", "status", lan)
    if not raw:
        return None
    return json.loads(raw).get("NetworkFile")


def static(data):
    sections = []
    for line in data.decode().splitlines():
        line = line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            sections.append((line[1:-1], {}))
            continue
        k, sep, v = line.partition("=")
        c.require(
            sections and sep and k.strip() not in sections[-1][1],
            "网络配置含重复键或未知语法",
        )
        sections[-1][1][k.strip()] = v.strip()
    c.require(
        [x for x, d in sections[:2]] == ["Match", "Network"],
        "要求简单静态 networkd 配置",
    )
    match = sections[0][1]
    net = sections[1][1]
    c.require(
        set(match) == {"Name"} and re.fullmatch(r"[a-zA-Z0-9_.-]+", match["Name"]),
        "不支持复合网卡匹配",
    )
    c.require(
        "Address" in net
        and set(net) <= {"Address", "DNS", "Gateway", "IgnoreCarrierLoss"},
        "网络配置包含其他策略",
    )
    address = IPv4Interface(net["Address"])
    if "DNS" in net:
        IPv4Address(net["DNS"])
    routes = {}
    if "Gateway" in net:
        routes["0.0.0.0/0"] = (str(IPv4Address(net["Gateway"])), 0)
    for kind, row in sections[2:]:
        c.require(
            kind == "Route"
            and set(row) <= {"Gateway", "Destination", "Metric"}
            and "Gateway" in row
            and "Destination" in row,
            "不支持自定义路由",
        )
        dest = str(IPv4Network(row["Destination"]))
        c.require(dest not in routes, "配置包含重复路由")
        routes[dest] = (str(IPv4Address(row["Gateway"])), int(row.get("Metric", "0")))
    c.require("0.0.0.0/0" in routes, "缺少有线默认网关")
    gw, metric = routes.pop("0.0.0.0/0")
    c.require(
        IPv4Address(gw) in address.network and all(v[0] == gw for v in routes.values()),
        "检测到不同路由网关",
    )
    return dict(
        lan=match["Name"], cidr=str(address), gw=gw, metric=metric, nets=sorted(routes)
    )


def propose(data, nets):
    old = static(data)
    c.require(
        len(set(nets)) == len(nets) > 0
        and all(IPv4Network(x).prefixlen > 0 for x in nets),
        "网段列表错误",
    )
    if old["metric"] > 0 and old["nets"] == sorted(nets):
        return data
    c.require(not old["nets"] and not old["metric"], "请保留并核对自定义 networkd 配置")
    gw = old["gw"]
    text = data.decode()
    c.require(text.count("\nGateway=" + gw + "\n") == 1, "不支持的网关格式")
    text = text.replace("\nGateway=" + gw + "\n", "\n").rstrip() + "\n"
    for n in ["0.0.0.0/0"] + sorted(nets):
        text += "\n[Route]\nDestination=" + n + "\nGateway=" + gw + "\n"
        if n == "0.0.0.0/0":
            text += "Metric=600\n"
    new = text.encode()
    c.require(
        static(new) == dict(old, metric=600, nets=sorted(nets)),
        "networkd 配置回读不一致",
    )
    return new


def file_data(path):
    c.require(
        path.parent == Path("/etc/systemd/network")
        and path.suffix == ".network"
        and path.resolve() == path,
        "未知 networkd 文件",
    )
    for directory in ("/etc", "/run", "/usr/lib", "/usr/local/lib"):
        root = Path(directory) / "systemd/network"
        for f in root.glob("*.network.d/*.conf"):
            safe_dir(f.parent)
            c.require(
                f == Path(str(path) + ".d") / CARRIER_NAME
                and c.secure(f, False) == CARRIER,
                "networkd 附加配置需人工核对",
            )
    return c.secure(path, False)


def capture(lns, ppp, lan, path, defaults):
    old = file_data(Path(path))
    cfg = static(old)
    c.require(
        cfg["lan"] == lan
        and c.get("systemctl", "is-enabled", "systemd-networkd.service") == "enabled",
        "网卡与 networkd 不一致或未启用",
    )
    rows = [
        r
        for r in c.routes("show", "dev", lan)
        if r.get("gateway") and r["dst"] != "default"
    ]
    c.require(all(r["gateway"] == cfg["gw"] for r in rows), "存在其他有线网关")
    new = propose(old, [str(IPv4Network(r["dst"])) for r in rows])
    p = dict(
        static(new),
        backend="networkd",
        network_file=path,
        network_hash=c.digest(new),
        old_network_hash=c.digest(old),
        network_mode=Path(path).stat().st_mode & 0o777,
        ppp=ppp,
        lns=lns,
        had_fallback=bool(defaults),
    )
    c.require(
        not defaults
        or (
            len(defaults) == 1
            and all(
                defaults[0].get(k) == p[v]
                for k, v in [("dev", "lan"), ("gateway", "gw"), ("metric", "metric")]
            )
        ),
        "有线默认路由冲突",
    )
    return p


def update(p, add):
    path = Path(p["network_file"])
    raw = file_data(path)
    saved = c.ROOT / "network.before"
    marker = c.ROOT / "fallback.added"
    route = ("ip", "-4", "route")
    args = (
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
    if add:
        c.require(
            c.digest(raw) == p["old_network_hash"]
            and not saved.exists()
            and not marker.exists(),
            "原网络配置已变化或存在备份",
        )
        new = propose(raw, p["nets"])
        c.require(c.digest(new) == p["network_hash"], "网络计划已变化")
        if new != raw:
            c.save(saved, raw)
            c.save(path, new, p["network_mode"])
        if not p["had_fallback"]:
            c.require(not c.physical(p["ppp"]), "出现额外默认路由")
            c.run(*route, "add", *args)
            c.save(marker, b"1")
    else:
        if c.digest(raw) != p["old_network_hash"]:
            old = c.secure(saved)
            c.require(
                c.digest(raw) == p["network_hash"]
                and c.digest(old) == p["old_network_hash"],
                "拒绝覆盖已修改的网络配置",
            )
            c.save(path, old, p["network_mode"])
        if marker.exists() and c.via("1.1.1.1") == p["ppp"]:
            c.run(*route, "del", *args, strict=False)
            marker.unlink()


def check_file(p):
    path = Path(p["network_file"])
    data = file_data(path)
    c.require(c.digest(data) == p["network_hash"], "networkd 文件已变化")
    return static(data)


def wired(p):
    if active(p["lan"]) != p["network_file"]:
        return False
    cfg = check_file(p)
    if any(cfg[k] != p[k] for k in ("lan", "gw", "metric", "cidr", "nets")):
        return False
    return p["cidr"] in {
        a["local"] + "/" + str(a["prefixlen"])
        for d in json.loads(
            c.get("ip", "-j", "-4", "addr", "show", "dev", p["lan"]) or "[]"
        )
        for a in d.get("addr_info", [])
        if a["family"] == "inet"
    }
