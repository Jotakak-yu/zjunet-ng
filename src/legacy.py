# SPDX-License-Identifier: GPL-3.0-or-later
"""Strict cleanup of the official single-host Debian package."""

import json
import re
import tempfile
from pathlib import Path

import core as c
import manager as m

SHA = "202b536b67e3c3598741cf275871d5a78b31470323562ca3dbf264eb7f412951"
OLD = c.ROOT / "zjunet_0.3.3-6_all.deb"
INFO = Path("/var/lib/dpkg/info")


def matches_log(name):
    return [Path("/var/log/zjunet") / name, Path("/tmp") / ("zju-l2tp-log-" + name)]


def account(p):
    if p["kind"] == "migrate":
        old = m.crypt("decrypt", c.secure(c.ROOT / "prior.cred"), "peer")
    else:
        f = Path(p["credential"]).parent / "original.cred"
        if not f.exists():
            return None
        old = m.crypt("decrypt", c.secure(f), "original")
    result = re.search(rb"(?m)^name ([a-zA-Z0-9_.@-]+)$", old)
    if result and result[1] not in (b".", b".."):
        return result[1].decode()


def references():
    found = []
    for prefix in [
        "/etc/cron.d",
        "/etc/cron.daily",
        "/etc/systemd/system",
        "/etc/ppp/ip-up.d",
        "/etc/ppp/ip-down.d",
        "/var/spool/cron/crontabs",
        "/etc/NetworkManager/dispatcher.d",
    ]:
        for f in Path(prefix).glob("*"):
            if f.is_file() and not f.is_symlink() and f.stat().st_size < 1048576:
                found.append(f)
    found += [Path("/etc/crontab"), Path("/etc/rc.local")]
    return sum(
        f.is_file()
        and bool(
            re.search(rb"(?m)^[^#\n]*?(?:^|[/ =\t])zjunet(?:[ \t;/]|$)", f.read_bytes())
        )
        for f in found
    )


def check_package(package):
    c.require(c.digest(package.read_bytes()) == SHA, "原版回滚包摘要不符")
    scripts = [
        INFO / ("zjunet." + x) for x in ["prerm", "postrm", "triggers", "preinst"]
    ]
    c.require(not any(f.exists() for f in scripts), "旧包有额外维护脚本")
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        c.run("dpkg-deb", "-x", str(package), tmp)
        c.run("dpkg-deb", "-e", str(package), str(d / "meta"))
        files = {str(f.relative_to(d)) for f in (d / "usr").rglob("*") if f.is_file()}
        actual = {
            s.lstrip("/")
            for s in c.run("dpkg-query", "-L", "zjunet").decode().splitlines()
            if Path(s).is_file()
        }
        c.require(
            actual == files
            and all(
                c.secure(Path("/") / f, False) == (d / f).read_bytes() for f in files
            ),
            "原版文件有改动",
        )
        c.require(
            c.secure(INFO / "zjunet.postinst", False)
            == (d / "meta/postinst").read_bytes(),
            "维护脚本有改动",
        )
    c.run("dpkg", "--no-act", "--purge", "zjunet")


def check_peers(p, keep):
    files = list(c.PEERS.glob("zju-l2tp-*"))
    if not files:
        return
    c.require(keep and p["kind"] == "migrate", "仍存在旧明文 peer，停止卸载")
    original = m.oldpeer(m.crypt("decrypt", c.secure(c.ROOT / "prior.conf"), "lac")[1:])
    for f in files:
        c.require(
            f != original and re.fullmatch("zju-l2tp-[a-zA-Z0-9_.@-]+", f.name),
            "存在未清理的活动 peer 或未知文件",
        )
        c.secure(f)
    print("原位保留非活动明文 peer 数", len(files), "，未导入")


def review(p, package, keep=False):
    m.verify(p)
    c.require(
        c.get("dpkg-query", "-W", "-f=" + "$" + "{Version}", "zjunet") == "0.3.3-6",
        "只对官方 deb 0.3.3-6 自动清理",
    )
    check_peers(p, keep)
    c.require(
        not any(
            Path("/usr/local", name).exists()
            for name in ["bin/zjunet", "lib/zjunet", "share/zjunet"]
        ),
        "检测到手工安装，请单独核对",
    )
    c.require(not references(), "有外部计划任务或服务引用原版，停止清理")
    check_package(package)
    files = []
    user = account(p)
    if user:
        for f in matches_log(user):
            if f.exists():
                c.require(
                    not f.parent.is_symlink() and f.stat().st_size <= 8 * 1024 * 1024,
                    "日志需人工检查",
                )
                c.secure(f, False)
                files.append(f)
    for f in Path("/etc/apt/sources.list.d").glob("zjunet.list*"):
        content = c.secure(f, False)
        if content and all(
            re.fullmatch(
                rb"deb\s+(?:\[[^\]]+\]\s+)?https?://(?:mirrors?\.zju\.edu\.cn/openzjunet|openzjunet\.pages\.zjusct\.io/debian)(?:/|\s).*",
                s.strip(),
            )
            for s in content.splitlines()
            if s.strip()
        ):
            files.append(f)
    return files


def cleanup(p, package, apply, keep=False):
    c.require(package and package.is_file(), "指定 --deb 官方旧版回滚包")
    c.require(package.stat().st_size < 102400, "回滚包大小异常")
    data = package.read_bytes()
    c.require(c.digest(data) == SHA, "回滚包 SHA256 不匹配")
    with tempfile.TemporaryDirectory() as td:
        safe = Path(td) / "old.deb"
        c.save(safe, data)
        files = review(p, safe, keep)
    print("旧包文件匹配，dpkg 依赖模拟通过，可归档残留", len(files))
    if not apply:
        return
    c.require(not (c.ROOT / "legacy.json").exists(), "已有旧版回滚快照")
    c.save(OLD, data)
    entries = []
    for i, f in enumerate(files):
        raw = c.secure(f, False)
        name = "legacy" + str(i)
        enc = m.sealed(raw or b"\0", name)
        c.save(c.ROOT / (name + ".cred"), enc)
        entries.append([str(f), name, c.digest(raw), len(raw)])
    c.save(c.ROOT / "legacy.json", m.sealed(json.dumps(entries).encode(), "manifest"))
    before = c.snapshot()
    c.run("dpkg", "--no-triggers", "--purge", "zjunet", timeout=90)
    c.require(
        not Path("/usr/bin/zjunet").exists() and before == c.snapshot(),
        "卸载后核验异常，暂不清理日志",
    )
    m.verify(p)
    for f, (_, _, sha, _) in zip(files, entries):
        c.require(c.digest(c.secure(f, False)) == sha, "有文件发生变化，停止清理")
        f.unlink()
    logs = Path("/var/log/zjunet")
    if logs.is_dir() and not logs.is_symlink() and not any(logs.iterdir()):
        logs.rmdir()
    c.note("legacy removed · 链路与路由未变，保留原版回滚包")


def restore():
    c.require(c.digest(c.secure(OLD)) == SHA, "回滚包不匹配")
    entries = json.loads(
        m.crypt("decrypt", c.secure(c.ROOT / "legacy.json"), "manifest")
    )
    for fn, name, sha, size in entries:
        f = Path(fn)
        if f.exists():
            c.require(c.digest(c.secure(f, False)) == sha, "拒绝覆盖已变更文件")
        else:
            raw = m.crypt("decrypt", c.secure(c.ROOT / (name + ".cred")), name)[:size]
            c.require(
                c.digest(raw) == sha and not f.parent.is_symlink(), "恢复校验失败"
            )
            f.parent.mkdir(mode=0o700, exist_ok=True)
            with f.open("xb") as h:
                h.write(raw)
    c.run("dpkg", "--no-triggers", "--install", str(OLD), timeout=90)
    c.note("原版 deb 和已归档残留已恢复，未变更拨号")
