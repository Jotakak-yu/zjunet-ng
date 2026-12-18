# SPDX-License-Identifier: GPL-3.0-or-later
"""One-shot checks. Only explicit rescue mode may cycle an established link."""

import time
from pathlib import Path

import core as c
import pathguard as pg


def decide(status, old, now):
    # Require independent, consecutive timer rounds. Do not count manual rapid calls.
    if old.get("last", 0) > now:
        old = {}
    if old and now - old["last"] < 45:
        return "wait", old
    count = (
        old.get("count", 0) + 1
        if old.get("status") == status and now - old["last"] <= 180
        else 1
    )
    attempts = old.get("attempts", 0)
    until = old.get("until", 0)
    if status == "online" and count >= 3:
        attempts = until = 0
    threshold = {"missing-route": 2, "offline": 4, "stalled": 7}.get(status)
    action = "wait"
    if threshold and count >= threshold and now >= until:
        action = {
            "missing-route": "add-route",
            "offline": "recover",
            "stalled": "cycle",
        }[status]
        until = now + min(3600, 300 * 2 ** min(attempts, 4))
        attempts += 1
    return action, dict(
        status=status, count=count, attempts=attempts, until=until, last=now
    )


def inspect(p, strict_probe=False):
    dev = p["ppp"]
    if (
        (c.ROOT / "account-off.json").exists()
        or (c.ROOT / "paused").exists()
        or (c.ROOT / "transaction").exists()
    ):
        return "paused"
    if (
        not c.wired(p)
        or not pg.protected(p)
        or c.get("cat", "/sys/class/net/" + p["lan"] + "/carrier") != "1"
    ):
        return "check-lan"
    ds = c.routes("show", "default")
    pp = c.pids("pppd")
    if not c.ppp_addresses(dev):
        if pp or Path("/sys/class/net", dev).exists() or len(ds) != 1:
            return "negotiating"
        if c.get("systemctl", "is-enabled", c.UNIT) != "enabled":
            return "disabled"
        if c.service("ActiveState") in ("activating", "deactivating"):
            return "negotiating"
        if len(c.pids("xl2tpd")) > 1:
            return "conflict"
        # A missing daemon is distinct from an authentication rejection.
        log = c.get(
            "journalctl",
            "--no-pager",
            "-q",
            "-u",
            c.UNIT,
            "--since=-10min",
            "-n",
            "80",
            "-o",
            "cat",
        ).lower()
        if "authentication failed" in log or "authentication rejected" in log:
            return "auth-failed"
        return "offline"
    if len(pp) != 1 or not c.cmdfile(pp[0]):
        return "unmanaged"
    if len(ds) == 1:
        return "missing-route"
    if c.via("1.1.1.1") != dev:
        return "foreign-policy"
    codes = c.probe(dev)
    if c.ok(codes):
        return "online"
    if (p["mode"] != "rescue" and not strict_probe) or any(codes):
        return "probe-failed"
    if not all(
        c.get("getent", "ahostsv4", host)
        for host in ("www.debian.org", "www.baidu.com")
    ):
        return "dns"
    # A successful TCP handshake vetoes a reconnect, even if TLS failed.
    for addr in ("1.1.1.1", "223.5.5.5"):
        import socket

        with socket.socket() as sock:
            sock.settimeout(2)
            sock.setsockopt(
                socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode() + b"\0"
            )
            if sock.connect_ex((addr, 443)) == 0:
                return "probe-failed"
    return "stalled"


def fingerprint(dev):
    return (
        c.get("cat", "/sys/class/net/" + dev + "/statistics/rx_bytes"),
        list(c.pids("pppd")),
    )


def tick(p, apply=False):
    import handover as h

    key = c.STATE / "health.json"
    old = c.readj(key)
    protected = p.get("backend") == "networkd" and pg.enabled()
    reason = ""
    recursion = ""
    try:
        if (
            protected
            and apply
            and p["mode"] in ("safe", "rescue")
            and not any(
                (c.ROOT / name).exists()
                for name in ("account-off.json", "paused", "transaction")
            )
        ):
            from manager import match

            match(p)
            recursion = pg.recent()
            if recursion and recursion != old.get("recursion"):
                c.note("检测到 ppp0 递归，核对有线出口，保留当前会话")
            reason = pg.reconcile(p)
        status = inspect(p, strict_probe=apply and p["mode"] in ("safe", "rescue"))
    except c.Error as e:
        if not protected:
            raise
        status = "check-lan"
        reason = str(e)
    if apply and p["mode"] in ("safe", "rescue"):
        h.sample(p, status)
        if h.busy():
            return
    if status == "stalled" and p["mode"] != "rescue":
        status = "probe-failed"
    if status == "stalled":
        rx, pids = fingerprint(p["ppp"])
        if not rx or (old.get("rx"), old.get("pids")) != (rx, pids):
            status = "check-traffic"
    action, new = decide(status, old, int(time.monotonic()))
    if recursion:
        new["recursion"] = recursion[:96]
    if status == "check-lan":
        new["reason"] = reason or "carrier, address, gateway or route mismatch"
    if status in ("stalled", "check-traffic"):
        new.update(rx=rx, pids=pids)
    if not apply or p["mode"] == "observe":
        if not apply:
            print(status, action, "(dry run)", new.get("reason", ""))
            return
        action = "wait"
        new.update(until=0, attempts=0)
    c.dump(key, new)
    if (
        old.get("status") != status
        or action != "wait"
        or (
            status == "check-lan"
            and (
                new.get("reason") != old.get("reason")
                or new["count"] in (3, 10)
                or new["count"] % 60 == 0
            )
        )
    ):
        c.note(("watch " + status + " " + action + " " + new.get("reason", "")).strip())
    if action == "wait" or inspect(p) != status:
        return
    if action == "add-route":
        c.require(pg.protected(p), "LNS 路径未保护")
        c.run("ip", "-4", "route", "add", "default", "dev", p["ppp"])
    elif action == "cycle" and p["mode"] == "rescue":
        from manager import match, cycle

        match(p)
        if fingerprint(p["ppp"]) == (rx, pids) and len(pids) == 1:
            cycle()
    elif action == "recover":
        # A native redial may have won the race. Do not touch a live session.
        from manager import match

        match(p)
        if inspect(p) != "offline":
            return
        c.run("systemctl", "stop", c.UNIT, timeout=30)
        for _ in range(15):
            if not c.pids("xl2tpd"):
                break
            time.sleep(1)
        c.run("systemctl", "start", c.UNIT, timeout=30)
