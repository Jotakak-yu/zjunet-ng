# SPDX-License-Identifier: GPL-3.0-or-later
"""Exclusive, fault-gated changes of the shared LAC's credential reference."""

from pathlib import Path
import re, time
import core as c

# The original credential and original unit drop-in are never overwritten.
SELECT = c.DROP / "98-zjunet-ng-selected.conf"
TRIAL = Path("/run/systemd/system/xl2tpd.service.d/99-zjunet-ng-trial.conf")
RUN = Path("/run/zjunet-ng-switch")
UNIT = "zjunet-ng-switch.service"
MIN_DOWN = 300
FALLBACK = 600
COOLDOWN = 600


def keyfile(key):
    c.require(isinstance(key, str) and re.fullmatch("[0-9a-f]{64}", key), "无效选择")
    return c.ROOT / "members" / (key + ".cred")


def override(key):
    return reference(keyfile(key))


def reference(f):
    return (
        "[Service]\nLoadCredentialEncrypted=\nLoadCredentialEncrypted=ppp:"
        + str(f)
        + "\n"
    ).encode()


def choice():
    if not SELECT.exists():
        return None
    content = c.secure(SELECT)
    match = re.search(rb"/([a-f0-9]{64})\.cred\n$", content)
    c.require(match and content == override(match[1].decode()), "首选账号引用已被修改")
    return match[1].decode()


def available(key):
    f = keyfile(key)
    c.require(
        not f.with_suffix(".disabled").exists() and f.exists(),
        "请先添加并启用自己的账号",
    )
    return c.secure(f)


def enabled(p):
    return (
        p.get("mode") in ("safe", "rescue")
        and not (c.ROOT / "paused").exists()
        and not (c.ROOT / "account-off.json").exists()
        and c.get("systemctl", "is-active", c.TIMER) == "active"
        and c.get("systemctl", "is-enabled", c.UNIT) == "enabled"
    )


def trend(old, now, boot, kind, identity):
    # Timer samples only. Never let repeated user queries advance the counter.
    if not kind:
        return {}
    last = old.get("last", -1000)
    same = (
        old.get("boot") == boot
        and old.get("kind") == kind
        and old.get("identity") == identity
        and 0 <= now - last <= 150
    )
    if same and now - last < 45:
        return old
    return dict(
        boot=boot,
        kind=kind,
        identity=identity,
        last=now,
        since=old["since"] if same else now,
        count=old["count"] + 1 if same else 1,
    )


def boot():
    return Path("/proc/sys/kernel/random/boot_id").read_text().strip()


def age(hist, now, bid):
    if not hist or hist.get("boot") != bid or not 0 <= now - hist["last"] <= 150:
        return 0
    return min(hist["last"] - hist["since"], (hist["count"] - 1) * 60)


def elapsed():
    return age(c.readj(RUN / "samples"), int(time.monotonic()), boot())


def cooldown():
    t = c.readj(RUN / "cooldown").get("until", 0)
    return max(0, t - int(time.monotonic()))


def condition(p, status):
    if status not in ("offline", "auth-failed", "stalled"):
        return None, None
    if c.service("ActiveState") not in ("active", "failed"):
        return None, None
    if status == "stalled":
        from guard import fingerprint

        rx, pids = fingerprint(p["ppp"])
        if not rx or len(pids) != 1:
            return None, None
        return "stalled", [rx, pids]
    return "link-down", []


def sample(p, status):
    c.folder(RUN)
    kind, identity = condition(p, status)
    hist = trend(
        c.readj(RUN / "samples"), int(time.monotonic()), boot(), kind, identity
    )
    c.dump(RUN / "samples", hist)
    if (
        hist
        and choice()
        and elapsed() >= FALLBACK
        and enabled(p)
        and not cooldown()
        and not busy()
    ):
        enqueue(p, None, "fallback")


def qualify(p, seconds):
    from guard import inspect

    c.require(enabled(p), "需开启原生自启和安全巡检，且不能处于暂停或维护状态")
    c.require(not cooldown(), "换号冷却中，请稍后再试")
    hist = c.readj(RUN / "samples")
    c.require(
        age(hist, int(time.monotonic()), boot()) >= seconds,
        "未达到持续故障门槛，当前出口保持不变",
    )
    status = inspect(p, strict_probe=True)
    kind, identity = condition(p, status)
    c.require(
        kind and (kind, identity) == (hist["kind"], hist["identity"]),
        "出口已恢复或证据已变化，取消切换",
    )


def busy():
    return (RUN / "request").exists() or (RUN / "pending").exists()


def repair_job():
    # Called with the same exclusive lock as the worker. A killed or never
    # dispatched worker must not suspend monitoring indefinitely.
    if not busy():
        return
    if c.get("systemctl", "show", UNIT, "-p", "ActiveState", "--value") not in (
        "inactive",
        "failed",
    ):
        return
    if (RUN / "pending").exists():
        recover()
    elif int(time.monotonic()) - c.readj(RUN / "request")["created"] > 90:
        finish()
        result("超时请求已取消")


def status(key):
    me = choice()
    label = (
        "本人共享账号"
        if key and me == key
        else ("个人提供的共享账号" if me else "原有拨号账号")
    )
    if busy():
        return label + " · 正在验证或回退"
    last = c.readj(RUN / "result").get("state", "")
    suffix = " · 最近操作 " + last if last else ""
    if not enabled(c.managed()):
        return label + " · 自动恢复未启用或已暂停" + suffix
    delay = cooldown()
    info = (
        ("冷却剩余 " + str(delay) + " 秒")
        if delay
        else (
            "持续故障，可申请换号"
            if elapsed() >= MIN_DOWN
            else f"故障证据 {elapsed()}/{MIN_DOWN} 秒，未开放换号"
        )
    )
    return label + " · " + info + suffix


def idle_ready(p):
    from members import idle

    return enabled(p) and idle()


def wired_ready(p):
    return (
        c.wired(p)
        and not c.missing(p)
        and c.get("cat", "/sys/class/net/" + p["lan"] + "/carrier") == "1"
    )


def preflight(p, req):
    import manager as m
    import members

    action = req["kind"]
    c.require(
        choice() == req["from"]
        and not m.PENDING.exists()
        and not members.guest_state(),
        "拨号状态已改变",
    )
    if action == "release":
        # Withdrawal depends on ownership and the managed LAC, never on
        # connectivity or the existence of a usable replacement credential.
        c.require(req["from"] and not req["to"] and not TRIAL.exists(), "无法退出共享")
        lns, f, sha = m.source()
        c.require(
            (lns, str(f), sha) == (p["lns"], p["credential"], p["config_hash"]),
            "配置已被外部修改，请重新核查",
        )
        ids = c.pids("pppd")
        c.require(
            len(c.pids("xl2tpd")) <= 1
            and (not ids or (len(ids) == 1 and c.cmdfile(ids[0]))),
            "存在其他 PPP 会话，拒绝中断",
        )
        return
    c.require(wired_ready(p), "物理网卡或校内路由未就绪")
    master = m.match(p)
    c.require(
        c.service("LoadCredentialEncrypted") and not TRIAL.exists(),
        "服务凭据或临时配置异常",
    )
    if action in ("switch", "idle"):
        c.require(req["to"] and req["to"] != req["from"], "该账号已是首选")
        enc = available(req["to"])
        c.require(c.digest(enc) == req["digest"], "个人账号已变更")
        raw = m.crypt("decrypt", enc)
        candidate = re.findall(rb"(?m)^name ([a-zA-Z0-9_.@-]+)$", raw)
        c.require(len(candidate) == 1, "账号格式错误")
        for f in [master] + ([keyfile(req["from"])] if req["from"] else []):
            if f.exists():
                orig = m.crypt("decrypt", c.secure(f))
                c.require(
                    candidate != re.findall(rb"(?m)^name ([a-zA-Z0-9_.@-]+)$", orig),
                    "账号与现有出口或回退账号重复",
                )
        if action == "idle":
            c.require(idle_ready(p) and not cooldown(), "出口不可用或处于冷却期")
        else:
            qualify(p, MIN_DOWN)
    elif action == "fallback":
        c.require(req["from"] and not req["to"], "没有可回退的个人会话")
        m.crypt("decrypt", c.secure(master))
        qualify(p, FALLBACK)
    else:
        raise c.Error("未知切换操作")


def enqueue(p, key, kind):
    c.folder(RUN)
    c.require(not busy(), "已有切换请求")
    req = {"from": choice(), "to": key, "kind": kind, "created": int(time.monotonic())}
    if key:
        req["digest"] = c.digest(available(key))
    preflight(p, req)
    c.dump(RUN / "request", req)
    try:
        c.run("systemctl", "start", "--no-block", UNIT)
    except BaseException:
        (RUN / "request").unlink(missing_ok=True)
        raise
    if kind == "release":
        return "已提交退出申请。撤销个人首选后将尝试恢复原有账号，用 zjunet-ng vpn status 查看结果。"
    return "已提交，需完成联网验证才生效。用 zjunet-ng vpn status 查看结果。"


def reload():
    c.run("systemctl", "daemon-reload", timeout=30)


def result(state):
    c.dump(RUN / "result", {"state": state})
    c.note("共享换号 " + state)


def withdraw(p, req):
    import accounts

    # Keep ownership until the session has stopped. A crash after unlink
    # must never re-select this account or restart a working replacement.
    preflight(p, req)
    c.run("systemctl", "stop", c.UNIT, timeout=40)
    for _ in range(30):
        if not c.pids("pppd") and not c.pids("xl2tpd"):
            break
        time.sleep(1)
    accounts.ensure_idle()
    c.require(choice() == req["from"], "退出时首选账号已变化")
    SELECT.unlink()
    reload()


def restore_base(p):
    import manager as m
    import pathguard as pg

    if (
        (c.ROOT / "paused").exists()
        or (c.ROOT / "account-off.json").exists()
        or not wired_ready(p)
        or not pg.protected(p)
    ):
        result("个人首选已撤销，暂不具备恢复原有拨号的条件")
        return
    master = m.match(p)
    m.crypt("decrypt", c.secure(master))
    paths = c.service("DropInPaths")
    c.require(
        c.service("LoadCredentialEncrypted")
        and paths
        and str(SELECT) not in paths
        and str(TRIAL) not in paths
        and not TRIAL.exists()
        and not choice(),
        "原有拨号配置未生效",
    )
    c.run("systemctl", "start", c.UNIT, timeout=35)
    verify(p, master)
    result("个人首选已撤销，原有拨号账号已恢复")


def recover():
    import manager as m

    if not (RUN / "pending").exists():
        return
    req = c.readj(RUN / "pending")
    if req["kind"] == "release":
        if choice():
            try:
                withdraw(c.managed(), req)
            except (c.Error, OSError):
                if choice():
                    result("退出未完成，个人首选仍保留，请核查后重试")
                    finish()
                raise
        else:
            reload()
        result("个人首选已撤销，原有拨号账号尚未通过联网验证")
        finish()
        return
    if TRIAL.exists():
        c.require(c.digest(c.secure(TRIAL)) == req.get("reference"), "临时配置已被修改")
        TRIAL.unlink()
    # A committed selection was already verified. Otherwise keep the previous one.
    reload()
    if not (RUN / "cycling").exists():
        result("已取消，没有停止当前连接")
    elif req["kind"] == "idle" and not choice():
        c.run("systemctl", "stop", c.UNIT, timeout=40)
        result("未通过验证，已恢复空闲")
    else:
        m.cycle()
        result("已重新启动上次配置，待复核网络")
    finish()


def finish():
    for name in ["pending", "samples", "request", "cycling"]:
        (RUN / name).unlink(missing_ok=True)
    c.run("systemctl", "stop", "zjunet-ng-safety.timer", strict=False)


def verify(p, f):
    import manager as m

    end = time.monotonic() + 105
    while time.monotonic() < end:
        if c.ppp_addresses(p["ppp"]):
            m.fix(p)
            if c.healthy(p):
                m.verify(p, expected=f)
                time.sleep(5)
                m.verify(p, expected=f)
                return
        time.sleep(3)
    raise c.Error("新会话未通过验证")


def worker():
    import manager as m

    req = c.readj(RUN / "request")
    c.require(req and not (RUN / "pending").exists(), "没有待处理请求")
    try:
        p = c.managed()
        c.require(0 <= int(time.monotonic()) - req["created"] <= 60, "请求已过期")
        preflight(p, req)
        key = req["to"]
        if key:
            c.run(
                "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--unit=zjunet-ng-test-key",
                "-p",
                "LoadCredentialEncrypted=ppp:" + str(keyfile(key)),
                "/usr/bin/cmp",
                "-s",
                "/run/credentials/zjunet-ng-test-key.service/ppp",
                "-",
                data=m.crypt("decrypt", available(key)),
            )
        c.run(
            "systemd-run",
            "--quiet",
            "--collect",
            "--unit=zjunet-ng-safety",
            "--on-active=6min",
            "--timer-property=AccuracySec=1s",
            "/usr/bin/zjunet-ng",
            "_recover",
        )
        c.run("systemctl", "is-active", "--quiet", "zjunet-ng-safety.timer")
        if req["kind"] == "release":
            (RUN / "request").replace(RUN / "pending")
            c.dump(RUN / "cooldown", {"until": int(time.monotonic()) + COOLDOWN})
            withdraw(p, req)
            restore_base(p)
            finish()
            return
        if req["kind"] == "switch":
            qualify(p, MIN_DOWN)
        if req["kind"] == "fallback":
            qualify(p, FALLBACK)
        target = keyfile(key) if key else m.match(p)
        ref = reference(target)
        req["reference"] = c.digest(ref)
        c.dump(RUN / "request", req)
        (RUN / "request").replace(RUN / "pending")
        TRIAL.parent.mkdir(exist_ok=True, parents=True)
        c.save(TRIAL, ref)
        reload()
        c.require(str(TRIAL) in c.service("DropInPaths"), "试拨配置未加载")
        if req["kind"] == "switch":
            qualify(p, MIN_DOWN)
        elif req["kind"] == "fallback":
            qualify(p, FALLBACK)
        else:
            c.require(idle_ready(p), "共享出口不再空闲")
        c.dump(RUN / "cooldown", {"until": int(time.monotonic()) + COOLDOWN})
        (RUN / "cycling").touch()
        m.cycle()
        verify(p, target)
        if key:
            c.save(SELECT, ref)
        else:
            SELECT.unlink()
        TRIAL.unlink()
        reload()
        if key:
            result("新账号已验证并设为开机首选")
        else:
            result("原有拨号账号已恢复")
        finish()
    except BaseException:
        if (RUN / "pending").exists():
            recover()
        else:
            finish()
            result("切换已取消，未更换出口")
        raise
