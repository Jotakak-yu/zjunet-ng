# SPDX-License-Identifier: GPL-3.0-or-later
"""Local single-account lifecycle, including external native profiles."""

import re
import time
import core as c
import manager as m


def marker():
    return c.ROOT / "account-off.json"


def label(raw):
    result = re.findall(rb"(?m)^(?:name|user)\s+([A-Za-z0-9_.@-]+)$", raw)
    c.require(len(result) == 1, "无法唯一识别账号，已停止")
    value = result[0].decode()
    return value[:2] + "****" + value[-2:] if len(value) > 5 else "****"


def target(p):
    lns, f, sha = m.source()
    c.require(
        (lns, str(f), sha) == (p["lns"], p["credential"], p["config_hash"]),
        "拨号配置已改变，请先核对",
    )
    c.require(
        f.name == "ppp.cred"
        and f.parent.resolve() == f.parent
        and f.parent.stat().st_uid == 0
        and not f.parent.stat().st_mode & 0o022
        and not f.is_symlink(),
        "凭据位置不符合受管单账号规则",
    )
    return f


def describe(p):
    f = target(p)
    if not f.exists():
        c.require(marker().exists(), "凭据意外缺失")
        print("当前账号已删除。用 sudo zjunet-ng user add --apply 重新录入。")
        return
    name = label(m.crypt("decrypt", c.secure(f)))
    state = (
        "已停用"
        if marker().exists()
        else ("已暂停" if (c.ROOT / "paused").exists() else "启用")
    )
    print(
        f"{name}  ·  {state}  ·  加密存储  ·  "
        + {"init": "新建", "migrate": "迁移", "adopt": "接管"}[p["kind"]]
    )


def ensure_idle():
    c.require(
        not c.pids("pppd")
        and not c.pids("xl2tpd")
        and not c.ppp_addresses("ppp0")
        and c.service("ActiveState") in ("inactive", "failed"),
        "服务仍在运行，未移除凭据",
    )


def stop(p):
    ids = c.pids("pppd")
    c.require(
        len(c.pids("xl2tpd")) <= 1
        and (not ids or (len(ids) == 1 and c.cmdfile(ids[0]))),
        "存在其他 PPP 会话，拒绝中断",
    )
    if not marker().exists():
        c.dump(
            marker(),
            {
                "boot": c.get("systemctl", "is-enabled", c.UNIT) == "enabled",
                "config": p["config_hash"],
            },
        )
    c.run("systemctl", "disable", c.UNIT)
    c.require(
        c.get("systemctl", "is-enabled", c.UNIT) not in ("enabled", "enabled-runtime"),
        "启动项仍然开启",
    )
    c.run("systemctl", "stop", c.UNIT, timeout=40)
    for _ in range(30):
        if not c.pids("pppd") and not c.pids("xl2tpd"):
            break
        time.sleep(1)
    ensure_idle()


def enable(p):
    old = c.readj(marker())
    c.require(old and old["config"] == p["config_hash"], "账号未停用或配置已改变")
    m.match(p)
    try:
        c.run("systemctl", "start", c.UNIT, timeout=40)
        m.wait(p)
        if old["boot"]:
            c.run("systemctl", "enable", c.UNIT)
    except BaseException:
        stop(p)
        raise
    marker().unlink()
    (c.ROOT / "paused").unlink(missing_ok=True)
    c.note("账号已启用，拨号验证通过")


def handle(p, action, apply):
    f = target(p)
    if action == "list":
        describe(p)
        return
    if action == "add":
        c.require(
            marker().exists() and not f.exists(),
            "仅支持一个账号。已有账号请用 user edit，停用后请用 user enable。",
        )
        print("复用现有路由与服务，隐藏录入账号和密码，再连接验证。")
        if apply:
            ensure_idle()
            raw = m.prompt()
            c.require(not f.exists() and not f.is_symlink(), "凭据已变化")
            try:
                m.write_cred(f, raw)
                enable(p)
            except BaseException:
                ensure_idle()
                if f.exists() and m.crypt("decrypt", c.secure(f)) == raw:
                    f.unlink()
                raise
        return
    describe(p)
    c.require(f.exists(), "无可用账号，请用 user add")
    if action in ("disable", "delete"):
        print("将停止有线拨号并关闭开机拨号，影响整机外网。")
        if action == "delete":
            print("删除本机当前账号密文。保留网络模板和既有回滚备份，不注销学校账号。")
        else:
            print("保留凭据，用 user enable 可恢复。")
        if not apply:
            print("仅预览。执行请加 --apply。")
            return
        original = c.secure(f)
        stop(p)
        if action == "delete":
            c.require(
                target(p) == f and c.secure(f) == original, "凭据已变化，拒绝删除"
            )
            f.unlink()
            c.note("当前本机账号已删除，开机拨号和巡检恢复均已暂停")
        else:
            c.note("本机账号已停用")
    elif action == "enable":
        c.require(marker().exists(), "账号未停用。临时暂停请使用 vpn connect。")
        if apply:
            enable(p)
        else:
            print("加 --apply 重新连接并恢复原来的开机设置。")
    elif action == "edit":
        if not apply:
            print("加 --apply 隐藏录入账号与密码。在线修改会重拨。")
            return
        if marker().exists():
            ensure_idle()
            previous = c.secure(f)
            raw = m.prompt()
            try:
                m.write_cred(f, raw)
            except BaseException:
                c.save(f, previous)
                raise
            c.note("已更新停用账号，使用 user enable --apply 验证拨号")
        else:
            m.edit(p)
    else:
        raise c.Error("查看 zjunet-ng user --help")
