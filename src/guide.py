# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared command catalogue for the terminal UI, help, and compatibility guide."""

import os, sys
import core as c

ALIASES = {
    "u": "user",
    "v": "vpn",
    "r": "route",
    "d": "dns",
    "w": "wlan",
    "a": "all",
    "usage": "help",
    "-v": "version",
    "--version": "version",
}
OLD = """原版用法对照  ·  左侧为旧版命令，不会执行

  zjunet user add / edit / list       → user add / edit / list（单账号）
  手改 xl2tpd.conf 停用或删除         → user disable / enable / delete
  zjunet vpn -c  或 v connect         → vpn connect 或 v -c
  zjunet vpn -d  或 v disconnect      → vpn disconnect --apply 或 v -d --apply
  zjunet route  或 r                  → route 查看，route repair 预检默认路由
  zjunet dns [IP]  或 d [IP]          → dns [IP] 只测试，不改 resolv.conf
  zjunet wlan connect / disconnect    → 未支持，旧 WLAN 认证接口已弃用
  zjunet wlan disable                 → 无需操作，NG 不启动 WLAN
  zjunet all -c / -d                  → 未支持无线叠加或多拨，不自动改为 VPN
  zjunet -v / --version               → version 或 -v

右侧加前缀 zjunet-ng。无 sudo 管本人，sudo 管整机。个人拨号须加 --apply。
示例  zjunet-ng u list    ｜    zjunet-ng v -c --apply
查看  zjunet-ng user --help    ｜    zjunet-ng help vpn
"""
# command, description, execution class (read, admin, preview/apply, menu-only help)
GROUPS = {
    "status": (
        "状态与诊断",
        [
            ("status", "查看服务、出口及凭据状态", "read"),
            ("doctor", "测试 PPP 上的双站 HTTPS", "read"),
            ("route", "查看路由与默认出口", "read"),
            ("route repair", "只补回缺失的 PPP 默认路由", "apply"),
            ("route protect", "启用 networkd 拨号服务器防回送保护", "apply"),
            ("route unprotect", "撤销拨号服务器专用路由及载波设置", "apply"),
            ("dns", "测试系统 DNS，不修改设置", "read"),
            ("dns IP", "指定 DNS 服务器查询，需 dig", "ip"),
            ("verify", "比对运行凭据、网络和服务", "admin"),
            ("logs", "查看脱敏管理事件", "admin"),
            ("version", "显示版本号", "read"),
        ],
    ),
    "user": (
        "账号管理  ·  u",
        [
            ("user list", "查看脱敏账号、来源和启用状态", "admin"),
            ("user add", "首次配置或删除后重新添加", "apply"),
            ("user edit", "更换账号或密码，在线时重拨", "apply"),
            ("user disable", "停用并断网，保留凭据", "apply"),
            ("user enable", "恢复账号、连接和原开机设置", "apply"),
            ("user delete", "删除当前本机账号并停拨", "apply"),
        ],
    ),
    "vpn": (
        "有线拨号  ·  v",
        [
            ("vpn connect", "连接，已在线时保持原会话  (-c)", "admin"),
            ("vpn disconnect", "临时断开并暂停巡检恢复  (-d)", "apply"),
            ("vpn reconnect", "立即断开并重新拨号", "apply"),
            ("vpn restore", "切回原有拨号账号，会中断外网", "apply"),
            ("auto on", "打开开机拨号", "admin"),
            ("auto off", "关闭开机拨号，不立即断线", "admin"),
        ],
    ),
    "watch": (
        "自动巡检",
        [
            ("watch status", "模式、连续次数与退避", "admin"),
            ("watch check", "预测下一步动作，仅读取", "admin"),
            ("watch observe", "仅记录，保留原生重拨", "admin"),
            ("watch safe", "修复缺路由或已消失的连接", "admin"),
            ("watch rescue", "允许重拨疑似卡死的会话", "apply"),
            ("watch off", "停用巡检定时器", "admin"),
        ],
    ),
    "init": (
        "初始化与迁移",
        [
            ("init", "新建单账号配置，核对校内网段", "deploy"),
            ("adopt", "无损登记已加密的原生连接", "apply"),
            ("migrate", "迁移原版明文配置，执行会重拨", "deploy"),
            ("cleanup", "校验旧包后清理，需 --deb 文件", "deb"),
        ],
    ),
    "backup": (
        "备份与回退",
        [
            ("backup", "创建本机快照，覆盖上一个快照", "admin"),
            ("rollback credentials", "恢复上一份凭据并重拨", "apply"),
            ("rollback adopt", "解除接管，保留当前原生拨号", "apply"),
            ("rollback migration", "回退迁移或初始化，可能断网", "apply"),
            ("rollback legacy", "恢复归档的旧包及残留文件", "apply"),
        ],
    ),
}
EXTRA = {
    "user": "删除前先运行 sudo zjunet-ng user delete 预览。确认后加 --apply。\\n停用可恢复，删除仅移除当前密文，已有备份保留。支持接管、迁移和新建账号。\\n只管理单个有线账号。替换账号用 edit，删除后用 add，无需手改配置。",
    "vpn": "例如 sudo zjunet-ng v -c 或 sudo zjunet-ng v -d --apply。\\n临时断开不改变开机设置。跨重启停用请使用 user disable。",
    "init": "可使用 --lns IPv4 和可重复的 --campus-route CIDR。\\n示例  sudo zjunet-ng init --lns 192.0.2.9 --campus-route 192.0.2.0/24\\n清理示例  sudo zjunet-ng cleanup --deb ./zjunet_0.3.3-6_all.deb\\n先不加 --apply 预检。migrate 会中断网络，已接管主机不要重复迁移。",
    "status": "status、route、doctor 可加 --json。示例  zjunet-ng dns 10.10.0.21\\nroute repair 不覆盖其他出口，不会重建所有校内静态路由。",
    "watch": "推荐 sudo zjunet-ng watch safe。rescue 可能中断现有连接。",
    "backup": "回退需明确给出类型并加 --apply。先核对快照，避免覆盖当前配置。",
}


PERSONAL = {
    "user": (
        "个人账号  ·  u",
        [
            ("user list", "查看本人脱敏账号", "read"),
            ("user list --full", "仅本人可看自己的完整账号名", "read"),
            ("user add", "隐藏输入并保存本人的加密账号", "self"),
            ("user edit", "修改本人的账号或密码", "self"),
            ("user disable", "停用本人账号，保留凭据", "self"),
            ("user enable", "启用本人账号，不主动拨号", "self"),
            ("user delete", "删除本人的本机账号密文", "self"),
        ],
    ),
    "vpn": (
        "个人拨号  ·  v",
        [
            ("vpn status", "查看共享出口是否空闲", "read"),
            ("vpn connect", "空闲时用本人账号为全机拨号并设为首选 (-c)", "self"),
            ("vpn switch", "持续故障时换到本人账号并设为首选", "self"),
            ("vpn disconnect", "退出本人共享，尝试恢复原有账号 (-d)", "self"),
            ("vpn reconnect", "重拨整机基础连接", "apply"),
            ("auto on", "开启系统拨号自启", "admin"),
            ("auto off", "关闭系统拨号自启", "admin"),
        ],
    ),
}


def groups():
    if os.geteuid() == 0:
        return GROUPS
    return {**GROUPS, **PERSONAL}


def helptext(topic=None):
    topic = ALIASES.get(topic, topic)
    if topic in ("legacy", "wlan", "all"):
        return OLD
    lines = [
        "ZJUNET NG  " + c.VERSION + "    浙江大学 · 有线校园网",
        "用法  zjunet-ng <命令> [选项]   ｜   sudo zjunet-ng 进入管理菜单",
        "标 * 为管理员操作。省略 --apply 不执行标有该选项的变更。",
        "管理员模式 · 操作整机共享配置"
        if os.geteuid() == 0
        else "个人模式 · 不加 sudo 只管理自己。sudo 下 user 和 vpn 管理整机。",
    ]
    found = False
    for group, (title, rows) in groups().items():
        if (
            topic
            and topic != group
            and not any(row[0].split()[0] == topic for row in rows)
        ):
            continue
        found = True
        lines.append("\n" + title)
        for cmd, desc, mode in rows:
            text = (
                cmd
                + (" --deb FILE" if mode == "deb" else "")
                + (" --apply" if mode in ("apply", "deploy", "deb", "self") else "")
            )
            lines.append(
                f"  {' ' if mode in ('read', 'ip', 'self') else '*'} {text:<35} {desc}"
            )
        if topic:
            if os.geteuid() != 0 and group in PERSONAL:
                lines.append(
                    "\n个人凭据由本人管理，供全机使用时不可编辑或删除。退出用 vpn disconnect --apply。\n故障至少 5 分钟后可用 vpn switch --apply，验证成功后全机共享且重启仍优先。\n健康时不可抢占。管理命令请看 sudo zjunet-ng "
                    + group
                    + " --help。"
                )
            else:
                lines.append("\n" + EXTRA[group].replace("\\n", "\n"))
    c.require(found, "未知分组，请用 zjunet-ng --help 查看")
    lines.append(
        "\n旧版对照  zjunet-ng help legacy   ｜   分组帮助  zjunet-ng user --help"
    )
    if not topic:
        lines.append("原版 wlan / all 未启用，dns 只检测，route 默认只读。")
    return "\n".join(lines)


def menu(group=None):
    entries = groups()
    keys = list(entries)
    while True:
        if group is None:
            print("\nZJUNET NG  " + c.VERSION + "    浙江大学 · 有线校园网")
            print(
                "管理员 · 整机配置"
                if os.geteuid() == 0
                else "个人 · 本人账号和会话，无需 sudo"
            )
            for i, key in enumerate(keys, 1):
                title, rows = entries[key]
                print(
                    f"  {i}  {title}    "
                    + "  ".join(x[0].split()[-1] for x in rows if x[1] and x[2] != "ip")
                )
            print("  7  原版用法对照    8  全部命令及参数    0  退出")
            value = input("选择分组  ").strip()
            if value in ("", "0"):
                sys.exit()
            if value in ("7", "8"):
                print(OLD if value == "7" else helptext())
                continue
            if value not in [str(n) for n in range(1, len(keys) + 1)]:
                continue
            group = keys[int(value) - 1]
        title, rows = entries[group]
        print("\n" + title)
        for i, (cmd, desc, mode) in enumerate(rows, 1):
            print(f"  {i}  {cmd:<23} {desc}")
        value = input("输入序号，? 查看完整命令，0 返回，回车退出  ").strip()
        if value == "?":
            print(helptext(group))
            continue
        if not value:
            sys.exit()
        if value == "0":
            group = None
            continue
        if value not in [str(n) for n in range(1, len(rows) + 1)]:
            continue
        cmd, desc, mode = rows[int(value) - 1]
        if mode not in ("read", "ip", "self") and os.geteuid() != 0:
            print("管理操作需要 sudo。运行 sudo zjunet-ng 或查看下面的命令。")
            print(helptext(group))
            continue
        args = cmd.split()
        if mode == "self":
            word = "DELETE" if cmd == "user delete" else "YES"
            if input(desc + "。输入 " + word + " 确认  ") == word:
                args += ["--apply"]
            else:
                continue
        if mode == "ip":
            args[-1] = input("DNS IPv4 地址  ").strip()
        if mode == "deb":
            args += ["--deb", input("旧版 deb 文件路径  ").strip()]
        if mode == "deploy":
            if cmd == "init":
                args += ["--lns", input("LNS 地址 [10.5.1.9]  ").strip() or "10.5.1.9"]
            for n in input("附加校内网段，用空格分隔，回车跳过  ").split():
                args += ["--campus-route", n]
        if mode in ("apply", "deploy", "deb"):
            if cmd == "user delete":
                import accounts

                accounts.describe(c.managed())
                print("将断开整机外网并删除当前本机密文。保留已有回滚备份。")
                if input("输入 DELETE 确认执行，回车仅预览  ") == "DELETE":
                    args += ["--apply"]
            elif input(desc + "。输入 YES 执行，回车仅查看  ") == "YES":
                args += ["--apply"]
            elif cmd.startswith("rollback ") or cmd in (
                "vpn disconnect",
                "vpn reconnect",
                "watch rescue",
            ):
                print(helptext(group))
                continue
        if mode == "admin" and cmd not in (
            "user list",
            "verify",
            "logs",
            "watch status",
            "watch check",
        ):
            if input(desc + "。输入 YES 执行  ") != "YES":
                continue
        return args


def resolve(args, tty):
    if not args:
        args = menu() if tty else ["status"]
    args[0] = ALIASES.get(args[0], args[0])
    if args[0] in ("--help", "-h", "help") or "--help" in args or "-h" in args:
        topic = (
            (args[1] if len(args) > 1 else None)
            if args[0] == "help"
            else (args[0] if args[0] not in ("-h", "--help") else None)
        )
        print(helptext(topic))
        return None
    if args[0] in ("legacy", "all", "wlan"):
        print(OLD)
        if args[0] != "legacy":
            raise c.Error("已停用的旧功能，未执行任何网络操作")
        return None
    if len(args) == 1 and args[0] in ("user", "vpn", "auto", "rollback"):
        if tty:
            return menu({"auto": "vpn", "rollback": "backup"}.get(args[0], args[0]))
        print(helptext(args[0]))
        return None
    if args[0] == "vpn" and len(args) > 1:
        args[1] = {
            "-c": "connect",
            "-d": "disconnect",
            "c": "connect",
            "d": "disconnect",
        }.get(args[1], args[1])
    if args[0] == "user" and len(args) > 1:
        args[1] = {"del": "delete", "remove": "delete", "rm": "delete"}.get(
            args[1], args[1]
        )
    return args
