# zjunet-ng

浙江大学实验室有线校园网管理工具。保留 [QSCTech/zjunet](https://github.com/QSCTech/zjunet) 的常用命令习惯。适用于 Debian 12、systemd 252、NetworkManager 或简单静态 systemd-networkd（仅在线迁移）、单物理默认网关、单个 CHAP L2TP 连接和 ppp0。暂不支持 WLAN、叠加多拨或共享其他 VPN 的 xl2tpd 实例。

## 0.3.5 更新

- [Windows 图形控制台](gui/README.md) 在本机通过 SSH 管理多台服务器，支持真实流量趋势、外网诊断、个人账号和共享拨号操作。服务器无需开放网页端口。
- 已启用 route protect 的 networkd 迁移主机在断线后若重新出现迁移前的 Gateway= 路由，safe 和 rescue 会核对原始快照、网卡、网关、地址、目标网段和配置摘要，再补回有线路由。确认备用网关已就位后才删除同设备、同网关的旧静态 metric 0 默认路由。无法确认时保留冲突并报告原因。
- 管理员暂停期间禁止空闲拨号。当前提供共享出口的用户即使遇到物理断线也可申请退出，撤销个人首选后才尝试恢复原有账号。回退凭据保留当前巡检模式，迁移回退先校验快照与受管配置。

## 安装和状态

### 共享出口与个人权限

**校园网账号没有管理员等级。** sudo 是 Linux 的管理权限。每个独立 Linux 登录用户可保存一个个人账号，整机同时使用一个外网出口。原有拨号账号是接管或初始化时的整机配置，NG 不推断它归哪个 Linux 用户所有。不加 sudo 管本人凭据。加 sudo 维护原有配置、路由和服务。管理员先完成原生配置和接管，再一次性启用本机服务和安全巡检。

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now zjunet-ng-members.socket
sudo zjunet-ng watch safe
```

普通用户可直接运行 `zjunet-ng user` 或 `zjunet-ng vpn` 选择菜单。常用命令如下，管理操作省略 --apply 可以预览。

| 个人命令（不加 sudo） | 效果 |
|---|---|
| `zjunet-ng user add --apply` | 隐藏录入本人的账号和密码，保存在本机，不拨号 |
| `zjunet-ng user list` | 只看本人账号，默认脱敏，追加 --full 可查看完整账号名，密码始终不显示 |
| `zjunet-ng user edit --apply` | 修改自己的离线凭据 |
| `zjunet-ng user disable --apply` / `user enable --apply` | 仅停用、启用自己的凭据 |
| `zjunet-ng user delete --apply` | 删除本人的本机密文，不需要编辑文件。在线时先断开自己的会话 |
| `zjunet-ng vpn status` | 查看共享出口来源、故障证据、冷却期或最近的换号结果 |
| `zjunet-ng vpn connect --apply` | 仅在出口空闲且基础配置允许时申请使用本人账号 |
| `zjunet-ng vpn switch` | 预览故障换号，查询当前是否满足条件 |
| `zjunet-ng vpn switch --apply` | 确认愿意持续为全机提供网络，故障门槛达到后才申请换号 |
| `zjunet-ng vpn disconnect --apply` | 仅本人能退出自己的共享，尝试恢复原有拨号账号。会中断外网 |

原版 vpn connect 枚举所有已配置的 LAC 并尝试将匹配的 PPP 接口加入等权多路径路由。NG 不做多拨或流量聚合，只维护一个共享出口。个人账号只归本人增删改查，成为首选后仍可查看，修改或删除之前要先退出共享。健康时不能抢占，账号不会因其他人保存凭据而自动被选中。

- **先修复再换号。** 需要 xl2tpd 自启、巡检 safe 或 rescue 和可用的物理网卡及校内路由。只有链路持续消失、认证连续失败或有多重证据表明 PPP 已卡死时才计时。至少 6 次独立巡检且跨越 5 分钟才能换到申请人自己的账号。单站异常、单纯 DNS 故障、路由缺失、物理断线或手动暂停不会单独触发换号。重启、证据变化和采样间断会清零。普通用户无法指定别人的凭据。
- **先验证再保存。** 使用独立的一次性 systemd 任务串行处理，受理不等于成功。用 vpn status 看结果。先用 /run 下的临时引用试拨，验证网络、出口和真实运行凭据后才写入开机首选。始终保留原有密文，失败尝试恢复之前的引用。换号会重拨，不能无缝保留已有 TCP 会话。个人提供者退出 SSH 后以及服务器重启后，仍由全机共享其额度。
- **失效回退。** 最近验证成功的个人账号优先。连续故障至少 10 分钟后尝试原有账号。如果试拨也失败，保留上次验证成功的首选。每次试拨后冷却 10 分钟，不遍历其他用户的凭据。提供者主动退出时移除首选，即使原有账号无法联网也不强制继续使用退出者的凭据。管理员可在维护窗口用 `sudo zjunet-ng vpn restore --apply` 主动收回。维护前应关闭个人入口并检查首选状态，卸载或降级前应先恢复原有配置。

服务仅监听本机 Unix 套接字。连接权限与操作授权分离。服务从 SO_PEERCRED 读取实际 UID，再核对登录 UID、/etc/passwd、UID_MIN 至 UID_MAX 和可登录 shell。禁止客户端指定 UID、单元名、文件路径、任意 PPP 指令和 LNS。共享同一 Linux UID 的人没有彼此隔离。移交或复用系统 UID、账号名和家目录前应先清理该用户的个人账号。root、等效 Docker 管理员及整机备份保管者仍需可信。停用个人入口用 `sudo systemctl disable --now zjunet-ng-members.socket`，它不会清除账号或中断现有会话。

`zjunet-ng --help` 按功能分组列出命令。输入 `zjunet-ng help legacy` 查看上游参数对照。输入 `zjunet-ng user --help`、`zjunet-ng vpn --help` 或 `zjunet-ng watch --help` 查看分组示例。交互菜单中按 `?` 查看该组完整命令，按 `0` 返回。

| 原版 | NG 0.3 |
|---|---|
| user / u | add、list、edit，新增 disable、enable、delete（别名 del、rm、remove） |
| vpn / v | connect / -c、disconnect / -d、reconnect。断开和重拨需要 --apply |
| route / r | 查看出口。管理员可用 route repair 预检，--apply 仅补回缺失的默认路由 |
| dns / d [IP] | 只检查系统 DNS 或指定的服务器，不再覆盖 resolv.conf。指定 IP 需要 dig |
| wlan / w、all / a | 只显示旧用法与限制，不做无线认证、叠加或隐式拨号 |
| version / -v / --version | 显示软件版本 |

```bash
sh build.sh
sudo dpkg -i ./zjunet-ng_0.3.5_all.deb
zjunet-ng
zjunet-ng status
zjunet-ng doctor --json
zjunet-ng route
```

先用 apt-get -s install ./zjunet-ng_0.3.5_all.deb 查看缺失依赖，避免在没有维护窗口时升级系统组件。此包不安装旧版脚本，不覆盖 /usr/bin/zjunet，安装时不开启巡检、不启动拨号。无参数进入菜单。修改系统需使用 sudo，凭据只在受信任终端中隐藏输入。原项目的历史代码在 legacy/，只供比对，不要运行其安装器或账号命令。

## 选择一条路径

**已有加密原生连接**。adopt 适配单个 zju-l2tp-* LAC、autodial 和 redial 均开启、pppoptfile 为 /run/credentials/xl2tpd.service/ppp、systemd drop-in 引用 /etc 下的加密 ppp 凭据、校园路由已持久化的主机。它检查运行时凭据与密文、进程、HTTPS 和路由，只写 NG 管理记录，不重连。已接管的机器不要再运行 migrate。

```bash
sudo zjunet-ng adopt
sudo zjunet-ng adopt --apply
sudo zjunet-ng verify
sudo zjunet-ng watch safe
sudo zjunet-ng watch status
```

**从已登录的官方 Debian zjunet 迁移**。先检查现有 LAC、原版 0600 单账号 peer、网关、所有候选校内路由、SSH 回程及策略路由。先看计划，维护窗口中才执行第二条，迁移会重拨。程序拒绝多 LAC、自定义 PPP 选项和未知凭据格式。新输入的密码支持 1 至 128 位可见 ASCII 字符，排除空白、引号、反斜杠和 #。迁移已登录的单字段密码时保留原始字节，包括字段内部已有的 #，沿用旧 PPP 的解析行为。对于 systemd-networkd 管理的单个静态网卡，migrate 会核对当前生效的 .network 文件与实际路由。已有匹配路由时保留原文件，只有简单 Gateway 配置时才写入现有网段及 metric 600 的备用网关。保留原文件快照，不重载网络服务。请另行核对自定义钩子及定时任务。

迁移在本机创建加密备份并预设 6 分钟 systemd 回滚任务，验证实际新连接后才删除原始明文 peer。旧包单独清理。临时回滚不能覆盖断电、系统卡死或并发管理员修改，必须保留独立管理入口。建议从持久终端执行。

```bash
sudo zjunet-ng migrate
sudo zjunet-ng migrate --apply
sudo zjunet-ng verify
sudo zjunet-ng watch safe
```

**全新配置**。先准备有线 NetworkManager 配置和足够覆盖 LNS、SSH、校内 DNS 的网段，确认没有其他 PPP 服务在用。init 只接受未启用且无既有 LAC 配置的实例。下例为文档地址，须用本机验证的值替换，可重复指定 --campus-route。核对计划后再加 --apply。

```bash
sudo zjunet-ng init --lns 192.0.2.9 --campus-route 192.0.2.0/24
```

迁移和初始化将现有经物理网关的非默认路由及显式提供的网段纳入候选，需人工复核。无需替换 DNS 或关闭代理。若钩子发现活动网络与登记信息不一致，它会跳过默认路由操作。

## 自动恢复

原生 xl2tpd 先负责 30 秒重拨，pppd 用 LCP 检测断线。可选 systemd timer 大约每分钟执行一次短任务。目标站点为 Debian 和百度，探测强制走 PPP，不使用 HTTP 代理。没有常驻 Python 进程。

| 管理命令（sudo） | 行为 |
| --- | --- |
| zjunet-ng watch observe | 只记录状态变化 |
| zjunet-ng watch safe | 物理路径正常时，连续两次缺失默认路由只尝试添加。连续四次无 PPP 接口且无 pppd 才尝试重启失联的 xl2tpd |
| zjunet-ng watch rescue --apply | 额外允许对已建立但疑似卡死的连接重拨。两站均无 HTTP 响应、DNS 可用、两次独立 IP 的 TCP 连接均失败、接收字节数和 PID 持续不变，累计七轮后才考虑。仍可能误判，默认不开 |
| zjunet-ng watch check | 单次只读诊断 |
| zjunet-ng watch off | 停用 timer，保留原生重拨 |

巡检采用 5、10、20、40、60 分钟退避，三轮健康后重置。凭据错误、停费、网线故障和上游故障需另外处理。巡检不能保证永不掉线。手动断开请使用本工具，避免外部停止服务后被误认为故障。

## 原有拨号账号与整机运维（sudo）

- `sudo zjunet-ng user list` 显示脱敏账号、启用状态及配置来源。新建、迁移、接管的单账号均可管理。user edit --apply 在线时重拨并验证，失败尝试恢复。停用时只更新密文。
- `sudo zjunet-ng user disable` 预览停用，追加 --apply 停止整机外网拨号并禁止自动恢复。user enable --apply 使用原账号重连，恢复原开机策略。
- `sudo zjunet-ng user delete` 只预览。追加 --apply 会先停拨、关闭开机拨号，确认会话结束后移除本机当前密文。不会注销学校账号或清除已存在的回滚备份。保留网络模板，使用 user add --apply 重新录入和验证。需要临时停用请用 disable。无需手改 xl2tpd.conf。
- `sudo zjunet-ng vpn connect` 支持简写 v -c。disconnect --apply 或 v -d --apply 会停止 PPP 并暂停巡检恢复。reconnect --apply 会重拨。auto on/off 管理开机启动，暂停与开机设置分开。
- `sudo zjunet-ng logs` 查看脱敏管理记录。backup 创建本机凭据及配置单槽快照。rollback credentials --apply 将恢复上一个密文并重拨，要求 LAC 未被外部修改。
- 主机密钥、密文和备份不得复制到其他主机。root、等效 Docker 管理员和持有完整备份的人仍需可信。该方案没有增加 IPsec。

## 清理及撤销

保留官方 zjunet_0.3.3-6_all.deb，用 `sudo zjunet-ng cleanup --deb ./zjunet_0.3.3-6_all.deb` 预检，通过后加 --apply。仅支持固定摘要的官方包。比对包内文件、维护脚本和依赖，检查常见任务引用，默认拒绝未迁移明文 peer 和手工安装。显式指定 cleanup --keep-inactive 时仅允许原位保留其他 root 私有的旧 peer，文件仍为明文，不加入账号池。确认新链路后用 dpkg 仅清除旧包，归档匹配的旧日志和单用途源文件，保留独立回滚包。未知文件、用户自定义任务、历史审计和共享 APT 密钥不自动删除。不能保证清除历史备份中的明文。

按需单独使用 `sudo zjunet-ng rollback TYPE --apply`。legacy 恢复已归档的原 deb 与残留文件。adopt 仅解除外部配置登记。migration 回退 NG 创建的拨号与追加的路由，会中断外网，恢复旧账号时会重建 0600 明文文件。需要原版时先恢复 legacy。回退后保留受限备份，重复部署前须核对归档。包卸载前应解除接管或回退迁移，勿直接删除运行中的 PPP 钩子。

## 测试与授权

在 Debian 中执行 `python3 -IB -m unittest discover -s tests`。以普通用户执行 `bash tests/dpkg-sandbox.sh 新版.deb 原版.deb` 可在隔离根目录验证包生命周期，依赖检查需另用 apt-get -s 进行。tests/isolated-members.sh 和 tests/isolated-linux.sh 使用私有 Linux 命名空间，只在可丢弃的构建环境以 root 运行。模拟通过不能替代目标机的实际验证。

基于上游 ff6ed1a 的命令入口改写，保留原版权和 GPL-3.0-or-later 授权。详见 LICENSE.md。项目参考 [xl2tpd](https://manpages.debian.org/bookworm/xl2tpd/xl2tpd.conf.5.en.html) 和 [systemd-creds](https://manpages.debian.org/bookworm/systemd/systemd-creds.1.en.html)。


## 0.3.4 静态 networkd 的 L2TP 路由保护

适用于已通过 migrate 接管的单网卡静态配置。升级软件包后，管理员可执行 `sudo zjunet-ng route protect` 预检，确认后加 `--apply`。仅安装软件包不改变路由。

- 仅对拨号服务器的 IPv4 地址增加两条 /32 路由。有线网关的优先级为 10，不可达后备路由的优先级为 32760。网卡断开且有线路由消失时，后备路由阻止隧道流量落入 PPP 默认出口。既有同目标主机路由、不同网关、配置变化等冲突需要人工核查。请独立确认其他策略路由、管理通道和防火墙，主机路由不覆盖其他路由表。
- 启用 zjunet-ng-path.service 以在下次开机拨号前检查路由。没有现成 IgnoreCarrierLoss 设置时写入网络文件对应的 90-zjunet-ng.conf，设置为 15s。不会主动重载 networkd，载波宽限需等网络服务下次加载。不要仅为测试中断生产网卡。
- PPP 上线和 safe、rescue 巡检会核验载波、静态配置、地址及网关选路，补回缺失的受管路由。只执行 add，不替换冲突路由。近期内核递归会触发记录及选路检查，保留已建立的连接。持续 check-lan 会记录原因并按轮次重复提示。仅 observe 不执行定时修复。停用巡检不会自动移除独立的防回送保护。
- 检查 `sudo zjunet-ng doctor --json` 的 lns_guard 和 lns_path，以及 `sudo zjunet-ng watch status`。撤销使用 `sudo zjunet-ng route unprotect --apply`，需在原有线路由完备时执行。回退迁移或降级前请先撤销。载波设置的撤销在 networkd 下次加载时生效。
- 可在支持用户命名空间的 Debian 上以普通用户运行 `bash tests/isolated-path.sh` 验证丢失路径、恢复、路由冲突与撤销。
