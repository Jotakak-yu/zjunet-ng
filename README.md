# zjunet-ng

浙江大学实验室有线校园网管理工具。保留 [QSCTech/zjunet](https://github.com/QSCTech/zjunet) 的常用命令习惯。适用于 Debian 12、systemd 252、NetworkManager、单物理默认网关、单个 CHAP L2TP 连接和 ppp0。暂不支持 WLAN、叠加多拨或共享其他 VPN 的 xl2tpd 实例。

## 安装和状态

```bash
sh build.sh
sudo dpkg -i ./zjunet-ng_0.1.0_all.deb
zjunet-ng
zjunet-ng status
zjunet-ng doctor --json
zjunet-ng route
```

先用 apt-get -s install ./zjunet-ng_0.1.0_all.deb 查看缺失依赖，避免在没有维护窗口时升级系统组件。此包不安装旧版脚本，不覆盖 /usr/bin/zjunet，安装时不开启巡检、不启动拨号。无参数进入菜单。修改系统需使用 sudo，凭据只在受信任终端中隐藏输入。原项目的历史代码在 legacy/，只供比对，不要运行其安装器或账号命令。

## 选择一条路径

**已有加密原生连接**。adopt 适配单个 zju-l2tp-* LAC、autodial 和 redial 均开启、pppoptfile 为 /run/credentials/xl2tpd.service/ppp、systemd drop-in 引用 /etc 下的加密 ppp 凭据、校园路由已持久化的主机。它检查运行时凭据与密文、进程、HTTPS 和路由，只写 NG 管理记录，不重连。已接管的机器不要再运行 migrate。

```bash
sudo zjunet-ng adopt
sudo zjunet-ng adopt --apply
sudo zjunet-ng verify
sudo zjunet-ng watch safe
sudo zjunet-ng watch status
```

**从已登录的官方 Debian zjunet 迁移**。先检查现有 LAC、原版 0600 单账号 peer、网关、所有候选校内路由、SSH 回程及策略路由。先看计划，维护窗口中才执行第二条，迁移会重拨。程序拒绝多 LAC、自定义 PPP 选项和未知凭据格式。密码限英文字母和数字。迁移在本机创建加密备份并预设 6 分钟 systemd 回滚任务，验证实际新连接后才删除原始明文 peer。旧包单独清理。临时回滚不能覆盖断电、系统卡死或并发管理员修改，必须保留独立管理入口。建议从持久终端执行。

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

## 账号和运维

- `sudo zjunet-ng user list` 只显示单账号加密状态。user add 等同 init。user edit --apply 将使用新凭据重拨，失败尝试恢复。user delete --apply 仅允许已停用的 NG 新建账号。外部接管的账号由原配置所有者管理。
- `sudo zjunet-ng vpn connect` 支持简写 v -c。disconnect --apply 或 v -d --apply 会停止 PPP 并暂停巡检恢复。reconnect --apply 会重拨。auto on/off 管理开机启动，暂停与开机设置分开。
- `sudo zjunet-ng logs` 查看脱敏管理记录。backup 创建本机凭据及配置单槽快照。rollback credentials --apply 将恢复上一个密文并重拨，要求 LAC 未被外部修改。
- 主机密钥、密文和备份不得复制到其他主机。root、等效 Docker 管理员和持有完整备份的人仍需可信。该方案没有增加 IPsec。

## 清理及撤销

保留官方 zjunet_0.3.3-6_all.deb，用 `sudo zjunet-ng cleanup --deb ./zjunet_0.3.3-6_all.deb` 预检，通过后加 --apply。仅支持固定摘要的官方包。比对包内文件、维护脚本和依赖，检查常见任务引用，拒绝未迁移明文 peer 和手工安装。确认新链路后用 dpkg 仅清除旧包，归档匹配的旧日志和单用途源文件，保留独立回滚包。未知文件、用户自定义任务、历史审计和共享 APT 密钥不自动删除。不能保证清除历史备份中的明文。

按需单独使用 `sudo zjunet-ng rollback TYPE --apply`。legacy 恢复已归档的原 deb 与残留文件。adopt 仅解除外部配置登记。migration 回退 NG 创建的拨号与追加的路由，会中断外网，恢复旧账号时会重建 0600 明文文件。需要原版时先恢复 legacy。回退后保留受限备份，重复部署前须核对归档。包卸载前应解除接管或回退迁移，勿直接删除运行中的 PPP 钩子。

## 测试与授权

在 Debian 中执行 `python3 -I tests/test_ng.py`。以普通用户执行 `bash tests/dpkg-sandbox.sh 新版.deb 原版.deb` 可在隔离根目录验证包生命周期，依赖检查需另用 apt-get -s 进行。模拟通过不能替代目标机的实际验证。

基于上游 ff6ed1a 的命令入口改写，保留原版权和 GPL-3.0-or-later 授权。详见 LICENSE.md。项目参考 [xl2tpd](https://manpages.debian.org/bookworm/xl2tpd/xl2tpd.conf.5.en.html) 和 [systemd-creds](https://manpages.debian.org/bookworm/systemd/systemd-creds.1.en.html)。
