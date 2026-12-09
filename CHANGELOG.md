# Changelog

## 0.4.0

- Web 管理后台所有数据列表支持点击列标题升序 / 降序排序，自动识别数字、日期时间和文本，操作列不参与排序。

- 首页继续按地区聚合显示；地区详情增加上游1、上游2等可切换的上游方案管理。
- 每个上游方案可独立选择一条检测成功且出口地区匹配的原始节点；不同方案允许重复选择同一节点。
- 账号数据库增加上游方案绑定字段；新账号可指定上游，已有账号默认兼容上游1，运行时按账号绑定选择 sing-box 私有 inbound。
- sing-box 为每个上游方案创建独立 loopback SOCKS inbound；同一原始节点可由多个方案引用并共享唯一 outbound。
- 每个地区同时支持内部和外部两套独立 SOCKS5/HTTP 入口；默认内网端口段为 30400–30999，外网端口段为 31001–31600，各预留 600 个 TCP 端口，且两段不得重叠。
- 地区详情页分别控制内部/外部端口和启停状态；首页全局模式开关作为批量互斥切换快捷操作保留。
- 扩展分享链接导入：VLESS、VMess、Trojan、Shadowsocks、Hysteria 2、HTTP/HTTPS、SOCKS/SOCKS5、TUIC、AnyTLS，并支持 sing-box 原生 JSON outbounds。
- 增加上游方案健康状态校验、账号绑定保护、默认上游兼容及多上游/同节点重复选择 smoke test。

## 0.3.0

- 将单一全地区账号网关拆分为 systemd 模板实例 `multiregion-gateway@CC.service`，每个地区独立监听、维护会话和重启。
- 共享 sing-box 为每个有有效手动选择节点的地区生成私有 SOCKS5 inbound；外部入口全部停用时仍保留内部上游。
- 新增地区网关控制器，按地区生成独立配置，校验启用入口端口冲突、wildcard/具体地址重叠和 TCP bind 可用性。
- Web 修改端口或启停入口时，只同步并重启目标地区网关；配置/启动失败时恢复原地区配置，并由 Web 尝试回滚数据库入口设置。
- 节点配置重新生成时，仅在共享 sing-box 正在运行时重启它；未运行时只生成配置，不自动启动。
- 访问范围切换统一更新各地区监听地址，不重启共享 sing-box。
- 网关进程按地区清理自己的在线会话，避免一个地区实例启动/退出时清除其他地区的在线统计。
- 安装器增加地区网关模板和受限 root helper，并将其纳入安装回滚备份；安装过程不自动启动代理服务。
- 增加离线测试，覆盖地区上游保留、地区配置隔离及 TCP 监听地址冲突。

## 0.2.1

- 修复 Web 节点导入临时文件写入只读 app 目录的问题，临时文件改存放于 `data/tmp/`。
- 节点池与入口配置生成器的默认输出统一写入 `config/`，不再默认写入只读 `app/`。
- 安装器显式创建权限受控的 `data/tmp/` 目录；保留 systemd `ProtectSystem=strict`。

## 0.2.0

- Added dashboard control for internal-only versus authenticated public gateway access.
- Kept sing-box upstream listeners on loopback; only the account gateway bind address changes.
- Added a root-owned, narrowly sudo-authorized access-mode helper with port checks and config rollback.
- Added installer prompts for HTTPS admin port, proxy port range, and initial access mode.
- Added dedicated Apache TLS vhost generation without taking over port 443 or changing the existing site's DocumentRoot.
- Added timestamped install backups, rerun-safe preservation of data/secrets, and rollback handling.
- Added configurable default region proxy port allocation.
- Expanded offline smoke coverage for access-mode binding and configured port allocation.
