# Changelog

## 0.3.0

- 将单一全国家账号网关拆分为 systemd 模板实例 `multicountry-gateway@CC.service`，每个国家独立监听、维护会话和重启。
- 共享 sing-box 为每个有有效手动选择节点的国家生成私有 SOCKS5 inbound；外部入口全部停用时仍保留内部上游。
- 新增国家网关控制器，按国家生成独立配置，校验启用入口端口冲突、wildcard/具体地址重叠和 TCP bind 可用性。
- Web 修改端口或启停入口时，只同步并重启目标国家网关；配置/启动失败时恢复原国家配置，并由 Web 尝试回滚数据库入口设置。
- 节点配置重新生成时，仅在共享 sing-box 正在运行时重启它；未运行时只生成配置，不自动启动。
- 访问范围切换统一更新各国家监听地址，不重启共享 sing-box。
- 网关进程按国家清理自己的在线会话，避免一个国家实例启动/退出时清除其他国家的在线统计。
- 安装器增加国家网关模板和受限 root helper，并将其纳入安装回滚备份；安装过程不自动启动代理服务。
- 增加离线测试，覆盖国家上游保留、国家配置隔离及 TCP 监听地址冲突。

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
- Added configurable default country proxy port allocation.
- Expanded offline smoke coverage for access-mode binding and configured port allocation.
