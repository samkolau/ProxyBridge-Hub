# Changelog

## 0.2.0

- Added dashboard control for internal-only versus authenticated public gateway access.
- Kept sing-box upstream listeners on loopback; only the account gateway bind address changes.
- Added a root-owned, narrowly sudo-authorized access-mode helper with port checks and config rollback.
- Added installer prompts for HTTPS admin port, proxy port range, and initial access mode.
- Added dedicated Apache TLS vhost generation without taking over port 443 or changing the existing site's DocumentRoot.
- Added timestamped install backups, rerun-safe preservation of data/secrets, and rollback handling.
- Added configurable default country proxy port allocation.
- Expanded offline smoke coverage for access-mode binding and configured port allocation.


## 0.2.1

- 修复 Web 节点导入临时文件写入只读 app 目录的问题，临时文件改存放于 `data/tmp/`。
- 节点池与入口配置生成器的默认输出统一写入 `config/`，不再默认写入只读 `app/`。
- 安装器显式创建权限受控的 `data/tmp/` 目录；保留 systemd `ProtectSystem=strict`。
