# ProxyBridge Hub

**多协议代理桥接与流量中转管理平台**  
*Multi-Protocol Proxy Gateway*

[简体中文](README.md) · [English](README.en.md)

ProxyBridge Hub 是一个面向 Ubuntu 服务器的多协议代理网关与流量中转管理平台。它用于统一管理 VLESS、VMess、Trojan、Shadowsocks、Hysteria 2、TUIC、AnyTLS 等上游节点，并支持 HTTP/HTTPS、SOCKS/SOCKS5 代理 URI；也支持导入 sing-box 原生 JSON 配置中的 outbounds。节点按地区组织，并可在每个地区内配置多条可选上游线路。客户端通过独立的 SOCKS5 / HTTP 账号入口接入，由账号绑定的上游配置决定实际出口。

项目重点是**统一入口、按地区管理、多上游线路、账号隔离和独立监听控制**，并不是把一种代理协议转换成另一种代理协议。

> 当前项目主要面向有 Linux / Ubuntu 服务器运维经验的使用者。安装器会创建系统用户、systemd 服务和必要的系统配置，请先阅读安全说明及安装限制。

## 目录

- [主要功能](#主要功能)
- [工作架构](#工作架构)
- [安全说明](#安全说明)
- [系统要求](#系统要求)
- [安装前准备](#安装前准备)
- [安装步骤](#安装步骤)
- [首次使用流程](#首次使用流程)
- [端口分配规则](#端口分配规则)
- [服务说明](#服务说明)
- [Web 管理后台访问方式](#web-管理后台访问方式)
- [已有安装的启动与权限检查](#已有安装的启动与权限检查)
- [升级与迁移限制](#升级与迁移限制)
- [测试](#测试)
- [GeoLite2 数据库与许可](#geolite2-数据库与许可)
- [English documentation](README.en.md)

## 主要功能

- **多协议上游节点**：分享链接支持 VLESS、VMess、Trojan、Shadowsocks、Hysteria 2、HTTP/HTTPS、SOCKS/SOCKS5、TUIC、AnyTLS；另支持导入 sing-box 原生 JSON 配置中的 outbounds。
- **节点检测与地区识别**：检测节点可用性，并使用 GeoLite2 数据识别出口地区；无法识别地区的成功节点可手动归类。
- **地区分组管理**：按 US、JP、SG、HK、TW、AE、MY、BR、VN 等地区组织节点和代理入口。
- **多上游线路**：每个地区可以配置多条上游线路（上游1、上游2……），每条线路可选择一个已检测成功的节点。
- **账号与线路绑定**：创建 SOCKS5 / HTTP 代理账号，并为账号指定上游线路。
- **双监听模式**：每个地区可分别启用内网监听和公网监听；两种模式可以同时工作。
- **独立协议开关**：每个地区的 SOCKS5、HTTP 监听可独立启用或停用。
- **Web 管理后台**：通过网页导入节点、管理地区、配置线路和账号、查看监听状态。
- **列表排序**：后台各类数据表格支持点击列标题升序 / 降序排列，自动识别数字、日期时间和文本；操作列不参与排序。
- **共享 sing-box 上游进程**：各地区网关复用一个 sing-box 服务，减少重复进程。

## 工作架构

整体流量路径：

`客户端 → 地区 SOCKS5 / HTTP 账号入口 → 账号绑定的上游线路 → sing-box → 实际代理节点`

- sing-box 的上游入站只绑定在 `127.0.0.1`，不会直接暴露给局域网或公网。
- 地区网关负责接收客户端 SOCKS5 / HTTP 请求，并校验每个账号的用户名和密码。
- 账号密码以 PBKDF2 哈希形式保存在账号数据库中。
- 每个地区拥有独立的网关服务和监听端口；一个地区的监听调整不会要求重启其他地区网关。
- 每个账号可绑定一个上游配置；未显式指定线路的旧账号继续使用默认的“上游1”。

## 安全说明

**请在部署前认真阅读本节。**

1. **SOCKS5 用户名密码和 HTTP Basic 认证本身不加密。** 它们不能替代 TLS。通过不可信网络传输时，账号凭据和代理流量可能被观察。公网使用时建议通过私有 VPN、SSH 隧道或其他独立的安全加密传输保护连接，并为每个账号设置唯一且足够强的密码。
2. 公网监听绑定到 `0.0.0.0`；内网监听自动识别当前活跃 Docker bridge 网桥的宿主机网关地址，不再假设网关固定为 `172.17.0.1`。安装时选择的初始模式只决定初始启用哪组监听，不会删除另一组监听配置。
3. **代理入口防火墙由项目自动管理。** 地区网关启动前会按已启用入口写入独立 iptables INPUT 规则，停止时清理该地区规则；内部入口仅允许 Docker 网桥子网访问对应网桥地址，外部入口仅放行实际启用的 TCP 端口。规则随地区网关服务启动自动恢复，不会清空或改写 Docker、UFW 的其他规则。云厂商安全组仍需按需放行外部 TCP 端口；不要开放 sing-box 内部上游端口。
4. Web 管理后台与 SOCKS5 / HTTP 代理入口是分开的。HTTPS 反向代理模式下，Gunicorn 后端只监听回环地址；不要将后台后端端口直接暴露到公网。
5. 公网 HTTP 管理后台不会加密管理员密码、会话 Cookie 或页面流量。除非处于完全可信的网络环境，否则不要选择该模式。
6. 安装器是**仅首次安装**设计，不支持覆盖安装或原地升级。不要为了重新安装而直接删除应用目录；其中可能包含数据库、账号凭据、节点数据和配置。
7. 安装器会检查目标路径和系统文件，遇到已存在的目标会拒绝覆盖。安装失败时会尝试回滚本次创建的文件和配置；但仍建议在生产服务器操作前做好备份。

## Docker 内部网桥地址

内网 SOCKS5 / HTTP 入口绑定到宿主机 Docker bridge 网桥的网关 IPv4，供连接到该网桥的容器访问。程序会自动识别当前有运行容器的私有 bridge 网桥；如果检测到多个同等活跃的网桥，程序会停止自动选择，避免把代理监听到错误的网卡。

如需固定使用某个 Docker 网络的网关（例如 `172.18.0.1`），可由 root 写入：

```bash
sudo install -d -m 0755 /etc/multiregion-proxy
printf '%s\n' '172.18.0.1' | sudo tee /etc/multiregion-proxy/internal-listen-host >/dev/null
```

文件中只填写一个私有 IPv4 地址。删除该文件即可恢复自动识别。公网入口仍绑定 `0.0.0.0`，内外部端口范围和启用开关互不影响。

## 系统要求

当前文档列出的支持环境：

- Ubuntu 22.04 / 24.04，使用 systemd。
- Python 3 和 `python3-venv`。
- 服务器可访问官方 GitHub Release 下载地址。
- 支持的服务器 CPU 架构（安装器会根据架构选择 sing-box Linux 版本）。

安装器会自动下载并校验最新稳定版官方 Linux sing-box，并安装到：

`/opt/multiregion-proxy/bin/sing-box`

GeoLite2 数据库也会自动准备：优先尝试 P3TERX/GeoLite.mmdb 最新 Release，其次尝试该项目的 download 分支，最后使用仓库内有效的 `data/GeoLite2-Country.mmdb` 作为回退文件。

**注意：Ubuntu 26.04 尚未列入当前文档的验证支持范围。** 如果你使用的是 26.04，请先运行离线测试并在非生产环境验证安装流程，不要直接在承载业务的服务器上安装。

## 安装前准备

1. 准备一台干净的 Ubuntu 22.04 / 24.04 服务器。
2. 确认服务器可以访问 GitHub Release 下载地址。
3. 准备 Web 管理员密码，至少 12 个字符。
4. 提前规划内网代理端口、公网代理端口和 Web 后台端口。
5. 如果计划使用域名 HTTPS，提前将域名 A 记录指向服务器公网 IPv4；只有服务器确实具备可用公网 IPv6 时才配置 AAAA 记录。
6. 如果计划使用公网 IP HTTPS，确认该 IP 是可公开签发证书的全球可路由公网地址。
7. 如果计划使用公网代理入口，提前了解云安全组和 UFW 的规则；安装器不会替你开放端口。

## 安装步骤

1. 从 GitHub 获取项目代码或发布包，并在 Ubuntu 服务器上解压。
2. 进入项目目录，执行：

```bash
sudo bash install.sh
```

3. 安装器会检查应用目录、systemd 单元、辅助程序和 sudoers 文件是否已存在；若发现冲突，会拒绝覆盖。
4. 选择初始代理访问模式：
   - `1`：内网监听
   - `2`：公网监听
5. 设置内网代理起始端口（默认 `30400`）、公网代理起始端口（默认内网起始端口 + `601`，默认 `31001`），以及 Web 管理后台端口（默认 `50100`）。内网和公网各预留 600 个 TCP 端口，两组范围不得重叠。
6. 设置 Web 管理员密码（至少 12 个字符）。
7. 选择 Web 管理后台的四种访问方式之一，具体说明见下文。
8. 安装器会配置所选访问方式、验证代理配置、安装 systemd 单元，并启用和启动 `multiregion-proxy-admin.service`。
9. 安装器会下载并校验 sing-box，准备并验证 GeoLite2 MMDB。
10. 安装完成后，使用安装器输出的准确后台地址访问管理页面。如果选择仅回环访问，则按提示建立 SSH 隧道。

**重要：安装器只安装管理后台及相关文件，不会在尚未配置上游时启动代理核心。** 首次配置完成后，请进入地区详情页，在“地区代理服务”中点击“检查配置并一键启动”。系统会检查前置条件、生成并校验配置，再自动启用和启动 sing-box 及该地区网关；之后服务器重启会自动恢复已启用的服务。

## 首次使用流程

建议按以下顺序操作：

1. 打开后台的 **添加节点** 页面，导入 VLESS、VMess、Trojan、Shadowsocks、Hysteria 2、HTTP/HTTPS、SOCKS/SOCKS5、TUIC、AnyTLS 分享链接，或上传 sing-box 原生 JSON 配置。程序会将节点追加到 `data/nodes.txt` 并导入 `nodes.db`。
2. 等待节点检测完成。检测按队列顺序执行。页面会保留导入和重新检测的任务输出；清空按钮只清除任务日志，不会删除节点数据库记录。重复导入已有的失败或待检测节点不会创建重复记录，而是重新排队检测。
3. 在首页使用 **批量创建地区分类并归类成功节点**。程序会自动创建缺失地区分组，并将识别出地区的成功节点归入相应分组。若节点出口 IP 可连接但 GeoLite2 无法识别地区，该节点仍会保留为成功但未归类状态，可手动分配分组；实际地区仍标记为未知。
4. 打开某个地区详情页，在 **上游线路管理** 中添加上游1、上游2等线路，并为每条线路选择一个检测成功的节点。不同线路可以选择同一个原始节点。
5. （可选）如果需要向客户端提供账号认证代理，在地区详情页创建代理账号，并为每个账号绑定一个上游线路。**创建账号不是启动 sing-box 和地区网关的前置条件**；可以先启动地区代理，再创建账号。
6. 在地区详情页查看内网、公网 SOCKS5 / HTTP 端口。首次启动会自动初始化并分配端口；如需公网访问，再按需设置并启用外部监听。内网和公网监听可以同时启用。
7. 打开地区详情页的“地区代理服务”区域，查看“启动前自动检查”。如果提示缺少节点、上游线路或节点检测失败，按页面列出的步骤完成后，再点击“检查配置并一键启动此地区代理”。系统会再次执行服务端检查；条件满足后自动初始化入口端口、生成并校验 sing-box 配置、启用并启动共享 sing-box，再同步全部地区网关配置，并启动符合条件且已启用入口的地区实例。共享 sing-box 重启时，其他已运行地区可能短暂断连。无需手动执行 systemctl 或 sync-all 命令。
8. 其他地区按需重复第 4–7 步，配置各自的上游和入口。每个地区只有在存在有效上游且启用了入口时才会启动；没有启用入口的地区不会被强行启动。
9. 客户端使用对应地区的 SOCKS5 / HTTP 地址和账号密码连接。公网访问还需要在云安全组 / UFW 中仅开放实际启用的外部 TCP 端口。

首次启动成功后，系统会启用共享 sing-box 和实际运行的地区网关服务。服务器重启时，systemd 会按依赖顺序自动启动；如果共享 sing-box 无法启动，对应地区网关也不会单独运行。账号创建及账号绑定上游不是启动代理核心的前置条件，可在地区代理启动后完成。

## 端口分配规则

安装器会询问内网和公网两组起始端口：

- 内网默认端口范围：`30400–30999`（起始端口 `30400`，共 600 个端口）。
- 公网默认端口范围：`31001–31600`（起始端口 `31001`，共 600 个端口）。
- 默认两组端口段之间留出 `31000` 不使用；自定义起始端口时，两组各 600 个端口的范围不得重叠。
- 每个地区占用两个端口：SOCKS5 和 HTTP 各一个。每组 600 个端口理论上可容纳 300 个地区；超过预留范围或端口全部被占用时，初始化会明确报错，不会继续向其他端口段溢出。

前 9 个常用地区按固定顺序优先分配端口：US、JP、SG、HK、TW、AE、MY、BR、VN。其他地区从各自预留范围中分配未占用端口。初始化入口时会尽量保留数据库中已经分配的端口。

## 服务说明

- `multiregion-proxy-admin.service`：Gunicorn Web 管理后台。默认监听 `127.0.0.1:50100`；公网 HTTP 模式会按所选模式监听 `0.0.0.0`。
- `multiregion-singbox.service`：共享 sing-box 进程，各地区上游入站仅绑定在 `127.0.0.1`。
- `multiregion-gateway@CC.service`：每个地区独立的 SOCKS5 / HTTP 账号网关，例如 `multiregion-gateway@JP.service`。

每个地区网关只读取自己的 `config/gateways/CC.json`，只监听该地区已启用的外部入口。修改某个地区的端口或监听状态时，控制器会检查端口冲突和 TCP 绑定可用性，更新数据库与地区配置，并验证目标网关和监听状态。若应用失败，会尝试回滚该地区的数据库、配置和服务状态；不会因此重启其他地区网关或共享 sing-box。

修改某条线路选用的出口节点后，需要重新生成共享 sing-box 配置并重启共享 sing-box 服务。全局内网/公网监听模式切换会影响已启用的地区网关，但不会重启 sing-box。

旧的 `multiregion-account-gateway.service` 仅为迁移兼容保留，不应与新的地区网关实例同时运行。

## Web 管理后台访问方式

管理后台与 SOCKS5 / HTTP 代理端口分离。后台由 Gunicorn 提供服务，默认后台端口为 `50100`，安装时可以修改；项目不使用常见的 `5000` 作为固定后台端口。

### 方式 1：公网 HTTP 直连

Gunicorn 监听 `0.0.0.0:<ADMIN_PORT>`。安装器会显示明文传输风险，并要求输入 `YES` 确认。HTTP 不会加密管理员密码、会话 Cookie 或后台流量。只建议临时使用或用于完全可信的网络；防火墙只开放所选后台端口。

### 方式 2：域名 HTTPS 反向代理

提前将域名 A 记录指向服务器公网 IPv4，并输入域名和联系邮箱。邮箱用于 ACME 证书账户联系信息，不是后台登录账号，也不保证收到证书到期或续期失败提醒。

安装器会检测 Apache、Nginx、Caddy，并允许选择已安装的反向代理。它会检查可复用证书的域名、有效期和私钥匹配情况；没有可复用证书时再申请证书。Apache 使用 Certbot HTTP-01 webroot；Nginx 优先使用已有虚拟主机及 Certbot Nginx 插件，否则使用 HTTP-01 webroot；Caddy 使用自身 ACME 客户端。

Apache / Nginx 使用 HTTP-01 签发证书时，服务器必须能从公网接收 TCP 80。Caddy 自动申请证书也需要可访问的 ACME 验证路径，通常是 TCP 80 或 443。本安装器版本不宣称支持 DNS-01 验证。

### 方式 3：公网 IP HTTPS 反向代理

输入全球可路由的公网 IP 和联系邮箱。私有地址或保留地址不能申请公开可信证书。该模式使用 Certbot 5.4+ 的 Let's Encrypt IP 短期证书配置，证书有效期约 160 小时（约 6 天），首次申请和每次续期都需要公网 TCP 80 可达。续期后会按配置优雅重载所选 Apache / Nginx 服务。

### 方式 4：仅回环访问（SSH 隧道）

Gunicorn 只监听 `127.0.0.1:<ADMIN_PORT>`，不会创建公网后台监听或证书。通过安装器输出的 SSH 命令，从本地电脑建立隧道，再访问本地 URL。这是更私密的默认访问方式。

### 反向代理与端口注意事项

- 选择已安装且正在运行的 Apache / Nginx / Caddy。安装器不会替你安装或启动 Web 服务器，也不会覆盖现有站点文件。
- 安装器会创建独立的项目配置，验证成功后才优雅重载所选反向代理。
- 公网 HTTPS 端口可以自定义；若不是 443，浏览器访问地址需要带上端口。
- HTTPS 反向代理模式下，Gunicorn 后端端口保持私有，不要在 UFW、云安全组或路由器中开放。
- 安装器不会修改 UFW 或云安全组。请自行开放所选公网 HTTPS 端口；使用 HTTP-01 申请或续期证书时还需开放 TCP 80。
- 若无法验证或配置有效证书，安装器会停止，不会悄悄退回明文 HTTP。

## 代理入口防火墙策略（每台 VPS 独立配置）

地区代理入口支持按入口类型分别选择防火墙后端。配置文件位于 `/etc/multiregion-proxy/firewall.json`，由 root 管理；没有该文件时，为兼容旧版本，默认内部和外部均使用 iptables。

先创建目录和配置文件（每台 VPS 分别设置）：

```bash
sudo install -d -o root -g root -m 0755 /etc/multiregion-proxy
sudo tee /etc/multiregion-proxy/firewall.json >/dev/null <<'EOF'
{
  "internal": "iptables",
  "external": "iptables"
}
EOF
sudo chown root:root /etc/multiregion-proxy/firewall.json
sudo chmod 0644 /etc/multiregion-proxy/firewall.json
```

每个字段可选值：

- `iptables`：程序自动维护本项目专用 iptables 链，只管理已启用的对应入口。
- `ufw`：程序通过 UFW 命令维护带有 `MRP:` 标记的规则；要求 UFW 已安装并处于 active。
- `manual`：程序不修改宿主机防火墙；公网端口由云安全组/网页控制台或管理员自行管理。
- `none`：程序不为该类入口添加防火墙规则，适用于内部网络本来就全通的环境。

例如，Oracle 两台 VPS 使用 iptables：

```json
{
  "internal": "iptables",
  "external": "iptables"
}
```

腾讯云 VPS 内部全通、外部由腾讯云控制台管理：

```json
{
  "internal": "none",
  "external": "manual"
}
```

如果一台 VPS 使用 UFW：

```json
{
  "internal": "ufw",
  "external": "ufw"
}
```

修改配置后，下一次地区网关启动/停止或入口同步时会按新策略协调规则；无需重启共享 sing-box。UFW 与原生 iptables 后端不能在同一台主机上同时启用，检测到冲突时程序会拒绝继续修改。切换到 manual/none 时，会清理本项目可识别的旧 iptables/UFW 规则，不触碰其他规则。

`manual` 不会自动调用云厂商 API，也不会验证控制台安全组是否已放行；请仅开放实际启用的外部 TCP 端口。内部入口仍绑定 Docker 网桥地址，不会因此暴露到公网。防火墙配置是每台 VPS 本地文件，不会同步到其他服务器。

## 已有安装的启动与权限检查

如果已经完成安装，可检查后台服务是否设置为开机启动：

```bash
sudo systemctl enable multiregion-proxy-admin.service
sudo systemctl is-enabled multiregion-proxy-admin.service
sudo systemctl is-active multiregion-proxy-admin.service
```

预期状态分别为 `enabled` 和 `active`。如果后台当前没有运行，先检查服务单元，再单独启动：

```bash
sudo systemctl start multiregion-proxy-admin.service
```

Web 管理后台以非特权 `multiregion` 用户运行。由于后台需要通过 sudo 调用受限的项目辅助程序，systemd 单元需要 `NoNewPrivileges=false)，这不代表授予通用 root shell。允许执行的辅助程序应由 root 拥有且权限为 0755；sudoers 策略应由 root 拥有且权限为 0440，并通过 visudo 验证。

检查命令：

```bash
sudo stat -c '%U:%G %a %n' /usr/local/sbin/multiregion-set-proxy-access
sudo stat -c '%U:%G %a %n' /usr/local/sbin/multiregion-manage-region-gateway
sudo stat -c '%U:%G %a %n' /etc/sudoers.d/multiregion-proxy-access
sudo visudo -c
sudo -l -U multiregion
```

两个辅助程序应为 `root:root 755`，sudoers 文件应为 `root:root 440)。如果 `sudo -l` 出现重复规则，应检查 `/etc/sudoers.d` 和主 sudoers 文件的 include 配置，不要通过扩大权限范围来解决。

## 升级与迁移限制

首次安装器 `install.sh` **不支持原地升级**，遇到已有应用目录或系统文件会拒绝覆盖。不要删除 `/opt/multiregion-proxy` 来绕过检查。

对于本仓库提供的**地区网关代码定向更新**，可使用 `scripts/upgrade_region_gateway.sh`。该脚本从本仓库 `main` 获取固定 commit 的文件，先备份将要替换的文件，再检查 Python 语法；更新管理后台、节点解析器、Docker 网桥检测模块和地区网关控制程序，最后只重启 `multiregion-proxy-admin.service`。不会重启共享 sing-box、地区网关实例、Apache、MPD-HLS、O11、Xray 或 Dante。新增加的文件在回滚时也会正确删除。

在确认 VPS 已安装本项目、运行用户 `multiregion`、虚拟环境和 sudoers 文件均存在后执行：

```bash
curl -fsSLo /tmp/upgrade_region_gateway.sh https://raw.githubusercontent.com/samkolau/ProxyBridge-Hub/main/scripts/upgrade_region_gateway.sh
sudo bash /tmp/upgrade_region_gateway.sh
```

脚本会在 `/opt/multiregion-proxy/backups/` 保存升级前文件。此脚本是地区网关相关代码的定向更新，不代表整个项目所有组件的通用升级器；不要拿它更新其他项目或未经验证的旧版安装。

### 从旧版单网关服务迁移

如果旧的 `multiregion-account-gateway.service` 正在运行，迁移时需要预留短暂代理中断。安装新文件后，在生成并同步新地区实例之前，先明确停止旧服务：

```bash
sudo systemctl disable --now multiregion-account-gateway.service
```

然后在后台生成所有地区配置，启动共享 sing-box，并执行前文的 `sync-all` 命令。控制器会在旧监听仍运行时拒绝同步，避免新旧服务竞争同一端口。Apache、MPD-HLS、O11、Xray、Dante 等其他服务不由这些网关服务管理。

## 测试

在项目目录运行离线冒烟测试、事务回归测试和安装脚本语法检查：

```bash
python3 tests/smoke_test.py
python3 -m unittest discover -s tests -p '*_test.py' -v
bash -n install.sh
bash -n scripts/upgrade_region_gateway.sh
```

这些测试使用临时数据库、本地测试 socket、模拟 iptables 命令、`example.invalid` 和文档专用 IP 地址，不会连接真实代理节点、修改宿主机防火墙，也不会调用 systemd。安装脚本语法检查只做语法验证，不会执行安装。

## GeoLite2 数据库与许可

GeoLite2 数据由 MaxMind 提供。项目不声称拥有该数据库。使用和再分发时请遵守：

- [MaxMind GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula)
- [Creative Commons Attribution-ShareAlike 4.0](https://creativecommons.org/licenses/by-sa/4.0/)

如需使用自己的 MaxMind 账户或许可密钥，请自行获取。**不要把许可密钥写入项目代码、配置模板或提交到 Git 仓库。**

---

**English documentation:** [README.en.md](README.en.md)
