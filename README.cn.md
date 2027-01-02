# Minimal VLESS + REALITY + Vision Server (Go)

[English](README.md) | **中文** | **版本：** `2.2.7`

面向 **Debian 13 (`x86_64` / `arm64`)** 的极简、可逐行审计、单端口多用户代理服务端。核心业务代码仅约 800 行 Go，直接复用官方 `github.com/xtls/reality` 实现 TLS 1.3 伪装握手与无损回落，剥离了路由引擎、控制面板与几十种冗余协议，在极小攻击面与原厂抗审查能力之间取得平衡。

## 目录

1. [核心特性](#核心特性)
2. [项目目录结构](#项目目录结构)
3. [工作原理](#工作原理)
4. [VPS 一键部署（Debian 13）](#vps-一键部署debian-13)
5. [伪装站测速与选型](#伪装站测速与选型)
6. [单端口多用户与命令行参考](#单端口多用户与命令行参考)
7. [配置文件详解](#配置文件详解)
8. [客户端配置与 IPv6 支持](#客户端配置与-ipv6-支持)
9. [本地 macOS + OrbStack 编译与联调](#本地-macos--orbstack-编译与联调)
10. [安全加固与性能说明](#安全加固与性能说明)
11. [常见问题排查](#常见问题排查)

## 核心特性

- **100% 原厂 REALITY 指纹与抗量子安全**：直接调用官方 `github.com/xtls/reality`，支持 `X25519MLKEM768` 混合抗量子密钥交换、可选 **FIPS 204 ML-DSA-65** 后量子证书签名（基于 Go 1.27+ 标准库 `crypto/mldsa`，零新增第三方依赖）及启动自动探测伪装站 `postHandshakeRecord` 长度；未授权连接或主动探测流量零痕迹无损转发至伪装站。
- **完整 `xtls-rprx-vision` 零拷贝转发**：实现内层 TLS 1.3 自动嗅探、随机 Padding 与 `direct` 模式切换；切换前自动排空 `reality.Conn` 内部 `input` / `rawInput` 缓冲（同时兼容 Go 1.24–1.26 值字段与 Go 1.27+ 指针字段），切入后由两个原始 `*net.TCPConn` 触发 Linux 内核 `splice(2)` 零拷贝，退出时仅关闭底层连接避免外层 `close_notify` 污染内层流。
- **单端口多用户与独立 ShortID 强绑定**：支持在单个 443 端口下配置多个具名用户，每个用户拥有独立 UUID 与可选专属 `short_id`，连接时强制校验绑定关系；内置 `user add / del / list` 子命令原子读写 JSON。
- **原生 IPv4 / IPv6 双栈**：监听 `:443` 在 Linux 下自动双栈监听 `[::]:443`，出站同时支持 IPv4、IPv6 与域名双栈解析，支持 TCP 与标准 VLESS UDP 转发。
- **内置防 SSRF 与 DNS 重绑定保护**：默认开启 `block_private_ip: true`，域名先解析再校验 IP，拒绝访问回环、内网、链路本地、多播与 CGNAT（`100.64.0.0/10`）地址。
- **零外部运行时依赖**：静态编译（`CGO_ENABLED=0`）单文件约 **7.7 MB**，不依赖 glibc，附带低权限 `vless` 系统用户与强沙箱 `systemd` 配置。

## 项目目录结构

```text
vless-reality-server/
├── main.go               # 程序入口、CLI 子命令路由、TCP 双栈监听与 REALITY 接入
├── config.go             # JSON 配置加载、多用户与 ShortID 校验、reality.Config 组装
├── vless.go              # VLESS v0 协议头与 Protobuf Addons 解析、防 SSRF 拨号、TCP/UDP 转发
├── vision.go             # xtls-rprx-vision Padding 状态机、内层 TLS 1.3 探测与 direct 零拷贝切换
├── users.go              # 内置多用户管理 CLI（user add / del / list）与 vless:// 链接生成
├── keygen.go             # 内置密钥工具（keygen 生成 UUID/X25519/ShortID/ML-DSA-65、pubkey/mldsa65 导出公钥）
├── go.mod / go.sum       # Go 模块与官方 reality 依赖锁文件
├── config.example.json   # 单端口多用户配置模板
├── vless-server.service  # Debian 13 专用低权限用户 + 强沙箱 systemd 服务单元
├── deploy.sh             # VPS 一键源码编译、伪装站测速选型、安装部署与用户管理脚本
├── Makefile              # 本地编译与交叉编译（linux/amd64）脚本
├── run-orbstack.sh       # macOS 下通过 OrbStack 一键编译并启动本地测试服务端 (:8443)
├── test-orbstack.sh      # 另一终端一键验证 REALITY 无损回落与 Xray 客户端端到端转发
├── README.md             # 英文文档 (English Documentation)
└── README.cn.md          # 中文文档
```

## 工作原理

一条合法的客户端连接在服务端依次经过以下阶段：

1. **TCP 接入（`main.go`）**：接受连接并设置 `TCP_NODELAY`，以 15 秒超时进入 `reality.Server(ctx, rawConn, cfg)`。
2. **REALITY 认证或无损回落**：
   - 未通过认证（如浏览器直接访问、扫描器、主动探测）：`reality.Server` 将已读取的原始 `ClientHello` 与后续字节透明转发给 `dest`（如 `www.microsoft.com:443`），探测者看到的是目标站的真实证书与 TLS 行为。
   - 通过认证（有效 `ShortID`、时间戳在 `max_time_diff_ms` 内）：完成 TLS 1.3 握手并建立加密通道 `realityConn`。
3. **VLESS v0 解析与鉴权（`vless.go`）**：读取版本号、16 字节 UUID、`Addons`（零依赖 Protobuf 解析 `Flow`）、命令字（TCP/UDP）及目标地址；若用户绑定了专属 `short_id`，校验 `realityConn.ClientShortId` 一致性；对目标地址执行防 SSRF 检查后拨号。
4. **Vision 状态机与零拷贝切换（`vision.go`）**：
   - 前几个数据包开启随机长度 Padding，消除 TLS-in-TLS 包长指纹特征，同时嗅探内层 TLS 记录。
   - 一旦确认内层为 TLS 1.3 并进入 `Application Data`，发送/接收 `0x02`（`CommandPaddingDirect`）指令，排空 `realityConn` 内部残留缓冲后直接切换为 `rawConn <-> targetConn` 的内核 `splice(2)` 零拷贝直通转发。
   - 若内层为非 TLS 或 TLS 1.2，则发送 `0x01`（`CommandPaddingEnd`）结束 Padding，继续留在外层 REALITY TLS 1.3 加密通道内转发。

## VPS 一键部署（Debian 13）

### 方式一：VPS 直接源码编译并安装（推荐）

只需把整个工程目录上传到 Debian 13 VPS，`deploy.sh` 会自动检测源码、在缺少 Go 时通过 `apt-get` 安装官方 `golang-go`、静态编译并完成全部配置：

```bash
# 1. 在本地 macOS 上传源码目录到 VPS
scp -r /Users/st/Downloads/GWF/vless-reality-server root@你的VPS_IP:/root/

# 2. 登录 VPS 一键源码编译、测速选伪装站、安装并启动
ssh root@你的VPS_IP
cd /root/vless-reality-server
sudo ./deploy.sh
```

### 方式二：仅上传预编译二进制安装（免 VPS 装 Go）

如果已在本地（或 OrbStack）交叉编译出 `dist/vless-server-linux-amd64`，只需上传二进制和 `deploy.sh` 两个文件，`deploy.sh` 会自动跳过编译直接安装：

```bash
scp /Users/st/Downloads/GWF/vless-reality-server/dist/vless-server-linux-amd64 \
    /Users/st/Downloads/GWF/vless-reality-server/deploy.sh \
    root@你的VPS_IP:/root/

ssh root@你的VPS_IP "sudo /root/deploy.sh"
```

### 高级部署参数

```bash
# 非交互全自动部署（自动选出延迟最低且 HTTP 200 的伪装站）
sudo ./deploy.sh --auto

# 首次部署直接初始化多个用户（逗号分隔）
sudo INIT_USERS="mac,iphone,ipad" ./deploy.sh --auto

# 自定义监听端口与伪装站（跳过测速交互）
sudo PORT=443 DEST="www.apple.com:443" SNI="www.apple.com" ./deploy.sh

# 平滑升级二进制（保留现有 /etc/vless-server/config.json 与全部用户密钥）
sudo ./deploy.sh

# 强制重新选择伪装站并重置全部密钥
sudo ./deploy.sh --force-new-keys
```

## 伪装站测速与选型

REALITY 在应对主动探测时需要实时把探测流量回落转发给伪装站，因此 **VPS 到伪装站的 TCP 延迟越低越好**。

在 VPS 上随时可运行独立测速命令（无需修改现有配置）：

```bash
sudo ./deploy.sh --probe
```

脚本会并发测试 12 个全球 Anycast 候选站，并输出排序结果表：

| 指标 | 推荐标准 | 说明 |
| :--- | :--- | :--- |
| **TCP 延迟** | `< 5ms` 极佳，`< 20ms` 良好 | 代表目标站或 CDN 边缘节点与 VPS 同城/同机房互联 |
| **TLS 版本** | 必须支持 **TLS 1.3** | 脚本通过 `curl --tlsv1.3` 强制校验 |
| **HTTP 版本** | 必须支持 **HTTP/2** | 脚本通过 `curl --http2` 强制校验 |
| **HTTP 状态码** | 优先 **200** | 尽量避开 `301`/`302` 跳转域（如裸域跳 `www.`） |

交互模式下，除了按编号选择，还可以直接输入**任意自定义域名**，脚本会现场验证其 TLS 1.3 + HTTP/2 合规性与延迟。若想进一步排查目标站路由跳数和 OCSP Stapling，可在 VPS 执行：

```bash
mtr -r -c 5 www.microsoft.com
openssl s_client -connect www.microsoft.com:443 -servername www.microsoft.com -tls1_3 -status </dev/null 2>/dev/null | grep -E "Protocol|OCSP"
```

## 单端口多用户与命令行参考

### 通过 `deploy.sh` 管理（推荐，自动维护权限并重启服务）

```bash
# 新增用户（自动分配独立 UUID + 专属 ShortID，重启生效并打印导入链接）
sudo ./deploy.sh --add-user iphone

# 删除用户（支持按用户名或 UUID 删除，拒绝删除最后一个用户）
sudo ./deploy.sh --del-user iphone

# 列出所有用户及其 IPv4 / IPv6 一键导入链接
sudo ./deploy.sh --list-users
```

### 直接调用 `vless-server` 内置子命令

```bash
# 生成一组全新的 UUIDv4、X25519 公私钥、ShortID 与 ML-DSA-65 密钥对
/usr/local/bin/vless-server keygen

# 由 X25519 私钥推导对应的客户端公钥 (pbk)
/usr/local/bin/vless-server pubkey "<PRIVATE_KEY>"

# 生成新的 ML-DSA-65 种子与验签公钥，或由已有种子推导 mldsa65_verify (pqv)
/usr/local/bin/vless-server mldsa65 ["<MLDSA65_SEED>"]

# 直接操作配置文件中的用户列表（修改后需执行 systemctl restart vless-server）
sudo /usr/local/bin/vless-server user add  -c /etc/vless-server/config.json -name bob -ip 1.2.3.4
sudo /usr/local/bin/vless-server user del  -c /etc/vless-server/config.json -name bob
sudo /usr/local/bin/vless-server user list -c /etc/vless-server/config.json -ip 1.2.3.4

# 查看版本号
/usr/local/bin/vless-server --version

# 启动服务端
/usr/local/bin/vless-server -c /etc/vless-server/config.json
```

## 配置文件详解

默认生产配置路径为 `/etc/vless-server/config.json`（权限 `0640`，属主 `root:vless`）：

```json
{
  "listen": ":443",
  "users": [
    {
      "name": "main",
      "uuid": "64d9bbb7-f916-44b8-aff0-fc5fedadad6f",
      "short_id": "c155b4c06f6ddfc5"
    },
    {
      "name": "iphone",
      "uuid": "e7f5c106-8594-4913-b6db-8af8d2a98175",
      "short_id": "9a01fe2345bc6789"
    }
  ],
  "private_key": "BASE64URL_X25519_PRIVATE_KEY",
  "mldsa65_seed": "",
  "dest": "www.microsoft.com:443",
  "server_names": [
    "www.microsoft.com"
  ],
  "short_ids": [],
  "max_time_diff_ms": 60000,
  "block_private_ip": true,
  "debug": false
}
```

| 字段 | 必填 | 默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| `listen` | 是 | `:443` | 监听地址。`:443` 在 Linux 上自动双栈监听 IPv4 + IPv6 |
| `users` | 是* | — | 具名多用户列表。每个用户含 `name`、`uuid` 和可选专属 `short_id`（会自动合并到 REALITY 允许集合，且强绑定该用户） |
| `uuids` | 否* | — | 旧版纯 UUID 字符串数组，保留向后兼容（`users` 与 `uuids` 至少配置其一） |
| `private_key` | 是 | — | 服务端 X25519 私钥（32 字节 Base64URL，由 `vless-server keygen` 生成） |
| `mldsa65_seed` | 否 | `""` | 可选 32 字节 Base64URL ML-DSA-65 种子（由 `vless-server mldsa65` 生成），启用 FIPS 204 后量子 REALITY 证书签名；留空保持向后兼容 |
| `dest` | 是 | — | REALITY 伪装目标地址，格式为 `域名:443` |
| `server_names` | 是 | — | 客户端握手允许使用的 SNI 列表（必须被 `dest` 证书覆盖） |
| `short_ids` | 否 | `[]` | 全局额外允许的 ShortID 列表（每个为 0–16 位偶数长度十六进制）；使用 `users[].short_id` 时可留空 |
| `max_time_diff_ms` | 否 | `60000` | 客户端与服务端允许的最大时钟偏差（毫秒），用于防重放攻击 |
| `block_private_ip` | 否 | `true` | 防 SSRF 开关，开启后禁止代理访问内网、回环、链路本地及 CGNAT 地址 |
| `debug` | 否 | `false` | 调试日志开关。生产环境务必保持 `false`，避免输出握手细节与访问目标 |

## 客户端配置与 IPv6 支持

支持所有主流 VLESS + REALITY + Vision 客户端（Shadowrocket、Mihomo / Clash Verge Rev / FlClash、sing-box、Xray-core、Stash 等）。关键参数对照：

| 客户端字段 | 填写值 |
| :--- | :--- |
| 协议 | `VLESS` |
| 地址 / 端口 | VPS 公网 IPv4 或 IPv6 / `443` |
| UUID | 对应用户的 `uuid` |
| 加密 (`encryption`) | `none` |
| 流控 (`flow`) | `xtls-rprx-vision` |
| 传输协议 (`network`) | `tcp`（或 `raw`） |
| 底层安全 (`security`) | `reality` |
| SNI / Peer | 服务端 `server_names` 中的域名 |
| uTLS 指纹 (`fp`) | `chrome`（或 `safari` / `firefox`） |
| 公钥 (`pbk` / `password`) | 由服务端 `private_key` 导出的 X25519 公钥 |
| ShortID (`sid`) | 该用户对应的 `short_id` |
| ML-DSA-65 验签公钥 (`pqv`，可选) | 由 `mldsa65_seed` 导出的 `mldsa65_verify`（启用后 `user list` 链接会自动附带 `&pqv=...`） |

### IPv6 使用说明

- 服务端默认已开启 IPv4/IPv6 双栈监听，无需额外修改配置；若 VPS 拥有公网 IPv6，`deploy.sh --list-users` 会同时打印 IPv4 与 IPv6 两套链接。
- 在 `vless://` URI 中，IPv6 地址需要用方括号包裹（如 `vless://<UUID>@[2001:db8::1]:443?...`）；在 Shadowrocket 手动编辑界面中直接填入裸 IPv6 地址即可。
- 使用 IPv6 前请确认：① VPS 安全组/防火墙已放行 IPv6 入站 TCP 443；② 本地网络（手机 4G/5G 或路由器）具备公网 IPv6 出口。

## 本地 macOS + OrbStack 编译与联调

无需在 macOS 宿主机安装 Go，直接利用 OrbStack Linux 虚拟机完成交叉编译与全链路自动化测试：

```bash
# 终端 1：在 OrbStack 中编译本机测试版 + Debian 13 x86_64 静态版，并启动测试服务端 (:8443)
./run-orbstack.sh

# 终端 2：一键验证 [1/2] REALITY 伪装回落证书 + [2/2] 官方 Xray 客户端 Vision 端到端转发
# （首次运行测试 2 前需确保 OrbStack 虚拟机内 /tmp/xray-test/xray 或系统 PATH 中存在 xray 客户端）
./test-orbstack.sh
```

也可以在装有 Go 的任意 Linux / macOS 机器上直接使用 `Makefile`：

```bash
make build-linux-amd64   # 交叉编译 Debian 13 x86_64 静态二进制 -> dist/vless-server-linux-amd64
make build-local         # 编译当前架构二进制 -> dist/vless-server
```

## 安全加固与性能说明

- **最小权限与内核沙箱**：`vless-server.service` 使用无登录 Shell 的专用系统用户 `vless` 运行，仅授予 `CAP_NET_BIND_SERVICE` 绑定 443 端口；启用 `ProtectSystem=strict`、`NoNewPrivileges=yes`、`MemoryDenyWriteExecute=yes`、`PrivateDevices=yes` 与 `SystemCallFilter=@system-service`，`/etc/vless-server/config.json` 权限锁定为 `0640 root:vless`。
- **BBR 与时钟同步**：`deploy.sh` 自动写入 `/etc/sysctl.d/99-vless-bbr.conf` 开启 `fq + bbr`，并启用 `timedatectl set-ntp true` 防止时钟漂移触发 REALITY 拒绝连接。
- **速度与延迟预期**：相比 0-RTT 的 Shadowsocks，VLESS + REALITY 因外层包含完整 TLS 1.3 握手，每次新建连接会多 1 个客户端到 VPS 的 RTT（用于换取前向安全 PFS 与抗审查能力）；连接建立并触发 Vision `direct` 零拷贝后，持续吞吐与高带宽稳定性通常持平甚至优于二次加密的 Shadowsocks。

## 常见问题排查

```bash
# 1. 查看服务运行状态与最近日志
sudo systemctl status vless-server
sudo journalctl -u vless-server -n 50 --no-pager

# 2. 确认 443 端口已正常监听（应看到 *:443 或 [::]:443）
ss -tlnp | grep 443

# 3. 确认 BBR 已生效（应输出 bbr）
sysctl net.ipv4.tcp_congestion_control

# 4. 确认 VPS 系统时间准确（与客户端偏差不可超过 60 秒）
timedatectl status
```

- **客户端测速不通**：优先检查云厂商/VPS 控制面板防火墙及系统 `ufw`/`nftables` 是否放行入站 TCP 443；其次核对客户端的 `sni`、`pbk`、`sid`、`flow=xtls-rprx-vision` 是否与 `sudo ./deploy.sh --list-users` 输出完全一致。
- **需要排查具体握手错误**：临时将 `/etc/vless-server/config.json` 中的 `"debug"` 改为 `true` 并执行 `sudo systemctl restart vless-server`，通过 `journalctl -u vless-server -f` 观察 REALITY 握手与 VLESS 日志；排查完毕后务必改回 `false`。

## 依赖与维护升级建议

`vless-server` 为静态单文件编译产物（`CGO_ENABLED=0`），唯一的第三方直接依赖是 `github.com/xtls/reality`（负责 REALITY 服务端 TLS 1.3 镜像、主动探测无损回落与临时证书签发；VLESS v0 与 `xtls-rprx-vision` 均在项目内自行实现）。

平时稳定运行期间**无需追新**，仅在以下场景按需升级并重新编译部署即可：

- **伪装站特性变更**：所选伪装站启用了新的 TLS 1.3 扩展或后量子算法，导致旧版 `xtls/reality` 镜像握手异常；
- **第三方客户端升级**：手机端 Shadowrocket 等客户端升级后对 REALITY 握手校验提出新要求；
- **高危安全补丁（CVE）**：`xtls/reality`、`golang.org/x/crypto` 或 Go 编译器发布安全更新。若跨 Go 大版本（如 Go 1.28+）升级，编译后请通过 `./test-orbstack.sh` 或端到端连接验证 `vision.go` 中对 `input` / `rawInput` 的反射访问仍正常兼容。

定向升级示例：

```bash
go get -u github.com/xtls/reality
go mod tidy
# 重新编译并部署（或在 VPS 上重新运行 sudo ./deploy.sh）
```
