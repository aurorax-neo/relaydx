# relaydx

[English](README.md) | [中文](README.zh.md)

`relaydx` 在同一个进程、同一条事件循环里，在接口之间中继 IPv4 ARP/DHCP
以及 IPv6 RA、DHCPv6 和 NDP。

没有配置文件：所有行为都通过命令行指定。systemd 单元通过
`RELAYDX_OPTIONS` 传入这些参数。

## 功能

- IPv4 ARP 代理、主机路由管理与上游子网过滤
- IPv4 DHCP 与二层广播转发
- IPv6 路由通告（RA）中继（含切热点旧前缀自动废弃）或服务器模式
- DHCPv6 中继或服务器模式，含 IA_NA 与前缀委托（IA_PD）
- IPv6 邻居发现（NDP）代理与路由学习
- 内置接口热插拔、载波、IPv6 DAD 就绪及 IPv4/IPv6 地址防抖监视

该守护进程仅支持 Linux，必须以 root 运行，因为它使用原始套接字和 rtnetlink。
默认会为每个已启用的地址族打开内核转发。IPv6 中继模式下，会在打开全局 IPv6
转发之前把上游接口（`-u`）的 `accept_ra` 设为 `2`，以便继续接受上游路由通告。

## 构建

仅支持 Linux。需要 CMake 和 C99 编译器，无额外依赖库。

```sh
cmake --preset linux
cmake --build --preset linux-release
sudo cmake --install cmake-build-linux --prefix /usr
```

## 发布包

官方发布程序使用 musl 完全静态链接，不依赖特定 glibc 版本。x86-64 Linux
可使用以下命令下载并安装：

```sh
VERSION=v0.2.5
TARGET=x86_64-unknown-linux-musl
curl -fLO "https://github.com/aurorax-neo/relaydx/releases/download/${VERSION}/relaydx-${VERSION}-${TARGET}.tar.gz"
curl -fLO "https://github.com/aurorax-neo/relaydx/releases/download/${VERSION}/relaydx-${VERSION}-${TARGET}.tar.gz.sha256"
sha256sum -c "relaydx-${VERSION}-${TARGET}.tar.gz.sha256"
tar -xzf "relaydx-${VERSION}-${TARGET}.tar.gz"
cd "relaydx-${VERSION}-${TARGET}"
sudo ./install.sh
sudo editor /etc/default/relaydx
sudo systemctl enable --now relaydx
```

ARM64 使用：

```sh
TARGET=aarch64-unknown-linux-musl
```

每个压缩包只有一个顶层目录，内部为简单的平铺结构：

```text
relaydx-v0.2.5-x86_64-unknown-linux-musl/
├── relaydx
├── relaydx.service
├── relaydx.default
├── install.sh
├── uninstall.sh
├── update.sh
├── version.txt
├── CHANGELOG.md
├── README.md
├── README.zh.md
├── LICENSE
└── THIRD_PARTY_NOTICES.md
```

`install.sh` 将程序安装到 `/usr/sbin/relaydx`，将更新工具安装到
`/usr/sbin/relaydx-update`，将版本信息安装到
`/usr/share/relaydx/version.txt`，将服务单元安装到
`/etc/systemd/system/relaydx.service`，并在首次安装时创建
`/etc/default/relaydx`。已有配置不会被覆盖。使用
`sudo ./uninstall.sh` 卸载程序；添加 `--purge` 可同时删除配置。

### 更新已安装版本

自动安装与当前 CPU 架构匹配的最新 GitHub Release：

```sh
sudo relaydx-update
```

安装指定版本：

```sh
sudo relaydx-update v0.2.5
```

如果 GitHub 访问较慢或被拦截，可使用会给 GitHub URL 加前缀的加速镜像，
例如 `https://ghfast.top`：

```sh
sudo relaydx-update --mirror https://ghfast.top
sudo RELAYDX_GITHUB_MIRROR=https://ghfast.top relaydx-update v0.2.5
```

也可以写进 `/etc/default/relaydx`：

```sh
RELAYDX_GITHUB_MIRROR=https://ghfast.top
```

之后会从下面这种地址下载：

```text
https://ghfast.top/https://github.com/aurorax-neo/relaydx/releases/download/...
```

更新工具会识别 `x86_64` 或 `aarch64`，下载对应的静态 musl 压缩包和
SHA256 文件，校验后安装，保留 `/etc/default/relaydx`，并且只在原服务正在
运行时重启 `relaydx.service`。若请求版本已经安装，则成功退出，不下载文件，
也不重启服务。更新需要 `curl`、`sha256sum`、`tar` 和有效的系统 CA 证书。

推送与 `version.txt` 一致且在 `CHANGELOG.md` 中包含非空版本段落的 SemVer tag
会触发 `.github/workflows/release.yml`。工作流会先完成版本与变更日志门禁校验，
再构建两个目标平台的静态 musl 归档包、生成 SHA256（含单包 `*.sha256` 与汇总
`checksums.txt`）、发布 GitHub Release，并以零 QEMU 模式构建推送 `linux/amd64`
与 `linux/arm64` 多架构 GHCR 容器镜像。若对应版本的两个归档制品已上传且未指定
`force_build`，工作流会自动同步 `CHANGELOG.md` 说明并短路跳过重复编译。

## Docker 部署

官方多架构容器镜像（`linux/amd64`、`linux/arm64`，基于 `alpine:3.21` 与纯静态
musl 二进制构建）发布于 GitHub Container Registry：

```sh
docker pull ghcr.io/aurorax-neo/relaydx:latest
```

由于 `relaydx` 直接操作宿主机二/三层网卡（`AF_PACKET`）与策略路由表
（`NETLINK_ROUTE`），在 Linux 宿主机上需使用 `--network host` 并授予
`NET_ADMIN` 与 `NET_RAW` 权限运行。

在 `--network host` 非特权容器内 `/proc/sys` 默认只读，Docker 不支持同时传入
`--sysctl`，且 Docker 29+ / 新版 `runc`（1.2+）禁止挂载 `/proc` 子路径
（`-v /proc/sys/net:/proc/sys/net:rw` 会报错
`cannot be mounted because it is inside /proc`）。因此请先在宿主机通过
`sysctl.d` 配置转发参数（见 **转发所需的内核与防火墙配置**），并为容器传入
`--no-sysctl`：

```sh
cat <<'EOF' | sudo tee /etc/sysctl.d/99-relaydx.conf
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.wan0.rp_filter = 0
net.ipv4.conf.lan0.rp_filter = 0
net.ipv6.conf.all.forwarding = 1
net.ipv6.conf.wan0.accept_ra = 2
EOF
sudo sysctl --system

docker run -d --name relaydx \
    --restart unless-stopped \
    --network host \
    --cap-add NET_ADMIN \
    --cap-add NET_RAW \
    ghcr.io/aurorax-neo/relaydx:latest \
    -4 -6 -u wan0 -d lan0 --dhcp4 --bcast4 --arp-subnet4 --no-sysctl
```

使用 Docker Compose 或本地源码构建时，先在宿主机应用对应的
`/etc/sysctl.d/99-relaydx.conf` 并修改 `compose.yaml` 中的上下游接口名，然后执行：

```sh
# 直接拉取预构建 GHCR 镜像启动：
docker compose up -d

# 或使用本地 Dockerfile 从源码构建并启动：
docker compose up -d --build
```

## 快速开始

在上游和下游接口之间同时中继 IPv4 与 IPv6（切热点换网段时按 `wan0` 当前子网过滤旧 ARP）：

```sh
relaydx -4 -6 -u wan0 -d lan0 --dhcp4 --bcast4 --arp-subnet4
```

`wan0` 与 `guest0` 之间做 IPv4 中继，同时仅在 `guest0` 提供 IPv6 RA/DHCPv6 服务器：

```sh
relaydx -4 --server6 -u wan0 -d guest0 --dhcp4
```

仅 IPv4 双接口中继，并允许宿主机访问被中继网络：

```sh
relaydx -4 -u wlan0 -d br-lan --dhcp4 --bcast4 --local4 192.168.1.2
```

IPv6 中继，且将下游 `lan0` 设为 NDP 外部接口（仅响应 DAD）：

```sh
relaydx -6 -u wan0 -d lan0 --ndp-external6 lan0
```

纯下游 IPv6 服务器：改写 DNS、分配静态 IA_NA、输出租约文件并触发回调：

```sh
relaydx --server6 -d lan0 \
    --dns6 fd00:53::1 \
    --static-lease6 000100012b3c4d5e001122334455:00000001 \
    --lease-file6 /var/lib/relaydx/leases \
    --lease-hook6 /usr/local/sbin/relaydx-lease-hook
```

前台调试运行：

```sh
relaydx -vv -4 -6 -u wan0 -d lan0 --dhcp4
```

## 从 0.1.x 迁移

命令行已围绕一个上游（`-u`）和一个或多个下游（`-d`）接口重新设计，每个网卡只需写一次：

```sh
# 0.1.x
relaydx -4 -6 -M wls224 -I wls224 -I ens256 --broadcast4 --dhcp4
# 现在
relaydx -4 -6 -u wls224 -d ens256 --bcast4 --dhcp4
```

| 0.1.x | 现在 |
|-------|------|
| `-M IFACE`、`--master6 IFACE` | `-u IFACE` |
| `-M .`（无上游的 IPv6 服务器） | 不传 `-u` |
| `-I IFACE`、`--managed-interface IFACE` | `-u IFACE` 或 `-d IFACE` |
| `-i IFACE`、`--interface IFACE` | `-u`/`-d IFACE` 加 `--no-host-route4 IFACE` |
| `-i '~IFACE'` | `-d IFACE --ndp-external6 IFACE` |
| `-d`、`--daemon` | `--daemon`（`-d` 现为 `--downstream`） |
| `--broadcast4` | `--bcast4` |
| `--timeout4 SEC` | `--arp-timeout4 SEC` |
| `--no-dhcp4-parse` | `--no-dhcp4-router` |
| `--ndp6` | `--ndp6 relay` |
| `--rs6` | `--ra6 relay` 时自动发送 |
| `--learn-routes6` | NDP 中继默认开启（`--no-ndp-route6` 关闭） |
| `--rewrite-dns6`、`--rewrite-dns6=ADDR` | `--dns6 local`、`--dns6 ADDR` |
| `--ra-managed6 0\|1\|2` | `--ra-mode6 slaac\|both\|dhcp` |
| `--ra-preference6 LEVEL` | `--ra-pref6 LEVEL` |
| `--ra-not-onlink6` | `--ra-offlink6` |
| `--always-default6` | `--ra-ula-default6` |
| `--deprecate-ula6` | `--ra-deprecate-ula6` |
| `--state6 FILE[,CMD]` | `--lease-file6 FILE [--lease-hook6 CMD]` |
| `--lease6 DUID:VALUE` | `--static-lease6 DUID:HEX` |
| `--static-ndp6 P/L:IF` | `--ndp-prefix6 P/L:IF` |
| `--no-interface-watch` | `--no-watch` |
| `--no-forwarding-setup` | `--no-sysctl` |

遇到已移除的参数时，`relaydx` 会给出对应的新参数并以状态码 `1` 退出；随附的 systemd 单元在状态码 `1` 时不会自动重启（`RestartPreventExitStatus=1`）。`install.sh` 与 `relaydx-update` 会在 `/etc/default/relaydx` 仍含旧参数时给出警告，且 `relaydx-update` 在该文件更新前不会重启正在运行的服务。

## 命令行

```text
relaydx [options] [-u IFACE] -d IFACE [-d IFACE ...]
```

必须以 root 运行。至少启用一个地址族（`-4`、`-6`、`--server6`，或任一具体
IPv4/IPv6 功能选项）。

```sh
relaydx --help
```

### 调用规则

- 未知选项、多余位置参数，或缺少地址族/接口时，输出错误或帮助并以状态码 `1` 退出。
- 接口名是 Linux 网卡设备名，最长 15 个字符（`IFNAMSIZ - 1`）。
- 所有带值参数均支持 `--opt VALUE`（空格）或 `--opt=VALUE` 两种写法，无特殊符号限制。
- 只允许一个 `-u`；`-d` 可重复。
- 所属功能未启用时，相关选项会直接报错而不是被静默忽略（例如未启用 DHCPv6 服务器时使用 `--lease-file6`、未启用 RA 服务器时使用 `--ra-mode6`、未启用 NDP 中继时使用 `--ndp-prefix6`、未启用 `-4` 时使用 `--arp-timeout4`、未启用 `--dhcp4` 时使用 `--no-dhcp4-router`）。
- 已移除的 0.1.x 参数（`-M`、`-i`、`-I`、`--broadcast4`、`--state6` 等）会提示对应的新参数，见 **从 0.1.x 迁移**。
- 选项按命令行顺序生效。同时给出 `-6` 与 `--server6` 时重叠项以后者为准，并可继续用
  `--ra6` / `--dhcp6` / `--ndp6` 微调单项：

```sh
# 启用 IPv6 RA + NDP 中继，但关闭 DHCPv6
relaydx -6 --dhcp6 off -u wan0 -d lan0

# 在 lan0 提供 IPv6 服务器，同时对上游 wan0 开启 NDP 代理
relaydx --server6 --ndp6 relay -u wan0 -d lan0
```

### 退出状态

| 状态码 | 含义 |
|--------|------|
| `0` | 正常退出（`SIGINT` / `SIGTERM`），或 `--help` |
| `1` | 参数无效，或在 `--no-watch` 下事件循环停止 |
| `2` | 非 root，或 uloop / 核心 / 链路监视初始化失败 |
| `4` | 接口已就绪，但中继模块启动失败 |

### 模式与拓扑

#### `-4`, `--ipv4`

启用 IPv4 ARP 代理与主机路由管理。`--dhcp4`、`--bcast4`、`--arp-subnet4`、
`--gateway4`、`--route4`、`--local4` 会自动隐含启用 `-4`。

IPv4 会在所有配置的 `-u` 与 `-d` 接口之间对等中继 ARP（以及按需启用的 DHCPv4
和广播）。

#### `-6`, `--ipv6`

启用 IPv6 **中继**预设：

| 功能 | 设置 |
|------|------|
| 路由通告（RA） | `relay`（启动时自动在 `-u` 发送初始 RS） |
| DHCPv6 | `relay` |
| NDP 代理 | `relay`（默认学习 `/128` 邻居路由） |

要求同时提供 `-u` 与至少一个 `-d`。

#### `--server6`

在 `-d` 下游接口上启用 IPv6 **服务器**预设：

| 功能 | 设置 |
|------|------|
| 路由通告（RA） | `server` |
| DHCPv6 | `server`（无状态信息 + IA_NA + IA_PD 前缀委托） |
| NDP 代理 | `off` |

要求至少一个 `-d`；`-u` 可省略（若为了 IPv4 中继同时提供了 `-u`，IPv6 服务器流量也严格限制在 `-d` 接口上，绝不会向 `-u` 发送 RA 或响应 DHCPv6）。

服务器模式通告 `-d` 接口上已配置好的前缀；接口自身的地址配置仍由
NetworkManager、systemd-networkd 或发行版网络脚本负责。

#### `-u`, `--upstream IFACE`

指定上游（WAN / Wi-Fi 热点）接口。

- 作为 IPv6 RA 中继、DHCPv6 中继与 NDP 代理的上游口。
- 参与 IPv4 中继，默认开启 IPv4 主机路由管理。
- 启用 `--arp-subnet4` 时，作为权威 IPv4 子网参考口。
- 纯下游 IPv6 服务器模式（`--server6 -d lan0`）或纯对等 IPv4 模式（`-4 -d lan0 -d lan1`）无需传 `-u`。

#### `-d`, `--downstream IFACE`

添加下游（LAN / 虚拟机 / 网桥）接口。可重复指定多个。

- 作为 IPv6 RA、DHCPv6 与 NDP 的下游口。
- 参与 IPv4 中继，默认开启 IPv4 主机路由管理。
- 不能与 `-u` 指定为同一网卡。

### IPv4 选项

#### `--dhcp4`

在配置的接口之间转发 DHCPv4（UDP 67）。隐含 `-4`。

中继的 DHCP 应答会自动置上广播标志，确保客户端在尚无单播二层路径时也能正常接收。指定 `-u`（`--upstream`）时，DHCPv4 转发严格按方向隔离：仅接收来自 `-d` 的客户端 `BOOTREQUEST` 并单向发往 `-u`，仅接收来自 `-u` 且目标 `chaddr` 属于下游客户端的 `BOOTREPLY` 并转发至 `-d`（自动忽略共享 Wi-Fi 上其他无线终端的广播 DHCP 应答与下游私接 DHCP 干扰）。

#### `--bcast4`

在配置的接口之间转发 IPv4 二层广播包。隐含 `-4`。

启用后会挂载内核 BPF 过滤器（`SO_ATTACH_FILTER`）仅捕获二层广播/组播帧（避免单播流量拷贝至用户态），并为虚拟网卡或网桥（`veth`、`virtio-net`、`br-lan`）补齐 `CHECKSUM_PARTIAL` UDP 校验和重算。

#### `--arp-subnet4`

将 IPv4 ARP 主机学习、ARP 转发与非 DHCP IPv4 广播限制在 `-u`（`--upstream`）当前活跃的 IPv4 子网内。隐含 `-4`，要求已指定 `-u`。

当 `-u` 切换上游网络（如切换至不同网段的 Wi-Fi 热点）时，下游主机可能仍持有旧 DHCPv4 租约并持续发送旧网段源 IP 的 ARP。启用 `--arp-subnet4` 后，`relaydx` 会忽略不属于 `-u` 当前 IPv4 CIDR 的主机学习（含实时 ARP 与重载时的内核 `RTM_GETNEIGH` 邻居缓存导入）及 ARP 请求/应答转发。`--local4` 的 ARP 应答与 DHCPv4 广播转发不受影响，以便下游续租旧地址时仍能收到新热点的 `DHCPNAK`。

`-u` 接口同样支持**不配置本机 IPv4 地址的单 IP 模式**（例如企业无线网中将 `-u` 设为 NetworkManager `ipv4.method disabled`，使无线网卡 MAC 在无线控制器与交换机侧严格只携带下游路由器的唯一 DHCPv4 地址，彻底消除“单 MAC 双 IP / ARP 漂移告警”）：当 `-u` 无内核 IPv4 地址且启用 `--dhcp4` 时，`--arp-subnet4` 会自动从下游客户端的 DHCPv4 应答（`yiaddr` + Option 1 子网掩码）学习当前活跃上游 CIDR，并在 `-u` 链路断开重连时自动重置。

#### `--arp-timeout4 SEC`

IPv4 主机条目过期时间（秒）。默认 `30`，最小 `1`。

托管接口上的主机到期前会先发送 ARP 探测；被 `--no-host-route4` 标记的接口到期直接移除。

#### `--arp-tries4 COUNT`

移除托管 IPv4 主机前发送的 ARP 探测次数。默认 `5`，最小 `1`（每秒一次）。

#### `--gateway4 IP`

排队一条静态 IPv4 默认路由 `0.0.0.0/0`（下一跳 `IP`）。隐含 `-4`，可重复。等 `IP` 通过 ARP/DHCP 被学习到后自动安装。

#### `--route4 GW:NET/LEN`

排队一条经 `GW` 到 `NET/LEN` 的静态 IPv4 路由。隐含 `-4`，可重复。

```text
--route4 192.0.2.1:10.0.0.0/8
```

`GW` 和 `NET` 为点分十进制 IPv4 地址，`LEN` 为 `0..32` 的前缀长度。等 `GW` 被学习为主机后安装。

#### `--local4 IP`

允许宿主机自身以专用源地址 `IP` 访问被中继的 IPv4 网络。隐含 `-4`。

`relaydx` 会在中继接口上对 `IP` 应答 ARP（含 RFC 5227 ARP Probe 冲突防御），在 `RT_TABLE_LOCAL` 中自动注册 `IP/32` 本地路由确保回包上送本机，并额外分配一张策略表写入 `prefsrc = IP` 的主机路由。`IP` 应是专用地址，无需配置在网卡上。

#### `--table4 NUM`

起始 IPv4 策略路由表号。默认 `16800`，最小 `1`。

每个 IPv4 接口分配一个连续表号与一条匹配该口入方向的 `ip rule`，已学习的主机路由写入其他接口的表中。使用 `--local4` 时，本机表占用 `NUM`，接口表从 `NUM + 1` 开始。

#### `--no-dhcp4-router`

不从 DHCPv4 应答的 Option 3（Router）自动学习默认网关路由。

#### `--no-host-route4 IFACE`

关闭 `IFACE` 上的 IPv4 主机路由管理与到期 ARP 探测（该接口仍参与 ARP 代理、DHCPv4/广播转发及 IPv6）。可重复。

### IPv6 核心选项

#### `--ra6 relay|server|off`

路由通告（RA）模式。

- `relay` — 在 `-u` 与 `-d` 之间代理 RS/RA，启动时自动在 `-u` 发送初始 RS。已透传的全局/ULA 前缀、路由信息（RIO）与 RDNSS 按上游路由器分别缓存，并跨软重载保留。当某个路由器不再通告它自己先前通告的条目（若 `-u` 仍持有该前缀内的首选地址则保留，因为路由器可能把前缀拆到多个 RA 中），或在链路重置（如切换 Wi-Fi 热点）后该路由器在初始 RS 发出 8 秒内没有再次通告时，relaydx 会向下游补发废弃 RA（PIO `preferred_lifetime = 0`、`valid_lifetime = 0`，RIO/RDNSS `lifetime = 0`；若完全没有 IPv6 路由器应答，路由器寿命也置 `0`）。同一上游链路上一个路由器的 RA 绝不会废弃另一个路由器通告的条目。使用 `--dns6` 改写 DNS 时不跟踪 RDNSS。
- `server` — 根据 `-d` 接口已配置的 `/64`（或更短）前缀、MTU 和默认路由，在 `-d` 接口生成 RA。
- `off` — 关闭 RA。

#### `--dhcp6 relay|server|off`

DHCPv6 模式。

- `relay` — 在 `-d` 客户端与 `-u` 上的 `ff02::1:2` 之间做 DHCPv6 中继。`link-address` 优先取下游全局/ULA 地址，回退至 `-u` 全局/ULA 地址；若均仅有 link-local 地址则按 RFC 8415 §19.1.1 置为 `::` 并携带 `Interface-Id`。
- `server` — 在 `-d` 提供轻量 DHCPv6 服务：无状态信息、有状态 IA_NA（基于接口 `/64` 前缀）与 IA_PD（从短于 `/64` 的前缀划分委托子前缀）。
- `off` — 关闭 DHCPv6。

#### `--ndp6 relay|off`

在 `-u` 与 `-d` 之间启用或关闭邻居发现（NDP）代理。启用时要求指定 `-u`。从 `-u`
镜像到 `-d` 的全局/ULA 地址（点对点 `peer` 地址取 `IFA_LOCAL` 本端 `/128`）会显式携带
`noprefixroute`（`IFA_F_NOPREFIXROUTE`）与归属协议号 `IFA_PROTO` `169`，且不强制
`nodad`（保留下游 DAD 冲突检测）：既不覆盖或在停机时误删管理员预设的下游地址，也会在
`SIGKILL` 异常退出重启后自动对账清理旧镜像地址、已学习的主表 `proto 169` `/128` 主机路由、表 `16900`/`16901` 探测路由及残留 `proto 169` 策略规则（含之后改为 `--ndp6 off`、仅启用 `-4` 或对调 `-u`/`-d` 接口重启的场景）。同时通过专属协议号
`proto 169` 的 `ip -6 rule pref 32765 fwmark 0x524458 oif <downstream> lookup 16900|16901` 在独立策略路由表
`16900`（`--ndp-external6` 接口隔离在表 `16901`）中以 `NLM_F_APPEND` 和单调时钟 `RTA_EXPIRES` 剩余寿命维护链路前缀探测路由
（`metric 2048`），支持多 `-d` 共存，不污染主表或抢占上游 `metric 600` 及 off-link
（`L=0`）默认路由，也不会在停机时误删外部路由。

为彻底消除宿主机冷重启后上游网关仍缓存 `-u` MAC 并直接单播发包（不发 NS）导致的等待窗口，`relaydx` 对非 `external` 的 `-d` 接口内置三层自动自愈机制：

1. **数据面入站首包自愈**（未禁用路由学习时）：按已镜像前缀经内核 ACK 原子成对安装 `proto 169` 策略规则 `from all to <prefix>/<plen> iif <upstream> lookup main suppress_prefixlength <plen>` 与 `from all to <prefix>/<plen> iif <upstream> lookup 16900`（按前缀长度由长到短排在优先级 `32510..32763`），在天然保留主表所有更具体路由（已学习 `/128`、短于 `/64` 上游前缀下切分的 `IA_PD` 委托子网、其他本地网桥/隧道子网及更具体的 RFC 4191 `unreachable` 防环路由）的同时，将尚未学到 `/128` 的同前缀上游入站首包引导至 `-d` 触发内核二层 NDP 解析（在主表最佳匹配不是覆盖该前缀的 `unreachable` / `prohibit` / `blackhole` 拒绝路由的单 `-d` 拓扑下首包零丢包自愈；多 `-d` 自动并发扇出探测且不向 `-u` 反向回声探测）。
2. **控制面下游 `fe80::/64` 邻居 IID 合成预热**：记录 `-d` 上活跃 link-local 邻居的后 64 位接口标识符（IID），在 `/64` 前缀镜像就绪或新增下游 `fe80::` 邻居时自动合成 `prefix64 | iid` 预热探测，在回包到达前提前建立 `/128` 路由。
3. **运行期下游 `NUD_STALE` 节流保活**：对非 `external` 的 `-d` 接口已学习邻居进入 `NUD_STALE` 时按 10 秒节流间隔（低于 RFC 4861 最小 15 秒随机 `ReachableTime`）触发轻量探测，防止单向流量或空闲期被内核 GC 误回收 `/128` 路由，并在设备真实下线时加速收敛清理。

#### `--dns6 ADDR|local`

改写 RA（RDNSS）与 DHCPv6 应答中通告的 IPv6 DNS 服务器地址。

```sh
--dns6 local           # 使用出接口上的本机地址
--dns6 2001:db8::53    # 使用指定的 IPv6 DNS 地址
```

`local` 会依次尝试出接口全局/ULA 地址、`-u` 全局/ULA 地址或出接口 link-local 地址。带认证（`AUTH` 选项）的 DHCPv6 应答保持原样转发，不改写 DNS。

### IPv6 RA 服务器选项

#### `--ra-mode6 slaac|both|dhcp`

服务器 RA 的地址配置标志模式。默认 `slaac`。

| 取值 | 无状态自动配置 SLAAC（`A` 标志） | 有状态 DHCPv6（`M` 标志） |
|------|----------------------------------|---------------------------|
| `slaac` | 是 | 否 |
| `both` | 是 | 是 |
| `dhcp` | 否 | 是 |

当 `--dhcp6 server` 同时开启时，还会自动置上 Other-Config（`O`）标志。

#### `--ra-pref6 low|medium|high`

服务器 RA 的默认路由器与路由信息优先级。默认 `medium`。

#### `--ra-offlink6`

清除服务器 RA Prefix Information 的 On-Link（`L`）标志，使主机把同前缀流量统一发往路由器。

#### `--ra-ula-default6`

即使 `-d` 接口上只有 ULA 前缀（`fc00::/7`），服务器 RA 也照常通告默认路由。

#### `--ra-deprecate-ula6`

当存在公网全局前缀时，在服务器 RA 中将 ULA 前缀的首选寿命设为 `0`，并在 DHCPv6 IA_NA 中跳过 ULA。

### IPv6 DHCPv6 与 NDP 选项

#### `--lease-file6 FILE`

指定 DHCPv6 服务器租约状态输出文件（包含带主机名 IA_NA 的 `IPv6<TAB>hostname` 行及 `# iface DUID iaid hostname expiry assigned len ...` 元数据注释行）。

#### `--lease-hook6 PATH`

指定 DHCPv6 服务器租约变更时执行的回调程序（必须为绝对路径，通过无参 `execv` 调用）。

#### `--static-lease6 DUID:HEX`

静态 DHCPv6 IA_NA 主机后缀分配。可重复。

- `DUID`：偶数长度十六进制客户端 DUID（最多 260 个十六进制字符）。
- `HEX`：32 位十六进制主机标识（分配地址低 32 位为 `prefix + HEX`）。

```sh
--static-lease6 000100012b3c4d5e001122334455:00000001
```

#### `--ndp-prefix6 PREFIX/LEN:IFACE`

静态 NDP「前缀 → 接口」绑定。可重复，同时隐含启用 `--ndp6 relay`。

```sh
--ndp-prefix6 2001:db8:1::/64:lan0
```

#### `--ndp-external6 IFACE`

将下游 `-d IFACE` 标记为 NDP 外部接口：仅处理重复地址检测（DAD，带标记探测路由隔离在策略表 `16901`）与发往本机的流量，不为 `IFACE` 上的其他主机代理邻居请求（NS）、入站表 `16900` 首包发现、`fe80::` IID 预热或 `NUD_STALE` 保活。可重复。

#### `--no-ndp-route6`

开启 NDP 代理时，不向本机内核路由表写入学习到的 `/128` 邻居路由，也不安装上游 `iif` 入站发现策略规则（`32510..32763`）。

### 进程选项

#### `-v`, `--verbose`

提高全局基准日志级别，可重复传入：

| 选项 | 全局基准级别 | 输出范围 |
|------|--------------|----------|
| *（默认）* | `info` | 错误、警告及低频关键生命周期/状态变更（启动就绪 `Relay active`、重载/停止、接口恢复可用、NDP 下游镜像地址增删、RA 旧前缀/路由/RDNSS 废弃、DHCPv6 `IA_NA`/`IA_PD` 租约分配/释放/过期），稳态转发零逐包日志 |
| `-v` | `debug` | 额外输出邻居学习与老化（`Learned`/`Forgot`、IPv4 主机与 ARP 缓存导入、IPv4 路由增删、DHCPv4 路由选项解析、RS 发送） |
| `-vv` 及以上 | `trace` | 额外输出逐包 ARP、NDP（`Got a NS`）、RA（`Got a RA`）与 DHCPv4/DHCPv6（`Got DHCPv6 request`）报文跟踪 |

> 说明：与 `0.2.3` 及更早版本相比，默认运行现输出低频 `info` 生命周期/状态日志（如需恢复仅警告与错误的静默模式，请使用 `--log-level warn`）；原先 `-v` 下可见的高频逐包日志（`Got a NS`、`Got a RA`、`Got DHCPv6 request`）现调整至 `-vv`（`trace`）或 `--log-level <subsys>=trace`。

#### `--log-level SPEC`

以逗号分隔的规则（`LEVEL` 或 `TARGET=LEVEL`，从左到右求值，可重复传入）设置全局日志级别或按子系统精细覆盖：

- **级别**：`error`、`warn`（或 `warning`）、`info`、`debug`、`trace`。
- **子系统**：`core`、`link`、`arp4`、`dhcp4`、`route4`、`ra6`、`dhcp6`、`ia6`、`ndp6`。
- **分组别名**：`ipv4`（`arp4,dhcp4,route4`）、`ipv6`（`ra6,dhcp6,ia6,ndp6`）、`all`。
- **求值与覆盖规则**：`-v` 与 `--log-level` 按命令行从左到右依次生效。不带目标名的裸 `LEVEL` 或 `all=LEVEL` 会重设全局基准级别并**清空**此前设置的子系统覆盖（因此应先写全局级别、后写 `SUBSYS=LEVEL`），而 `-v` 仅提升全局基准级别（低于 `debug` 时升至 `debug`，已处于 `debug` 及以上时升至 `trace`），**不会清空**显式指定的 `SUBSYS=LEVEL` 子系统覆盖。

示例：

```sh
--log-level warn                        # 静默模式：仅输出警告与错误
--log-level info,ndp6=debug             # 默认 info，同时观察 NDP 邻居路由学习
--log-level warn,ipv6=info,ndp6=trace   # 仅抓取 NDP 逐包跟踪，屏蔽其余噪声
```

`relaydx` 会按运行环境自动选择**单一**日志输出通道，避免重复双写或容器内无效 `/dev/log` 调用：

- **终端 / Docker 容器 / 文件重定向**：向 `stderr` 输出带毫秒级本地时间戳的单行文本（`2026-12-10 09:20:00.123 [INFO][ndp6] ...`）。
- **systemd 前台服务**（`STDERR` 与 `JOURNAL_STREAM` 匹配）：向 `stderr` 输出带原生优先级前缀的单行文本（`<6>[INFO][ndp6] ...`），原生支持 `journalctl -p` 级别过滤且不产生 `LOG_PERROR` 重复行。
- **`--daemon` 后台守护进程**：转入后台后切换至 `syslog`（标识 `relaydx`，设施 `LOG_DAEMON`）。

所有日志写出均为严格非阻塞模式：当终端暂停输出（`Ctrl-S` / `XOFF`）、管道写满或 `/dev/log` 接收端停滞时，无法立即写入的日志会直接丢弃并累计计数，绝不阻塞单线程转发主循环；待输出端恢复可写后，`relaydx` 会先补齐可能被截断的半行换行，再输出一条 `[WARN][core] Dropped N log message(s) (output sink busy or unavailable)` 汇总提示（若丢弃期间包含 `error` 级别日志则提升为 `[ERROR]`）。

#### `--daemon`

调用 `daemon(0, 0)` 转入后台并写 PID 文件。随仓库提供的 systemd 单元为 `Type=notify`，**切勿**添加 `--daemon`。

#### `-p`, `--pidfile FILE`

配合 `--daemon` 使用的 PID 文件路径。默认 `/var/run/relaydx.pid`。

#### `--no-watch`

单次运行模式：不等待接口出现或完成 DAD，也不在链路或地址变化时热重载。

#### `--no-sysctl`

不自动修改 `/proc/sys/net` 下的转发与 `accept_ra` 参数。

默认按已启用的功能自动写入：

| 条件 | Sysctl | 值 |
|------|--------|----|
| 启用 IPv4 | `/proc/sys/net/ipv4/ip_forward` | `1` |
| 启用 IPv6 中继/NDP 且有 `-u` | `/proc/sys/net/ipv6/conf/<upstream>/accept_ra` | `2` |
| 启用任一 IPv6 功能 | `/proc/sys/net/ipv6/conf/all/forwarding` | `1` |

#### `-h`, `--help`

向 stdout 打印帮助并以 `0` 退出。

## 转发所需的内核与防火墙配置

成功进行三层转发需要以下 Linux 设置。除非传入 `--no-sysctl`，`relaydx` 会自动设置
forwarding 和上游 `accept_ra`。

| 地址族 | 必要设置 | 用途 |
|--------|----------|------|
| IPv4 | `net.ipv4.ip_forward=1` | 在中继接口间转发 IPv4 |
| IPv4 非对称路径 | `net.ipv4.conf.all.rp_filter=0` 与 `net.ipv4.conf.<iface>.rp_filter=0` | 避免跨策略路由表返回流量被严格反向路径过滤丢弃 |
| IPv6 | `net.ipv6.conf.all.forwarding=1` | 转发 IPv6 |
| IPv6 RA 上游 | `net.ipv6.conf.<upstream>.accept_ra=2` | 全局 forwarding 开启后仍从上游 RA 学习路由 |
| 所有 IPv6 接口 | `net.ipv6.conf.<iface>.disable_ipv6=0` | 保持 IPv6 和 link-local 地址可用 |

防火墙需放行所选接口间的 FORWARD 流量、必要的 ICMPv6（RS、RA、NS、NA、Packet Too Big、Time Exceeded），以及启用 DHCP 中继时的 IPv4 UDP 67/68 和 IPv6 UDP 546/547。无需开启内核 `proxy_arp` 或 `proxy_ndp`。

使用 `--no-sysctl` 时的最小手动配置示例：

```sh
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv4.conf.all.rp_filter=0
sysctl -w net.ipv4.conf.wan0.rp_filter=0
sysctl -w net.ipv4.conf.lan0.rp_filter=0
sysctl -w net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv6.conf.wan0.accept_ra=2
```

## 接口监视

接口监视默认开启。`relaydx` 可以在配置的接口尚不存在或没有载波时启动。它会等到每个接口同时处于管理 up 且 running（`IFF_UP | IFF_RUNNING`），且参与 IPv6 的接口已完成 `fe80::/64` Link-Local 重复地址检测（DAD，非 `IFA_F_TENTATIVE`）后再启动中继模块，避免开机瞬间触发 `Address not available`。任一侧 down 或消失时，守护进程会清除已学习的路由（以及 NDP 代理镜像到下游接口的全局 IPv6 地址）并等待；全部接口恢复后再重新初始化模块。同时监听 `RTMGRP_IPV4_IFADDR` 与 `RTMGRP_IPV6_IFADDR`，比对有效地址集指纹（忽略周期性 RA/DHCP 寿命刷新与 NDP 下游镜像地址），并通过 400 ms 防抖定时器将切热点瞬间的连续地址变更合并为单次干净重载。`-u` 上隐私（临时）地址的轮换不会触发重载。

重载会重启所有模块：当 `--server6` 与用于 IPv4 中继的 `-u` 同时使用时，`-u` 掉载波也会使 `-d` 上的 IPv6 服务器短暂停止。

单次运行请传 `--no-watch`；若 `/proc/sys/net` 由外部管理请传 `--no-sysctl`。

| 信号 | 动作 |
|------|------|
| `SIGINT`、`SIGTERM` | 停止事件循环并以 `0` 退出 |
| `SIGHUP` | 丢弃中继状态并立即重载 |
| `SIGCHLD` | 回收子进程（`--lease-hook6`） |

## systemd

发布压缩包已包含 `install.sh`、`relaydx.service` 和 `relaydx.default`。
按 **发布包** 一节安装后，先编辑 `/etc/default/relaydx` 中的
`RELAYDX_OPTIONS`，再启动服务。

若从源码目录安装：

```sh
sudo cmake --install cmake-build-linux --prefix /usr
sudo install -m 0644 contrib/relaydx.service /etc/systemd/system/relaydx.service
sudo install -m 0644 contrib/relaydx.default /etc/default/relaydx
sudo systemctl daemon-reload
sudo editor /etc/default/relaydx
sudo systemctl enable --now relaydx
sudo systemctl status relaydx
```

不要加 `--daemon`；该单元为 `Type=notify`，由 systemd 配合 watchdog 监控前台进程。

## 许可

GPL-2.0。详见 `LICENSE`。

## 参考项目

- `relayd`: <https://github.com/openwrt/relayd>
- `6relayd`: <https://github.com/sbyx/6relayd>
- `libubox`: <https://github.com/openwrt/libubox>
