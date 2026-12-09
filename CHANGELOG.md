# Changelog

本项目所有重要变更均记录于此文件。
格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [0.2.2] - 2026-12-09

### 🐛 Bug Fixes
- 修复上游 `-u` 由 NetworkManager 等用户态网络管理器附加 `IFA_F_NOPREFIXROUTE`（以及切热点新前缀尚处 DAD 窗口期）时，NDP 代理在下游 `-d` 接口触发 `Network is unreachable` 的问题：下游镜像地址固定设置 `IFA_F_NOPREFIXROUTE` 与 `IFA_PROTO`（`169`）归属标记（剥离 `IFA_F_MANAGETEMPADDR`，点对点 `peer` 地址仅镜像 `IFA_LOCAL` 本端 `/128`，不强制 `IFA_F_NODAD` 以保留下游地址冲突检测；管理员预设或运行期接管的下游地址不被覆盖或停机误删，管理员撤销下游地址或外部直接删除下游镜像地址后若上游仍持有该地址则自动恢复镜像，并在 `SIGKILL` 重启后自动对账清理旧镜像地址与旧 `proto 169` 路由），同时通过 `ip -6 rule pref 32765 fwmark 0x524458 oif <iface> lookup 16900` 在独立策略路由表中以 `NLM_F_APPEND` 与基于 `CLOCK_MONOTONIC` 的 `RTA_EXPIRES` 剩余生存期维护多下游共存的链路前缀探测路由，不污染主表或抢占上游路由、停机不误删外部路由，并保留混合模式下镜像地址触发的 RA/DHCPv6 前缀刷新

## [0.2.1] - 2026-12-08

### 🐛 Bug Fixes
- 修复 `init_ndp_proxy()` 在同一 `NETLINK_ROUTE` 套接字上未等待 `RTM_GETADDR`（`NLM_F_DUMP`）读取完 `NLMSG_DONE` 即并发发送 `RTM_GETNEIGH`（`NLM_F_DUMP`）触发内核 `-EBUSY`、导致启动或重载后已有 IPv6 邻居未能立即导入 `/128` 路由的问题；同时补齐边缘触发套接字在 `ENOBUFS` 下的持续排空处理
- 移除 `compose.yaml` 与 Docker 部署文档中默认的 `/proc/sys/net` 读写挂载，统一改为宿主机 `sysctl.d` 配合 `--no-sysctl`，兼容 Docker 29+ / `runc` 1.2+ 对 `/proc` 子路径挂载的安全限制

## [0.2.0] - 2026-12-08

### 💥 Breaking Changes
- 全面精简并统一命令行参数体系：以 `-u, --upstream IFACE` 与 `-d, --downstream IFACE` 替代原有的 `-M`/`-i`/`-I`/`.`/`~IFACE` 组合，废除 `optional_argument` `=` 陷阱与逗号/魔术数字参数（重命名 `--bcast4`、`--arp-timeout4`、`--no-dhcp4-router`、`--no-host-route4`、`--ndp6 relay|off`、`--dns6 ADDR|local`、`--ra-mode6 slaac|both|dhcp`、`--ra-pref6`、`--ra-offlink6`、`--ra-ula-default6`、`--ra-deprecate-ula6`、`--lease-file6`、`--lease-hook6`、`--static-lease6`、`--ndp-prefix6`、`--ndp-external6`、`--no-ndp-route6`、`--daemon`、`--no-watch`、`--no-sysctl`，并将初始 RS 内置到 `--ra6 relay`）。旧参数会给出替换提示并以状态码 `1` 退出，迁移对照见 README「从 0.1.x 迁移」
- 所属功能未启用时，相关选项改为直接报错而非静默忽略；`--static-lease6`、`--ndp-prefix6` 格式在启动参数解析阶段即校验；只允许一个 `-u`

### 🚀 Features
- 新增 `--arp-subnet4` 上游子网过滤开关，自动绑定 `-u` 上游接口当前 IPv4 CIDR（点对点地址同时接受对端地址）过滤实时 ARP 学习、内核 `RTM_GETNEIGH` 邻居缓存导入与 ARP 转发，同时保留 `--local4` 应答与 DHCPv4 广播透传
- RA 中继模式按上游路由器缓存前缀、路由信息（RIO）与 RDNSS 并跨软重载保留：路由器不再通告自身条目时，或链路重置（切换热点）后路由器 8 秒内未再次通告时（即使内核仍保留旧 SLAAC 地址），自动向下游补发废弃 RA；一个路由器的 RA 不会废弃另一个路由器的条目
- systemd 单元新增 `RestartPreventExitStatus=1`；`install.sh` / `relaydx-update` 检测到 `/etc/default/relaydx` 含旧参数时给出警告，`relaydx-update` 不再在此情况下重启服务

### 🐛 Bug Fixes
- 修复启用 IPv6 时接口刚 `IFF_RUNNING` 但 `fe80::` Link-Local 仍处于 `IFA_F_TENTATIVE`（DAD 未完成）或尚无全局地址时启动/探测触发 `Address not available` 与 `Network unreachable` 的问题；超过 30 秒仍无可用 Link-Local 时输出排查提示
- 接口监视器补充订阅 `RTMGRP_IPV6_IFADDR`，引入有效地址集指纹比对与 400 ms 防抖重载（忽略周期性 RA/DHCP 寿命刷新、NDP 下游镜像地址、纯新增上游 SLAAC 地址及隐私临时地址轮换），netlink 溢出（`ENOBUFS`）时自动全量重同步，并在重载/退出时自动清理 NDP 代理镜像到下游接口的旧全局 IPv6 地址
- 修复 `--static-lease6`（原 `--lease6`）静态租约在首次运行时重载后被解析破坏、导致进程以状态码 4 退出的问题
- 修复 `--server6` 与上游接口并存时未在 DHCPv6 服务器入口隔离上游接口的问题

## [0.1.5] - 2026-11-27

### 🚀 Features
- 新增 Docker 容器化部署支持，提供零 QEMU 多架构发布镜像（`Dockerfile.release`）、本地开发构建镜像（`Dockerfile`）与 `compose.yaml` 编排示例
- 支持 SemVer 预发布版本号（如 `v0.2.0-rc.1`）在 CMake 构建、发布流水线与 `relaydx-update` 中的端到端校验

### 🐛 Bug Fixes
- 修复主线 Linux 内核未定义 `PACKET_RECV_TYPE` 时 IPv4 广播/DHCP 原始套接字误捕获单播及出站报文的问题，改为挂载内核 BPF 过滤器并校验链路帧类型
- 修复 DHCPv4 中继改写广播标志后重算 UDP 校验和的按位取反顺序错误，为 `--broadcast4` 转发补齐虚拟网卡/网桥 `CHECKSUM_PARTIAL` 场景下的 UDP 校验和重算，并过滤分片 IPv4 报文与非法默认网关地址
- 修复 IPv4 ARP 与邻居表学习未过滤 `0.0.0.0`、环回、组播/广播及 `NUD_NOARP` 伪邻居的问题，修复 `--local4` 未注册 `RT_TABLE_LOCAL` 本地路由导致内核拒绝 `RTA_PREFSRC`（`EINVAL`）与回包无法上送本机的问题，并支持对 `--local4` 地址的 RFC 5227 ARP Probe 冲突响应
- 修复 DHCPv6 中继开启 `--rewrite-dns6` 时误丢弃带认证（`AUTH`）应答与无全局地址下游接口应答/RA 的问题，增加 master 与 link-local DNS 地址回退
- 修复 DHCPv6 中继在上下游均无全局地址时丢弃请求的问题，遵循 RFC 8415 将 `link-address` 置为 `::` 并转发至链路范围中继/服务器组播组 `ff02::1:2`
- 修复 DHCPv6 服务器嵌套 `RELAY-FORW` 应答截断尾部选项、`--lease6` 静态租约重复插入、`--state6` 租约状态文件栈缓冲区溢出、以及 `IA_PD` 租约过期或仅 `SOLICIT` 时残留内核路由的问题
- 修复 `SIGTERM`/`SIGINT`/`SIGHUP` 直接异步调用 `uloop_end()` 导致的事件循环唤醒竞态，统一改为通过 `uloop_signal` 管道安全分发；在 NDP 邻居超时中改用 `CLOCK_MONOTONIC` 单调时钟

### 🧰 Maintenance
- 重构 GitHub Actions `release.yml` 与 `ci.yml`，全量升级至原生 Node 24 Action 基线，接入 GHCR 多架构镜像自动发布与零 Annotations 门禁

## [0.1.4] - 2026-09-07

### 🚀 Features
- 移除未使用的地址抑制命令行参数，并为 `relaydx-update` 增加 GitHub 下载加速镜像（`--mirror` / `RELAYDX_GITHUB_MIRROR`）支持

## [0.1.3] - 2026-09-07

### 🚀 Features
- 新增 `relaydx-update` 在线升级工具与端到端校验测试，支持按当前架构下载并校验 GitHub Release 静态包

## [0.1.2] - 2026-09-07

### 🚀 Features
- 支持在无地址（addressless）接口上运行 IPv4 与 IPv6 中继

## [0.1.1] - 2026-09-07

### 🧰 Maintenance
- 将归档打包流程收敛至 GitHub Actions 发布工作流

## [0.1.0] - 2026-09-07

### 🚀 Features
- 发布首个统一单进程双栈中继版本，提供 `x86_64` 与 `aarch64` 完全静态链接的 musl 二进制发布包、systemd 看门狗集成与 Linux `netns` 网络端到端测试
