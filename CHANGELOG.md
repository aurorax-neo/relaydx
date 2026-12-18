# Changelog

本项目所有重要变更均记录于此文件。
格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循 [Semantic Versioning](https://semver.org/lang/zh-CN/)。

## [0.2.5] - 2026-12-18

### 🚀 Features
- 增强 `--arp-subnet4` 支持上游 `-u` 无本机 IPv4 地址的“企业无线单 IP 模式”（如将 `-u` 设为 NetworkManager `ipv4.method disabled`，使无线网卡 MAC 在无线控制器侧仅携带下游路由器的唯一 DHCPv4 地址）：当 `-u` 无内核 IPv4 地址且启用 `--dhcp4` 时，自动从发往下游客户端的 DHCPv4 应答（`yiaddr` + Option 1 子网掩码 + Option 3 网关）学习当前活跃上游 CIDR 与默认路由，跨 `SIGHUP`/地址软重载自动保持，并在 `-u` 链路断开（切热点）时自动清空

### 🐛 Bug Fixes
- 彻底消除共享企业 Wi-Fi 下的 IPv4 ARP/GARP 广播风暴与交换机 ARP 防漂移限速误触发：
  - 移除 `relayd_refresh_host()` 稳态主机刷新时向对端接口广播双帧免费 ARP（Gratuitous ARP Request + Reply）的旧逻辑，MAC 变更时仅静默更新本地 ARP 缓存
  - 上游 `-u` 接口在 `RTM_GETNEIGH` 启动导入与实时 ARP 处理中不再学习无关同网段无线终端或第三方 GARP（`spa == tpa`），引入 16 槽轻量请求者缓存仅在下游真实应答时首包零丢包建表回送；`host_entry_timeout()` 仅在主机所属接口探测（不再跨接口喷射广播），`-u` 上的非网关临时对端空闲到期静默移除（零探测），网关与 `-d` 主机到期前优先发送二层单播探测，并将下游针对已知活跃目标的二层单播 `NUD_PROBE` 网关续期保持二层单播透传（稳态下 Wi-Fi 侧零广播 ARP）
  - 移除无地址接口回退使用的 `DUMMY_IP`（`1.1.1.1`），修复下游设备 ARP 表中 Cloudflare DNS `1.1.1.1` 被污染劫持的问题；`-u` 探测优先复用已学习的下游客户端租约 IP，与交换机 DHCP Snooping 绑定表保持一致
  - 指定 `-u` 时启用 DHCPv4 方向与客户端 MAC 隔离（`BOOTREQUEST` 仅允许 `-d -> -u`，`BOOTREPLY` 仅允许 `-u -> -d` 且校验 `chaddr` 属于下游客户端），忽略共享 Wi-Fi 上其他无线终端的广播 DHCP 应答与下游私接 DHCP 干扰，并将 `--bcast4` 非 DHCP IPv4 广播同步纳入 `--arp-subnet4` 源网段过滤

## [0.2.4] - 2026-12-10

### 💥 Breaking Changes
- 调整默认日志级别与 `-v` 粒度映射：默认运行（不传 `-v`）由 `<= 0.2.3` 的仅输出警告/错误调整为 `info`（输出启动就绪、重载/停止、接口可用性、NDP 下游镜像增删、RA 旧前缀废弃及 DHCPv6 `IA_NA`/`IA_PD` 租约变更等低频状态事件，稳态转发零逐包输出；如需恢复仅警告/错误模式，请传入 `--log-level warn`）；单个 `-v` 现映射为 `debug`（邻居/主机/路由学习），原先在 `-v` 下输出的逐包报文日志（如 `Got a NS`、`Got a RA`、`Got DHCPv6 request`）迁移至 `-vv`（`trace`）或 `--log-level <subsys>=trace`

### 🚀 Features
- 重构统一分级分模块日志系统（`src/log.h`、`src/log.c`）：消除历史 IPv4（`DPRINTF`/`perror`）与 IPv6（`syslog`）日志割裂，统一划分为 5 个级别（`error`、`warn`、`info`、`debug`、`trace`）与 9 个子系统标签（`core`、`link`、`arp4`、`dhcp4`、`route4`、`ra6`、`dhcp6`、`ia6`、`ndp6`，含 `ipv4`/`ipv6`/`all` 分组别名），新增 `--log-level SPEC` 细粒度过滤选项；自动识别容器/终端（带毫秒时间戳 `stderr`）、systemd 前台服务（匹配 `JOURNAL_STREAM` 输出 `<prio>` 原生优先级单通道文本，消除 `LOG_PERROR` 双写重复）与 `--daemon`（非阻塞 `/dev/log` `syslog`）三种单通道输出模式；限流器仅在对应子系统级别启用时计数，新增基于 `uloop_timeout` 的 5 秒窗口到期主动刷出及槽位淘汰/重载/退出兜底刷出（不再依赖下一条同类日志触发抑制摘要）；对终端/PTY（`Ctrl-S` / `XOFF` 流控暂停）、管道与套接字 `stderr` 通过 `/proc/self/fd/2` 独立 `O_NONBLOCK | O_NOCTTY` 文件描述与 `MSG_DONTWAIT | MSG_NOSIGNAL` 实现零副作用非阻塞写出（不篡改父会话共享 `STDERR_FILENO` 阻塞标志，无 `/proc` 且无法重开终端设备时直接非阻塞丢弃不阻塞，后台化时释放终端句柄并跨 `uloop_done()` 保持忽略 `SIGPIPE`），`--daemon` 模式改用非阻塞 `/dev/log` 套接字（支持 `SOCK_DGRAM` ↔ `SOCK_STREAM` 在 `EPROTOTYPE` / 重启下的双向实时切换自愈）消除慢/停滞 `syslog` 接收端阻塞单线程转发的风险，并在输出端恢复可写后由定时器按 `1 s → 30 s` 有界退避主动补齐终端截断半行换行、输出 `Dropped N log message(s) (output sink busy or unavailable)` 丢弃汇总提示；同时为 NDP 下游镜像地址增删补齐经 `rtnl_cmd_socket` 的同步内核 ACK 校验（内核拒绝时不误报 `Mirrored` / `Restored` / `Removed` 且保留待安装状态供恢复后自动重试）及重复残留 `proto 169` 策略规则与单播路由的精确对账计数

## [0.2.3] - 2026-12-09

### 🚀 Features
- 新增 IPv6 NDP 代理三层冷重启自愈与运行期保活机制（零新增参数，默认随 `--ndp6 relay` 生效）：
  1. **数据面入站首包自愈**：启用路由学习时按已镜像前缀经内核 ACK 原子成对安装并自愈 `proto 169` 上游入站策略规则（`to <prefix>/<plen> iif <upstream> lookup main suppress_prefixlength <plen>` + `to <prefix>/<plen> iif <upstream> lookup 16900`，优先级 `32510..32763`），在上游网关仍缓存 `-u` MAC 直接单播发包且下游使用随机隐私地址 / RFC 7217 / DHCPv6 / 静态地址时，天然保留主表所有更具体子网路由（`/128`、`IA_PD` 委托子网、本地子网及更具体 `unreachable` 路由）的同时引导首包在 `-d` 触发内核 NDP 解析（无覆盖性拒绝路由的单 `-d` 拓扑下首包零丢包送达并毫秒级写入 `proto 169` `/128` 路由；多 `-d` 自动扇出探测且不向 `-u` 反向回声；`--ndp-external6` 隔离至策略表 `16901`；`SIGKILL` 重启——含改为 `--ndp6 off`、仅启用 `-4` 或对调 `-u`/`-d` 接口重启——均自动对账清理残留 `proto 169` 策略规则、主表 `/128` 路由、探测路由与下游镜像地址）
  2. **控制面下游 `fe80::/64` 邻居 IID 合成预热**：跟踪非 `external` 下游接口活跃 link-local 邻居 IID，在 `/64` 前缀镜像就绪（含下游 DAD 完成后）或新增 `fe80::` 邻居时自动合成 `prefix64 | iid` 预热建立 `/128` 路由
  3. **运行期下游 `NUD_STALE` 节流保活**：仅对非 `external` 下游接口已学习邻居启用 10 秒节流保活探测，防止空闲或单向出站场景被内核 GC 静默回收 `/128` 路由并加速离线主机清理
- 策略规则与探测路由安全边界：上游成对规则将前缀待安装/冲突待恢复状态与主表保护规则、转发规则归属分开记录（首次或启动同步安装遇到同优先级 `EEXIST` 前置冲突时保留待恢复记录且不改动外部规则，若后方已存在无条件转发规则仍补装并记录自建的主表 `suppress_prefixlength` 保护规则，待冲突解除自动核对补装、或待前缀撤销且确认无条件转发规则已消失后及时清理，不误删管理员预置保护规则）；上游入站规则与下游 `oif` 探测规则在安装、停机和启动对账两条路径均核对完整选择条件与桶内顺序（仅清理与 relaydx 生成签名完全一致且无前置通配冲突的 `proto 169` 规则，不误删 `ipproto` 等窄化前置规则）；订阅 `RTNLGRP_IPV6_RULE`（`RTM_DELRULE`）与 `RTNLGRP_IPV6_ROUTE`（`RTM_DELROUTE`），按上游 `iif`、目标前缀及预期优先级匹配入站规则删除事件（含同时携带 `iif` 与 `oif` 的前置冲突规则），无需等待上游地址刷新即可自愈被外部删除或解除前置冲突的上游主表保护规则与 `lookup 16900` 入站转发规则（同时区分外部删除与程序自身主动回滚，保护规则因前置冲突无法恢复时先撤销自有转发规则以避免绕过主表更具体路由；高频连续删除触发限流后保留待恢复状态，冷却结束自动核对前缀有效性并按指数退避恢复规则对与探测路由），策略表 `16900`/`16901` 自有探测前缀路由被删除且前缀仍被引用时按单调时钟剩余寿命同步恢复，下游探测发送前附带 `RTA_IP_PROTO = IPPROTO_ICMPV6` 校验带标记 `oif` 实际 ICMPv6 选路确为直连链路路由（未就绪或经网关转发时跳过发送并保留待重试状态，待更高优先级或同优先级 `32765` 冲突规则及网关路由解除并恢复直连选路后自动恢复探测，绝不回退至网关污染邻居表）；被内核标记 `NLM_F_DUMP_INTR` 的枚举视为未知并重试，仍失败则保留保护规则

### 🧰 Maintenance
- 将 DHCPv6 `IA_NA` / `IA_PD` 租约获取与释放端到端测试客户端收敛至仓库内 `tests/dhcp6-client.py`，移除对外部固定 `/tmp` 脚本路径的依赖，使干净环境可直接运行全套 DHCPv6 网络命名空间测试
- 加固发布工作流门禁（`scripts/release-gate.sh`、`scripts/verify-release-package.py` + `.github/workflows/release.yml`）：复用已有 GitHub Release 制品前强制要求并逐架构隔离校验 `.tar.gz` 与 `.tar.gz.sha256`（以及已有 `checksums.txt`）一致性、归档成员安全性、静态 ELF 目标架构与包内版本元数据；同时独立核查 GHCR 目标标签 `linux/amd64` 与 `linux/arm64` 镜像清单，镜像缺失或架构不全时直接复用经 SHA256 校验的发布包补推多架构镜像（无需强制重编二进制），并仅在目标标签为最高正式版时推进 `:latest` 标签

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
