# relaydx

[English](README.md) | [中文](README.zh.md)

`relaydx` relays IPv4 ARP/DHCP and IPv6 RA, DHCPv6 and NDP between
interfaces in one process and one event loop.

There is no configuration file: pass everything on the command line.
The systemd unit forwards those flags through `RELAYDX_OPTIONS`.

## Features

- IPv4 ARP proxying, host-route management and upstream subnet filtering
- IPv4 DHCP and broadcast forwarding
- IPv6 Router Advertisement relay (with automatic stale-prefix deprecation) or server mode
- DHCPv6 relay or server mode, including IA_NA and prefix delegation
- IPv6 Neighbor Discovery proxy and route learning
- Built-in interface hotplug, carrier, IPv6 DAD and IPv4/IPv6 debounced address monitoring

The daemon is Linux-specific and must run as root because it uses raw packet
sockets and rtnetlink. By default it enables kernel forwarding for each active
address family. In IPv6 relay mode it sets the upstream interface's `accept_ra`
to `2` before enabling global IPv6 forwarding, so upstream Router
Advertisements continue to be accepted.

## Build

Linux only. Requires CMake and a C99 compiler; no extra libraries.

```sh
cmake --preset linux
cmake --build --preset linux-release
sudo cmake --install cmake-build-linux --prefix /usr
```

## Release packages

Official release binaries are fully static musl builds, so they do not require
a particular glibc version. For x86-64 Linux, download and install with:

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

For ARM64, use:

```sh
TARGET=aarch64-unknown-linux-musl
```

Each archive has one top-level directory with a flat layout:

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

`install.sh` installs the binary to `/usr/sbin/relaydx`, the updater to
`/usr/sbin/relaydx-update`, the version metadata to
`/usr/share/relaydx/version.txt`, the unit to
`/etc/systemd/system/relaydx.service`, and the initial configuration to
`/etc/default/relaydx`. An existing configuration is preserved. Remove the
program with `sudo ./uninstall.sh`; add `--purge` to remove the configuration.

### Updating an installed release

Install the latest GitHub Release for the current CPU architecture:

```sh
sudo relaydx-update
```

Install a specific release:

```sh
sudo relaydx-update v0.2.5
```

If GitHub is slow or blocked, use a download mirror that prefixes GitHub URLs,
such as `https://ghfast.top`:

```sh
sudo relaydx-update --mirror https://ghfast.top
sudo RELAYDX_GITHUB_MIRROR=https://ghfast.top relaydx-update v0.2.5
```

The same variable can be stored in `/etc/default/relaydx`:

```sh
RELAYDX_GITHUB_MIRROR=https://ghfast.top
```

The updater then downloads from:

```text
https://ghfast.top/https://github.com/aurorax-neo/relaydx/releases/download/...
```

The updater detects `x86_64` or `aarch64`, downloads the matching static-musl
archive and SHA256 file, verifies and installs it, preserves
`/etc/default/relaydx`, and restarts `relaydx.service` only if it was running.
If the requested version is already installed, it exits successfully without
downloading or restarting anything. The updater requires `curl`, `sha256sum`,
`tar`, and valid system CA certificates.

Pushing a SemVer tag matching `version.txt` with a non-empty section in
`CHANGELOG.md` starts `.github/workflows/release.yml`. The workflow validates
release metadata, builds and statically verifies both musl target archives,
generates SHA256 checksums (`*.sha256` and `checksums.txt`), publishes the
GitHub Release, and pushes a zero-QEMU multi-arch (`linux/amd64`,
`linux/arm64`) image to GHCR. If both archives are already attached to the
GitHub Release and `force_build` is not set, the workflow syncs the
`CHANGELOG.md` notes and skips rebuilding.

## Docker deployment

Multi-architecture (`linux/amd64`, `linux/arm64`) container images built from
static musl binaries on `alpine:3.21` are published to GitHub Container
Registry:

```sh
docker pull ghcr.io/aurorax-neo/relaydx:latest
```

Because `relaydx` operates directly on host L2/L3 interfaces (`AF_PACKET`) and
kernel policy routing tables (`NETLINK_ROUTE`), run the container on a Linux
host with `--network host` and `NET_ADMIN` + `NET_RAW` capabilities.

With `--network host`, `/proc/sys` is mounted read-only inside unprivileged
containers, Docker rejects `--sysctl`, and Docker 29+ / `runc` 1.2+ blocks bind
mounts inside `/proc` (`-v /proc/sys/net:/proc/sys/net:rw` fails with
`cannot be mounted because it is inside /proc`). Configure the forwarding
sysctls on the host first (see **Required kernel and firewall configuration**)
and pass `--no-sysctl` to the container:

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

For Docker Compose or local source builds, apply `/etc/sysctl.d/99-relaydx.conf`
for your interfaces, edit the interface names in `compose.yaml`, and run:

```sh
# Pull the prebuilt GHCR image:
docker compose up -d

# Or build locally from source via Dockerfile:
docker compose up -d --build
```

## Quick start

Relay both IPv4 and IPv6 between an upstream interface and a downstream
interface (restricting IPv4 ARP learning to `wan0`'s active subnet):

```sh
relaydx -4 -6 -u wan0 -d lan0 --dhcp4 --bcast4 --arp-subnet4
```

IPv4 relay between `wan0` and `guest0`, plus IPv6 RA/DHCPv6 server on `guest0`:

```sh
relaydx -4 --server6 -u wan0 -d guest0 --dhcp4
```

IPv4-only relay with local host access to the relayed network:

```sh
relaydx -4 -u wlan0 -d br-lan --dhcp4 --bcast4 --local4 192.168.1.2
```

IPv6 relay with an external NDP downstream interface (DAD only):

```sh
relaydx -6 -u wan0 -d lan0 --ndp-external6 lan0
```

Standalone IPv6 server with DNS rewrite, a static IA_NA lease, a lease file,
and an update hook:

```sh
relaydx --server6 -d lan0 \
    --dns6 fd00:53::1 \
    --static-lease6 000100012b3c4d5e001122334455:00000001 \
    --lease-file6 /var/lib/relaydx/leases \
    --lease-hook6 /usr/local/sbin/relaydx-lease-hook
```

Foreground debug run:

```sh
relaydx -vv -4 -6 -u wan0 -d lan0 --dhcp4
```

## Migrating from 0.1.x

The command line was redesigned around one upstream (`-u`) and one or more
downstream (`-d`) interfaces. Every interface is now written once:

```sh
# 0.1.x
relaydx -4 -6 -M wls224 -I wls224 -I ens256 --broadcast4 --dhcp4
# now
relaydx -4 -6 -u wls224 -d ens256 --bcast4 --dhcp4
```

| 0.1.x | Now |
|-------|-----|
| `-M IFACE`, `--master6 IFACE` | `-u IFACE` |
| `-M .` (IPv6 server without upstream) | omit `-u` |
| `-I IFACE`, `--managed-interface IFACE` | `-u IFACE` or `-d IFACE` |
| `-i IFACE`, `--interface IFACE` | `-u`/`-d IFACE` plus `--no-host-route4 IFACE` |
| `-i '~IFACE'` | `-d IFACE --ndp-external6 IFACE` |
| `-d`, `--daemon` | `--daemon` (`-d` is now `--downstream`) |
| `--broadcast4` | `--bcast4` |
| `--timeout4 SEC` | `--arp-timeout4 SEC` |
| `--no-dhcp4-parse` | `--no-dhcp4-router` |
| `--ndp6` | `--ndp6 relay` |
| `--rs6` | automatic with `--ra6 relay` |
| `--learn-routes6` | default with NDP relay (`--no-ndp-route6` disables) |
| `--rewrite-dns6`, `--rewrite-dns6=ADDR` | `--dns6 local`, `--dns6 ADDR` |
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

`relaydx` names the replacement when it sees a removed option and exits with
status `1`; the shipped systemd unit does not restart on status `1`
(`RestartPreventExitStatus=1`). `install.sh` and `relaydx-update` warn when
`/etc/default/relaydx` still contains removed options, and `relaydx-update`
then leaves the running service alone until the file is updated.

## Command line

```text
relaydx [options] [-u IFACE] -d IFACE [-d IFACE ...]
```

Must run as root. Enable at least one address family (`-4`, `-6`, `--server6`,
or an individual IPv4/IPv6 feature).

```sh
relaydx --help
```

### Invocation rules

- Unknown options, extra positional arguments, or missing families/interfaces
  print an error or help text and exit `1`.
- Interface names are Linux device names (at most 15 characters, `IFNAMSIZ - 1`).
- Every option that takes a value accepts either `--opt VALUE` or `--opt=VALUE`.
- Only one `-u` is allowed; `-d` may be repeated.
- Options that only make sense for a disabled feature are rejected instead of
  being silently ignored (for example `--lease-file6` without DHCPv6 server
  mode, `--ra-mode6` without RA server mode, `--ndp-prefix6` without NDP relay,
  `--arp-timeout4` without `-4`, or `--no-dhcp4-router` without `--dhcp4`).
- Removed 0.1.x options (`-M`, `-i`, `-I`, `--broadcast4`, `--state6`, …) are
  reported with their replacement; see **Migrating from 0.1.x**.
- Flags are applied in command-line order. If both `-6` and `--server6` are
  given, the later preset wins for overlapping settings, and individual
  `--ra6` / `--dhcp6` / `--ndp6` flags can refine it further:

```sh
# IPv6 RA + NDP relay, without DHCPv6
relaydx -6 --dhcp6 off -u wan0 -d lan0

# IPv6 server on lan0, plus NDP proxy against wan0
relaydx --server6 --ndp6 relay -u wan0 -d lan0
```

### Exit status

| Status | Meaning |
|--------|---------|
| `0` | Clean shutdown (`SIGINT` / `SIGTERM`), or `--help` |
| `1` | Invalid options, or the event loop stopped with `--no-watch` |
| `2` | Not root, or uloop / core / link-monitor initialization failed |
| `4` | Interfaces looked ready but the relay modules failed to start |

### Modes and topology

#### `-4`, `--ipv4`

Enable IPv4 ARP proxying and host-route management. Implied by `--dhcp4`,
`--bcast4`, `--arp-subnet4`, `--gateway4`, `--route4`, and `--local4`.

IPv4 relays ARP (and optionally DHCPv4/broadcasts) across every configured
`-u` and `-d` interface.

#### `-6`, `--ipv6`

Enable the IPv6 **relay** preset:

| Feature | Setting |
|---------|---------|
| Router Advertisement | `relay` (sends initial RS on `-u`) |
| DHCPv6 | `relay` |
| NDP proxy | `relay` (with local `/128` route learning) |

Requires `-u` and at least one `-d`.

#### `--server6`

Enable the IPv6 **server** preset on `-d` downstream interfaces:

| Feature | Setting |
|---------|---------|
| Router Advertisement | `server` |
| DHCPv6 | `server` (stateless + IA_NA + IA_PD) |
| NDP proxy | `off` |

Requires at least one `-d`; `-u` is optional (when `-u` is also provided for
IPv4 relay, IPv6 server traffic is strictly confined to `-d` interfaces).

Server mode announces prefixes already assigned on the `-d` interfaces.
Interface address configuration remains the responsibility of NetworkManager,
systemd-networkd, or static network scripts.

#### `-u`, `--upstream IFACE`

Set the upstream (WAN / Wi-Fi) interface.

- Used as the IPv6 upstream interface for RA relay, DHCPv6 relay, and NDP proxy.
- Participates in IPv4 relay with host-route management enabled by default.
- Defines the authoritative IPv4 subnet when `--arp-subnet4` is enabled.
- Omit `-u` when running pure IPv6 server mode (`--server6 -d lan0`) or
  peer-to-peer IPv4 (`-4 -d lan0 -d lan1`).

#### `-d`, `--downstream IFACE`

Add a downstream (LAN / VM / bridge) interface. Repeatable.

- Used as an IPv6 downstream interface for RA, DHCPv6, and NDP.
- Participates in IPv4 relay with host-route management enabled by default.
- Cannot be the same interface as `-u`.

### IPv4 options

#### `--dhcp4`

Relay DHCPv4 (UDP port 67) across configured interfaces. Implies `-4`.

Relayed DHCP replies have the broadcast flag set so clients accept them
without a unicast L2 path through the relay. When `-u` (`--upstream`) is set,
DHCPv4 forwarding is directional: client `BOOTREQUEST` frames are accepted only
from `-d` and forwarded only to `-u`, while server `BOOTREPLY` frames are
accepted only from `-u` for known downstream client MACs (ignoring unrelated
broadcast DHCP traffic on shared Wi-Fi networks and rogue downstream servers).

#### `--bcast4`

Relay IPv4 L2 broadcast packets across configured interfaces. Implies `-4`.

Attaches a kernel BPF filter (`SO_ATTACH_FILTER`) to capture only L2
broadcast/multicast frames (avoiding unicast packet copies into userspace) and
finalizes `CHECKSUM_PARTIAL` UDP checksums on virtual or bridged interfaces
(`veth`, `virtio-net`, `br-lan`).

#### `--arp-subnet4`

Restrict IPv4 ARP host learning, ARP relaying, and non-DHCP IPv4 broadcast
forwarding to the active IPv4 subnet(s) on `-u` (`--upstream`). Implies `-4`;
requires `-u`.

When `-u` switches upstream networks (for example roaming between Wi-Fi
hotspots with different IPv4 subnets), downstream hosts holding stale DHCPv4
leases may keep sending ARP packets with their old source IP. With
`--arp-subnet4`, `relaydx` ignores hosts (from both live ARP packets and the
kernel `RTM_GETNEIGH` cache) and drops ARP requests/replies outside `-u`'s
current IPv4 CIDR(s). `--local4` ARP replies and DHCPv4 broadcast forwarding
remain active so downstream clients renewing a stale lease can still receive
`DHCPNAK` from the new upstream DHCP server.

`-u` can also run **without its own host IPv4 address** (for example
NetworkManager `ipv4.method disabled` on enterprise Wi-Fi so the wireless STA
MAC carries strictly one IPv4 address — the downstream router's DHCPv4 lease —
avoiding dual-IP or ARP-drift controller alarms). When `-u` has no kernel IPv4
address and `--dhcp4` is enabled, `--arp-subnet4` automatically learns the
active upstream CIDR from relayed DHCPv4 replies (`yiaddr` + Option 1 Subnet
Mask) and resets it whenever `-u` loses carrier.

#### `--arp-timeout4 SEC`

IPv4 host-entry expiry timeout in seconds. Default: `30`. Minimum: `1`.

Before dropping a host on a managed interface, `relaydx` sends ARP probes; on
interfaces marked with `--no-host-route4`, the entry expires immediately.

#### `--arp-tries4 COUNT`

ARP probes sent before a managed IPv4 host entry expires. Default: `5`.
Minimum: `1` (one probe per second).

#### `--gateway4 IP`

Queue a static IPv4 default route `0.0.0.0/0` via `IP`. Implies `-4`.
Repeatable. Installed once `IP` is learned via ARP/DHCP.

#### `--route4 GW:NET/LEN`

Queue a static IPv4 route `NET/LEN` via `GW`. Implies `-4`. Repeatable.

```text
--route4 192.0.2.1:10.0.0.0/8
```

`GW` and `NET` are IPv4 addresses; `LEN` is a prefix length `0..32`. Installed
once `GW` is learned as a host.

#### `--local4 IP`

Enable access from the relay host itself into the relayed IPv4 networks using
`IP` as the source address. Implies `-4`.

`relaydx` answers ARP (including RFC 5227 ARP probes) for `IP` on the relay
interfaces, registers `IP/32` in `RT_TABLE_LOCAL` (`RTPROT_BOOT`) so return
traffic is delivered locally, allocates one extra policy table, and installs
host routes there with `prefsrc = IP`. `IP` should be a dedicated address not
assigned directly to an interface.

#### `--table4 NUM`

First IPv4 policy-routing table number. Default: `16800`. Minimum: `1`.

Each IPv4 interface gets a consecutive table and an `ip rule` matching ingress
on that interface; learned host routes are installed into every other
interface's table. When `--local4` is used, the local table takes `NUM` and
interfaces start at `NUM + 1`.

#### `--no-dhcp4-router`

Do not learn IPv4 default routes from DHCPv4 Option 3 (Router).

By default, DHCPv4 replies are inspected for Option 3 and a default route via
the announced router is installed (or queued until that router is learned).

#### `--no-host-route4 IFACE`

Disable IPv4 host-route management and expiry ARP probing for hosts learned on
`IFACE` (the interface still participates in ARP proxying, DHCPv4/broadcast
forwarding, and IPv6). Repeatable.

### IPv6 core options

#### `--ra6 relay|server|off`

Router Advertisement mode.

- `relay` — proxy RS/RA between `-u` and `-d`, sending an initial Router
  Solicitation on `-u` at start. Relayed global/ULA prefixes, Route
  Information Options (RIO) and RDNSS servers are cached per upstream router
  across soft reloads. When a router stops advertising one of its own items
  (prefixes are kept while `-u` still holds a preferred address in them, since
  routers may split prefixes across several RAs), or when — after a link
  reset such as a Wi-Fi hotspot switch — a router is not heard again within
  8 s of the initial RS, relaydx sends a deprecating RA downstream
  (`preferred_lifetime = 0`, `valid_lifetime = 0`, RIO/RDNSS `lifetime = 0`,
  and router lifetime `0` when no IPv6 router answered at all). Items announced
  by one router are never deprecated by RAs from another router on the same
  upstream link. RDNSS servers are not tracked when `--dns6` rewrites them.
- `server` — generate RAs on `-d` interfaces from their assigned `/64` (or
  shorter) prefixes, MTU, and default-route presence.
- `off` — disable RA.

#### `--dhcp6 relay|server|off`

DHCPv6 mode.

- `relay` — DHCPv6 relay between `-d` clients and `ff02::1:2` on `-u`. Uses the
  downstream global/ULA address as `link-address`, falling back to `-u`'s
  global/ULA address or `::` (RFC 8415 §19.1.1) alongside `Interface-Id` on
  link-local-only interfaces.
- `server` — lightweight server on `-d`: stateless info, stateful IA_NA (from
  on-link prefixes), and IA_PD (delegating sub-prefixes from prefixes shorter
  than `/64`).
- `off` — disable DHCPv6.

#### `--ndp6 relay|off`

Neighbor Discovery proxy mode between `-u` and `-d`. Requires `-u`. Global/ULA
addresses mirrored from `-u` onto `-d` (using the local `IFA_LOCAL` `/128`
endpoint on point-to-point peer links) are installed with `noprefixroute`
(`IFA_F_NOPREFIXROUTE`) and `IFA_PROTO` `169` without forcing `nodad`, so
downstream DAD still detects address conflicts, pre-existing administrator
addresses on `-d` are never overwritten or deleted on shutdown, and stale
mirrored prefixes, learned `proto 169` `/128` host routes, probe routes, and
`proto 169` FIB rules left behind by `SIGKILL` are reconciled on restart
(including when restarting with `--ndp6 off`, `-4` only, or swapped `-u`/`-d`
interfaces). On-link probe routes (`proto 169`, `metric 2048`,
carrying monotonic `RTA_EXPIRES` deadlines for dynamic addresses) are kept in
policy routing table `16900` (`16901` for `--ndp-external6` interfaces) behind
`ip -6 rule pref 32765 fwmark 0x524458 oif <downstream> lookup 16900|16901 proto 169`
so marked NDP probes reach on-link peers even when `RT_TABLE_MAIN` has a
downstream default gateway, without polluting `RT_TABLE_MAIN` or hijacking
upstream routes.

To eliminate cold-reboot wait windows when an upstream router still caches
`-u`'s MAC and forwards unicast packets without sending NS, `relaydx`
combines three automatic mechanisms on non-external `-d` interfaces:

1. **Inbound first-packet self-healing** (when route learning is enabled):
   per-prefix rules `from all to <prefix>/<plen> iif <upstream> lookup main suppress_prefixlength <plen> proto 169`
   followed immediately by `from all to <prefix>/<plen> iif <upstream> lookup 16900 proto 169`
   (ordered longest-prefix-first in preferences `32510..32763`, installed
   atomically as an ACK-verified pair) preserve every more-specific route in
   `main` — learned `/128` hosts, delegated `IA_PD` subnets, carved local
   bridge/tunnel subnets, and more-specific RFC 4191 `unreachable` null routes
   — while steering unlearned inbound traffic for mirrored prefixes into kernel
   NDP resolution on `-d` (zero first-packet loss on single-`-d` topologies
   without a covering reject route such as a shorter `unreachable` / `prohibit`
   / `blackhole` match in `main`, which terminates Linux FIB rule evaluation;
   with multi-`-d` fan-out and without echoing probes back to `-u`).
2. **Downstream `fe80::/64` IID pre-warming**: active downstream link-local
   neighbor Interface Identifiers synthesize `prefix64 | iid` probes whenever a
   `/64` prefix is mirrored, pre-building `/128` routes before return traffic
   arrives.
3. **Throttled downstream `NUD_STALE` keepalive**: learned neighbors on
   non-external `-d` interfaces are probed at most once every 10 seconds (below
   the 15 s RFC 4861 minimum `ReachableTime`) when entering `NUD_STALE`,
   preventing idle `/128` route eviction while quickly retiring offline hosts.

#### `--dns6 ADDR|local`

Rewrite IPv6 DNS servers announced in RA (RDNSS) and DHCPv6 replies.

```sh
--dns6 local           # use a local address of the outgoing interface
--dns6 2001:db8::53    # use an explicit IPv6 DNS server address
```

`local` selects a global/ULA address on the outgoing `-d` interface, falling
back to `-u`'s global/ULA address or the outgoing interface's link-local
address. Authenticated DHCPv6 replies (`AUTH` option) are forwarded unmodified.

### IPv6 RA server options

#### `--ra-mode6 slaac|both|dhcp`

Address configuration flags advertised in server RAs. Default: `slaac`.

| Value | Autonomous / SLAAC (`A` flag) | Managed / DHCPv6 (`M` flag) |
|-------|-------------------------------|-----------------------------|
| `slaac` | yes | no |
| `both` | yes | yes |
| `dhcp` | no | yes |

When `--dhcp6 server` is active, the Other-Config (`O`) flag is also set.

#### `--ra-pref6 low|medium|high`

Default-router and Route Information preference in server RAs. Default:
`medium`.

#### `--ra-offlink6`

Clear the on-link (`L`) flag on Prefix Information options in server RAs so
hosts send traffic for the prefix through the router.

#### `--ra-ula-default6`

Announce a default route in server RAs even when only ULA prefixes
(`fc00::/7`) exist on the interface.

#### `--ra-deprecate-ula6`

When a global unicast prefix is present, advertise ULA prefixes with preferred
lifetime `0` in server RAs and skip ULA in DHCPv6 IA_NA.

### IPv6 DHCPv6 & NDP options

#### `--lease-file6 FILE`

Write active DHCPv6 server leases to `FILE` (`IPv6<TAB>hostname` lines for
named IA_NA leases plus `# iface DUID iaid hostname expiry assigned len ...`
metadata lines).

#### `--lease-hook6 PATH`

Execute `PATH` (must be an absolute path, invoked via `execv` with no
arguments) whenever DHCPv6 server leases change.

#### `--static-lease6 DUID:HEX`

Static DHCPv6 IA_NA host assignment. Repeatable.

- `DUID`: client DUID as an even-length hex string (up to 260 hex digits).
- `HEX`: 32-bit hex host suffix (`prefix + HEX`).

```sh
--static-lease6 000100012b3c4d5e001122334455:00000001
```

#### `--ndp-prefix6 PREFIX/LEN:IFACE`

Static NDP prefix-to-interface binding. Repeatable. Enables `--ndp6 relay`.

```sh
--ndp-prefix6 2001:db8:1::/64:lan0
```

#### `--ndp-external6 IFACE`

Mark downstream `-d IFACE` as external for NDP: `relaydx` answers Duplicate
Address Detection (DAD) and traffic to the router itself (isolating marked DAD
probe routes in policy table `16901`), but does not proxy Neighbor
Solicitations, inbound `table 16900` discovery, `fe80::` IID pre-warming, or
`NUD_STALE` keepalives for other hosts on `IFACE`. Repeatable.

#### `--no-ndp-route6`

Keep NDP proxy active without installing learned `/128` neighbor routes into
the local kernel routing table or upstream `iif` discovery rules (`32510..32763`).

### Process options

#### `-v`, `--verbose`

Increase the global base log level. Repeatable:

| Option | Effective global level | What is logged |
|--------|------------------------|----------------|
| *(default)* | `info` | Errors, warnings, and low-frequency lifecycle/state changes (startup `Relay active`, reload/stop, interface availability, NDP downstream address mirror add/remove, RA stale prefix/route/RDNSS deprecation, DHCPv6 `IA_NA`/`IA_PD` lease assign/release/expiry) |
| `-v` | `debug` | Adds neighbor learning/expiry (`Learned`/`Forgot`, IPv4 host & ARP cache import, IPv4 route updates, DHCPv4 router option parsing, RS transmission) |
| `-vv` (or more) | `trace` | Adds per-packet ARP, NDP (`Got a NS`), RA (`Got a RA`), and DHCPv4/DHCPv6 (`Got DHCPv6 request`) traffic |

> Note: Compared to `0.2.3` and earlier, default runs now emit low-frequency `info` lifecycle logs (use `--log-level warn` for warning/error-only output), and high-volume per-packet logs (`Got a NS`, `Got a RA`, `Got DHCPv6 request`) moved from `-v` (`debug`) to `-vv` (`trace`).

#### `--log-level SPEC`

Set the global log level and/or override specific subsystems using a
comma-separated specification (`LEVEL` or `TARGET=LEVEL`, evaluated
left-to-right; repeatable):

- **Levels**: `error`, `warn` (or `warning`), `info`, `debug`, `trace`.
- **Subsystems**: `core`, `link`, `arp4`, `dhcp4`, `route4`, `ra6`, `dhcp6`,
  `ia6`, `ndp6`.
- **Group aliases**: `ipv4` (`arp4,dhcp4,route4`), `ipv6`
  (`ra6,dhcp6,ia6,ndp6`), `all`.
- **Precedence**: Options are evaluated left-to-right across `-v` and
  `--log-level`. A bare `LEVEL` or `all=LEVEL` updates the global base level
  and clears any earlier per-subsystem overrides (so place global base levels
  before `SUBSYS=LEVEL` items), whereas `-v` raises the global base level
  (`< debug` → `debug`, `>= debug` → `trace`) without clearing explicit
  `SUBSYS=LEVEL` overrides.

Examples:

```sh
--log-level warn                        # quiet mode: warnings and errors only
--log-level info,ndp6=debug             # default info, plus NDP neighbor learning
--log-level warn,ipv6=info,ndp6=trace   # trace NDP packets without other chatter
```

`relaydx` automatically selects a single output channel to avoid duplicate
lines or wasted container syscalls:

- **Interactive terminal / Docker container / redirected file**: timestamped
  lines on `stderr` (`2026-12-10 09:20:00.123 [INFO][ndp6] ...`), without
  opening `/dev/log`.
- **systemd foreground service** (`STDERR` matching `JOURNAL_STREAM`):
  kernel/journal priority prefixes on `stderr` (`<6>[INFO][ndp6] ...`) so
  `journalctl -p` filtering works natively without `LOG_PERROR` duplication.
- **`--daemon`**: `syslog` (`relaydx`, `LOG_DAEMON`) after backgrounding.

All log writes are strictly non-blocking so a flow-controlled terminal (`Ctrl-S`
/ `XOFF`), full pipe, or wedged `/dev/log` receiver can never stall packet
forwarding. Messages that cannot be written immediately are dropped and counted;
once the output sink accepts writes again, `relaydx` terminates any interrupted
partial line with a newline and emits `[WARN][core] Dropped N log message(s)
(output sink busy or unavailable)` (elevated to `[ERROR]` if any `error`-level
message was dropped).

#### `--daemon`

Daemonize with `daemon(0, 0)` and write the PID file. Do **not** use this with
the shipped systemd unit (`Type=notify`).

#### `-p`, `--pidfile FILE`

PID file path when `--daemon` is used. Default: `/var/run/relaydx.pid`.

#### `--no-watch`

One-shot mode: do not wait for interfaces to appear or finish DAD, and do not
reload on link or address changes.

#### `--no-sysctl`

Do not modify `/proc/sys/net` forwarding or `accept_ra` sysctls.

Default sysctl changes, applied only for enabled features:

| Condition | Sysctl | Value |
|-----------|--------|-------|
| IPv4 enabled | `/proc/sys/net/ipv4/ip_forward` | `1` |
| IPv6 relay/NDP with `-u` | `/proc/sys/net/ipv6/conf/<upstream>/accept_ra` | `2` |
| Any IPv6 feature | `/proc/sys/net/ipv6/conf/all/forwarding` | `1` |

#### `-h`, `--help`

Print help to stdout and exit `0`.

## Required kernel and firewall configuration

Successful routed forwarding requires the following Linux settings. `relaydx`
applies the forwarding and upstream `accept_ra` values automatically unless
`--no-sysctl` is passed.

| Family | Required setting | Purpose |
|--------|------------------|---------|
| IPv4 | `net.ipv4.ip_forward=1` | Forward routed IPv4 packets between relay interfaces |
| IPv4 asymmetric paths | `net.ipv4.conf.all.rp_filter=0` and `net.ipv4.conf.<iface>.rp_filter=0` | Avoid strict reverse-path drops across policy routing tables |
| IPv6 | `net.ipv6.conf.all.forwarding=1` | Forward routed IPv6 packets |
| IPv6 RA upstream | `net.ipv6.conf.<upstream>.accept_ra=2` | Continue learning upstream RA routes while forwarding is enabled |
| IPv6 all interfaces | `net.ipv6.conf.<iface>.disable_ipv6=0` | Keep IPv6 and link-local addressing enabled |

The firewall must permit forwarding between the selected interfaces, essential
ICMPv6 messages (RS, RA, NS, NA, Packet Too Big, Time Exceeded), and UDP 67/68
(DHCPv4) or UDP 546/547 (DHCPv6) when DHCP forwarding is enabled. Kernel
`proxy_arp` and `proxy_ndp` sysctls are not needed.

Minimal manual sysctl setup when using `--no-sysctl`:

```sh
sysctl -w net.ipv4.ip_forward=1
sysctl -w net.ipv4.conf.all.rp_filter=0
sysctl -w net.ipv4.conf.wan0.rp_filter=0
sysctl -w net.ipv4.conf.lan0.rp_filter=0
sysctl -w net.ipv6.conf.all.forwarding=1
sysctl -w net.ipv6.conf.wan0.accept_ra=2
```

## Interface monitoring

Interface monitoring is enabled by default. `relaydx` can start before the
configured interfaces exist or have carrier. It waits until every configured
interface is administratively up and running (`IFF_UP | IFF_RUNNING`) — and,
for interfaces participating in IPv6, until a non-tentative `fe80::/64`
link-local address has completed Duplicate Address Detection (DAD) — then
starts the relay modules. If a watched interface goes down or disappears, the
daemon removes its learned routes (plus any NDP-mirrored downstream IPv6
addresses) and waits, re-initializing once all interfaces recover. Effective
IPv4 and IPv6 address-set changes (`RTMGRP_IPV4_IFADDR` / `RTMGRP_IPV6_IFADDR`,
ignoring periodic lifetime refreshes and self-mirrored NDP addresses) are
coalesced through a 400 ms debounce window into a single clean reload.
Privacy (temporary) address rotation on `-u` never triggers a reload.

A reload restarts every module, so a carrier loss on `-u` also briefly stops
the IPv6 server on `-d` when `--server6` is combined with `-u` for IPv4 relay.

Use `--no-watch` for one-shot behavior and `--no-sysctl` if another component
manages `/proc/sys/net`.

| Signal | Action |
|--------|--------|
| `SIGINT`, `SIGTERM` | Stop the event loop and exit `0` |
| `SIGHUP` | Drop relay state and reload immediately |
| `SIGCHLD` | Reap child processes (`--lease-hook6`) |

## systemd

The release archive includes `install.sh`, `relaydx.service`, and
`relaydx.default`. Install it as described under **Release packages**, then edit
`RELAYDX_OPTIONS` in `/etc/default/relaydx` before starting the service.

When installing from a source checkout instead:

```sh
sudo cmake --install cmake-build-linux --prefix /usr
sudo install -m 0644 contrib/relaydx.service /etc/systemd/system/relaydx.service
sudo install -m 0644 contrib/relaydx.default /etc/default/relaydx
sudo systemctl daemon-reload
sudo editor /etc/default/relaydx
sudo systemctl enable --now relaydx
sudo systemctl status relaydx
```

Do not add `--daemon`; the unit is `Type=notify` and supervises the foreground
process with systemd watchdog integration.

## License

GPL-2.0. See `LICENSE`.

## References

- `relayd`: <https://github.com/openwrt/relayd>
- `6relayd`: <https://github.com/sbyx/6relayd>
- `libubox`: <https://github.com/openwrt/libubox>
