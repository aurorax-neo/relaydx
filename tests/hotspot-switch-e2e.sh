#!/bin/bash
# Hotspot / upstream-switch end-to-end test.
#
# Topology (everything lives in private network namespaces; the host network
# configuration and sysctls are never touched):
#
#   nsup [up0] ---- [rdx0] nsrelay (relaydx) [rdx1] ---- [down0] nsdown
#
set -euo pipefail

BIN="${RELAYDX_BIN:-/home/relaydx/relaydx/build/relaydx}"
WORK=$(mktemp -d "${TMPDIR:-/tmp}/rdx-hotspot.XXXXXX")
LOG="$WORK/relaydx.log"
SNIFF="$WORK/ra-sniff.log"
p=""
sniff_pid=""

R() { ip netns exec nsrelay "$@"; }
U() { ip netns exec nsup "$@"; }
D() { ip netns exec nsdown "$@"; }

cleanup() {
  [ -z "$sniff_pid" ] || kill -TERM "$sniff_pid" 2>/dev/null || true
  [ -z "$p" ] || kill -TERM "$p" 2>/dev/null || true
  [ -z "$p" ] || wait "$p" 2>/dev/null || true
  for n in nsrelay nsup nsdown; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT
for n in nsrelay nsup nsdown; do ip netns del "$n" 2>/dev/null || true; done

# wait_for SECONDS COMMAND...: poll until COMMAND succeeds or time runs out.
wait_for() {
  local deadline=$((SECONDS + $1))
  shift
  until "$@"; do
    [ "$SECONDS" -lt "$deadline" ] || return 1
    sleep 0.1
  done
}
active_count() { grep -c "Relay active on 2 interfaces" "$LOG" || true; }
active_at_least() { [ "$(active_count)" -ge "$1" ]; }
down_has() { D ip -6 addr show dev down0 | grep -q "$1"; }
down_deprecated() { D ip -6 addr show dev down0 | grep -A1 "$1" | grep -q deprecated; }
sniffed() { grep -q "$1" "$SNIFF"; }

# send_ra SRC PREFIX|- VALID PREF RDNSS|- RIO|- ROUTER_LIFETIME
send_ra() {
  U python3 - up0 "$@" <<'PY'
import socket, struct, sys, time
iface, src, prefix, valid, pref, rdnss, rio, rlt = sys.argv[1:]
valid, pref, rlt = int(valid), int(pref), int(rlt)
ifindex = socket.if_nametoindex(iface)
mac = bytes(int(x, 16) for x in open(f"/sys/class/net/{iface}/address").read().strip().split(":"))
ra = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, rlt, 0, 0)
ra += struct.pack("!BB6s", 1, 1, mac)
if prefix != "-":
    ra += struct.pack("!BBBBIII16s", 3, 4, 64, 0xC0, valid, pref, 0,
                      socket.inet_pton(socket.AF_INET6, prefix))
if rio != "-":
    rpfx, rlen = rio.split("/")
    ra += struct.pack("!BBBBI16s", 24, 3, int(rlen), 0, valid,
                      socket.inet_pton(socket.AF_INET6, rpfx))
if rdnss != "-":
    ra += struct.pack("!BBHI16s", 25, 3, 0, pref,
                      socket.inet_pton(socket.AF_INET6, rdnss))
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
s.setsockopt(socket.IPPROTO_RAW, socket.IPV6_CHECKSUM, 2)
s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")
s.bind((src, 0, 0, ifindex))
for _ in range(2):
    s.sendto(ra, ("ff02::1", 0, 0, ifindex))
    time.sleep(0.1)
PY
}

# ---------------------------------------------------------------- topology
for n in nsrelay nsup nsdown; do
  ip netns add "$n"
  ip -n "$n" link set lo up
done
ip -n nsrelay link add rdx0 type veth peer name up0 netns nsup
ip -n nsrelay link add rdx1 type veth peer name down0 netns nsdown

# Real IPv6 DAD on rdx0 (one probe = ~1 s tentative window)
R sysctl -qw net.ipv6.conf.rdx0.accept_dad=1
R sysctl -qw net.ipv6.conf.rdx0.dad_transmits=1
R sysctl -qw net.ipv6.conf.rdx1.accept_dad=0
for i in all rdx0 rdx1; do R sysctl -qw "net.ipv4.conf.$i.rp_filter=0"; done

U sysctl -qw net.ipv6.conf.up0.accept_dad=0
U sysctl -qw net.ipv4.conf.all.rp_filter=0
U sysctl -qw net.ipv4.conf.up0.rp_filter=0
U ip link set up0 up
U ip -6 addr add fe80::100/64 dev up0
U ip -6 addr add fe80::200/64 dev up0
U ip -6 addr add 2001:db8:1111::1/64 dev up0
U ip -4 addr add 10.119.120.1/24 dev up0

D sysctl -qw net.ipv6.conf.down0.accept_dad=0
D sysctl -qw net.ipv6.conf.all.forwarding=0
D sysctl -qw net.ipv6.conf.down0.accept_ra=2
D sysctl -qw net.ipv6.conf.down0.autoconf=1
D sysctl -qw net.ipv6.conf.down0.accept_ra_rt_info_max_plen=64
D sysctl -qw net.ipv4.conf.all.rp_filter=0
D sysctl -qw net.ipv4.conf.down0.rp_filter=0
D ip link set down0 up
D ip -4 addr add 10.119.120.162/24 dev down0

# ------------------------------------------------- 1. DAD readiness gate
R ip link set rdx1 up
# Start relaydx BEFORE rdx0 comes up: link-up -> tentative DAD -> ready.
# nsenter execs the daemon directly, so $p is relaydx itself (ip netns exec
# may fork and would swallow the exit status).
nsenter --net=/run/netns/nsrelay "$BIN" -4 -6 -u rdx0 -d rdx1 --dhcp4 --arp-subnet4 -vv >"$LOG" 2>&1 &
p=$!
sleep 0.3
kill -0 "$p"
R ip link set rdx0 up
wait_for 5 active_at_least 1
! grep -q "Address not available" "$LOG"
! grep -q "Network unreachable" "$LOG"
echo "[PASS] 1. IPv6 link-local DAD readiness gate prevented EADDRNOTAVAIL & ENETUNREACH"

# RA sniffer on the downstream client
D python3 - >"$SNIFF" 2>&1 <<'PY' &
import socket, struct
s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
while True:
    pkt, _ = s.recvfrom(4096)
    if len(pkt) < 16 or pkt[0] != 134:
        continue
    print(f"RA rlt={struct.unpack('!H', pkt[6:8])[0]}", flush=True)
    off = 16
    while off + 8 <= len(pkt):
        otype, olen = pkt[off], pkt[off + 1]
        if olen == 0 or off + olen * 8 > len(pkt):
            break
        body = pkt[off:off + olen * 8]
        if otype == 3 and olen == 4:
            plen, flags, valid, pref = struct.unpack("!BBII", body[2:12])
            pfx = socket.inet_ntop(socket.AF_INET6, body[16:32])
            print(f"PIO {pfx}/{plen} valid={valid} pref={pref}", flush=True)
        elif otype == 24 and olen >= 1:
            plen, flags, lft = struct.unpack("!BBI", body[2:8])
            raw = body[8:] + b"\0" * (16 - len(body[8:]))
            print(f"RIO {socket.inet_ntop(socket.AF_INET6, raw[:16])}/{plen} lft={lft}", flush=True)
        elif otype == 25 and olen >= 3:
            lft = struct.unpack("!I", body[4:8])[0]
            for i in range((olen - 1) // 2):
                d = socket.inet_ntop(socket.AF_INET6, body[8 + i*16:24 + i*16])
                print(f"RDNSS {d} lft={lft}", flush=True)
        off += olen * 8
PY
sniff_pid=$!
sleep 0.2

# ------------------------------- 2a. no reload on SLAAC / periodic refresh
R ip -4 addr add 10.119.120.2/24 dev rdx0
wait_for 5 active_at_least 2
R sysctl -qw net.ipv6.conf.rdx0.use_tempaddr=2
send_ra fe80::100 2001:db8:1111:: 2592000 604800 2001:db8:1111::53 - 1800
wait_for 5 down_has "2001:db8:1111:"
rdx0_global_ready() { R ip -6 addr show dev rdx0 scope global temporary | grep -v tentative | grep -q "2001:db8:1111:"; }
wait_for 5 rdx0_global_ready
sleep 2
! grep -q "Network unreachable" "$LOG"
before=$(active_count)
send_ra fe80::100 2001:db8:1111:: 2591900 604700 2001:db8:1111::53 - 1800
sleep 2
[ "$(active_count)" -eq "$before" ]
! sniffed "RDNSS 2001:db8:1111::53 lft=0"
echo "[PASS] 2a. SLAAC, periodic RA refresh & NDP mirroring caused 0 reloads and 0 false deprecations"

# ------------------------ 2d. privacy address deprecation must not reload
tmp_addr=$(R ip -6 addr show dev rdx0 scope global temporary | sed -n 's/.*inet6 \([^/]*\)\/64.*/\1/p' | head -n1)
[ -n "$tmp_addr" ]
before=$(active_count)
R ip -6 addr change "$tmp_addr/64" dev rdx0 valid_lft 3600 preferred_lft 0
sleep 2
[ "$(active_count)" -eq "$before" ]
echo "[PASS] 2d. Temporary (privacy) address deprecation on upstream caused 0 reloads"

# Learn the Hotspot A IPv4 host while on Hotspot A
D ping -4 -c 2 -W 2 10.119.120.1 >/dev/null
R ip route show table 16800 | grep -q "10.119.120.162 dev rdx1"

# ------------------------- 2b. burst of address changes -> exactly 1 reload
U ip -4 addr flush dev up0
U ip -6 addr del 2001:db8:1111::1/64 dev up0
U ip -4 addr add 172.20.10.1/28 dev up0
U ip -6 addr add 2001:db8:2222::1/64 dev up0
before=$(active_count)
R ip -4 addr del 10.119.120.2/24 dev rdx0
R ip -6 addr flush dev rdx0 scope global
R ip -4 addr add 172.20.10.5/28 dev rdx0
R ip -6 addr add 2001:db8:2222::5/64 dev rdx0
wait_for 5 active_at_least $((before + 1))
sleep 2
[ "$(active_count)" -eq $((before + 1)) ]
echo "[PASS] 2b. Burst of IPv4/IPv6 address changes coalesced into exactly 1 reload"

! R ip -6 addr show dev rdx1 scope global | grep -q "2001:db8:1111:"
echo "[PASS] 2c. Stale mirrored IPv6 GUA on downstream interface rdx1 was cleaned up"

# --------------------- 3a. same router switches prefix -> old one deprecated
send_ra fe80::100 2001:db8:2222:: 2592000 604800 2001:db8:2222::53 - 1800
wait_for 5 down_has "2001:db8:2222:"
wait_for 5 down_deprecated "2001:db8:1111:"
old_valid=$(D ip -6 addr show dev down0 | awk '/2001:db8:1111:/{getline; gsub(/[^0-9]/,"",$2); print $2; exit}')
[ -n "$old_valid" ] && [ "$old_valid" -le 7200 ]
! D ip -6 route show dev down0 | grep -q "^2001:db8:1111::/64"
sniffed "RDNSS 2001:db8:1111::53 lft=0"
echo "[PASS] 3a. Old 30-day prefix deprecated (valid_lft=${old_valid}s), on-link route & RDNSS purged"

# ---------------- 3c. a second upstream router must not be deprecated by A
send_ra fe80::200 - 2592000 604800 2001:db8:bbbb::53 2001:db8:bbbb::/48 0
rio_route() { D ip -6 route show | grep -q "^2001:db8:bbbb::/48"; }
wait_for 5 rio_route
send_ra fe80::100 2001:db8:2222:: 2592000 604800 2001:db8:2222::53 - 1800
sleep 1
rio_route
! sniffed "RDNSS 2001:db8:bbbb::53 lft=0"
! sniffed "RIO 2001:db8:bbbb::/48 lft=0"
echo "[PASS] 3c. RIO/RDNSS from a second upstream router survived RAs from the first router"

# ---------------------------------------- 4. --arp-subnet4 stale IPv4 host
R ip neigh replace 10.119.120.162 lladdr 02:11:22:33:44:55 nud stale dev rdx1
D python3 - <<'PY'
import socket, struct
iface = "down0"
mac = bytes(int(x, 16) for x in open(f"/sys/class/net/{iface}/address").read().strip().split(":"))
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806))
s.bind((iface, 0))
arp = struct.pack("!6s6sHHHBBH6s4s6s4s",
                  b"\xff"*6, mac, 0x0806, 1, 0x0800, 6, 4, 1,
                  mac, socket.inet_aton("10.119.120.162"),
                  b"\x00"*6, socket.inet_aton("10.119.120.1"))
for _ in range(3):
    s.send(arp)
PY
sleep 0.5
! R ip route show table 16800 | grep -q "10.119.120.162"
! R ip route show table 16801 | grep -q "10.119.120.162"

# A DHCPv4 renewal from the stale address must still reach the upstream
U python3 - >"$WORK/dhcp4-recv.txt" 2>&1 <<'PY' &
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"up0\0")
s.bind(("0.0.0.0", 67))
s.settimeout(3.0)
data, _ = s.recvfrom(2048)
print("GOT_DHCP4_LEN", len(data))
PY
dhcp_srv_pid=$!
sleep 0.3
D python3 - <<'PY'
import socket, struct
def ip_csum(b):
    s = sum((b[i] << 8) + b[i+1] for i in range(0, len(b), 2))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return (~s) & 0xffff
mac = bytes(int(x, 16) for x in open("/sys/class/net/down0/address").read().strip().split(":"))
bootp = struct.pack("!BBBBIHH4s4s4s4s16s64s128sI4s",
                    1, 1, 6, 0, 0x12345678, 0, 0x8000,
                    socket.inet_aton("10.119.120.162"), b"\x00"*4, b"\x00"*4, b"\x00"*4,
                    mac + b"\x00"*10, b"\x00"*64, b"\x00"*128, 0x63825363,
                    b"\x35\x01\x03\xff")
udp = struct.pack("!HHHH", 68, 67, 8 + len(bootp), 0) + bootp
iph = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                            socket.inet_aton("10.119.120.162"), b"\xff\xff\xff\xff"))
struct.pack_into("!H", iph, 10, ip_csum(iph))
eth = struct.pack("!6s6sH", b"\xff"*6, mac, 0x0800) + bytes(iph) + udp
rs = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
rs.bind(("down0", 0))
rs.send(eth)
PY
wait "$dhcp_srv_pid"
grep -q "GOT_DHCP4_LEN" "$WORK/dhcp4-recv.txt"

D ip -4 addr flush dev down0
D ip -4 addr add 172.20.10.6/28 dev down0
D ip -4 route add default via 172.20.10.1 dev down0
D ping -4 -c 2 -W 2 172.20.10.1 >/dev/null
R ip route show table 16800 | grep -q "172.20.10.6 dev rdx1"
echo "[PASS] 4. --arp-subnet4 blocked stale 10.119.120.162 ARP & neigh cache, passed DHCPv4, learned 172.20.10.6/28"

# ------ 3d. carrier flap to a new IPv6 hotspot, upstream keeps old SLAAC
# Wi-Fi roaming drops carrier but the kernel keeps rdx0's old addresses.
before=$(active_count)
# Admin-down of up0 wipes its own addresses (keep_addr_on_down=0) and drops
# rdx0's carrier; rdx0 itself stays up and keeps its addresses.
U ip link set up0 down
U ip link set up0 up
U ip -6 addr add fe80::300/64 dev up0
U ip -6 addr add 2001:db8:3333::1/64 dev up0
wait_for 10 active_at_least $((before + 1))
R ip -6 addr show dev rdx0 scope global | grep -q "2001:db8:2222:"
send_ra fe80::300 2001:db8:3333:: 2592000 604800 2001:db8:3333::53 - 1800
wait_for 5 down_has "2001:db8:3333:"
wait_for 15 down_deprecated "2001:db8:2222:"
! down_deprecated "2001:db8:3333:"
sniffed "RDNSS 2001:db8:2222::53 lft=0"
echo "[PASS] 3d. After a carrier flap, the old hotspot prefix was deprecated even though upstream kept its address"

# -------- 3b. carrier flap to an IPv4-only hotspot (no RAs at all)
before=$(active_count)
U ip link set up0 down
U ip link set up0 up
U ip -6 addr flush dev up0 scope global
U ip -4 addr flush dev up0
U ip -4 addr add 192.168.43.1/24 dev up0
R ip -4 addr flush dev rdx0
R ip -4 addr add 192.168.43.10/24 dev rdx0
wait_for 10 active_at_least $((before + 1))
wait_for 15 down_deprecated "2001:db8:3333:"
no_v6_default() { ! D ip -6 route show default | grep -q via; }
wait_for 5 no_v6_default
! grep -q "Address not available" "$LOG"
! grep -q "Network unreachable" "$LOG"
echo "[PASS] 3b. Switching to an IPv4-only hotspot deprecated the IPv6 prefix and withdrew the default route"

kill -TERM "$p"
wait "$p"
p=""

# ------ 5. initial IPv6 neighbor /128 route import on startup & SIGHUP ------
# Regression test for concurrent NLM_F_DUMP (-EBUSY) on rtnl_event.socket:
# add enough IPv6 addresses in nsrelay (>1 netlink dump skb, ~3.8 KiB) so
# RTM_GETADDR stays active (nlk->cb_running = true) until NLMSG_DONE is read,
# reproducing multi-interface Docker hosts and pre-6.x kernels.
for i in $(seq 1 60); do
    R ip -6 addr add "fd00:eb51::${i}/128" dev lo nodad
done
U ip -6 addr add fe80::400/64 dev up0
U ip -6 addr add 2001:db8:4444::1/64 dev up0 nodad
R ip -6 addr add 2001:db8:4444::10/64 dev rdx0 nodad
down_mac=$(D cat /sys/class/net/down0/address)
R ip -6 neigh replace 2001:db8:4444::2201 lladdr "$down_mac" nud stale dev rdx1
R ip -6 route del 2001:db8:4444::2201/128 dev rdx1 2>/dev/null || true

LOG2="$WORK/relay2.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -4 -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG2" 2>&1 &
p=$!
relay2_active() {
    [ "$(grep -c "Relay active" "$LOG2" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay2_active 1
R ip -6 route show 2001:db8:4444::2201/128 | grep -q "2001:db8:4444::2201 dev rdx1"

# SIGHUP drops learned /128 routes in deinit_ndp_proxy() and must re-import
# the still-STALE neighbor immediately on re-init.
kill -HUP "$p"
wait_for 5 relay2_active 2
R ip -6 route show 2001:db8:4444::2201/128 | grep -q "2001:db8:4444::2201 dev rdx1"
! grep -qi "busy" "$LOG2"
! grep -qi "dump failed" "$LOG2"
! grep -qi "netlink operation failed" "$LOG2"
echo "[PASS] 5. Pre-existing STALE IPv6 neighbor imported into /128 route on startup and SIGHUP"

kill -TERM "$p"
wait "$p"
p=""
echo "ALL_HOTSPOT_SWITCH_E2E_PASSED"
