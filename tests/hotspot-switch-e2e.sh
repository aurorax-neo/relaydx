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
D2() { ip netns exec nsdown2 "$@"; }

cleanup() {
  [ -z "$sniff_pid" ] || kill -TERM "$sniff_pid" 2>/dev/null || true
  [ -z "$p" ] || kill -TERM "$p" 2>/dev/null || true
  [ -z "$p" ] || wait "$p" 2>/dev/null || true
  for n in nsrelay nsup nsdown nsdown2; do ip netns del "$n" 2>/dev/null || true; done
  rm -rf "$WORK"
}
trap cleanup EXIT
for n in nsrelay nsup nsdown nsdown2; do ip netns del "$n" 2>/dev/null || true; done

fail() {
  echo "FAIL (line ${BASH_LINENO[0]}): $*" >&2
  exit 1
}
assert_not() {
  if "$@"; then
    fail "unexpected success: $*"
  fi
}
output_has() {
  local pattern="$1" out
  shift
  out="$("$@")"
  grep -q "$pattern" <<<"$out"
}
assert_output_has() {
  local pattern="$1" out
  shift
  out="$("$@")"
  if ! grep -q "$pattern" <<<"$out"; then
    fail "expected '$pattern' in output of: $*"
  fi
}
assert_output_lacks() {
  local pattern="$1" out
  shift
  out="$("$@")"
  if grep -q "$pattern" <<<"$out"; then
    fail "unexpected '$pattern' in output of: $*"
  fi
}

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
down_has() { output_has "$1" D ip -6 addr show dev down0; }
down_deprecated() {
  local out
  out="$(D ip -6 addr show dev down0)"
  awk -v pat="$1" '$0 ~ pat { if ($0 ~ /deprecated/) found=1; else check=1; next } check { if ($0 ~ /deprecated/) found=1; check=0 } END { exit !found }' <<<"$out"
}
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
R sysctl -qw net.ipv6.route.gc_interval=1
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
assert_not grep -q "Address not available" "$LOG"
assert_not grep -q "Network unreachable" "$LOG"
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
rdx0_global_ready() {
  local out
  out="$(R ip -6 addr show dev rdx0 scope global temporary)"
  awk '/2001:db8:1111:/ && !/tentative/ { found=1 } END { exit !found }' <<<"$out"
}
wait_for 5 rdx0_global_ready
sleep 2
assert_not grep -q "Network unreachable" "$LOG"
before=$(active_count)
send_ra fe80::100 2001:db8:1111:: 2591900 604700 2001:db8:1111::53 - 1800
sleep 2
[ "$(active_count)" -eq "$before" ]
assert_not sniffed "RDNSS 2001:db8:1111::53 lft=0"
echo "[PASS] 2a. SLAAC, periodic RA refresh & NDP mirroring caused 0 reloads and 0 false deprecations"

# ------------------------ 2d. privacy address deprecation must not reload
out_tmp="$(R ip -6 addr show dev rdx0 scope global temporary)"
tmp_addr=$(awk '!found && /inet6 / { sub(/\/.*/, "", $2); print $2; found=1 }' <<<"$out_tmp")
[ -n "$tmp_addr" ]
before=$(active_count)
R ip -6 addr change "$tmp_addr/64" dev rdx0 valid_lft 3600 preferred_lft 0
sleep 2
[ "$(active_count)" -eq "$before" ]
echo "[PASS] 2d. Temporary (privacy) address deprecation on upstream caused 0 reloads"

# Learn the Hotspot A IPv4 host while on Hotspot A
D ping -4 -c 2 -W 2 10.119.120.1 >/dev/null
assert_output_has "10.119.120.162 dev rdx1" R ip route show table 16800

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

assert_output_lacks "2001:db8:1111:" R ip -6 addr show dev rdx1 scope global
echo "[PASS] 2c. Stale mirrored IPv6 GUA on downstream interface rdx1 was cleaned up"

# --------------------- 3a. same router switches prefix -> old one deprecated
send_ra fe80::100 2001:db8:2222:: 2592000 604800 2001:db8:2222::53 - 1800
wait_for 5 down_has "2001:db8:2222:"
wait_for 5 down_deprecated "2001:db8:1111:"
out_down="$(D ip -6 addr show dev down0)"
old_valid=$(awk '!found && /2001:db8:1111:/ { getline; gsub(/[^0-9]/, "", $2); print $2; found=1 }' <<<"$out_down")
[ -n "$old_valid" ] || fail "missing deprecated 2001:db8:1111: address on down0"
[ "$old_valid" -le 7200 ] || fail "expected valid_lft <= 7200, got $old_valid"
assert_output_lacks "^2001:db8:1111::/64" D ip -6 route show dev down0
sniffed "RDNSS 2001:db8:1111::53 lft=0"
echo "[PASS] 3a. Old 30-day prefix deprecated (valid_lft=${old_valid}s), on-link route & RDNSS purged"

# ---------------- 3c. a second upstream router must not be deprecated by A
send_ra fe80::200 - 2592000 604800 2001:db8:bbbb::53 2001:db8:bbbb::/48 0
rio_route() { output_has "^2001:db8:bbbb::/48" D ip -6 route show; }
wait_for 5 rio_route
send_ra fe80::100 2001:db8:2222:: 2592000 604800 2001:db8:2222::53 - 1800
sleep 1
rio_route
assert_not sniffed "RDNSS 2001:db8:bbbb::53 lft=0"
assert_not sniffed "RIO 2001:db8:bbbb::/48 lft=0"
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
assert_output_lacks "10.119.120.162" R ip route show table 16800
assert_output_lacks "10.119.120.162" R ip route show table 16801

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
assert_output_has "172.20.10.6 dev rdx1" R ip route show table 16800
echo "[PASS] 4. --arp-subnet4 blocked stale 10.119.120.162 ARP & neigh cache, passed DHCPv4, learned 172.20.10.6/28"

# ------ 3d. carrier flap to a new IPv6 hotspot, upstream keeps old SLAAC
# Wi-Fi roaming drops carrier but the kernel keeps rdx0's old addresses.
# Wait for rdx0 to actually observe NO-CARRIER before bringing up0 back up so
# Linux's global 1-second linkwatch throttle never coalesces the down/up pair.
rdx0_no_carrier() { output_has "NO-CARRIER" R ip link show dev rdx0; }
before=$(active_count)
# Admin-down of up0 wipes its own addresses (keep_addr_on_down=0) and drops
# rdx0's carrier; rdx0 itself stays up and keeps its addresses.
U ip link set up0 down
wait_for 5 rdx0_no_carrier
U ip link set up0 up
U ip -6 addr add fe80::300/64 dev up0
U ip -6 addr add 2001:db8:3333::1/64 dev up0
wait_for 10 active_at_least $((before + 1))
assert_output_has "2001:db8:2222:" R ip -6 addr show dev rdx0 scope global
send_ra fe80::300 2001:db8:3333:: 2592000 604800 2001:db8:3333::53 - 1800
wait_for 5 down_has "2001:db8:3333:"
wait_for 15 down_deprecated "2001:db8:2222:"
assert_not down_deprecated "2001:db8:3333:"
sniffed "RDNSS 2001:db8:2222::53 lft=0"
echo "[PASS] 3d. After a carrier flap, the old hotspot prefix was deprecated even though upstream kept its address"

# -------- 3b. carrier flap to an IPv4-only hotspot (no RAs at all)
before=$(active_count)
U ip link set up0 down
wait_for 5 rdx0_no_carrier
U ip link set up0 up
U ip -6 addr flush dev up0 scope global
U ip -4 addr flush dev up0
U ip -4 addr add 192.168.43.1/24 dev up0
R ip -4 addr flush dev rdx0
R ip -4 addr add 192.168.43.10/24 dev rdx0
wait_for 10 active_at_least $((before + 1))
wait_for 15 down_deprecated "2001:db8:3333:"
no_v6_default() { ! output_has "via" D ip -6 route show default; }
wait_for 5 no_v6_default
assert_not grep -q "Address not available" "$LOG"
assert_not grep -q "Network unreachable" "$LOG"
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
assert_output_has "2001:db8:4444::2201 dev rdx1" R ip -6 route show 2001:db8:4444::2201/128

# SIGHUP drops learned /128 routes in deinit_ndp_proxy() and must re-import
# the still-STALE neighbor immediately on re-init.
kill -HUP "$p"
wait_for 5 relay2_active 2
assert_output_has "2001:db8:4444::2201 dev rdx1" R ip -6 route show 2001:db8:4444::2201/128
assert_not grep -qi "busy" "$LOG2"
assert_not grep -qi "dump failed" "$LOG2"
assert_not grep -qi "netlink operation failed" "$LOG2"
echo "[PASS] 5. Pre-existing STALE IPv6 neighbor imported into /128 route on startup and SIGHUP"

kill -TERM "$p"
wait "$p"
p=""

# ------ 6. NetworkManager noprefixroute, multi-downstream & off-link L=0 ------
# Covers:
#   a) Mirrored -d addresses carry IFA_F_NOPREFIXROUTE and strip
#      IFA_F_MANAGETEMPADDR (no kernel metric 256 route and 0 rogue tempaddrs);
#   b) Downstream on-link prefix routes live in policy table 16900 via per-slave
#      `oif <slave>` rules with NLM_F_APPEND, so multiple -d interfaces (rdx1,
#      rdx2) coexist without replacing each other, AND RT_TABLE_MAIN has no
#      synthetic downstream prefix route that could hijack either NetworkManager
#      metric 600 routes or off-link (L=0) upstream default routes;
#   c) Prefix route refcounting across multiple same-/64 upstream addresses and
#      full cleanup of mirrored addresses, table 16900 routes, and oif rules.
ip netns add nsdown2
ip link add rdx2 type veth peer name down1
ip link set rdx2 netns nsrelay
ip link set down1 netns nsdown2
D2 ip link set lo up
R ip link set rdx2 up
D2 ip link set down1 up
R sysctl -wq net.ipv6.conf.rdx2.accept_dad=0
R sysctl -wq net.ipv6.conf.rdx2.use_tempaddr=2
D2 sysctl -wq net.ipv6.conf.down1.accept_dad=0
D2 sysctl -wq net.ipv6.conf.all.forwarding=0

U ip -6 addr flush dev up0 scope global
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 addr flush dev rdx2 scope global
D ip -6 addr flush dev down0 scope global
D2 ip -6 addr flush dev down1 scope global
R ip -6 neigh flush dev rdx0
R ip -6 neigh flush dev rdx1
R ip -6 neigh flush dev rdx2
R sysctl -wq net.ipv6.conf.rdx0.autoconf=0
R sysctl -wq net.ipv6.conf.rdx0.use_tempaddr=0
R sysctl -wq net.ipv6.conf.rdx1.use_tempaddr=2

U ip -6 addr add fe80::600/64 dev up0
U ip -6 addr add 2001:db8:6600::1/64 dev up0 nodad
U ip -6 addr add 2001:db8:6600::999/64 dev up0 nodad
R ip -6 addr add 2001:db8:6600::10/64 dev rdx0 mngtmpaddr noprefixroute nodad
R ip -6 route replace 2001:db8:6600::/64 dev rdx0 proto ra metric 600
R ip -6 route replace default via fe80::600 dev rdx0 proto ra metric 600

D ip -6 addr add 2001:db8:6600::2201/64 dev down0 nodad
out_ll1="$(R ip -6 -o addr show dev rdx1 scope link)"
rdx1_ll=$(awk '!found { split($4, a, "/"); print a[1]; found=1 }' <<<"$out_ll1")
D ip -6 route replace default via "$rdx1_ll" dev down0

D2 ip -6 addr add 2001:db8:6600::2202/64 dev down1 nodad
out_ll2="$(R ip -6 -o addr show dev rdx2 scope link)"
rdx2_ll=$(awk '!found { split($4, a, "/"); print a[1]; found=1 }' <<<"$out_ll2")
D2 ip -6 route replace default via "$rdx2_ll" dev down1

LOG3="$WORK/relay3.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -4 -6 -u rdx0 -d rdx1 -d rdx2 --no-sysctl \
    >"$LOG3" 2>&1 &
p=$!
relay3_active() {
    [ "$(grep -c "Relay active on 3 interfaces" "$LOG3" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay3_active 1

# Both rdx1 and rdx2 must carry noprefixroute, spawn 0 tempaddrs, have NO
# prefix route in RT_TABLE_MAIN, and coexist in policy table 16900
for sif in rdx1 rdx2; do
    assert_output_has "2001:db8:6600::10/64.*noprefixroute" R ip -6 addr show dev "$sif" scope global
    assert_output_lacks "temporary" R ip -6 addr show dev "$sif" scope global
    assert_output_lacks "2001:db8:6600:" R ip -6 route show 2001:db8:6600::/64 dev "$sif"
    assert_output_has "oif $sif lookup 16900" R ip -6 rule show
    assert_output_has "2001:db8:6600::/64.*metric 2048" R ip -6 route show table 16900 dev "$sif"
done

# Only relaydx's marked lookups should bypass this downstream gateway.
R ip -6 route add default via fe80::bad dev rdx1 metric 4096
assert_output_has "dev rdx1 table 16900" R ip -6 route get 2001:db8:6600::2201 oif rdx1 mark 0x524458
assert_output_has "via fe80::bad dev rdx1" R ip -6 route get 2001:db8:6600::2201 oif rdx1

# Same-/64 unlearned upstream peer routes via rdx0 (metric 600)
assert_output_has "dev rdx0" R ip -6 route get 2001:db8:6600::999
R ping -6 -c 1 -W 2 2001:db8:6600::999 >/dev/null

# Upstream pings to unlearned hosts on BOTH downstream interfaces must succeed
U ping -6 -c 3 -W 4 2001:db8:6600::2201 >/dev/null
U ping -6 -c 3 -W 4 2001:db8:6600::2202 >/dev/null
R ip -6 route del default via fe80::bad dev rdx1 metric 4096
assert_output_has "2001:db8:6600::2201 dev rdx1" R ip -6 route show 2001:db8:6600::2201/128
assert_output_has "2001:db8:6600::2202 dev rdx2" R ip -6 route show 2001:db8:6600::2202/128
assert_not grep -q "Network is unreachable" "$LOG3"

# Off-link (L=0) upstream: remove 2001:db8:6600::/64 from rdx0 so RT_TABLE_MAIN
# only has `default via fe80::600 dev rdx0`, and host 2001:db8:6600::888 behind
# upstream router fe80::600 (on nsup lo). Unlearned same-/64 upstream traffic
# MUST follow `via fe80::600 dev rdx0` (never hijacked to rdx1/rdx2), while NDP
# discovery of a new downstream host 2001:db8:6600::2203 still works!
U sysctl -wq net.ipv6.conf.all.forwarding=1
U ip -6 addr add 2001:db8:6600::888/128 dev lo nodad
R ip -6 route del 2001:db8:6600::/64 dev rdx0
D ip -6 route del 2001:db8:6600::/64 dev down0
assert_output_has "via fe80::600 dev rdx0" R ip -6 route get 2001:db8:6600::888
R ping -6 -c 1 -W 2 2001:db8:6600::888 >/dev/null
D ping -6 -c 1 -W 2 2001:db8:6600::888 >/dev/null
D ip -6 addr add 2001:db8:6600::2203/64 dev down0 noprefixroute nodad
U ping -6 -c 3 -W 4 2001:db8:6600::2203 >/dev/null
assert_output_has "2001:db8:6600::2203 dev rdx1" R ip -6 route show 2001:db8:6600::2203/128
assert_not grep -q "Network is unreachable" "$LOG3"

# Adding & deleting a second address in the same /64 must keep table 16900 routes
rdx1_has_beef() { output_has "2001:db8:6600::beef/64" R ip -6 addr show dev rdx1 scope global; }
rdx1_no_beef() { ! rdx1_has_beef; }
R ip -6 addr add 2001:db8:6600::beef/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_beef
R ip -6 addr del 2001:db8:6600::beef/64 dev rdx0
wait_for 3 rdx1_no_beef
assert_output_has "2001:db8:6600::/64.*metric 2048" R ip -6 route show table 16900 dev rdx1
assert_output_has "2001:db8:6600::/64.*metric 2048" R ip -6 route show table 16900 dev rdx2

# Stopping relaydx must clean up mirrored addresses, table 16900 routes, and oif rules
kill -TERM "$p"
wait "$p"
p=""
for sif in rdx1 rdx2; do
    assert_output_lacks "2001:db8:6600:" R ip -6 addr show dev "$sif" scope global
    assert_output_lacks "2001:db8:6600:" R ip -6 route show table 16900 dev "$sif"
    assert_output_lacks "oif $sif lookup 16900" R ip -6 rule show
done
echo "[PASS] 6. Multi-downstream oif policy table 16900 preserved NM metric 600 & off-link L=0 default route"

# ------ 7. Hybrid --ndp6 relay + --dhcp6 server prefix reconf on mirror ------
R ip -6 addr flush dev rdx0 scope global
D ip -6 addr flush dev down0 scope global
LOG4="$WORK/relay4.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 \
    --ra6 server --dhcp6 server --ndp6 relay --no-watch --no-sysctl >"$LOG4" 2>&1 &
p=$!
relay4_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG4" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay4_active 1

# Establish a lease first. After the handshake, only address events and the
# server timer may update its routes; a new client request would mask a bug.
R ip -6 addr add 2001:db8:7700::1/60 dev rdx0 noprefixroute nodad
rdx1_has_7700() { output_has "2001:db8:7700::1/60" R ip -6 addr show dev rdx1 scope global; }
wait_for 3 rdx1_has_7700

D python3 - <<'PY'
import ipaddress, socket, struct
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("::", 546))
s.settimeout(3.0)
ifidx = socket.if_nametoindex("down0")
def option(code, data):
    return struct.pack("!HH", code, len(data)) + data

def options(data):
    result = {}
    while data:
        code, length = struct.unpack("!HH", data[:4])
        assert length <= len(data) - 4
        result[code] = data[4:4 + length]
        data = data[4 + length:]
    return result

duid = bytes.fromhex("00030001021122334455")
def exchange(kind, expected, opts):
    xid = bytes([0x12, 0x34, kind])
    s.sendto(bytes([kind]) + xid + option(1, duid) + option(8, b"\0\0") + opts,
             ("ff02::1:2", 547, 0, ifidx))
    resp, _ = s.recvfrom(2048)
    assert resp[:4] == bytes([expected]) + xid
    reply = options(resp[4:])
    assert reply[1] == duid
    return reply

offer = exchange(1, 2, option(25, struct.pack("!III", 1, 0, 0)))
lease = exchange(3, 7, option(2, offer[2]) + option(25, offer[25]))
assert lease[2] == offer[2] and lease[25][:4] == struct.pack("!I", 1)
prefix = options(lease[25][12:])[26]
assert prefix[8] == 62 and ipaddress.IPv6Address(prefix[9:25]) == ipaddress.IPv6Address("2001:db8:7700:4::")
PY
pd_route() { output_has "via .*dev rdx1" R ip -6 route show exact "$1"; }
wait_for 5 pd_route 2001:db8:7700:4::/62
R ip -6 addr add 2001:db8:7710::1/60 dev rdx0 noprefixroute nodad
wait_for 6 pd_route 2001:db8:7710:4::/62
R ip -6 addr del 2001:db8:7700::1/60 dev rdx0
old_pd_gone() {
    local out
    out="$(R ip -6 route show exact 2001:db8:7700:4::/62)" || return 1
    [ -z "$out" ]
}
wait_for 6 old_pd_gone
pd_route 2001:db8:7710:4::/62
kill -TERM "$p"
wait "$p"
p=""
echo "[PASS] 7. Hybrid --ndp6 relay + --dhcp6 server updated IA_PD prefixes from mirrored address"

# ------ 8. Route/rule ownership, SIGKILL expiry, IPv6 peer & downstream DAD --
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
D ip -6 addr flush dev down0 scope global

# 8a) Foreign admin route & rule (proto boot) in table 16900 must survive stop,
#     and IPv6 peer address must mirror local endpoint (/128), NOT remote peer
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol boot
R ip -6 route add 2001:db8:8800::/64 dev rdx1 table 16900 proto boot metric 2048
R ip -6 addr add 2001:db8:8800::10/64 dev rdx0 noprefixroute nodad
R ip -6 addr add 2001:db8:8899::10 peer 2001:db8:8820::1/64 dev rdx0 noprefixroute nodad

LOG5="$WORK/relay5.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG5" 2>&1 &
p=$!
relay5_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG5" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay5_active 1

# Local peer endpoint mirrored as /128; remote peer IP must NOT be on rdx1;
# peer prefix 2001:db8:8820::/64 installed in table 16900
assert_output_has "2001:db8:8899::10/128" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:8820::1" R ip -6 addr show dev rdx1 scope global
assert_output_has "2001:db8:8820::/64.*proto 169" R ip -6 route show table 16900 dev rdx1

kill -TERM "$p"
wait "$p"
p=""
# Foreign proto boot route and rule must remain untouched after clean shutdown
assert_output_has "2001:db8:8800::/64.*metric 2048" R ip -6 route show table 16900 dev rdx1
assert_output_lacks "proto 169" R ip -6 route show table 16900 dev rdx1
assert_output_has "32765:.*oif rdx1 lookup 16900 proto boot" R ip -6 rule show
R ip -6 route del 2001:db8:8800::/64 dev rdx1 table 16900 proto boot metric 2048
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol boot

# 8b) Finite-lifetime upstream address + SIGKILL: kernel must auto-expire both
#     mirrored address and table 16900 prefix route (no permanent leftover route)
R sysctl -wq net.ipv6.route.gc_interval=1
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr add 2001:db8:8810::10/64 dev rdx0 noprefixroute nodad valid_lft 3 preferred_lft 2
LOG6="$WORK/relay6.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG6" 2>&1 &
p=$!
relay6_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG6" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay6_active 1
assert_output_has "2001:db8:8810::/64.*expires" R ip -6 route show table 16900 dev rdx1
assert_output_lacks "^default " R ip -6 route show table 16900 dev rdx1
kill -KILL "$p"
wait "$p" 2>/dev/null || true
p=""
route_8810_expired() {
    ! R ip -6 route get 2001:db8:8810::2201 oif rdx1 mark 0x524458 >/dev/null 2>&1 &&
    [ -z "$(R ip -6 route show table 16900 dev rdx1)" ]
}
wait_for 8 route_8810_expired
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169

# 8c) Without nodad on upstream address, downstream DAD must detect an existing
#     address conflict on down0 instead of masking it with forced IFA_F_NODAD
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R sysctl -wq net.ipv6.conf.rdx0.accept_dad=1
R sysctl -wq net.ipv6.conf.rdx1.accept_dad=1
D ip -6 addr add 2001:db8:8830::77/64 dev down0 nodad
R ip -6 addr add 2001:db8:8830::77/64 dev rdx0 noprefixroute
rdx0_8830_ready() {
    local out
    out="$(R ip -6 addr show dev rdx0 scope global)"
    awk '/2001:db8:8830::77\/64/ && !/tentative/ { found=1 } END { exit !found }' <<<"$out"
}
wait_for 5 rdx0_8830_ready

LOG7="$WORK/relay7.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG7" 2>&1 &
p=$!
relay7_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG7" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay7_active 1
rdx1_8830_dadfailed() {
    local out
    out="$(R ip -6 addr show dev rdx1 scope global)"
    awk '/2001:db8:8830::77\/64/ && /dadfailed/ { found=1 } END { exit !found }' <<<"$out"
}
wait_for 5 rdx1_8830_dadfailed
kill -TERM "$p"
wait "$p"
p=""
echo "[PASS] 8. Foreign routes preserved, SIGKILL prefix route expired, IPv6 peer & downstream DAD conflict verified"

# ------ 9. Admin downstream address, SIGKILL prefix switch & monotonic expiry
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
D ip -6 addr flush dev down0 scope global

# 9a) Pre-existing admin address on both -u and -d must survive SIGTERM on -d
R ip -6 addr add 2001:db8:31::1/64 dev rdx0 noprefixroute nodad
R ip -6 addr add 2001:db8:31::1/64 dev rdx1 nodad
LOG8="$WORK/relay8.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG8" 2>&1 &
p=$!
relay8_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG8" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay8_active 1
kill -TERM "$p"
wait "$p"
p=""
assert_output_has "2001:db8:31::1/64" R ip -6 addr show dev rdx1 scope global

# 9b) SIGKILL + upstream permanent prefix switch (34:: -> 35::): restart must
#     purge stale relaydx-owned 34:: address & proto 169 route while keeping
#     admin's 31::1/64 on rdx1
R ip -6 addr del 2001:db8:31::1/64 dev rdx0
R ip -6 addr add 2001:db8:34::1/64 dev rdx0 noprefixroute nodad
LOG9="$WORK/relay9.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG9" 2>&1 &
p=$!
relay9_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG9" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay9_active 1
assert_output_has "2001:db8:34::1/64" R ip -6 addr show dev rdx1 scope global
assert_output_has "2001:db8:34::/64.*proto 169" R ip -6 route show table 16900 dev rdx1

kill -KILL "$p"
wait "$p" 2>/dev/null || true
p=""
R ip -6 addr del 2001:db8:34::1/64 dev rdx0
R ip -6 addr add 2001:db8:35::1/64 dev rdx0 noprefixroute nodad

LOG10="$WORK/relay10.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG10" 2>&1 &
p=$!
relay10_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG10" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay10_active 1
assert_output_has "2001:db8:35::1/64" R ip -6 addr show dev rdx1 scope global
assert_output_has "2001:db8:31::1/64" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:34:" R ip -6 addr show dev rdx1 scope global
assert_output_has "2001:db8:35::/64.*proto 169" R ip -6 route show table 16900 dev rdx1
assert_output_lacks "2001:db8:34:" R ip -6 route show table 16900 dev rdx1

kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "2001:db8:34:" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:35:" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "proto 169" R ip -6 route show table 16900 dev rdx1
assert_output_has "2001:db8:31::1/64" R ip -6 addr show dev rdx1 scope global

# 9c) Adding a short-lived same-prefix address must NOT reset route RTA_EXPIRES
#     back to the older address's initial valid_lft (must use monotonic deadline)
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
LOG11="$WORK/relay11.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG11" 2>&1 &
p=$!
relay11_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG11" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay11_active 1
R ip -6 addr add 2001:db8:36::1/64 dev rdx0 noprefixroute nodad valid_lft 30 preferred_lft 20
rdx1_has_36_1() { output_has "2001:db8:36::1/64" R ip -6 addr show dev rdx1 scope global; }
wait_for 3 rdx1_has_36_1
sleep 6
R ip -6 addr add 2001:db8:36::2/64 dev rdx0 noprefixroute nodad valid_lft 4 preferred_lft 2
rdx1_has_36_2() { output_has "2001:db8:36::2/64" R ip -6 addr show dev rdx1 scope global; }
wait_for 3 rdx1_has_36_2
out_exp="$(R ip -6 route show table 16900 dev rdx1)"
exp_sec=$(sed -n 's/.*2001:db8:36::\/64.*expires \([0-9]*\)sec.*/\1/p' <<<"$out_exp")
exp_sec="${exp_sec%%$'\n'*}"
[ -n "$exp_sec" ] || fail "missing 2001:db8:36::/64 expires in table 16900"
[ "$exp_sec" -ge 18 ] || fail "expected 2001:db8:36::/64 expires >= 18s, got ${exp_sec}s"
[ "$exp_sec" -le 25 ] || fail "expected 2001:db8:36::/64 expires <= 25s, got ${exp_sec}s"

kill -TERM "$p"
wait "$p"
p=""

# 9d) Runtime admin takeover of mirrored downstream addresses (`addr replace`,
#     including with a different prefix length) must relinquish relaydx
#     ownership so upstream refreshes do not overwrite them and SIGTERM keeps them
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 addr add 2001:db8:37::1/64 dev rdx0 noprefixroute nodad
R ip -6 addr add 2001:db8:38::1/64 dev rdx0 noprefixroute nodad
LOG12="$WORK/relay12.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG12" 2>&1 &
p=$!
relay12_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG12" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay12_active 1
rdx1_has_37_mirror() { output_has "2001:db8:37::1/64.*noprefixroute" R ip -6 addr show dev rdx1 scope global; }
rdx1_has_38_mirror() { output_has "2001:db8:38::1/64.*noprefixroute" R ip -6 addr show dev rdx1 scope global; }
wait_for 3 rdx1_has_37_mirror
wait_for 3 rdx1_has_38_mirror

R ip -6 addr replace 2001:db8:37::1/64 dev rdx1 nodad
R ip -6 addr replace 2001:db8:38::1/64 dev rdx1 nodad
sleep 0.3
R ip -6 addr change 2001:db8:37::1/64 dev rdx0 noprefixroute valid_lft 3600 preferred_lft 1800
sleep 0.3
assert_output_lacks "2001:db8:37::1/64.*noprefixroute" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:38::1/64.*noprefixroute" R ip -6 addr show dev rdx1 scope global

kill -TERM "$p"
wait "$p"
p=""
assert_output_has "2001:db8:37::1/64" R ip -6 addr show dev rdx1 scope global
assert_output_has "2001:db8:38::1/64" R ip -6 addr show dev rdx1 scope global

# 9e) Direct deletion of a relaydx-owned downstream mirror AND revocation of
#     admin downstream addresses (both pre-existing and runtime-taken-over)
#     while upstream still holds them must automatically restore the mirrors
R ip -6 addr add 2001:db8:39::1/64 dev rdx0 noprefixroute nodad
LOG13="$WORK/relay13.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG13" 2>&1 &
p=$!
relay13_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG13" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay13_active 1
rdx1_has_39_mirror() { output_has "2001:db8:39::1/64.*noprefixroute" R ip -6 addr show dev rdx1 scope global; }
wait_for 3 rdx1_has_39_mirror

# Directly deleting the proto 169 mirrored address on rdx1 must restore it
R ip -6 addr del 2001:db8:39::1/64 dev rdx1
wait_for 3 rdx1_has_39_mirror

# Take over 39::1/64 at runtime, then revoke both pre-existing 37::1/64 and
# taken-over 39::1/64 from rdx1 while rdx0 still holds all three
R ip -6 addr replace 2001:db8:39::1/64 dev rdx1 nodad
sleep 0.3
assert_output_lacks "2001:db8:39::1/64.*noprefixroute" R ip -6 addr show dev rdx1 scope global
R ip -6 addr del 2001:db8:37::1/64 dev rdx1
R ip -6 addr del 2001:db8:39::1/64 dev rdx1
wait_for 3 rdx1_has_37_mirror
wait_for 3 rdx1_has_39_mirror

kill -TERM "$p"
wait "$p"
p=""
# Restored mirrors (37::1, 39::1) must be cleaned up on stop; untouched admin
# address (38::1/64) must remain
assert_output_lacks "2001:db8:37:" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:39:" R ip -6 addr show dev rdx1 scope global
assert_output_has "2001:db8:38::1/64" R ip -6 addr show dev rdx1 scope global

echo "[PASS] 9. Admin downstream address ownership, runtime takeover/restore, SIGKILL purge & monotonic expiry verified"
echo "ALL_HOTSPOT_SWITCH_E2E_PASSED"
