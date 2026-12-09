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

# ------ 10. Cold-reboot 3-layer NDP self-healing (IID prewarm, iif 16900, STALE)
U ip -6 addr flush dev up0 scope global
U ip -6 addr flush dev lo scope global
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 addr flush dev rdx2 scope global
D ip -6 addr flush dev down0 scope global
D ip -6 addr flush dev lo scope global
D2 ip -6 addr flush dev down1 scope global
U ip -6 neigh flush dev up0
R ip -6 neigh flush dev rdx0
R ip -6 neigh flush dev rdx1
R ip -6 neigh flush dev rdx2
D ip -6 neigh flush dev down0
D2 ip -6 neigh flush dev down1
R ip -6 route del default dev rdx0 2>/dev/null || true

out_ll1="$(R ip -6 -o addr show dev rdx1 scope link)"
rdx1_ll=$(awk '!found { split($4, a, "/"); print a[1]; found=1 }' <<<"$out_ll1")
out_ll2="$(R ip -6 -o addr show dev rdx2 scope link)"
rdx2_ll=$(awk '!found { split($4, a, "/"); print a[1]; found=1 }' <<<"$out_ll2")
rdx0_mac=$(R cat /sys/class/net/rdx0/address)
down0_mac=$(D cat /sys/class/net/down0/address)

# 10a) Layer 2: pre-existing fe80:: neighbor IID on rdx1 must auto-synthesize
#      and pre-warm the /128 GUA route at cold startup with zero traffic (even
#      when rdx1 runs real downstream DAD without nodad)
R sysctl -wq net.ipv6.conf.rdx0.accept_dad=1
R sysctl -wq net.ipv6.conf.rdx1.accept_dad=1
U ip -6 addr add fe80::a100/64 dev up0 nodad 2>/dev/null || true
U ip -6 addr add 2001:db8:a100::1/64 dev up0 nodad
R ip -6 addr add 2001:db8:a100::10/64 dev rdx0 noprefixroute
rdx0_a100_ready() {
    local out
    out="$(R ip -6 addr show dev rdx0 scope global)"
    awk '/2001:db8:a100::10\/64/ && !/tentative/ { found=1 } END { exit !found }' <<<"$out"
}
wait_for 5 rdx0_a100_ready
R ip -6 route replace 2001:db8:a100::/64 dev rdx0 proto ra metric 600
R ip -6 route replace default via fe80::a100 dev rdx0 proto ra metric 600

D ip -6 addr add fe80::20c:29ff:fefa:76cb/64 dev down0 nodad 2>/dev/null || true
D ip -6 addr add 2001:db8:a100:0:20c:29ff:fefa:76cb/64 dev down0 nodad
D ip -6 route replace default via "$rdx1_ll" dev down0

R ip -6 neigh flush dev rdx1
R ip -6 route del 2001:db8:a100:0:20c:29ff:fefa:76cb/128 dev rdx1 2>/dev/null || true
R ip -6 neigh replace fe80::20c:29ff:fefa:76cb lladdr "$down0_mac" nud stale dev rdx1

LOG14="$WORK/relay14.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG14" 2>&1 &
p=$!
relay14_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG14" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay14_active 1

rdx1_learned_eui64() {
    output_has "2001:db8:a100:0:20c:29ff:fefa:76cb dev rdx1" \
        R ip -6 route show 2001:db8:a100:0:20c:29ff:fefa:76cb/128
}
wait_for 3 rdx1_learned_eui64
assert_output_has "to 2001:db8:a100::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
assert_output_has "to 2001:db8:a100::/64 iif rdx0 lookup 16900 proto 169" R ip -6 rule show
assert_output_lacks "2001:db8:a100:0:20c:29ff:fefa:76cb" R ip -6 neigh show dev rdx0

# 10b) Layer 1: upstream router still caches rdx0 MAC (sends unicast packets
#      directly without NS) while downstream uses a random non-EUI-64 privacy
#      GUA AND RT_TABLE_MAIN also has carved /64 subnets inside upstream's /60
#      (delegated via-gw /64 on rdx1, on-link /64 on a 3rd interface br_other,
#      and RFC 4191 unreachable /64): first packet must self-heal with 0% loss
#      while leaving all carved > /60 routes in RT_TABLE_MAIN un-hijacked
U ip -6 addr add 2001:db8:a200::1/60 dev up0 nodad
R ip -6 addr add 2001:db8:a200::10/60 dev rdx0 noprefixroute nodad
R ip -6 route replace 2001:db8:a200::/60 dev rdx0 proto ra metric 600
rdx1_has_a200_route() {
    output_has "2001:db8:a200::/60.*metric 2048" R ip -6 route show table 16900 dev rdx1
}
wait_for 3 rdx1_has_a200_route
assert_output_has "to 2001:db8:a200::/60 iif rdx0 lookup main suppress_prefixlength 60 proto 169" R ip -6 rule show
assert_output_has "to 2001:db8:a200::/60 iif rdx0 lookup 16900 proto 169" R ip -6 rule show

D sysctl -wq net.ipv6.conf.all.forwarding=1
D ip -6 addr add 2001:db8:a200::cafe:9876/64 dev down0 nodad
D ip -6 addr add 2001:db8:a200:4::55/128 dev lo nodad
R ip -6 route replace 2001:db8:a200:4::/64 via fe80::20c:29ff:fefa:76cb dev rdx1
R ip link add br_other type dummy
R ip link set br_other up
R ip -6 addr add 2001:db8:a200:8::1/64 dev br_other nodad
R ip -6 route replace unreachable 2001:db8:a200:f::/64

assert_output_has "dev br_other" R ip -6 route get 2001:db8:a200:8::99 from 2001:db8:a200::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a200:8::99 from 2001:db8:a200::1 iif rdx0
if R ip -6 route get 2001:db8:a200:f::1 from 2001:db8:a200::1 iif rdx0 >/dev/null 2>&1; then
    fail "expected unreachable 2001:db8:a200:f::/64 to reject iif rdx0 lookup instead of matching table 16900"
fi

R ip -6 route del 2001:db8:a200::cafe:9876/128 dev rdx1 2>/dev/null || true
R ip -6 neigh del 2001:db8:a200::cafe:9876 dev rdx1 2>/dev/null || true
assert_output_lacks "2001:db8:a200::cafe:9876" R ip -6 route show 2001:db8:a200::cafe:9876/128

U ip -6 neigh replace 2001:db8:a200::cafe:9876 lladdr "$rdx0_mac" nud permanent dev up0
U ip -6 neigh replace 2001:db8:a200:4::55 lladdr "$rdx0_mac" nud permanent dev up0

U ping -6 -c 1 -W 3 2001:db8:a200::cafe:9876 >/dev/null
rdx1_learned_priv() {
    output_has "2001:db8:a200::cafe:9876 dev rdx1" \
        R ip -6 route show 2001:db8:a200::cafe:9876/128
}
wait_for 2 rdx1_learned_priv
assert_output_lacks "2001:db8:a200::cafe:9876" R ip -6 neigh show dev rdx0

U ping -6 -c 1 -W 3 2001:db8:a200:4::55 >/dev/null
R ip -6 route del 2001:db8:a200:4::/64 via fe80::20c:29ff:fefa:76cb dev rdx1
R ip -6 route del unreachable 2001:db8:a200:f::/64
R ip link del br_other

# 10c) Layer 3: downstream NUD_STALE neighbor must be probed out of STALE to
#      preserve its /128 route, while upstream NUD_STALE neighbors on rdx0 are
#      never probed by relaydx
R ip -6 neigh replace 2001:db8:a200::dead lladdr 02:00:00:00:aa:bb nud stale dev rdx0
R ip -6 neigh replace 2001:db8:a200::cafe:9876 lladdr "$down0_mac" nud stale dev rdx1
rdx1_priv_probed() {
    local out
    out="$(R ip -6 neigh show to 2001:db8:a200::cafe:9876 dev rdx1)"
    awk '/2001:db8:a200::cafe:9876/ && ($0 ~ /REACHABLE/ || $0 ~ /DELAY/ || $0 ~ /PROBE/) { found=1 } END { exit !found }' <<<"$out"
}
wait_for 3 rdx1_priv_probed
assert_output_has "2001:db8:a200::cafe:9876 dev rdx1" R ip -6 route show 2001:db8:a200::cafe:9876/128
assert_output_has "2001:db8:a200::dead.*STALE" R ip -6 neigh show to 2001:db8:a200::dead dev rdx0

kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10d) Multi-downstream (-d rdx1 -d rdx2) unicast fan-out to second leg,
#      --ndp-external6 table 16901 isolation, and detached proto 169 rule purge
D2 ip -6 addr add 2001:db8:a200::babe:4321/64 dev down1 nodad
D2 ip -6 route replace default via "$rdx2_ll" dev down1
U ip -6 neigh replace 2001:db8:a200::babe:4321 lladdr "$rdx0_mac" nud permanent dev up0

LOG15="$WORK/relay15.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 -d rdx2 --no-sysctl \
    >"$LOG15" 2>&1 &
p=$!
relay15_active() {
    [ "$(grep -c "Relay active on 3 interfaces" "$LOG15" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay15_active 1

U ping -6 -c 2 -W 3 2001:db8:a200::babe:4321 >/dev/null
rdx2_learned_priv() {
    output_has "2001:db8:a200::babe:4321 dev rdx2" \
        R ip -6 route show 2001:db8:a200::babe:4321/128
}
wait_for 2 rdx2_learned_priv

# Unallocated target across 2 non-external -d interfaces MUST actually reach
# NUD_FAILED on BOTH downstream interfaces and MUST NOT trigger a post-NUD_FAILED
# ping-pong NDP storm or self-proxy NA
U ip -6 neigh replace 2001:db8:a200::dead:beef lladdr "$rdx0_mac" nud permanent dev up0
U ping -6 -c 1 -W 1 2001:db8:a200::dead:beef >/dev/null 2>&1 || true
dead_beef_both_failed() {
    output_has "2001:db8:a200::dead:beef.*FAILED" \
        R ip -6 neigh show to 2001:db8:a200::dead:beef dev rdx1 &&
    output_has "2001:db8:a200::dead:beef.*FAILED" \
        R ip -6 neigh show to 2001:db8:a200::dead:beef dev rdx2
}
wait_for 6 dead_beef_both_failed
ns_cnt_after_fail=$(grep -c "Got a NS for 2001:db8:a200::dead:beef" "$LOG15" || true)
[ "$ns_cnt_after_fail" -ge 2 ] || \
    fail "expected >= 2 NS probes for 2001:db8:a200::dead:beef before NUD_FAILED, got $ns_cnt_after_fail"
sleep 1.5
dead_beef_both_failed || \
    fail "2001:db8:a200::dead:beef left NUD_FAILED after multi-downstream failure"
ns_cnt_later=$(grep -c "Got a NS for 2001:db8:a200::dead:beef" "$LOG15" || true)
[ "$ns_cnt_later" -eq "$ns_cnt_after_fail" ] || \
    fail "NUD_FAILED multi-downstream NDP storm detected: NS count grew from $ns_cnt_after_fail to $ns_cnt_later"
assert_not grep -q "2001:db8:a200::babe:4321 is on rdx2" "$LOG15"

kill -TERM "$p"
wait "$p"
p=""

R ip link add ghost_u type dummy
R ip -6 rule add pref 32636 to 2001:db8:dead::/64 iif ghost_u lookup main suppress_prefixlength 64 protocol 169
R ip link del ghost_u
R ip -6 rule add pref 32763 iif rdx0 lookup main suppress_prefixlength 64 protocol boot

LOG16="$WORK/relay16.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 -d rdx2 \
    --ndp-external6 rdx2 --no-ndp-route6 --no-sysctl >"$LOG16" 2>&1 &
p=$!
relay16_active() {
    [ "$(grep -c "Relay active on 3 interfaces" "$LOG16" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay16_active 1

assert_output_lacks "ghost_u" R ip -6 rule show
assert_output_has "32763:.*iif rdx0 lookup main suppress_prefixlength 64 proto boot" R ip -6 rule show
assert_output_lacks "32764:.*proto 169" R ip -6 rule show
assert_output_lacks "iif rdx0 lookup 16900" R ip -6 rule show
assert_output_has "oif rdx1 lookup 16900 proto 169" R ip -6 rule show
assert_output_has "oif rdx2 lookup 16901 proto 169" R ip -6 rule show
assert_output_lacks "dev rdx2" R ip -6 route show table 16900
assert_output_has "2001:db8:a200::/60.*proto 169" R ip -6 route show table 16901 dev rdx2

kill -TERM "$p"
wait "$p"
p=""
R ip -6 rule del pref 32763 iif rdx0 lookup main suppress_prefixlength 64 protocol boot
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900
assert_output_lacks "proto 169" R ip -6 route show table 16901

# 10e) SIGKILL followed by restarting with NDP disabled (--ndp6 off, as well as
#      IPv4-only -4) MUST purge leftover proto 169 ingress/oif rules, table
#      16900/16901 routes, mirrored downstream addresses, AND learned /128 host
#      routes in RT_TABLE_MAIN (while preserving admin static /128 routes)
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 addr flush dev rdx2 scope global
U ip -6 addr flush dev up0 scope global
D ip -6 addr flush dev down0 scope global
U ip -6 neigh flush dev up0
R ip -6 neigh flush dev rdx0
R ip -6 neigh flush dev rdx1

U ip -6 addr add 2001:db8:a400::1/64 dev up0 nodad
R ip -6 addr add 2001:db8:a400::10/64 dev rdx0 noprefixroute nodad
R ip -6 route replace 2001:db8:a400::/64 dev rdx0 proto ra metric 600
D ip -6 addr add 2001:db8:a400::cafe/64 dev down0 nodad
D ip -6 route replace default via "$rdx1_ll" dev down0
U ip -6 neigh replace 2001:db8:a400::cafe lladdr "$rdx0_mac" nud permanent dev up0
R ip -6 route replace 2001:db8:a400::beef/128 dev rdx1

LOG17="$WORK/relay17.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG17" 2>&1 &
p=$!
relay17_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG17" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay17_active 1
assert_output_has "to 2001:db8:a400::/64 iif rdx0 lookup 16900 proto 169" R ip -6 rule show
assert_output_has "2001:db8:a400::10/64" R ip -6 addr show dev rdx1 scope global
U ping -6 -c 1 -W 3 2001:db8:a400::cafe >/dev/null
a400_cafe_learned() {
    output_has "2001:db8:a400::cafe dev rdx1" R ip -6 route show 2001:db8:a400::cafe/128
}
wait_for 2 a400_cafe_learned

kill -KILL "$p"
wait "$p" 2>/dev/null || true
p=""

LOG18="$WORK/relay18.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 --ndp6 off -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG18" 2>&1 &
p=$!
relay18_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG18" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay18_active 1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900
assert_output_lacks "2001:db8:a400::10" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:a400::cafe" R ip -6 route show 2001:db8:a400::cafe/128
assert_output_has "2001:db8:a400::beef dev rdx1" R ip -6 route show 2001:db8:a400::beef/128
assert_output_lacks "dev rdx1" R ip -6 route get 2001:db8:a400::cafe from 2001:db8:a400::1 iif rdx0
assert_output_has "dev rdx0" R ip -6 route get 2001:db8:a400::cafe from 2001:db8:a400::1 iif rdx0
kill -TERM "$p"
wait "$p"
p=""
R ip -6 route del 2001:db8:a400::beef/128 dev rdx1

# Also verify SIGKILL -> IPv4-only (-4) restart purges learned /128 & proto 169 state
R ip -6 neigh del 2001:db8:a400::cafe dev rdx1 2>/dev/null || true
LOG18B="$WORK/relay18b.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG18B" 2>&1 &
p=$!
relay18b_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG18B" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay18b_active 1
U ping -6 -c 1 -W 3 2001:db8:a400::cafe >/dev/null
wait_for 2 a400_cafe_learned
kill -KILL "$p"
wait "$p" 2>/dev/null || true
p=""

R ip -4 addr replace 192.0.2.10/24 dev rdx0
LOG18C="$WORK/relay18c.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -4 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG18C" 2>&1 &
p=$!
relay18c_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG18C" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay18c_active 1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900
assert_output_lacks "2001:db8:a400::10" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:a400::cafe" R ip -6 route show 2001:db8:a400::cafe/128
assert_output_has "dev rdx0" R ip -6 route get 2001:db8:a400::cafe from 2001:db8:a400::1 iif rdx0
kill -TERM "$p"
wait "$p"
p=""

# 10f) Pair-rule EEXIST equivalence check & rollback protection:
#      - A non-equivalent rule triggering -EEXIST (such as a source-scoped
#        `from 2001:db8:feed::/64 ... proto 169` rule at 32636 or 32637) MUST NOT
#        be mistaken for relaydx's `from all` rule (leaving 32637 bypassing
#        RT_TABLE_MAIN /128 routes for sources outside 2001:db8:feed::/64) and
#        MUST NOT be wildcard-deleted during rollback or shutdown;
#      - An exact-equivalent `from all ... proto 169` half MUST still be adopted
#        and completed (and re-healed if 32636 is later deleted externally).
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip link add alt0 type dummy
R ip link set alt0 up
R ip -6 route replace 2001:db8:a500::999/128 dev alt0

# 10f-0) Startup/shutdown reconciliation MUST only remove rules carrying the
#        exact table/pref/selector signature relaydx generates. Foreign proto 169
#        rules (wrong table, wrong pref for the prefix length, mismatched
#        suppress_prefixlength, wrong slave table/pref) MUST survive.
foreign_rules_present() {
    output_has "20000:.*to 2001:db8:a700::/64 iif rdx0 lookup 200 proto 169" R ip -6 rule show \
        || return 1
    output_has "32636:.*to 2001:db8:a700::/64 iif rdx0 lookup 200 proto 169" R ip -6 rule show \
        || return 1
    output_has "32636:.*to 2001:db8:a700::/64 iif rdx0 lookup main suppress_prefixlength 48 proto 169" R ip -6 rule show \
        || return 1
    output_has "32637:.*to 2001:db8:a700::/48 iif rdx0 lookup 16900 proto 169" R ip -6 rule show \
        || return 1
    output_has "32765:.*fwmark 0x524458 oif rdx1 lookup 200 proto 169" R ip -6 rule show \
        || return 1
    output_has "32000:.*fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
}
R ip -6 rule add pref 20000 to 2001:db8:a700::/64 iif rdx0 lookup 200 protocol 169
R ip -6 rule add pref 32636 to 2001:db8:a700::/64 iif rdx0 lookup 200 protocol 169
R ip -6 rule add pref 32636 to 2001:db8:a700::/64 iif rdx0 lookup main suppress_prefixlength 48 protocol 169
R ip -6 rule add pref 32637 to 2001:db8:a700::/48 iif rdx0 lookup 16900 protocol 169
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 lookup 200 protocol 169
R ip -6 rule add pref 32000 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
foreign_rules_present || fail "10f-0 setup: foreign proto 169 rules not installed"

LOG19="$WORK/relay19.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19" 2>&1 &
p=$!
relay19_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19_active 1
foreign_rules_present || fail "10f-0: startup reconciliation deleted foreign proto 169 rules"

# 10f-1) Narrow source-scoped proto 169 rule at 32636 MUST NOT trick relaydx
#        into installing an unconditional 32637 lookup 16900 rule
R ip -6 rule add pref 32636 from 2001:db8:feed::/64 to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
rdx1_has_a500() {
    output_has "2001:db8:a500::10/64" R ip -6 addr show dev rdx1 scope global
}
wait_for 3 rdx1_has_a500
sleep 0.3
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:feed::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:feed::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "32637:.*2001:db8:a500::/64" R ip -6 rule show
assert_output_has "32636:.*from 2001:db8:feed::/64 to 2001:db8:a500::/64" R ip -6 rule show

# 10f-2) Narrow source-scoped proto 169 rule at 32637 MUST reject adoption,
#        roll back transient 32636, preserve the narrow 32637 rule, and keep
#        sources outside 2001:db8:feed::/64 routing via alt0
R ip -6 rule add pref 32637 from 2001:db8:feed::/64 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32636 from 2001:db8:feed::/64 to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3500 preferred_lft 1750
sleep 0.3
assert_output_lacks "32636:.*2001:db8:a500::/64" R ip -6 rule show
assert_output_has "32637:.*from 2001:db8:feed::/64 to 2001:db8:a500::/64" R ip -6 rule show
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0

# 10f-3) Exact-equivalent `from all` proto 169 rule at 32637 MUST be adopted and
#        completed with `from all` 32636, protecting alt0 for all sources
rdx1_lacks_a500() {
    ! rdx1_has_a500
}
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
R ip -6 rule del pref 32637 from 2001:db8:feed::/64 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule add pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3550 preferred_lft 1775 nodad
a500_pair_installed() {
    output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show &&
    output_has "32637:.*from all to 2001:db8:a500::/64 iif rdx0 lookup 16900 proto 169" R ip -6 rule show
}
wait_for 3 a500_pair_installed
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:feed::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev rdx1 table 16900" R ip -6 route get 2001:db8:a500::cafe from 2001:db8:a500::1 iif rdx0

# Externally deleting 32636 and refreshing rdx0 lifetime (0 reloads) must heal 32636
R ip -6 rule del pref 32636 to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3560 preferred_lft 1780
wait_for 3 a500_pair_installed
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0

# 10f-4) Coexisting same-priority rules at 32637 (added either after or before
#        relaydx's prefix):
#        - Lifetime refresh MUST keep unmarked traffic hitting alt0 before and
#          after refresh;
#        - Prefix withdrawal and shutdown MUST NOT reorder coexisting rules at
#          pref 32637 (mark 0x1 traffic must continue hitting alt1 via table
#          16900 ahead of table 200's alt2).
R ip link add alt1 type dummy
R ip link set alt1 up
R ip link add alt2 type dummy
R ip link set alt2 up
R ip -6 route replace 2001:db8:a500::777/128 dev alt1 table 16900 proto static
R ip -6 route replace 2001:db8:a500::777/128 dev alt2 table 200 proto static

# 10f-4a) Coexisting rules added AFTER relaydx's pair:
R ip -6 rule add pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule add pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 200 protocol 169
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3580 preferred_lft 1790
sleep 0.3
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev rdx1 table 16900" R ip -6 route get 2001:db8:a500::cafe from 2001:db8:a500::1 iif rdx0

# Withdraw prefix: coexisting 32637 rules must stay in original order (alt1 before alt2)
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
sleep 0.2
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0

# 10f-4b) Coexisting rules ALREADY present at 32637 BEFORE prefix is added,
#         refreshed, and withdrawn: unmarked traffic must hit alt0 before/after
#         refresh, and withdrawing the prefix MUST NOT reorder alt1 behind alt2.
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_a500
sleep 0.3
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3600 preferred_lft 1800
sleep 0.3
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0

R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
sleep 0.2
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0

# 10f-5) A preceding same-pref conflict (fwmark rules at 32637) followed by an
#        external UNCONDITIONAL `lookup 16900` rule at 32637: adding the
#        prefix MUST still install the 32636 main-table protection (the
#        conflict only forbids deleting/reordering, it does not mean the
#        unconditional rule is absent). Unmarked traffic MUST hit alt0 before
#        the prefix, after it, after a refresh, after withdrawal and after
#        SIGTERM.
R ip -6 rule add pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_a500
sleep 0.3
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3620 preferred_lft 1810
sleep 0.3
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
sleep 0.2
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f lifetime refresh"

kill -TERM "$p"
wait "$p"
p=""
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
assert_output_has "dev alt1" R ip -6 route get 2001:db8:a500::777 mark 0x1 from 2001:db8:a500::1 iif rdx0
# Protection MUST survive SIGTERM while the external unconditional rule remains
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
foreign_rules_present || fail "10f-0: shutdown deleted foreign proto 169 rules"
R ip -6 rule del pref 20000 to 2001:db8:a700::/64 iif rdx0 lookup 200 protocol 169
R ip -6 rule del pref 32636 to 2001:db8:a700::/64 iif rdx0 lookup 200 protocol 169
R ip -6 rule del pref 32636 to 2001:db8:a700::/64 iif rdx0 lookup main suppress_prefixlength 48 protocol 169
R ip -6 rule del pref 32637 to 2001:db8:a700::/48 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 lookup 200 protocol 169
R ip -6 rule del pref 32000 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
R ip -6 rule del pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 200 protocol 169
# fwmark rules are gone, so this wildcard delete can only hit the unconditional one
R ip -6 rule del pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32636 to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169

# 10f-6) Standalone 32636 protection rule installed due to a preceding 32637
#        conflict MUST be tracked separately from 32637 ownership: once both the
#        external unconditional 32637 rule and the mirrored prefix are removed
#        (in either order), relaydx MUST clean up its self-created 32636 rule so
#        admin policy rules between 32636 and 32766 (e.g. pref 32700 -> table
#        200 -> alt2) are not overridden by RT_TABLE_MAIN (/128 -> alt0) after
#        withdrawal or SIGTERM; conversely, an admin-preinstalled 32636 MUST NOT
#        be deleted.
R ip -6 route replace 2001:db8:a500::999/128 dev alt2 table 200 proto static
R ip -6 rule add pref 32700 to 2001:db8:a500::/64 iif rdx0 lookup 200 protocol static
assert_output_has "dev alt2" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0

LOG19B="$WORK/relay19b.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19B" 2>&1 &
p=$!
relay19b_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19B" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19b_active 1

# Order A: remove external 32637 conflict + unconditional rule FIRST, then withdraw prefix
R ip -6 rule add pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule add pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_a500
sleep 0.3
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
assert_output_has "dev alt0" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0
R ip -6 rule del pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
sleep 0.2
assert_output_lacks "32636:.*2001:db8:a500::/64" R ip -6 rule show
assert_output_has "dev alt2" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0

# Order B: withdraw prefix FIRST (while external 32637 remains), then remove
# external 32637 rules, then send SIGTERM -> self-created 32636 MUST be cleaned up
R ip -6 rule add pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule add pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_a500
sleep 0.3
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
sleep 0.2
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
R ip -6 rule del pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "32636:.*2001:db8:a500::/64" R ip -6 rule show
assert_output_has "dev alt2" R ip -6 route get 2001:db8:a500::999 from 2001:db8:a500::1 iif rdx0

# Order C: admin-preinstalled 32636 alongside conflicting 32637 MUST NOT be
# claimed as self-created when relaydx did not create 32636
LOG19C="$WORK/relay19c.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19C" 2>&1 &
p=$!
relay19c_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19C" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19c_active 1
R ip -6 rule add pref 32636 to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 rule add pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule add pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_a500
sleep 0.3
R ip -6 rule del pref 32637 fwmark 0x1 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 rule del pref 32637 to 2001:db8:a500::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
sleep 0.2
kill -TERM "$p"
wait "$p"
p=""
assert_output_has "32636:.*from all to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
R ip -6 rule del pref 32636 to 2001:db8:a500::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 rule del pref 32700 to 2001:db8:a500::/64 iif rdx0 lookup 200 protocol static

# 10f-7) Downstream slave oif probe rule (pref 32765 fwmark 0x524458 oif rdx1
#        lookup 16900 proto 169) MUST check full selectors and list order before
#        installing or deleting:
#        - A pre-placed TCP-only rule (`ipproto tcp`) at the same pref/mark/oif/
#          table/proto MUST NOT be wildcard-deleted on normal shutdown (nor leave
#          an unconditional probe rule behind) or on `--ndp6 off` startup cleanup;
#        - A TCP-only rule added AFTER relaydx's probe rule MUST survive SIGTERM
#          while relaydx's leading unconditional probe rule is cleanly removed.
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
LOG19D="$WORK/relay19d.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19D" 2>&1 &
p=$!
relay19d_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19D" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19d_active 1
kill -TERM "$p"
wait "$p"
p=""
assert_output_has "32765:.*fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 proto 169" R ip -6 rule show
assert_output_lacks "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show

# Now place an unconditional 32765 rule BEHIND the TCP-only rule and start with --ndp6 off:
# startup reconciliation MUST NOT delete the preceding TCP-only rule
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
LOG19E="$WORK/relay19e.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 --ndp6 off -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19E" 2>&1 &
p=$!
relay19e_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19E" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19e_active 1
kill -TERM "$p"
wait "$p"
p=""
assert_output_has "32765:.*fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 proto 169" R ip -6 rule show
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169

# Coexisting TCP-only rule added AFTER relaydx's unconditional probe rule:
LOG19F="$WORK/relay19f.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19F" 2>&1 &
p=$!
relay19f_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19F" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19f_active 1
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
kill -TERM "$p"
wait "$p"
p=""
assert_output_has "32765:.*fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 proto 169" R ip -6 rule show
assert_output_lacks "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169

# Failed startup slave oif rule installation (due to preceding ipproto tcp
# conflict) MUST remain queued for retry and self-heal on route refresh once the
# conflict is removed (and also self-heal if externally deleted later), then be
# cleaned up on SIGTERM:
R ip -6 route del 2001:db8:a500::/64 dev rdx0 2>/dev/null || true
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3600 preferred_lft 1800 nodad
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
LOG19G="$WORK/relay19g.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19G" 2>&1 &
p=$!
relay19g_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19G" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19g_active 1
wait_for 3 rdx1_has_a500
assert_output_lacks "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3500 preferred_lft 1750
rdx1_oif_rule_installed() {
    output_has "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
}
wait_for 3 rdx1_oif_rule_installed || \
    fail "slave 32765 oif rule was not retried after conflict removal and route refresh"
assert_output_has "dev rdx1 table 16900" R ip -6 route get 2001:db8:a500::cafe mark 0x524458 oif rdx1
# External deletion of 32765 must also self-heal on subsequent route refresh
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
R ip -6 addr change 2001:db8:a500::10/64 dev rdx0 noprefixroute valid_lft 3520 preferred_lft 1760
wait_for 3 rdx1_oif_rule_installed || \
    fail "slave 32765 oif rule did not self-heal after external deletion"
assert_output_has "dev rdx1 table 16900" R ip -6 route get 2001:db8:a500::cafe mark 0x524458 oif rdx1
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19G" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-7 slave oif rule retry"
R ip -6 addr del 2001:db8:a500::10/64 dev rdx0
wait_for 3 rdx1_lacks_a500
kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "32765:.*oif rdx1" R ip -6 rule show
R ip -6 route flush table 200
R ip -6 route del 2001:db8:a500::777/128 dev alt1 table 16900 2>/dev/null || true
R ip link del alt1
R ip link del alt2
R ip link del alt0
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10f-8) Downstream probe sending & runtime rule-deletion invalidation under a
#        downstream default route (`default via fe80::bad dev rdx1`):
#        (a) When a preceding conflict (`ipproto tcp`) blocks installing the
#            32765 probe rule, IID pre-warm / solicitation probes MUST be
#            skipped rather than leaking via `fe80::bad` (no `fe80::bad`
#            neighbor entry on rdx1), and MUST remain pending so removing the
#            conflict installs 32765 and probes `2001:db8:a500::2201`.
#        (b) Deleting 32765 at runtime while `default via fe80::bad dev rdx1`
#            exists MUST invalidate the cached `installed` state via
#            RTNLGRP_IPV6_RULE (RTM_DELRULE) so the next probe re-installs
#            32765 before sending instead of silently routing via `fe80::bad`.
DOWN0_MAC="$(D cat /sys/class/net/down0/address)"
R ip -6 neigh flush dev rdx1
R ip -6 route replace default via fe80::bad dev rdx1 metric 1024
D ip -6 addr flush dev down0 scope global
D ip -6 addr add fe80::2201/64 dev down0 nodad 2>/dev/null || true
D ip -6 addr add 2001:db8:a500::2201/64 dev down0 nodad
D ip -6 addr add 2001:db8:a500::beef/64 dev down0 nodad
R ip -6 neigh replace fe80::2201 lladdr "$DOWN0_MAC" dev rdx1 nud stale
R ip -6 addr add 2001:db8:a500::10/64 dev rdx0 noprefixroute nodad
R ip -6 route replace 2001:db8:a500::/64 dev rdx0 proto ra metric 600
assert_output_has "via fe80::bad dev rdx1" R ip -6 route get 2001:db8:a500::beef oif rdx1
R ip -6 rule add pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
LOG19H="$WORK/relay19h.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19H" 2>&1 &
p=$!
relay19h_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19H" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19h_active 1 || fail "relay19h did not become active"
wait_for 3 rdx1_has_a500 || fail "rdx1 did not mirror 2001:db8:a500::10/64 in 10f-8"
R ip -6 neigh replace fe80::2201 lladdr "$DOWN0_MAC" dev rdx1 nud reachable
sleep 0.3
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
assert_output_lacks "2001:db8:a500::2201" R ip -6 route show table main
assert_output_lacks "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show

R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 ipproto tcp lookup 16900 protocol 169
wait_for 3 rdx1_oif_rule_installed || \
    fail "32765 oif rule was not installed upon removing conflicting ipproto tcp rule"
rdx1_learned_2201() {
    output_has "2001:db8:a500::2201 dev rdx1 proto 169" R ip -6 route show table main
}
wait_for 3 rdx1_learned_2201 || \
    fail "deferred IID pre-warm did not learn 2001:db8:a500::2201 after conflict removal"
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1

U ip -6 addr flush dev up0 scope global
U ip -6 addr add 2001:db8:a500::1/64 dev up0 nodad
R ip -6 rule del pref 32765 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
assert_output_lacks "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
U ping -6 -c 3 -W 4 2001:db8:a500::beef >/dev/null || \
    fail "upstream NS probe for 2001:db8:a500::beef failed after runtime 32765 deletion"
wait_for 3 rdx1_oif_rule_installed || \
    fail "32765 oif rule was not restored on probe after runtime deletion under default route"
assert_output_has "2001:db8:a500::beef dev rdx1 proto 169" R ip -6 route show table main
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19H" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-8"

kill -TERM "$p"
wait "$p"
p=""
U ip -6 addr flush dev up0 scope global
D ip -6 addr del fe80::2201/64 dev down0 2>/dev/null || true
D ip -6 addr flush dev down0 scope global
R ip -6 route del 2001:db8:a500::/64 dev rdx0 proto ra metric 600 2>/dev/null || true
R ip -6 route del default via fe80::bad dev rdx1 metric 1024 2>/dev/null || true
R ip -6 addr flush dev rdx0 scope global
R ip -6 neigh flush dev rdx1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10f-9) Runtime deletion of inbound main-table protection rule (pref 32636) or
#        table 16900 probe prefix route WITHOUT upstream address lifetime refresh:
#        (a) Deleting only pref 32636 (`lookup main suppress_prefixlength 64`)
#            while pref 32637 (`lookup 16900`) remains MUST self-heal 32636 via
#            RTM_DELRULE so unmarked inbound traffic still hits RT_TABLE_MAIN
#            fd42::55/128 (alt0); if a preceding conflict at 32636 prevents
#            restoring clean head ownership, relaydx MUST withdraw its own 32637
#            forwarding rule first so fd42::55/128 is still never bypassed.
#        (b) Deleting fd42::/64 in table 16900 while keeping 32765 and a
#            downstream default route (`default via fe80::bad dev rdx1`) MUST
#            restore fd42::/64 with its remaining monotonic lifetime on
#            RTM_DELROUTE, and downstream probes MUST NOT resolve `fe80::bad`
#            (including for unmirrored off-link targets without any 16900 route).
R ip link add alt0 type dummy
R ip link set alt0 up
R ip -6 route replace fd42::55/128 dev alt0
R ip -6 route replace default via fe80::bad dev rdx1 metric 1024
R ip -6 neigh flush dev rdx1
D ip -6 addr flush dev down0 scope global
D ip -6 addr add fe80::2201/64 dev down0 nodad 2>/dev/null || true
D ip -6 addr add fd42::2201/64 dev down0 nodad
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute valid_lft 40 preferred_lft 20 nodad
R ip -6 route replace fd42::/64 dev rdx0 proto ra metric 600
LOG19I="$WORK/relay19i.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19I" 2>&1 &
p=$!
relay19i_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19I" 2>/dev/null || true)" -ge "$1" ]
}
rdx1_has_fd42() {
    output_has "fd42::10/64" R ip -6 addr show dev rdx1 scope global
}
fd42_pair_installed() {
    output_has "32636:.*from all to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show &&
    output_has "32637:.*from all to fd42::/64 iif rdx0 lookup 16900 proto 169" R ip -6 rule show
}
fd42_suppress_installed() {
    output_has "32636:.*from all to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
}
fd42_lookup_withdrawn() {
    ! output_has "32637:.*to fd42::/64 iif rdx0 lookup 16900" R ip -6 rule show
}
fd42_table16900_present() {
    output_has "fd42::/64.*proto 169" R ip -6 route show table 16900 dev rdx1
}
rdx1_learned_fd42_2201() {
    output_has "fd42::2201 dev rdx1 proto 169" R ip -6 route show table main
}
wait_for 5 relay19i_active 1 || fail "relay19i did not become active"
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-9"
wait_for 3 fd42_pair_installed || fail "fd42::/64 inbound rule pair not installed in 10f-9"
assert_output_has "dev alt0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::cafe from fd42::1 iif rdx0

# (a1) Delete ONLY pref 32636 with NO upstream address lifetime refresh
R ip -6 rule del pref 32636 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
wait_for 3 fd42_suppress_installed || \
    fail "32636 inbound main-table protection rule did not self-heal without lifetime refresh"
assert_output_has "dev alt0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::cafe from fd42::1 iif rdx0

# (b1) Elapse 6s of valid_lft 40, then delete ONLY table 16900 fd42::/64 route
#      with NO upstream address refresh, and trigger IID pre-warm
sleep 6
R ip -6 route del fd42::/64 dev rdx1 table 16900
R ip -6 neigh replace fe80::2201 lladdr "$DOWN0_MAC" dev rdx1 nud reachable
wait_for 3 fd42_table16900_present || \
    fail "table 16900 fd42::/64 route was not restored on RTM_DELROUTE"
out_exp_fd42="$(R ip -6 route show table 16900 dev rdx1)"
exp_fd42=$(sed -n 's/.*fd42::\/64.*expires \([0-9]*\)sec.*/\1/p' <<<"$out_exp_fd42")
exp_fd42="${exp_fd42%%$'\n'*}"
[ -n "$exp_fd42" ] || fail "restored fd42::/64 route in table 16900 lost finite expires"
[ "$exp_fd42" -ge 24 ] || fail "expected restored fd42::/64 expires >= 24s, got ${exp_fd42}s"
[ "$exp_fd42" -le 35 ] || fail "expected restored fd42::/64 expires <= 35s, got ${exp_fd42}s"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1
assert_output_lacks "via fe80::bad" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
wait_for 3 rdx1_learned_fd42_2201 || \
    fail "IID pre-warm did not learn fd42::2201 after table 16900 route deletion"
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1

# (b2) Upstream NS for an unmirrored prefix (no covering route in table 16900)
#      MUST NOT fall through 32765 to RT_TABLE_MAIN `default via fe80::bad`
U ip -6 addr flush dev up0 scope global
U ip -6 addr add fd99::1/64 dev up0 nodad
U ping -6 -c 1 -W 1 fd99::beef >/dev/null 2>&1 || true
sleep 0.3
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
U ip -6 addr flush dev up0 scope global

# (a2) Place a narrow conflict behind 32636, then delete the leading `from all`
#      32636 rule (with NO upstream address refresh): since clean head ownership
#      at 32636 cannot be restored, relaydx MUST withdraw its own 32637 lookup
#      rule first so unmarked traffic outside 2001:db8:feed::/64 still hits alt0
R ip -6 rule add pref 32636 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 rule del pref 32636 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
wait_for 3 fd42_lookup_withdrawn || \
    fail "32637 forwarding rule remained exposed when 32636 clean head ownership could not be restored"
assert_output_has "32636:.*from 2001:db8:feed::/64 to fd42::/64" R ip -6 rule show
assert_output_has "dev alt0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19I" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-9"

kill -TERM "$p"
wait "$p"
p=""
R ip -6 rule del pref 32636 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
D ip -6 addr del fe80::2201/64 dev down0 2>/dev/null || true
D ip -6 addr flush dev down0 scope global
R ip -6 route del fd42::/64 dev rdx0 proto ra metric 600 2>/dev/null || true
R ip -6 route del default via fe80::bad dev rdx1 metric 1024 2>/dev/null || true
R ip -6 route del fd42::55/128 dev alt0 2>/dev/null || true
R ip link del alt0
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 neigh flush dev rdx1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10f-10) (a) Deleting ONLY pref 32637 (`lookup 16900`) while keeping pref 32636
#             main-table protection and active upstream prefix fd42::/64 (with NO
#             upstream address lifetime refresh) MUST restore 32637 so unknown
#             targets in fd42::/64 steer back to rdx1 (table 16900) rather than
#             leaking back out rdx0, while active rollback state (10f-9 a2) still
#             stays withdrawn.
#         (b) Pre-send on-link route check (`RTM_GETROUTE`) MUST carry
#             `RTA_IP_PROTO = IPPROTO_ICMPV6`: when a higher-priority rule
#             matches `fwmark 0x524458 oif rdx1 ipproto ipv6-icmp lookup 402`
#             (`default via fe80::bad dev rdx1`), downstream probes MUST NOT be
#             fooled by a protocol-unaware table 16900 match into probing
#             `fe80::bad`, and MUST stay deferred until that rule is removed.
R ip link add alt0 type dummy
R ip link set alt0 up
R ip -6 route replace fd42::99/128 dev alt0
R ip -6 neigh flush dev rdx1
D ip -6 addr flush dev down0 scope global
D ip -6 addr add fe80::2201/64 dev down0 nodad 2>/dev/null || true
D ip -6 addr add fd42::2201/64 dev down0 nodad
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute valid_lft 120 preferred_lft 60 nodad
R ip -6 route replace fd42::/64 dev rdx0 proto ra metric 600
LOG19J="$WORK/relay19j.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19J" 2>&1 &
p=$!
relay19j_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19J" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19j_active 1 || fail "relay19j did not become active"
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-10"
wait_for 3 fd42_pair_installed || fail "fd42::/64 inbound rule pair not installed in 10f-10"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# (a) Delete ONLY pref 32637 with NO upstream address lifetime refresh
R ip -6 rule del pref 32637 to fd42::/64 iif rdx0 lookup 16900 protocol 169
wait_for 3 fd42_pair_installed || \
    fail "32637 inbound lookup 16900 rule was not restored without lifetime refresh"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# (b) Higher-priority marked ICMPv6-only rule routing via fe80::bad in table 402
R ip -6 route replace default via fe80::bad dev rdx1 table 402
R ip -6 rule add pref 32760 fwmark 0x524458 oif rdx1 ipproto ipv6-icmp lookup 402 protocol static
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1
assert_output_lacks "via fe80::bad" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1
assert_output_has "via fe80::bad dev rdx1 table 402" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1 ipproto ipv6-icmp
R ip -6 neigh replace fe80::2201 lladdr "$DOWN0_MAC" dev rdx1 nud reachable
sleep 0.3
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
assert_output_lacks "fd42::2201" R ip -6 route show table main

R ip -6 rule del pref 32760 fwmark 0x524458 oif rdx1 ipproto ipv6-icmp lookup 402 protocol static
wait_for 3 rdx1_learned_fd42_2201 || \
    fail "deferred IID pre-warm did not learn fd42::2201 after removing pref 32760 ipv6-icmp gateway rule"
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19J" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-10"

kill -TERM "$p"
wait "$p"
p=""
R ip -6 route flush table 402
D ip -6 addr del fe80::2201/64 dev down0 2>/dev/null || true
D ip -6 addr flush dev down0 scope global
R ip -6 route del fd42::/64 dev rdx0 proto ra metric 600 2>/dev/null || true
R ip -6 route del fd42::99/128 dev alt0 2>/dev/null || true
R ip link del alt0
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 neigh flush dev rdx1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10f-11) (a) When repeated deletion (4x within 2s) of pref 32637 (`lookup 16900`)
#             or pref 32636 (`suppress_prefixlength`) trips the self-heal rate
#             limiter on a permanent upstream /64, relaydx MUST pause immediate
#             re-installation during the window, retain pending recovery state,
#             and automatically re-verify prefix validity and restore the rule
#             pair with backoff after cooldown WITHOUT any address refresh or
#             daemon reload.
#         (b) Pre-placing oif-less policy rules at the SAME priority 32765
#             (`pref 32765 ... ipproto ipv6-icmp lookup 402` -> `via fe80::bad`)
#             before relaydx starts MUST block probe transmission while active,
#             stay deferred if a partial deletion still routes ICMPv6 via
#             gateway, and retry deferred IID pre-warm as soon as removing the
#             remaining oif-less 32765 rule restores on-link table 16900 routing
#             (even while `default via fe80::bad` remains in table 402).
R ip link add alt0 type dummy
R ip link set alt0 up
R ip -6 route replace fd42::99/128 dev alt0
R ip -6 neigh flush dev rdx1
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute nodad
R ip -6 route replace fd42::/64 dev rdx0 proto ra metric 600
LOG19K="$WORK/relay19k.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19K" 2>&1 &
p=$!
relay19k_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19K" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19k_active 1 || fail "relay19k did not become active"
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror permanent fd42::10/64 in 10f-11a"
wait_for 3 fd42_pair_installed || fail "fd42::/64 inbound rule pair not installed in 10f-11a"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# (a1) Delete pref 32637 four times within the 2s burst window on a permanent /64
for _ in 1 2 3 4; do
    wait_for 1 fd42_pair_installed || fail "32637 did not heal prior to burst limit in 10f-11a"
    R ip -6 rule del pref 32637 to fd42::/64 iif rdx0 lookup 16900 protocol 169
done
wait_for 1 fd42_lookup_withdrawn || \
    fail "4th rapid 32637 deletion did not enter rate-limit cooldown"
wait_for 4 fd42_pair_installed || \
    fail "inbound rule pair did not auto-recover after 32637 rate-limit cooldown expired"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# (a2) Ensure fresh window, then delete pref 32636 four times within 2s: main-table
#      /128 MUST remain protected during cooldown and full pair MUST auto-recover after
sleep 2.2
for _ in 1 2 3 4; do
    wait_for 1 fd42_pair_installed || fail "32636 did not heal prior to burst limit in 10f-11a"
    R ip -6 rule del pref 32636 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
done
wait_for 1 fd42_lookup_withdrawn || \
    fail "4th rapid 32636 deletion did not withdraw 32637 during cooldown"
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get fd42::99 from fd42::1 iif rdx0
wait_for 6 fd42_pair_installed || \
    fail "inbound rule pair did not auto-recover after 32636 rate-limit cooldown expired"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19K" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-11a"

kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# (b) Same-priority (pref 32765) oif-less ICMPv6 rules pre-placed BEFORE startup
R ip -6 neigh flush dev rdx1
D ip -6 addr flush dev down0 scope global
D ip -6 addr add fe80::2201/64 dev down0 nodad 2>/dev/null || true
D ip -6 addr add fd42::2201/64 dev down0 nodad
R ip -6 neigh replace fe80::2201 lladdr "$DOWN0_MAC" dev rdx1 nud stale
R ip -6 route replace default via fe80::bad dev rdx1 table 402
R ip -6 rule add pref 32765 fwmark 0x524458 ipproto ipv6-icmp lookup 402 protocol static
R ip -6 rule add pref 32765 to fd42::/64 ipproto ipv6-icmp lookup 402 protocol static
LOG19L="$WORK/relay19l.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19L" 2>&1 &
p=$!
relay19l_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19L" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19l_active 1 || fail "relay19l did not become active"
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-11b"
wait_for 3 rdx1_oif_rule_installed || fail "rdx1 32765 oif rule not installed behind oif-less 32765 rules"
assert_output_has "via fe80::bad dev rdx1 table 402" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1 ipproto ipv6-icmp
sleep 0.3
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
assert_output_lacks "fd42::2201" R ip -6 route show table main

# Remove ONLY the first oif-less 32765 rule: second oif-less 32765 rule still routes
# ICMPv6 via fe80::bad, so probe MUST stay suppressed
R ip -6 rule del pref 32765 fwmark 0x524458 ipproto ipv6-icmp lookup 402 protocol static
assert_output_has "via fe80::bad dev rdx1 table 402" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1 ipproto ipv6-icmp
sleep 0.3
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
assert_output_lacks "fd42::2201" R ip -6 route show table main

# Remove the remaining oif-less 32765 rule WITHOUT touching table 402's gateway route:
# ICMPv6 lookup now hits relaydx's 32765 oif rule (table 16900 on-link), and deferred
# IID pre-warm MUST immediately retry and learn fd42::2201/128
R ip -6 rule del pref 32765 to fd42::/64 ipproto ipv6-icmp lookup 402 protocol static
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::2201 mark 0x524458 oif rdx1 ipproto ipv6-icmp
wait_for 3 rdx1_learned_fd42_2201 || \
    fail "deferred IID pre-warm did not retry after removing same-priority oif-less 32765 rule"
assert_output_lacks "fe80::bad" R ip -6 neigh show dev rdx1
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19L" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-11b"

kill -TERM "$p"
wait "$p"
p=""
R ip -6 route flush table 402
D ip -6 addr del fe80::2201/64 dev down0 2>/dev/null || true
D ip -6 addr flush dev down0 scope global
R ip -6 route del fd42::/64 dev rdx0 proto ra metric 600 2>/dev/null || true
R ip -6 route del fd42::99/128 dev alt0 2>/dev/null || true
R ip link del alt0
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 neigh flush dev rdx1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10f-12) Initial EEXIST on inbound rule installation (a narrow `proto 169`
#         rule at pref 32637 or pref 32636, whether encountered when an
#         upstream prefix is added at runtime or during initial startup sync)
#         MUST record the prefix as pending while leaving the external rule
#         untouched: once the conflicting rule is deleted (`RTM_DELRULE`),
#         relaydx MUST automatically re-verify and install the 32636/32637 rule
#         pair WITHOUT any upstream address lifetime refresh or daemon reload.
R ip link add alt0 type dummy
R ip link set alt0 up
R ip -6 route replace fd42::99/128 dev alt0
R ip -6 neigh flush dev rdx1
LOG19M="$WORK/relay19m.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19M" 2>&1 &
p=$!
relay19m_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19M" 2>/dev/null || true)" -ge "$1" ]
}
rdx1_lacks_fd42() {
    ! rdx1_has_fd42
}
wait_for 5 relay19m_active 1 || fail "relay19m did not become active"

# (a) Source-scoped `proto 169` rule at pref 32637 placed BEFORE adding upstream fd42::10/64
R ip -6 rule add pref 32637 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup 16900 protocol 169
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute nodad
R ip -6 route replace fd42::/64 dev rdx0 proto ra metric 600
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-12a"
sleep 0.3
assert_output_has "32637:.*from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup 16900 proto 169" R ip -6 rule show
assert_output_lacks "32636:.*fd42::/64" R ip -6 rule show
assert_output_lacks "32637:.*from all to fd42::/64" R ip -6 rule show
assert_output_has "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# Delete conflicting 32637 rule with NO upstream address lifetime refresh
R ip -6 rule del pref 32637 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup 16900 protocol 169
wait_for 3 fd42_pair_installed || \
    fail "10f-12a: inbound rule pair did not install after deleting initial 32637 EEXIST conflict"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# (b) Source-scoped `proto 169` rule at pref 32636 placed BEFORE adding upstream fd42::10/64
R ip -6 addr del fd42::10/64 dev rdx0
wait_for 3 rdx1_lacks_fd42 || fail "rdx1 did not withdraw fd42::10/64 after 10f-12a"
assert_output_lacks "32636:.*fd42::/64" R ip -6 rule show
assert_output_lacks "32637:.*fd42::/64" R ip -6 rule show

R ip -6 rule add pref 32636 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-12b"
sleep 0.3
assert_output_has "32636:.*from 2001:db8:feed::/64 to fd42::/64" R ip -6 rule show
assert_output_lacks "32637:.*fd42::/64" R ip -6 rule show
assert_output_has "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0

R ip -6 rule del pref 32636 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup main suppress_prefixlength 64 protocol 169
wait_for 3 fd42_pair_installed || \
    fail "10f-12b: inbound rule pair did not install after deleting initial 32636 EEXIST conflict"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19M" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-12a/b"

kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "proto 169" R ip -6 rule show

# (c) Both source-scoped `proto 169` rule at pref 32637 and upstream fd42::10/64
#     present BEFORE relaydx starts (`sync_all_master_prefix_rules` EEXIST)
R ip -6 rule add pref 32637 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup 16900 protocol 169
LOG19N="$WORK/relay19n.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19N" 2>&1 &
p=$!
relay19n_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19N" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19n_active 1 || fail "relay19n did not become active"
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-12c"
sleep 0.3
assert_output_has "32637:.*from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup 16900 proto 169" R ip -6 rule show
assert_output_lacks "32636:.*fd42::/64" R ip -6 rule show
assert_output_lacks "32637:.*from all to fd42::/64" R ip -6 rule show
assert_output_has "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0

R ip -6 rule del pref 32637 from 2001:db8:feed::/64 to fd42::/64 iif rdx0 lookup 16900 protocol 169
wait_for 3 fd42_pair_installed || \
    fail "10f-12c: inbound rule pair did not install after deleting startup 32637 EEXIST conflict"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

# (d) Conflicting `proto 169` rules carrying BOTH `iif rdx0` and `oif rdx1`
#     (at pref 32637 and pref 32636): RTM_DELRULE carries FRA_OIFNAME as well
#     as FRA_IIFNAME, and MUST NOT be skipped by `!has_oif`
R ip -6 addr del fd42::10/64 dev rdx0
wait_for 3 rdx1_lacks_fd42 || fail "rdx1 did not withdraw fd42::10/64 after 10f-12c"
assert_output_lacks "32636:.*fd42::/64" R ip -6 rule show
assert_output_lacks "32637:.*fd42::/64" R ip -6 rule show

R ip -6 rule add pref 32637 to fd42::/64 iif rdx0 oif rdx1 lookup 16900 protocol 169
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-12d (32637)"
sleep 0.3
assert_output_has "32637:.*to fd42::/64 iif rdx0 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
assert_output_lacks "32636:.*fd42::/64" R ip -6 rule show
assert_output_has "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0

R ip -6 rule del pref 32637 to fd42::/64 iif rdx0 oif rdx1 lookup 16900 protocol 169
wait_for 3 fd42_pair_installed || \
    fail "10f-12d: inbound rule pair did not install after deleting iif+oif 32637 conflict"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0

R ip -6 addr del fd42::10/64 dev rdx0
wait_for 3 rdx1_lacks_fd42 || fail "rdx1 did not withdraw fd42::10/64 in 10f-12d"
R ip -6 rule add pref 32636 to fd42::/64 iif rdx0 oif rdx1 lookup main suppress_prefixlength 64 protocol 169
R ip -6 addr add fd42::10/64 dev rdx0 noprefixroute nodad
wait_for 3 rdx1_has_fd42 || fail "rdx1 did not mirror fd42::10/64 in 10f-12d (32636)"
sleep 0.3
assert_output_has "32636:.*to fd42::/64 iif rdx0 oif rdx1 lookup main suppress_prefixlength 64 proto 169" R ip -6 rule show
assert_output_lacks "32637:.*fd42::/64" R ip -6 rule show
assert_output_has "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0

R ip -6 rule del pref 32636 to fd42::/64 iif rdx0 oif rdx1 lookup main suppress_prefixlength 64 protocol 169
wait_for 3 fd42_pair_installed || \
    fail "10f-12d: inbound rule pair did not install after deleting iif+oif 32636 conflict"
assert_output_has "dev rdx1 table 16900" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_lacks "dev rdx0" R ip -6 route get fd42::55 from fd42::1 iif rdx0
assert_output_has "dev alt0" R ip -6 route get fd42::99 from fd42::1 iif rdx0
[ "$(grep -c "Relay active on 2 interfaces" "$LOG19N" || true)" -eq 1 ] || \
    fail "unexpected daemon reload during 10f-12c/d"

kill -TERM "$p"
wait "$p"
p=""
# Also verify a pref 32765 conflict carrying `iif rdx0` + `to fd42::/64` + `oif rdx1`
# is not short-circuited before slave_oif_rules recovery
R ip -6 rule add pref 32765 to fd42::/64 iif rdx0 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
LOG19O="$WORK/relay19o.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG19O" 2>&1 &
p=$!
relay19o_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG19O" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay19o_active 1 || fail "relay19o did not become active"
assert_output_lacks "32765:.*from all fwmark 0x524458 oif rdx1 lookup 16900 proto 169" R ip -6 rule show
R ip -6 rule del pref 32765 to fd42::/64 iif rdx0 fwmark 0x524458 oif rdx1 lookup 16900 protocol 169
wait_for 3 rdx1_oif_rule_installed || \
    fail "10f-12d: slave 32765 oif rule did not install after deleting iif+dst+oif 32765 conflict"

kill -TERM "$p"
wait "$p"
p=""
R ip -6 route del fd42::/64 dev rdx0 proto ra metric 600 2>/dev/null || true
R ip -6 route del fd42::99/128 dev alt0 2>/dev/null || true
R ip link del alt0
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 neigh flush dev rdx1
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

# 10g) SIGKILL followed by swapping -u and -d (-u rdx0 -d rdx1 -> -u rdx1 -d rdx0)
#      MUST purge the old proto 169 mirrored address on rdx1 instead of treating
#      it as a real upstream address and mirroring it back onto rdx0
R ip -6 addr flush dev rdx0 scope global
R ip -6 addr flush dev rdx1 scope global
R ip -6 addr add 2001:db8:a600::10/64 dev rdx0 noprefixroute nodad
LOG20A="$WORK/relay20a.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx0 -d rdx1 --no-sysctl \
    >"$LOG20A" 2>&1 &
p=$!
relay20a_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG20A" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay20a_active 1
rdx1_has_a600() {
    output_has "2001:db8:a600::10/64" R ip -6 addr show dev rdx1 scope global
}
wait_for 3 rdx1_has_a600
kill -KILL "$p"
wait "$p" 2>/dev/null || true
p=""

R ip -6 addr flush dev rdx0 scope global
R ip -6 addr add 2001:db8:a601::10/64 dev rdx1 noprefixroute nodad
LOG20B="$WORK/relay20b.log"
nsenter --net=/run/netns/nsrelay "$BIN" -vv -6 -u rdx1 -d rdx0 --no-sysctl \
    >"$LOG20B" 2>&1 &
p=$!
relay20b_active() {
    [ "$(grep -c "Relay active on 2 interfaces" "$LOG20B" 2>/dev/null || true)" -ge "$1" ]
}
wait_for 5 relay20b_active 1
rdx0_has_a601() {
    output_has "2001:db8:a601::10/64" R ip -6 addr show dev rdx0 scope global
}
wait_for 3 rdx0_has_a601
sleep 0.6
assert_output_lacks "2001:db8:a600:" R ip -6 addr show dev rdx1 scope global
assert_output_lacks "2001:db8:a600:" R ip -6 addr show dev rdx0 scope global
assert_output_lacks "2001:db8:a600:" R ip -6 rule show
assert_output_lacks "2001:db8:a600:" R ip -6 route show table 16900
assert_output_has "to 2001:db8:a601::/64 iif rdx1 lookup 16900 proto 169" R ip -6 rule show
[ "$(grep -c "Relay active on 2 interfaces" "$LOG20B" || true)" -eq 1 ] || \
    fail "unexpected reload after swapping upstream and downstream"

kill -TERM "$p"
wait "$p"
p=""
assert_output_lacks "proto 169" R ip -6 rule show
assert_output_lacks "proto 169" R ip -6 route show table 16900

echo "[PASS] 10. Cold-reboot 3-layer NDP self-healing (IID pre-warm, 0-drop iif 16900, STALE keepalive & external isolation) verified"
echo "ALL_HOTSPOT_SWITCH_E2E_PASSED"
