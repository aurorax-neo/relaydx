#!/usr/bin/env python3
"""Minimal RFC 8415 DHCPv6 IA_NA / IA_PD test client for namespace E2E suites."""
import ipaddress
import os
import socket
import struct
import sys
import time

DHCPV6_CLIENT_PORT = 546
DHCPV6_SERVER_PORT = 547

MSG_SOLICIT = 1
MSG_ADVERTISE = 2
MSG_REQUEST = 3
MSG_REPLY = 7
MSG_RELEASE = 8
MSG_INFORMATION_REQUEST = 11

OPT_CLIENTID = 1
OPT_SERVERID = 2
OPT_IA_NA = 3
OPT_IA_ADDR = 5
OPT_ELAPSED_TIME = 8
OPT_STATUS = 13
OPT_IA_PD = 25
OPT_IA_PREFIX = 26

IAID = 1


def pack_opt(code: int, payload: bytes) -> bytes:
    return struct.pack("!HH", code, len(payload)) + payload


def iter_opts(buf: bytes):
    off = 0
    end = len(buf)
    while off < end:
        if off + 4 > end:
            raise ValueError("truncated DHCPv6 option header")
        code, length = struct.unpack("!HH", buf[off : off + 4])
        off += 4
        if off + length > end:
            raise ValueError(f"truncated DHCPv6 option {code}")
        yield code, buf[off : off + length]
        off += length


def read_duid_ll(iface: str) -> bytes:
    mac_path = f"/sys/class/net/{iface}/address"
    with open(mac_path, "r", encoding="ascii") as fp:
        octets = [int(part, 16) for part in fp.read().strip().split(":")]
    if len(octets) != 6:
        raise ValueError(f"unexpected MAC format on {iface}")
    return struct.pack("!HH6s", 3, 1, bytes(octets))


def assert_status_ok(opts_buf: bytes, context: str) -> None:
    for code, data in iter_opts(opts_buf):
        if code == OPT_STATUS:
            if len(data) < 2:
                raise RuntimeError(f"{context}: malformed OPT_STATUS")
            status = struct.unpack("!H", data[:2])[0]
            if status != 0:
                msg = data[2:].decode("utf-8", errors="replace")
                raise RuntimeError(f"{context}: status={status} {msg}".strip())


def parse_ia_lease(mode: str, ia_payload: bytes, context: str):
    if len(ia_payload) < 12:
        raise RuntimeError(f"{context}: short IA header")
    iaid, _t1, _t2 = struct.unpack("!III", ia_payload[:12])
    if iaid != IAID:
        return None
    sub_opts = ia_payload[12:]
    assert_status_ok(sub_opts, context)
    for scode, sdata in iter_opts(sub_opts):
        if mode == "na" and scode == OPT_IA_ADDR:
            if len(sdata) < 24:
                raise RuntimeError(f"{context}: short IA_ADDR")
            raw_addr, preferred, valid = struct.unpack("!16sII", sdata[:24])
            assert_status_ok(sdata[24:], f"{context} IA_ADDR")
            if valid > 0:
                return str(ipaddress.IPv6Address(raw_addr)), preferred, valid
        elif mode == "pd" and scode == OPT_IA_PREFIX:
            if len(sdata) < 25:
                raise RuntimeError(f"{context}: short IA_PREFIX")
            preferred, valid, plen, raw_prefix = struct.unpack("!IIB16s", sdata[:25])
            assert_status_ok(sdata[25:], f"{context} IA_PREFIX")
            if valid > 0:
                prefix = f"{ipaddress.IPv6Address(raw_prefix)}/{plen}"
                return prefix, preferred, valid
    return None


def exchange(
    sock: socket.socket,
    ifindex: int,
    msg_type: int,
    options: list[bytes],
    expected_reply: int,
) -> bytes:
    txid = os.urandom(3)
    packet = bytes([msg_type]) + txid + b"".join(options)
    dest = ("ff02::1:2", DHCPV6_SERVER_PORT, 0, ifindex)
    for _ in range(6):
        sock.sendto(packet, dest)
        deadline = time.monotonic() + 0.6
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            sock.settimeout(remaining)
            try:
                reply, _peer = sock.recvfrom(4096)
            except TimeoutError:
                break
            if len(reply) >= 4 and reply[0] == expected_reply and reply[1:4] == txid:
                return reply[4:]
    raise RuntimeError(
        f"timed out waiting for DHCPv6 message {expected_reply} after sending {msg_type}"
    )


def extract_ids(opts_buf: bytes):
    client_id = None
    server_id = None
    for code, data in iter_opts(opts_buf):
        if code == OPT_CLIENTID:
            client_id = data
        elif code == OPT_SERVERID:
            server_id = data
    return client_id, server_id


def open_dhcp6_socket(iface: str, source: str):
    ifindex = socket.if_nametoindex(iface)
    src_addr = ipaddress.IPv6Address(source)
    scope_id = ifindex if src_addr.is_link_local else 0
    sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, iface.encode() + b"\0")
    sock.setsockopt(
        socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, struct.pack("@I", ifindex)
    )
    sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
    sock.bind((str(src_addr), DHCPV6_CLIENT_PORT, 0, scope_id))
    return sock, ifindex


def acquire_lease(mode: str, iface: str, source: str) -> None:
    ia_code = OPT_IA_NA if mode == "na" else OPT_IA_PD
    client_duid = read_duid_ll(iface)
    base_ia = struct.pack("!III", IAID, 0, 0)
    elapsed_zero = pack_opt(OPT_ELAPSED_TIME, struct.pack("!H", 0))
    client_opt = pack_opt(OPT_CLIENTID, client_duid)

    sock, ifindex = open_dhcp6_socket(iface, source)
    try:
        adv_opts = exchange(
            sock,
            ifindex,
            MSG_SOLICIT,
            [client_opt, elapsed_zero, pack_opt(ia_code, base_ia)],
            MSG_ADVERTISE,
        )
        assert_status_ok(adv_opts, "ADVERTISE")
        got_client, server_duid = extract_ids(adv_opts)
        if got_client != client_duid or not server_duid:
            raise RuntimeError("ADVERTISE missing matching CLIENTID/SERVERID")

        adv_ia_payload = None
        adv_lease = None
        for code, data in iter_opts(adv_opts):
            if code == ia_code:
                adv_lease = parse_ia_lease(mode, data, "ADVERTISE IA")
                if adv_lease is not None:
                    adv_ia_payload = data
                    break
        if adv_ia_payload is None:
            raise RuntimeError(f"ADVERTISE carried no usable {mode} lease")

        rep_opts = exchange(
            sock,
            ifindex,
            MSG_REQUEST,
            [
                client_opt,
                pack_opt(OPT_SERVERID, server_duid),
                elapsed_zero,
                pack_opt(ia_code, adv_ia_payload),
            ],
            MSG_REPLY,
        )
        assert_status_ok(rep_opts, "REPLY")
        got_client, got_server = extract_ids(rep_opts)
        if got_client != client_duid or got_server != server_duid:
            raise RuntimeError("REPLY mismatched CLIENTID/SERVERID")

        final_lease = None
        for code, data in iter_opts(rep_opts):
            if code == ia_code:
                final_lease = parse_ia_lease(mode, data, "REPLY IA")
                if final_lease is not None:
                    break
        if final_lease is None:
            raise RuntimeError(f"REPLY carried no usable {mode} lease")

        value, preferred, valid = final_lease
        key = "address" if mode == "na" else "prefix"
        print(f"mode={mode} {key}={value} preferred={preferred} valid={valid}")
    finally:
        sock.close()


def release_lease(mode: str, iface: str, source: str) -> None:
    ia_code = OPT_IA_NA if mode == "na" else OPT_IA_PD
    client_duid = read_duid_ll(iface)
    base_ia = struct.pack("!III", IAID, 0, 0)
    elapsed_zero = pack_opt(OPT_ELAPSED_TIME, struct.pack("!H", 0))
    client_opt = pack_opt(OPT_CLIENTID, client_duid)

    sock, ifindex = open_dhcp6_socket(iface, source)
    try:
        info_opts = exchange(
            sock,
            ifindex,
            MSG_INFORMATION_REQUEST,
            [client_opt, elapsed_zero],
            MSG_REPLY,
        )
        assert_status_ok(info_opts, "INFORMATION-REQUEST REPLY")
        got_client, server_duid = extract_ids(info_opts)
        if got_client != client_duid or not server_duid:
            raise RuntimeError("INFORMATION-REQUEST REPLY missing SERVERID")

        rel_opts = exchange(
            sock,
            ifindex,
            MSG_RELEASE,
            [
                client_opt,
                pack_opt(OPT_SERVERID, server_duid),
                elapsed_zero,
                pack_opt(ia_code, base_ia),
            ],
            MSG_REPLY,
        )
        assert_status_ok(rel_opts, "RELEASE REPLY")
        got_client, got_server = extract_ids(rel_opts)
        if got_client != client_duid or got_server != server_duid:
            raise RuntimeError("RELEASE REPLY mismatched CLIENTID/SERVERID")

        for code, data in iter_opts(rel_opts):
            if code == ia_code and len(data) >= 12:
                assert_status_ok(data[12:], "RELEASE IA")
        print(f"released={mode}")
    finally:
        sock.close()


def main() -> None:
    if len(sys.argv) != 5 or sys.argv[1] not in ("acquire", "release") or sys.argv[2] not in ("na", "pd"):
        raise SystemExit(
            f"usage: {sys.argv[0]} <acquire|release> <na|pd> IFACE SOURCE"
        )
    action, mode, iface, source = sys.argv[1:]
    if action == "acquire":
        acquire_lease(mode, iface, source)
    else:
        release_lease(mode, iface, source)


if __name__ == "__main__":
    main()
