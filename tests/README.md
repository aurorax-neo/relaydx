# Network Tests

These tests require Linux root privileges, `ip`, `python3`, and `ping -6`.
They create temporary network namespaces and veth pairs, so they are disabled by
default.

Enable them with:

```sh
cmake -S . -B build -DRELAYDX_NETWORK_TESTING=ON
sudo ctest --test-dir build --output-on-failure
```

The scripts cover RA relay, DHCPv6 IA_NA, DHCPv6 IA_PD, and hotspot/subnet
switching (`hotspot-switch-e2e.sh`: IPv6 link-local DAD readiness, netlink
debounce, RA prefix/RDNSS deprecation, NDP mirrored GUA cleanup, initial IPv6
neighbor `/128` route import, NetworkManager `noprefixroute` + multi-downstream
marked downstream probes with a competing default gateway, off-link `L=0`
default-route preservation, hybrid DHCPv6-PD route updates for a bound lease
without further client requests, `proto 169` address/route ownership & `SIGKILL`
reconciliation / monotonic `RTA_EXPIRES` expiry / IPv6 `peer` / downstream DAD
conflict detection, 3-layer cold-reboot NDP self-healing via `fe80::` IID
pre-warming + 0-drop per-prefix `iif` `table 16900` discovery + carved `> /plen`
delegated/on-link/unreachable subnet preservation + downstream `NUD_STALE`
keepalive + `--ndp-external6` `table 16901` isolation + `[detached]` `proto 169`
FIB rule purge, `--arp-subnet4` including single-IP addressless `-u` DHCPv4
subnet learning, directional DHCPv4 filtering, and steady-state zero broadcast
ARP/GARP verification)
end-to-end paths.
They use `RELAYDX_BIN` when set; otherwise they default to the Debian VM path
used by the project integration environment. The Python RA and DHCPv6 helper
clients (`ra-router.py`, `dhcp6-client.py`) live alongside the test scripts in
`tests/` and are invoked relative to each script directory.

`log-e2e.sh` and `update-e2e.sh` are non-privileged CTests. `log-e2e.sh`
validates `--log-level` CLI parsing (global levels, subsystem/group overrides,
`-v` combinations, and exit-status-1 error diagnostics) and `stderr` vs
`JOURNAL_STREAM` output formatting. `update-e2e.sh` builds a fake GitHub Release
layout, runs `scripts/update.sh` into a DESTDIR, verifies SHA256 and version
metadata, checks that the same version is skipped, and exercises
`scripts/release-gate.sh`.
