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
conflict detection, and `--arp-subnet4`)
end-to-end paths.
They use `RELAYDX_BIN` when set; otherwise they default to the Debian VM path
used by the project integration environment. The DHCPv6 helper programs used
by the VM suite are kept in the integration harness because they are test
clients rather than daemon sources.

`update-e2e.sh` is a non-privileged CTest. It builds a fake GitHub Release
layout, runs `scripts/update.sh` into a DESTDIR, verifies SHA256 and version
metadata, then checks that the same version is skipped.
