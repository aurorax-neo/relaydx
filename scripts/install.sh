#!/bin/sh
set -eu

package_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=${DESTDIR:-}

if [ -z "$root" ] && [ "$(id -u)" -ne 0 ]; then
    echo "Run this installer as root (for example: sudo ./install.sh)." >&2
    exit 1
fi

install -d "$root/usr/sbin" "$root/usr/share/relaydx" \
    "$root/etc/systemd/system" "$root/etc/default"
install -m 0755 "$package_dir/relaydx" "$root/usr/sbin/relaydx"
install -m 0755 "$package_dir/update.sh" "$root/usr/sbin/relaydx-update"
install -m 0644 "$package_dir/version.txt" "$root/usr/share/relaydx/version.txt"
install -m 0644 "$package_dir/relaydx.service" \
    "$root/etc/systemd/system/relaydx.service"

if [ ! -e "$root/etc/default/relaydx" ]; then
    install -m 0644 "$package_dir/relaydx.default" "$root/etc/default/relaydx"
    echo "Installed default configuration: /etc/default/relaydx"
else
    echo "Preserved existing configuration: /etc/default/relaydx"
    if grep -E '^[[:space:]]*RELAYDX_OPTIONS=' "$root/etc/default/relaydx" |
            grep -Eq -- '(^|[[:space:]"'\''=])(-M|-i|-I|--master6|--interface|--managed-interface|--broadcast4|--no-dhcp4-parse|--timeout4|--rewrite-dns6|--always-default6|--deprecate-ula6|--ra-managed6|--ra-not-onlink6|--ra-preference6|--state6|--lease6|--static-ndp6|--learn-routes6|--rs6|--no-interface-watch|--no-forwarding-setup)([[:space:]"'\''=]|$)'; then
        echo "WARNING: /etc/default/relaydx uses removed 0.1.x options." >&2
        echo "         Update RELAYDX_OPTIONS (see \"Migrating from 0.1.x\" in README.md)," >&2
        echo "         then run: systemctl restart relaydx" >&2
    fi
fi

if [ -z "$root" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
fi

echo "Installed relaydx to /usr/sbin/relaydx"
echo "Installed updater to /usr/sbin/relaydx-update"
echo "Edit /etc/default/relaydx, then run:"
echo "  sudo systemctl enable --now relaydx"
