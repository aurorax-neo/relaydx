#!/bin/sh
set -eu

RELAYDX_BIN=${RELAYDX_BIN:-./relaydx}
TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/relaydx-log-test.XXXXXX")
trap 'rm -rf "$TEMP_DIR"' EXIT INT TERM

# 1. --help documents --log-level
"$RELAYDX_BIN" --help > "$TEMP_DIR/help.out"
grep -q -- '--log-level' "$TEMP_DIR/help.out"

expect_cli_invalid()
{
    out="$TEMP_DIR/invalid.err"
    set +e
    "$RELAYDX_BIN" --server6 -d rdx_noiface0 --no-watch --no-sysctl "$@" >"$out" 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 1 ]; then
        echo "expected exit status 1 for args: $*, got $rc" >&2
        cat "$out" >&2
        exit 1
    fi
    grep -q 'invalid --log-level' "$out" || {
        echo "missing 'invalid --log-level' diagnostic for args: $*" >&2
        cat "$out" >&2
        exit 1
    }
}

expect_cli_valid()
{
    out="$TEMP_DIR/valid.err"
    set +e
    "$RELAYDX_BIN" --server6 -d rdx_noiface0 --no-watch --no-sysctl "$@" >"$out" 2>&1
    rc=$?
    set -e
    if [ "$rc" -ne 2 ] && [ "$rc" -ne 4 ]; then
        echo "expected exit status 2 (non-root) or 4 (missing iface as root) for args: $*, got $rc" >&2
        cat "$out" >&2
        exit 1
    fi
    if grep -Eq 'invalid --log-level|unrecognized option|Usage:' "$out"; then
        echo "unexpected CLI parse failure for args: $*" >&2
        cat "$out" >&2
        exit 1
    fi
}

# 2. Reject malformed --log-level specifications with exit status 1
expect_cli_invalid --log-level ""
expect_cli_invalid --log-level "verbose"
expect_cli_invalid --log-level "info,"
expect_cli_invalid --log-level ",info"
expect_cli_invalid --log-level "info,,ndp6=debug"
expect_cli_invalid --log-level "unknownsub=debug"
expect_cli_invalid --log-level "ndp6="
expect_cli_invalid --log-level "=debug"
expect_cli_invalid --log-level "ndp6=bogus"
expect_cli_invalid --log-level "ndp6=debug=trace"

# 3. Accept valid global, per-subsystem, group aliases, and -v combinations
expect_cli_valid --log-level error
expect_cli_valid --log-level warn
expect_cli_valid --log-level warning
expect_cli_valid --log-level info
expect_cli_valid --log-level debug
expect_cli_valid --log-level trace
expect_cli_valid --log-level "info,ndp6=debug"
expect_cli_valid --log-level "warn,ipv4=debug,ipv6=info,ndp6=trace"
expect_cli_valid --log-level "all=warn,core=info,link=debug,arp4=debug,dhcp4=trace,route4=debug,ra6=info,dhcp6=debug,ia6=info,ndp6=trace"
expect_cli_valid -v --log-level "ndp6=trace"
expect_cli_valid --log-level "ndp6=trace" -v
expect_cli_valid -vv --log-level "warn,ra6=debug"
expect_cli_valid --log-level trace -v
expect_cli_valid --log-level debug -v
expect_cli_valid -v --log-level warn -v

# 4. When running as root, verify STDERR timestamped format vs JOURNAL_STREAM <prio> format
if [ "$(id -u)" -eq 0 ]; then
    plain_log="$TEMP_DIR/plain.log"
    set +e
    JOURNAL_STREAM="99999999:99999999" \
        "$RELAYDX_BIN" --server6 -d rdx_noiface0 --no-watch --no-sysctl >"$plain_log" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 4 ]
    grep -Eq '^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3} \[ERROR\]\[core\] Unable to open interface rdx_noiface0:' "$plain_log"

    journal_log="$TEMP_DIR/journal.log"
    : > "$journal_log"
    dev_ino=$(stat -c '%d:%i' "$journal_log")
    set +e
    JOURNAL_STREAM="$dev_ino" \
        "$RELAYDX_BIN" --server6 -d rdx_noiface0 --no-watch --no-sysctl >"$journal_log" 2>&1
    rc=$?
    set -e
    [ "$rc" -eq 4 ]
    grep -Eq '^<3>\[ERROR\]\[core\] Unable to open interface rdx_noiface0:' "$journal_log"
fi

echo "relaydx log test passed"
