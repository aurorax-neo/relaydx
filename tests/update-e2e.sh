#!/bin/sh
set -eu

RELAYDX_BIN=${RELAYDX_BIN:-./relaydx}
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
VERSION=$(tr -d '[:space:]' < "$ROOT_DIR/version.txt")
TEMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/relaydx-update-test.XXXXXX")
trap 'rm -rf "$TEMP_DIR"' EXIT INT TERM

case "$(uname -m)" in
    x86_64|amd64) TARGET=x86_64-unknown-linux-musl ;;
    aarch64|arm64) TARGET=aarch64-unknown-linux-musl ;;
    *) exit 77 ;;
esac

PACKAGE="relaydx-v${VERSION}-${TARGET}"
SERVER="$TEMP_DIR/server"
INSTALL_ROOT="$TEMP_DIR/root"
PACKAGE_DIR="$TEMP_DIR/$PACKAGE"
mkdir -p "$SERVER" "$INSTALL_ROOT/usr/share/relaydx" "$PACKAGE_DIR"
printf '0.0.0\n' > "$INSTALL_ROOT/usr/share/relaydx/version.txt"

install -m 0755 "$RELAYDX_BIN" "$PACKAGE_DIR/relaydx"
install -m 0755 "$ROOT_DIR/scripts/install.sh" "$PACKAGE_DIR/install.sh"
install -m 0755 "$ROOT_DIR/scripts/uninstall.sh" "$PACKAGE_DIR/uninstall.sh"
install -m 0755 "$ROOT_DIR/scripts/update.sh" "$PACKAGE_DIR/update.sh"
install -m 0644 "$ROOT_DIR/contrib/relaydx.service" "$PACKAGE_DIR/relaydx.service"
install -m 0644 "$ROOT_DIR/contrib/relaydx.default" "$PACKAGE_DIR/relaydx.default"
install -m 0644 "$ROOT_DIR/version.txt" "$PACKAGE_DIR/version.txt"
tar -C "$TEMP_DIR" -czf "$SERVER/$PACKAGE.tar.gz" "$PACKAGE"
(
    cd "$SERVER"
    sha256sum "$PACKAGE.tar.gz" > "$PACKAGE.tar.gz.sha256"
)

"$ROOT_DIR/scripts/update.sh" --help | grep -q -- '--mirror'
DESTDIR="$INSTALL_ROOT" RELAYDX_BASE_URL="file://$SERVER" \
    "$ROOT_DIR/scripts/update.sh" --mirror https://ghfast.top "v$VERSION"
test -x "$INSTALL_ROOT/usr/sbin/relaydx"
test -x "$INSTALL_ROOT/usr/sbin/relaydx-update"
test "$(tr -d '[:space:]' < "$INSTALL_ROOT/usr/share/relaydx/version.txt")" = \
    "$VERSION"

output=$(DESTDIR="$INSTALL_ROOT" "$INSTALL_ROOT/usr/sbin/relaydx-update" \
    "v$VERSION")
printf '%s\n' "$output" | grep -q 'already installed; skipping update'

DESTDIR="$INSTALL_ROOT" "$PACKAGE_DIR/uninstall.sh" --purge
test ! -e "$INSTALL_ROOT/usr/sbin/relaydx"
test ! -e "$INSTALL_ROOT/usr/sbin/relaydx-update"
test ! -e "$INSTALL_ROOT/usr/share/relaydx/version.txt"

# --- Release workflow gate & multi-arch GHCR manifest checks ---
GATE_SCRIPT="$ROOT_DIR/scripts/release-gate.sh"
test -x "$GATE_SCRIPT"

TAG="v$VERSION"
AMD64_PKG="relaydx-${TAG}-x86_64-unknown-linux-musl"
ARM64_PKG="relaydx-${TAG}-aarch64-unknown-linux-musl"
FAKE_BIN="$TEMP_DIR/fake-bin"
FAKE_RELEASE="$TEMP_DIR/fake-release"
NOTES_FILE="$TEMP_DIR/RELEASE_BODY.md"
mkdir -p "$FAKE_BIN" "$FAKE_RELEASE"
printf '### Changelog for %s\n- Verified release gate\n' "$TAG" > "$NOTES_FILE"

build_fake_pkg()
{
    pkg_name=$1
    pkg_stage="$TEMP_DIR/stage/$pkg_name"
    mkdir -p "$pkg_stage"
    # Minimal static exit(0) programs keep both fixtures independent of the host toolchain.
    python3 - "$pkg_stage/relaydx" "$pkg_name" <<'PY'
import struct
import sys
from pathlib import Path

if sys.argv[2].endswith("-x86_64-unknown-linux-musl"):
    machine, code = 62, bytes.fromhex("b83c00000031ff0f05")
else:
    machine, code = 183, bytes.fromhex("000080d2a80b80d2010000d4")
base = 0x400000
entry = 64 + 56
size = entry + len(code)
header = struct.pack("<16sHHIQQQIHHHHHH", b"\x7fELF\x02\x01\x01", 2, machine,
                     1, base + entry, 64, 0, 0, 64, 56, 1, 0, 0, 0)
segment = struct.pack("<IIQQQQQQ", 1, 5, 0, base, base, size, size, 4096)
Path(sys.argv[1]).write_bytes(header + segment + code)
PY
    chmod 0755 "$pkg_stage/relaydx"
    install -m 0755 "$ROOT_DIR/scripts/install.sh" "$pkg_stage/install.sh"
    install -m 0755 "$ROOT_DIR/scripts/uninstall.sh" "$pkg_stage/uninstall.sh"
    install -m 0755 "$ROOT_DIR/scripts/update.sh" "$pkg_stage/update.sh"
    install -m 0644 "$ROOT_DIR/contrib/relaydx.service" "$pkg_stage/relaydx.service"
    install -m 0644 "$ROOT_DIR/contrib/relaydx.default" "$pkg_stage/relaydx.default"
    install -m 0644 "$ROOT_DIR/version.txt" "$pkg_stage/version.txt"
    pack_fixture "$pkg_name"
}

pack_fixture()
{
    pkg_name=$1
    tar -C "$TEMP_DIR/stage" -czf "$FAKE_RELEASE/$pkg_name.tar.gz" "$pkg_name"
    (
        cd "$FAKE_RELEASE"
        sha256sum "$pkg_name.tar.gz" > "$pkg_name.tar.gz.sha256"
    )
}

cat > "$FAKE_BIN/gh" << 'EOF'
#!/bin/sh
set -eu
[ "${1:-}" = "release" ] || exit 2
sub=${2:-}
shift 2
case "$sub" in
    view)
        [ -d "$FAKE_RELEASE_DIR" ] || exit 1
        for f in "$FAKE_RELEASE_DIR"/*; do
            [ -e "$f" ] || continue
            basename "$f"
        done
        ;;
    download)
        tag=$1
        shift
        dest="."
        patterns=""
        while [ $# -gt 0 ]; do
            case "$1" in
                --dir|-D)
                    dest=$2
                    shift 2
                    ;;
                --pattern|-p)
                    patterns="$patterns
$2"
                    shift 2
                    ;;
                *)
                    shift
                    ;;
            esac
        done
        printf '%s\n' "$patterns" | while IFS= read -r pat; do
            [ -n "$pat" ] || continue
            [ -f "$FAKE_RELEASE_DIR/$pat" ] || exit 1
            cp "$FAKE_RELEASE_DIR/$pat" "$dest/$pat"
        done
        ;;
    edit)
        printf 'edited:%s\n' "$*" >> "$FAKE_GH_LOG"
        ;;
    upload)
        tag=$1
        shift
        for arg in "$@"; do
            case "$arg" in
                --*) ;;
                *) cp "$arg" "$FAKE_RELEASE_DIR/$(basename "$arg")" ;;
            esac
        done
        printf 'uploaded:%s\n' "$tag" >> "$FAKE_GH_LOG"
        ;;
    *)
        exit 2
        ;;
esac
EOF
chmod +x "$FAKE_BIN/gh"

AMD64_DIGEST="sha256:1111111111111111111111111111111111111111111111111111111111111111"
ARM64_DIGEST="sha256:2222222222222222222222222222222222222222222222222222222222222222"

cat > "$FAKE_BIN/docker" << EOF
#!/bin/sh
set -eu
case "\${1:-}" in
    login|logout)
        cat >/dev/null 2>&1 || true
        exit 0
        ;;
    manifest)
        [ "\${2:-}" = "inspect" ] || exit 2
        ref=\${3:-}
        case "\${FAKE_DOCKER_MODE:-complete}" in
            missing)
                echo "manifest unknown" >&2
                exit 1
                ;;
            amd64_only)
                case "\$ref" in
                    *:v*|*:[0-9]*)
                        cat << 'JSON'
{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$AMD64_DIGEST","platform":{"architecture":"amd64","os":"linux"}}]}
JSON
                        ;;
                    *@"$AMD64_DIGEST")
                        printf '{"schemaVersion":2,"config":{"digest":"sha256:aaaa"},"layers":[{"digest":"sha256:bbbb"}]}\n'
                        ;;
                    *)
                        exit 1
                        ;;
                esac
                ;;
            missing_semver_tag)
                case "\$ref" in
                    *:"$TAG")
                        cat << JSON
{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$AMD64_DIGEST","platform":{"architecture":"amd64","os":"linux"}},{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$ARM64_DIGEST","platform":{"architecture":"arm64","os":"linux"}}]}
JSON
                        ;;
                    *)
                        exit 1
                        ;;
                esac
                ;;
            dangling_child)
                case "\$ref" in
                    *:"$TAG"|*:"$VERSION")
                        cat << JSON
{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$AMD64_DIGEST","platform":{"architecture":"amd64","os":"linux"}},{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$ARM64_DIGEST","platform":{"architecture":"arm64","os":"linux"}}]}
JSON
                        ;;
                    *@"$AMD64_DIGEST")
                        printf '{"schemaVersion":2,"config":{"digest":"sha256:aaaa"},"layers":[{"digest":"sha256:bbbb"}]}\n'
                        ;;
                    *)
                        exit 1
                        ;;
                esac
                ;;
            complete)
                case "\$ref" in
                    ghcr.io/aurorax-neo/relaydx:"$TAG"|ghcr.io/aurorax-neo/relaydx:"$VERSION")
                        cat << JSON
{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$AMD64_DIGEST","platform":{"architecture":"amd64","os":"linux"}},{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"$ARM64_DIGEST","platform":{"architecture":"arm64","os":"linux"}}]}
JSON
                        ;;
                    ghcr.io/aurorax-neo/relaydx@"$AMD64_DIGEST"|ghcr.io/aurorax-neo/relaydx@"$ARM64_DIGEST")
                        printf '{"schemaVersion":2,"config":{"digest":"sha256:aaaa"},"layers":[{"digest":"sha256:bbbb"}]}\n'
                        ;;
                    *)
                        exit 1
                        ;;
                esac
                ;;
            *)
                exit 2
                ;;
        esac
        ;;
    *)
        exit 2
        ;;
esac
EOF
chmod +x "$FAKE_BIN/docker"

run_gate()
{
    docker_mode=$1
    force_flag=${2:-false}
    out_file="$TEMP_DIR/github_output.txt"
    gh_log="$TEMP_DIR/gh_calls.log"
    : > "$out_file"
    : > "$gh_log"
    PATH="$FAKE_BIN:$PATH" \
    FAKE_RELEASE_DIR="$FAKE_RELEASE" \
    FAKE_GH_LOG="$gh_log" \
    FAKE_DOCKER_MODE="$docker_mode" \
    GH_REPO="AuroraX-Neo/relaydx" \
    REPO_OWNER="AuroraX-Neo" \
    GITHUB_ACTOR="aurorax-neo" \
    GH_TOKEN="fake-token" \
    TAG="$TAG" \
    VERSION="$VERSION" \
    PRERELEASE="false" \
    FORCE_BUILD="$force_flag" \
    RELEASE_NOTES_FILE="$NOTES_FILE" \
    GITHUB_OUTPUT="$out_file" \
        "$GATE_SCRIPT" check
}

build_fake_pkg "$AMD64_PKG"
build_fake_pkg "$ARM64_PKG"
cp "$FAKE_RELEASE/$ARM64_PKG.tar.gz.sha256" "$TEMP_DIR/saved-arm64.sha256"

# G1: Missing .sha256 asset must NOT treat release as complete.
rm -f "$FAKE_RELEASE/$ARM64_PKG.tar.gz.sha256"
run_gate complete
grep -qx 'needs_build=true' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

# G2: Mismatched .sha256 digest must trigger rebuild.
printf '0000000000000000000000000000000000000000000000000000000000000000  %s.tar.gz\n' \
    "$ARM64_PKG" > "$FAKE_RELEASE/$ARM64_PKG.tar.gz.sha256"
run_gate complete
grep -qx 'needs_build=true' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

# G2b: Cross-arch .sha256 swap must trigger rebuild.
cp "$FAKE_RELEASE/$AMD64_PKG.tar.gz.sha256" "$FAKE_RELEASE/$ARM64_PKG.tar.gz.sha256"
run_gate complete
grep -qx 'needs_build=true' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

# Restore valid .sha256 for arm64.
cp "$TEMP_DIR/saved-arm64.sha256" "$FAKE_RELEASE/$ARM64_PKG.tar.gz.sha256"

# Valid checksums must not hide incorrect contents, even on the Docker-only path.
for defect in wrong-machine relaydx.service relaydx.default; do
    if [ "$defect" = wrong-machine ]; then
        cp "$TEMP_DIR/stage/$AMD64_PKG/relaydx" "$TEMP_DIR/stage/$ARM64_PKG/relaydx"
    else
        rm "$TEMP_DIR/stage/$ARM64_PKG/$defect"
    fi
    pack_fixture "$ARM64_PKG"
    run_gate complete
    grep -qx 'needs_build=true' "$TEMP_DIR/github_output.txt"
    if TAG="$TAG" VERSION="$VERSION" "$GATE_SCRIPT" unpack-docker "$FAKE_RELEASE" "$TEMP_DIR/rejected"; then
        echo "unpack-docker accepted $defect" >&2
        exit 1
    fi
    test ! -e "$TEMP_DIR/rejected/amd64/relaydx"
    test ! -e "$TEMP_DIR/rejected/arm64/relaydx"
    build_fake_pkg "$ARM64_PKG"
done

# G3: Valid tar.gz + .sha256, but GHCR image missing -> skip binary build, run Docker!
run_gate missing
grep -qx 'needs_build=false' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"
grep -q '^edited:' "$TEMP_DIR/gh_calls.log"
test -f "$FAKE_RELEASE/checksums.txt"
(cd "$FAKE_RELEASE" && sha256sum -c checksums.txt >/dev/null)

# G3b: unpack-docker extracts verified binaries and rejects tampered archives.
DOCKER_BIN_OUT="$TEMP_DIR/docker-bin"
TAG="$TAG" VERSION="$VERSION" "$GATE_SCRIPT" unpack-docker "$FAKE_RELEASE" "$DOCKER_BIN_OUT"
test -x "$DOCKER_BIN_OUT/amd64/relaydx"
test -x "$DOCKER_BIN_OUT/arm64/relaydx"
cmp "$DOCKER_BIN_OUT/amd64/relaydx" "$TEMP_DIR/stage/$AMD64_PKG/relaydx"
cmp "$DOCKER_BIN_OUT/arm64/relaydx" "$TEMP_DIR/stage/$ARM64_PKG/relaydx"

# Install from a verified archive using a fresh destination, not the staging tree.
mkdir "$TEMP_DIR/unpacked"
tar -xzf "$FAKE_RELEASE/$AMD64_PKG.tar.gz" -C "$TEMP_DIR/unpacked"
DESTDIR="$TEMP_DIR/install-check" "$TEMP_DIR/unpacked/$AMD64_PKG/install.sh"
cmp "$ROOT_DIR/contrib/relaydx.service" "$TEMP_DIR/install-check/etc/systemd/system/relaydx.service"
cmp "$ROOT_DIR/contrib/relaydx.default" "$TEMP_DIR/install-check/etc/default/relaydx"
cmp "$DOCKER_BIN_OUT/amd64/relaydx" "$TEMP_DIR/install-check/usr/sbin/relaydx"

TAMPER_DIR="$TEMP_DIR/tampered-pkgs"
mkdir -p "$TAMPER_DIR"
cp "$FAKE_RELEASE/$AMD64_PKG.tar.gz"* "$FAKE_RELEASE/$ARM64_PKG.tar.gz"* "$TAMPER_DIR/"
printf 'corrupt' >> "$TAMPER_DIR/$ARM64_PKG.tar.gz"
if TAG="$TAG" VERSION="$VERSION" "$GATE_SCRIPT" unpack-docker "$TAMPER_DIR" "$TEMP_DIR/bad-out" 2>/dev/null; then
    echo "unpack-docker accepted tampered archive" >&2
    exit 1
fi
test ! -e "$TEMP_DIR/bad-out/arm64/relaydx"

# G4: GHCR has only amd64 (missing arm64) -> needs_build=false, needs_docker=true.
run_gate amd64_only
grep -qx 'needs_build=false' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

# G5: GHCR missing version tag (:X.Y.Z) or dangling child digest -> needs_docker=true.
run_gate missing_semver_tag
grep -qx 'needs_build=false' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

run_gate dangling_child
grep -qx 'needs_build=false' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

# G6: Both release assets + checksums and multi-arch GHCR manifests complete -> both false.
run_gate complete
grep -qx 'needs_build=false' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=false' "$TEMP_DIR/github_output.txt"

# G7: FORCE_BUILD=true forces both binary build and Docker publish.
run_gate complete true
grep -qx 'needs_build=true' "$TEMP_DIR/github_output.txt"
grep -qx 'needs_docker=true' "$TEMP_DIR/github_output.txt"

latest_eligible()
{
    printf '%s\n' v0.9.0 v0.11.0-rc.1 v0.10.0 misc | "$GATE_SCRIPT" latest-eligible "$1"
}
test "$(latest_eligible v0.10.0)" = true
test "$(latest_eligible v0.9.0)" = false
test "$(latest_eligible v0.11.0-rc.1)" = false
test "$("$GATE_SCRIPT" latest-eligible v0.10.0 </dev/null)" = false

echo "relaydx update test passed"
