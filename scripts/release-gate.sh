#!/bin/sh
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

usage()
{
    cat << 'EOF' >&2
Usage:
  release-gate.sh check
  release-gate.sh unpack-docker <PKG_DIR> <OUT_DIR>
  release-gate.sh latest-eligible <TAG>  # reads repository tag names from stdin
EOF
    exit 2
}

verify_single_sha256()
{
    dir=$1
    archive_name=$2
    sha_file=$3

    [ -s "$dir/$archive_name" ] || return 1
    [ -s "$dir/$sha_file" ] || return 1

    actual_sha=$(cd "$dir" && sha256sum "$archive_name" | awk 'NR == 1 { print tolower($1) }')
    [ -n "$actual_sha" ] || return 1

    awk -v expected_sha="$actual_sha" -v expected_file="$archive_name" '
        NF == 0 { exit 1 }
        NR > 1 { exit 1 }
        {
            line = $0
            sub(/\r$/, "", line)
            if (length(line) < 67) exit 1
            hash = tolower(substr(line, 1, 64))
            sep = substr(line, 65, 2)
            fname = substr(line, 67)
            if (sep != "  " && sep != " *") exit 1
            if (length(hash) != 64 || hash ~ /[^0-9a-f]/) exit 1
            if (hash != expected_sha || fname != expected_file) exit 1
        }
        END { if (NR != 1) exit 1 }
    ' "$dir/$sha_file" || return 1

    (cd "$dir" && sha256sum -c "$sha_file" >/dev/null 2>&1)
}

verify_checksums_bundle()
{
    dir=$1
    amd64_archive=$2
    arm64_archive=$3

    [ -s "$dir/checksums.txt" ] || return 1
    amd64_sha=$(cd "$dir" && sha256sum "$amd64_archive" | awk 'NR == 1 { print tolower($1) }')
    arm64_sha=$(cd "$dir" && sha256sum "$arm64_archive" | awk 'NR == 1 { print tolower($1) }')
    [ -n "$amd64_sha" ] && [ -n "$arm64_sha" ] || return 1

    awk -v f1="$amd64_archive" -v h1="$amd64_sha" \
        -v f2="$arm64_archive" -v h2="$arm64_sha" '
        NF == 0 { exit 1 }
        NR > 2 { exit 1 }
        {
            line = $0
            sub(/\r$/, "", line)
            if (length(line) < 67) exit 1
            hash = tolower(substr(line, 1, 64))
            sep = substr(line, 65, 2)
            fname = substr(line, 67)
            if (sep != "  " && sep != " *") exit 1
            if (length(hash) != 64 || hash ~ /[^0-9a-f]/) exit 1
            if (fname == f1 && hash == h1) seen1++
            else if (fname == f2 && hash == h2) seen2++
            else exit 1
        }
        END { if (NR != 2 || seen1 != 1 || seen2 != 1) exit 1 }
    ' "$dir/checksums.txt" || return 1

    (cd "$dir" && sha256sum -c checksums.txt >/dev/null 2>&1)
}

verify_target_package()
{
    dir=$1
    release_target=$2
    pkg="relaydx-${TAG}-$release_target"
    expected_ver=$3
    shift 3

    verify_single_sha256 "$dir" "${pkg}.tar.gz" "${pkg}.tar.gz.sha256" || return 1
    python3 "$script_dir/verify-release-package.py" "$dir/${pkg}.tar.gz" \
        "$release_target" "$expected_ver" "$@"
}

extract_multiarch_digests()
{
    if command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, re, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
manifests = data.get("manifests")
if not isinstance(manifests, list):
    sys.exit(1)
found = {}
for item in manifests:
    if not isinstance(item, dict):
        continue
    plat = item.get("platform") or {}
    if plat.get("os") != "linux":
        continue
    arch = plat.get("architecture")
    digest = item.get("digest", "")
    if arch in ("amd64", "arm64") and re.fullmatch(r"sha256:[0-9a-f]{64}", digest):
        found.setdefault(arch, digest)
if "amd64" not in found or "arm64" not in found:
    sys.exit(1)
print(found["amd64"], found["arm64"])
'
    elif command -v jq >/dev/null 2>&1; then
        jq -er '
            ([.manifests[]? | select(.platform.os == "linux" and .platform.architecture == "amd64") | .digest | select(type == "string" and test("^sha256:[0-9a-f]{64}$"))] | first) as $amd |
            ([.manifests[]? | select(.platform.os == "linux" and .platform.architecture == "arm64") | .digest | select(type == "string" and test("^sha256:[0-9a-f]{64}$"))] | first) as $arm |
            select($amd != null and $arm != null) | "\($amd) \($arm)"
        '
    else
        return 1
    fi
}

verify_child_manifest_json()
{
    if command -v python3 >/dev/null 2>&1; then
        python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(1)
cfg = data.get("config")
layers = data.get("layers")
if not isinstance(cfg, dict) or not cfg.get("digest"):
    sys.exit(1)
if not isinstance(layers, list) or len(layers) == 0:
    sys.exit(1)
'
    elif command -v jq >/dev/null 2>&1; then
        jq -e '(.config.digest | type == "string" and length > 0) and (.layers | type == "array" and length > 0)' >/dev/null
    else
        return 1
    fi
}

check_ghcr_multiarch()
{
    work_dir=$1
    image_repo=$2
    tag=$3
    version=$4

    command -v docker >/dev/null 2>&1 || return 1

    docker_cfg="$work_dir/docker-cfg"
    mkdir -p "$docker_cfg"
    if [ -n "${GH_TOKEN:-}" ] && [ -n "${GITHUB_ACTOR:-}" ]; then
        printf '%s\n' "$GH_TOKEN" | DOCKER_CONFIG="$docker_cfg" \
            docker login ghcr.io -u "$GITHUB_ACTOR" --password-stdin >/dev/null 2>&1 || true
    fi

    tag_json=$(DOCKER_CONFIG="$docker_cfg" docker manifest inspect "${image_repo}:${tag}" 2>/dev/null) || {
        DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
        return 1
    }
    tag_digests=$(printf '%s\n' "$tag_json" | extract_multiarch_digests) || {
        DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
        return 1
    }

    ver_json=$(DOCKER_CONFIG="$docker_cfg" docker manifest inspect "${image_repo}:${version}" 2>/dev/null) || {
        DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
        return 1
    }
    ver_digests=$(printf '%s\n' "$ver_json" | extract_multiarch_digests) || {
        DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
        return 1
    }

    if [ "$tag_digests" != "$ver_digests" ]; then
        DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
        return 1
    fi

    amd64_digest=${tag_digests%% *}
    arm64_digest=${tag_digests#* }

    for digest in "$amd64_digest" "$arm64_digest"; do
        child_json=$(DOCKER_CONFIG="$docker_cfg" docker manifest inspect "${image_repo}@${digest}" 2>/dev/null) || {
            DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
            return 1
        }
        printf '%s\n' "$child_json" | verify_child_manifest_json || {
            DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
            return 1
        }
    done

    DOCKER_CONFIG="$docker_cfg" docker logout ghcr.io >/dev/null 2>&1 || true
    return 0
}

cmd_check()
{
    : "${TAG:?TAG is required}"
    : "${GITHUB_OUTPUT:?GITHUB_OUTPUT is required}"
    : "${GH_REPO:?GH_REPO is required}"
    : "${RELEASE_NOTES_FILE:?RELEASE_NOTES_FILE is required}"

    version=${VERSION:-${TAG#v}}
    prerelease=${PRERELEASE:-false}
    force_build=${FORCE_BUILD:-false}
    repo_owner=${REPO_OWNER:-${GH_REPO%%/*}}
    owner_lc=$(printf '%s' "$repo_owner" | tr '[:upper:]' '[:lower:]')
    image_repo="ghcr.io/${owner_lc}/relaydx"

    if [ "$force_build" = "true" ]; then
        {
            echo "needs_build=true"
            echo "needs_docker=true"
        } >> "$GITHUB_OUTPUT"
        return 0
    fi

    amd64_pkg="relaydx-${TAG}-x86_64-unknown-linux-musl"
    arm64_pkg="relaydx-${TAG}-aarch64-unknown-linux-musl"

    existing=$(gh release view "$TAG" --json assets --jq '.assets[].name' 2>/dev/null || true)
    all_present=true
    for asset in \
        "${amd64_pkg}.tar.gz" \
        "${amd64_pkg}.tar.gz.sha256" \
        "${arm64_pkg}.tar.gz" \
        "${arm64_pkg}.tar.gz.sha256"
    do
        if ! printf '%s\n' "$existing" | grep -qxF "$asset"; then
            all_present=false
            break
        fi
    done

    if [ "$all_present" != "true" ]; then
        echo "Release $TAG is missing required .tar.gz or .tar.gz.sha256 assets; scheduling full build."
        {
            echo "needs_build=true"
            echo "needs_docker=true"
        } >> "$GITHUB_OUTPUT"
        return 0
    fi

    work_dir=$(mktemp -d "${TMPDIR:-/tmp}/relaydx-release-gate.XXXXXX")
    trap 'rm -rf "$work_dir"' EXIT INT TERM

    assets_ok=true
    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
        pkg="relaydx-${TAG}-${target}"
        tdir="$work_dir/$target"
        mkdir -p "$tdir"
        if ! gh release download "$TAG" \
            --dir "$tdir" \
            --pattern "${pkg}.tar.gz" \
            --pattern "${pkg}.tar.gz.sha256" >/dev/null 2>&1; then
            echo "::warning::Failed to download release assets for $pkg; rebuilding."
            assets_ok=false
            break
        fi
        if ! verify_target_package "$tdir" "$target" "$version"; then
            echo "::warning::Checksum or package verification failed for $pkg; rebuilding."
            assets_ok=false
            break
        fi
    done

    upload_checksums=false
    if [ "$assets_ok" = "true" ]; then
        mkdir -p "$work_dir/all"
        cp "$work_dir/x86_64-unknown-linux-musl/${amd64_pkg}.tar.gz" "$work_dir/all/"
        cp "$work_dir/aarch64-unknown-linux-musl/${arm64_pkg}.tar.gz" "$work_dir/all/"
        if printf '%s\n' "$existing" | grep -qxF "checksums.txt"; then
            if ! gh release download "$TAG" --dir "$work_dir/all" --pattern "checksums.txt" >/dev/null 2>&1 ||
               ! verify_checksums_bundle "$work_dir/all" "${amd64_pkg}.tar.gz" "${arm64_pkg}.tar.gz"; then
                echo "::warning::Existing checksums.txt on $TAG failed verification; rebuilding."
                assets_ok=false
            fi
        else
            (
                cd "$work_dir/all"
                sha256sum "${amd64_pkg}.tar.gz" "${arm64_pkg}.tar.gz" > checksums.txt
            )
            upload_checksums=true
        fi
    fi

    if [ "$assets_ok" != "true" ]; then
        {
            echo "needs_build=true"
            echo "needs_docker=true"
        } >> "$GITHUB_OUTPUT"
        return 0
    fi

    if [ "$upload_checksums" = "true" ]; then
        gh release upload "$TAG" "$work_dir/all/checksums.txt" --clobber
    fi

    echo "Verified $TAG release archives and .sha256 checksums; syncing release notes and skipping binary compilation."
    gh release edit "$TAG" \
        --title "relaydx $TAG" \
        --notes-file "$RELEASE_NOTES_FILE" \
        --prerelease="$prerelease"
    echo "needs_build=false" >> "$GITHUB_OUTPUT"

    if check_ghcr_multiarch "$work_dir" "$image_repo" "$TAG" "$version"; then
        echo "Verified multi-arch GHCR manifests (linux/amd64, linux/arm64) for ${image_repo}:${TAG} and :${version}; skipping Docker push."
        echo "needs_docker=false" >> "$GITHUB_OUTPUT"
    else
        echo "GHCR multi-arch image ${image_repo}:${TAG} (or :${version}) is missing or incomplete; scheduling Docker publish reusing verified release packages."
        echo "needs_docker=true" >> "$GITHUB_OUTPUT"
    fi
}

cmd_unpack_docker()
{
    [ $# -eq 2 ] || usage
    pkg_dir=$1
    out_dir=$2

    : "${TAG:?TAG is required}"
    version=${VERSION:-${TAG#v}}

    work_dir=$(mktemp -d "${TMPDIR:-/tmp}/relaydx-docker-unpack.XXXXXX")
    trap 'rm -rf "$work_dir"' EXIT INT TERM

    for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
        pkg="relaydx-${TAG}-${target}"
        tdir="$work_dir/$target"
        mkdir -p "$tdir"
        cp "$pkg_dir/${pkg}.tar.gz" "$tdir/${pkg}.tar.gz"
        cp "$pkg_dir/${pkg}.tar.gz.sha256" "$tdir/${pkg}.tar.gz.sha256"
        if ! verify_target_package "$tdir" "$target" "$version" "$tdir/relaydx"; then
            echo "Failed SHA256 or package verification for $pkg" >&2
            exit 1
        fi
    done

    mkdir -p "$out_dir/amd64" "$out_dir/arm64"
    install -m 0755 \
        "$work_dir/x86_64-unknown-linux-musl/relaydx" \
        "$out_dir/amd64/relaydx"
    install -m 0755 \
        "$work_dir/aarch64-unknown-linux-musl/relaydx" \
        "$out_dir/arm64/relaydx"
}

subcmd=${1:-}
[ -n "$subcmd" ] || usage
shift
case "$subcmd" in
    latest-eligible)
        [ $# -eq 1 ] || usage
        highest=$(sed -nE '/^v[0-9]+\.[0-9]+\.[0-9]+$/p' | LC_ALL=C sort -V | tail -n 1)
        if [ -n "$highest" ] && [ "$1" = "$highest" ]; then echo true; else echo false; fi
        ;;
    check)
        [ $# -eq 0 ] || usage
        cmd_check
        ;;
    unpack-docker)
        cmd_unpack_docker "$@"
        ;;
    *)
        usage
        ;;
esac
