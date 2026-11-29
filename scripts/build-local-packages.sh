#!/usr/bin/env bash
# File purpose: Builds native packages using the GitHub Actions package manifests.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
REPOSITORY_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
readonly REPOSITORY_ROOT
readonly NFPM_BINARY="${REPOSITORY_ROOT}/build/tools/nfpm"

PACKAGE_VERSION="0.0.0-local"
COMPONENT="auto"
PACKAGE_FORMAT="auto"
TARGET_LABEL=""
RUN_TESTS=true

usage() {
    cat <<'EOF'
Usage: build-local-packages.sh [options]

Options:
  --version VERSION       Package and binary version (default: 0.0.0-local)
  --component COMPONENT   auto, client, server, or all (default: auto)
  --format FORMAT         auto, deb, or rpm; must match the host (default: auto)
  --target TARGET         Assert the native release label (debian13, ubuntu26.04, el9, el10)
  --skip-tests            Skip go test ./... before building
  -h, --help              Show this help

Native build support:
  Debian 13 or Ubuntu 26.04 amd64/arm64: client and server DEB packages
  Enterprise Linux 9 or 10 amd64: server RPM with a locally compiled SELinux policy
EOF
}

fatal() {
    printf 'ERROR: %s\n' "$*" >&2
    exit 1
}

require_command() {
    command -v "$1" >/dev/null 2>&1 || fatal "Missing required command: $1"
}

validate_rpm_build_host() {
    local selinux_devel="${SELINUX_DEVEL:-/usr/share/selinux/devel}"

    require_command rpm
    require_command checkmodule
    require_command semodule_package
    [[ -f "${selinux_devel}/Makefile" ]] || fatal \
        "Missing ${selinux_devel}/Makefile. Install selinux-policy-devel for this Enterprise Linux release."
}

parse_arguments() {
    while (( $# > 0 )); do
        case "$1" in
            --version)
                (( $# >= 2 )) || fatal "Missing value for --version."
                PACKAGE_VERSION="${2#v}"
                shift 2
                ;;
            --component)
                (( $# >= 2 )) || fatal "Missing value for --component."
                COMPONENT="$2"
                shift 2
                ;;
            --format)
                (( $# >= 2 )) || fatal "Missing value for --format."
                PACKAGE_FORMAT="$2"
                shift 2
                ;;
            --target)
                (( $# >= 2 )) || fatal "Missing value for --target."
                TARGET_LABEL="$2"
                shift 2
                ;;
            --skip-tests)
                RUN_TESTS=false
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                fatal "Unknown argument: $1"
                ;;
        esac
    done
}

detect_architecture() {
    case "$(uname -m)" in
        x86_64) printf 'amd64\n' ;;
        aarch64|arm64) printf 'arm64\n' ;;
        *) fatal "Unsupported native architecture: $(uname -m)" ;;
    esac
}

read_os_release_value() {
    local key="$1"

    awk -F= -v key="$key" '
        $1 == key {
            value = substr($0, index($0, "=") + 1)
            gsub(/^"|"$/, "", value)
            print value
            exit
        }
    ' /etc/os-release
}

native_target() {
    local distro version family
    distro=$(read_os_release_value ID)
    version=$(read_os_release_value VERSION_ID)
    case "$distro:$version" in
        debian:13|ubuntu:26.04) printf '%s%s\n' "$distro" "$version"; return ;;
    esac
    family=$(read_os_release_value ID_LIKE)
    case " $distro $family " in
        *" rhel "*|*" centos "*)
            case "${version%%.*}" in
                9|10) printf 'el%s\n' "${version%%.*}"; return ;;
            esac
            ;;
    esac
    fatal "Unsupported native distribution: ${distro} ${version}. Expected Debian 13, Ubuntu 26.04 or Enterprise Linux 9/10."
}

validate_selection() {
    require_command python3
    python3 "${SCRIPT_DIR}/check-release-assets.py" --version "$PACKAGE_VERSION" --list-packages >/dev/null || \
        fatal "Package version must be a semantic version such as 1.0.0 or 1.0.0-rc.1."
    [[ "$COMPONENT" =~ ^(auto|client|server|all)$ ]] || fatal "Invalid component: ${COMPONENT}"
    [[ "$PACKAGE_FORMAT" =~ ^(auto|deb|rpm)$ ]] || fatal "Invalid package format: ${PACKAGE_FORMAT}"
}

build_package() {
    local component=$1 arch=$2 label=$3
    local filename="NeoDSE-${component}_${PACKAGE_VERSION}_${label}_${arch}.${PACKAGE_FORMAT}"
    local archive="dist/${filename}" manifest
    local -a targets binaries
    if [[ "$component" == client ]]; then
        manifest=packaging/nfpm-client.yaml
        targets=(agent ui vnc-auth-helper)
        binaries=(build/neodse-agent build/neodse-vnc-auth)
    else
        manifest="packaging/nfpm-server-${PACKAGE_FORMAT}.yaml"
        targets=(server transport proxy)
        binaries=(build/neodse-server build/neodse-transport build/neodse-proxy)
        if [[ "$PACKAGE_FORMAT" == rpm ]]; then
            targets+=(selinux-policy)
        fi
    fi

    make "${targets[@]}" BUILD_DIR=build VERSION="$PACKAGE_VERSION"
    python3 scripts/package-notices.py "$component" "build/neodse-${component}-notices.txt" "${binaries[@]}"
    ARCH="$arch" VERSION="$PACKAGE_VERSION" "$NFPM_BINARY" package \
        --config "$manifest" --packager "$PACKAGE_FORMAT" --target "$archive"
    if [[ "$PACKAGE_FORMAT" == deb ]]; then
        dpkg-deb --info "$archive" >/dev/null
        dpkg-deb --contents "$archive" >/dev/null
    else
        rpm -qpl "$archive" >/dev/null
    fi
    (cd dist && sha256sum "$filename" > "${filename}.sha256")
    printf 'Built %s\n' "$archive"
}

main() {
    cd "$REPOSITORY_ROOT"
    parse_arguments "$@"
    validate_selection

    [[ "$(uname -s)" == "Linux" ]] || fatal "Local packages must be built natively on Linux."
    [[ -r /etc/os-release ]] || fatal "/etc/os-release is unavailable."

    require_command awk
    require_command go
    require_command make
    require_command sha256sum

    local arch label native_format

    arch="$(detect_architecture)"
    # Effective values include both environment overrides and `go env -w`.
    # Cross-compiled helpers cannot run here, and package labels must describe
    # the binaries that will actually be installed on this native target.
    [[ "$(go env GOOS)" == linux && "$(go env GOARCH)" == "$arch" ]] || \
        fatal "Go must target linux/${arch} for this native build. Check go env GOOS GOARCH and remove cross-compilation overrides."

    label=$(native_target)
    case "$label" in
        el*) native_format=rpm ;;
        *) native_format=deb ;;
    esac
    [[ -z "$TARGET_LABEL" || "$TARGET_LABEL" == "$label" ]] || fatal "Requested target does not match native host: ${label}."

    if [[ "$PACKAGE_FORMAT" == "auto" ]]; then
        PACKAGE_FORMAT="$native_format"
    elif [[ "$PACKAGE_FORMAT" != "$native_format" ]]; then
        fatal "Requested ${PACKAGE_FORMAT} packaging does not match this ${native_format} host. Build RPMs inside the target Enterprise Linux release and DEBs on Debian/Ubuntu."
    fi

    if [[ "$PACKAGE_FORMAT" == rpm ]]; then
        [[ "$arch" == amd64 ]] || fatal "Server RPM packages are supported only on amd64."
        [[ "$COMPONENT" == auto || "$COMPONENT" == server ]] || fatal "Client packages are supported only on Debian/Ubuntu."
        COMPONENT=server
        validate_rpm_build_host
    else
        require_command dpkg-deb
        if [[ "$COMPONENT" == auto ]]; then COMPONENT=all; fi
        if [[ "$COMPONENT" != server ]]; then
            require_command pkg-config
            require_command "${CC:-cc}"
        fi
    fi

    make packaging-tools BUILD_DIR=build

    mkdir -p dist
    if [[ "$RUN_TESTS" == true ]]; then
        go test ./...
    fi

    if [[ "$COMPONENT" != server ]]; then
        build_package client "$arch" "$label"
    fi
    if [[ "$COMPONENT" != client ]]; then
        build_package server "$arch" "$label"
    fi
}

main "$@"
