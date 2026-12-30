#!/usr/bin/env bash
# File purpose: Prepares server accounts before package installation.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -Eeuo pipefail

SYSTEM_UID_MAX="$(awk '$1 == "SYS_UID_MAX" { value=$2 } END { print value == "" ? 999 : value }' /etc/login.defs)"
SYSTEM_GID_MAX="$(awk '$1 == "SYS_GID_MAX" { value=$2 } END { print value == "" ? 999 : value }' /etc/login.defs)"
readonly SYSTEM_UID_MAX SYSTEM_GID_MAX

fail() {
    printf 'NeoDSE package account validation failed: %s\n' "$*" >&2
    printf '%s\n' 'Ask an administrator to verify account lookups and resolve group conflicts before retrying.' >&2
    exit 1
}

# Only status 2 means a missing key. An unavailable database must stop installation.
has_entry() {
    getent "$@" >/dev/null && return 0
    [[ $? == 2 ]] || fail "cannot look up $*"
    return 1
}

validate_service_group() {
    local name=$1 record group_name gid members
    record="$(getent group "$name")" || fail "required group ${name} is unavailable"
    IFS=: read -r group_name _ gid members <<< "$record"
    [[ "$group_name" == "$name" && "$gid" =~ ^[0-9]+$ && "$gid" -gt 0 && "$gid" -le "$SYSTEM_GID_MAX" ]] ||
        fail "group ${name} must be a non-root system group"
    [[ -z $members || "$members" == "$name" ]] || fail "unexpected member of ${name}"
    # The member list omits primary memberships and other names for the same GID.
    getent group | awk -F: -v gid="$gid" -v name="$name" '
        $3 == gid { count++; owner=$1 }
        END { exit (count != 1 || owner != name) }
    ' || fail "cannot verify a unique GID for ${name}"
    getent passwd | awk -F: -v gid="$gid" -v primary="$name" '
        $4 == gid && $1 != primary { conflict=1 }
        END { exit (!NR || conflict) }
    ' || fail "cannot verify exclusive primary membership of ${name}"
}

validate_service_user() {
    local name=$1 expected_home=$2 record user_name uid gid home shell expected_gid memberships
    record="$(getent passwd "$name")" || fail "required account ${name} is unavailable"
    IFS=: read -r user_name _ uid gid _ home shell <<< "$record"
    expected_gid="$(getent group "$name" | cut -d: -f3)"
    [[ "$user_name" == "$name" && "$uid" =~ ^[0-9]+$ && "$uid" -gt 0 && "$uid" -le "$SYSTEM_UID_MAX" ]] ||
        fail "account ${name} must be a non-root system account"
    [[ "$gid" == "$expected_gid" ]] || fail "account ${name} has an unexpected primary group"
    [[ "$home" == "$expected_home" ]] || fail "account ${name} has an unexpected home directory"
    [[ "$shell" == /usr/sbin/nologin ]] || fail "account ${name} has an unexpected login shell"
    memberships=$(id -nG "$name") || fail "cannot read groups for account ${name}"
    [[ "$memberships" == "$name" ]] || fail "account ${name} must belong only to group ${name}"
}

# Check all existing groups before creating any missing ones.
missing=()
for group in neodse-server neodse-proxy; do
    if has_entry group "$group"; then
        validate_service_group "$group"
    else
        missing+=("$group")
    fi
done
for group in "${missing[@]}"; do
    groupadd --system "$group"
    validate_service_group "$group"
done

for account in neodse-server neodse-proxy; do
    home=/nonexistent
    if [[ "$account" == neodse-server ]]; then
        # The package creates the state directory; useradd would copy login
        # files from /etc/skel into it.
        home=/var/lib/neodse
    fi
    if ! has_entry passwd "$account"; then
        useradd --system --gid "$account" --home-dir "$home" \
            --no-create-home --shell /usr/sbin/nologin "$account"
    fi
    validate_service_user "$account" "$home"
done
