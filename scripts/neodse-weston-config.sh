#!/usr/bin/env bash
# File purpose: Generates the volatile Weston output configuration.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -Eeuo pipefail

drm_root=${NEODSE_DRM_SYSFS_ROOT:-/sys/class/drm}
config_path=${NEODSE_WESTON_CONFIG_PATH:-/run/neodse/weston.ini}
request=${NEODSE_WESTON_REQUEST:-/run/neodse-output/request}
umask 0077

# With Type=notify, only a compositor which signalled readiness gets an active
# record. Quarantine an unsuccessful mode until a different request arrives.
case ${1-} in
    --ready)
        if [[ -f "${config_path}.pending" ]]; then
            mv -fT -- "${config_path}.pending" "${config_path}.active"
        fi
        exit 0 ;;
    '') ;;
    *) exit 1 ;;
esac

# The agent supplies two data fields only. Never source a file from its directory.
mode='1 normal'
if [[ -e $request || -L $request ]]; then
    if [[ -f $request && ! -L $request ]] &&
        value=$(dd if="$request" bs=64 count=1 iflag=nofollow,nonblock status=none) &&
        [[ $value =~ ^[123]\ (normal|rotate-90|rotate-180|rotate-270)$ ]]; then
        mode=$value
    else
        printf '%s\n' 'Invalid Weston request, using safe defaults.' >&2
    fi
fi
# Keep the original request quarantined if the fallback also fails to start.
if [[ -f ${config_path}.pending && $(<"${config_path}.pending") == "$mode" ]]; then
    mv -fT -- "${config_path}.pending" "${config_path}.failed"
fi
if [[ -f ${config_path}.failed ]]; then
    if [[ $(<"${config_path}.failed") == "$mode" ]]; then
        printf '%s\n' 'Previous Weston startup failed, using safe defaults.' >&2
        mode='1 normal'
    else
        rm -f -- "${config_path}.failed"
    fi
fi
scale=${mode%% *}
transform=${mode#* }
output=
for status in "${drm_root}"/card*-*/status; do
    [[ -r ${status} ]] || continue
    [[ $(<"${status}") == connected ]] || continue
    output=${status%/status}
    output=${output##*/}
    output=${output#card*-}
    break
done
if [[ -z ${output} || ! ${output} =~ ^[A-Za-z0-9._-]{1,64}$ ]]; then
    printf '%s\n' 'No connected DRM output was found for the VNC mirror.' >&2
    exit 1
fi

temporary=$(mktemp "${config_path}.XXXXXX")
trap 'rm -f -- "${temporary}"' EXIT
cat >"${temporary}" <<EOF
[vnc]
refresh-rate=10
[output]
name=${output}
force-on=true
scale=${scale}
transform=${transform}
[output]
name=vnc
mirror-of=${output}
resizeable=false
EOF
mv -fT -- "${temporary}" "${config_path}"
rm -f -- "${config_path}.active"
printf '%s\n' "$mode" >"${config_path}.pending"
chmod 0640 "${config_path}.pending"
