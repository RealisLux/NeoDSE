#!/usr/bin/env bash
# File purpose: Sets up the client after package installation.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -Eeuo pipefail

install -D -m 0644 -o root -g root \
    /usr/share/neodse/pam/weston-remote-access \
    /etc/pam.d/weston-remote-access

/usr/lib/neodse/neodse-vnc-tls

if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /usr/lib/tmpfiles.d/neodse.conf
fi
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    systemctl daemon-reload
    # Start Weston on first installation. Enrollment activates the agent.
    if [[ ${1:-} == configure && -z ${2:-} ]]; then
        systemctl enable neodse-weston.service
        systemctl --no-block start neodse-weston.service
    fi
fi
if [[ ! -f /etc/neodse/agent.yaml ]]; then
    printf '%s\n' 'Replace HOST with the controller address.' \
        'Run sudo neodse-agent enroll --server wss://HOST:8443' \
        'Verify the controller fingerprint, then approve the display code in the dashboard.'
fi
