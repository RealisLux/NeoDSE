#!/usr/bin/env bash
# File purpose: Starts the renderer in the Weston user session.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -Eeuo pipefail

# Weston opens the PAM session. Its user bus and Wayland socket live together.
runtime_dir="/run/user/$(id -u)"
export XDG_RUNTIME_DIR="$runtime_dir"
export DBUS_SESSION_BUS_ADDRESS="unix:path=${runtime_dir}/bus"
/usr/bin/dbus-update-activation-environment --systemd WAYLAND_DISPLAY=wayland-0 XDG_SESSION_TYPE=wayland
exec /usr/bin/neodse-ui
