#!/bin/sh
# File purpose: Dispatches only the agent's reserved service exits from ExecStopPost.
# Copyright (c) 2026 RealisLux
# SPDX-License-Identifier: MIT
# Project: https://github.com/RealisLux/NeoDSE

set -eu

# Ignore ordinary stops, crashes, startup failures and timeouts. Never use
# agent-supplied arguments, executable paths or shell expressions.
case "${SERVICE_RESULT-}:${EXIT_CODE-}:${EXIT_STATUS-}" in
    exit-code:exited:80)
        [ ! -e /etc/neodse/disable-reboot ] && [ ! -L /etc/neodse/disable-reboot ] || exit 0
        exec /usr/bin/systemctl --no-block reboot
        ;;
    exit-code:exited:81)
        [ ! -e /etc/neodse/disable-shutdown ] && [ ! -L /etc/neodse/disable-shutdown ] || exit 0
        exec /usr/bin/systemctl --no-block poweroff
        ;;
    exit-code:exited:82)
        exec /usr/bin/systemctl --no-block try-restart neodse-weston.service
        ;;
esac
