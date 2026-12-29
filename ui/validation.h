/*
 * File purpose: Declares the trust-boundary validators shared by renderer IPC
 * parsing and socket setup.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#ifndef NEODSE_VALIDATION_H
#define NEODSE_VALIDATION_H

#include <glib.h>
#include <stddef.h>
#include <sys/types.h>

#define NEODSE_SOCKET_DIRECTORY "/run/neodse"

/* Several pages rotate every 5-86400 seconds. A single page has interval 0. */
#define PLAYLIST_INTERVAL_MIN 5
#define PLAYLIST_INTERVAL_MAX 86400
#define PLAYLIST_START_MAX ((gint64)4102444800LL)
#define PLAYLIST_URL_MAX 8192

/* Accepts bounded HTTP(S) content URLs without embedded credentials. */
gboolean neodse_valid_remote_url(const char* value);

/* Accepts only bounded loopback HTTP proxy endpoints with explicit ports. */
gboolean neodse_valid_proxy_url(const char* value);

/* Accepts 1-32 ASCII letters, digits, '_' or '-'. The first character must be alphanumeric. */
gboolean neodse_valid_agent_id(const char* value);

/* Accepts exactly 64 lowercase hexadecimal digits. */
gboolean neodse_valid_proxy_token(const char* value);

/* Accepts a direct child of the runtime directory if the path and final NUL fit in maximum. */
gboolean neodse_valid_socket_path(const char* value, size_t maximum);

/* Accepts zero or a valid rotation interval and a Unix start time in [0, PLAYLIST_START_MAX]. */
gboolean neodse_valid_playlist_timing(gint64 interval, gint64 start_time);

/* Accepts interval 0 for one page and a rotation interval for several pages. */
gboolean neodse_valid_playlist_interval(gint64 interval, guint count);

/* Accepts a local peer owned by root or by the configured agent account. */
gboolean neodse_valid_peer_uid(uid_t peer_uid, uid_t agent_uid);

/* Identifies HTTP responses that indicate proxy-layer unavailability. */
gboolean neodse_proxy_failure_status(guint status);

/* Identifies the status stage emitted after an established transport fails. */
gboolean neodse_transport_failure_stage(const char* stage);

#endif
