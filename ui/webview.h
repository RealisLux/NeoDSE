/*
 * File purpose: Declares the GTK/WebKit renderer, status page, playlist, and
 * proxy controls used by the local IPC service.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#ifndef NEODSE_WEBVIEW_H
#define NEODSE_WEBVIEW_H

#include <glib.h>
#include <time.h>

#define MAX_VIEWS 6
#define DEFAULT_STATUS_STAGE "waiting_for_playlist"
#define DEFAULT_STATUS_MESSAGE "Waiting for configuration…"

/* Renderer operations run on the GTK main thread. Closing the window quits main_loop. */
void webview_init(GMainLoop* main_loop);
void webview_destroy(void);

/* Applies a loopback proxy endpoint on the GTK main thread. */
void webview_set_proxy_config(const char* url);

/* Reports whether both proxy routing and credentials are ready. */
gboolean webview_is_ready_for_remote_content(void);

/* Updates device information, connection status and waiting-screen text. */
void webview_set_default_status(const char* agent_name, const char* friendly_name,
    const char* agent_ip, const char* tunnel_ip, const char* stage, const char* severity,
    const char* message);

/* Shows a transient overlay; the caller must run on the GTK main thread. */
void webview_show_banner(const char* message, const char* severity, guint duration_seconds);

/* Shows a transient screen border on the GTK thread, following banner visibility. */
void webview_show_border(const char* severity, guint duration_seconds);

/* Restores the built-in page; the caller must run on the GTK main thread. */
void webview_restore_default(void);

/* Replaces proxy credentials on the GTK main thread. */
void webview_set_proxy_auth(const char* agent_id, const char* token);

/* Replaces the active playlist and schedules its clock-based rotation. */
void playlist_apply(char** urls, int count, int interval, time_t start_time);

/* Reloads every playlist document without cached data or replacing its WebKit view. */
void playlist_reload(void);

/* Resynchronizes playlist rotation without reloading its WebKit documents. */
void playlist_sync(int interval, time_t start_time);

#endif
