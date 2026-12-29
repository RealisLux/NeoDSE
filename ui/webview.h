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

typedef struct
{
    gboolean enabled, seconds, date;
    int interval_minutes, offset_minutes, duration_seconds;
} FullscreenClock;

typedef struct
{
    int disconnect_grace_seconds, border_width;
    double output_factor;
    double artwork_scale, logo_scale, name_scale, clock_scale, banner_scale, zoom;
    gboolean border_flash, animation, logo, alert_symbol, show_name, clock, device_info,
        status_message, status_overlays;
} DisplayAppearance;

/* Strings are borrowed for the duration of webview_set_default_status. */
typedef struct
{
    const char *agent_name, *friendly_name, *agent_ip;
    const char *stage, *severity, *message;
    gboolean proxy_failed;
} DisplayStatus;

/* All renderer operations run on the GTK main thread. Closing the window quits main_loop. */
void webview_init(GMainLoop* main_loop);
void webview_destroy(void);

/* Pass the agent's complete settings. The renderer applies output_factor once. */
void webview_apply_settings(const DisplayAppearance* settings);

/* Remote content requires both a loopback proxy endpoint and credentials. */
void webview_set_proxy_config(const char* url);
void webview_set_proxy_auth(const char* agent_id, const char* token);
gboolean webview_is_ready_for_remote_content(void);

/* Updates device information, connection status and waiting-screen text. */
void webview_show_pairing(
    const char* code, const char* hostname, const char* version, gint64 expires_at);
void webview_set_default_status(const DisplayStatus* status);

/* Timers run even when the alert is initially hidden. Return its initial visibility. */
gboolean webview_show_banner(const char* message, const char* severity, guint duration_seconds);
gboolean webview_show_border(const char* severity, guint duration_seconds);

/* Clears remote content and restores the built-in waiting page. */
void webview_restore_default(void);

/* Replaces the active playlist and schedules its clock-based rotation. */
void playlist_apply(const char* const* urls, int count, int interval, const int* durations,
    time_t start_time, FullscreenClock clock);

/* Reloads every playlist document without cached data or replacing its WebKit view. */
void playlist_reload(void);

/* Updates rotation and the scheduled clock without reloading its WebKit documents. */
void playlist_sync(int interval, time_t start_time, FullscreenClock clock);

#endif
