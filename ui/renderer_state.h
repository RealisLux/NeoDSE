/*
 * File purpose: Declares the renderer-wide GTK/WebKit state and the internal
 * functions shared by the window, playlist, overlay and browser modules.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#ifndef NEODSE_RENDERER_STATE_H
#define NEODSE_RENDERER_STATE_H

#include "webview.h"
#include <gtk/gtk.h>
#include <webkit/webkit.h>

#ifndef NEODSE_ASSET_DIR
#define NEODSE_ASSET_DIR "/usr/share/neodse"
#endif
typedef struct WaitingScreen WaitingScreen;

typedef enum
{
    CONTROL_STARTING,
    CONTROL_CONNECTING,
    CONTROL_CONNECTED,
    CONTROL_DISCONNECTED,
} ControlState;

typedef struct
{
    int count;
    int interval;
    time_t start_time;
    gboolean started;
} Playlist;

typedef struct
{
    GThread* owner;
    GtkWidget* window;
    GtkWidget* stack;
    WebKitWebView* views[MAX_VIEWS];
    Playlist playlist;
    GtkWidget* waiting_view;
    WaitingScreen* waiting_screen;
    WebKitNetworkSession* network_session;
    GtkWidget* notification_banner;
    GtkWidget* border;
    guint border_timer;
    gint64 border_flash_deadline;
    gboolean border_flash_enabled;
    gboolean border_flash_visible;
    int border_width;
    GdkRGBA border_color;
    GtkWidget* friendly_name;
    GtkWidget* clock;
    GtkWidget* status_logo;
    GtkWidget* banner_label;
    guint rotation_timer;
    guint disconnect_grace_seconds;
    guint disconnect_timer;
    gboolean playlist_disconnected;
    guint retry_timers[MAX_VIEWS];
    guint custom_banner_timer;
    guint clock_timer;
    GdkRGBA status_logo_color;
    cairo_surface_t* status_logo_mask;
    gboolean proxy_auth_received;
    ControlState control_state;
    gboolean proxy_relay_failure;
    /* Bit i stays set until playlist view i recovers or is discarded. */
    guint proxy_content_failures;
    gboolean show_friendly_name;
    gboolean show_clock;
    gboolean show_status_logo;
    gboolean show_overlays_on_waiting;
    double webview_zoom_level;
    double banner_scale;
    double friendly_name_scale;
    double clock_scale;
    double status_logo_scale;
    char* proxy_url;
    char* proxy_agent_id;
    char* proxy_auth_token;
} RendererState;

RendererState* renderer_state(void);
void playlist_clear(void);
void playlist_connection_changed(void);
void playlist_record_view_failure(WebKitWebView* view, int index, gboolean failed);
void create_overlays(GtkOverlay* overlay);
void install_overlay_css(const char* css);
void destroy_overlays(void);
void create_border(GtkOverlay* overlay);
void destroy_border(void);
void update_border(void);
void update_overlays(void);
void create_waiting_screen(void);
void update_waiting_status(
    const char* agent_name, const char* agent_ip, const char* stage, const char* message);
const char* waiting_screen_severity(const RendererState* state);
void destroy_waiting_screen(void);
GtkWidget* create_status_logo(void);
void update_status_logo(void);
void logo_status_color(const char* severity, GdkRGBA* color);
WebKitWebView* create_web_view(int index);
void show_waiting_screen(void);
void browser_configure_view(WebKitWebView* view);
void browser_configure_session(WebKitNetworkSession* session);
#endif
