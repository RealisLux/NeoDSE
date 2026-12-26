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

#define STATUS_COLOR_INFO "#6fa5fe"
#define STATUS_COLOR_SUCCESS "#41c78f"
#define STATUS_COLOR_WARNING "#eeab4e"
#define STATUS_COLOR_CRITICAL "#ed6464"

typedef struct WaitingScreen WaitingScreen;

typedef enum
{
    ALERT_NONE,
    ALERT_INFO,
    ALERT_WARNING,
    ALERT_CRITICAL,
} AlertSeverity;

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
    int durations[MAX_VIEWS];
    time_t start_time;
    gboolean started;
} Playlist;

typedef struct
{
    GThread* owner;
    GtkWidget* window;
    GtkWidget* stack;
    GtkWidget* waiting_view;
    WaitingScreen* waiting_screen;

    WebKitWebView* views[MAX_VIEWS];
    /* Own the IPC URL until WebKit commits a document that it can reload. */
    char* initial_urls[MAX_VIEWS];
    Playlist playlist;
    guint rotation_timer;
    guint retry_timers[MAX_VIEWS];
    guint disconnect_grace_seconds;
    guint disconnect_timer;
    gboolean playlist_disconnected;
    double webview_zoom_level;

    WebKitNetworkSession* network_session;
    char* proxy_url;
    WebKitCredential* proxy_credential;
    ControlState control_state;
    gboolean proxy_relay_failure;
    /* Bit i stays set until playlist view i recovers or is discarded. */
    guint proxy_content_failures;

    gboolean show_overlays_on_waiting;
    gboolean show_friendly_name;
    gboolean show_clock;
    gboolean hide_symbol;
    gboolean hide_logo;
    GtkCssProvider* banner_style;
    GtkCssProvider* corner_style;
    GtkWidget* friendly_name;
    GtkWidget* clock;
    guint clock_timer;
    FullscreenClock fullscreen_clock;
    GtkWidget* clock_overlay;
    GDateTime* clock_time;
    GtkWidget* notification_banner;
    GtkWidget* banner_icon;
    AlertSeverity banner_severity;
    GtkWidget* banner_label;
    guint custom_banner_timer;
    double banner_scale;

    GtkWidget* border;
    GtkWidget* alert_symbol;
    AlertSeverity border_severity;
    guint border_timer;
    gint64 border_flash_deadline;
    gboolean border_flash_enabled;
    gboolean border_flash_visible;
    int border_width;
    GdkRGBA border_color;

    GtkWidget* status_logo;
    GdkRGBA status_logo_color;
    cairo_surface_t* status_logo_mask;
} RendererState;

static inline gboolean overlays_visible(const RendererState* state)
{
    return state->show_overlays_on_waiting
        || gtk_stack_get_visible_child(GTK_STACK(state->stack)) != state->waiting_view;
}

RendererState* renderer_state(void);
void playlist_clear(void);
void playlist_connection_changed(void);
void playlist_view_committed(WebKitWebView* view, int index);
void playlist_record_view_failure(WebKitWebView* view, int index, gboolean failed);
void create_overlays(GtkOverlay* overlay);
void create_fullscreen_clock(GtkOverlay* overlay);
gboolean update_fullscreen_clock(RendererState* state, GDateTime* now);
void install_overlay_css(const char* css);
void destroy_overlays(void);
AlertSeverity alert_severity(const char* severity);
void create_alert_symbol(GtkOverlay* overlay);
void draw_alert_symbol(GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer data);
void create_border(GtkOverlay* overlay);
void destroy_border(void);
void update_border(void);
void update_overlays(void);
void create_waiting_screen(void);
const char* waiting_screen_color(const RendererState* state);
void destroy_waiting_screen(void);
void apply_overlay_settings(const DisplayAppearance* v);
void apply_waiting_settings(const DisplayAppearance* v);
void apply_border_settings(const DisplayAppearance* v);
void resize_status_logo(double scale);
void create_status_logo(GtkOverlay* overlay);
void update_status_logo(void);
WebKitWebView* create_web_view(int index);
void show_waiting_screen(void);
#endif
