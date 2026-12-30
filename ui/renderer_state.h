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
    int durations[MAX_VIEWS];
    gint64 ends[MAX_VIEWS]; /* Cumulative page end times within one cycle. */
    time_t start_time;
    gboolean started;
    FullscreenClock clock;
} Playlist;

typedef struct
{
    GThread* owner;
    GtkWidget* window;
    GtkWidget* stack;
    GtkWidget* waiting_view;
    WaitingScreen* waiting_screen;
    DisplayAppearance appearance; /* Scales, zoom and border width already include output_factor. */

    WebKitWebView* views[MAX_VIEWS];
    /* Own the IPC URL until WebKit commits a document that it can reload. */
    char* initial_urls[MAX_VIEWS];
    Playlist playlist;
    guint rotation_timer;
    guint retry_timers[MAX_VIEWS];
    guint disconnect_timer;
    gboolean playlist_disconnected;

    WebKitNetworkSession* network_session;
    char* proxy_url;
    WebKitCredential* proxy_credential;
    ControlState control_state;
    gboolean proxy_relay_failure;
    /* Bit i stays set until playlist view i recovers or is discarded. */
    guint proxy_content_failures;

    GtkCssProvider* overlay_style;
    GtkWidget* friendly_name;
    GtkWidget* clock;
    guint clock_timer;
    GtkWidget* clock_overlay;
    GDateTime* clock_time;
    GtkWidget* notification_banner;
    GtkWidget* banner_icon;
    AlertSeverity banner_severity;
    GtkWidget* banner_label;
    guint custom_banner_timer;

    GtkWidget* border;
    GtkWidget* alert_symbol;
    AlertSeverity border_severity;
    guint border_timer;
    gint64 border_flash_deadline;
    gboolean border_flash_visible;
    GdkRGBA border_color;

    GtkWidget* status_logo;
    GdkRGBA status_logo_color;
    cairo_surface_t* status_logo_mask;
} RendererState;

/* Used until the agent sends its first complete settings snapshot. */
static inline DisplayAppearance default_appearance(void)
{
    return (DisplayAppearance) {
        .disconnect_grace_seconds = 5,
        .border_width = 6,
        .border_flash = TRUE,
        .output_factor = 1.0,
        .artwork_scale = 1.0,
        .logo_scale = 1.0,
        .name_scale = 1.0,
        .clock_scale = 1.0,
        .banner_scale = 1.0,
        .zoom = 1.0,
        .animation = TRUE,
        .logo = TRUE,
        .alert_symbol = TRUE,
        .show_name = TRUE,
        .clock = TRUE,
    };
}

static inline gboolean overlays_visible(const RendererState* state)
{
    return state->appearance.status_overlays
        || gtk_stack_get_visible_child(GTK_STACK(state->stack)) != state->waiting_view;
}

RendererState* renderer_state(void);
WebKitWebView* create_web_view(int index);

void playlist_clear(void);
void playlist_connection_changed(void);
void playlist_view_committed(WebKitWebView* view, int index);
void playlist_record_view_failure(WebKitWebView* view, int index, gboolean failed);

void create_waiting_screen(void);
void apply_waiting_settings(void);
void show_waiting_screen(void);
const char* waiting_screen_color(const RendererState* state);
void destroy_waiting_screen(void);

void create_overlays(GtkOverlay* overlay);
GtkWidget* add_overlay_drawing(GtkOverlay* overlay, GtkDrawingAreaDrawFunc draw);
void apply_overlay_settings(void);
void update_overlays(void);
void destroy_overlays(void);

void create_fullscreen_clock(GtkOverlay* overlay);
gboolean update_fullscreen_clock(RendererState* state, GDateTime* now);
void create_status_logo(GtkOverlay* overlay);
void resize_status_logo(void);
void update_status_logo(void);

AlertSeverity alert_severity(const char* severity);
void create_alert_symbol(GtkOverlay* overlay);
void draw_alert_symbol(GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer data);
void create_border(GtkOverlay* overlay);
void reschedule_border(void);
void update_border(void);
void destroy_border(void);
#endif
