/*
 * File purpose: Builds the renderer overlays, styles them and manages timed banners.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

/* Switching screens can hide an active alert while its expiry timer keeps running. */
static void visible_screen_changed(GObject* stack, GParamSpec* property, gpointer user_data)
{
    (void)stack;
    (void)property;
    (void)user_data;
    update_overlays();
}

static int scaled(int pixels, double scale) { return MAX(1, (int)(pixels * scale + 0.5)); }

static void update_clocks(RendererState* state)
{
    const DisplayAppearance* appearance = &state->appearance;
    g_autoptr(GDateTime) now = g_date_time_new_now_local();
    gboolean fullscreen = update_fullscreen_clock(state, now);
    gboolean show = overlays_visible(state);
    gboolean clock = show && appearance->clock && !fullscreen;
    if (clock && now != NULL)
    {
        g_autofree char* time = g_date_time_format(now, "%H:%M:%S");
        gtk_label_set_text(GTK_LABEL(state->clock), time);
    }
    gboolean name = show && appearance->show_name
        && *gtk_label_get_text(GTK_LABEL(state->friendly_name)) != '\0';
    gtk_widget_set_visible(state->clock, clock);
    gtk_widget_set_visible(state->friendly_name, name);
    gtk_widget_set_margin_top(
        state->notification_banner, scaled(clock || name ? 12 : 24, appearance->banner_scale));
}

/* Align both clocks to the next wall-clock second, even after a delayed tick. */
static gboolean clock_tick(gpointer data)
{
    RendererState* state = data;
    guint delay = 1000 - (g_get_real_time() % G_TIME_SPAN_SECOND) / 1000;
    state->clock_timer = g_timeout_add(delay, clock_tick, state);
    update_clocks(state);
    return G_SOURCE_REMOVE;
}

void update_overlays(void)
{
    RendererState* state = renderer_state();
    update_border();
    update_status_logo();
    gtk_widget_set_visible(
        state->notification_banner, overlays_visible(state) && state->custom_banner_timer != 0);

    if (!state->appearance.clock && !state->playlist.clock.enabled)
    {
        g_clear_handle_id(&state->clock_timer, g_source_remove);
    }
    else if (state->clock_timer == 0)
    {
        clock_tick(state);
        return;
    }
    update_clocks(state);
}

static void style_corner(GString* css, const char* name, double scale)
{
    g_string_append_printf(css, " .%s { padding: %dpx %dpx; font-size: %dpx; }", name,
        scaled(8, scale), scaled(12, scale), scaled(18, scale));
}

void apply_overlay_settings(void)
{
    RendererState* state = renderer_state();
    const DisplayAppearance* appearance = &state->appearance;
    g_autoptr(GString) css
        = g_string_new(".waiting-screen { background-color: #0b1019; }"
                       " .waiting-title { color: #f1f5fa; font-size: 54px; font-weight: 700; }"
                       " .pairing-code { font-family: monospace; letter-spacing: 4px; }"
                       " .waiting-subtitle { color: #b8c6d7; font-size: 20px; }"
                       " .waiting-details { color: #9db1c9; font-size: 15px; }"
                       " .compact .waiting-title { font-size: 28px; }"
                       " .compact .waiting-subtitle { font-size: 15px; }"
                       " .compact .waiting-details { font-size: 13px; }"
                       " .friendly-name, .clock { color: white; background: #000;"
                       " border-radius: 0; font-weight: 700; }"
                       " .clock { font-family: monospace; }");
    style_corner(css, "friendly-name", appearance->name_scale);
    style_corner(css, "clock", appearance->clock_scale);
    gtk_widget_set_margin_start(state->friendly_name, scaled(24, appearance->name_scale));
    gtk_widget_set_margin_end(state->clock, scaled(24, appearance->clock_scale));

    double banner = appearance->banner_scale;
    int margin = scaled(24, banner);
    gtk_box_set_spacing(GTK_BOX(state->notification_banner), scaled(12, banner));
    gtk_widget_set_size_request(state->banner_icon, margin, margin);
    gtk_widget_set_margin_start(state->notification_banner, margin);
    gtk_widget_set_margin_end(state->notification_banner, margin);
    g_string_append_printf(css,
        " .notification-banner { color: white; background: rgba(21, 101, 192, 0.96);"
        " border: %dpx solid rgba(255, 255, 255, 0.28);"
        " border-radius: %dpx; padding: %dpx %dpx;"
        " box-shadow: 0 %dpx %dpx rgba(0, 0, 0, 0.35);"
        " font-size: %dpx; font-weight: 700; }"
        " .notification-banner#warning { background: rgba(239, 108, 0, 0.97); }"
        " .notification-banner#critical { background: rgba(198, 40, 40, 0.96); }",
        scaled(1, banner), scaled(14, banner), scaled(14, banner), scaled(22, banner),
        scaled(8, banner), scaled(28, banner), scaled(18, banner));
    gtk_css_provider_load_from_string(state->overlay_style, css->str);
    resize_status_logo();
    gtk_widget_queue_draw(state->border);
}

static GtkWidget* create_notification_banner(RendererState* state)
{
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    state->banner_icon = gtk_drawing_area_new();
    state->banner_label = gtk_label_new("");

    gtk_drawing_area_set_draw_func(
        GTK_DRAWING_AREA(state->banner_icon), draw_alert_symbol, state, NULL);
    /* Keep messages on one line, truncating them within the screen margins. */
    gtk_label_set_single_line_mode(GTK_LABEL(state->banner_label), TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(state->banner_label), PANGO_ELLIPSIZE_END);
    gtk_label_set_justify(GTK_LABEL(state->banner_label), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(box, "notification-banner");
    gtk_box_append(GTK_BOX(box), state->banner_icon);
    gtk_box_append(GTK_BOX(box), state->banner_label);
    gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(box, GTK_ALIGN_START);
    gtk_widget_set_can_target(box, FALSE);
    return box;
}

static gboolean expire_custom_banner(gpointer user_data)
{
    (void)user_data;
    renderer_state()->custom_banner_timer = 0;
    update_overlays();
    return G_SOURCE_REMOVE;
}

gboolean webview_show_banner(const char* message, const char* severity, guint duration_seconds)
{
    RendererState* state = renderer_state();
    g_clear_handle_id(&state->custom_banner_timer, g_source_remove);
    if (message != NULL)
    {
        state->banner_severity = alert_severity(severity);
        gtk_widget_queue_draw(state->banner_icon);
        gtk_label_set_text(GTK_LABEL(state->banner_label), message);
        gtk_widget_set_name(state->notification_banner, severity != NULL ? severity : "info");
        state->custom_banner_timer
            = g_timeout_add_seconds(duration_seconds, expire_custom_banner, NULL);
    }
    update_overlays();
    return gtk_widget_get_visible(state->notification_banner);
}

static GtkWidget* create_corner_label(GtkOverlay* corners, const char* style, GtkAlign side)
{
    GtkWidget* label = gtk_label_new("");
    gtk_widget_set_can_target(label, FALSE);
    gtk_widget_add_css_class(label, style);
    gtk_widget_set_halign(label, side);
    gtk_widget_set_valign(label, GTK_ALIGN_START);
    gtk_overlay_add_overlay(corners, label);
    gtk_overlay_set_measure_overlay(corners, label, TRUE);
    return label;
}

GtkWidget* add_overlay_drawing(GtkOverlay* overlay, GtkDrawingAreaDrawFunc draw)
{
    GtkWidget* area = gtk_drawing_area_new();
    gtk_widget_set_can_target(area, FALSE);
    gtk_widget_set_visible(area, FALSE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(area), draw, renderer_state(), NULL);
    gtk_overlay_add_overlay(overlay, area);
    return area;
}

void create_overlays(GtkOverlay* overlay)
{
    RendererState* state = renderer_state();
    state->overlay_style = gtk_css_provider_new();
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),
        GTK_STYLE_PROVIDER(state->overlay_style), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    /* GTK paints overlays in insertion order. Keep the border behind the corner labels. */
    create_fullscreen_clock(overlay);
    create_border(overlay);
    create_alert_symbol(overlay);

    /* GTK measures the corner row at the taller visible label's actual height,
     * including its scaled font and padding. The banner then flows below it,
     * even when text, visibility, scale or available width changes. */
    GtkWidget* top_overlays = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget* corners = gtk_overlay_new();
    gtk_widget_set_valign(top_overlays, GTK_ALIGN_START);
    gtk_widget_set_can_target(top_overlays, FALSE);
    gtk_overlay_add_overlay(overlay, top_overlays);
    gtk_box_append(GTK_BOX(top_overlays), corners);
    state->notification_banner = create_notification_banner(state);
    gtk_box_append(GTK_BOX(top_overlays), state->notification_banner);
    state->friendly_name
        = create_corner_label(GTK_OVERLAY(corners), "friendly-name", GTK_ALIGN_START);
    gtk_label_set_ellipsize(GTK_LABEL(state->friendly_name), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(state->friendly_name), 48);
    state->clock = create_corner_label(GTK_OVERLAY(corners), "clock", GTK_ALIGN_END);

    create_status_logo(overlay);
    apply_overlay_settings();
    g_signal_connect(
        state->stack, "notify::visible-child", G_CALLBACK(visible_screen_changed), NULL);
}

/* Cancel sources before their target widgets are destroyed. */
void destroy_overlays(void)
{
    RendererState* state = renderer_state();
    destroy_border();
    g_clear_handle_id(&state->clock_timer, g_source_remove);
    g_clear_pointer(&state->clock_time, g_date_time_unref);
    g_clear_handle_id(&state->custom_banner_timer, g_source_remove);
    gtk_style_context_remove_provider_for_display(
        gdk_display_get_default(), GTK_STYLE_PROVIDER(state->overlay_style));
    g_clear_object(&state->overlay_style);
}
