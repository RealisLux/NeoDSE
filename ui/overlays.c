/*
 * File purpose: Builds persistent corner overlays and manages custom-message banners.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

/* update_clock reads wall-clock time so timezone and system-time changes are reflected. */
static gboolean update_clock(gpointer user_data)
{
    g_autoptr(GDateTime) now = g_date_time_new_now_local();
    if (now != NULL)
    {
        g_autofree char* time = g_date_time_format(now, "%H:%M:%S");
        gtk_label_set_text(GTK_LABEL(user_data), time);
    }
    return G_SOURCE_CONTINUE;
}

/* visible_screen_changed re-evaluates overlay visibility when the stack changes screen. */
static void visible_screen_changed(GObject* stack, GParamSpec* property, gpointer user_data)
{
    (void)stack;
    (void)property;
    (void)user_data;
    update_overlays();
}

static int scaled(int pixels, double scale) { return (int)(pixels * scale + 0.5); }

void update_overlays(void)
{
    RendererState* state = renderer_state();
    update_border();
    update_status_logo();

    gboolean show = overlays_visible(state);
    gboolean clock = show && state->show_clock;
    gboolean name = show && state->show_friendly_name
        && *gtk_label_get_text(GTK_LABEL(state->friendly_name)) != '\0';
    gtk_widget_set_visible(state->clock, clock);
    gtk_widget_set_visible(state->friendly_name, name);
    gtk_widget_set_visible(state->notification_banner, show && state->custom_banner_timer != 0);
    gtk_widget_set_margin_top(
        state->notification_banner, scaled(clock || name ? 12 : 24, state->banner_scale));
}

void install_overlay_css(const char* css)
{
    GtkCssProvider* provider = gtk_css_provider_new();
    gtk_css_provider_load_from_string(provider, css);
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),
        GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);
}

static GtkWidget* create_notification_banner(RendererState* state)
{
    double scale = state->banner_scale;
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, scaled(12, scale));
    state->banner_icon = gtk_drawing_area_new();
    state->banner_label = gtk_label_new("");

    gtk_widget_set_size_request(state->banner_icon, scaled(24, scale), scaled(24, scale));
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
    gtk_widget_set_margin_start(box, scaled(24, scale));
    gtk_widget_set_margin_end(box, scaled(24, scale));
    gtk_widget_set_can_target(box, FALSE);

    g_autofree char* css
        = g_strdup_printf(".notification-banner {"
                          " color: white; background: rgba(21, 101, 192, 0.96);"
                          " border: %dpx solid rgba(255, 255, 255, 0.28);"
                          " border-radius: %dpx;"
                          " padding: %dpx %dpx;"
                          " box-shadow: 0 %dpx %dpx rgba(0, 0, 0, 0.35);"
                          " font-size: %dpx;"
                          " font-weight: 700;"
                          "}"
                          ".notification-banner#warning { background: rgba(239, 108, 0, 0.97); }"
                          ".notification-banner#critical { background: rgba(198, 40, 40, 0.96); }",
            scaled(1, scale), scaled(14, scale), scaled(14, scale), scaled(22, scale),
            scaled(8, scale), scaled(28, scale), scaled(18, scale));
    install_overlay_css(css);
    return box;
}

static gboolean expire_custom_banner(gpointer user_data)
{
    (void)user_data;
    renderer_state()->custom_banner_timer = 0;
    update_overlays();
    return G_SOURCE_REMOVE;
}

void webview_show_banner(const char* message, const char* severity, guint duration_seconds)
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

void create_overlays(GtkOverlay* overlay)
{
    RendererState* state = renderer_state();
    state->banner_scale = neodse_env_scale("NEODSE_BANNER_SCALE");
    double name_scale = neodse_env_scale("NEODSE_FRIENDLY_NAME_SCALE");
    double clock_scale = neodse_env_scale("NEODSE_CLOCK_SCALE");
    state->show_clock = neodse_env_visibility("NEODSE_UI_CLOCK", TRUE);
    state->show_friendly_name = neodse_env_visibility("NEODSE_UI_FRIENDLY_NAME", TRUE);
    state->show_overlays_on_waiting = neodse_env_visibility(
        neodse_env_setting_name("NEODSE_UI_STATUS_OVERLAYS", "NEODSE_UI_WAITING_OVERLAYS"), FALSE);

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
    gtk_widget_set_margin_start(state->friendly_name, scaled(24, name_scale));
    gtk_label_set_ellipsize(GTK_LABEL(state->friendly_name), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(state->friendly_name), 48);
    state->clock = create_corner_label(GTK_OVERLAY(corners), "clock", GTK_ALIGN_END);
    gtk_widget_set_margin_end(state->clock, scaled(24, clock_scale));
    if (state->show_clock)
    {
        update_clock(state->clock);
        state->clock_timer = g_timeout_add_seconds(1, update_clock, state->clock);
    }
    g_autofree char* styles = g_strdup_printf(
        ".friendly-name, .clock { color: white; background: #000;"
        " border-radius: 0; font-weight: 700; }"
        " .friendly-name { padding: %dpx %dpx; font-size: %dpx; }"
        " .clock { padding: %dpx %dpx; font-size: %dpx; font-family: monospace; }",
        scaled(8, name_scale), scaled(12, name_scale), scaled(18, name_scale),
        scaled(8, clock_scale), scaled(12, clock_scale), scaled(18, clock_scale));
    install_overlay_css(styles);
    g_signal_connect(
        state->stack, "notify::visible-child", G_CALLBACK(visible_screen_changed), NULL);
}

/* Cancel sources before their target widgets are destroyed. */
void destroy_overlays(void)
{
    destroy_border();
    RendererState* state = renderer_state();
    g_clear_handle_id(&state->clock_timer, g_source_remove);
    g_clear_handle_id(&state->custom_banner_timer, g_source_remove);
}
