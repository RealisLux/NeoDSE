/*
 * File purpose: Builds persistent corner overlays and manages custom-message banners.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

/* configure_overlays reads overlay scales and visibility before widgets are built. */
static void configure_overlays(void)
{
    RendererState* state = renderer_state();
    state->banner_scale = neodse_env_scale("NEODSE_BANNER_SCALE");
    state->friendly_name_scale = neodse_env_scale("NEODSE_FRIENDLY_NAME_SCALE");
    state->show_clock = neodse_env_visibility("NEODSE_UI_CLOCK", TRUE);
    state->clock_scale = neodse_env_scale("NEODSE_CLOCK_SCALE");
    /* The display name is shown by default when one is configured. */
    state->show_friendly_name = neodse_env_visibility("NEODSE_UI_FRIENDLY_NAME", TRUE);
    /* Banners, borders, display name and clock are hidden on status screens by default. */
    state->show_overlays_on_waiting = neodse_env_visibility(
        neodse_env_setting_name("NEODSE_UI_STATUS_OVERLAYS", "NEODSE_UI_WAITING_OVERLAYS"), FALSE);
}

/* update_clock reads wall-clock time so timezone and system-time changes are reflected. */
static gboolean update_clock(gpointer user_data)
{
    (void)user_data;
    GDateTime* now = g_date_time_new_now_local();
    if (now != NULL)
    {
        char* time = g_date_time_format(now, "%H:%M:%S");
        gtk_label_set_text(GTK_LABEL(renderer_state()->clock), time);
        g_free(time);
        g_date_time_unref(now);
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

/* scaled_banner_size applies the banner-specific scale to the native GTK
 * overlay independently from WebKit content. */
static int scaled_banner_size(int base_size)
{
    return (int)((double)base_size * renderer_state()->banner_scale + 0.5);
}

void update_overlays(void)
{
    RendererState* state = renderer_state();
    update_border();
    update_status_logo();

    GtkWidget* screen = gtk_stack_get_visible_child(GTK_STACK(state->stack));
    gboolean show = state->show_overlays_on_waiting || screen != state->waiting_view;
    gboolean clock = show && state->show_clock;
    gboolean name = show && state->show_friendly_name
        && *gtk_label_get_text(GTK_LABEL(state->friendly_name)) != '\0';
    gtk_widget_set_visible(state->clock, clock);
    gtk_widget_set_visible(state->friendly_name, name);
    gtk_widget_set_visible(state->notification_banner, show && state->custom_banner_timer != 0);
    gtk_widget_set_margin_top(
        state->notification_banner, scaled_banner_size(clock || name ? 12 : 24));
}

void install_overlay_css(const char* css)
{
    GtkCssProvider* provider = gtk_css_provider_new();
    gtk_css_provider_load_from_string(provider, css);
    gtk_style_context_add_provider_for_display(gdk_display_get_default(),
        GTK_STYLE_PROVIDER(provider), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
    g_object_unref(provider);
}

/* create_notification_banner builds the custom-message overlay above WebKit content. */
static GtkWidget* create_notification_banner(void)
{
    RendererState* state = renderer_state();
    GtkWidget* box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, scaled_banner_size(12));
    GtkWidget* icon = gtk_image_new_from_icon_name("dialog-information-symbolic");
    state->banner_label = gtk_label_new("");

    gtk_image_set_pixel_size(GTK_IMAGE(icon), scaled_banner_size(24));
    /* Keep messages on one line, truncating them within the screen margins. */
    gtk_label_set_single_line_mode(GTK_LABEL(state->banner_label), TRUE);
    gtk_label_set_ellipsize(GTK_LABEL(state->banner_label), PANGO_ELLIPSIZE_END);
    gtk_label_set_justify(GTK_LABEL(state->banner_label), GTK_JUSTIFY_CENTER);
    gtk_widget_add_css_class(box, "notification-banner");
    gtk_box_append(GTK_BOX(box), icon);
    gtk_box_append(GTK_BOX(box), state->banner_label);
    gtk_widget_set_halign(box, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(box, GTK_ALIGN_START);
    gtk_widget_set_margin_top(box, scaled_banner_size(24));
    gtk_widget_set_margin_start(box, scaled_banner_size(24));
    gtk_widget_set_margin_end(box, scaled_banner_size(24));
    gtk_widget_set_visible(box, FALSE);

    char* css = g_strdup_printf(".notification-banner {"
                                " color: white;"
                                " border: %dpx solid rgba(255, 255, 255, 0.28);"
                                " border-radius: %dpx;"
                                " padding: %dpx %dpx;"
                                " box-shadow: 0 %dpx %dpx rgba(0, 0, 0, 0.35);"
                                " font-size: %dpx;"
                                " font-weight: 700;"
                                "}"
                                ".banner-info { background: rgba(21, 101, 192, 0.96); }"
                                ".banner-warning { background: rgba(239, 108, 0, 0.97); }"
                                ".banner-critical { background: rgba(198, 40, 40, 0.96); }",
        scaled_banner_size(1), scaled_banner_size(14), scaled_banner_size(14),
        scaled_banner_size(22), scaled_banner_size(8), scaled_banner_size(28),
        scaled_banner_size(18));
    install_overlay_css(css);
    g_free(css);

    return box;
}

/* expire_custom_banner clears the active message when its original duration
 * elapses. */
static gboolean expire_custom_banner(gpointer user_data)
{
    (void)user_data;
    renderer_state()->custom_banner_timer = 0;
    update_overlays();
    return G_SOURCE_REMOVE;
}

/* webview_show_banner replaces the active message and timer on the GTK thread.
 */
void webview_show_banner(const char* message, const char* severity, guint duration_seconds)
{
    RendererState* state = renderer_state();
    g_clear_handle_id(&state->custom_banner_timer, g_source_remove);
    if (message != NULL)
    {
        gtk_label_set_text(GTK_LABEL(state->banner_label), message);
        GtkWidget* banner = state->notification_banner;
        gtk_widget_remove_css_class(banner, "banner-info");
        gtk_widget_remove_css_class(banner, "banner-warning");
        gtk_widget_remove_css_class(banner, "banner-critical");
        const char* style = "banner-info";
        if (g_strcmp0(severity, "warning") == 0)
        {
            style = "banner-warning";
        }
        else if (g_strcmp0(severity, "critical") == 0)
        {
            style = "banner-critical";
        }
        gtk_widget_add_css_class(banner, style);
        state->custom_banner_timer
            = g_timeout_add_seconds(duration_seconds, expire_custom_banner, NULL);
    }
    update_overlays();
}

/* create_overlays builds the custom banner, display name and clock once. */
void create_overlays(GtkOverlay* overlay)
{
    RendererState* state = renderer_state();
    configure_overlays();

    /* GTK measures the corner row at the taller visible label's actual height,
     * including its scaled font and padding. The banner then flows below it,
     * even when text, visibility, scale or available width changes. */
    GtkWidget* top_overlays = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    GtkWidget* corners = gtk_overlay_new();
    gtk_widget_set_valign(top_overlays, GTK_ALIGN_START);
    gtk_widget_set_can_target(top_overlays, FALSE);
    gtk_overlay_add_overlay(overlay, top_overlays);
    gtk_box_append(GTK_BOX(top_overlays), corners);
    state->notification_banner = create_notification_banner();
    gtk_widget_set_can_target(renderer_state()->notification_banner, FALSE);
    gtk_box_append(GTK_BOX(top_overlays), state->notification_banner);
    state->friendly_name = gtk_label_new("");
    gtk_widget_set_can_target(renderer_state()->friendly_name, FALSE);
    gtk_widget_add_css_class(state->friendly_name, "friendly-name");
    gtk_widget_set_halign(state->friendly_name, GTK_ALIGN_START);
    gtk_widget_set_valign(state->friendly_name, GTK_ALIGN_START);
    int friendly_margin = (int)(24.0 * state->friendly_name_scale + 0.5);
    gtk_widget_set_margin_start(state->friendly_name, friendly_margin);
    gtk_label_set_ellipsize(GTK_LABEL(state->friendly_name), PANGO_ELLIPSIZE_END);
    gtk_label_set_max_width_chars(GTK_LABEL(state->friendly_name), 48);
    gtk_widget_set_visible(state->friendly_name, FALSE);
    gtk_overlay_add_overlay(GTK_OVERLAY(corners), state->friendly_name);
    gtk_overlay_set_measure_overlay(GTK_OVERLAY(corners), state->friendly_name, TRUE);
    state->clock = gtk_label_new("");
    gtk_widget_set_can_target(state->clock, FALSE);
    gtk_widget_add_css_class(state->clock, "clock");
    gtk_widget_set_halign(state->clock, GTK_ALIGN_END);
    gtk_widget_set_valign(state->clock, GTK_ALIGN_START);
    int clock_margin = (int)(24.0 * state->clock_scale + 0.5);
    gtk_widget_set_margin_end(state->clock, clock_margin);
    gtk_widget_set_visible(state->clock, state->show_clock);
    gtk_overlay_add_overlay(GTK_OVERLAY(corners), state->clock);
    gtk_overlay_set_measure_overlay(GTK_OVERLAY(corners), state->clock, TRUE);
    if (state->show_clock)
    {
        update_clock(NULL);
        state->clock_timer = g_timeout_add_seconds(1, update_clock, NULL);
    }
    char* styles = g_strdup_printf(
        ".friendly-name, .clock { color: white; background: #000;"
        " border-radius: 0; font-weight: 700; }"
        " .friendly-name { padding: %dpx %dpx; font-size: %dpx; }"
        " .clock { padding: %dpx %dpx; font-size: %dpx; font-family: monospace; }",
        (int)(8.0 * state->friendly_name_scale + 0.5),
        (int)(12.0 * state->friendly_name_scale + 0.5),
        (int)(18.0 * state->friendly_name_scale + 0.5), (int)(8.0 * state->clock_scale + 0.5),
        (int)(12.0 * state->clock_scale + 0.5), (int)(18.0 * state->clock_scale + 0.5));
    install_overlay_css(styles);
    g_free(styles);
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
