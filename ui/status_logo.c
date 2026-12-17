/*
 * File purpose: Renders a static NeoDSE N indicating display connection health.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

#define STATUS_LOGO_HEIGHT 32
#define STATUS_LOGO_ASPECT (650.0 / 430.0)

static void draw_status_logo(
    GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer user_data)
{
    (void)area;
    RendererState* state = user_data;
    cairo_surface_t* mask = state->status_logo_mask;
    cairo_scale(cr, (double)width / cairo_image_surface_get_width(mask),
        (double)height / cairo_image_surface_get_height(mask));
    gdk_cairo_set_source_rgba(cr, &state->status_logo_color);
    cairo_mask_surface(cr, mask, 0, 0);
}

void resize_status_logo(double scale)
{
    GtkWidget* logo = renderer_state()->status_logo;
    if (logo == NULL)
    {
        return;
    }
    int margin = (int)(24.0 * scale + 0.5);
    gtk_drawing_area_set_content_width(
        GTK_DRAWING_AREA(logo), (int)(STATUS_LOGO_HEIGHT * STATUS_LOGO_ASPECT * scale + 0.5));
    gtk_drawing_area_set_content_height(
        GTK_DRAWING_AREA(logo), (int)(STATUS_LOGO_HEIGHT * scale + 0.5));
    gtk_widget_set_margin_end(logo, margin);
    gtk_widget_set_margin_bottom(logo, margin);
}
void create_status_logo(GtkOverlay* overlay)
{
    const char* path = NEODSE_ASSET_DIR "/logo-status-mask.png";
    cairo_surface_t* mask = cairo_image_surface_create_from_png(path);
    cairo_status_t status = cairo_surface_status(mask);
    if (status != CAIRO_STATUS_SUCCESS)
    {
        g_printerr("[UI] ! Cannot load %s: %s\n", path, cairo_status_to_string(status));
        cairo_surface_destroy(mask);
        return;
    }
    RendererState* state = renderer_state();
    state->status_logo_mask = mask;
    GtkWidget* logo = gtk_drawing_area_new();
    state->status_logo = logo;
    gtk_widget_set_can_target(logo, FALSE);
    gtk_widget_set_halign(logo, GTK_ALIGN_END);
    gtk_widget_set_valign(logo, GTK_ALIGN_END);
    resize_status_logo(1.0);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(logo), draw_status_logo, state, NULL);
    gtk_overlay_add_overlay(overlay, logo);
}

static const char* connection_color(const RendererState* state, GtkWidget* screen)
{
    if (screen == state->waiting_view)
    {
        return waiting_screen_color(state);
    }
    if (state->control_state == CONTROL_DISCONNECTED || state->proxy_relay_failure)
    {
        return STATUS_COLOR_CRITICAL;
    }
    if (state->proxy_content_failures != 0)
    {
        return STATUS_COLOR_WARNING;
    }
    return webview_is_ready_for_remote_content() ? STATUS_COLOR_SUCCESS : STATUS_COLOR_INFO;
}

void update_status_logo(void)
{
    RendererState* state = renderer_state();
    if (state->status_logo == NULL)
    {
        return;
    }
    GtkWidget* screen = gtk_stack_get_visible_child(GTK_STACK(state->stack));
    gtk_widget_set_visible(state->status_logo, !state->hide_logo && screen != NULL);
    if (screen != NULL)
    {
        GdkRGBA color;
        gdk_rgba_parse(&color, connection_color(state, screen));
        if (!gdk_rgba_equal(&state->status_logo_color, &color))
        {
            state->status_logo_color = color;
            gtk_widget_queue_draw(state->status_logo);
        }
    }
}
