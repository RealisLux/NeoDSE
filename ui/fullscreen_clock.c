/*
 * File purpose: Draws the scheduled local clock above the playlist and below alerts.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

/* All supported intervals divide a day. Include yesterday's last window when
 * the offset and duration carry it across midnight. */
static gboolean clock_due(const FullscreenClock* clock, GDateTime* now)
{
    int minutes = g_date_time_get_hour(now) * 60 + g_date_time_get_minute(now);
    int elapsed = (minutes + 1440 - clock->offset_minutes) % clock->interval_minutes;
    return elapsed * 60 + g_date_time_get_second(now) < clock->duration_seconds;
}

gboolean update_fullscreen_clock(RendererState* state, GDateTime* now)
{
    GtkWidget* screen = gtk_stack_get_visible_child(GTK_STACK(state->stack));
    gboolean visible = state->fullscreen_clock.enabled && now != NULL && screen != NULL
        && screen != state->waiting_view && clock_due(&state->fullscreen_clock, now);
    g_clear_pointer(&state->clock_time, g_date_time_unref);
    if (visible)
    {
        state->clock_time = g_date_time_ref(now);
        gtk_widget_queue_draw(state->clock_overlay);
    }
    gtk_widget_set_visible(state->clock_overlay, visible);
    return visible;
}

/* Fit the same layout to portrait and landscape outputs without reflowing WebKit. */
static void draw_line(cairo_t* cr, const char* text, double center_x, double center_y,
    double max_width, double max_height)
{
    g_autoptr(PangoLayout) layout = pango_cairo_create_layout(cr);
    g_autoptr(PangoFontDescription) font = pango_font_description_from_string("Monospace Bold 96");
    pango_layout_set_font_description(layout, font);
    pango_layout_set_text(layout, text, -1);
    PangoRectangle logical;
    pango_layout_get_pixel_extents(layout, NULL, &logical);
    double scale = MIN(max_width / MAX(1, logical.width), max_height / MAX(1, logical.height));
    cairo_save(cr);
    cairo_translate(cr, center_x, center_y);
    cairo_scale(cr, scale, scale);
    cairo_move_to(cr, -logical.width / 2.0 - logical.x, -logical.height / 2.0 - logical.y);
    pango_cairo_show_layout(cr, layout);
    cairo_restore(cr);
}

static void draw_clock(GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer data)
{
    (void)area;
    const RendererState* state = data;
    GDateTime* now = state->clock_time;
    if (now == NULL)
    {
        return;
    }
    cairo_set_source_rgb(cr, 0, 0, 0);
    cairo_paint(cr);
    cairo_set_source_rgb(cr, 1, 1, 1);
    g_autofree char* time
        = g_date_time_format(now, state->fullscreen_clock.seconds ? "%H:%M:%S" : "%H:%M");
    double size = MIN(width * (state->fullscreen_clock.seconds ? 0.22 : 0.35), height * 0.44);
    double center = height / 2.0;
    if (state->fullscreen_clock.date)
    {
        center -= size * 0.18;
        g_autofree char* date = g_date_time_format(now, "%F");
        draw_line(cr, date, width / 2.0, center + size * 0.64, width * 0.48, size * 0.32);
    }
    draw_line(cr, time, width / 2.0, center, width * 0.88, size);
}

void create_fullscreen_clock(GtkOverlay* overlay)
{
    RendererState* state = renderer_state();
    GtkWidget* clock = gtk_drawing_area_new();
    state->clock_overlay = clock;
    gtk_widget_set_can_target(clock, FALSE);
    gtk_widget_set_visible(clock, FALSE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(clock), draw_clock, state, NULL);
    gtk_overlay_add_overlay(overlay, clock);
}
