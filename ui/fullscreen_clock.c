/*
 * File purpose: Draws the scheduled local clock above the playlist and below alerts.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

/* Anchor each interval to the offset, including offsets larger than the
 * interval at the beginning of the day. */
static gboolean clock_due(const FullscreenClock* clock, GDateTime* now)
{
    int minutes = g_date_time_get_hour(now) * 60 + g_date_time_get_minute(now);
    int elapsed = (minutes + 1440 - clock->offset_minutes) % clock->interval_minutes;
    return elapsed * 60 + g_date_time_get_second(now) < clock->duration_seconds;
}

gboolean update_fullscreen_clock(RendererState* state, GDateTime* now)
{
    GtkWidget* screen = gtk_stack_get_visible_child(GTK_STACK(state->stack));
    gboolean visible = state->playlist.clock.enabled && now != NULL && screen != NULL
        && screen != state->waiting_view && clock_due(&state->playlist.clock, now);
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
    double max_width, double max_height, const char* face)
{
    g_autoptr(PangoLayout) layout = pango_cairo_create_layout(cr);
    g_autoptr(PangoFontDescription) font = pango_font_description_from_string(face);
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
    /* Keep everything outside the panel transparent. Use more of the available
     * width on portrait screens and limit the height on ultrawide ones. */
    double w = MIN(CLAMP(height * 0.60, width * 0.60, width * 0.88), height * 1.20);
    double h = w * 0.40;
    double x = width / 2.0, y = height / 2.0;
    double dx = w / 2.0, dy = h / 2.0, r = h * 0.10;
    cairo_arc(cr, x + dx - r, y - dy + r, r, -G_PI_2, 0);
    cairo_arc(cr, x + dx - r, y + dy - r, r, 0, G_PI_2);
    cairo_arc(cr, x - dx + r, y + dy - r, r, G_PI_2, G_PI);
    cairo_arc(cr, x - dx + r, y - dy + r, r, G_PI, 3 * G_PI_2);
    cairo_close_path(cr);
    cairo_set_source_rgba(cr, 0.04, 0.08, 0.15, 0.75);
    cairo_fill_preserve(cr);
    cairo_set_line_width(cr, MAX(1.0, h * 0.005));
    cairo_set_source_rgba(cr, 1, 1, 1, 0.24);
    cairo_stroke(cr);

    g_autofree char* time = g_date_time_format(now, "%H:%M:%S");
    g_autofree char* date = g_date_time_format(now, "%F");
    cairo_set_source_rgb(cr, 1, 1, 1);
    draw_line(cr, time, x, y - h * 0.12, w * 0.86, h * 0.55, "Monospace Bold 96");
    cairo_set_source_rgb(cr, 0.80, 0.88, 1);
    draw_line(cr, date, x, y + h * 0.24, w * 0.72, h * 0.23, "Sans 96");
}

void create_fullscreen_clock(GtkOverlay* overlay)
{
    renderer_state()->clock_overlay = add_overlay_drawing(overlay, draw_clock);
}
