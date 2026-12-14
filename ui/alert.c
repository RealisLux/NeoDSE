/*
 * File purpose: Draws severity symbols for timed GTK banners and screen borders.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

AlertSeverity alert_severity(const char* severity)
{
    if (g_strcmp0(severity, "critical") == 0)
    {
        return ALERT_CRITICAL;
    }
    return g_strcmp0(severity, "warning") == 0 ? ALERT_WARNING : ALERT_INFO;
}

/* Use the same silhouette in the banner and at a distance across the room. */
static void symbol_path(cairo_t* cr, AlertSeverity severity)
{
    if (severity == ALERT_INFO)
    {
        cairo_arc(cr, 0, 0, 42, 0, 2 * G_PI);
    }
    else if (severity == ALERT_WARNING)
    {
        cairo_move_to(cr, -44, 37);
        cairo_line_to(cr, -4, -35);
        cairo_curve_to(cr, -2, -39, 2, -39, 4, -35);
        cairo_line_to(cr, 44, 37);
        cairo_curve_to(cr, 46, 41, 44, 43, 40, 43);
        cairo_line_to(cr, -40, 43);
        cairo_curve_to(cr, -44, 43, -46, 41, -44, 37);
    }
    else
    {
        cairo_move_to(cr, -17, -42);
        cairo_line_to(cr, 17, -42);
        cairo_line_to(cr, 42, -17);
        cairo_line_to(cr, 42, 17);
        cairo_line_to(cr, 17, 42);
        cairo_line_to(cr, -17, 42);
        cairo_line_to(cr, -42, 17);
        cairo_line_to(cr, -42, -17);
    }
    cairo_close_path(cr);
}

void draw_alert_symbol(GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer data)
{
    const RendererState* state = data;
    gboolean banner = GTK_WIDGET(area) == state->banner_icon;
    AlertSeverity severity = banner ? state->banner_severity : state->border_severity;
    if (severity == ALERT_NONE)
    {
        return;
    }

    double scale = MIN(width, height) / 100.0;
    cairo_translate(cr, width / 2.0, height / 2.0);
    cairo_scale(cr, scale, scale);
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    cairo_set_line_join(cr, CAIRO_LINE_JOIN_ROUND);
    symbol_path(cr, severity);
    if (banner)
    {
        cairo_set_source_rgb(cr, 1, 1, 1);
        cairo_set_line_width(cr, 8);
    }
    else
    {
        /* The status artwork's dark panel and light accents work over both
         * bright pages and dark dashboards. Leave the surrounding page clear. */
        static const char* const accents[] = {
            [ALERT_INFO] = STATUS_COLOR_INFO,
            [ALERT_WARNING] = STATUS_COLOR_WARNING,
            [ALERT_CRITICAL] = STATUS_COLOR_CRITICAL,
        };
        GdkRGBA accent;
        gdk_rgba_parse(&accent, accents[severity]);
        cairo_set_source_rgba(cr, 0.08, 0.12, 0.18, 0.68);
        cairo_fill_preserve(cr);
        cairo_set_line_width(cr, 10);
        cairo_stroke_preserve(cr);
        cairo_set_source_rgba(cr, accent.red, accent.green, accent.blue, 0.95);
        cairo_set_line_width(cr, 5);
    }
    cairo_stroke(cr);

    /* Invert the exclamation mark for the information symbol. */
    if (severity == ALERT_INFO)
    {
        cairo_scale(cr, 1, -1);
    }
    else if (severity == ALERT_WARNING)
    {
        cairo_translate(cr, 0, 10);
        cairo_scale(cr, 0.85, 0.85);
    }
    cairo_set_source_rgba(cr, 1, 1, 1, banner ? 1 : 0.94);
    cairo_set_line_width(cr, banner ? 11 : 9);
    cairo_move_to(cr, 0, -20);
    cairo_line_to(cr, 0, 4);
    cairo_stroke(cr);
    cairo_arc(cr, 0, 20, banner ? 6 : 5, 0, 2 * G_PI);
    cairo_fill(cr);
}

/* Allocate just the symbol, including on large or rotated outputs. */
static gboolean position_symbol(
    GtkOverlay* overlay, GtkWidget* child, GdkRectangle* bounds, gpointer data)
{
    if (child != data)
    {
        return FALSE;
    }
    int width = gtk_widget_get_width(GTK_WIDGET(overlay));
    int height = gtk_widget_get_height(GTK_WIDGET(overlay));
    int size = MAX(1, MIN(width, height) / 5);
    *bounds = (GdkRectangle) { (width - size) / 2, (height - size) / 2, size, size };
    return TRUE;
}

void create_alert_symbol(GtkOverlay* overlay)
{
    if (!neodse_env_visibility("NEODSE_UI_ALERT_SYMBOL", TRUE))
    {
        return;
    }
    RendererState* state = renderer_state();
    GtkWidget* symbol = gtk_drawing_area_new();
    state->alert_symbol = symbol;
    gtk_widget_set_can_target(symbol, FALSE);
    gtk_widget_set_visible(symbol, FALSE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(symbol), draw_alert_symbol, state, NULL);
    gtk_overlay_add_overlay(overlay, symbol);
    g_signal_connect(overlay, "get-child-position", G_CALLBACK(position_symbol), symbol);
}
