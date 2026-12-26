/*
 * File purpose: Draws a configurable, input-transparent screen border above WebKit.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

#define BORDER_FLASH_INTERVAL_MS 500

/* draw_border fills only the screen edges, leaving content geometry unchanged. */
static void draw_border(
    GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer user_data)
{
    (void)area;
    (void)user_data;
    RendererState* state = renderer_state();
    double inset = MIN(state->border_width, MIN(width, height) / 2.0);
    gdk_cairo_set_source_rgba(cr, &state->border_color);
    cairo_rectangle(cr, 0, 0, width, height);
    cairo_rectangle(cr, inset, inset, width - 2 * inset, height - 2 * inset);
    cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD);
    cairo_fill(cr);
}

void create_border(GtkOverlay* overlay)
{
    RendererState* state = renderer_state();
    state->border_width = 6;
    state->border_flash_enabled = FALSE;
    state->border = gtk_drawing_area_new();
    gtk_widget_set_can_target(state->border, FALSE);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(state->border), draw_border, NULL, NULL);
    gtk_widget_set_visible(state->border, FALSE);
    gtk_overlay_add_overlay(overlay, state->border);
}

/* A single timer and visibility decision keep the edge and symbol in phase. */
void update_border(void)
{
    RendererState* state = renderer_state();
    if (state->border == NULL)
    {
        return;
    }
    gboolean visible
        = state->border_timer != 0 && state->border_flash_visible && overlays_visible(state);
    gtk_widget_set_visible(state->border, visible);
    if (state->alert_symbol != NULL)
    {
        gtk_widget_set_visible(state->alert_symbol, visible && !state->hide_symbol);
    }
}

/* expire_border hides the highlight without disturbing other overlays. */
static gboolean expire_border(gpointer user_data)
{
    (void)user_data;
    renderer_state()->border_timer = 0;
    update_border();
    return G_SOURCE_REMOVE;
}

/* Check expiry at phase boundaries so a visible flash can finish. */
static gboolean flash_border(gpointer user_data)
{
    RendererState* state = renderer_state();
    if (g_get_monotonic_time() >= state->border_flash_deadline)
    {
        return expire_border(user_data);
    }
    state->border_flash_visible = !state->border_flash_visible;
    update_border();
    /* A repeating timeout can reuse the main loop's pre-dispatch timestamp. */
    state->border_timer = g_timeout_add(BORDER_FLASH_INTERVAL_MS, flash_border, NULL);
    return G_SOURCE_REMOVE;
}

/* destroy_border removes the active timer before replacement or renderer teardown. */
void destroy_border(void) { g_clear_handle_id(&renderer_state()->border_timer, g_source_remove); }

/* webview_show_border replaces both the color and expiry on the GTK owner thread. */
gboolean webview_show_border(const char* severity, guint duration_seconds)
{
    RendererState* state = renderer_state();
    destroy_border();
    state->border_flash_visible = TRUE;
    state->border_severity = alert_severity(severity);
    /* Match the banner palette: info blue, warning orange, critical red. */
    static const char* const colors[] = {
        [ALERT_INFO] = "#1565c0",
        [ALERT_WARNING] = "#ef6c00",
        [ALERT_CRITICAL] = "#c62828",
    };
    gdk_rgba_parse(&state->border_color, colors[state->border_severity]);
    gtk_widget_queue_draw(state->border);
    if (state->alert_symbol != NULL)
    {
        gtk_widget_queue_draw(state->alert_symbol);
    }
    state->border_flash_deadline = g_get_monotonic_time() + duration_seconds * G_TIME_SPAN_SECOND;
    if (state->border_flash_enabled)
    {
        state->border_timer = g_timeout_add(BORDER_FLASH_INTERVAL_MS, flash_border, NULL);
    }
    else
    {
        state->border_timer = g_timeout_add_seconds(duration_seconds, expire_border, NULL);
    }
    update_border();
    return gtk_widget_get_visible(state->border);
}

void apply_border_settings(const DisplayAppearance* v)
{
    RendererState* state = renderer_state();
    state->hide_symbol = !v->alert_symbol;
    state->border_width = v->border_width;
    gtk_widget_queue_draw(state->border);
    if (state->border_flash_enabled == v->border_flash)
    {
        return;
    }
    state->border_flash_enabled = v->border_flash;
    if (state->border_timer == 0)
    {
        return;
    }
    destroy_border();
    gint64 remaining = state->border_flash_deadline - g_get_monotonic_time();
    state->border_flash_visible = TRUE;
    if (remaining > 0)
    {
        guint ms = (guint)((remaining + 999) / 1000);
        state->border_timer
            = g_timeout_add(v->border_flash ? MIN(ms, BORDER_FLASH_INTERVAL_MS) : ms,
                v->border_flash ? flash_border : expire_border, NULL);
    }
}
