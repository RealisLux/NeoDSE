/*
 * File purpose: Draws a configurable, input-transparent screen border above WebKit.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

#define BORDER_FLASH_INTERVAL_MS 500

/* Fill only the screen edges, leaving the page geometry unchanged. */
static void draw_border(
    GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer user_data)
{
    (void)area;
    const RendererState* state = user_data;
    double inset = MIN(state->appearance.border_width, MIN(width, height) / 2.0);
    gdk_cairo_set_source_rgba(cr, &state->border_color);
    cairo_rectangle(cr, 0, 0, width, height);
    cairo_rectangle(cr, inset, inset, width - 2 * inset, height - 2 * inset);
    cairo_set_fill_rule(cr, CAIRO_FILL_RULE_EVEN_ODD);
    cairo_fill(cr);
}

void create_border(GtkOverlay* overlay)
{
    renderer_state()->border = add_overlay_drawing(overlay, draw_border);
}

/* A single timer and visibility decision keep the edge and symbol in phase. */
void update_border(void)
{
    RendererState* state = renderer_state();
    gboolean visible
        = state->border_timer != 0 && state->border_flash_visible && overlays_visible(state);
    gtk_widget_set_visible(state->border, visible);
    gtk_widget_set_visible(state->alert_symbol, visible && state->appearance.alert_symbol);
}

/* Expiry hides the border and its symbol independently of the banner. */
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

/* Cancel the active timer before replacement or renderer teardown. */
void destroy_border(void) { g_clear_handle_id(&renderer_state()->border_timer, g_source_remove); }

/* A new alert replaces both the color and expiry on the GTK owner thread. */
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
    gtk_widget_queue_draw(state->alert_symbol);
    state->border_flash_deadline = g_get_monotonic_time() + duration_seconds * G_TIME_SPAN_SECOND;
    state->border_timer = state->appearance.border_flash
        ? g_timeout_add(BORDER_FLASH_INTERVAL_MS, flash_border, NULL)
        : g_timeout_add_seconds(duration_seconds, expire_border, NULL);
    update_border();
    return gtk_widget_get_visible(state->border);
}

/* Changing the flash setting keeps the original expiry. */
void reschedule_border(void)
{
    RendererState* state = renderer_state();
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
        state->border_timer = state->appearance.border_flash
            ? g_timeout_add(MIN(ms, BORDER_FLASH_INTERVAL_MS), flash_border, NULL)
            : g_timeout_add(ms, expire_border, NULL);
    }
}
