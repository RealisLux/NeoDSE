/*
 * File purpose: Checks border pixels, input transparency, replacement, expiry, and cleanup.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "../renderer_state.h"

static RendererState state;
static int widget;
static int waiting_marker;
static int playlist_marker;
static GtkWidget* visible_screen;
static gboolean visible;
static GtkDrawingAreaDrawFunc draw;
static GSourceFunc expiry;
static GSourceFunc flash;
static gint64 monotonic_time;
static gint64 flash_due;
static guint next_timer;
static gboolean removed_timers[64];

RendererState* renderer_state(void) { return &state; }
GtkWidget* gtk_drawing_area_new(void) { return (GtkWidget*)&widget; }
GtkWidget* gtk_stack_get_visible_child(GtkStack* stack)
{
    (void)stack;
    return visible_screen;
}
void gtk_widget_set_can_target(GtkWidget* target, gboolean can_target)
{
    (void)target;
    g_assert_false(can_target);
}
void gtk_widget_set_visible(GtkWidget* target, gboolean value)
{
    (void)target;
    visible = value;
}
void gtk_widget_queue_draw(GtkWidget* target) { (void)target; }
void gtk_drawing_area_set_draw_func(
    GtkDrawingArea* area, GtkDrawingAreaDrawFunc callback, gpointer data, GDestroyNotify destroy)
{
    (void)area;
    (void)data;
    (void)destroy;
    draw = callback;
}
void gtk_overlay_add_overlay(GtkOverlay* overlay, GtkWidget* target)
{
    (void)overlay;
    g_assert_true(target == state.border);
}
guint __wrap_g_timeout_add_seconds(guint interval, GSourceFunc function, gpointer data)
{
    (void)data;
    g_assert_false(state.border_flash_enabled);
    g_assert_cmpuint(interval, >=, 1);
    g_assert_cmpuint(interval, <=, 300);
    expiry = function;
    return ++next_timer;
}
guint __wrap_g_timeout_add(guint interval, GSourceFunc function, gpointer data)
{
    (void)data;
    g_assert_cmpuint(interval, ==, 500);
    flash = function;
    flash_due = monotonic_time + interval * G_TIME_SPAN_MILLISECOND;
    return ++next_timer;
}
gint64 __wrap_g_get_monotonic_time(void) { return monotonic_time; }
gboolean __wrap_g_source_remove(guint tag)
{
    g_assert_cmpuint(tag, >, 0);
    g_assert_cmpuint(tag, <=, next_timer);
    g_assert_cmpuint(tag, <, G_N_ELEMENTS(removed_timers));
    g_assert_false(removed_timers[tag]);
    removed_timers[tag] = TRUE;
    return TRUE;
}

/* assert_pixels checks all four edges and the transparent page interior. */
static void assert_pixels(int width, int height, guint32 color)
{
    cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, width, height);
    cairo_t* cr = cairo_create(surface);
    draw(NULL, cr, width, height, NULL);
    cairo_destroy(cr);
    cairo_surface_flush(surface);
    guint32* pixels = (guint32*)cairo_image_surface_get_data(surface);
    int stride = cairo_image_surface_get_stride(surface) / (int)sizeof(guint32);
    for (int y = 0; y < height; y++)
    {
        for (int x = 0; x < width; x++)
        {
            gboolean edge = x < state.border_width || x >= width - state.border_width
                || y < state.border_width || y >= height - state.border_width;
            g_assert_cmphex(pixels[y * stride + x], ==, edge ? color : 0);
        }
    }
    cairo_surface_destroy(surface);
}

static void test_border_lifecycle(void)
{
    g_unsetenv("NEODSE_BORDER_WIDTH");
    g_unsetenv("NEODSE_BORDER_FLASH");
    create_border(NULL);
    g_assert_false(visible);
    g_assert_cmpint(state.border_width, ==, 6);
    g_assert_false(state.border_flash_enabled);
    webview_show_border("info", 1);
    g_assert_true(visible);
    assert_pixels(100, 80, 0xff1565c0);
    guint old_timer = state.border_timer;
    webview_show_border("warning", 300);
    g_assert_true(removed_timers[old_timer]);
    assert_pixels(120, 90, 0xffef6c00);
    webview_show_border("critical", 30);
    assert_pixels(100, 80, 0xffc62828);
    g_assert_cmpint(expiry(NULL), ==, G_SOURCE_REMOVE);
    g_assert_false(visible);
    g_assert_cmpuint(state.border_timer, ==, 0);
    webview_show_border("info", 1);
    old_timer = state.border_timer;
    destroy_border();
    g_assert_true(removed_timers[old_timer]);
    g_assert_cmpuint(state.border_timer, ==, 0);
}

/* test_waiting_visibility follows the banner gate without restarting the timer. */
static void test_waiting_visibility(void)
{
    create_border(NULL);
    visible_screen = state.waiting_view;
    webview_show_border("warning", 30);
    guint original_timer = state.border_timer;
    g_assert_false(visible);
    visible_screen = (GtkWidget*)&playlist_marker;
    update_border();
    g_assert_true(visible);
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    visible_screen = state.waiting_view;
    update_border();
    g_assert_false(visible);
    state.show_overlays_on_waiting = TRUE;
    update_border();
    g_assert_true(visible);
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    state.show_overlays_on_waiting = FALSE;
    update_border();
    g_assert_false(visible);
    g_assert_cmpint(expiry(NULL), ==, G_SOURCE_REMOVE);
    visible_screen = (GtkWidget*)&playlist_marker;
    update_border();
    g_assert_false(visible);
    g_assert_cmpuint(state.border_timer, ==, 0);
}

/* Dispatch a due one-shot timeout. Its callback may arm the next phase. */
static void dispatch_flash_after(guint elapsed_ms)
{
    monotonic_time += elapsed_ms * G_TIME_SPAN_MILLISECOND;
    g_assert_cmpint(monotonic_time, >=, flash_due);
    GSourceFunc callback = flash;
    flash = NULL;
    g_assert_nonnull(callback);
    g_assert_cmpint(callback(NULL), ==, G_SOURCE_REMOVE);
}

/* test_flashing checks phase, replacement, waiting visibility, expiry and teardown. */
static void test_flashing(void)
{
    g_setenv("NEODSE_BORDER_FLASH", "on", TRUE);
    create_border(NULL);
    g_unsetenv("NEODSE_BORDER_FLASH");
    g_assert_true(state.border_flash_enabled);
    webview_show_border("warning", 30);
    g_assert_true(visible);
    g_assert_cmpuint(state.border_timer, !=, 0);
    dispatch_flash_after(500);
    g_assert_false(visible);
    update_border();
    g_assert_false(visible);
    visible_screen = state.waiting_view;
    dispatch_flash_after(500);
    g_assert_false(visible);
    state.show_overlays_on_waiting = TRUE;
    update_border();
    g_assert_true(visible);
    dispatch_flash_after(500);
    g_assert_false(visible);
    state.show_overlays_on_waiting = FALSE;
    visible_screen = (GtkWidget*)&playlist_marker;
    guint original_timer = state.border_timer;
    webview_show_border("critical", 1);
    g_assert_true(visible);
    assert_pixels(100, 80, 0xffc62828);
    g_assert_true(removed_timers[original_timer]);
    g_assert_cmpuint(state.border_timer, !=, original_timer);
    dispatch_flash_after(500);
    g_assert_false(visible);
    dispatch_flash_after(500);
    g_assert_false(visible);
    g_assert_null(flash);
    g_assert_cmpuint(state.border_timer, ==, 0);
    webview_show_border("info", 30);
    original_timer = state.border_timer;
    destroy_border();
    g_assert_cmpuint(state.border_timer, ==, 0);
    g_assert_true(removed_timers[original_timer]);
}

static void test_flashing_finishes_visible_phase(void)
{
    g_setenv("NEODSE_BORDER_FLASH", "on", TRUE);
    create_border(NULL);
    g_unsetenv("NEODSE_BORDER_FLASH");
    webview_show_border("warning", 2);
    g_assert_true(visible);
    dispatch_flash_after(500);
    g_assert_false(visible);

    /* A busy main loop delays the next visible phase until 1600 ms. */
    dispatch_flash_after(1100);
    g_assert_true(visible);
    g_assert_nonnull(flash);
    g_assert_cmpint(flash_due, ==, monotonic_time + 500 * G_TIME_SPAN_MILLISECOND);
    dispatch_flash_after(500);
    g_assert_false(visible);
    g_assert_null(flash);
    g_assert_cmpuint(state.border_timer, ==, 0);
}

static void test_flash_setting(void)
{
    const char* invalid[] = { "", "yes", "true", "1", "show", "ON" };
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++)
    {
        g_setenv("NEODSE_BORDER_FLASH", invalid[i], TRUE);
        create_border(NULL);
        g_assert_false(state.border_flash_enabled);
    }
    g_setenv("NEODSE_BORDER_FLASH", "on", TRUE);
    create_border(NULL);
    g_assert_true(state.border_flash_enabled);
    g_setenv("NEODSE_BORDER_FLASH", "off", TRUE);
    create_border(NULL);
    g_assert_false(state.border_flash_enabled);
    webview_show_border("info", 1);
    g_assert_true(visible);
    destroy_border();
    g_unsetenv("NEODSE_BORDER_FLASH");
}

static void test_border_width(void)
{
    const char* invalid[] = { "", "0", "65", "-1", "2.5", "12px", "99999999999999999999" };
    for (guint i = 0; i < G_N_ELEMENTS(invalid); i++)
    {
        g_setenv("NEODSE_BORDER_WIDTH", invalid[i], TRUE);
        create_border(NULL);
        g_assert_cmpint(state.border_width, ==, 6);
    }
    g_setenv("NEODSE_BORDER_WIDTH", "4", TRUE);
    create_border(NULL);
    g_assert_cmpint(state.border_width, ==, 4);
    webview_show_border("critical", 1);
    assert_pixels(100, 80, 0xffc62828);
    destroy_border();
    g_unsetenv("NEODSE_BORDER_WIDTH");
}

int main(int argc, char** argv)
{
    g_test_init(&argc, &argv, NULL);
    state.stack = (GtkWidget*)&widget;
    state.waiting_view = (GtkWidget*)&waiting_marker;
    visible_screen = (GtkWidget*)&playlist_marker;
    g_test_add_func("/border/lifecycle", test_border_lifecycle);
    g_test_add_func("/border/waiting-visibility", test_waiting_visibility);
    g_test_add_func("/border/flashing", test_flashing);
    g_test_add_func(
        "/border/flashing-finishes-visible-phase", test_flashing_finishes_visible_phase);
    g_test_add_func("/border/flash-setting", test_flash_setting);
    g_test_add_func("/border/width", test_border_width);
    return g_test_run();
}
