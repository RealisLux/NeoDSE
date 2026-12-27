/*
 * File purpose: Checks borders, alert symbols and scheduled clock overlays.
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
static gboolean symbol_visible;
static gboolean banner_visible;
static int banner_marker;
static int symbol_marker;
static int icon_marker;
static int clock_marker;
static int corner_marker;
static gboolean clock_visible;
static gboolean corner_visible;
static GDateTime* wall_time;
static GtkDrawingAreaDrawFunc draw;
static GSourceFunc expiry;
static GSourceFunc flash;
static gint64 monotonic_time;
static gint64 flash_due;
static guint next_timer;
static gboolean removed_timers[64];

RendererState* renderer_state(void) { return &state; }
GDateTime* __wrap_g_date_time_new_now_local(void)
{
    return wall_time ? g_date_time_ref(wall_time) : NULL;
}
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
    if (target == (GtkWidget*)&clock_marker)
    {
        clock_visible = value;
    }
    else if (target == (GtkWidget*)&corner_marker)
    {
        corner_visible = value;
    }
    else if (target == state.border)
    {
        visible = value;
    }
    else if (target == state.alert_symbol && target != NULL)
    {
        symbol_visible = value;
    }
    else if (target == state.notification_banner && target != NULL)
    {
        banner_visible = value;
    }
}
gboolean gtk_widget_get_visible(GtkWidget* target)
{
    g_assert_true(target == state.border || target == state.notification_banner);
    return target == state.border ? visible : banner_visible;
}
void update_status_logo(void) { }
void gtk_widget_set_margin_top(GtkWidget* target, int margin)
{
    (void)target;
    (void)margin;
}
void gtk_widget_set_name(GtkWidget* target, const char* name)
{
    (void)target;
    (void)name;
}
void gtk_label_set_text(GtkLabel* label, const char* text)
{
    (void)label;
    (void)text;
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
    g_assert_cmpuint(interval, >=, 1);
    g_assert_cmpuint(interval, <=, 300);
    expiry = function;
    return ++next_timer;
}
guint __wrap_g_timeout_add(guint interval, GSourceFunc function, gpointer data)
{
    if (data == &state)
    {
        g_assert_cmpuint(interval, >=, 1);
        g_assert_cmpuint(interval, <=, 1000);
        return ++next_timer;
    }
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
    g_assert_false(webview_show_border("warning", 30));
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
    create_border(NULL);
    apply_border_settings(
        &(DisplayAppearance) { .border_width = 6, .border_flash = TRUE, .alert_symbol = TRUE });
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
    create_border(NULL);
    apply_border_settings(
        &(DisplayAppearance) { .border_width = 6, .border_flash = TRUE, .alert_symbol = TRUE });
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
    create_border(NULL);
    webview_show_border("info", 10);
    gint64 deadline = state.border_flash_deadline;
    guint original = state.border_timer;
    apply_border_settings(
        &(DisplayAppearance) { .border_width = 6, .border_flash = TRUE, .alert_symbol = TRUE });
    g_assert_true(removed_timers[original]);
    g_assert_true(state.border_flash_enabled);
    g_assert_cmpint(state.border_flash_deadline, ==, deadline);
    destroy_border();
}

static void test_border_width(void)
{
    create_border(NULL);
    apply_border_settings(&(DisplayAppearance) { .border_width = 4, .alert_symbol = TRUE });
    g_assert_cmpint(state.border_width, ==, 4);
    webview_show_border("critical", 1);
    assert_pixels(100, 80, 0xffc62828);
    destroy_border();
}

static void assert_border_and_symbol(gboolean expected)
{
    g_assert_cmpint(visible, ==, expected);
    g_assert_cmpint(symbol_visible, ==, expected);
}

static void test_alert_symbol(void)
{
    create_border(NULL);
    state.alert_symbol = (GtkWidget*)&symbol_marker;
    state.notification_banner = (GtkWidget*)&banner_marker;
    state.banner_icon = (GtkWidget*)&icon_marker;

    /* A higher-severity banner cannot start or recolor the center symbol. */
    g_assert_true(webview_show_banner("Outage", "critical", 30));
    GSourceFunc expire_banner = expiry;
    g_assert_true(banner_visible);
    assert_border_and_symbol(FALSE);
    g_assert_true(webview_show_border("info", 30));
    GSourceFunc expire_border = expiry;
    guint original_timer = state.border_timer;
    g_assert_cmpint(state.border_severity, ==, ALERT_INFO);
    g_assert_cmpint(state.banner_severity, ==, ALERT_CRITICAL);
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(expire_banner(NULL), ==, G_SOURCE_REMOVE);
    g_assert_false(banner_visible);
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    assert_border_and_symbol(TRUE);

    visible_screen = state.waiting_view;
    g_assert_false(webview_show_banner("Hidden", "info", 30));
    g_assert_false(banner_visible);
    assert_border_and_symbol(FALSE);
    state.show_overlays_on_waiting = TRUE;
    update_overlays();
    g_assert_true(banner_visible);
    webview_show_banner(NULL, NULL, 0);
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(expire_border(NULL), ==, G_SOURCE_REMOVE);
    assert_border_and_symbol(FALSE);
    state.show_overlays_on_waiting = FALSE;
    visible_screen = (GtkWidget*)&playlist_marker;

    /* Banner changes between flashes must preserve the hidden phase. */
    state.border_flash_enabled = TRUE;
    webview_show_border("warning", 30);
    assert_border_and_symbol(TRUE);
    dispatch_flash_after(500);
    assert_border_and_symbol(FALSE);
    original_timer = state.border_timer;
    webview_show_banner("Maintenance", "info", 30);
    guint banner_timer = state.custom_banner_timer;
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    assert_border_and_symbol(FALSE);
    g_assert_true(banner_visible);
    dispatch_flash_after(500);
    assert_border_and_symbol(TRUE);
    dispatch_flash_after(500);
    assert_border_and_symbol(FALSE);
    webview_show_border("critical", 1);
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(state.border_severity, ==, ALERT_CRITICAL);
    dispatch_flash_after(500);
    assert_border_and_symbol(FALSE);
    dispatch_flash_after(500);
    assert_border_and_symbol(FALSE);
    g_assert_cmpuint(state.border_timer, ==, 0);
    g_assert_true(banner_visible);
    g_assert_cmpuint(state.custom_banner_timer, ==, banner_timer);
    webview_show_banner(NULL, NULL, 0);
    state.border_flash_enabled = FALSE;
    state.notification_banner = NULL;
    state.banner_icon = NULL;
    webview_show_border("critical", 1);
    DisplayAppearance v = { .border_width = 6, .alert_symbol = FALSE };
    apply_border_settings(&v);
    update_border();
    g_assert_true(visible);
    g_assert_false(symbol_visible);
    v.alert_symbol = TRUE;
    apply_border_settings(&v);
    update_border();
    assert_border_and_symbol(TRUE);
    state.alert_symbol = NULL;
    g_assert_cmpint(expiry(NULL), ==, G_SOURCE_REMOVE);
}

static void test_symbol_pixels(void)
{
    guint32 accents[] = { 0, 0x6fa5fe, 0xeeab4e, 0xed6464 };
    for (AlertSeverity severity = ALERT_INFO; severity <= ALERT_CRITICAL; severity++)
    {
        state.border_severity = severity;
        cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 100, 100);
        cairo_t* cr = cairo_create(surface);
        draw_alert_symbol((GtkDrawingArea*)&symbol_marker, cr, 100, 100, &state);
        cairo_destroy(cr);
        cairo_surface_flush(surface);
        guint32* pixels = (guint32*)cairo_image_surface_get_data(surface);
        int stride = cairo_image_surface_get_stride(surface) / (int)sizeof(guint32);
        g_assert_cmphex(pixels[0], ==, 0);
        guint32 panel = pixels[60 * stride + 62] >> 24;
        g_assert_cmpuint(panel, >, 0);
        g_assert_cmpuint(panel, <, 255);
        /* Distinguish the octagon's top corner and the triangle's narrow top. */
        g_assert_cmpint(pixels[5 * stride + 31] != 0, ==, severity == ALERT_CRITICAL);
        g_assert_cmpint(pixels[32 * stride + 20] == 0, ==, severity == ALERT_WARNING);
        int edge = severity == ALERT_WARNING ? 93 : 92;
        guint32 rim = pixels[edge * stride + 50];
        for (int shift = 0; shift < 24; shift += 8)
        {
            int channel = (rim >> shift) & 255;
            int expected = (accents[severity] >> shift) & 255;
            g_assert_cmpint(ABS(channel - expected), <, 16);
        }
        cairo_surface_destroy(surface);
    }
    state.border_severity = ALERT_NONE;
}

static void assert_clock(int hour, int minute, int second, gboolean expected)
{
    wall_time = g_date_time_new_utc(2026, 1, 1, hour, minute, second);
    update_overlays();
    g_clear_pointer(&wall_time, g_date_time_unref);
    g_assert_cmpint(clock_visible, ==, expected);
    g_assert_cmpint(state.clock_time != NULL, ==, expected);
    g_assert_cmpint(corner_visible, ==, state.show_clock && !expected);
}

static void test_fullscreen_clock(void)
{
    state.clock_overlay = (GtkWidget*)&clock_marker;
    state.clock = (GtkWidget*)&corner_marker;
    state.show_clock = TRUE;
    state.playlist.clock = (FullscreenClock) { .interval_minutes = 60, .duration_seconds = 15 };
    assert_clock(10, 0, 0, FALSE);
    state.playlist.clock.enabled = TRUE;
    assert_clock(9, 59, 59, FALSE);
    assert_clock(10, 0, 0, TRUE);
    assert_clock(10, 0, 14, TRUE);
    assert_clock(10, 0, 15, FALSE);
    assert_clock(10, 0, 7, TRUE);
    state.show_overlays_on_waiting = TRUE;
    visible_screen = state.waiting_view;
    assert_clock(10, 0, 8, FALSE);
    visible_screen = (GtkWidget*)&playlist_marker;
    state.show_clock = FALSE;
    state.show_overlays_on_waiting = FALSE;
    assert_clock(10, 0, 9, TRUE);
    g_assert_cmpuint(state.clock_timer, >, 0);

    state.playlist.clock.interval_minutes = 120;
    state.playlist.clock.offset_minutes = 5;
    assert_clock(10, 0, 10, FALSE);
    assert_clock(10, 5, 0, TRUE);
    assert_clock(11, 5, 0, FALSE);
    state.playlist.clock.interval_minutes = 15;
    state.playlist.clock.offset_minutes = 59;
    state.playlist.clock.duration_seconds = 90;
    assert_clock(23, 59, 0, TRUE);
    assert_clock(0, 0, 29, TRUE);
    assert_clock(0, 0, 30, FALSE);
    assert_clock(0, 14, 0, TRUE);
    state.playlist.clock.enabled = FALSE;
    assert_clock(0, 14, 1, FALSE);
    g_assert_cmpuint(state.clock_timer, ==, 0);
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
    g_test_add_func("/alert/symbol", test_alert_symbol);
    g_test_add_func("/alert/pixels", test_symbol_pixels);
    g_test_add_func("/clock/fullscreen", test_fullscreen_clock);
    return g_test_run();
}
