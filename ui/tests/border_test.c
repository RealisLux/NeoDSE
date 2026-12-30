/*
 * File purpose: Checks borders, alert symbols and scheduled clock overlays.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "../renderer_state.h"
#include <fontconfig/fontconfig.h>

typedef struct
{
    GtkWidget widget;
    gboolean visible;
} TestWidget;

static RendererState state;
static TestWidget border, symbol, banner, fullscreen, corner, name;
static GtkWidget stack, waiting, playlist, icon;
static GtkWidget* visible_screen;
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
GtkWidget* gtk_drawing_area_new(void) { return &border.widget; }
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
    ((TestWidget*)target)->visible = value;
}
gboolean gtk_widget_get_visible(GtkWidget* target) { return ((TestWidget*)target)->visible; }
void create_status_logo(GtkOverlay* overlay) { (void)overlay; }
void resize_status_logo(void) { }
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
const char* gtk_label_get_text(GtkLabel* label)
{
    g_assert_true(label == GTK_LABEL(state.friendly_name));
    return "Meeting room";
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
    g_assert_true(data == &state);
    (void)destroy;
    draw = callback;
}
void gtk_overlay_add_overlay(GtkOverlay* overlay, GtkWidget* target)
{
    (void)overlay;
    g_assert_true(target == &border.widget);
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

static void setup(void)
{
    state = (RendererState) {
        .appearance = default_appearance(),
        .stack = &stack,
        .waiting_view = &waiting,
        .alert_symbol = &symbol.widget,
        .notification_banner = &banner.widget,
        .banner_icon = &icon,
        .clock_overlay = &fullscreen.widget,
        .clock = &corner.widget,
        .friendly_name = &name.widget,
    };
    visible_screen = &playlist;
    create_border(NULL);
}

/* Check all four edges and the transparent page interior. */
static void assert_pixels(int width, int height, guint32 color)
{
    cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, width, height);
    cairo_t* cr = cairo_create(surface);
    draw(NULL, cr, width, height, &state);
    cairo_destroy(cr);
    cairo_surface_flush(surface);
    guint32* pixels = (guint32*)cairo_image_surface_get_data(surface);
    int stride = cairo_image_surface_get_stride(surface) / (int)sizeof(guint32);
    int inset = state.appearance.border_width;
    for (int y = 0; y < height; y++)
    {
        for (int x = 0; x < width; x++)
        {
            gboolean edge = x < inset || x >= width - inset || y < inset || y >= height - inset;
            g_assert_cmphex(pixels[y * stride + x], ==, edge ? color : 0);
        }
    }
    cairo_surface_destroy(surface);
}

static void test_border_lifecycle(void)
{
    setup();
    g_assert_false(border.visible);
    g_assert_cmpint(state.appearance.border_width, ==, 6);
    state.appearance.border_flash = FALSE;
    webview_show_border("info", 1);
    g_assert_true(border.visible);
    assert_pixels(100, 80, 0xff1565c0);
    guint old_timer = state.border_timer;
    webview_show_border("warning", 300);
    g_assert_true(removed_timers[old_timer]);
    assert_pixels(120, 90, 0xffef6c00);
    webview_show_border("critical", 30);
    assert_pixels(100, 80, 0xffc62828);
    g_assert_cmpint(expiry(NULL), ==, G_SOURCE_REMOVE);
    g_assert_false(border.visible);
    g_assert_cmpuint(state.border_timer, ==, 0);
    webview_show_border("info", 1);
    old_timer = state.border_timer;
    destroy_border();
    g_assert_true(removed_timers[old_timer]);
    g_assert_cmpuint(state.border_timer, ==, 0);
}

/* A border hidden on the waiting screen keeps its original expiry timer. */
static void test_waiting_visibility(void)
{
    setup();
    state.appearance.border_flash = FALSE;
    visible_screen = state.waiting_view;
    g_assert_false(webview_show_border("warning", 30));
    guint original_timer = state.border_timer;
    g_assert_false(border.visible);
    visible_screen = &playlist;
    update_border();
    g_assert_true(border.visible);
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    visible_screen = state.waiting_view;
    update_border();
    g_assert_false(border.visible);
    state.appearance.status_overlays = TRUE;
    update_border();
    g_assert_true(border.visible);
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    state.appearance.status_overlays = FALSE;
    update_border();
    g_assert_false(border.visible);
    g_assert_cmpint(expiry(NULL), ==, G_SOURCE_REMOVE);
    visible_screen = &playlist;
    update_border();
    g_assert_false(border.visible);
    g_assert_cmpuint(state.border_timer, ==, 0);
}

static void assert_border_and_symbol(gboolean expected)
{
    g_assert_cmpint(border.visible, ==, expected);
    g_assert_cmpint(symbol.visible, ==, expected);
}

/* Dispatch a due one-shot timeout. Its callback may arm the next phase. */
static void advance_flash(guint elapsed_ms, gboolean expected)
{
    monotonic_time += elapsed_ms * G_TIME_SPAN_MILLISECOND;
    g_assert_cmpint(monotonic_time, >=, flash_due);
    GSourceFunc callback = flash;
    flash = NULL;
    g_assert_nonnull(callback);
    g_assert_cmpint(callback(NULL), ==, G_SOURCE_REMOVE);
    assert_border_and_symbol(expected);
}

/* Flash phases continue while hidden. A replacement starts in the visible phase. */
static void test_flashing(void)
{
    setup();
    g_assert_true(state.appearance.border_flash);
    webview_show_border("warning", 30);
    g_assert_true(border.visible);
    g_assert_cmpuint(state.border_timer, !=, 0);
    advance_flash(500, FALSE);
    update_border();
    g_assert_false(border.visible);
    visible_screen = state.waiting_view;
    advance_flash(500, FALSE);
    state.appearance.status_overlays = TRUE;
    update_border();
    g_assert_true(border.visible);
    advance_flash(500, FALSE);
    state.appearance.status_overlays = FALSE;
    visible_screen = &playlist;
    guint original_timer = state.border_timer;
    webview_show_border("critical", 1);
    g_assert_true(border.visible);
    assert_pixels(100, 80, 0xffc62828);
    g_assert_true(removed_timers[original_timer]);
    g_assert_cmpuint(state.border_timer, !=, original_timer);
    advance_flash(500, FALSE);
    advance_flash(500, FALSE);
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
    setup();
    webview_show_border("warning", 2);
    g_assert_true(border.visible);
    advance_flash(500, FALSE);

    /* A busy main loop delays the next visible phase until 1600 ms. */
    advance_flash(1100, TRUE);
    g_assert_nonnull(flash);
    g_assert_cmpint(flash_due, ==, monotonic_time + 500 * G_TIME_SPAN_MILLISECOND);
    advance_flash(500, FALSE);
    g_assert_null(flash);
    g_assert_cmpuint(state.border_timer, ==, 0);
}

static void test_flash_setting(void)
{
    setup();
    state.appearance.border_flash = FALSE;
    webview_show_border("info", 10);
    gint64 deadline = state.border_flash_deadline;
    guint original = state.border_timer;
    state.appearance.border_flash = TRUE;
    reschedule_border();
    g_assert_true(removed_timers[original]);
    g_assert_cmpint(state.border_flash_deadline, ==, deadline);
    advance_flash(500, FALSE);

    /* A late settings update must not restart an expired border. */
    monotonic_time = deadline;
    state.appearance.border_flash = FALSE;
    reschedule_border();
    update_border();
    g_assert_cmpuint(state.border_timer, ==, 0);
    assert_border_and_symbol(FALSE);
}

static void test_border_width(void)
{
    setup();
    state.appearance.border_width = 4;
    webview_show_border("critical", 1);
    assert_pixels(100, 80, 0xffc62828);
    state.appearance.border_width = 64;
    assert_pixels(320, 240, 0xffc62828);
    destroy_border();
}

static void test_alert_symbol(void)
{
    setup();
    state.appearance.border_flash = FALSE;

    /* A higher-severity banner cannot start or recolor the center symbol. */
    g_assert_true(webview_show_banner("Outage", "critical", 30));
    GSourceFunc expire_banner = expiry;
    g_assert_true(banner.visible);
    assert_border_and_symbol(FALSE);
    g_assert_true(webview_show_border("info", 30));
    GSourceFunc expire_border = expiry;
    guint original_timer = state.border_timer;
    g_assert_cmpint(state.border_severity, ==, ALERT_INFO);
    g_assert_cmpint(state.banner_severity, ==, ALERT_CRITICAL);
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(expire_banner(NULL), ==, G_SOURCE_REMOVE);
    g_assert_false(banner.visible);
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    assert_border_and_symbol(TRUE);

    visible_screen = state.waiting_view;
    g_assert_false(webview_show_banner("Hidden", "info", 30));
    g_assert_false(banner.visible);
    g_assert_false(name.visible);
    g_assert_false(corner.visible);
    assert_border_and_symbol(FALSE);
    state.appearance.status_overlays = TRUE;
    update_overlays();
    g_assert_true(banner.visible);
    g_assert_true(name.visible);
    g_assert_true(corner.visible);
    webview_show_banner(NULL, NULL, 0);
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(expire_border(NULL), ==, G_SOURCE_REMOVE);
    assert_border_and_symbol(FALSE);
    state.appearance.status_overlays = FALSE;
    visible_screen = &playlist;

    /* Banner changes between flashes must preserve the hidden phase. */
    state.appearance.border_flash = TRUE;
    webview_show_border("warning", 30);
    assert_border_and_symbol(TRUE);
    advance_flash(500, FALSE);
    original_timer = state.border_timer;
    webview_show_banner("Maintenance", "info", 30);
    guint banner_timer = state.custom_banner_timer;
    g_assert_cmpuint(state.border_timer, ==, original_timer);
    assert_border_and_symbol(FALSE);
    g_assert_true(banner.visible);
    advance_flash(500, TRUE);
    advance_flash(500, FALSE);
    webview_show_border("critical", 1);
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(state.border_severity, ==, ALERT_CRITICAL);
    advance_flash(500, FALSE);
    advance_flash(500, FALSE);
    g_assert_cmpuint(state.border_timer, ==, 0);
    g_assert_true(banner.visible);
    g_assert_cmpuint(state.custom_banner_timer, ==, banner_timer);
    webview_show_banner(NULL, NULL, 0);
    state.appearance.border_flash = FALSE;
    webview_show_border("critical", 1);
    state.appearance.alert_symbol = FALSE;
    update_border();
    g_assert_true(border.visible);
    g_assert_false(symbol.visible);
    state.appearance.alert_symbol = TRUE;
    update_border();
    assert_border_and_symbol(TRUE);
    g_assert_cmpint(expiry(NULL), ==, G_SOURCE_REMOVE);
}

static void test_symbol_pixels(void)
{
    setup();
    guint32 accents[] = { 0, 0x6fa5fe, 0xeeab4e, 0xed6464 };
    for (AlertSeverity severity = ALERT_INFO; severity <= ALERT_CRITICAL; severity++)
    {
        state.border_severity = severity;
        cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, 100, 100);
        cairo_t* cr = cairo_create(surface);
        draw_alert_symbol(GTK_DRAWING_AREA(&symbol.widget), cr, 100, 100, &state);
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
}

static void assert_clock(int hour, int minute, int second, gboolean expected)
{
    wall_time = g_date_time_new_utc(2026, 1, 1, hour, minute, second);
    update_overlays();
    g_clear_pointer(&wall_time, g_date_time_unref);
    g_assert_cmpint(fullscreen.visible, ==, expected);
    g_assert_cmpint(state.clock_time != NULL, ==, expected);
    g_assert_cmpint(corner.visible, ==, state.appearance.clock && !expected);
    g_assert_true(name.visible);
}

static void test_fullscreen_clock(void)
{
    setup();
    state.playlist.clock = (FullscreenClock) { .interval_minutes = 60, .duration_seconds = 15 };
    assert_clock(10, 0, 0, FALSE);
    state.playlist.clock.enabled = TRUE;
    assert_clock(9, 59, 59, FALSE);
    assert_clock(10, 0, 0, TRUE);
    assert_clock(10, 0, 14, TRUE);
    assert_clock(10, 0, 15, FALSE);
    assert_clock(10, 0, 7, TRUE);
    state.appearance.status_overlays = TRUE;
    visible_screen = state.waiting_view;
    assert_clock(10, 0, 8, FALSE);
    visible_screen = &playlist;
    state.appearance.clock = FALSE;
    state.appearance.status_overlays = FALSE;
    assert_clock(10, 0, 9, TRUE);
    g_assert_cmpuint(state.clock_timer, >, 0);

    state.playlist.clock.interval_minutes = 10;
    state.playlist.clock.offset_minutes = 5;
    assert_clock(10, 0, 10, FALSE);
    assert_clock(10, 5, 0, TRUE);
    assert_clock(10, 10, 0, FALSE);
    assert_clock(10, 15, 0, TRUE);
    state.playlist.clock.interval_minutes = 15;
    state.playlist.clock.offset_minutes = 59;
    state.playlist.clock.duration_seconds = 60;
    assert_clock(23, 59, 0, TRUE);
    assert_clock(23, 59, 59, TRUE);
    assert_clock(0, 0, 0, FALSE);
    assert_clock(0, 14, 0, TRUE);
    state.playlist.clock.enabled = FALSE;
    assert_clock(0, 14, 1, FALSE);
    g_assert_cmpuint(state.clock_timer, ==, 0);
}

/* The page stays clear outside the panel, partially visible behind it and
 * covered by two separate lines of text. Avoid font-specific pixel snapshots. */
static void test_clock_pixels(void)
{
    setup();
    create_fullscreen_clock(NULL);
    state.clock_time = g_date_time_new_utc(2026, 12, 30, 10, 5, 37);
    for (int portrait = 0; portrait <= 1; portrait++)
    {
        int width = portrait ? 540 : 960, height = portrait ? 960 : 540;
        cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, width, height);
        cairo_t* cr = cairo_create(surface);
        draw(NULL, cr, width, height, &state);
        cairo_destroy(cr);
        cairo_surface_flush(surface);
        guint32* pixels = (guint32*)cairo_image_surface_get_data(surface);
        int stride = cairo_image_surface_get_stride(surface) / (int)sizeof(guint32);
        int time_pixels = 0, date_pixels = 0, translucent = 0;
        for (int y = 0; y < height; y++)
        {
            for (int x = 0; x < width; x++)
            {
                int alpha = pixels[y * stride + x] >> 24;
                if (x < width / 20 || x >= width * 19 / 20 || y < height / 4 || y >= height * 3 / 4)
                {
                    g_assert_cmpint(alpha, ==, 0);
                }
                if (alpha >= 190 && alpha <= 192)
                {
                    translucent++;
                }
                if (alpha == 255)
                {
                    if (y < height / 2)
                    {
                        time_pixels++;
                    }
                    if (y > height / 2 + width / 20)
                    {
                        date_pixels++;
                    }
                }
            }
        }
        g_assert_cmpint(translucent, >, width * height / 10);
        g_assert_cmpint(time_pixels, >, date_pixels);
        g_assert_cmpint(date_pixels, >, 100);
        cairo_surface_destroy(surface);
    }
    g_clear_pointer(&state.clock_time, g_date_time_unref);
}

int main(int argc, char** argv)
{
    g_test_init(&argc, &argv, NULL);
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
    g_test_add_func("/clock/pixels", test_clock_pixels);
    int result = g_test_run();
    /* Release the process-wide font caches used by the clock pixel test. */
    pango_cairo_font_map_set_default(NULL);
    cairo_debug_reset_static_data();
    FcFini();
    return result;
}
