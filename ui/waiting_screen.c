/*
 * File purpose: Builds the native waiting screen and manages its logo animation and status.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

/* NEODSE_WAITING_LOGO_SCALE at which the logo has its native size. */
#define LOGO_NATIVE_SCALE 3.0
#define LOGO_NATIVE_WIDTH 2048
#define LOGO_NATIVE_HEIGHT 682
/* Position of the animated cell over the wordmark at native size. */
#define LOGO_ATLAS_CELL_X 40
#define LOGO_ATLAS_CELL_Y 100

/* configure_waiting_screen reads waiting-logo and waiting-text settings. */
static void configure_waiting_screen(void)
{
    RendererState* state = renderer_state();
    state->waiting_logo_scale = neodse_env_scale("NEODSE_WAITING_LOGO_SCALE");
    /* Hiding the animation leaves the completed N visible. */
    state->waiting_logo_enabled = neodse_env_visibility("NEODSE_UI_LOGO_ANIMATION", TRUE);
    /* Device identifiers and status text are opt-in. */
    state->show_device_info = neodse_env_visibility("NEODSE_UI_DEVICE_INFO", FALSE);
    state->show_status_message = neodse_env_visibility("NEODSE_UI_STATUS_MESSAGE", FALSE);
}

/* Each phase advances at one rate, including the three held frames. */
static int waiting_logo_frame(gint64 elapsed_us, guint* delay_ms)
{
    static const struct
    {
        int frames;
        int frame_ms;
    } phases[] = {
        { 1, 160 }, /* blank */
        { LOGO_COMPLETED_FRAME - 1, 40 }, /* draw */
        { 1, 840 }, /* completed N */
        { LOGO_FRAME_COUNT - LOGO_COMPLETED_FRAME - 2, 40 }, /* dissolve */
        { 1, 800 }, /* blank */
    };
    int cycle_ms = 0;
    for (guint i = 0; i < G_N_ELEMENTS(phases); i++)
    {
        cycle_ms += phases[i].frames * phases[i].frame_ms;
    }
    int elapsed_ms = (elapsed_us / 1000) % cycle_ms;
    int first = 0;
    for (guint i = 0; i < G_N_ELEMENTS(phases); i++)
    {
        int frame_ms = phases[i].frame_ms;
        int span = phases[i].frames * frame_ms;
        if (elapsed_ms < span)
        {
            *delay_ms = frame_ms - elapsed_ms % frame_ms;
            return first + elapsed_ms / frame_ms;
        }
        elapsed_ms -= span;
        first += phases[i].frames;
    }
    g_assert_not_reached();
}

/* draw_waiting_wordmark paints the static wordmark inside the fitted logo bounds. */
static void draw_waiting_wordmark(
    GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer user_data)
{
    (void)area;
    (void)user_data;

    cairo_surface_t* wordmark = renderer_state()->waiting_logo_wordmark;
    if (wordmark == NULL)
    {
        return;
    }
    cairo_scale(cr, (double)width / LOGO_NATIVE_WIDTH, (double)height / LOGO_NATIVE_HEIGHT);
    cairo_set_source_surface(cr, wordmark, 0.0, 0.0);
    cairo_paint(cr);
}

static void cache_waiting_logo_frames(void);

/* animate_waiting_logo presents cached textures and wakes only at the next frame boundary. */
static gboolean animate_waiting_logo(gpointer user_data)
{
    (void)user_data;
    RendererState* state = renderer_state();
    state->waiting_logo_timer = 0;
    GtkWidget* logo = state->waiting_logo_animation;
    /* Mapping precedes allocation. Cache frames only once the logo fits. */
    if (!gtk_widget_get_mapped(logo) || state->waiting_logo_width == 0)
    {
        return G_SOURCE_REMOVE;
    }
    if (state->waiting_logo_frames_dirty)
    {
        cache_waiting_logo_frames();
    }
    if (state->waiting_logo_frames[0] == NULL)
    {
        return G_SOURCE_REMOVE;
    }

    gboolean enabled = TRUE;
    g_object_get(gtk_widget_get_settings(logo), "gtk-enable-animations", &enabled, NULL);
    int frame = LOGO_COMPLETED_FRAME;
    if (enabled && state->waiting_logo_enabled)
    {
        guint delay_ms;
        frame = waiting_logo_frame(
            g_get_monotonic_time() - state->waiting_logo_cycle_started, &delay_ms);
        state->waiting_logo_timer = g_timeout_add(delay_ms, animate_waiting_logo, NULL);
    }
    /* Keep the previous picture if an allocation interrupted the rebuild. */
    GdkPaintable* next = GDK_PAINTABLE(state->waiting_logo_frames[frame]);
    if (!state->waiting_logo_frames_dirty && gtk_picture_get_paintable(GTK_PICTURE(logo)) != next)
    {
        gtk_picture_set_paintable(GTK_PICTURE(logo), next);
    }
    return G_SOURCE_REMOVE;
}

/* refresh_waiting_logo replaces any pending frame timer with an immediate update. */
static void refresh_waiting_logo(void)
{
    RendererState* state = renderer_state();
    g_clear_handle_id(&state->waiting_logo_timer, g_source_remove);
    animate_waiting_logo(NULL);
}

/* waiting_logo_mapping_changed starts or stops the animation with visibility. */
static void waiting_logo_mapping_changed(GtkWidget* widget, gpointer user_data)
{
    (void)widget;
    (void)user_data;
    refresh_waiting_logo();
}

/* waiting_logo_settings_changed follows GTK's animation preference. */
static void waiting_logo_settings_changed(
    GObject* settings, GParamSpec* property, gpointer user_data)
{
    (void)settings;
    (void)property;
    (void)user_data;
    refresh_waiting_logo();
}

static cairo_surface_t* load_logo_png(const char* path)
{
    cairo_surface_t* image = cairo_image_surface_create_from_png(path);
    if (cairo_surface_status(image) != CAIRO_STATUS_SUCCESS)
    {
        g_printerr("[UI] ! Cannot load %s: %s\n", path,
            cairo_status_to_string(cairo_surface_status(image)));
        cairo_surface_destroy(image);
        return NULL;
    }
    return image;
}

/* Both logos sample the same decoded atlas, which the waiting screen releases
 * once it has cached its display-sized masks. */
cairo_surface_t* load_logo_mask(int frame, int width, int height)
{
    RendererState* state = renderer_state();
    if (state->logo_atlas == NULL)
    {
        state->logo_atlas = load_logo_png(LOGO_ATLAS_PATH);
        if (state->logo_atlas == NULL)
        {
            return NULL;
        }
    }
    cairo_surface_t* mask = cairo_image_surface_create(CAIRO_FORMAT_A8, width, height);
    if (cairo_surface_status(mask) != CAIRO_STATUS_SUCCESS)
    {
        g_printerr("[UI] ! Cannot create logo mask: %s\n",
            cairo_status_to_string(cairo_surface_status(mask)));
        cairo_surface_destroy(mask);
        return NULL;
    }
    cairo_t* cr = cairo_create(mask);
    cairo_scale(cr, (double)width / LOGO_ATLAS_CELL_WIDTH, (double)height / LOGO_ATLAS_CELL_HEIGHT);
    cairo_set_source_surface(cr, state->logo_atlas,
        -(frame % LOGO_ATLAS_COLUMNS) * LOGO_ATLAS_CELL_WIDTH,
        -(frame / LOGO_ATLAS_COLUMNS) * LOGO_ATLAS_CELL_HEIGHT);
    cairo_paint(cr);
    cairo_destroy(cr);
    return mask;
}

/* cache_waiting_logo_masks keeps only display-sized alpha masks and releases the atlas. */
static gboolean cache_waiting_logo_masks(int width, int height)
{
    RendererState* state = renderer_state();
    if (state->waiting_logo_mask_width == width && state->waiting_logo_mask_height == height)
    {
        return TRUE;
    }
    for (int frame = 0; frame < LOGO_FRAME_COUNT; frame++)
    {
        cairo_surface_t* mask = load_logo_mask(frame, width, height);
        if (mask == NULL)
        {
            /* A partial replacement must be rebuilt even if the output resizes back. */
            state->waiting_logo_mask_width = 0;
            return FALSE;
        }
        g_clear_pointer(&state->waiting_logo_masks[frame], cairo_surface_destroy);
        state->waiting_logo_masks[frame] = mask;
    }
    g_clear_pointer(&state->logo_atlas, cairo_surface_destroy);
    state->waiting_logo_mask_width = width;
    state->waiting_logo_mask_height = height;
    return TRUE;
}

/* cache_waiting_logo_frames tints the small masks when needed, without copying pixels. */
static void cache_waiting_logo_frames(void)
{
    RendererState* state = renderer_state();
    int width, height;
    gtk_widget_get_size_request(state->waiting_logo_animation, &width, &height);
    int scale = gtk_widget_get_scale_factor(state->waiting_logo_animation);
    width *= scale;
    height *= scale;
    if (!cache_waiting_logo_masks(width, height))
    {
        return;
    }
    for (int frame = 0; frame < LOGO_FRAME_COUNT; frame++)
    {
        cairo_surface_t* surface = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, width, height);
        if (cairo_surface_status(surface) != CAIRO_STATUS_SUCCESS)
        {
            cairo_surface_destroy(surface);
            return;
        }
        cairo_t* cr = cairo_create(surface);
        gdk_cairo_set_source_rgba(cr, &state->waiting_logo_color);
        cairo_mask_surface(cr, state->waiting_logo_masks[frame], 0, 0);
        cairo_destroy(cr);
        cairo_surface_flush(surface);
        int stride = cairo_image_surface_get_stride(surface);
        GBytes* bytes = g_bytes_new_with_free_func(cairo_image_surface_get_data(surface),
            (gsize)stride * height, (GDestroyNotify)cairo_surface_destroy, surface);
        g_clear_object(&state->waiting_logo_frames[frame]);
        state->waiting_logo_frames[frame]
            = gdk_memory_texture_new(width, height, GDK_MEMORY_DEFAULT, bytes, stride);
        g_bytes_unref(bytes);
    }
    state->waiting_logo_frames_dirty = FALSE;
}

/* waiting_logo_scale_changed rebuilds frames for a new output scale. */
static void waiting_logo_scale_changed(GObject* logo, GParamSpec* property, gpointer user_data)
{
    (void)logo;
    (void)property;
    (void)user_data;
    renderer_state()->waiting_logo_frames_dirty = TRUE;
    refresh_waiting_logo();
}

/* fit_waiting_logo shrinks the configured logo to the screen: a fullscreen window
 * wider or taller than its output is a protocol error that makes Weston drop the renderer. */
static void fit_waiting_logo(GtkDrawingArea* screen, int width, int height, gpointer user_data)
{
    (void)screen;
    (void)user_data;
    RendererState* state = renderer_state();
    double logo_width = LOGO_NATIVE_WIDTH * state->waiting_logo_scale / LOGO_NATIVE_SCALE;
    double logo_height = LOGO_NATIVE_HEIGHT * state->waiting_logo_scale / LOGO_NATIVE_SCALE;
    double fit = MIN(1.0, MIN(width / logo_width, height / logo_height));
    int fitted_width = fit < 1.0 ? (int)(logo_width * fit) : (int)(logo_width + 0.5);
    int fitted_height = fit < 1.0 ? (int)(logo_height * fit) : (int)(logo_height + 0.5);
    if (fitted_width < 1 || fitted_height < 1
        || (fitted_width == state->waiting_logo_width
            && fitted_height == state->waiting_logo_height))
    {
        return;
    }
    if (fit < 1.0)
    {
        g_print("[UI] Waiting logo reduced to %dx%d for the %dx%d screen\n", fitted_width,
            fitted_height, width, height);
    }
    state->waiting_logo_width = fitted_width;
    state->waiting_logo_height = fitted_height;
    gtk_widget_set_size_request(state->waiting_logo, fitted_width, fitted_height);
    GtkDrawingArea* wordmark = GTK_DRAWING_AREA(state->waiting_logo_wordmark_area);
    gtk_drawing_area_set_content_width(wordmark, fitted_width);
    gtk_drawing_area_set_content_height(wordmark, fitted_height);
    double logo_factor = (double)fitted_width / LOGO_NATIVE_WIDTH;
    gtk_widget_set_size_request(state->waiting_logo_animation,
        MAX(1, (int)(LOGO_ATLAS_CELL_WIDTH * logo_factor + 0.5)),
        MAX(1, (int)(LOGO_ATLAS_CELL_HEIGHT * logo_factor + 0.5)));
    gtk_fixed_move(GTK_FIXED(state->waiting_logo), state->waiting_logo_animation,
        LOGO_ATLAS_CELL_X * logo_factor, LOGO_ATLAS_CELL_Y * logo_factor);
    state->waiting_logo_frames_dirty = TRUE;
    refresh_waiting_logo();
}

/* update_waiting_logo rebuilds textures and restarts only when the status color changes. */
static void update_waiting_logo(const char* severity)
{
    RendererState* state = renderer_state();
    GdkRGBA next_color;
    logo_status_color(severity, &next_color);
    if (gdk_rgba_equal(&state->waiting_logo_color, &next_color))
    {
        return;
    }
    state->waiting_logo_color = next_color;
    state->waiting_logo_frames_dirty = TRUE;
    state->waiting_logo_cycle_started = g_get_monotonic_time();
    refresh_waiting_logo();
}

/* show_waiting_screen makes the native waiting screen visible. */
void show_waiting_screen(void)
{
    if (renderer_state()->waiting_view == NULL || renderer_state()->stack == NULL)
    {
        return;
    }

    gtk_stack_set_visible_child(GTK_STACK(renderer_state()->stack), renderer_state()->waiting_view);
}

/* update_waiting_screen updates native waiting-screen widgets with text only. */
void update_waiting_screen(const char* agent_name, const char* agent_ip, const char* tunnel_ip,
    const char* severity, const char* message)
{
    RendererState* state = renderer_state();
    gtk_label_set_text(
        GTK_LABEL(state->waiting_status), message && *message ? message : DEFAULT_STATUS_MESSAGE);
    update_waiting_logo(severity);
    if (state->show_device_info)
    {
        char* info = g_strdup_printf("%s    •    LAN: %s    •    VPN: %s",
            agent_name && *agent_name ? agent_name : "Unknown agent",
            agent_ip && *agent_ip ? agent_ip : "IP unavailable",
            tunnel_ip && *tunnel_ip ? tunnel_ip : "unavailable");
        gtk_label_set_text(GTK_LABEL(state->waiting_info), info);
        g_free(info);
    }
}

static GtkWidget* waiting_label(
    GtkOverlay* overlay, const char* style, int bottom, gboolean visible)
{
    GtkWidget* label = gtk_label_new("");
    gtk_widget_add_css_class(label, style);
    gtk_widget_set_halign(label, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(label, GTK_ALIGN_END);
    gtk_widget_set_margin_bottom(label, bottom);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_justify(GTK_LABEL(label), GTK_JUSTIFY_CENTER);
    gtk_widget_set_visible(label, visible);
    gtk_overlay_add_overlay(overlay, label);
    return label;
}

/* create_waiting_screen builds native widgets without owning the renderer stack. */
void create_waiting_screen(void)
{
    RendererState* state = renderer_state();
    configure_waiting_screen();
    state->waiting_view = gtk_overlay_new();
    gtk_widget_add_css_class(state->waiting_view, "waiting-screen");
    /* Only this empty child sizes the screen, so the logo cannot widen the window. */
    GtkWidget* screen = gtk_drawing_area_new();
    g_signal_connect(screen, "resize", G_CALLBACK(fit_waiting_logo), NULL);
    gtk_overlay_set_child(GTK_OVERLAY(state->waiting_view), screen);
    state->waiting_logo_wordmark = load_logo_png(NEODSE_ASSET_DIR "/logo-wordmark.png");
    /* fit_waiting_logo sizes and places these widgets at the first allocation. */
    state->waiting_logo = gtk_fixed_new();
    gtk_widget_add_css_class(state->waiting_logo, "waiting-logo");
    state->waiting_logo_wordmark_area = gtk_drawing_area_new();
    gtk_drawing_area_set_draw_func(
        GTK_DRAWING_AREA(state->waiting_logo_wordmark_area), draw_waiting_wordmark, NULL, NULL);
    gtk_fixed_put(GTK_FIXED(state->waiting_logo), state->waiting_logo_wordmark_area, 0.0, 0.0);
    state->waiting_logo_animation = gtk_picture_new();
    gtk_picture_set_can_shrink(GTK_PICTURE(state->waiting_logo_animation), TRUE);
    g_signal_connect(
        state->waiting_logo_animation, "map", G_CALLBACK(waiting_logo_mapping_changed), NULL);
    g_signal_connect(
        state->waiting_logo_animation, "unmap", G_CALLBACK(waiting_logo_mapping_changed), NULL);
    g_signal_connect(state->waiting_logo_animation, "notify::scale-factor",
        G_CALLBACK(waiting_logo_scale_changed), NULL);
    g_signal_connect_object(gtk_widget_get_settings(state->waiting_logo_animation),
        "notify::gtk-enable-animations", G_CALLBACK(waiting_logo_settings_changed),
        state->waiting_logo_animation, 0);
    gtk_fixed_put(GTK_FIXED(state->waiting_logo), state->waiting_logo_animation, 0, 0);
    gtk_widget_set_halign(state->waiting_logo, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(state->waiting_logo, GTK_ALIGN_CENTER);
    GtkOverlay* overlay = GTK_OVERLAY(state->waiting_view);
    gtk_overlay_add_overlay(overlay, state->waiting_logo);
    state->waiting_status
        = waiting_label(overlay, "waiting-status", 180, state->show_status_message);
    gtk_label_set_text(GTK_LABEL(state->waiting_status), DEFAULT_STATUS_MESSAGE);
    gtk_label_set_max_width_chars(GTK_LABEL(state->waiting_status), 64);
    gtk_widget_set_size_request(state->waiting_status, 640, -1);
    state->waiting_info = waiting_label(overlay, "waiting-info", 48, state->show_device_info);
    gtk_widget_set_margin_start(state->waiting_info, 24);
    gtk_widget_set_margin_end(state->waiting_info, 24);
    install_overlay_css(".waiting-screen { background: #000; }"
                        " .waiting-logo { opacity: 1; }"
                        " .waiting-status { color: #777f8a; font-size: 20px; font-weight: 500; }"
                        " .waiting-info { color: #777f8a; font-size: 16px; }");
}

/* destroy_waiting_screen releases animation timers, cached textures and masks. */
void destroy_waiting_screen(void)
{
    RendererState* state = renderer_state();
    g_clear_handle_id(&state->waiting_logo_timer, g_source_remove);
    for (int frame = 0; frame < LOGO_FRAME_COUNT; frame++)
    {
        g_clear_object(&state->waiting_logo_frames[frame]);
        g_clear_pointer(&state->waiting_logo_masks[frame], cairo_surface_destroy);
    }
    g_clear_pointer(&state->waiting_logo_wordmark, cairo_surface_destroy);
    g_clear_pointer(&state->logo_atlas, cairo_surface_destroy);
}
