/*
 * File purpose: Renders native status scenes while no playlist page is visible.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

#define ART_WIDTH 336.0
#define ART_HEIGHT 144.0
#define ACTIVITY_INTERVAL_MS 250
#define SCREEN_MARGIN 16

typedef enum
{
    SCENE_STARTING,
    SCENE_PAIRING_REQUIRED,
    SCENE_PAIRING_CHECK,
    SCENE_PAIRING,
    SCENE_PAIRING_REFRESH,
    SCENE_PAIRING_PENDING,
    SCENE_ENROLLMENT_UNAVAILABLE,
    SCENE_PAIRING_DISABLED,
    SCENE_CONNECTING,
    SCENE_WAITING,
    SCENE_SCHEDULED,
    SCENE_DISCONNECTED,
    SCENE_PROXY_UNAVAILABLE,
} WaitingScene;

static const struct
{
    const char* title;
    const char* subtitle;
    const char* color;
} scenes[] = {
    [SCENE_PAIRING_REQUIRED] = { "Enrollment required",
        "Set the controller address in /etc/neodse/agent.yaml and start the agent.",
        STATUS_COLOR_INFO },
    [SCENE_PAIRING_CHECK] = { "Checking enrollment",
        "Waiting for the controller to confirm this display.", STATUS_COLOR_INFO },
    [SCENE_PAIRING_REFRESH] = { "Refreshing pairing code",
        "A new code will appear here automatically.", STATUS_COLOR_INFO },
    [SCENE_PAIRING_PENDING] = { "Enrollment pending",
        "Waiting for the controller to issue a new code.", STATUS_COLOR_INFO },
    [SCENE_ENROLLMENT_UNAVAILABLE] = { "Controller unavailable",
        "Retrying the enrollment check automatically.", STATUS_COLOR_CRITICAL },
    [SCENE_PAIRING]
    = { "Pair display", "Enter this code in the NeoDSE dashboard.", STATUS_COLOR_INFO },
    [SCENE_PAIRING_DISABLED]
    = { "Enrollment disabled", "Contact your controller administrator.", STATUS_COLOR_INFO },
    [SCENE_STARTING]
    = { "Starting display", "Waiting for the local control agent.", STATUS_COLOR_INFO },
    [SCENE_CONNECTING] = { "Connecting to controller",
        "Waiting for a connection to the control server.", STATUS_COLOR_INFO },
    [SCENE_WAITING]
    = { "Waiting for playlist", "Assigned content will appear here.", STATUS_COLOR_SUCCESS },
    [SCENE_SCHEDULED]
    = { "Playlist scheduled", "Playback will begin at the configured time.", STATUS_COLOR_SUCCESS },
    [SCENE_DISCONNECTED]
    = { "Connection lost", "Trying to reconnect to the control server.", STATUS_COLOR_CRITICAL },
    [SCENE_PROXY_UNAVAILABLE] = { "Content proxy unavailable",
        "Trying to reconnect to the content proxy.", STATUS_COLOR_CRITICAL },
};

struct WaitingScreen
{
    GtkWidget* content;
    GtkWidget* artwork;
    GtkWidget* title;
    GtkWidget* subtitle;
    GtkWidget* activity;
    GtkWidget* pairing_info;
    gint64 pairing_expiry;
    guint pairing_timer;
    char* pairing_device;
    WaitingScene enrollment; /* SCENE_STARTING means no enrollment override. */
    GtkWidget* details;
    GtkWidget* device_info;
    gboolean show_details;
    gboolean show_device;
    char* control_message;
    char* proxy_message;
    WaitingScene scene;
    GdkRGBA accent;
    double artwork_scale;
    double output_factor;
    gboolean animation_enabled;
    guint activity_timer;
    guint activity_phase;
};

static WaitingScene select_scene(const RendererState* state)
{
    if (state->waiting_screen && state->waiting_screen->enrollment != SCENE_STARTING)
    {
        return state->waiting_screen->enrollment;
    }
    if (state->control_state == CONTROL_DISCONNECTED)
    {
        return SCENE_DISCONNECTED;
    }
    if (state->proxy_relay_failure)
    {
        return SCENE_PROXY_UNAVAILABLE;
    }
    if (state->playlist.count > 0 && !state->playlist.started)
    {
        return SCENE_SCHEDULED;
    }
    switch (state->control_state)
    {
    case CONTROL_STARTING:
        return SCENE_STARTING;
    case CONTROL_CONNECTING:
        return SCENE_CONNECTING;
    default:
        return SCENE_WAITING;
    }
}

const char* waiting_screen_color(const RendererState* state)
{
    return scenes[select_scene(state)].color;
}

static void rounded_box(cairo_t* cr, double x, double y, double width, double height, double radius)
{
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + width - radius, y + radius, radius, -G_PI_2, 0);
    cairo_arc(cr, x + width - radius, y + height - radius, radius, 0, G_PI_2);
    cairo_arc(cr, x + radius, y + height - radius, radius, G_PI_2, G_PI);
    cairo_arc(cr, x + radius, y + radius, radius, G_PI, 3 * G_PI_2);
    cairo_close_path(cr);
}

static void line(cairo_t* cr, double x1, double y1, double x2, double y2)
{
    cairo_move_to(cr, x1, y1);
    cairo_line_to(cr, x2, y2);
}

/* GTK retains this drawing node while the separate activity widget animates. */
static void draw_artwork(GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer data)
{
    (void)area;
    const WaitingScreen* screen = data;
    gboolean offline = screen->scene == SCENE_ENROLLMENT_UNAVAILABLE
        || screen->scene == SCENE_DISCONNECTED || screen->scene == SCENE_PROXY_UNAVAILABLE;
    gboolean waiting = screen->scene == SCENE_WAITING || screen->scene == SCENE_SCHEDULED;
    cairo_scale(cr, width / ART_WIDTH, height / ART_HEIGHT);
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    cairo_set_line_join(cr, CAIRO_LINE_JOIN_ROUND);
    cairo_set_line_width(cr, 2);

    /* Wall shadow and the exposed mounting tabs above the panel. */
    cairo_set_source_rgba(cr, 0.0, 0.0, 0.0, 0.45);
    rounded_box(cr, 127, 22, 196, 110, 5);
    cairo_fill(cr);
    const int tabs[] = { 150, 274 };
    cairo_set_source_rgb(cr, 0.25, 0.32, 0.42);
    for (guint i = 0; i < G_N_ELEMENTS(tabs); i++)
    {
        rounded_box(cr, tabs[i], 5, 16, 16, 3);
    }
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.09, 0.13, 0.19);
    for (guint i = 0; i < G_N_ELEMENTS(tabs); i++)
    {
        cairo_new_sub_path(cr);
        cairo_arc(cr, tabs[i] + 8, 10, 2, 0, 2 * G_PI);
    }
    cairo_fill(cr);

    /* Flat enclosure, narrow bezel and side cable. */
    cairo_set_source_rgb(cr, 0.15, 0.20, 0.28);
    rounded_box(cr, 122, 16, 196, 110, 5);
    cairo_fill_preserve(cr);
    cairo_set_source_rgb(cr, 0.30, 0.39, 0.50);
    cairo_stroke(cr);
    cairo_set_source_rgb(cr, 0.08, 0.12, 0.18);
    rounded_box(cr, 127, 21, 186, 98, 2);
    cairo_fill(cr);
    cairo_set_source_rgb(cr, 0.30, 0.39, 0.50);
    cairo_move_to(cr, 22, 115);
    cairo_curve_to(cr, 22, 88, 37, 81, 56, 81);
    cairo_line_to(cr, offline ? 63 : 122, 81);
    if (offline)
    {
        line(cr, 101, 81, 122, 81);
    }
    cairo_stroke(cr);

    gdk_cairo_set_source_rgba(cr, &screen->accent);
    rounded_box(cr, 17, 111, 10, 10, 3);
    rounded_box(cr, 116, 76, 11, 10, 2);
    cairo_new_sub_path(cr);
    cairo_arc(cr, 305, 122.5, 1.5, 0, 2 * G_PI);
    cairo_fill(cr);
    if (offline)
    {
        line(cr, 76, 75, 88, 87);
        line(cr, 76, 87, 88, 75);
        cairo_stroke(cr);
        cairo_arc(cr, 220, 70, 22, 0, 2 * G_PI);
        line(cr, 220, 59, 220, 71);
        cairo_stroke(cr);
        cairo_arc(cr, 220, 80, 1.5, 0, 2 * G_PI);
        cairo_fill(cr);
    }
    else if (waiting)
    {
        rounded_box(cr, 185, 48, 70, 44, 6);
        cairo_stroke(cr);
        rounded_box(cr, 166, 54, 12, 32, 3);
        rounded_box(cr, 262, 54, 12, 32, 3);
        cairo_stroke(cr);
        cairo_move_to(cr, 215, 61);
        cairo_line_to(cr, 230, 70);
        cairo_line_to(cr, 215, 79);
        cairo_close_path(cr);
        cairo_fill(cr);
    }
    else
    {
        /* Configuration sliders. */
        for (int row = 0; row < 3; row++)
        {
            int y = 53 + row * 17;
            line(cr, 190, y, 250, y);
            cairo_stroke(cr);
            rounded_box(cr, 200 + (row % 2) * 25, y - 5, 14, 10, 3);
            cairo_fill(cr);
        }
    }
}

static void draw_activity(GtkDrawingArea* area, cairo_t* cr, int width, int height, gpointer data)
{
    (void)area;
    const WaitingScreen* screen = data;
    for (guint dot = 0; dot < 3; dot++)
    {
        const GdkRGBA* color = &screen->accent;
        cairo_set_source_rgba(
            cr, color->red, color->green, color->blue, dot == screen->activity_phase ? 1.0 : 0.30);
        cairo_arc(cr, width / 2.0 + ((int)dot - 1) * 13 * screen->output_factor, height / 2.0,
            3 * screen->output_factor, 0, 2 * G_PI);
        cairo_fill(cr);
    }
}

static gboolean advance_activity(gpointer data)
{
    WaitingScreen* screen = data;
    screen->activity_phase = (screen->activity_phase + 1) % 3;
    gtk_widget_queue_draw(screen->activity);
    return G_SOURCE_CONTINUE;
}

static void sync_activity(GtkWidget* widget, gpointer data)
{
    WaitingScreen* screen = data;
    gboolean enabled = FALSE;
    g_object_get(gtk_widget_get_settings(widget), "gtk-enable-animations", &enabled, NULL);
    if (!enabled || !screen->animation_enabled || !gtk_widget_get_mapped(widget))
    {
        g_clear_handle_id(&screen->activity_timer, g_source_remove);
    }
    else if (screen->activity_timer == 0)
    {
        screen->activity_timer = g_timeout_add(ACTIVITY_INTERVAL_MS, advance_activity, screen);
    }
}

static void activity_preference_changed(GObject* settings, GParamSpec* property, gpointer data)
{
    (void)settings;
    (void)property;
    sync_activity(GTK_WIDGET(data), renderer_state()->waiting_screen);
}

static void fit_artwork(GtkDrawingArea* area, int width, int height, gpointer data)
{
    (void)area;
    WaitingScreen* screen = data;
    double factor = screen->output_factor;
    gboolean compact = width < 640 * factor || height < 460 * factor;
    double artwork_height = height * (height < 360 * factor ? 0.23 : 0.34);
    double fit_width = MIN(440.0 * screen->artwork_scale,
        MIN(width - 2.0 * SCREEN_MARGIN * factor, artwork_height * ART_WIDTH / ART_HEIGHT));
    fit_width = MAX(1.0, fit_width);
    gtk_drawing_area_set_content_width(GTK_DRAWING_AREA(screen->artwork), (int)fit_width);
    gtk_drawing_area_set_content_height(
        GTK_DRAWING_AREA(screen->artwork), MAX(1, (int)(fit_width * ART_HEIGHT / ART_WIDTH)));
    gtk_box_set_spacing(GTK_BOX(screen->content), (int)((compact ? 4 : 8) * factor + 0.5));
    if (compact)
    {
        gtk_widget_add_css_class(screen->content, "compact");
    }
    else
    {
        gtk_widget_remove_css_class(screen->content, "compact");
    }

    /* On compact outputs the optional diagnostics can sit level with the corner N. */
    RendererState* state = renderer_state();
    int inset = 0;
    if (compact && state->status_logo != NULL)
    {
        GtkWidget* logo = state->status_logo;
        int footprint = gtk_drawing_area_get_content_width(GTK_DRAWING_AREA(logo))
            + gtk_widget_get_margin_end(logo);
        inset = CLAMP(footprint - SCREEN_MARGIN + 6, 0, width / 2);
    }
    if (screen->details != NULL)
    {
        gtk_widget_set_margin_end(screen->details, inset);
    }
    if (screen->device_info != NULL)
    {
        gtk_widget_set_margin_end(screen->device_info, inset);
    }
}

static void set_text(GtkWidget* label, const char* value)
{
    const char* text = value != NULL ? value : "";
    if (!g_str_equal(gtk_label_get_text(GTK_LABEL(label)), text))
    {
        gtk_label_set_text(GTK_LABEL(label), text);
    }
}

static void refresh_scene(const RendererState* state)
{
    WaitingScreen* screen = state->waiting_screen;
    WaitingScene next = select_scene(state);
    if (screen->scene != next)
    {
        screen->scene = next;
        gdk_rgba_parse(&screen->accent, scenes[next].color);
        set_text(screen->title, scenes[next].title);
        set_text(screen->subtitle, scenes[next].subtitle);
        gtk_widget_queue_draw(screen->artwork);
        gtk_widget_queue_draw(screen->activity);
        update_status_logo();
    }
    gboolean pairing = next == SCENE_PAIRING;
    gboolean enrolled = screen->enrollment == SCENE_STARTING;
    gtk_widget_set_visible(screen->pairing_info, pairing);
    gtk_widget_set_visible(screen->device_info, enrolled && screen->show_device);
    if (pairing)
    {
        gtk_widget_add_css_class(screen->title, "pairing-code");
    }
    else
    {
        gtk_widget_remove_css_class(screen->title, "pairing-code");
    }
    if (screen->details != NULL)
    {
        const char* details = next == SCENE_PROXY_UNAVAILABLE ? screen->proxy_message
            : next == SCENE_SCHEDULED                         ? NULL
                                                              : screen->control_message;
        set_text(screen->details, details);
        gtk_widget_set_visible(screen->details,
            screen->show_details && enrolled && details != NULL && *details != '\0');
    }
}

void apply_waiting_settings(const DisplayAppearance* v)
{
    RendererState* state = renderer_state();
    WaitingScreen* screen = state->waiting_screen;
    screen->animation_enabled = v->animation;
    screen->artwork_scale = v->artwork_scale;
    if (screen->output_factor != v->output_factor)
    {
        double factor = v->output_factor;
        screen->output_factor = factor;
        GtkWidget* labels[] = { screen->title, screen->subtitle, screen->pairing_info,
            screen->details, screen->device_info };
        PangoAttrList* attrs = pango_attr_list_new();
        pango_attr_list_insert(attrs, pango_attr_scale_new(factor));
        for (guint i = 0; i < G_N_ELEMENTS(labels); ++i)
        {
            if (labels[i] != NULL)
            {
                gtk_label_set_attributes(GTK_LABEL(labels[i]), attrs);
            }
        }
        pango_attr_list_unref(attrs);
        gtk_widget_set_margin_start(screen->content, (int)(SCREEN_MARGIN * factor));
        gtk_widget_set_margin_end(screen->content, (int)(SCREEN_MARGIN * factor));
        gtk_drawing_area_set_content_width(GTK_DRAWING_AREA(screen->activity), (int)(44 * factor));
        gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(screen->activity), (int)(12 * factor));
    }
    screen->show_details = v->status_message;
    screen->show_device = v->device_info;
    sync_activity(screen->activity, screen);
    if (gtk_widget_get_width(state->waiting_view) > 0)
    {
        fit_artwork(NULL, gtk_widget_get_width(state->waiting_view),
            gtk_widget_get_height(state->waiting_view), screen);
    }
    refresh_scene(state);
}

void show_waiting_screen(void)
{
    RendererState* state = renderer_state();
    refresh_scene(state);
    gtk_stack_set_visible_child(GTK_STACK(state->stack), state->waiting_view);
}

/* Expire independently of the agent so a stopped service cannot leave a stale code visible. */
static gboolean refresh_pairing(gpointer data)
{
    WaitingScreen* screen = data;
    gint64 remaining = screen->pairing_expiry - g_get_real_time() / G_USEC_PER_SEC;
    if (remaining <= 0)
    {
        screen->pairing_timer = 0;
        screen->pairing_expiry = 0;
        screen->enrollment = SCENE_PAIRING_REFRESH;
        refresh_scene(renderer_state());
        return G_SOURCE_REMOVE;
    }
    g_autofree char* details
        = g_strdup_printf("Expires in %02" G_GINT64_FORMAT ":%02" G_GINT64_FORMAT "   •   %s",
            remaining / 60, remaining % 60, screen->pairing_device);
    set_text(screen->pairing_info, details);
    return G_SOURCE_CONTINUE;
}

void webview_show_pairing(
    const char* code, const char* hostname, const char* version, gint64 expires_at)
{
    RendererState* state = renderer_state();
    WaitingScreen* screen = state->waiting_screen;
    screen->enrollment = SCENE_PAIRING;
    screen->pairing_expiry = expires_at;
    state->control_state = CONTROL_CONNECTING;
    set_text(state->friendly_name, "");
    if (screen->device_info)
    {
        set_text(screen->device_info, "");
    }
    if (state->playlist.count > 0)
    {
        webview_restore_default();
    }
    else
    {
        show_waiting_screen();
    }
    g_autofree char* formatted = g_strdup_printf("%.4s-%.4s", code, code + 4);
    set_text(screen->title, formatted);
    g_free(screen->pairing_device);
    screen->pairing_device = g_strdup_printf("%s   •   %s", hostname, version);
    g_clear_handle_id(&screen->pairing_timer, g_source_remove);
    if (refresh_pairing(screen) == G_SOURCE_CONTINUE)
    {
        screen->pairing_timer = g_timeout_add(1000, refresh_pairing, screen);
    }
}

void webview_set_default_status(const char* agent_name, const char* friendly_name,
    const char* agent_ip, const char* stage, const char* severity, const char* message)
{
    RendererState* state = renderer_state();
    gtk_label_set_text(GTK_LABEL(state->friendly_name), friendly_name != NULL ? friendly_name : "");
    if (stage == NULL || *stage == '\0')
    {
        stage = DEFAULT_STATUS_STAGE;
    }
    if (severity == NULL || *severity == '\0')
    {
        severity = "info";
    }
    g_print("[UI] Waiting status stage=%s severity=%s\n", stage, severity);

    WaitingScreen* screen = state->waiting_screen;
    if (g_str_equal(stage, "pairing_required"))
    {
        screen->enrollment = SCENE_PAIRING_REQUIRED;
    }
    else if (g_str_equal(stage, "pairing_check"))
    {
        screen->enrollment = SCENE_PAIRING_CHECK;
    }
    else if (g_str_equal(stage, "pairing_pending"))
    {
        screen->enrollment = SCENE_PAIRING_PENDING;
    }
    else if (g_str_equal(stage, "pairing_disabled"))
    {
        screen->enrollment = SCENE_PAIRING_DISABLED;
    }
    else if (g_str_equal(stage, "enrollment_unavailable"))
    {
        screen->enrollment = SCENE_ENROLLMENT_UNAVAILABLE;
        state->control_state = CONTROL_DISCONNECTED;
    }
    else if (g_str_equal(stage, "initializing") || g_str_equal(stage, "connecting_control")
        || g_str_equal(stage, DEFAULT_STATUS_STAGE) || neodse_transport_failure_stage(stage))
    {
        /* Only an approved agent initializes the content and control workers. */
        screen->enrollment = SCENE_STARTING;
    }
    if (screen->enrollment != SCENE_PAIRING)
    {
        g_clear_handle_id(&screen->pairing_timer, g_source_remove);
        screen->pairing_expiry = 0;
        g_clear_pointer(&screen->pairing_device, g_free);
        set_text(screen->pairing_info, "");
    }
    if ((screen->enrollment == SCENE_PAIRING_REQUIRED || screen->enrollment == SCENE_PAIRING_PENDING
            || screen->enrollment == SCENE_PAIRING_DISABLED)
        && state->playlist.count > 0)
    {
        webview_restore_default();
    }
    gboolean proxy_lost = g_str_equal(stage, "proxy_connection_lost");
    if (proxy_lost || g_str_equal(stage, "proxy_connection_restored"))
    {
        state->proxy_relay_failure = proxy_lost;
        if (screen->details != NULL)
        {
            g_set_str(&screen->proxy_message, proxy_lost ? message : NULL);
        }
    }
    else if (!g_str_equal(stage, "initializing") || state->control_state == CONTROL_STARTING)
    {
        /* A late local initialization update cannot supersede a connection report. */
        if (neodse_transport_failure_stage(stage))
        {
            state->control_state = CONTROL_DISCONNECTED;
        }
        else if (g_str_equal(stage, "connecting_control"))
        {
            /* A restarted agent reports initial connection while its old playlist is retained. */
            state->control_state = state->control_state == CONTROL_STARTING
                    || state->control_state == CONTROL_CONNECTING
                ? CONTROL_CONNECTING
                : CONTROL_DISCONNECTED;
        }
        else if (g_str_equal(stage, DEFAULT_STATUS_STAGE))
        {
            state->control_state = CONTROL_CONNECTED;
        }
        if (screen->details != NULL)
        {
            g_set_str(&screen->control_message, message);
        }
    }

    if (screen->device_info != NULL)
    {
        g_autofree char* info = g_strdup_printf("%s  •  LAN: %s",
            agent_name && *agent_name ? agent_name : "Unknown agent",
            agent_ip && *agent_ip ? agent_ip : "IP unavailable");
        set_text(screen->device_info, info);
    }
    if (gtk_stack_get_visible_child(GTK_STACK(state->stack)) == state->waiting_view)
    {
        refresh_scene(state);
    }
    playlist_connection_changed();
    update_overlays();
}

static GtkWidget* append_label(GtkWidget* box, const char* style, const char* text)
{
    GtkWidget* label = gtk_label_new(text);
    gtk_widget_add_css_class(label, style);
    gtk_label_set_wrap(GTK_LABEL(label), TRUE);
    gtk_label_set_wrap_mode(GTK_LABEL(label), PANGO_WRAP_WORD_CHAR);
    gtk_label_set_justify(GTK_LABEL(label), GTK_JUSTIFY_CENTER);
    gtk_label_set_max_width_chars(GTK_LABEL(label), 54);
    gtk_box_append(GTK_BOX(box), label);
    return label;
}

static GtkWidget* append_diagnostic(GtkWidget* box, int lines)
{
    GtkWidget* label = append_label(box, "waiting-details", "");
    gtk_label_set_ellipsize(GTK_LABEL(label), PANGO_ELLIPSIZE_END);
    gtk_label_set_lines(GTK_LABEL(label), lines);
    return label;
}

static GtkWidget* append_drawing(WaitingScreen* screen, GtkDrawingAreaDrawFunc draw)
{
    GtkWidget* area = gtk_drawing_area_new();
    gtk_widget_set_halign(area, GTK_ALIGN_CENTER);
    gtk_drawing_area_set_draw_func(GTK_DRAWING_AREA(area), draw, screen, NULL);
    gtk_box_append(GTK_BOX(screen->content), area);
    return area;
}

void create_waiting_screen(void)
{
    RendererState* state = renderer_state();
    WaitingScreen* screen = g_new0(WaitingScreen, 1);
    state->waiting_screen = screen;
    screen->artwork_scale = 1.0;
    screen->output_factor = 1.0;
    screen->animation_enabled = TRUE;
    state->waiting_view = gtk_overlay_new();
    gtk_widget_add_css_class(state->waiting_view, "waiting-screen");
    /* A zero-minimum-size base keeps the overlay from resizing the fullscreen window. */
    GtkWidget* base = gtk_drawing_area_new();
    gtk_overlay_set_child(GTK_OVERLAY(state->waiting_view), base);

    screen->content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_halign(screen->content, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(screen->content, GTK_ALIGN_CENTER);
    gtk_widget_set_margin_start(screen->content, SCREEN_MARGIN);
    gtk_widget_set_margin_end(screen->content, SCREEN_MARGIN);
    gtk_overlay_add_overlay(GTK_OVERLAY(state->waiting_view), screen->content);

    screen->artwork = append_drawing(screen, draw_artwork);
    g_signal_connect(base, "resize", G_CALLBACK(fit_artwork), screen);

    screen->title = append_label(screen->content, "waiting-title", scenes[SCENE_STARTING].title);
    screen->subtitle
        = append_label(screen->content, "waiting-subtitle", scenes[SCENE_STARTING].subtitle);
    gdk_rgba_parse(&screen->accent, scenes[SCENE_STARTING].color);

    screen->pairing_info = append_label(screen->content, "waiting-details", "");
    gtk_label_set_ellipsize(GTK_LABEL(screen->pairing_info), PANGO_ELLIPSIZE_END);
    gtk_label_set_lines(GTK_LABEL(screen->pairing_info), 1);
    gtk_widget_set_visible(screen->pairing_info, FALSE);
    screen->activity = append_drawing(screen, draw_activity);
    gtk_drawing_area_set_content_width(GTK_DRAWING_AREA(screen->activity), 44);
    gtk_drawing_area_set_content_height(GTK_DRAWING_AREA(screen->activity), 12);
    g_signal_connect(screen->activity, "map", G_CALLBACK(sync_activity), screen);
    g_signal_connect(screen->activity, "unmap", G_CALLBACK(sync_activity), screen);
    g_signal_connect_object(gtk_widget_get_settings(screen->activity),
        "notify::gtk-enable-animations", G_CALLBACK(activity_preference_changed), screen->activity,
        0);

    screen->details = append_diagnostic(screen->content, 2);
    if (screen->details != NULL)
    {
        gtk_widget_set_visible(screen->details, FALSE);
    }
    screen->device_info = append_diagnostic(screen->content, 1);
    gtk_widget_set_visible(screen->device_info, FALSE);

    install_overlay_css(".waiting-screen { background-color: #0b1019; }"
                        " .waiting-title { color: #f1f5fa; font-size: 54px; font-weight: 700; }"
                        " .pairing-code { font-family: monospace; letter-spacing: 4px; }"
                        " .waiting-subtitle { color: #b8c6d7; font-size: 20px; }"
                        " .waiting-details { color: #9db1c9; font-size: 15px; }"
                        " .compact .waiting-title { font-size: 28px; }"
                        " .compact .waiting-subtitle { font-size: 15px; }"
                        " .compact .waiting-details { font-size: 13px; }");
}

/* The window has already unmapped and destroyed the screen widgets. */
void destroy_waiting_screen(void)
{
    WaitingScreen* screen = renderer_state()->waiting_screen;
    g_clear_handle_id(&screen->activity_timer, g_source_remove);
    g_clear_handle_id(&screen->pairing_timer, g_source_remove);
    g_free(screen->pairing_device);
    g_free(screen->control_message);
    g_free(screen->proxy_message);
    g_free(screen);
}
