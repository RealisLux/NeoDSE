/*
 * File purpose: Coordinates the GTK renderer window and its lifetime.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

static RendererState* current_renderer;

RendererState* renderer_state(void)
{
    if (current_renderer == NULL || current_renderer->owner != g_thread_self())
    {
        g_error("Renderer state accessed outside its GTK owner lifetime");
    }
    return current_renderer;
}

static gboolean window_close_request_cb(GtkWindow* window, gpointer main_loop)
{
    (void)window;
    g_main_loop_quit(main_loop);
    return TRUE;
}

void webview_init(GMainLoop* main_loop)
{
    g_assert(current_renderer == NULL);
    RendererState* state = g_new0(RendererState, 1);
    current_renderer = state;
    state->owner = g_thread_self();
    state->webview_zoom_level = 1.0;
    state->disconnect_grace_seconds = 5;

    state->window = gtk_window_new();
    gtk_window_fullscreen(GTK_WINDOW(state->window));
    GtkOverlay* overlay = GTK_OVERLAY(gtk_overlay_new());
    state->stack = gtk_stack_new();
    gtk_overlay_set_child(overlay, state->stack);
    create_overlays(overlay);
    create_status_logo(overlay);
    create_border(overlay);
    create_waiting_screen();
    gtk_stack_add_named(GTK_STACK(state->stack), state->waiting_view, "default");
    gtk_window_set_child(GTK_WINDOW(state->window), GTK_WIDGET(overlay));

    update_overlays();
    gtk_window_present(GTK_WINDOW(state->window));
    gtk_widget_set_cursor_from_name(state->window, "none");
    gtk_widget_set_cursor_from_name(state->stack, "none");
    gtk_widget_set_cursor_from_name(state->waiting_view, "none");
    g_signal_connect(
        state->window, "close-request", G_CALLBACK(window_close_request_cb), main_loop);
}

void webview_destroy(void)
{
    RendererState* state = renderer_state();
    playlist_clear();
    destroy_overlays();
    gtk_window_destroy(GTK_WINDOW(state->window));
    destroy_waiting_screen();
    g_clear_pointer(&state->status_logo_mask, cairo_surface_destroy);
    g_free(state->proxy_url);
    g_clear_pointer(&state->proxy_credential, webkit_credential_free);
    g_clear_object(&state->network_session);
    g_clear_pointer(&current_renderer, g_free);
}

/* Apply in place on the GTK owner thread. Preserve views, timers and alert lifetimes. */
void webview_apply_settings(const DisplayAppearance* input)
{
    /* Weston supplies integer scaling. Apply the remaining factor once to
     * the original settings, including views created after this update. */
    DisplayAppearance adjusted = *input;
    double factor = input->output_factor;
    adjusted.zoom *= factor;
    adjusted.logo_scale *= factor;
    adjusted.clock_scale *= factor;
    adjusted.name_scale *= factor;
    adjusted.banner_scale *= factor;
    adjusted.artwork_scale *= factor;
    adjusted.border_width = MAX(1, (int)(input->border_width * factor + 0.5));
    const DisplayAppearance* v = &adjusted;
    RendererState* state = renderer_state();
    state->disconnect_grace_seconds = (guint)v->disconnect_grace_seconds;
    if (state->webview_zoom_level != v->zoom)
    {
        state->webview_zoom_level = v->zoom;
        for (int i = 0; i < MAX_VIEWS; i++)
        {
            if (state->views[i] != NULL)
            {
                webkit_web_view_set_zoom_level(state->views[i], v->zoom);
            }
        }
    }
    state->hide_logo = !v->logo;
    resize_status_logo(v->logo_scale);
    apply_waiting_settings(v);
    apply_overlay_settings(v);
    apply_border_settings(v);
    update_overlays();
}
