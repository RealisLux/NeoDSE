/*
 * File purpose: Coordinates the GTK renderer window and its lifetime.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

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
    state->appearance = default_appearance();

    state->window = gtk_window_new();
    gtk_window_fullscreen(GTK_WINDOW(state->window));
    GtkOverlay* overlay = GTK_OVERLAY(gtk_overlay_new());
    state->stack = gtk_stack_new();
    gtk_overlay_set_child(overlay, state->stack);
    create_overlays(overlay);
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
    RendererState* state = renderer_state();
    DisplayAppearance* appearance = &state->appearance;
    double previous_zoom = appearance->zoom;
    gboolean flash_changed = appearance->border_flash != input->border_flash;
    double factor = input->output_factor;
    *appearance = *input;
    appearance->zoom *= factor;
    appearance->logo_scale *= factor;
    appearance->clock_scale *= factor;
    appearance->name_scale *= factor;
    appearance->banner_scale *= factor;
    appearance->artwork_scale *= factor;
    appearance->border_width = MAX(1, (int)(input->border_width * factor + 0.5));
    if (previous_zoom != appearance->zoom)
    {
        for (int i = 0; i < state->playlist.count; i++)
        {
            webkit_web_view_set_zoom_level(state->views[i], appearance->zoom);
        }
    }
    if (flash_changed)
    {
        reschedule_border();
    }
    apply_overlay_settings();
    apply_waiting_settings();
    update_overlays();
}
