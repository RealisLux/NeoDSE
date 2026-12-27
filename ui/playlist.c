/*
 * File purpose: Schedules playlist rotation from wall-clock time, reloads and
 * retries playlist views, and restores the local waiting screen.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"

#define PROXY_RETRY_SECONDS 10

static gboolean is_current_view(RendererState* state, WebKitWebView* view, int index)
{
    return index >= 0 && index < state->playlist.count && view != NULL
        && state->views[index] == view;
}

void playlist_view_committed(WebKitWebView* view, int index)
{
    RendererState* state = renderer_state();
    if (is_current_view(state, view, index))
    {
        g_clear_pointer(&state->initial_urls[index], g_free);
    }
}

static void reload_playlist_view(RendererState* state, int index, gboolean bypass_cache)
{
    WebKitWebView* view = state->views[index];
    /* A crash before the first commit leaves WebKit without a reload target. */
    if (state->initial_urls[index] != NULL && (state->proxy_content_failures & (1U << index)))
    {
        webkit_web_view_load_uri(view, state->initial_urls[index]);
    }
    else if (bypass_cache)
    {
        webkit_web_view_reload_bypass_cache(view);
    }
    else
    {
        webkit_web_view_reload(view);
    }
}

static gboolean retry_playlist_view(gpointer data)
{
    RendererState* state = renderer_state();
    int index = GPOINTER_TO_INT(data);
    state->retry_timers[index] = 0;
    g_print("[UI] Retrying playlist view index=%d\n", index);
    reload_playlist_view(state, index, FALSE);
    return G_SOURCE_REMOVE;
}

void playlist_record_view_failure(WebKitWebView* view, int index, gboolean failed)
{
    RendererState* state = renderer_state();
    if (!is_current_view(state, view, index))
    {
        return;
    }

    guint* retry = &state->retry_timers[index];
    if (failed)
    {
        state->proxy_content_failures |= 1U << index;
        if (*retry == 0)
        {
            *retry = g_timeout_add_seconds(
                PROXY_RETRY_SECONDS, retry_playlist_view, GINT_TO_POINTER(index));
        }
    }
    else
    {
        state->proxy_content_failures &= ~(1U << index);
        g_clear_handle_id(retry, g_source_remove);
    }
    update_overlays();
}

void playlist_reload(void)
{
    RendererState* state = renderer_state();
    for (int i = 0; i < state->playlist.count; i++)
    {
        g_clear_handle_id(&state->retry_timers[i], g_source_remove);
        reload_playlist_view(state, i, TRUE);
    }
}

void playlist_clear(void)
{
    RendererState* state = renderer_state();
    g_clear_handle_id(&state->rotation_timer, g_source_remove);
    g_clear_handle_id(&state->disconnect_timer, g_source_remove);
    /* Ignore final signals emitted synchronously when a discarded view stops loading. */
    int count = state->playlist.count;
    state->playlist = (Playlist) { 0 };
    for (int i = 0; i < count; i++)
    {
        g_clear_handle_id(&state->retry_timers[i], g_source_remove);
        g_clear_pointer(&state->initial_urls[i], g_free);
        WebKitWebView* view = g_steal_pointer(&state->views[i]);
        webkit_web_view_stop_loading(view);
        gtk_stack_remove(GTK_STACK(state->stack), GTK_WIDGET(view));
    }
    state->proxy_content_failures = 0;
}

/* Check wall time even after activation: a clock correction can return us to waiting. */
static gboolean update_from_clock(gpointer data)
{
    (void)data;
    RendererState* state = renderer_state();
    Playlist* playlist = &state->playlist;
    if (playlist->count <= 0)
    {
        return G_SOURCE_REMOVE;
    }

    time_t now = time(NULL);
    playlist->started = now >= playlist->start_time;
    if (!playlist->started)
    {
        g_clear_handle_id(&state->disconnect_timer, g_source_remove);
    }
    if (!playlist->started || (state->playlist_disconnected && state->disconnect_timer == 0))
    {
        show_waiting_screen();
        return G_SOURCE_CONTINUE;
    }

    int index = 0;
    if (playlist->interval > 0)
    {
        gint64 elapsed = (gint64)now - (gint64)playlist->start_time;
        /* Derive position from the clock so delayed ticks cannot accumulate drift. */
        gint64 ends[MAX_VIEWS];
        gint64 cycle = 0;
        for (int i = 0; i < playlist->count; i++)
        {
            cycle += playlist->durations[i] ? playlist->durations[i] : playlist->interval;
            ends[i] = cycle;
        }
        /* Keep the first view visible if the schedule has no positive cycle. */
        if (cycle > 0)
        {
            gint64 position = elapsed % cycle;
            while (index + 1 < playlist->count && position >= ends[index])
            {
                index++;
            }
        }
    }
    GtkWidget* view = GTK_WIDGET(state->views[index]);
    gtk_stack_set_visible_child(GTK_STACK(state->stack), view);
    gtk_widget_grab_focus(view);
    return G_SOURCE_CONTINUE;
}

/* Show the outage without removing any of the loaded playlist widgets. */
static gboolean expire_disconnect_grace(gpointer data)
{
    renderer_state()->disconnect_timer = 0;
    update_from_clock(data);
    return G_SOURCE_REMOVE;
}

void playlist_connection_changed(void)
{
    RendererState* state = renderer_state();
    gboolean disconnected
        = state->control_state == CONTROL_DISCONNECTED || state->proxy_relay_failure;
    if (state->playlist_disconnected == disconnected)
    {
        return;
    }

    /* One grace period covers every uninterrupted outage, even if its cause changes. */
    state->playlist_disconnected = disconnected;
    if (disconnected && state->playlist.started && state->disconnect_grace_seconds > 0)
    {
        state->disconnect_timer
            = g_timeout_add(state->disconnect_grace_seconds * 1000, expire_disconnect_grace, NULL);
        return;
    }
    g_clear_handle_id(&state->disconnect_timer, g_source_remove);
    update_from_clock(NULL);
}

void playlist_sync(int interval, time_t start_time, FullscreenClock clock)
{
    RendererState* state = renderer_state();
    if (state->playlist.count == 0)
    {
        return;
    }
    g_clear_handle_id(&state->rotation_timer, g_source_remove);
    state->playlist.interval = interval;
    state->playlist.start_time = start_time;
    state->playlist.clock = clock;
    update_from_clock(NULL);
    update_overlays();
    state->rotation_timer = g_timeout_add_seconds(1, update_from_clock, NULL);
}

void playlist_apply(const char* const* urls, int count, int interval, const int* durations,
    time_t start_time, FullscreenClock clock)
{
    RendererState* state = renderer_state();
    playlist_clear();
    state->playlist.count = CLAMP(count, 0, MAX_VIEWS);
    if (state->playlist.count == 0)
    {
        show_waiting_screen();
        return;
    }

    for (int i = 0; i < state->playlist.count; i++)
    {
        state->playlist.durations[i] = durations ? durations[i] : 0;
        WebKitWebView* view = create_web_view(i);
        state->views[i] = view;
        state->initial_urls[i] = g_strdup(urls[i]);
        webkit_web_view_load_uri(view, urls[i]);
        gtk_stack_add_child(GTK_STACK(state->stack), GTK_WIDGET(view));
    }

    playlist_sync(interval, start_time, clock);
    if (state->playlist.started)
    {
        g_print("[UI] Playlist activated count=%d interval=%d\n", state->playlist.count, interval);
    }
    else
    {
        g_print("[UI] Playlist scheduled count=%d start_at=%" G_GINT64_FORMAT "\n",
            state->playlist.count, (gint64)start_time);
    }
}

void webview_restore_default(void)
{
    RendererState* state = renderer_state();
    playlist_clear();
    g_clear_handle_id(&state->custom_banner_timer, g_source_remove);
    update_overlays();
    show_waiting_screen();
}
