/*
 * File purpose: Coordinates the GTK/WebKit renderer lifecycle and proxy networking.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "ipc.h"
#include "renderer_state.h"
#include "validation.h"

#define BLOCKED_PROXY_URL "http://127.0.0.1:1"

static RendererState* current_renderer;

RendererState* renderer_state(void)
{
    if (current_renderer == NULL || current_renderer->owner != g_thread_self())
    {
        g_error("Renderer state accessed outside its GTK owner lifetime");
    }
    return current_renderer;
}

/* WebKit can change the cursor after pointer movement. VNC draws its own pointer. */
static void enforce_webview_cursor_disabled(GObject* object, GParamSpec* property, gpointer data)
{
    (void)property;
    (void)data;
    GtkWidget* widget = GTK_WIDGET(object);
    GdkCursor* cursor = gtk_widget_get_cursor(widget);
    if (cursor == NULL || g_strcmp0(gdk_cursor_get_name(cursor), "none") != 0)
    {
        gtk_widget_set_cursor_from_name(widget, "none");
    }
}

static void playlist_view_load_changed(WebKitWebView* view, WebKitLoadEvent event, gpointer data)
{
    (void)view;
    if (event == WEBKIT_LOAD_FINISHED)
    {
        g_print("[UI] Playlist view loaded index=%d\n", GPOINTER_TO_INT(data));
    }
}

static gboolean playlist_view_decide_policy(WebKitWebView* view, WebKitPolicyDecision* decision,
    WebKitPolicyDecisionType type, gpointer data)
{
    if (type == WEBKIT_POLICY_DECISION_TYPE_RESPONSE)
    {
        WebKitResponsePolicyDecision* response = WEBKIT_RESPONSE_POLICY_DECISION(decision);
        if (webkit_response_policy_decision_is_main_frame_main_resource(response))
        {
            guint status = webkit_uri_response_get_status_code(
                webkit_response_policy_decision_get_response(response));
            playlist_record_view_failure(
                view, GPOINTER_TO_INT(data), neodse_proxy_failure_status(status));
        }
    }
    return FALSE;
}

static gboolean playlist_view_load_failed(
    WebKitWebView* view, WebKitLoadEvent event, const gchar* uri, GError* error, gpointer data)
{
    (void)event;
    (void)uri;
    int index = GPOINTER_TO_INT(data);
    if (g_error_matches(error, WEBKIT_POLICY_ERROR,
            WEBKIT_POLICY_ERROR_FRAME_LOAD_INTERRUPTED_BY_POLICY_CHANGE))
    {
        g_print("[UI] Playlist view navigation continued index=%d\n", index);
        return FALSE;
    }
    if (g_error_matches(error, WEBKIT_NETWORK_ERROR, WEBKIT_NETWORK_ERROR_CANCELLED))
    {
        return FALSE;
    }
    g_printerr("[UI] ! Playlist view load failed index=%d domain=%u code=%d\n", index,
        error != NULL ? error->domain : 0, error != NULL ? error->code : 0);
    playlist_record_view_failure(view, index, TRUE);
    return FALSE;
}

static void playlist_view_process_terminated(
    WebKitWebView* view, WebKitWebProcessTerminationReason reason, gpointer data)
{
    if (reason != WEBKIT_WEB_PROCESS_TERMINATED_BY_API)
    {
        int index = GPOINTER_TO_INT(data);
        g_printerr(
            "[UI] ! Playlist web process terminated index=%d reason=%d\n", index, (int)reason);
        playlist_record_view_failure(view, index, TRUE);
    }
}

static gboolean proxy_authenticate_cb(
    WebKitWebView* view, WebKitAuthenticationRequest* request, gpointer data)
{
    (void)view;
    (void)data;
    RendererState* state = renderer_state();
    if (!webkit_authentication_request_is_for_proxy(request) || state->proxy_agent_id == NULL
        || state->proxy_auth_token == NULL)
    {
        /* An unattended display cannot interact with a website login dialog. */
        webkit_authentication_request_cancel(request);
        return TRUE;
    }

    /* A stale credential cached by WebKit must never override the agent's latest token. */
    webkit_authentication_request_set_can_save_credentials(request, FALSE);
    webkit_authentication_request_set_proposed_credential(request, NULL);
    WebKitCredential* credential = webkit_credential_new(
        state->proxy_agent_id, state->proxy_auth_token, WEBKIT_CREDENTIAL_PERSISTENCE_NONE);
    webkit_authentication_request_authenticate(request, credential);
    webkit_credential_free(credential);
    return TRUE;
}

WebKitWebView* create_web_view(int index)
{
    RendererState* state = renderer_state();
    WebKitWebView* view = WEBKIT_WEB_VIEW(
        g_object_new(WEBKIT_TYPE_WEB_VIEW, "network-session", state->network_session, NULL));
    WebKitSettings* settings = webkit_web_view_get_settings(view);
    webkit_settings_set_enable_developer_extras(settings, FALSE);
    webkit_settings_set_enable_write_console_messages_to_stdout(settings, FALSE);
    webkit_settings_set_allow_file_access_from_file_urls(settings, FALSE);
    webkit_settings_set_allow_universal_access_from_file_urls(settings, FALSE);

    /* Remote seats may lack initial keyboard focus. Playlist rotation focuses each active view. */
    gtk_widget_set_focusable(GTK_WIDGET(view), TRUE);
    webkit_web_view_set_zoom_level(view, state->webview_zoom_level);
    g_signal_connect(view, "authenticate", G_CALLBACK(proxy_authenticate_cb), NULL);
    browser_configure_view(view);
    g_signal_connect(view, "notify::cursor", G_CALLBACK(enforce_webview_cursor_disabled), NULL);
    gtk_widget_set_cursor_from_name(GTK_WIDGET(view), "none");
    gpointer data = GINT_TO_POINTER(index);
    g_signal_connect(view, "load-changed", G_CALLBACK(playlist_view_load_changed), data);
    g_signal_connect(view, "load-failed", G_CALLBACK(playlist_view_load_failed), data);
    g_signal_connect(
        view, "web-process-terminated", G_CALLBACK(playlist_view_process_terminated), data);
    g_signal_connect(view, "decide-policy", G_CALLBACK(playlist_view_decide_policy), data);
    return view;
}

static void configure_network_proxy(void)
{
    RendererState* state = renderer_state();
    WebKitNetworkProxySettings* settings = webkit_network_proxy_settings_new(
        state->proxy_url != NULL ? state->proxy_url : BLOCKED_PROXY_URL, NULL);
    webkit_network_session_set_proxy_settings(
        state->network_session, WEBKIT_NETWORK_PROXY_MODE_CUSTOM, settings);
    webkit_network_proxy_settings_free(settings);
    if (state->proxy_url != NULL)
    {
        g_print("[UI] WebKit proxy set to: %s\n", state->proxy_url);
    }
    else
    {
        g_print("[UI] Remote networking blocked until proxy configuration arrives\n");
    }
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
    state->network_session = webkit_network_session_new_ephemeral();
    browser_configure_session(state->network_session);
    configure_network_proxy();
    state->webview_zoom_level = neodse_env_scale("NEODSE_UI_ZOOM");
    state->show_status_logo = neodse_env_visibility("NEODSE_UI_STATUS_LOGO", TRUE);
    state->status_logo_scale = neodse_env_scale("NEODSE_STATUS_LOGO_SCALE");

    state->window = gtk_window_new();
    gtk_window_fullscreen(GTK_WINDOW(state->window));
    GtkOverlay* overlay = GTK_OVERLAY(gtk_overlay_new());
    state->stack = gtk_stack_new();
    gtk_overlay_set_child(overlay, state->stack);
    create_overlays(overlay);
    state->status_logo = create_status_logo();
    gtk_overlay_add_overlay(overlay, state->status_logo);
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
    update_waiting_screen(NULL, NULL, NULL, NULL, NULL);
}

void webview_set_proxy_config(const char* url)
{
    g_set_str(&renderer_state()->proxy_url, url);
    configure_network_proxy();
    ipc_proxy_state_changed();
    update_overlays();
}

void webview_set_default_status(const char* agent_name, const char* friendly_name,
    const char* agent_ip, const char* tunnel_ip, const char* stage, const char* severity,
    const char* message)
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

    if (g_str_equal(stage, "proxy_connection_lost"))
    {
        state->proxy_relay_failure = TRUE;
    }
    else if (g_str_equal(stage, "proxy_connection_restored"))
    {
        state->proxy_relay_failure = FALSE;
    }
    else
    {
        state->transport_failure = neodse_transport_failure_stage(stage);
    }
    update_overlays();
    update_waiting_screen(agent_name, agent_ip, tunnel_ip, severity, message);
}

void webview_set_proxy_auth(const char* agent_id, const char* token)
{
    RendererState* state = renderer_state();
    g_set_str(&state->proxy_agent_id, agent_id);
    g_set_str(&state->proxy_auth_token, token);
    state->proxy_auth_received = TRUE;
    ipc_proxy_state_changed();
    update_overlays();
}

gboolean webview_is_ready_for_remote_content(void)
{
    RendererState* state = renderer_state();
    return state->proxy_url != NULL && state->proxy_auth_received;
}

void webview_destroy(void)
{
    RendererState* state = renderer_state();
    playlist_clear();
    destroy_overlays();
    destroy_waiting_screen();
    g_clear_pointer(&state->status_logo_mask, cairo_surface_destroy);
    gtk_window_destroy(GTK_WINDOW(state->window));
    g_free(state->proxy_url);
    g_free(state->proxy_agent_id);
    g_free(state->proxy_auth_token);
    g_clear_object(&state->network_session);
    g_clear_pointer(&current_renderer, g_free);
}
