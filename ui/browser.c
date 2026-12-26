/*
 * File purpose: Owns WebKit views, proxy routing, browser policy and recovery signals.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "renderer_state.h"
#include "validation.h"

#define BLOCKED_PROXY_URL "http://127.0.0.1:1"

static gboolean deny_permission(
    WebKitWebView* view, WebKitPermissionRequest* request, gpointer data)
{
    (void)view;
    (void)data;
    webkit_permission_request_deny(request);
    return TRUE;
}

static gboolean dismiss_script_dialog(
    WebKitWebView* view, WebKitScriptDialog* dialog, gpointer data)
{
    (void)view;
    (void)data;
    WebKitScriptDialogType type = webkit_script_dialog_get_dialog_type(dialog);
    if (type == WEBKIT_SCRIPT_DIALOG_CONFIRM || type == WEBKIT_SCRIPT_DIALOG_BEFORE_UNLOAD_CONFIRM)
    {
        /* WebKit's before-unload implementation uses TRUE for Leave Page.
         * Some installed GIR documentation incorrectly describes TRUE as Stay. */
        webkit_script_dialog_confirm_set_confirmed(
            dialog, type == WEBKIT_SCRIPT_DIALOG_BEFORE_UNLOAD_CONFIRM);
    }
    /* Alert and prompt use their dismissed result. The synchronous dialog is
     * closed when WebKit releases it after this handled signal returns. */
    return TRUE;
}

static gboolean deny_print(WebKitWebView* view, WebKitPrintOperation* operation, gpointer data)
{
    (void)view;
    (void)operation;
    (void)data;
    return TRUE;
}

static gboolean cancel_file_chooser(
    WebKitWebView* view, WebKitFileChooserRequest* request, gpointer data)
{
    (void)view;
    (void)data;
    webkit_file_chooser_request_cancel(request);
    return TRUE;
}

static void cancel_download(WebKitNetworkSession* session, WebKitDownload* download, gpointer data)
{
    (void)session;
    (void)data;
    webkit_download_cancel(download);
}

static gboolean decide_policy(WebKitWebView* view, WebKitPolicyDecision* decision,
    WebKitPolicyDecisionType type, gpointer data)
{
    switch (type)
    {
    case WEBKIT_POLICY_DECISION_TYPE_NAVIGATION_ACTION:
    {
        WebKitNavigationAction* action = webkit_navigation_policy_decision_get_navigation_action(
            WEBKIT_NAVIGATION_POLICY_DECISION(decision));
        const char* uri = webkit_uri_request_get_uri(webkit_navigation_action_get_request(action));
        if (g_strcmp0(uri, "about:blank") == 0 || neodse_valid_remote_url(uri))
        {
            return FALSE;
        }
        break;
    }
    case WEBKIT_POLICY_DECISION_TYPE_NEW_WINDOW_ACTION:
        break;
    case WEBKIT_POLICY_DECISION_TYPE_RESPONSE:
    {
        WebKitResponsePolicyDecision* response = WEBKIT_RESPONSE_POLICY_DECISION(decision);
        if (webkit_response_policy_decision_is_main_frame_main_resource(response))
        {
            guint status = webkit_uri_response_get_status_code(
                webkit_response_policy_decision_get_response(response));
            playlist_record_view_failure(
                view, GPOINTER_TO_INT(data), neodse_proxy_failure_status(status));
        }
        return FALSE;
    }
    default:
        return FALSE;
    }
    webkit_policy_decision_ignore(decision);
    return TRUE;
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
    if (event == WEBKIT_LOAD_COMMITTED)
    {
        playlist_view_committed(view, GPOINTER_TO_INT(data));
    }
    else if (event == WEBKIT_LOAD_FINISHED)
    {
        g_print("[UI] Playlist view loaded index=%d\n", GPOINTER_TO_INT(data));
    }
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
    if (!webkit_authentication_request_is_for_proxy(request) || state->proxy_credential == NULL)
    {
        /* An unattended display cannot interact with a website login dialog. */
        webkit_authentication_request_cancel(request);
        return TRUE;
    }

    /* A stale credential cached by WebKit must never override the agent's latest token. */
    webkit_authentication_request_set_can_save_credentials(request, FALSE);
    webkit_authentication_request_set_proposed_credential(request, NULL);
    webkit_authentication_request_authenticate(request, state->proxy_credential);
    return TRUE;
}

static void configure_network_proxy(RendererState* state)
{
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

WebKitWebView* create_web_view(int index)
{
    RendererState* state = renderer_state();
    if (state->network_session == NULL)
    {
        state->network_session = webkit_network_session_new_ephemeral();
        webkit_network_session_set_tls_errors_policy(
            state->network_session, WEBKIT_TLS_ERRORS_POLICY_FAIL);
        g_signal_connect(
            state->network_session, "download-started", G_CALLBACK(cancel_download), NULL);
        configure_network_proxy(state);
    }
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
    g_signal_connect(view, "permission-request", G_CALLBACK(deny_permission), NULL);
    g_signal_connect(view, "script-dialog", G_CALLBACK(dismiss_script_dialog), NULL);
    g_signal_connect(view, "run-file-chooser", G_CALLBACK(cancel_file_chooser), NULL);
    g_signal_connect(view, "print", G_CALLBACK(deny_print), NULL);
    g_signal_connect(view, "notify::cursor", G_CALLBACK(enforce_webview_cursor_disabled), NULL);
    gtk_widget_set_cursor_from_name(GTK_WIDGET(view), "none");
    gpointer data = GINT_TO_POINTER(index);
    g_signal_connect(view, "load-changed", G_CALLBACK(playlist_view_load_changed), data);
    g_signal_connect(view, "load-failed", G_CALLBACK(playlist_view_load_failed), data);
    g_signal_connect(
        view, "web-process-terminated", G_CALLBACK(playlist_view_process_terminated), data);
    g_signal_connect(view, "decide-policy", G_CALLBACK(decide_policy), data);
    return view;
}

void webview_set_proxy_config(const char* url)
{
    RendererState* state = renderer_state();
    g_set_str(&state->proxy_url, url);
    if (state->network_session != NULL)
    {
        configure_network_proxy(state);
    }
    update_overlays();
}

void webview_set_proxy_auth(const char* agent_id, const char* token)
{
    RendererState* state = renderer_state();
    g_clear_pointer(&state->proxy_credential, webkit_credential_free);
    state->proxy_credential
        = webkit_credential_new(agent_id, token, WEBKIT_CREDENTIAL_PERSISTENCE_NONE);
    update_overlays();
}

gboolean webview_is_ready_for_remote_content(void)
{
    RendererState* state = renderer_state();
    return state->proxy_url != NULL && state->proxy_credential != NULL;
}
