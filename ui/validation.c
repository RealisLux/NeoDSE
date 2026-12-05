/*
 * File purpose: Implements strict validation for every value crossing from the
 * agent into renderer networking, authentication, and playlist state.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "validation.h"
#include <math.h>
#include <string.h>

#define RUNTIME_SOCKET_PREFIX "/run/neodse/"

const char* neodse_env_setting_name(const char* name, const char* legacy_name)
{
    return g_getenv(name) != NULL ? name : legacy_name;
}

double neodse_env_scale(const char* name)
{
    const char* value = g_getenv(name);
    if (value == NULL || *value == '\0')
    {
        return 1.0;
    }
    char* end = NULL;
    double scale = g_ascii_strtod(value, &end);
    if (end == value || *end != '\0' || !isfinite(scale) || scale < 0.5 || scale > 3.0)
    {
        g_printerr("[UI] ! Invalid %s; using 1.0\n", name);
        return 1.0;
    }
    g_print("[UI] %s=%.2f\n", name, scale);
    return scale;
}

gboolean neodse_env_visibility(const char* name, gboolean fallback)
{
    const char* value = g_getenv(name);

    if (g_strcmp0(value, "show") == 0)
    {
        return TRUE;
    }
    if (g_strcmp0(value, "hide") == 0)
    {
        return FALSE;
    }
    if (value != NULL && value[0] != '\0')
    {
        g_printerr("[UI] ! Invalid %s; using %s\n", name, fallback ? "show" : "hide");
    }
    return fallback;
}

guint neodse_env_disconnect_grace_seconds(void)
{
    const char* name = "NEODSE_UI_DISCONNECT_GRACE_SECONDS";
    const guint fallback = 5;
    const char* value = g_getenv(name);
    if (value == NULL || *value == '\0')
    {
        return fallback;
    }

    guint64 seconds;
    if (!g_ascii_string_to_unsigned(value, 10, 0, 3600, &seconds, NULL))
    {
        g_printerr("[UI] ! Invalid %s; using %u\n", name, fallback);
        return fallback;
    }
    return (guint)seconds;
}

static GUri* parse_bounded_uri(const char* value, size_t maximum)
{
    if (value == NULL || strlen(value) > maximum)
    {
        return NULL;
    }
    return g_uri_parse(value, G_URI_FLAGS_NONE, NULL);
}

gboolean neodse_valid_remote_url(const char* value)
{
    g_autoptr(GUri) uri = parse_bounded_uri(value, PLAYLIST_URL_MAX);
    if (uri == NULL)
    {
        return FALSE;
    }

    const char* scheme = g_uri_get_scheme(uri);
    const char* host = g_uri_get_host(uri);
    return (g_strcmp0(scheme, "http") == 0 || g_strcmp0(scheme, "https") == 0) && host != NULL
        && host[0] != '\0' && strchr(host, ':') == NULL && g_uri_get_userinfo(uri) == NULL;
}

gboolean neodse_valid_proxy_url(const char* value)
{
    g_autoptr(GUri) uri = parse_bounded_uri(value, 256);
    if (uri == NULL)
    {
        return FALSE;
    }

    const char* path = g_uri_get_path(uri);
    gint port = g_uri_get_port(uri);
    return g_strcmp0(g_uri_get_scheme(uri), "http") == 0
        && g_strcmp0(g_uri_get_host(uri), "127.0.0.1") == 0 && port > 0 && port <= 65535
        && g_uri_get_userinfo(uri) == NULL
        && (path == NULL || path[0] == '\0' || g_strcmp0(path, "/") == 0)
        && g_uri_get_query(uri) == NULL && g_uri_get_fragment(uri) == NULL;
}

gboolean neodse_valid_agent_id(const char* value)
{
    if (value == NULL)
    {
        return FALSE;
    }
    size_t length = strlen(value);
    if (length == 0 || length > 32 || !g_ascii_isalnum(value[0]))
    {
        return FALSE;
    }
    for (size_t i = 1; i < length; i++)
    {
        if (!g_ascii_isalnum(value[i]) && value[i] != '_' && value[i] != '-')
        {
            return FALSE;
        }
    }
    return TRUE;
}

gboolean neodse_valid_proxy_token(const char* value)
{
    return value != NULL && strlen(value) == 64 && strspn(value, "0123456789abcdef") == 64;
}

gboolean neodse_valid_socket_path(const char* value, size_t maximum)
{
    if (value == NULL || !g_str_has_prefix(value, RUNTIME_SOCKET_PREFIX)
        || strlen(value) >= maximum)
    {
        return FALSE;
    }

    const char* name = value + (sizeof(RUNTIME_SOCKET_PREFIX) - 1);
    return name[0] != '\0' && strcmp(name, ".") != 0 && strcmp(name, "..") != 0
        && strchr(name, '/') == NULL;
}

gboolean neodse_valid_playlist_timing(gint64 interval, gint64 start_time)
{
    return (interval == 0
               || (interval >= PLAYLIST_INTERVAL_MIN && interval <= PLAYLIST_INTERVAL_MAX))
        && start_time >= 0 && start_time <= PLAYLIST_START_MAX;
}

gboolean neodse_valid_playlist_interval(gint64 interval, guint count)
{
    return count == 1 ? interval == 0 : neodse_valid_playlist_timing(interval, 0) && interval != 0;
}

gboolean neodse_valid_peer_uid(uid_t peer_uid, uid_t agent_uid)
{
    return peer_uid == 0 || peer_uid == agent_uid;
}

gboolean neodse_proxy_failure_status(guint status)
{
    return status == 407 || (status >= 502 && status <= 504);
}

gboolean neodse_transport_failure_stage(const char* stage)
{
    return g_strcmp0(stage, "connection_lost") == 0;
}
