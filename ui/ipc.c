/*
 * File purpose: Validates agent commands and schedules them on the GTK main thread.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#define _GNU_SOURCE

#include "ipc.h"
#include "validation.h"
#include "webview.h"

#include <json-glib/json-glib.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define RELOAD_DEBOUNCE_MS 2000
#define APPLY_TIMEOUT_SECONDS 15
#define STATUS_FIELD_MAX 256
#define STATUS_MESSAGE_MAX 2048
#define BANNER_MESSAGE_MAX_CHARS 256

typedef enum
{
    UPDATE_DEFAULT,
    UPDATE_PLAYLIST,
    UPDATE_PROXY_CONFIG,
    UPDATE_PROXY_AUTH,
    UPDATE_STATUS,
    UPDATE_BANNER,
    UPDATE_BORDER,
    UPDATE_RELOAD,
    UPDATE_PLAYBACK
} UpdateKind;

/* The command name is required for every object. Each row lists its other allowed keys. */
static const struct
{
    const char* name;
    const char* members[8];
} commands[] = {
    [UPDATE_DEFAULT] = { .name = "default" },
    [UPDATE_PLAYLIST] = { "playlist", { "urls", "interval", "start_at" } },
    [UPDATE_PROXY_CONFIG] = { "proxy_config", { "url" } },
    [UPDATE_PROXY_AUTH] = { "proxy_auth", { "agent_id", "token" } },
    [UPDATE_STATUS] = { "status",
        { "agent_name", "friendly_name", "agent_ip", "tunnel_ip", "stage", "severity",
            "message" } },
    [UPDATE_BANNER] = { "banner", { "message", "severity", "duration_seconds" } },
    [UPDATE_BORDER] = { "border", { "severity", "duration_seconds" } },
    [UPDATE_RELOAD] = { .name = "reload" },
    [UPDATE_PLAYBACK] = { "playback", { "interval", "start_at" } },
};

typedef struct
{
    int count;
    int interval;
    time_t start_time;

    UpdateKind update;
    /* A command owns its string arguments, including URLs for a playlist. */
    char* fields[MAX(MAX_VIEWS, 7)];
    guint duration_seconds;
    gint references;
    GMutex mutex;
    GCond condition;
    gboolean done;
    gboolean applied;
    gboolean cancelled;
} Message;

static gint shutting_down;
static Message* pending_message = NULL;
static guint pending_apply_timer = 0;

static Message* new_message(void)
{
    Message* m = calloc(1, sizeof(Message));
    if (m == NULL)
    {
        return NULL;
    }
    m->references = 1;
    g_mutex_init(&m->mutex);
    g_cond_init(&m->condition);
    return m;
}

static void message_unref(Message* m)
{
    if (!g_atomic_int_dec_and_test(&m->references))
    {
        return;
    }

    for (guint i = 0; i < G_N_ELEMENTS(m->fields); i++)
    {
        free(m->fields[i]);
    }

    g_cond_clear(&m->condition);
    g_mutex_clear(&m->mutex);
    free(m);
}

/* complete_message records the GTK result and wakes a waiting IPC request. */
static void complete_message(Message* m, gboolean applied)
{
    g_mutex_lock(&m->mutex);
    m->done = TRUE;
    m->applied = applied;
    g_cond_broadcast(&m->condition);
    g_mutex_unlock(&m->mutex);
}

/* message_can_apply rejects work whose IPC waiter already timed out. */
static gboolean message_can_apply(Message* m)
{
    gboolean allowed;
    g_mutex_lock(&m->mutex);
    allowed = !m->cancelled;
    g_mutex_unlock(&m->mutex);
    return allowed;
}

/* wait_for_message blocks for bounded GTK application and cancels on timeout.
 */
static gboolean wait_for_message(Message* m)
{
    gint64 deadline = g_get_monotonic_time() + (APPLY_TIMEOUT_SECONDS * G_TIME_SPAN_SECOND);
    g_mutex_lock(&m->mutex);
    gint64 now = g_get_monotonic_time();
    while (!m->done && !g_atomic_int_get(&shutting_down) && now < deadline)
    {
        /* Poll for shutdown even if GTK has stopped dispatching callbacks. */
        g_cond_wait_until(&m->condition, &m->mutex, MIN(deadline, now + 100000));
        now = g_get_monotonic_time();
    }
    m->cancelled = !m->done;
    gboolean applied = m->applied;
    g_mutex_unlock(&m->mutex);
    return applied;
}

static void apply_message_now(Message* m)
{
    if (!message_can_apply(m))
    {
        complete_message(m, FALSE);
        return;
    }
    switch (m->update)
    {
    case UPDATE_PROXY_CONFIG:
        webview_set_proxy_config(m->fields[0]);
        break;
    case UPDATE_PROXY_AUTH:
        webview_set_proxy_auth(m->fields[0], m->fields[1]);
        break;
    case UPDATE_STATUS:
        webview_set_default_status(m->fields[0], m->fields[1], m->fields[2], m->fields[3],
            m->fields[4], m->fields[5], m->fields[6]);
        break;
    case UPDATE_BANNER:
        webview_show_banner(m->fields[0], m->fields[1], m->duration_seconds);
        break;
    case UPDATE_BORDER:
        webview_show_border(m->fields[0], m->duration_seconds);
        break;
    case UPDATE_RELOAD:
        playlist_reload();
        break;
    case UPDATE_PLAYBACK:
        playlist_sync(m->interval, m->start_time);
        break;
    case UPDATE_DEFAULT:
        webview_restore_default();
        g_print("[IPC] Default display applied\n");
        break;
    case UPDATE_PLAYLIST:
        playlist_apply(m->fields, m->count, m->interval, m->start_time);
        g_print("[IPC] Playlist applied count=%d interval=%d start_at=%" G_GINT64_FORMAT "\n",
            m->count, m->interval, (gint64)m->start_time);
        break;
    }
    complete_message(m, TRUE);
}

/* apply_pending_message consumes the debounced message from the GLib source. */
static gboolean apply_pending_message(gpointer data)
{
    (void)data;

    Message* m = pending_message;
    pending_message = NULL;
    pending_apply_timer = 0;

    apply_message_now(m);
    message_unref(m);
    return G_SOURCE_REMOVE;
}

void ipc_proxy_state_changed(void)
{
    if (pending_message != NULL && pending_apply_timer == 0
        && webview_is_ready_for_remote_content())
    {
        pending_apply_timer = g_timeout_add(RELOAD_DEBOUNCE_MS, apply_pending_message, NULL);
    }
}

static void discard_pending(void)
{
    g_clear_handle_id(&pending_apply_timer, g_source_remove);
    if (pending_message != NULL)
    {
        complete_message(pending_message, FALSE);
        message_unref(pending_message);
        pending_message = NULL;
    }
}

/* GTK owns the queued reference until the command is applied or superseded. */
static gboolean queue_message_idle(gpointer data)
{
    Message* m = data;
    if (g_atomic_int_get(&shutting_down))
    {
        complete_message(m, FALSE);
    }
    else
    {
        if (m->update == UPDATE_DEFAULT || m->update == UPDATE_PLAYLIST)
        {
            discard_pending();
        }
        if (m->update == UPDATE_PLAYLIST)
        {
            pending_message = m;
            ipc_proxy_state_changed();
            if (pending_apply_timer == 0)
            {
                g_print("[IPC] Playlist waiting for proxy configuration and credentials\n");
            }
            return G_SOURCE_REMOVE;
        }
        apply_message_now(m);
    }
    message_unref(m);
    return G_SOURCE_REMOVE;
}

static const char* string_value(JsonNode* node)
{
    return node != NULL && JSON_NODE_HOLDS_VALUE(node)
            && json_node_get_value_type(node) == G_TYPE_STRING
        ? json_node_get_string(node)
        : NULL;
}

/* All integer arguments are nonnegative. A present value of the wrong type must
 * fail validation even when the field would otherwise have a default. */
static gint64 integer_member(JsonObject* obj, const char* name, gint64 fallback)
{
    JsonNode* node = json_object_get_member(obj, name);
    if (node == NULL)
    {
        return fallback;
    }
    return JSON_NODE_HOLDS_VALUE(node) && json_node_get_value_type(node) == G_TYPE_INT64
        ? json_node_get_int(node)
        : -1;
}

static gboolean valid_alert_severity(const char* severity)
{
    return g_strcmp0(severity, "info") == 0 || g_strcmp0(severity, "warning") == 0
        || g_strcmp0(severity, "critical") == 0;
}

static const char* status_string(
    JsonObject* obj, const char* name, const char* fallback, size_t limit)
{
    JsonNode* node = json_object_get_member(obj, name);
    const char* value = node != NULL ? string_value(node) : fallback;
    return value != NULL && strlen(value) <= limit ? value : NULL;
}

static gboolean read_status(JsonObject* obj, Message* m)
{
    const char* severity = status_string(obj, "severity", "info", STATUS_FIELD_MAX);
    if (!valid_alert_severity(severity) && g_strcmp0(severity, "success") != 0)
    {
        return FALSE;
    }
    const char* values[] = {
        status_string(obj, "agent_name", "", STATUS_FIELD_MAX),
        status_string(obj, "friendly_name", "", STATUS_FIELD_MAX),
        status_string(obj, "agent_ip", "", STATUS_FIELD_MAX),
        status_string(obj, "tunnel_ip", "", STATUS_FIELD_MAX),
        status_string(obj, "stage", DEFAULT_STATUS_STAGE, STATUS_FIELD_MAX),
        severity,
        status_string(obj, "message", DEFAULT_STATUS_MESSAGE, STATUS_MESSAGE_MAX),
    };
    G_STATIC_ASSERT(G_N_ELEMENTS(values) <= G_N_ELEMENTS(m->fields));
    for (guint i = 0; i < G_N_ELEMENTS(values); i++)
    {
        if (values[i] == NULL)
        {
            return FALSE;
        }
        m->fields[i] = strdup(values[i]);
        if (m->fields[i] == NULL)
        {
            return FALSE;
        }
    }
    return TRUE;
}

static gboolean has_nonspace(const char* text)
{
    while (g_ascii_isspace(*text))
    {
        text++;
    }
    return *text != '\0';
}

static gboolean read_alert(JsonObject* obj, Message* m)
{
    const char* severity = string_value(json_object_get_member(obj, "severity"));
    gint64 duration = integer_member(obj, "duration_seconds", -1);
    if (!valid_alert_severity(severity) || duration < 1 || duration > 300)
    {
        return FALSE;
    }
    m->duration_seconds = (guint)duration;
    if (m->update == UPDATE_BORDER)
    {
        m->fields[0] = strdup(severity);
        return m->fields[0] != NULL;
    }
    const char* message = string_value(json_object_get_member(obj, "message"));
    if (message == NULL || !g_utf8_validate(message, -1, NULL)
        || g_utf8_strlen(message, -1) > BANNER_MESSAGE_MAX_CHARS || !has_nonspace(message))
    {
        return FALSE;
    }
    m->fields[0] = strdup(message);
    m->fields[1] = strdup(severity);
    return m->fields[0] != NULL && m->fields[1] != NULL;
}

static gboolean read_playback(JsonObject* obj, Message* m)
{
    gboolean playlist = m->update == UPDATE_PLAYLIST;
    gint64 interval = integer_member(obj, "interval", 0);
    gint64 start = integer_member(obj, "start_at", playlist ? 0 : -1);
    if (!neodse_valid_playlist_timing(interval, start))
    {
        return FALSE;
    }
    m->interval = (int)interval;
    m->start_time = (time_t)start;
    if (!playlist)
    {
        return TRUE;
    }
    if (start == 0)
    {
        m->start_time = time(NULL);
    }
    JsonNode* urls = json_object_get_member(obj, "urls");
    if (urls == NULL || !JSON_NODE_HOLDS_ARRAY(urls))
    {
        return FALSE;
    }
    JsonArray* array = json_node_get_array(urls);
    guint count = json_array_get_length(array);
    if (count == 0 || count > MAX_VIEWS || !neodse_valid_playlist_interval(interval, count))
    {
        return FALSE;
    }
    m->count = (int)count;
    for (guint i = 0; i < count; i++)
    {
        const char* url = string_value(json_array_get_element(array, i));
        if (!neodse_valid_remote_url(url))
        {
            return FALSE;
        }
        m->fields[i] = strdup(url);
        if (m->fields[i] == NULL)
        {
            return FALSE;
        }
    }
    g_print("[IPC] Playlist accepted count=%d interval=%d start_at=%" G_GINT64_FORMAT "\n",
        m->count, m->interval, (gint64)m->start_time);
    return TRUE;
}

static gboolean read_arguments(JsonObject* obj, Message* m)
{
    JsonObjectIter iter;
    const char* member;
    json_object_iter_init(&iter, obj);
    while (json_object_iter_next(&iter, &member, NULL))
    {
        if (strcmp(member, "cmd") != 0 && !g_strv_contains(commands[m->update].members, member))
        {
            return FALSE;
        }
    }
    switch (m->update)
    {
    case UPDATE_DEFAULT:
    case UPDATE_RELOAD:
        return TRUE;
    case UPDATE_PROXY_CONFIG:
    {
        const char* url = string_value(json_object_get_member(obj, "url"));
        if (!neodse_valid_proxy_url(url))
        {
            return FALSE;
        }
        m->fields[0] = strdup(url);
        return m->fields[0] != NULL;
    }
    case UPDATE_PROXY_AUTH:
    {
        const char* id = string_value(json_object_get_member(obj, "agent_id"));
        const char* token = string_value(json_object_get_member(obj, "token"));
        if (id == NULL || token == NULL)
        {
            return FALSE;
        }
        if (!neodse_valid_agent_id(id) || !neodse_valid_proxy_token(token))
        {
            g_printerr("[IPC] ! Invalid proxy_auth credentials\n");
            return FALSE;
        }
        m->fields[0] = strdup(id);
        m->fields[1] = strdup(token);
        return m->fields[0] != NULL && m->fields[1] != NULL;
    }
    case UPDATE_STATUS:
        return read_status(obj, m);
    case UPDATE_BORDER:
    case UPDATE_BANNER:
        return read_alert(obj, m);
    case UPDATE_PLAYLIST:
    case UPDATE_PLAYBACK:
        return read_playback(obj, m);
    }
    return FALSE;
}

static Message* parse_message(const char* msg)
{
    g_autoptr(JsonParser) parser = json_parser_new();
    json_parser_set_strict(parser, TRUE);
    if (!json_parser_load_from_data(parser, msg, -1, NULL))
    {
        /* Parser diagnostics can quote credentials from the rejected payload. */
        g_printerr("[IPC] ! Invalid JSON command\n");
        return NULL;
    }
    JsonNode* root = json_parser_get_root(parser);
    if (root == NULL || !JSON_NODE_HOLDS_OBJECT(root))
    {
        return NULL;
    }
    JsonObject* obj = json_node_get_object(root);
    const char* cmd = string_value(json_object_get_member(obj, "cmd"));
    for (guint i = 0; i < G_N_ELEMENTS(commands); i++)
    {
        if (g_strcmp0(cmd, commands[i].name) == 0)
        {
            Message* m = new_message();
            if (m == NULL)
            {
                g_printerr("[IPC] ! Allocation failed\n");
                return NULL;
            }
            m->update = (UpdateKind)i;
            if (read_arguments(obj, m))
            {
                return m;
            }
            message_unref(m);
            return NULL;
        }
    }
    return NULL;
}

gboolean ipc_process_message(const char* msg, char** error_message, gboolean wait_for_application)
{
    if (msg == NULL || strnlen(msg, NEODSE_IPC_MAX_BYTES + 1U) > NEODSE_IPC_MAX_BYTES
        || g_atomic_int_get(&shutting_down))
    {
        return FALSE;
    }
    Message* m = parse_message(msg);
    if (m == NULL)
    {
        return FALSE;
    }
    if (wait_for_application)
    {
        g_atomic_int_inc(&m->references);
    }
    g_idle_add(queue_message_idle, m);
    if (!wait_for_application)
    {
        return TRUE;
    }
    gboolean applied = wait_for_message(m);
    message_unref(m);
    if (!applied && error_message != NULL)
    {
        *error_message = g_strdup("UI application timed out, was cancelled, or was superseded");
    }
    return applied;
}

void ipc_cancel_pending(void)
{
    g_atomic_int_set(&shutting_down, TRUE);
    discard_pending();
}
