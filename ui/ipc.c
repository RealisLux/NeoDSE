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
    UPDATE_PAIRING,
    UPDATE_SETTINGS,
    UPDATE_BANNER,
    UPDATE_BORDER,
    UPDATE_RELOAD,
    UPDATE_RESTART,
    UPDATE_PLAYBACK
} UpdateKind;

/* The command name is required for every object. Each row lists its other allowed keys. */
static const struct
{
    const char* name;
    const char* members[8];
} commands[] = {
    [UPDATE_DEFAULT] = { .name = "default" },
    [UPDATE_PLAYLIST] = { "playlist", { "urls", "interval", "durations", "start_at", "overlays" } },
    [UPDATE_PROXY_CONFIG] = { "proxy_config", { "url" } },
    [UPDATE_PROXY_AUTH] = { "proxy_auth", { "agent_id", "token" } },
    [UPDATE_SETTINGS] = { .name = "settings" },
    [UPDATE_PAIRING] = { "pairing", { "code", "hostname", "version", "expires_at" } },
    [UPDATE_STATUS] = { "status",
        { "agent_name", "friendly_name", "agent_ip", "stage", "severity", "message",
            "proxy_failed" } },
    [UPDATE_BANNER] = { "banner", { "message", "severity", "duration_seconds" } },
    [UPDATE_BORDER] = { "border", { "severity", "duration_seconds" } },
    [UPDATE_RESTART] = { .name = "restart" },
    [UPDATE_RELOAD] = { .name = "reload" },
    [UPDATE_PLAYBACK] = { "playback", { "interval", "start_at", "overlays" } },
};

typedef struct
{
    /* All parsed strings below borrow from this tree or use literal defaults. */
    JsonNode* root;
    UpdateKind update;
    DisplayAppearance settings;
    FullscreenClock clock;
    const char* urls[MAX_VIEWS];
    int count;
    int interval;
    int durations[MAX_VIEWS];
    time_t start_time;
    const char* proxy_url;
    const char* agent_id;
    const char* token;
    const char* agent_name;
    const char* version;
    gint64 pairing_expiry;
    const char* friendly_name;
    const char* agent_ip;
    const char* stage;
    const char* severity;
    const char* text;
    guint duration_seconds;
    gboolean proxy_failed;
    gint references;
    GMutex mutex;
    GCond condition;
    gboolean done;
    IpcResult result;
    gboolean cancelled;
} Message;

static gint shutting_down;

static void message_unref(Message* m)
{
    if (!g_atomic_int_dec_and_test(&m->references))
    {
        return;
    }

    json_node_unref(m->root);
    g_cond_clear(&m->condition);
    g_mutex_clear(&m->mutex);
    free(m);
}

/* complete_message records the GTK result and wakes a waiting IPC request. */
static void complete_message(Message* m, IpcResult result)
{
    g_mutex_lock(&m->mutex);
    m->done = TRUE;
    m->result = result;
    g_cond_broadcast(&m->condition);
    g_mutex_unlock(&m->mutex);
}

/* The GTK callback must skip work whose waiter already timed out. */
static IpcResult wait_for_message(Message* m)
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
    g_atomic_int_set(&m->cancelled, !m->done);
    IpcResult result = m->done ? m->result : IPC_NOT_APPLIED;
    g_mutex_unlock(&m->mutex);
    return result;
}

static IpcResult apply_message(Message* m)
{
    if (g_atomic_int_get(&shutting_down) || g_atomic_int_get(&m->cancelled))
    {
        return IPC_NOT_APPLIED;
    }
    switch (m->update)
    {
    case UPDATE_PROXY_CONFIG:
        webview_set_proxy_config(m->proxy_url);
        break;
    case UPDATE_PROXY_AUTH:
        webview_set_proxy_auth(m->agent_id, m->token);
        break;
    case UPDATE_SETTINGS:
        webview_apply_settings(&m->settings);
        break;
    case UPDATE_PAIRING:
        webview_show_pairing(m->text, m->agent_name, m->version, m->pairing_expiry);
        break;
    case UPDATE_STATUS:
        webview_set_default_status(m->agent_name, m->friendly_name, m->agent_ip, m->stage,
            m->severity, m->text, m->proxy_failed);
        break;
    case UPDATE_BANNER:
        return webview_show_banner(m->text, m->severity, m->duration_seconds) ? IPC_ACCEPTED
                                                                              : IPC_OVERLAY_HIDDEN;
    case UPDATE_BORDER:
        return webview_show_border(m->severity, m->duration_seconds) ? IPC_ACCEPTED
                                                                     : IPC_OVERLAY_HIDDEN;
    case UPDATE_RESTART:
        /* The listener handles this synchronously before queuing GTK work. */
        g_assert_not_reached();
    case UPDATE_RELOAD:
        playlist_reload();
        break;
    case UPDATE_PLAYBACK:
        playlist_sync(m->interval, m->start_time, m->clock);
        break;
    case UPDATE_DEFAULT:
        webview_restore_default();
        g_print("[IPC] Default display applied\n");
        break;
    case UPDATE_PLAYLIST:
        /* The same serial listener must be free to receive proxy setup. */
        if (!webview_is_ready_for_remote_content())
        {
            return IPC_PROXY_NOT_READY;
        }
        playlist_apply(m->urls, m->count, m->interval, m->durations, m->start_time, m->clock);
        g_print("[IPC] Playlist applied count=%d interval=%d start_at=%" G_GINT64_FORMAT "\n",
            m->count, m->interval, (gint64)m->start_time);
        break;
    }
    return IPC_ACCEPTED;
}

static gboolean queue_message_idle(gpointer data)
{
    Message* m = data;
    complete_message(m, apply_message(m));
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

static const char* string_member(JsonObject* obj, const char* name)
{
    return string_value(json_object_get_member(obj, name));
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

static gboolean read_toggle(JsonObject* obj, const char* key, gboolean* value)
{
    JsonNode* node = json_object_get_member(obj, key);
    if (!node || !JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_BOOLEAN)
    {
        return FALSE;
    }
    *value = json_node_get_boolean(node);
    return TRUE;
}

static gboolean read_status(JsonObject* obj, Message* m)
{
    m->agent_name = status_string(obj, "agent_name", "", STATUS_FIELD_MAX);
    m->friendly_name = status_string(obj, "friendly_name", "", STATUS_FIELD_MAX);
    m->agent_ip = status_string(obj, "agent_ip", "", STATUS_FIELD_MAX);
    m->stage = status_string(obj, "stage", DEFAULT_STATUS_STAGE, STATUS_FIELD_MAX);
    m->severity = status_string(obj, "severity", "info", STATUS_FIELD_MAX);
    m->text = status_string(obj, "message", DEFAULT_STATUS_MESSAGE, STATUS_MESSAGE_MAX);
    return m->agent_name && m->friendly_name && m->agent_ip && m->stage && m->text
        && read_toggle(obj, "proxy_failed", &m->proxy_failed)
        && (valid_alert_severity(m->severity) || g_strcmp0(m->severity, "success") == 0);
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
    m->severity = string_member(obj, "severity");
    gint64 duration = integer_member(obj, "duration_seconds", -1);
    if (!valid_alert_severity(m->severity) || duration < 1 || duration > 300)
    {
        return FALSE;
    }
    m->duration_seconds = (guint)duration;
    if (m->update == UPDATE_BORDER)
    {
        return TRUE;
    }
    m->text = string_member(obj, "message");
    return m->text != NULL && g_utf8_validate(m->text, -1, NULL)
        && g_utf8_strlen(m->text, -1) <= BANNER_MESSAGE_MAX_CHARS && has_nonspace(m->text);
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
    JsonNode* durations = json_object_get_member(obj, "durations");
    if (durations)
    {
        if (count < 2 || !JSON_NODE_HOLDS_ARRAY(durations)
            || json_array_get_length(json_node_get_array(durations)) != count)
        {
            return FALSE;
        }
        for (guint i = 0; i < count; i++)
        {
            JsonNode* node = json_array_get_element(json_node_get_array(durations), i);
            if (!JSON_NODE_HOLDS_VALUE(node) || json_node_get_value_type(node) != G_TYPE_INT64
                || !neodse_valid_playlist_timing(json_node_get_int(node), 0))
            {
                return FALSE;
            }
            m->durations[i] = (int)json_node_get_int(node);
        }
    }
    m->count = (int)count;
    for (guint i = 0; i < count; i++)
    {
        m->urls[i] = string_value(json_array_get_element(array, i));
        if (!neodse_valid_remote_url(m->urls[i]))
        {
            return FALSE;
        }
    }
    g_print("[IPC] Playlist accepted count=%d interval=%d start_at=%" G_GINT64_FORMAT "\n",
        m->count, m->interval, (gint64)m->start_time);
    return TRUE;
}

static gboolean read_factor(
    JsonObject* obj, const char* key, double* value, double minimum, double maximum)
{
    JsonNode* node = json_object_get_member(obj, key);
    if (!node || !JSON_NODE_HOLDS_VALUE(node))
    {
        return FALSE;
    }
    GType type = json_node_get_value_type(node);
    if (type != G_TYPE_DOUBLE && type != G_TYPE_INT64)
    {
        return FALSE;
    }
    *value = json_node_get_double(node);
    return *value >= minimum && *value <= maximum;
}

static gboolean read_scale(JsonObject* obj, const char* key, double* value)
{
    return read_factor(obj, key, value, 0.5, 3.0);
}

static gboolean read_fullscreen_clock(JsonObject* obj, FullscreenClock* clock)
{
    JsonNode* overlays = json_object_get_member(obj, "overlays");
    if (overlays == NULL)
    {
        return TRUE;
    }
    if (!JSON_NODE_HOLDS_OBJECT(overlays)
        || json_object_get_size(json_node_get_object(overlays)) != 1)
    {
        return FALSE;
    }
    JsonNode* node = json_object_get_member(json_node_get_object(overlays), "clock");
    if (!node || !JSON_NODE_HOLDS_OBJECT(node))
    {
        return FALSE;
    }
    obj = json_node_get_object(node);
    if (json_object_get_size(obj) != 5)
    {
        return FALSE;
    }
    gint64 interval = integer_member(obj, "interval_minutes", -1);
    gint64 offset = integer_member(obj, "offset_minutes", -1);
    gint64 duration = integer_member(obj, "duration_seconds", -1);
    if ((interval != 15 && interval != 30 && interval != 60 && interval != 120 && interval != 180
            && interval != 360)
        || offset < 0 || offset > 59 || duration < 1 || duration > 300)
    {
        return FALSE;
    }
    clock->interval_minutes = (int)interval;
    clock->offset_minutes = (int)offset;
    clock->duration_seconds = (int)duration;
    clock->enabled = TRUE;
    return read_toggle(obj, "show_seconds", &clock->seconds)
        && read_toggle(obj, "show_date", &clock->date);
}

/* All fields are required. Validate the complete snapshot before GTK sees it. */
static gboolean read_settings(JsonObject* obj, DisplayAppearance* v)
{
    gint64 grace = integer_member(obj, "disconnect_grace_seconds", -1);
    gint64 width = integer_member(obj, "border_width", -1);
    if (json_object_get_size(obj) != 19 || grace < 0 || grace > 3600 || width < 1 || width > 64)
    {
        return FALSE;
    }
    v->disconnect_grace_seconds = (int)grace;
    v->border_width = (int)width;
    return read_factor(obj, "output_factor", &v->output_factor, 1.0, 1.9)
        && read_scale(obj, "artwork_scale", &v->artwork_scale)
        && read_scale(obj, "logo_scale", &v->logo_scale)
        && read_scale(obj, "name_scale", &v->name_scale)
        && read_scale(obj, "clock_scale", &v->clock_scale)
        && read_scale(obj, "banner_scale", &v->banner_scale) && read_scale(obj, "zoom", &v->zoom)
        && read_toggle(obj, "border_flash", &v->border_flash)
        && read_toggle(obj, "animation", &v->animation) && read_toggle(obj, "logo", &v->logo)
        && read_toggle(obj, "alert_symbol", &v->alert_symbol)
        && read_toggle(obj, "show_name", &v->show_name) && read_toggle(obj, "clock", &v->clock)
        && read_toggle(obj, "device_info", &v->device_info)
        && read_toggle(obj, "status_message", &v->status_message)
        && read_toggle(obj, "status_overlays", &v->status_overlays);
}

static gboolean read_arguments(JsonObject* obj, Message* m)
{
    if (m->update == UPDATE_SETTINGS)
    {
        return read_settings(obj, &m->settings);
    }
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
    case UPDATE_SETTINGS:
        return FALSE;
    case UPDATE_DEFAULT:
    case UPDATE_RELOAD:
    case UPDATE_RESTART:
        return TRUE;
    case UPDATE_PROXY_CONFIG:
        m->proxy_url = string_member(obj, "url");
        return neodse_valid_proxy_url(m->proxy_url);
    case UPDATE_PROXY_AUTH:
        m->agent_id = string_member(obj, "agent_id");
        m->token = string_member(obj, "token");
        if (m->agent_id == NULL || m->token == NULL)
        {
            return FALSE;
        }
        if (!neodse_valid_agent_id(m->agent_id) || !neodse_valid_proxy_token(m->token))
        {
            g_printerr("[IPC] ! Invalid proxy_auth credentials\n");
            return FALSE;
        }
        return TRUE;
    case UPDATE_PAIRING:
        m->text = string_member(obj, "code");
        m->agent_name = string_member(obj, "hostname");
        m->version = string_member(obj, "version");
        m->pairing_expiry = integer_member(obj, "expires_at", -1);
        return m->text && strlen(m->text) == 8
            && strspn(m->text, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") == 8 && m->agent_name
            && *m->agent_name && strlen(m->agent_name) <= 255 && m->version && *m->version
            && strlen(m->version) <= 128 && m->pairing_expiry > 0;
    case UPDATE_STATUS:
        return read_status(obj, m);
    case UPDATE_BORDER:
    case UPDATE_BANNER:
        return read_alert(obj, m);
    case UPDATE_PLAYLIST:
    case UPDATE_PLAYBACK:
        return read_fullscreen_clock(obj, &m->clock) && read_playback(obj, m);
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
    const char* cmd = string_member(obj, "cmd");
    for (guint i = 0; i < G_N_ELEMENTS(commands); i++)
    {
        if (g_strcmp0(cmd, commands[i].name) == 0)
        {
            Message* m = calloc(1, sizeof(*m));
            if (m == NULL)
            {
                g_printerr("[IPC] ! Allocation failed\n");
                return NULL;
            }
            m->root = json_parser_steal_root(parser);
            m->references = 1;
            g_mutex_init(&m->mutex);
            g_cond_init(&m->condition);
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

IpcResult ipc_process_message(const char* msg, gboolean wait_for_application)
{
    if (msg == NULL || strnlen(msg, NEODSE_IPC_MAX_BYTES + 1U) > NEODSE_IPC_MAX_BYTES
        || g_atomic_int_get(&shutting_down))
    {
        return IPC_INVALID_COMMAND;
    }
    Message* m = parse_message(msg);
    if (m == NULL)
    {
        return IPC_INVALID_COMMAND;
    }
    if (m->update == UPDATE_RESTART)
    {
        message_unref(m);
        return IPC_RESTART;
    }
    if (wait_for_application)
    {
        g_atomic_int_inc(&m->references);
    }
    g_idle_add(queue_message_idle, m);
    if (!wait_for_application)
    {
        return IPC_ACCEPTED;
    }
    IpcResult result = wait_for_message(m);
    message_unref(m);
    return result;
}

void ipc_cancel_pending(void) { g_atomic_int_set(&shutting_down, TRUE); }
