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
    const char *proxy_url, *agent_id, *token;
    DisplayStatus status;
    const char *code, *hostname, *version;
    gint64 pairing_expiry;
    const char *text, *severity;
    guint duration_seconds;

    gint references;
    gint cancelled;
    gboolean done;
    IpcResult result;
} Message;

/* The mutex protects each message's result and done flag. A single broadcast
 * wakes all waiters on shutdown, even if GTK has stopped dispatching. */
static GMutex application_mutex;
static GCond completed;
static gint shutting_down;

void ipc_cancel_pending(void)
{
    g_mutex_lock(&application_mutex);
    g_atomic_int_set(&shutting_down, TRUE);
    g_cond_broadcast(&completed);
    g_mutex_unlock(&application_mutex);
}

static void message_unref(Message* m)
{
    if (g_atomic_int_dec_and_test(&m->references))
    {
        json_node_unref(m->root);
        free(m);
    }
}

static IpcResult apply_message(const Message* m)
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
        webview_show_pairing(m->code, m->hostname, m->version, m->pairing_expiry);
        break;
    case UPDATE_STATUS:
        webview_set_default_status(&m->status);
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

static gboolean apply_on_main_thread(gpointer data)
{
    Message* m = data;
    IpcResult result = apply_message(m);
    g_mutex_lock(&application_mutex);
    m->result = result;
    m->done = TRUE;
    g_cond_broadcast(&completed);
    g_mutex_unlock(&application_mutex);
    message_unref(m);
    return G_SOURCE_REMOVE;
}

static GType value_type(JsonNode* node)
{
    return node && JSON_NODE_HOLDS_VALUE(node) ? json_node_get_value_type(node) : G_TYPE_INVALID;
}

static const char* string_value(JsonNode* node)
{
    return value_type(node) == G_TYPE_STRING ? json_node_get_string(node) : NULL;
}

static const char* string_member(JsonObject* obj, const char* name)
{
    return string_value(json_object_get_member(obj, name));
}

/* Valid integers are nonnegative. A mistyped field yields -1, even when
 * the caller supplies a default for an absent field. */
static gint64 integer_value(JsonNode* node)
{
    return value_type(node) == G_TYPE_INT64 ? json_node_get_int(node) : -1;
}

static gint64 integer_member(JsonObject* obj, const char* name, gint64 fallback)
{
    JsonNode* node = json_object_get_member(obj, name);
    return node ? integer_value(node) : fallback;
}

static gboolean valid_alert_severity(const char* severity)
{
    return g_strcmp0(severity, "info") == 0 || g_strcmp0(severity, "warning") == 0
        || g_strcmp0(severity, "critical") == 0;
}

static const char* bounded_string(
    JsonObject* obj, const char* name, const char* fallback, size_t limit)
{
    JsonNode* node = json_object_get_member(obj, name);
    const char* value = node != NULL ? string_value(node) : fallback;
    return value != NULL && strlen(value) <= limit ? value : NULL;
}

static gboolean read_toggle(JsonObject* obj, const char* key, gboolean* value)
{
    JsonNode* node = json_object_get_member(obj, key);
    if (value_type(node) != G_TYPE_BOOLEAN)
    {
        return FALSE;
    }
    *value = json_node_get_boolean(node);
    return TRUE;
}

static gboolean read_status(JsonObject* obj, DisplayStatus* status)
{
    status->agent_name = bounded_string(obj, "agent_name", "", STATUS_FIELD_MAX);
    status->friendly_name = bounded_string(obj, "friendly_name", "", STATUS_FIELD_MAX);
    status->agent_ip = bounded_string(obj, "agent_ip", "", STATUS_FIELD_MAX);
    status->stage = bounded_string(obj, "stage", DEFAULT_STATUS_STAGE, STATUS_FIELD_MAX);
    status->severity = bounded_string(obj, "severity", "info", STATUS_FIELD_MAX);
    status->message = bounded_string(obj, "message", DEFAULT_STATUS_MESSAGE, STATUS_MESSAGE_MAX);
    return status->agent_name && status->friendly_name && status->agent_ip && status->stage
        && status->message && read_toggle(obj, "proxy_failed", &status->proxy_failed)
        && (valid_alert_severity(status->severity) || g_strcmp0(status->severity, "success") == 0);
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
        && g_utf8_strlen(m->text, -1) <= BANNER_MESSAGE_MAX_CHARS
        && m->text[strspn(m->text, " \t\n\f\r")] != '\0';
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
    m->start_time = playlist && start == 0 ? time(NULL) : (time_t)start;
    if (!playlist)
    {
        return TRUE;
    }

    JsonNode* node = json_object_get_member(obj, "urls");
    if (!node || !JSON_NODE_HOLDS_ARRAY(node))
    {
        return FALSE;
    }
    JsonArray* urls = json_node_get_array(node);
    guint count = json_array_get_length(urls);
    if (count == 0 || count > MAX_VIEWS || !neodse_valid_playlist_interval(interval, count))
    {
        return FALSE;
    }
    node = json_object_get_member(obj, "durations");
    JsonArray* durations = node && JSON_NODE_HOLDS_ARRAY(node) ? json_node_get_array(node) : NULL;
    if (node && (!durations || count < 2 || json_array_get_length(durations) != count))
    {
        return FALSE;
    }

    m->count = (int)count;
    for (guint i = 0; i < count; i++)
    {
        m->urls[i] = string_value(json_array_get_element(urls, i));
        gint64 duration = durations ? integer_value(json_array_get_element(durations, i)) : 0;
        if (!neodse_valid_remote_url(m->urls[i]) || !neodse_valid_playlist_timing(duration, 0))
        {
            return FALSE;
        }
        m->durations[i] = (int)duration;
    }
    g_print("[IPC] Playlist accepted count=%d interval=%d start_at=%" G_GINT64_FORMAT "\n",
        m->count, m->interval, (gint64)m->start_time);
    return TRUE;
}

static gboolean read_factor(
    JsonObject* obj, const char* key, double* value, double minimum, double maximum)
{
    JsonNode* node = json_object_get_member(obj, key);
    GType type = value_type(node);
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

static JsonObject* object_value(JsonNode* node)
{
    return node && JSON_NODE_HOLDS_OBJECT(node) ? json_node_get_object(node) : NULL;
}

static gboolean read_fullscreen_clock(JsonObject* obj, FullscreenClock* clock)
{
    JsonNode* overlays = json_object_get_member(obj, "overlays");
    if (overlays == NULL)
    {
        return TRUE;
    }
    JsonObject* group = object_value(overlays);
    if (!group || json_object_get_size(group) != 1)
    {
        return FALSE;
    }
    obj = object_value(json_object_get_member(group, "clock"));
    if (!obj || json_object_get_size(obj) != 5)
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
    JsonObjectIter iter;
    const char* member;
    json_object_iter_init(&iter, obj);
    /* read_settings requires every field and checks the exact size. */
    while (m->update != UPDATE_SETTINGS && json_object_iter_next(&iter, &member, NULL))
    {
        if (strcmp(member, "cmd") != 0 && !g_strv_contains(commands[m->update].members, member))
        {
            return FALSE;
        }
    }
    switch (m->update)
    {
    case UPDATE_SETTINGS:
        return read_settings(obj, &m->settings);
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
        if (neodse_valid_agent_id(m->agent_id) && neodse_valid_proxy_token(m->token))
        {
            return TRUE;
        }
        g_printerr("[IPC] ! Invalid proxy_auth credentials\n");
        return FALSE;
    case UPDATE_PAIRING:
        m->code = string_member(obj, "code");
        m->hostname = bounded_string(obj, "hostname", NULL, 255);
        m->version = bounded_string(obj, "version", NULL, 128);
        m->pairing_expiry = integer_member(obj, "expires_at", -1);
        return m->code && strlen(m->code) == 8
            && strspn(m->code, "ABCDEFGHJKLMNPQRSTUVWXYZ23456789") == 8 && m->hostname
            && *m->hostname && m->version && *m->version && m->pairing_expiry > 0;
    case UPDATE_STATUS:
        return read_status(obj, &m->status);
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
    JsonObject* obj = object_value(json_parser_get_root(parser));
    const char* cmd = obj ? string_member(obj, "cmd") : NULL;
    for (guint i = 0; i < G_N_ELEMENTS(commands); i++)
    {
        if (g_strcmp0(cmd, commands[i].name) != 0)
        {
            continue;
        }
        Message* m = calloc(1, sizeof(*m));
        if (!m)
        {
            g_printerr("[IPC] ! Allocation failed\n");
            return NULL;
        }
        m->update = (UpdateKind)i;
        if (!read_arguments(obj, m))
        {
            free(m);
            return NULL;
        }
        m->root = json_parser_steal_root(parser);
        m->references = 1;
        return m;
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
    /* The callback and the optional waiter each own a reference. */
    if (wait_for_application)
    {
        g_atomic_int_inc(&m->references);
    }
    g_idle_add(apply_on_main_thread, m);
    if (!wait_for_application)
    {
        return IPC_ACCEPTED;
    }

    gint64 deadline = g_get_monotonic_time() + APPLY_TIMEOUT_SECONDS * G_TIME_SPAN_SECOND;
    g_mutex_lock(&application_mutex);
    while (!m->done && !g_atomic_int_get(&shutting_down))
    {
        if (!g_cond_wait_until(&completed, &application_mutex, deadline))
        {
            break;
        }
    }
    /* A late GTK callback must discard a timed-out request. */
    g_atomic_int_set(&m->cancelled, !m->done);
    IpcResult result = m->done ? m->result : IPC_NOT_APPLIED;
    g_mutex_unlock(&application_mutex);
    message_unref(m);
    return result;
}
