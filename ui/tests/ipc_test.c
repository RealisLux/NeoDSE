/*
 * File purpose: Exercises strict renderer command parsing, dispatch, bounds,
 * allocation failures, and cross-thread application acknowledgements.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#define _GNU_SOURCE

#include "../ipc.h"
#include "../validation.h"
#include "../webview.h"

#include <errno.h>
#include <glib.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int proxy_config_calls;
static int proxy_auth_calls;
static gboolean last_proxy_failed;
static int status_calls;
static int banner_calls;
static gboolean overlays_hidden;
static guint banner_duration;
static int border_calls;
static guint border_duration;
static int default_calls;
static int playlist_calls;
static int playback_calls;
static int reload_calls;
static int expected_playlist_count = 1;
static gboolean remote_content_ready;
static char* last_value;
static char* last_stage;
static char* last_severity;
static char* last_friendly_name;
static gboolean fail_allocation;

void* __real_calloc(size_t count, size_t size);

void* __wrap_calloc(size_t count, size_t size)
{
    return fail_allocation ? NULL : __real_calloc(count, size);
}

/* webview_set_proxy_config records validated proxy dispatches. */
void webview_set_proxy_config(const char* url)
{
    proxy_config_calls++;
    g_set_str(&last_value, url);
}

/* webview_is_ready_for_remote_content exposes controlled readiness to IPC tests. */
gboolean webview_is_ready_for_remote_content(void) { return remote_content_ready; }

void webview_apply_settings(const DisplayAppearance* v)
{
    g_assert_cmpint(v->border_width, ==, 9);
    g_assert_false(v->clock);
    g_assert_cmpfloat(v->output_factor, ==, 1.3);
    g_assert_cmpfloat(v->zoom, ==, 1.25);
    g_set_str(&last_value, "settings");
}

void webview_show_pairing(
    const char* code, const char* hostname, const char* version, gint64 expires_at)
{
    g_assert_cmpstr(hostname, ==, "display");
    g_assert_cmpstr(version, ==, "v1");
    g_assert_cmpint(expires_at, ==, 1234);
    g_set_str(&last_value, code);
}

/* webview_set_default_status records validated status dispatches. */
void webview_set_default_status(const char* agent_name, const char* friendly_name,
    const char* agent_ip, const char* stage, const char* severity, const char* message,
    gboolean proxy_failed)
{
    (void)agent_name;
    (void)agent_ip;
    status_calls++;
    last_proxy_failed = proxy_failed;
    g_set_str(&last_value, message);
    g_set_str(&last_stage, stage);
    g_set_str(&last_severity, severity);
    g_set_str(&last_friendly_name, friendly_name);
}

/* webview_show_banner records validated transient overlay dispatches. */
gboolean webview_show_banner(const char* message, const char* severity, guint duration_seconds)
{
    banner_calls++;
    banner_duration = duration_seconds;
    g_free(last_value);
    last_value = g_strdup_printf("%s:%s", severity, message);
    return !overlays_hidden;
}

/* webview_show_border records validated screen-border dispatches. */
gboolean webview_show_border(const char* severity, guint duration_seconds)
{
    border_calls++;
    border_duration = duration_seconds;
    g_set_str(&last_value, severity);
    return !overlays_hidden;
}

/* webview_restore_default counts default-page dispatches. */
void webview_restore_default(void) { default_calls++; }

/* webview_set_proxy_auth records validated credential dispatches without the token. */
void webview_set_proxy_auth(const char* agent_id, const char* token)
{
    (void)token;
    proxy_auth_calls++;
    g_set_str(&last_value, agent_id);
}

static FullscreenClock last_clock;
static int last_playlist_interval;
static int first_page_duration;
static int last_sync_interval;

/* playlist_apply records validated playlist dispatches. */
void playlist_apply(const char* const* urls, int count, int interval, const int* durations,
    time_t start_time, FullscreenClock clock)
{
    for (int i = 0; i < count; i++)
    {
        g_assert_true(neodse_valid_remote_url(urls[i]));
    }
    (void)start_time;
    last_clock = clock;
    playlist_calls++;
    g_assert_nonnull(durations);
    first_page_duration = durations[0];
    last_playlist_interval = interval;
    g_assert_cmpint(count, ==, expected_playlist_count);
}

/* playlist_reload records in-place document reload dispatches. */
void playlist_reload(void) { reload_calls++; }
void playlist_sync(int interval, time_t start_time, FullscreenClock clock)
{
    g_assert_cmpint(start_time, ==, 100);
    last_clock = clock;
    playback_calls++;
    last_sync_interval = interval;
}

typedef struct
{
    gint done;
    IpcResult outcome;
    const char* message;
} WaitingMessageResult;

/* process_waiting_playlist submits a synchronous command from a worker thread. */
static gpointer process_waiting_playlist(gpointer user_data)
{
    WaitingMessageResult* result = user_data;
    result->outcome = ipc_process_message(result->message != NULL
            ? result->message
            : "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"]}",
        TRUE);
    g_atomic_int_set(&result->done, TRUE);
    g_main_context_wakeup(g_main_context_default());
    return NULL;
}

/* Submit one command without running its GTK callback. */
static gboolean process(const char* message)
{
    return ipc_process_message(message, FALSE) == IPC_ACCEPTED;
}

/* drain_main_context applies all ready callbacks on the default GLib context. */
static void drain_main_context(void)
{
    while (g_main_context_iteration(NULL, FALSE))
    {
    }
}

static void assert_playlist_applied(int before)
{
    drain_main_context();
    g_assert_cmpint(playlist_calls, ==, before + 1);
}

/* test_malformed_messages rejects invalid shapes, values, and extra policy fields. */
static void test_malformed_messages(void)
{
    const char* messages[] = { "", "{", "[]", "{}", "{\"cmd\":false}", "{\"cmd\":\"unknown\"}",
        "{\"cmd\":\"status\"}", "{\"cmd\":\"status\",\"proxy_failed\":1}",
        "{\"cmd\":\"default\",\"extra\":true}",
        "{\"cmd\":\"status\",\"proxy_failed\":false,\"message\":42}",
        "{\"cmd\":\"status\",\"proxy_failed\":true,\"agent_name\":\"Display\",\"unknown\":true}",
        "{\"cmd\":\"banner\",\"message\":\" "
        "\\t\\n\\f\\r\",\"severity\":\"info\",\"duration_seconds\":1}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],\"start_at\":null}",
        "{\"cmd\":\"playback\",\"start_at\":100,\"urls\":[\"https://example.test\"]}",
        "{\"cmd\":\"status\",\"proxy_failed\":false,\"severity\":\"error\"}",
        "{\"cmd\":\"banner\",\"message\":\"\",\"severity\":\"info\",\"duration_seconds\":10}",
        "{\"cmd\":\"banner\",\"message\":\"hello\",\"severity\":\"error\",\"duration_seconds\":10}",
        "{\"cmd\":\"banner\",\"message\":\"hello\",\"severity\":\"info\",\"duration_seconds\":301}",
        "{\"cmd\":\"banner\",\"message\":\"hello\",\"severity\":\"info\"}",
        "{\"cmd\":\"reload\",\"extra\":true}", "{\"cmd\":\"border\"}",
        "{\"cmd\":\"border\",\"severity\":\"\",\"duration_seconds\":0}",
        "{\"cmd\":\"border\",\"severity\":\"warning\",\"duration_seconds\":0}",
        "{\"cmd\":\"border\",\"severity\":\"\",\"duration_seconds\":1}",
        "{\"cmd\":\"border\",\"severity\":\"error\",\"duration_seconds\":10}",
        "{\"cmd\":\"border\",\"severity\":\"info\",\"duration_seconds\":301}",
        "{\"cmd\":\"border\",\"severity\":\"info\",\"duration_seconds\":-1}",
        "{\"cmd\":\"border\",\"severity\":\"info\",\"duration_seconds\":1.5}",
        "{\"cmd\":\"border\",\"severity\":false,\"duration_seconds\":10}",
        "{\"cmd\":\"border\",\"severity\":\"info\",\"duration_seconds\":10,\"color\":\"red\"}",
        "{\"cmd\":\"playback\",\"start_at\":100,\"extra\":true}",
        "{\"cmd\":\"playback\",\"start_at\":4102444801}", "{\"cmd\":\"playback\",\"interval\":30}",
        "{\"cmd\":\"proxy_config\",\"enabled\":true,\"url\":\"http://127.0.0.1:3129\"}",
        "{\"cmd\":\"proxy_auth\",\"agent_id\":\"display-01\",\"token\":\"bad\"}",
        "{\"cmd\":\"playlist\",\"urls\":[]}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/"
        "b\"],\"interval\":20,\"durations\":[10]}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/"
        "b\"],\"interval\":20,\"durations\":[10,4]}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/"
        "b\"],\"interval\":20,\"durations\":[10,86401]}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/"
        "b\"],\"interval\":20,\"durations\":[10,false]}",
        "{\"cmd\":\"playlist\",\"urls\":[\"file:///etc/passwd\"]}",
        ("{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],\"proxy_allow\":[\"https://"
         "example.test\"]}"),
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],\"interval\":30}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/b\"]}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/b\"],"
        "\"interval\":4}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\",\"https://example.test/b\"],"
        "\"interval\":86401}",
        "{\"cmd\":\"playback\",\"interval\":4,\"start_at\":100}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],\"start_at\":4102444801}",
        "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],\"extra\":true}" };
    for (size_t index = 0; index < G_N_ELEMENTS(messages); index++)
    {
        g_assert_false(process(messages[index]));
    }
}

/* test_valid_messages dispatches each supported command to the expected stub. */
static void test_valid_messages(void)
{
    g_assert_true(process("{\"cmd\":\"border\",\"severity\":\"warning\",\"duration_seconds\":30}"));
    drain_main_context();
    g_assert_cmpint(border_calls, ==, 1);
    g_assert_cmpuint(border_duration, ==, 30);
    g_assert_cmpstr(last_value, ==, "warning");
    const char* token = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    g_assert_true(process("{\"cmd\":\"proxy_config\",\"url\":\"http://127.0.0.1:3129\"}"));
    drain_main_context();
    g_assert_cmpint(proxy_config_calls, ==, 1);
    g_assert_cmpstr(last_value, ==, "http://127.0.0.1:3129");

    char* auth = g_strdup_printf("{\"cmd\":\"proxy_auth\",\"agent_id\":\"display-01\","
                                 "\"token\":\"%s\"}",
        token);
    g_assert_true(process(auth));
    g_free(auth);
    drain_main_context();
    g_assert_cmpint(proxy_auth_calls, ==, 1);
    g_assert_cmpstr(last_value, ==, "display-01");

    g_assert_false(process("{\"cmd\":\"settings\",\"clock\":false}"));
    const char* appearance
        = "{\"cmd\":\"settings\",\"disconnect_grace_seconds\":0,\"border_width\":9,"
          "\"artwork_scale\":1,\"logo_scale\":1,\"name_scale\":1,\"clock_scale\":1,"
          "\"output_factor\":1.3,\"banner_scale\":1,\"zoom\":1.25,"
          "\"border_flash\":true,\"animation\":false,\"logo\":true,\"alert_"
          "symbol\":true,\"show_name\":false,"
          "\"clock\":false,\"device_info\":false,\"status_message\":true,\"status_"
          "overlays\":false}";
    const char* invalid[][2] = {
        { "\"border_width\":9", "\"border_width\":0" },
        { "\"border_width\":9", "\"border_width\":65" },
        { "\"disconnect_grace_seconds\":0", "\"disconnect_grace_seconds\":3601" },
        { "\"output_factor\":1.3", "\"output_factor\":0.9" },
        { "\"output_factor\":1.3", "\"output_factor\":2" },
        { "\"zoom\":1.25", "\"zoom\":0.49" },
        { "\"zoom\":1.25", "\"zoom\":3.01" },
        { "\"zoom\":1.25", "\"zoom\":\"2\"" },
        { "\"clock\":false", "\"clock\":0" },
        { "\"clock\":false", "\"unknown\":false" },
        { "\"clock\":false", "\"clock\":false,\"unknown\":1" },
    };
    for (size_t i = 0; i < G_N_ELEMENTS(invalid); i++)
    {
        g_autoptr(GString) bad = g_string_new(appearance);
        g_assert_cmpuint(g_string_replace(bad, invalid[i][0], invalid[i][1], 1), ==, 1);
        g_assert_false(process(bad->str));
    }
    g_assert_true(process(appearance));
    drain_main_context();
    g_assert_cmpstr(last_value, ==, "settings");

    g_assert_true(process("{\"cmd\":\"pairing\",\"hostname\":\"display\",\"version\":\"v1\","
                          "\"code\":\"K7MP4XRT\",\"expires_at\":1234}"));
    drain_main_context();
    g_assert_cmpstr(last_value, ==, "K7MP4XRT");
    g_assert_false(process("{\"cmd\":\"pairing\",\"hostname\":\"display\",\"version\":\"v1\","
                           "\"code\":\"INVALID!\",\"expires_at\":1234}"));
    g_assert_false(process("{\"cmd\":\"pairing\",\"code\":\"K7MP4XRT\"}"));

    g_assert_true(process("{\"cmd\":\"status\",\"proxy_failed\":true,\"agent_name\":\"Display\","
                          "\"friendly_name\":\"Left lobby\","
                          "\"stage\":\"waiting_for_playlist\",\"severity\":\"success\","
                          "\"message\":\"Waiting\"}"));
    drain_main_context();
    g_assert_cmpint(status_calls, ==, 1);
    g_assert_true(last_proxy_failed);
    g_assert_cmpstr(last_value, ==, "Waiting");
    g_assert_cmpstr(last_stage, ==, "waiting_for_playlist");
    g_assert_cmpstr(last_severity, ==, "success");
    g_assert_cmpstr(last_friendly_name, ==, "Left lobby");

    g_assert_true(process("{\"cmd\":\"banner\",\"message\":\"Maintenance soon\","
                          "\"severity\":\"warning\",\"duration_seconds\":30}"));
    drain_main_context();
    g_assert_cmpint(banner_calls, ==, 1);
    g_assert_cmpuint(banner_duration, ==, 30);
    g_assert_cmpstr(last_value, ==, "warning:Maintenance soon");

    g_assert_true(process("{\"cmd\":\"banner\",\"message\":\"\\u000b\",\"severity\":\"info\","
                          "\"duration_seconds\":1}"));
    drain_main_context();
    g_assert_cmpstr(last_value, ==, "info:\v");

    g_assert_true(process("{\"cmd\":\"status\",\"proxy_failed\":false}"));
    drain_main_context();
    g_assert_cmpstr(last_friendly_name, ==, "");
    g_assert_cmpstr(last_stage, ==, DEFAULT_STATUS_STAGE);
    g_assert_cmpstr(last_severity, ==, "info");
    g_assert_false(last_proxy_failed);
    g_assert_cmpstr(last_value, ==, DEFAULT_STATUS_MESSAGE);

    g_assert_true(process("{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],"
                          "\"start_at\":0}"));
    g_assert_true(process("{\"cmd\":\"reload\"}"));
    g_assert_cmpint(ipc_process_message("{\"cmd\":\"restart\"}", TRUE), ==, IPC_RESTART);
    g_assert_cmpint(
        ipc_process_message("{\"cmd\":\"restart\",\"extra\":true}", TRUE), ==, IPC_INVALID_COMMAND);
    drain_main_context();
    g_assert_cmpint(reload_calls, ==, 1);
    g_assert_true(process("{\"cmd\":\"playback\",\"interval\":5,\"start_at\":100}"));
    drain_main_context();
    g_assert_cmpint(playback_calls, ==, 1);
    g_assert_cmpint(last_sync_interval, ==, 5);
    g_assert_true(process("{\"cmd\":\"playback\",\"start_at\":100}"));
    drain_main_context();
    g_assert_cmpint(last_sync_interval, ==, 0);
    remote_content_ready = TRUE;
    int before = playlist_calls;
    g_assert_true(process("{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"]}"));
    assert_playlist_applied(before);
    g_assert_cmpint(last_playlist_interval, ==, 0);
    remote_content_ready = FALSE;
    g_assert_true(process("{\"cmd\":\"default\"}"));
    drain_main_context();
    g_assert_cmpint(default_calls, ==, 1);
}

static void test_playlist_clock(void)
{
    const char* message = "{\"cmd\":\"playlist\",\"urls\":[\"https://example.test\"],"
                          "\"overlays\":{\"clock\":{\"interval_minutes\":120,\"offset_minutes\":5,"
                          "\"duration_seconds\":15,\"show_seconds\":false,\"show_date\":true}}}";
    const char* invalid[][2] = {
        { "\"interval_minutes\":120", "\"interval_minutes\":0" },
        { "\"interval_minutes\":120", "\"interval_minutes\":45" },
        { "\"offset_minutes\":5", "\"offset_minutes\":-1" },
        { "\"offset_minutes\":5", "\"offset_minutes\":60" },
        { "\"duration_seconds\":15", "\"duration_seconds\":0" },
        { "\"duration_seconds\":15", "\"duration_seconds\":301" },
        { "\"show_seconds\":false", "\"show_seconds\":0" },
        { "\"show_date\":true", "\"show_date\":true,\"extra\":true" },
        { "\"clock\":", "\"unknown\":" },
    };
    for (size_t i = 0; i < G_N_ELEMENTS(invalid); i++)
    {
        g_autoptr(GString) bad = g_string_new(message);
        g_assert_cmpuint(g_string_replace(bad, invalid[i][0], invalid[i][1], 1), ==, 1);
        g_assert_false(process(bad->str));
    }
    remote_content_ready = TRUE;
    int before = playlist_calls;
    g_assert_true(process(message));
    assert_playlist_applied(before);
    g_assert_true(last_clock.enabled);
    g_assert_cmpint(last_clock.interval_minutes, ==, 120);
    g_assert_cmpint(last_clock.offset_minutes, ==, 5);
    g_assert_cmpint(last_clock.duration_seconds, ==, 15);
    g_assert_false(last_clock.seconds);
    g_assert_true(last_clock.date);
    g_assert_true(process("{\"cmd\":\"playback\",\"start_at\":100,\"overlays\":{\"clock\":{"
                          "\"interval_minutes\":60,\"offset_minutes\":0,\"duration_seconds\":10,"
                          "\"show_seconds\":true,\"show_date\":false}}}"));
    drain_main_context();
    g_assert_true(last_clock.enabled);
    g_assert_cmpint(last_clock.duration_seconds, ==, 10);
    g_assert_true(process("{\"cmd\":\"playback\",\"start_at\":100}"));
    drain_main_context();
    g_assert_false(last_clock.enabled);
    remote_content_ready = FALSE;
}

/* test_banner_message_length counts Unicode characters at the acceptance boundary. */
static void test_banner_message_length(void)
{
    const char* characters[] = { "a", "é", "界", "😀" };
    for (guint i = 0; i < G_N_ELEMENTS(characters); i++)
    {
        GString* text = g_string_new(NULL);
        for (int length = 1; length <= 257; length++)
        {
            g_string_append(text, characters[i]);
            if (length < 256)
            {
                continue;
            }
            char* message = g_strdup_printf("{\"cmd\":\"banner\",\"message\":\"%s\","
                                            "\"severity\":\"info\",\"duration_seconds\":10}",
                text->str);
            g_assert_cmpint(process(message), ==, length == 256);
            drain_main_context();
            g_free(message);
        }
        g_string_free(text, TRUE);
    }
}

/* test_bounds rejects oversized playlists and status messages. */
static void test_bounds(void)
{
    GString* urls = g_string_new("{\"cmd\":\"playlist\",\"urls\":[");
    for (int index = 0; index < MAX_VIEWS + 1; index++)
    {
        g_string_append_printf(urls, "%s\"https://example.test/%d\"", index == 0 ? "" : ",", index);
    }
    g_string_append(urls, "]}");
    g_assert_false(process(urls->str));
    g_string_free(urls, TRUE);

    char* large = g_strnfill(2049, 'a');
    char* status
        = g_strdup_printf("{\"cmd\":\"status\",\"proxy_failed\":false,\"message\":\"%s\"}", large);
    g_assert_false(process(status));
    g_free(status);
    g_free(large);

    large = g_strnfill(1025, 'a');
    char* banner = g_strdup_printf("{\"cmd\":\"banner\",\"message\":\"%s\","
                                   "\"severity\":\"info\",\"duration_seconds\":10}",
        large);
    g_assert_false(process(banner));
    g_free(banner);
    g_free(large);
}

static void test_allocation_failures(void)
{
    fail_allocation = TRUE;
    g_assert_false(process("{\"cmd\":\"playlist\",\"urls\":[\"https://example.test/a\","
                           "\"https://example.test/b\"],\"interval\":30}"));
    fail_allocation = FALSE;
}

static const char* update_messages[] = {
    "{\"cmd\":\"proxy_config\",\"url\":\"http://127.0.0.1:3129\"}",
    ("{\"cmd\":\"proxy_auth\",\"agent_id\":\"display-01\",\"token\":"
     "\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\"}"),
    "{\"cmd\":\"status\",\"proxy_failed\":false,\"message\":\"Updated\"}",
    "{\"cmd\":\"banner\",\"message\":\"Updated\",\"severity\":\"info\",\"duration_seconds\":1}",
    "{\"cmd\":\"border\",\"severity\":\"critical\",\"duration_seconds\":1}"
};

static int update_calls(void)
{
    return proxy_config_calls + proxy_auth_calls + status_calls + banner_calls + border_calls;
}

/* wait_for_queued_update observes admission without running the GTK callback. */
static void wait_for_queued_update(WaitingMessageResult* result)
{
    gint64 deadline = g_get_monotonic_time() + G_TIME_SPAN_SECOND;
    while (!g_main_context_pending(NULL) && !g_atomic_int_get(&result->done)
        && g_get_monotonic_time() < deadline)
    {
        g_usleep(1000);
    }
    g_assert_false(g_atomic_int_get(&result->done));
    g_assert_true(g_main_context_pending(NULL));
}

/* test_updates_wait_for_application rejects acknowledgements before GTK applies each update. */
static void test_updates_wait_for_application(void)
{
    drain_main_context();
    for (guint i = 0; i < G_N_ELEMENTS(update_messages); i++)
    {
        int before = update_calls();
        WaitingMessageResult result = { .message = update_messages[i] };
        GThread* thread = g_thread_new("ipc-update", process_waiting_playlist, &result);
        wait_for_queued_update(&result);
        g_assert_cmpint(update_calls(), ==, before);
        while (!g_atomic_int_get(&result.done))
        {
            g_main_context_iteration(NULL, TRUE);
        }
        g_thread_join(thread);
        g_assert_cmpint(result.outcome, ==, IPC_ACCEPTED);
        g_assert_cmpint(update_calls(), ==, before + 1);
    }
}

static void test_hidden_overlays(void)
{
    overlays_hidden = TRUE;
    for (guint i = 3; i < G_N_ELEMENTS(update_messages); i++)
    {
        WaitingMessageResult result = { .message = update_messages[i] };
        GThread* thread = g_thread_new("ipc-hidden", process_waiting_playlist, &result);
        wait_for_queued_update(&result);
        drain_main_context();
        g_thread_join(thread);
        g_assert_cmpint(result.outcome, ==, IPC_OVERLAY_HIDDEN);
    }
    overlays_hidden = FALSE;
}

/* Expired updates must never affect the display. */
static void test_update_timeout(void)
{
    int banners = banner_calls;
    int defaults = default_calls;
    WaitingMessageResult result = { .message = update_messages[3] };
    GThread* thread = g_thread_new("ipc-timeout", process_waiting_playlist, &result);
    wait_for_queued_update(&result);
    /* Keep GTK idle until both callers have timed out. */
    g_assert_cmpint(ipc_process_message("{\"cmd\":\"default\"}", TRUE), ==, IPC_NOT_APPLIED);
    g_thread_join(thread);
    g_assert_cmpint(result.outcome, ==, IPC_NOT_APPLIED);
    drain_main_context();
    g_assert_cmpint(banner_calls, ==, banners);
    g_assert_cmpint(default_calls, ==, defaults);
}

/* test_update_shutdown discards all queued updates before renderer teardown. */
static void test_update_shutdown(void)
{
    if (!g_test_subprocess())
    {
        g_test_trap_subprocess(NULL, 3 * G_TIME_SPAN_SECOND, G_TEST_SUBPROCESS_DEFAULT);
        g_test_trap_assert_passed();
        return;
    }
    for (guint i = 0; i < G_N_ELEMENTS(update_messages); i++)
    {
        g_assert_true(process(update_messages[i]));
    }
    ipc_cancel_pending();
    drain_main_context();
    g_assert_cmpint(update_calls(), ==, 0);
}

/* test_waits_for_main_thread_application verifies synchronous GTK acknowledgement. */
static void test_waits_for_main_thread_application(void)
{
    playlist_calls = 0;
    for (int ready = 0; ready <= 1; ready++)
    {
        remote_content_ready = ready;
        WaitingMessageResult result = { 0 };
        GThread* thread = g_thread_new("ipc-wait-test", process_waiting_playlist, &result);
        wait_for_queued_update(&result);
        drain_main_context();
        g_thread_join(thread);
        g_assert_cmpint(result.outcome, ==, ready ? IPC_ACCEPTED : IPC_PROXY_NOT_READY);
        g_assert_cmpint(playlist_calls, ==, ready);
    }
    remote_content_ready = FALSE;
}

/* test_maximum_encoded_playlist covers worst-case escaping of every valid URL. */
static void test_maximum_encoded_playlist(void)
{
    GString* message = g_string_new("{\"cmd\":\"playlist\",\"urls\":[");
    const char* prefix = "https://example.test/";
    for (int index = 0; index < MAX_VIEWS; index++)
    {
        g_string_append_printf(message, "%s\"%s", index == 0 ? "" : ",", prefix);
        for (size_t n = strlen(prefix); n < PLAYLIST_URL_MAX; n++)
        {
            g_string_append(message, "\\u0026");
        }
        g_string_append_c(message, '"');
    }
    g_string_append(message, "],\"interval\":86400,\"durations\":[42,0,11,10,86400,0]}");
    g_assert_cmpuint(message->len, >, 65536);
    g_assert_cmpuint(message->len, <, NEODSE_IPC_MAX_BYTES);
    remote_content_ready = TRUE;
    expected_playlist_count = MAX_VIEWS;
    int before = playlist_calls;
    g_assert_true(process(message->str));
    g_string_free(message, TRUE); /* The queued playlist must own its parsed URLs. */
    assert_playlist_applied(before);
    g_assert_cmpint(first_page_duration, ==, 42);
    expected_playlist_count = 1;
    remote_content_ready = FALSE;
}

/* test_request_framing rejects trailing requests and embedded terminators. */
static void test_request_framing(void)
{
    const char* inputs[] = { "{}\n", "{}", "{}\n{}\n", "{}\nextra", "{}\0\n" };
    const size_t lengths[] = { 3, 2, 6, 8, 4 };
    for (size_t i = 0; i < G_N_ELEMENTS(inputs); i++)
    {
        int sockets[2];
        g_assert_cmpint(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), ==, 0);
        g_assert_cmpint(write(sockets[0], inputs[i], lengths[i]), ==, (ssize_t)lengths[i]);
        close(sockets[0]);
        char buffer[32];
        ssize_t received = ipc_receive_message(sockets[1], buffer, sizeof(buffer));
        if (i == 0)
        {
            g_assert_cmpint(received, ==, 3);
        }
        else
        {
            g_assert_cmpint(received, ==, -1);
        }
        close(sockets[1]);
    }
}

/* trickle_request keeps an incomplete request active beyond an idle timeout. */
static gpointer trickle_request(gpointer data)
{
    int peer = GPOINTER_TO_INT(data);
    for (int i = 0; i < 120; i++)
    {
        if (write(peer, " ", 1) != 1)
        {
            break;
        }
        g_usleep(100000);
    }
    return NULL;
}

/* test_request_deadline bounds the whole request, even if bytes keep arriving. */
static void test_request_deadline(void)
{
    int sockets[2];
    g_assert_cmpint(socketpair(AF_UNIX, SOCK_STREAM, 0, sockets), ==, 0);
    GThread* writer = g_thread_new("ipc-trickle", trickle_request, GINT_TO_POINTER(sockets[0]));
    char buffer[512];
    gint64 started = g_get_monotonic_time();
    g_assert_cmpint(ipc_receive_message(sockets[1], buffer, sizeof(buffer)), ==, -1);
    g_assert_cmpint(errno, ==, ETIMEDOUT);
    g_assert_cmpint(g_get_monotonic_time() - started, <, 11 * G_TIME_SPAN_SECOND);
    g_thread_join(writer);
    close(sockets[1]);
    close(sockets[0]);
}

/* test_json_errors_do_not_echo_input keeps parser diagnostics out of journals. */
static void test_json_errors_do_not_echo_input(void)
{
    if (g_test_subprocess())
    {
        g_assert_false(process("{\"cmd\":sensitive_fixture_value}"));
        return;
    }
    g_test_trap_subprocess(NULL, 5 * G_TIME_SPAN_SECOND, G_TEST_SUBPROCESS_DEFAULT);
    g_test_trap_assert_passed();
    g_test_trap_assert_stderr("[IPC] ! Invalid JSON command\n");
    g_test_trap_assert_stderr_unmatched("*sensitive_fixture_value*");
}

/* main registers the IPC parser suite and releases shared test state. */
int main(int argc, char** argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/ipc/malformed", test_malformed_messages);
    g_test_add_func("/ipc/json-error-privacy", test_json_errors_do_not_echo_input);
    g_test_add_func("/ipc/valid", test_valid_messages);
    g_test_add_func("/ipc/playlist-clock", test_playlist_clock);
    g_test_add_func("/ipc/bounds", test_bounds);
    g_test_add_func("/ipc/banner-message-length", test_banner_message_length);
    g_test_add_func("/ipc/request-framing", test_request_framing);
    g_test_add_func("/ipc/request-deadline", test_request_deadline);
    g_test_add_func("/ipc/allocation-failures", test_allocation_failures);
    g_test_add_func("/ipc/maximum-encoded-playlist", test_maximum_encoded_playlist);
    g_test_add_func(
        "/ipc/waits-for-main-thread-application", test_waits_for_main_thread_application);
    g_test_add_func("/ipc/updates-wait-for-application", test_updates_wait_for_application);
    g_test_add_func("/ipc/hidden-overlays", test_hidden_overlays);
    g_test_add_func("/ipc/update-timeout", test_update_timeout);
    g_test_add_func("/ipc/update-shutdown", test_update_shutdown);
    int result = g_test_run();
    drain_main_context();
    g_free(last_value);
    g_free(last_stage);
    g_free(last_severity);
    g_free(last_friendly_name);
    return result;
}
