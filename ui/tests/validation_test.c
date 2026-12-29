/*
 * File purpose: Verifies URL, socket, proxy credential, scheduling, and peer
 * identity validation at renderer trust boundaries.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include "../validation.h"

/* Playlist URLs must be absolute HTTP(S) URLs without embedded credentials. */
static void test_remote_urls(void)
{
    g_assert_true(neodse_valid_remote_url("https://display.example/screen"));
    g_assert_true(neodse_valid_remote_url("http://192.0.2.10:8080/path"));
    g_assert_false(neodse_valid_remote_url("https://[2001:db8::1]/screen"));
    g_assert_false(neodse_valid_remote_url("file:///etc/passwd"));
    g_assert_false(neodse_valid_remote_url("https://user@example.test/"));
    g_assert_false(neodse_valid_remote_url("//example.test/path"));
    g_assert_false(neodse_valid_remote_url(NULL));
}

/* The path must name a direct child of the runtime directory and fit with its NUL. */
static void test_socket_paths(void)
{
    g_assert_true(neodse_valid_socket_path("/run/neodse/ui.sock", 108));
    g_assert_false(neodse_valid_socket_path("/run/neodse/", 108));
    g_assert_false(neodse_valid_socket_path("/run/neodse/.", 108));
    g_assert_false(neodse_valid_socket_path("/run/neodse/..", 108));
    g_assert_false(
        neodse_valid_socket_path("/run/neodse/ui.sock", sizeof("/run/neodse/ui.sock") - 1));
    g_assert_true(neodse_valid_socket_path("/run/neodse/ui.sock", sizeof("/run/neodse/ui.sock")));
    g_assert_false(neodse_valid_socket_path("/run/neodse/../ui.sock", 108));
    g_assert_false(neodse_valid_socket_path("/run/neodse/nested/ui.sock", 108));
    g_assert_false(neodse_valid_socket_path("/tmp/ui.sock", 108));
}

/* The proxy must use IPv4 loopback. Agent IDs and tokens have distinct character sets. */
static void test_proxy_credentials(void)
{
    g_assert_true(neodse_valid_proxy_url("http://127.0.0.1:3129"));
    g_assert_false(neodse_valid_proxy_url("http://[::1]:3129/"));
    g_assert_false(neodse_valid_proxy_url("http://192.0.2.10:3129"));
    g_assert_false(neodse_valid_proxy_url("https://127.0.0.1:3129"));
    g_assert_false(neodse_valid_proxy_url("http://127.0.0.1"));
    g_assert_false(neodse_valid_proxy_url("http://127.0.0.1:65536"));
    g_assert_false(neodse_valid_proxy_url("http://user@127.0.0.1:3129"));
    g_assert_true(neodse_valid_agent_id("display_01-a"));
    g_assert_false(neodse_valid_agent_id(NULL));
    g_assert_false(neodse_valid_agent_id(""));
    g_assert_false(neodse_valid_agent_id("-display"));
    g_assert_false(neodse_valid_agent_id("display/01"));
    g_assert_false(neodse_valid_agent_id("../display"));
    g_assert_true(neodse_valid_agent_id("0123456789abcdef0123456789abcdef"));
    g_assert_false(neodse_valid_agent_id("0123456789abcdef0123456789abcdef0"));
    g_assert_true(neodse_valid_proxy_token(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
    g_assert_false(neodse_valid_proxy_token(
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"));
    g_assert_false(neodse_valid_proxy_token(
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef!"));
}

/* Check scheduling bounds independently of the number of pages. */
static void test_playlist_timing(void)
{
    g_assert_true(neodse_valid_playlist_timing(0, 0));
    g_assert_true(neodse_valid_playlist_timing(86400, 4102444800));
    g_assert_false(neodse_valid_playlist_timing(-1, 0));
    g_assert_false(neodse_valid_playlist_timing(86401, 0));
    g_assert_false(neodse_valid_playlist_timing(0, 4102444801));
    g_assert_false(neodse_valid_playlist_timing(PLAYLIST_INTERVAL_MIN - 1, 0));
    g_assert_true(neodse_valid_playlist_timing(PLAYLIST_INTERVAL_MIN, 0));
}

/* A single page requires interval zero. Multiple pages must rotate. */
static void test_playlist_interval(void)
{
    g_assert_true(neodse_valid_playlist_interval(0, 1));
    g_assert_false(neodse_valid_playlist_interval(PLAYLIST_INTERVAL_MIN, 1));
    g_assert_false(neodse_valid_playlist_interval(0, 2));
    g_assert_false(neodse_valid_playlist_interval(PLAYLIST_INTERVAL_MIN - 1, 2));
    g_assert_true(neodse_valid_playlist_interval(PLAYLIST_INTERVAL_MIN, 2));
    g_assert_true(neodse_valid_playlist_interval(PLAYLIST_INTERVAL_MAX, 6));
    g_assert_false(neodse_valid_playlist_interval(PLAYLIST_INTERVAL_MAX + 1, 2));
}

/* Only root and the configured agent UID may issue commands. */
static void test_peer_credentials(void)
{
    g_assert_true(neodse_valid_peer_uid(0, 1001));
    g_assert_true(neodse_valid_peer_uid(1001, 1001));
    g_assert_false(neodse_valid_peer_uid(1002, 1001));
}

/* Ordinary site errors must not trigger a proxy outage warning. */
static void test_proxy_failure_status(void)
{
    for (guint status = 502; status <= 504; status++)
    {
        g_assert_true(neodse_proxy_failure_status(status));
    }
    g_assert_true(neodse_proxy_failure_status(407));
    g_assert_false(neodse_proxy_failure_status(404));
    g_assert_false(neodse_proxy_failure_status(500));
    g_assert_false(neodse_proxy_failure_status(505));
}

/* Only loss of an established connection counts as a transport failure. */
static void test_transport_failure_stage(void)
{
    g_assert_true(neodse_transport_failure_stage("connection_lost"));
    g_assert_false(neodse_transport_failure_stage("connecting_control"));
    g_assert_false(neodse_transport_failure_stage("waiting_for_playlist"));
    g_assert_false(neodse_transport_failure_stage(NULL));
}

int main(int argc, char** argv)
{
    g_test_init(&argc, &argv, NULL);
    g_test_add_func("/validation/remote-urls", test_remote_urls);
    g_test_add_func("/validation/socket-paths", test_socket_paths);
    g_test_add_func("/validation/proxy-credentials", test_proxy_credentials);
    g_test_add_func("/validation/playlist-timing", test_playlist_timing);
    g_test_add_func("/validation/playlist-interval", test_playlist_interval);
    g_test_add_func("/validation/peer-credentials", test_peer_credentials);
    g_test_add_func("/validation/proxy-failure-status", test_proxy_failure_status);
    g_test_add_func("/validation/transport-failure-stage", test_transport_failure_stage);
    return g_test_run();
}
