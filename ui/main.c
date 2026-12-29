/*
 * File purpose: Validates renderer CLI arguments and starts the IPC service,
 * GTK/WebKit UI, and GLib application loop.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#include <glib-unix.h>
#include <gtk/gtk.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>

#include "ipc.h"
#include "webview.h"

#ifndef NEODSE_VERSION
#define NEODSE_VERSION "dev"
#endif

static gboolean stop_main_loop(gpointer data)
{
    g_main_loop_quit(data);
    return G_SOURCE_CONTINUE;
}

int main(int argc, char** argv)
{
    (void)setvbuf(stdout, NULL, _IOLBF, 0);
    (void)setvbuf(stderr, NULL, _IOLBF, 0);

    if (argc == 2 && strcmp(argv[1], "--version") == 0)
    {
        printf("neodse-ui %s\n", NEODSE_VERSION);
        return 0;
    }
    if (argc != 1)
    {
        fprintf(stderr, "usage: neodse-ui [--version]\n");
        return 2;
    }

    gtk_init();
    g_autoptr(GMainLoop) main_loop = g_main_loop_new(NULL, FALSE);
    webview_init(main_loop);
    /* Weston can start before the first agent configuration exists. GTK
     * checks only its presence and never reads credentials or trust settings. */
    const char* stage = g_file_test("/etc/neodse/agent.yaml", G_FILE_TEST_EXISTS)
        ? "pairing_check"
        : "pairing_required";
    webview_set_default_status(&(DisplayStatus) { .stage = stage });
    if (!ipc_start(main_loop, g_getenv("NEODSE_UI_SOCKET")))
    {
        fprintf(stderr, "neodse-ui: IPC initialization failed\n");
        webview_destroy();
        return 1;
    }
    guint term_source = g_unix_signal_add(SIGTERM, stop_main_loop, main_loop);
    guint int_source = g_unix_signal_add(SIGINT, stop_main_loop, main_loop);
    g_main_loop_run(main_loop);
    g_source_remove(term_source);
    g_source_remove(int_source);
    ipc_stop();
    webview_destroy();
    return 0;
}
