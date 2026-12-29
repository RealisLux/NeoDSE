/*
 * File purpose: Declares the authenticated local command interface exposed by
 * the renderer to the NeoDSE agent.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#ifndef NEODSE_IPC_H
#define NEODSE_IPC_H

#include <glib.h>
#include <sys/types.h>

#define NEODSE_IPC_MAX_BYTES (1024U * 1024U)

typedef enum
{
    IPC_ACCEPTED,
    IPC_OVERLAY_HIDDEN,
    IPC_RESTART,
    IPC_INVALID_COMMAND,
    IPC_NOT_APPLIED,
    IPC_PROXY_NOT_READY,
    IPC_INVALID_FRAME
} IpcResult;

/* Cancels queued work, interrupts socket I/O and joins the listener before renderer teardown. */
void ipc_stop(void);

/* Rejects further commands and wakes waiters even if the GTK loop has stopped. */
void ipc_cancel_pending(void);

/* Reads one bounded JSON line through the peer's write half-close. */
ssize_t ipc_receive_message(int client, char* buffer, size_t capacity);

/* Starts the authenticated Unix socket listener. A NULL or empty path selects the default. */
gboolean ipc_start(GMainLoop* main_loop, const char* path);

/* Parses one bounded command. Only a worker thread may wait for GTK to apply it.
 * Without waiting, IPC_ACCEPTED means the command was queued. */
IpcResult ipc_process_message(const char* message, gboolean wait_for_application);

#endif
