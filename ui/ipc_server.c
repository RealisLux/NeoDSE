/*
 * File purpose: Owns the peer-authenticated Unix socket listener and bounded
 * request-response transport for the renderer IPC boundary.
 * Copyright (c) 2026 RealisLux
 * SPDX-License-Identifier: MIT
 * Project: https://github.com/RealisLux/NeoDSE
 */

#define _GNU_SOURCE

#include "ipc.h"
#include "validation.h"

#include <errno.h>
#include <fcntl.h>
#include <glib-unix.h>
#include <glib/gstdio.h>
#include <pwd.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static struct
{
    GThread* thread;
    GMainLoop* main_loop;
    GMutex mutex;
    int listener;
    int client;
    int directory;
    char* socket_name;
    gint stopping;
} ipc_server = { .listener = -1, .client = -1, .directory = -1 };

#define SOCKET_DIRECTORY "/run/neodse"
#define DEFAULT_SOCKET_PATH SOCKET_DIRECTORY "/ui.sock"
/* Descriptor exhaustion fails every accept at once until a descriptor is freed. */
#define ACCEPT_RETRY_DELAY_US G_USEC_PER_SEC

/* socket_path returns the configured renderer socket or its safe runtime default. */
static const char* socket_path(void)
{
    const char* configured = g_getenv("NEODSE_UI_SOCKET");
    return configured != NULL && configured[0] != '\0' ? configured : DEFAULT_SOCKET_PATH;
}

/* Only fixed error strings are inserted into wire replies. */
#define REJECTED(reason) "{\"status\":\"rejected\",\"error\":\"" reason "\"}\n"
static void send_response(int client, IpcResult result)
{
    static const char* const responses[] = {
        [IPC_RESTART] = "{\"status\":\"accepted\"}\n",
        [IPC_ACCEPTED] = "{\"status\":\"accepted\"}\n",
        [IPC_OVERLAY_HIDDEN] = "{\"status\":\"hidden\"}\n",
        [IPC_INVALID_COMMAND] = REJECTED("invalid command"),
        [IPC_NOT_APPLIED] = REJECTED("UI application timed out or was cancelled"),
        [IPC_PROXY_NOT_READY]
        = REJECTED("proxy not ready, configure proxy and credentials then retry"),
        [IPC_INVALID_FRAME] = REJECTED("invalid or oversized command"),
    };
    const char* response = responses[result];
    size_t total = 0;
    size_t length = strlen(response);

    while (total < length)
    {
        ssize_t written = send(client, response + total, length - total, MSG_NOSIGNAL);
        if (written < 0 && errno == EINTR)
        {
            continue;
        }
        if (written <= 0)
        {
            return;
        }
        total += (size_t)written;
    }
}

/* remove_socket_path cleans up the captured name in the verified runtime directory. */
static void remove_socket_path(void)
{
    if (ipc_server.directory >= 0)
    {
        (void)unlinkat(ipc_server.directory, ipc_server.socket_name, 0);
        close(ipc_server.directory);
        ipc_server.directory = -1;
        g_clear_pointer(&ipc_server.socket_name, g_free);
    }
}

/* open_ipc_socket safely replaces the expected socket and begins listening. */
static int open_ipc_socket(void)
{
    const char* path = socket_path();
    struct sockaddr_un addr = { .sun_family = AF_UNIX };
    if (!neodse_valid_socket_path(path, sizeof(addr.sun_path)))
    {
        g_printerr("[IPC] ! Socket path must be a bounded path under /run/neodse\n");
        return -1;
    }
    /* /run is root-managed. Reject symlinked or externally writable IPC directories
     * before examining entries: only our UID (and root) may replace their names.
     * Keep this descriptor for all subsequent permission changes and cleanup. */
    g_autofd int directory
        = open(SOCKET_DIRECTORY, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (directory < 0)
    {
        g_printerr("[IPC] ! Runtime directory open failed: %s\n", g_strerror(errno));
        return -1;
    }
    struct stat directory_stat;
    if (fstat(directory, &directory_stat) < 0 || directory_stat.st_uid != geteuid()
        || (directory_stat.st_mode & (S_IWGRP | S_IWOTH)) != 0)
    {
        g_printerr(
            "[IPC] ! Runtime directory must be owned by the UI UID and writable only by it\n");
        return -1;
    }

    const char* name = strrchr(path, '/') + 1;
    int existing_fd = openat(directory, name, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (existing_fd >= 0)
    {
        struct stat existing;
        gboolean is_socket = fstat(existing_fd, &existing) == 0 && S_ISSOCK(existing.st_mode);
        close(existing_fd);
        /* The verified directory permissions prevent an untrusted UID from
         * exchanging this entry between the descriptor check and unlinkat. */
        if (!is_socket || unlinkat(directory, name, 0) < 0)
        {
            g_printerr("[IPC] ! Refusing to replace socket path: %s\n", path);
            return -1;
        }
    }
    else if (errno != ENOENT)
    {
        g_printerr("[IPC] ! Socket path lookup failed: %s\n", g_strerror(errno));
        return -1;
    }

    g_autofd int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
    {
        g_printerr("[IPC] ! Socket creation failed: %s\n", g_strerror(errno));
        return -1;
    }

    memcpy(addr.sun_path, path, strlen(path) + 1);

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0)
    {
        g_printerr("[IPC] ! Socket bind failed: %s\n", g_strerror(errno));
        return -1;
    }

    if (listen(fd, 5) < 0)
    {
        g_printerr("[IPC] ! Socket listen failed: %s\n", g_strerror(errno));
        (void)unlinkat(directory, name, 0);
        return -1;
    }

    if (fchmodat(directory, name, S_IRUSR | S_IWUSR | S_IRGRP | S_IWGRP, 0) < 0)
    {
        g_printerr("[IPC] ! Socket permission change failed: %s\n", g_strerror(errno));
        (void)unlinkat(directory, name, 0);
        return -1;
    }

    ipc_server.directory = g_steal_fd(&directory);
    ipc_server.socket_name = g_strdup(name);
    g_print("[IPC] Listening on %s\n", path);
    return g_steal_fd(&fd);
}

/* Queue the quit even when the first request arrives before g_main_loop_run. */
static gboolean quit_renderer(gpointer data)
{
    g_main_loop_quit(data);
    return G_SOURCE_REMOVE;
}

/* ipc_thread authenticates peers and serves one bounded request per connection. */
static void* ipc_thread(void* arg)
{
    int fd = GPOINTER_TO_INT(arg);

    while (!g_atomic_int_get(&ipc_server.stopping))
    {
        struct sockaddr_un peer;
        socklen_t peer_length = sizeof(peer);
        g_autofd int client = accept4(fd, (struct sockaddr*)&peer, &peer_length, SOCK_CLOEXEC);
        if (client < 0)
        {
            if (g_atomic_int_get(&ipc_server.stopping))
            {
                break;
            }
            if (errno != EINTR)
            {
                g_printerr("[IPC] ! Accept failed: %s\n", g_strerror(errno));
                g_usleep(ACCEPT_RETRY_DELAY_US);
            }
            continue;
        }
        struct timeval timeout = { .tv_sec = 10 };
        (void)setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        (void)setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));

        struct ucred cred;
        socklen_t credlen = sizeof(cred);
        if (getsockopt(client, SOL_SOCKET, SO_PEERCRED, &cred, &credlen) < 0)
        {
            g_printerr("[IPC] ! Peer credential lookup failed: %s\n", g_strerror(errno));
            continue;
        }
        g_autofree struct passwd* agent_account = g_unix_get_passwd_entry("neodse-agent", NULL);
        if (!neodse_valid_peer_uid(cred.uid, agent_account != NULL ? agent_account->pw_uid : 0))
        {
            g_printerr("[IPC] ! Connection rejected: uid=%u not allowed\n", (unsigned int)cred.uid);
            continue;
        }

        g_mutex_lock(&ipc_server.mutex);
        ipc_server.client = client;
        if (g_atomic_int_get(&ipc_server.stopping))
        {
            (void)shutdown(client, SHUT_RDWR);
        }
        g_mutex_unlock(&ipc_server.mutex);
        g_autofree char* buffer = g_try_malloc(NEODSE_IPC_MAX_BYTES + 2U);
        ssize_t n
            = buffer != NULL ? ipc_receive_message(client, buffer, NEODSE_IPC_MAX_BYTES + 2U) : -1;

        IpcResult result = n > 0 ? ipc_process_message(buffer, TRUE) : IPC_INVALID_FRAME;
        send_response(client, result);
        g_mutex_lock(&ipc_server.mutex);
        ipc_server.client = -1;
        g_mutex_unlock(&ipc_server.mutex);
        if (result == IPC_RESTART)
        {
            /* Finish the response before shutdown can interrupt the socket. */
            g_idle_add_full(G_PRIORITY_HIGH, quit_renderer, ipc_server.main_loop, NULL);
            break;
        }
    }

    return NULL;
}

/* ipc_start creates the listener and its owned server thread. */
gboolean ipc_start(GMainLoop* main_loop)
{
    int fd = open_ipc_socket();
    if (fd < 0)
    {
        return FALSE;
    }

    ipc_server.main_loop = main_loop;
    g_atomic_int_set(&ipc_server.stopping, FALSE);
    ipc_server.thread = g_thread_try_new("renderer-ipc", ipc_thread, GINT_TO_POINTER(fd), NULL);
    if (ipc_server.thread == NULL)
    {
        close(fd);
        remove_socket_path();
        return FALSE;
    }
    ipc_server.listener = fd;
    return TRUE;
}

/* ipc_stop interrupts sockets, cancels application waits, and joins the thread. */
void ipc_stop(void)
{
    if (ipc_server.listener < 0)
    {
        return;
    }
    ipc_cancel_pending();
    g_atomic_int_set(&ipc_server.stopping, TRUE);
    g_mutex_lock(&ipc_server.mutex);
    (void)shutdown(ipc_server.listener, SHUT_RDWR);
    if (ipc_server.client >= 0)
    {
        (void)shutdown(ipc_server.client, SHUT_RDWR);
    }
    g_mutex_unlock(&ipc_server.mutex);
    g_thread_join(g_steal_pointer(&ipc_server.thread));
    close(ipc_server.listener);
    ipc_server.listener = -1;
    remove_socket_path();
    while (g_main_context_pending(NULL))
    {
        (void)g_main_context_iteration(NULL, FALSE);
    }
}
