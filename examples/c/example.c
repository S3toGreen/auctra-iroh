/*
 * Minimal C ABI usage example. This demonstrates version/ABI lookup and a
 * pair call; it requires a real invitation and network to actually pair.
 *
 * Build (Linux):
 *   cc -I../../include example.c -L../../target/release -lauctra_iroh \
 *      -Wl,-rpath,$PWD/../../target/release -o example
 */

#include <stdio.h>
#include <string.h>

#include "auctra_iroh.h"

static void on_event(uint32_t kind, const char *message, void *user) {
    (void)user;
    const char *name = kind == AUCTRA_IROH_EVENT_CONNECTED ? "connected"
                      : kind == AUCTRA_IROH_EVENT_DISCONNECTED ? "disconnected"
                      : kind == AUCTRA_IROH_EVENT_REVOKED ? "revoked"
                      : "log";
    printf("[%s] %s\n", name, message ? message : "");
}

int main(int argc, char **argv) {
    printf("auctra-iroh version=%s abi=%s\n",
           auctra_iroh_version(), auctra_iroh_abi_version());

    if (argc < 3) {
        fprintf(stderr, "usage: %s <pair://...> <data-dir>\n", argv[0]);
        return 2;
    }

    char *master = NULL;
    char *reason = NULL;
    int32_t status = auctra_iroh_pair(
        argv[1], NULL, NULL, argv[2], 30000, NULL, &master, &reason);
    if (status != 0) {
        fprintf(stderr, "pair failed (%d): %s\n", status, reason ? reason : "unknown");
        auctra_iroh_free_string(reason);
        return 1;
    }

    printf("paired master=%s\n", master);
    auctra_iroh_free_string(master);

    /* After pairing, start a loopback session with a fresh 64-hex local_secret
     * and connect your HTTP/2/gRPC/WebSocket client to 127.0.0.1:<port> after
     * sending "AUCTRA2 <local_secret>\n". Never ship a client with a NULL
     * local_secret. */
    (void)on_event;
    return 0;
}
