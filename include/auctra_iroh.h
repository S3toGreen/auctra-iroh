#ifndef AUCTRA_IROH_H
#define AUCTRA_IROH_H

/*
 * AuctraFlow iroh client SDK C ABI.
 *
 * Link against libauctra_iroh (libauctra_iroh.so, libauctra_iroh.dylib, or
 * auctra_iroh.dll). All returned strings are owned by the caller and must be
 * released with auctra_iroh_free_string(). Event callback messages are only
 * valid for the duration of the callback.
 */

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AUCTRA_IROH_ABI_VERSION "1"

#define AUCTRA_IROH_EVENT_LOG 0u
#define AUCTRA_IROH_EVENT_CONNECTED 1u
#define AUCTRA_IROH_EVENT_DISCONNECTED 2u
#define AUCTRA_IROH_EVENT_REVOKED 3u

/* kind: AUCTRA_IROH_EVENT_*; message: UTF-8, callback-scoped; user: pointer
 * passed to auctra_iroh_start_client. Called from a background thread, never
 * reentrantly. */
typedef void (*AuctraIrohEventCallback)(
    uint32_t kind,
    const char *message,
    void *user);

/* Client settings. Optional pointer fields accept NULL. */
typedef struct AuctraIrohClientConfig {
    /* Directory holding client.key; created when missing. */
    const char *data_dir;
    /* Master node id (z-base-32). */
    const char *target_node;
    /* Loopback port to bind; 0 selects an OS-assigned port. */
    uint16_t listen_port;
    /* Comma-separated relay URLs, or NULL for the n0 default relays. */
    const char *relays_csv;
    /* Comma-separated ip:port direct addresses, or NULL. */
    const char *direct_addrs_csv;
    /* Optional iroh-services project API secret, or NULL. Requires the SDK
     * crate feature `iroh-services`. Never embed a project secret in a shipped
     * public client. */
    const char *services_secret;
    /* AUCTRA2 secret (exactly 64 hex chars) required by the loopback listener,
     * or NULL to leave the listener open (local diagnostics only). Always set
     * this for the C# Remote GUI or any shipped client. */
    const char *local_secret;
} AuctraIrohClientConfig;

/* Opaque client session handle. */
typedef struct AuctraIrohHandle AuctraIrohHandle;

/* Library version, NUL-terminated static string. */
const char *auctra_iroh_version(void);

/* C ABI version, NUL-terminated static string ("1"). */
const char *auctra_iroh_abi_version(void);

/*
 * Starts a client session and binds the loopback listener. Blocks until the
 * listener is bound (bounded at 30 seconds), not until Master is reachable.
 * Connection progress is delivered through callback.
 *
 * Returns NULL on failure and writes an owned reason to *out_error when
 * out_error is non-NULL. out_port/out_node may be NULL. On success, *out_node
 * (when requested) is an owned string; free it with auctra_iroh_free_string.
 */
AuctraIrohHandle *auctra_iroh_start_client(
    const AuctraIrohClientConfig *config,
    AuctraIrohEventCallback callback,
    void *user_data,
    uint16_t *out_port,
    char **out_node,
    char **out_error);

/*
 * Stops the session and releases the handle. Blocks until the network thread
 * exits. Never call from inside the event callback.
 */
void auctra_iroh_stop_client(AuctraIrohHandle *handle);

/* Loopback port for a live handle; 0 when handle is NULL. */
uint16_t auctra_iroh_client_port(const AuctraIrohHandle *handle);

/* This device's node id for a live handle; pointer is valid until stop. */
const char *auctra_iroh_client_node_id(const AuctraIrohHandle *handle);

/*
 * Redeems a pair:// invitation. Blocks at most timeout_ms (clamped to
 * 1,000..120,000 ms); call it off the UI thread.
 *
 * Returns:
 *   0  success; *out_master is an owned master node id
 *   1  Master refused pairing; *out_reason is an owned reason
 *   2  bad arguments or local failure; *out_reason is an owned reason
 */
int32_t auctra_iroh_pair(
    const char *uri,
    const char *code,
    const char *relays_csv,
    const char *data_dir,
    uint32_t timeout_ms,
    const char *services_secret,
    char **out_master,
    char **out_reason);

/* Frees a string returned through any out_* parameter. NULL is ignored. */
void auctra_iroh_free_string(char *value);

#ifdef __cplusplus
}
#endif

#endif /* AUCTRA_IROH_H */
