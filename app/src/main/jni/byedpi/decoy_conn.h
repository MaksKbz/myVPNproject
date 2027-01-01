/*
 * decoy_conn.h — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Non-blocking same-source-port TCP decoy mechanism to counter TSPU's
 * ~16 KB connection freeze on foreign hosting providers (Cloudflare,
 * Hetzner, DigitalOcean, OVH).
 *
 * Mechanism:
 *   1. Open TCP connection to targetip:443, record local ephemeral port.
 *   2. Send a valid randomized TLS ClientHello bearing a whitelisted SNI.
 *   3. Wait for >= 1 byte of server reply so stateful DPI caches a
 *      "whitelisted" verdict for the 4-tuple (src_ip, src_port, dst_ip, 443).
 *   4. Close decoy socket with SO_LINGER={1,0} (TCP RST -> no TIME_WAIT).
 *   5. After a non-blocking 50ms epoll timer, open the real outbound socket
 *      bound to the exact same local port and proceed with normal desync.
 */
#ifndef BYEDPI_DECOY_CONN_H
#define BYEDPI_DECOY_CONN_H

#include <stdbool.h>
#include <stdint.h>
#include "params.h"
#include "conev.h"

#ifdef __cplusplus
extern "C" {
#endif

#define DECOY_TIMEOUT_MS          2000L
#define DECOY_REOPEN_DELAY_MS       50L
#define DECOY_REFUSAL_THRESHOLD      2
#define DECOY_REFUSAL_TTL_MS    600000LL

void decoy_init(void);
void decoy_set_active_sni(const char *sni);
void decoy_get_active_sni(char *out, size_t cap);

bool decoy_is_limited_ip(const union sockaddr_u *dst);
bool decoy_is_subnet_refused(const union sockaddr_u *dst);
void decoy_record_result(const union sockaddr_u *dst, bool ok);

bool decoy_should_use(const union sockaddr_u *dst,
                      const char *host, int host_len,
                      bool is_blocked_host);

int  decoy_start(struct poolhd *pool, struct eval *client,
                 const union sockaddr_u *dst);

/* Testability helper: check raw IPv4 address string against limited CIDR table. */
bool decoy_is_limited_ipv4_str(const char *ip_str);

#ifdef __cplusplus
}
#endif

#endif /* BYEDPI_DECOY_CONN_H */
