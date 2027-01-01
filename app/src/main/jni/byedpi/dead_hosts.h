/*
 * dead_hosts.h — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Circuit-breaker for unresponsive Google Global Cache video nodes
 * (*.googlevideo.com). When a specific video server fails to answer
 * ClientHello 3 times in a row while the network is demonstrably alive
 * (another host answered within the last 60s), we refuse connections to
 * that node for 60s so the YouTube player immediately switches to a
 * healthy edge server instead of stalling indefinitely.
 */
#ifndef BYEDPI_DEAD_HOSTS_H
#define BYEDPI_DEAD_HOSTS_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define DEAD_HOST_TTL_MS              60000LL
#define DEAD_HOST_FAILURES_TO_MARK    3
#define DEAD_HOST_NETWORK_ALIVE_MS    60000LL

void dead_hosts_reset(void);
bool dead_hosts_is_video_host(const char *host, int len);
bool dead_hosts_is_dead(const char *host, int len);
void dead_hosts_record_success(const char *host, int len);
bool dead_hosts_record_failure(const char *host, int len);

/* Testability hook: allow unit tests to inject a monotonic clock (ms). */
void dead_hosts_set_clock_for_test(int64_t (*clock_fn)(void));

#ifdef __cplusplus
}
#endif

#endif /* BYEDPI_DEAD_HOSTS_H */
