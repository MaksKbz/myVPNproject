/*
 * dead_hosts.c — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Fixed-capacity ring/table circuit breaker for *.googlevideo.com hosts.
 * Runs inside the single-threaded ciadpi event loop (no dynamic heap
 * allocation on the hot path, bounded memory).
 */
#include "dead_hosts.h"
#include "byedpi_stats.h"
#include <string.h>
#include <ctype.h>
#include <time.h>

#define MAX_DEAD_ENTRIES 128
#define MAX_HOST_LEN     128

struct dead_entry {
    char    host[MAX_HOST_LEN];
    int     fail_count;
    int64_t dead_until_ms;
    int64_t last_seen_ms;
    bool    in_use;
};

static struct dead_entry g_entries[MAX_DEAD_ENTRIES];
static int64_t           g_last_any_success_ms = -1;
static int64_t         (*g_test_clock)(void)   = NULL;

static int64_t now_ms(void) {
    if (g_test_clock) {
        return g_test_clock();
    }
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

void dead_hosts_set_clock_for_test(int64_t (*clock_fn)(void)) {
    g_test_clock = clock_fn;
}

void dead_hosts_reset(void) {
    memset(g_entries, 0, sizeof(g_entries));
    g_last_any_success_ms = -1;
}

static void normalize_host(const char *src, int len, char *dst, size_t dst_cap) {
    size_t n = (len > 0 && (size_t)len < dst_cap) ? (size_t)len : (dst_cap - 1);
    while (n > 0 && src[n - 1] == '.') {
        n--;
    }
    for (size_t i = 0; i < n; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[n] = '\0';
}

bool dead_hosts_is_video_host(const char *host, int len) {
    static const char suffix[] = ".googlevideo.com";
    const int suffix_len = (int)(sizeof(suffix) - 1);
    if (!host || len <= suffix_len) {
        return false;
    }
    while (len > 0 && host[len - 1] == '.') {
        len--;
    }
    if (len <= suffix_len) {
        return false;
    }
    const char *tail = host + (len - suffix_len);
    for (int i = 0; i < suffix_len; i++) {
        if (tolower((unsigned char)tail[i]) != suffix[i]) {
            return false;
        }
    }
    return true;
}

static struct dead_entry *find_entry(const char *norm) {
    for (int i = 0; i < MAX_DEAD_ENTRIES; i++) {
        if (g_entries[i].in_use && strcmp(g_entries[i].host, norm) == 0) {
            return &g_entries[i];
        }
    }
    return NULL;
}

static struct dead_entry *alloc_entry(const char *norm, int64_t now) {
    int evict_idx = 0;
    int64_t oldest = g_entries[0].last_seen_ms;
    for (int i = 0; i < MAX_DEAD_ENTRIES; i++) {
        if (!g_entries[i].in_use) {
            evict_idx = i;
            break;
        }
        if (g_entries[i].last_seen_ms < oldest) {
            oldest = g_entries[i].last_seen_ms;
            evict_idx = i;
        }
    }
    struct dead_entry *e = &g_entries[evict_idx];
    memset(e, 0, sizeof(*e));
    strncpy(e->host, norm, MAX_HOST_LEN - 1);
    e->host[MAX_HOST_LEN - 1] = '\0';
    e->in_use = true;
    e->last_seen_ms = now;
    return e;
}

bool dead_hosts_is_dead(const char *host, int len) {
    if (!dead_hosts_is_video_host(host, len)) {
        return false;
    }
    char norm[MAX_HOST_LEN];
    normalize_host(host, len, norm, sizeof(norm));
    struct dead_entry *e = find_entry(norm);
    if (!e || e->dead_until_ms <= 0) {
        return false;
    }
    int64_t now = now_ms();
    if (now >= e->dead_until_ms) {
        e->dead_until_ms = 0;
        e->fail_count = 0;
        return false;
    }
    return true;
}

void dead_hosts_record_success(const char *host, int len) {
    int64_t now = now_ms();
    /* Track global network liveness across ALL hosts so a temporary
     * cellular/Wi-Fi drop never poisons the dead_hosts table. */
    g_last_any_success_ms = now;

    if (!dead_hosts_is_video_host(host, len)) {
        return;
    }
    char norm[MAX_HOST_LEN];
    normalize_host(host, len, norm, sizeof(norm));
    struct dead_entry *e = find_entry(norm);
    if (e) {
        e->fail_count = 0;
        e->dead_until_ms = 0;
        e->last_seen_ms = now;
    }
}

bool dead_hosts_record_failure(const char *host, int len) {
    if (!dead_hosts_is_video_host(host, len)) {
        return false;
    }
    char norm[MAX_HOST_LEN];
    normalize_host(host, len, norm, sizeof(norm));
    int64_t now = now_ms();

    struct dead_entry *e = find_entry(norm);
    if (!e) {
        e = alloc_entry(norm, now);
    }
    e->last_seen_ms = now;
    e->fail_count++;

    bool network_alive = (g_last_any_success_ms >= 0) &&
                         ((now - g_last_any_success_ms) <= DEAD_HOST_NETWORK_ALIVE_MS);
    if (e->fail_count >= DEAD_HOST_FAILURES_TO_MARK && network_alive) {
        e->fail_count = 0;
        e->dead_until_ms = now + DEAD_HOST_TTL_MS;
        return true;
    }
    return false;
}
