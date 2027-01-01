/*
 * decoy_conn.c — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Original C implementation of:
 *   - Compact binary-search IPv4 CIDR table for major foreign hosting ASNs
 *     affected by stateful ~16 KB DPI freezes (Cloudflare, Hetzner,
 *     DigitalOcean, OVH).
 *   - Per-/24 subnet refusal tracker (2 failures -> 10 min skip).
 *   - Thread-safe active whitelisted decoy SNI (updated from Kotlin prober).
 *   - Fully asynchronous epoll-driven same-source-port decoy handshake so
 *     the single-threaded ciadpi event loop never blocks.
 */
#include "decoy_conn.h"
#include "proxy.h"
#include "packets.h"
#include "dead_hosts.h"
#include "byedpi_stats.h"
#include "error.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>

/* ── CIDR binary-search table ──────────────────────────────────────────── */

struct ipv4_range {
    uint32_t start;
    uint32_t end;
};

/* Publicly announced IPv4 prefixes for major foreign hosting providers
 * (Cloudflare official ips-v4 + primary Hetzner/DigitalOcean/OVH allocations). */
static const char *g_limited_cidrs[] = {
    /* Cloudflare (official cloudflare.com/ips-v4) */
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",

    /* Hetzner Online (AS24940 major allocations) */
    "5.9.0.0/16", "5.75.128.0/17", "5.78.0.0/16", "5.161.0.0/16",
    "5.222.0.0/15", "23.88.0.0/17", "37.27.0.0/16", "46.4.0.0/16",
    "46.62.128.0/17", "46.224.0.0/15", "49.12.0.0/15", "65.21.0.0/16",
    "65.108.0.0/15", "77.42.0.0/17", "78.18.0.0/15", "78.46.0.0/15",
    "85.10.192.0/18", "87.99.128.0/17", "88.99.0.0/16", "88.198.0.0/16",
    "89.167.0.0/17", "91.98.0.0/15", "91.107.128.0/17", "94.130.0.0/16",
    "95.216.0.0/15", "116.202.0.0/15", "128.140.0.0/17", "135.181.0.0/16",
    "136.243.0.0/16", "138.199.128.0/17", "138.201.0.0/16", "142.132.128.0/17",
    "144.76.0.0/16", "148.251.0.0/16", "157.90.0.0/16", "157.180.0.0/17",
    "159.69.0.0/16", "162.55.0.0/16", "167.233.0.0/16", "167.235.0.0/16",
    "168.119.0.0/16", "176.9.0.0/16", "178.63.0.0/16", "178.104.0.0/15",
    "178.156.128.0/17", "188.34.128.0/17", "188.40.0.0/16", "188.245.0.0/16",
    "195.201.0.0/16", "204.168.128.0/17", "213.133.96.0/19", "213.239.192.0/18",

    /* DigitalOcean (AS14061 major allocations) */
    "24.144.64.0/18", "24.199.64.0/18", "37.139.0.0/19", "45.55.0.0/16",
    "46.101.0.0/16", "64.23.128.0/17", "64.225.0.0/17", "64.226.64.0/18",
    "64.227.0.0/16", "67.205.128.0/18", "67.207.64.0/19", "68.183.0.0/16",
    "80.240.128.0/20", "82.196.0.0/20", "95.85.0.0/18", "104.131.0.0/16",
    "104.236.0.0/16", "104.248.0.0/16", "107.170.0.0/16", "128.199.0.0/16",
    "129.212.128.0/17", "134.122.0.0/17", "134.199.128.0/17", "134.209.0.0/16",
    "137.184.0.0/16", "138.68.0.0/16", "138.197.0.0/16", "139.59.0.0/16",
    "142.93.0.0/16", "143.110.128.0/17", "143.198.0.0/16", "143.244.128.0/17",
    "144.126.192.0/18", "146.185.128.0/18", "146.190.0.0/16", "147.182.128.0/17",
    "152.42.128.0/17", "157.230.0.0/16", "157.245.0.0/16", "159.65.0.0/16",
    "159.89.0.0/16", "159.203.0.0/16", "159.223.0.0/16", "161.35.0.0/16",
    "162.243.0.0/16", "164.90.128.0/17", "164.92.64.0/17", "165.22.0.0/16",
    "165.227.0.0/16", "165.232.32.0/19", "165.232.64.0/17", "165.245.128.0/17",
    "167.71.0.0/16", "167.99.0.0/16", "167.172.0.0/16", "168.144.0.0/16",
    "170.64.128.0/17", "174.138.0.0/17", "178.62.0.0/16", "178.128.0.0/16",
    "188.166.0.0/16", "188.226.128.0/17", "192.81.208.0/20", "192.241.128.0/17",
    "198.199.64.0/18", "198.211.96.0/19", "204.48.16.0/20", "206.81.0.0/19",
    "206.189.0.0/16", "207.154.192.0/18", "209.38.0.0/16", "209.97.128.0/18",

    /* OVH (AS16276 major allocations) */
    "5.39.0.0/17", "5.135.0.0/16", "5.196.0.0/16", "15.204.0.0/16",
    "15.235.0.0/16", "37.59.0.0/16", "37.187.0.0/16", "40.160.0.0/16",
    "46.105.0.0/16", "51.38.0.0/16", "51.68.0.0/16", "51.75.0.0/16",
    "51.77.0.0/16", "51.79.0.0/16", "51.81.0.0/16", "51.83.0.0/16",
    "51.89.0.0/16", "51.91.0.0/16", "51.161.0.0/16", "51.178.0.0/16",
    "51.195.0.0/16", "51.210.0.0/16", "51.222.0.0/16", "51.254.0.0/15",
    "54.36.0.0/14", "57.128.0.0/14", "66.70.128.0/17", "72.251.0.0/17",
    "79.137.0.0/17", "87.98.128.0/17", "91.121.0.0/16", "91.134.0.0/16",
    "92.222.0.0/16", "94.23.0.0/16", "107.189.64.0/18", "135.125.0.0/16",
    "135.148.0.0/16", "137.74.0.0/16", "139.99.0.0/16", "141.94.0.0/15",
    "142.44.128.0/17", "144.217.0.0/16", "145.239.0.0/16", "146.59.0.0/16",
    "147.135.0.0/16", "148.113.0.0/16", "149.56.0.0/16", "149.202.0.0/16",
    "151.80.0.0/16", "152.228.128.0/17", "158.69.0.0/16", "162.19.0.0/16",
    "164.132.0.0/16", "167.114.0.0/16", "176.31.0.0/16", "178.32.0.0/15",
    "188.165.0.0/16", "192.95.0.0/18", "192.99.0.0/16", "193.70.0.0/17",
    "198.27.64.0/18", "198.50.128.0/17", "198.100.144.0/20", "198.244.128.0/17",
    "198.245.48.0/20", "213.32.0.0/17", "213.186.32.0/19", "213.251.128.0/18",
    "217.182.0.0/16",

    /* Vultr / Constant (AS20473 major allocations — MTS 16 KB freeze confirmed) */
    "45.32.0.0/16", "45.63.0.0/16", "45.76.0.0/16", "45.77.0.0/16",
    "64.176.0.0/16", "66.42.32.0/19", "66.42.64.0/18", "66.135.0.0/19",
    "70.34.192.0/18", "78.141.192.0/18", "80.240.16.0/20", "95.179.128.0/17",
    "104.156.224.0/19", "104.207.128.0/18", "104.238.128.0/18", "108.61.0.0/16",
    "136.244.64.0/18", "139.84.128.0/17", "139.180.128.0/17", "140.82.0.0/18",
    "144.202.0.0/17", "149.28.0.0/16", "155.138.128.0/17", "158.247.192.0/18",
    "192.248.144.0/20", "198.13.32.0/19", "199.247.0.0/19", "207.148.0.0/17",
    "207.246.64.0/18", "208.167.224.0/19", "209.250.224.0/19", "216.128.128.0/18",
    "217.69.0.0/20",

    /* Contabo GmbH (AS51167 major allocations — MTS 16 KB freeze confirmed) */
    "5.189.128.0/18", "38.242.128.0/17", "62.171.128.0/18", "75.119.128.0/18",
    "80.241.208.0/20", "82.208.20.0/22", "84.247.128.0/18", "89.117.128.0/18",
    "95.111.224.0/19", "109.123.224.0/19", "109.199.96.0/19", "144.91.64.0/18",
    "144.126.128.0/18", "154.26.128.0/18", "158.220.96.0/19", "161.97.64.0/18",
    "167.86.64.0/18", "173.212.192.0/18", "173.249.0.0/18", "185.194.216.0/22",
    "185.207.104.0/22", "185.218.124.0/22", "185.225.208.0/22", "194.163.128.0/18",
    "207.180.192.0/18", "209.126.0.0/18", "213.136.64.0/18", "217.76.48.0/20",

    /* Melbicom (AS56630 major European/RU-facing prefixes) */
    "45.80.148.0/22", "45.86.84.0/22", "45.134.12.0/22", "45.141.84.0/22",
    "91.199.212.0/22", "185.104.248.0/22", "185.185.68.0/22", "185.220.32.0/22",
    "193.32.176.0/22", "194.36.176.0/22", "195.123.208.0/20",
};

#define RAW_CIDR_COUNT (sizeof(g_limited_cidrs) / sizeof(g_limited_cidrs[0]))
static struct ipv4_range g_ranges[RAW_CIDR_COUNT];
static size_t            g_range_count = 0;
static bool              g_ranges_ready = false;

static int cmp_range(const void *a, const void *b) {
    const struct ipv4_range *ra = (const struct ipv4_range *)a;
    const struct ipv4_range *rb = (const struct ipv4_range *)b;
    if (ra->start < rb->start) return -1;
    if (ra->start > rb->start) return 1;
    if (ra->end < rb->end) return -1;
    if (ra->end > rb->end) return 1;
    return 0;
}

static bool parse_cidr(const char *s, struct ipv4_range *out) {
    const char *slash = strchr(s, '/');
    if (!slash) return false;
    char ip_buf[32];
    size_t ip_len = (size_t)(slash - s);
    if (ip_len == 0 || ip_len >= sizeof(ip_buf)) return false;
    memcpy(ip_buf, s, ip_len);
    ip_buf[ip_len] = '\0';

    int prefix = atoi(slash + 1);
    if (prefix < 0 || prefix > 32) return false;

    struct in_addr addr;
    if (inet_pton(AF_INET, ip_buf, &addr) != 1) return false;

    uint32_t ip = ntohl(addr.s_addr);
    uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
    out->start = ip & mask;
    out->end   = out->start | ~mask;
    return true;
}

/* ── Active decoy SNI (thread-safe: written by Kotlin prober, read in C) ─ */

static pthread_mutex_t g_sni_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_active_sni[128] = "www.wikipedia.org";

void decoy_set_active_sni(const char *sni) {
    if (!sni || !sni[0]) return;
    pthread_mutex_lock(&g_sni_lock);
    strncpy(g_active_sni, sni, sizeof(g_active_sni) - 1);
    g_active_sni[sizeof(g_active_sni) - 1] = '\0';
    pthread_mutex_unlock(&g_sni_lock);
}

void decoy_get_active_sni(char *out, size_t cap) {
    if (!out || cap == 0) return;
    pthread_mutex_lock(&g_sni_lock);
    strncpy(out, g_active_sni, cap - 1);
    out[cap - 1] = '\0';
    pthread_mutex_unlock(&g_sni_lock);
}

/* ── Per-/24 subnet refusal tracker ────────────────────────────────────── */

#define MAX_REFUSAL_ENTRIES 128

struct subnet_refusal {
    uint32_t key;            /* IPv4 /24 prefix (host order) or IPv6 /48 hash */
    int      fail_count;
    int64_t  skip_until_ms;
    int64_t  last_seen_ms;
    bool     in_use;
};

static struct subnet_refusal g_refusals[MAX_REFUSAL_ENTRIES];

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
}

static bool extract_ipv4_host_order(const union sockaddr_u *dst, uint32_t *out_ip) {
    if (!dst) return false;
    if (dst->sa.sa_family == AF_INET) {
        *out_ip = ntohl(dst->in.sin_addr.s_addr);
        return true;
    }
    if (dst->sa.sa_family == AF_INET6) {
        static const uint8_t v4mapped_prefix[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
        };
        const uint8_t *b = dst->in6.sin6_addr.s6_addr;
        if (memcmp(b, v4mapped_prefix, 12) == 0) {
            uint32_t raw;
            memcpy(&raw, b + 12, 4);
            *out_ip = ntohl(raw);
            return true;
        }
    }
    return false;
}

static uint32_t subnet_key(const union sockaddr_u *dst) {
    uint32_t ip4 = 0;
    if (extract_ipv4_host_order(dst, &ip4)) {
        return ip4 & 0xFFFFFF00u; /* /24 */
    }
    /* IPv6 /48 FNV-1a hash */
    uint32_t h = 2166136261u;
    const uint8_t *b = dst->in6.sin6_addr.s6_addr;
    for (int i = 0; i < 6; i++) {
        h ^= b[i];
        h *= 16777619u;
    }
    return h;
}

void decoy_init(void) {
    memset(g_refusals, 0, sizeof(g_refusals));
    if (g_ranges_ready) return;

    size_t n = 0;
    for (size_t i = 0; i < RAW_CIDR_COUNT; i++) {
        if (parse_cidr(g_limited_cidrs[i], &g_ranges[n])) {
            n++;
        }
    }
    qsort(g_ranges, n, sizeof(struct ipv4_range), cmp_range);

    /* Merge overlapping/adjacent ranges for O(log N) binary search. */
    size_t out = 0;
    for (size_t i = 0; i < n; i++) {
        if (out > 0 && g_ranges[i].start <= g_ranges[out - 1].end + 1u) {
            if (g_ranges[i].end > g_ranges[out - 1].end) {
                g_ranges[out - 1].end = g_ranges[i].end;
            }
        } else {
            g_ranges[out++] = g_ranges[i];
        }
    }
    g_range_count = out;
    g_ranges_ready = true;
}

static bool ipv4_in_ranges(uint32_t ip) {
    if (!g_ranges_ready) decoy_init();
    size_t lo = 0, hi = g_range_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (ip < g_ranges[mid].start) {
            hi = mid;
        } else if (ip > g_ranges[mid].end) {
            lo = mid + 1;
        } else {
            return true;
        }
    }
    return false;
}

bool decoy_is_limited_ip(const union sockaddr_u *dst) {
    uint32_t ip4 = 0;
    if (!extract_ipv4_host_order(dst, &ip4)) {
        return false;
    }
    return ipv4_in_ranges(ip4);
}

bool decoy_is_limited_ipv4_str(const char *ip_str) {
    if (!ip_str) return false;
    struct in_addr a;
    if (inet_pton(AF_INET, ip_str, &a) != 1) return false;
    return ipv4_in_ranges(ntohl(a.s_addr));
}

bool decoy_is_subnet_refused(const union sockaddr_u *dst) {
    uint32_t key = subnet_key(dst);
    int64_t now = now_ms();
    for (int i = 0; i < MAX_REFUSAL_ENTRIES; i++) {
        if (g_refusals[i].in_use && g_refusals[i].key == key) {
            if (g_refusals[i].skip_until_ms > now) {
                return true;
            }
            if (g_refusals[i].skip_until_ms > 0) {
                g_refusals[i].skip_until_ms = 0;
                g_refusals[i].fail_count = 0;
            }
            return false;
        }
    }
    return false;
}

void decoy_record_result(const union sockaddr_u *dst, bool ok) {
    uint32_t key = subnet_key(dst);
    int64_t now = now_ms();
    int free_idx = -1, oldest_idx = 0;
    int64_t oldest_ts = g_refusals[0].last_seen_ms;

    for (int i = 0; i < MAX_REFUSAL_ENTRIES; i++) {
        if (g_refusals[i].in_use && g_refusals[i].key == key) {
            g_refusals[i].last_seen_ms = now;
            if (ok) {
                g_refusals[i].fail_count = 0;
                g_refusals[i].skip_until_ms = 0;
            } else {
                g_refusals[i].fail_count++;
                if (g_refusals[i].fail_count >= DECOY_REFUSAL_THRESHOLD) {
                    g_refusals[i].fail_count = 0;
                    g_refusals[i].skip_until_ms = now + DECOY_REFUSAL_TTL_MS;
                }
            }
            return;
        }
        if (!g_refusals[i].in_use && free_idx < 0) {
            free_idx = i;
        }
        if (g_refusals[i].last_seen_ms < oldest_ts) {
            oldest_ts = g_refusals[i].last_seen_ms;
            oldest_idx = i;
        }
    }
    if (ok) return;

    int idx = (free_idx >= 0) ? free_idx : oldest_idx;
    g_refusals[idx].key = key;
    g_refusals[idx].fail_count = 1;
    g_refusals[idx].skip_until_ms = 0;
    g_refusals[idx].last_seen_ms = now;
    g_refusals[idx].in_use = true;
}

bool decoy_should_use(const union sockaddr_u *dst,
                      const char *host, int host_len,
                      bool is_blocked_host) {
    if (!params.decoy_enabled || !dst) {
        return false;
    }
    /* Only apply to HTTPS (TCP/443). */
    if (ntohs(dst->in.sin_port) != 443) {
        return false;
    }
    /* Never waste decoy RTT on YouTube video CDN hosts (handled by desync + DeadHosts). */
    if (host && host_len > 0 && dead_hosts_is_video_host(host, host_len)) {
        return false;
    }
    if (decoy_is_subnet_refused(dst)) {
        return false;
    }
    return decoy_is_limited_ip(dst) || is_blocked_host;
}

/* ── Async epoll state machine for same-source-port decoy ──────────────── */

static int fallback_to_direct(struct poolhd *pool, struct eval *decoy_val,
                              struct eval *client, bool record_failure) {
    if (record_failure && client) {
        decoy_record_result(&client->decoy_peer, false);
    }
    if (decoy_val) {
        decoy_val->pair = NULL;
        if (client) client->pair = NULL;
        del_event(pool, decoy_val);
    }
    if (!client) {
        return 0;
    }
    if (create_conn(pool, client, &client->decoy_peer, &on_connect) < 0) {
        if (!client->s5_replied) {
            resp_error(client->fd, ECONNREFUSED, client->flag);
            client->s5_replied = true;
        }
        del_event(pool, client);
    }
    return 0;
}

static int on_decoy_reopen(struct poolhd *pool, struct eval *client, int etype) {
    /* Client closed while waiting during the 50ms reopen timer. */
    if (etype != POLLTIMEOUT) {
        return -1;
    }
    /* Reopen outbound socket bound to the exact same ephemeral local port! */
    if (create_conn_bound(pool, client, &client->decoy_peer,
                          &client->decoy_local, &on_connect) == 0) {
        return 0;
    }
    /* If local port was reclaimed (EADDRINUSE), record refusal & fall back. */
    decoy_record_result(&client->decoy_peer, false);
    if (create_conn(pool, client, &client->decoy_peer, &on_connect) < 0) {
        if (!client->s5_replied) {
            resp_error(client->fd, ECONNREFUSED, client->flag);
            client->s5_replied = true;
        }
        return -1;
    }
    return 0;
}

static int on_decoy_recv(struct poolhd *pool, struct eval *val, int etype) {
    struct eval *client = val->pair;
    if (!client) {
        return -1;
    }
    if (etype == POLLTIMEOUT || (etype & (POLLERR | POLLHUP | POLLRDHUP))) {
        return fallback_to_direct(pool, val, client, true);
    }

    char probe[64];
    ssize_t n = recv(val->fd, probe, sizeof(probe), 0);
    if (n < 0 && get_e() == EAGAIN) {
        return 0;
    }
    if (n <= 0) {
        return fallback_to_direct(pool, val, client, true);
    }

    /* >= 1 byte received from server: stateful DPI has seen a valid TLS
     * handshake with a whitelisted SNI on this 4-tuple. Send immediate TCP RST
     * via SO_LINGER={1,0} so the kernel releases the local port without TIME_WAIT. */
    struct linger l = { .l_onoff = 1, .l_linger = 0 };
    setsockopt(val->fd, SOL_SOCKET, SO_LINGER, (const char *)&l, sizeof(l));

    decoy_record_result(&client->decoy_peer, true);
    byedpi_stat_add(STAT_DECOY_OK, 1);

    /* Detach decoy socket from client before destroying it. */
    val->pair = NULL;
    client->pair = NULL;
    del_event(pool, val);

    /* Non-blocking 50ms pause before reopening from the exact same local port. */
    client->cb = &on_decoy_reopen;
    set_timer(pool, client, DECOY_REOPEN_DELAY_MS);
    return 0;
}

static int on_decoy_connect(struct poolhd *pool, struct eval *val, int etype) {
    struct eval *client = val->pair;
    if (!client) {
        return -1;
    }
    if (etype == POLLTIMEOUT || (etype & (POLLERR | POLLHUP | POLLRDHUP))) {
        return fallback_to_direct(pool, val, client, true);
    }

    int err = 0;
    socklen_t elen = sizeof(err);
    if (getsockopt(val->fd, SOL_SOCKET, SO_ERROR, (char *)&err, &elen) < 0 || err != 0) {
        return fallback_to_direct(pool, val, client, true);
    }

    remove_timer(pool, val);

    /* Record exact local IP + ephemeral port used for the decoy handshake. */
    socklen_t slen = sizeof(client->decoy_local);
    memset(&client->decoy_local, 0, sizeof(client->decoy_local));
    if (getsockname(val->fd, &client->decoy_local.sa, &slen) < 0) {
        return fallback_to_direct(pool, val, client, true);
    }

    /* Build a fresh randomized TLS ClientHello carrying the active whitelisted SNI. */
    char hello_buf[768];
    ssize_t hello_len = (ssize_t)sizeof(tls_data);
    memcpy(hello_buf, tls_data, (size_t)hello_len);

    char sni[128];
    decoy_get_active_sni(sni, sizeof(sni));
    if (change_tls_sni(sni, hello_buf, hello_len, hello_len) != 0) {
        /* Fallback to built-in www.wikipedia.org template unchanged. */
        memcpy(hello_buf, tls_data, (size_t)hello_len);
    }
    randomize_tls(hello_buf, hello_len);

    ssize_t sent = send(val->fd, hello_buf, (size_t)hello_len, 0);
    if (sent < hello_len) {
        return fallback_to_direct(pool, val, client, true);
    }

    val->cb = &on_decoy_recv;
    if (mod_etype(pool, val, POLLIN) < 0) {
        return fallback_to_direct(pool, val, client, true);
    }
    set_timer(pool, val, DECOY_TIMEOUT_MS);
    return 0;
}

int decoy_start(struct poolhd *pool, struct eval *client,
                const union sockaddr_u *dst) {
    client->decoy_tried = true;
    client->decoy_peer = *dst;
    byedpi_stat_add(STAT_DECOY_CONNS, 1);

    if (create_conn(pool, client, dst, &on_decoy_connect) < 0) {
        decoy_record_result(dst, false);
        return -1;
    }
    if (client->pair) {
        client->pair->decoy_active = true;
        set_timer(pool, client->pair, DECOY_TIMEOUT_MS);
    }
    return 0;
}
