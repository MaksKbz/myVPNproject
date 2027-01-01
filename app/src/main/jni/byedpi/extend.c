#include "extend.h"
#ifdef _WIN32
#include <winsock2.h>
#ifndef TCP_MAXRT
#define TCP_MAXRT 5
#endif
#else
#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/tcp.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>  /* assert() */
#include "proxy.h"
#include "error.h"
#include "params.h"
#include "desync.h"
#include "packets.h"
#include "byedpi_stats.h"
#include "dead_hosts.h"
#include "decoy_conn.h"
#include "auto_blacklist.h"

/* SOCKS5 minimal definitions needed by on_socks_recv / on_socks_conn.
 * Full definitions live in proxy.c; we only need the struct and constants here. */
#ifndef S_VER5
#define S_VER5   0x05
#define S_ER_OK  0x00
#define S_CMD_CONN 0x01

#pragma pack(push, 1)
struct s5_req {
    uint8_t ver;
    uint8_t cmd;
    uint8_t rsv;
    uint8_t atyp;
    union {
        struct { struct in_addr  addr; uint16_t port; } v4;
        struct { struct in6_addr addr; uint16_t port; } v6;
        struct { uint8_t len; char name[256]; uint16_t port; } dn;
    } dst;
};
#pragma pack(pop)
#endif /* S_VER5 */

/* Forward declaration to allow socket_mod() to call protect() */
#ifdef __linux__
static int protect(int conn_fd, const char *path);
#endif

static int set_timeout(int fd, unsigned int s) {
#ifdef __linux__
    if (setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, (char *)&s, sizeof(s))) {
        uniperror("setsockopt TCP_USER_TIMEOUT");
        return -1;
    }
#else
#ifdef _WIN32
    unsigned int sec = s / 1e3;
    if (setsockopt(fd, IPPROTO_TCP, TCP_MAXRT, (char *)&sec, sizeof(sec))) {
        uniperror("setsockopt TCP_MAXRT");
        return -1;
    }
#endif
#endif
    return 0;
}

static ssize_t serialize_addr(const union sockaddr_u *dst,
        struct cache_key *out) {
    out->port = dst->in.sin_port;
    out->family = dst->sa.sa_family;
    static const ssize_t c = offsetof(struct cache_key, ip.v4);
    if (dst->sa.sa_family == AF_INET) {
        out->ip.v4 = dst->in.sin_addr;
        return c + sizeof(out->ip.v4);
    } else {
        out->ip.v6 = dst->in6.sin6_addr;
        return c + sizeof(out->ip.v6);
    }
}

static int eq_bitlen(const char *a, const char *b, int n) {
    int by = 0, bi = 0;
    for (; by < n && a[by] == b[by]; by++) {}
    if (by != n) {
        for (; bi < 8 && (a[by] >> bi) != (b[by] >> bi); bi++) {}
    }
    return by * 8 + 8 - bi;
}

static struct elem_i *cache_get(const union sockaddr_u *dst) {
    struct cache_key key = { 0 };
    int len = serialize_addr(dst, &key);
    struct elem_i *val = mem_get(params.mempool, (char *)&key, len * 8);
    if (!val) { return 0; }
    struct desync_params *dp = val->dp;
    time_t t = time(0);
    if (dp->cache_ttl && t > val->time + dp->cache_ttl) {
        LOG(LOG_S, "time=%jd, now=%jd, ignore\n",
            (intmax_t)val->time, (intmax_t)t);
        mem_delete(params.mempool, (char *)&key, len);
        return 0;
    }
    return val;
}

static struct elem_i *cache_add(
        const union sockaddr_u *dst, char **host, int host_len) {
    struct cache_key key = { 0 };
    int bytes = serialize_addr(dst, &key);
    int cmp_len = bytes * 8;
    time_t t = time(0);
    if (dst->sa.sa_family == AF_INET && params.cache_pre) {
        struct elem_i *val = mem_get(
            params.mempool, (char *)&key, cmp_len - params.cache_pre);
        if (val) {
            cmp_len = eq_bitlen((char *)&key, val->main.data, bytes);
        }
    }
    struct cache_key *data = calloc(1, bytes);
    if (!data) { return 0; }
    memcpy(data, &key, bytes);
    struct elem_i *val = mem_add(params.mempool,
                                 (char *)data, cmp_len, sizeof(struct elem_i));
    if (!val) { uniperror("mem_add"); free(data); return 0; }
    val->time = t;
    if (!val->extra && *host) {
        val->extra_len = host_len;
        val->extra = *host;
        *host = 0;
    }
    return val;
}

static int on_socks_recv(struct poolhd *pool, struct eval *val, int t) {
    struct s5_req r = { 0 };
    ssize_t n = recv(val->fd, (char *)&r, sizeof(r), 0);
    if (n < 2) {
        uniperror("socks recv");
        return (val->after_conn_cb)(pool, val, POLLERR);
    }
    if (r.ver != S_VER5 || r.cmd != S_ER_OK) {
        LOG(LOG_E, "socks answer: %d\n", r.cmd);
        return (val->after_conn_cb)(pool, val, POLLERR);
    }
    if (val->conn_state != FLAG_S5) {
        r.cmd = S_CMD_CONN;
        int len = s5_set_addr((char *)&r, sizeof(r), &val->addr, 0);
        if (send(val->fd, (char *)&r, len, 0) < 0) {
            uniperror("socks send");
            return (val->after_conn_cb)(pool, val, POLLERR);
        }
        val->conn_state = FLAG_S5;
        return 0;
    }
    val->cb = val->after_conn_cb;
    return (val->cb)(pool, val, POLLOUT);
}

static int on_socks_conn(struct poolhd *pool, struct eval *val, int t) {
    static const char data[3] = { S_VER5, 0x01, 0x00 };
    if (send(val->fd, (char *)data, sizeof(data), 0) < 0) {
        uniperror("socks send");
        return (val->after_conn_cb)(pool, val, t);
    }
    if (mod_etype(pool, val, POLLIN)) { uniperror("mod_etype"); return -1; }
    val->cb = &on_socks_recv;
    return 0;
}

int socket_mod(int fd) {
    if (params.custom_ttl) {
        if (setttl(fd, params.def_ttl) < 0) { return -1; }
    }
    if (params.protect_path) {
        return protect(fd, params.protect_path);
    }
    return 0;
}

static int reconnect(struct poolhd *pool, struct eval *val) {
    assert(val->flag == FLAG_CONN);
    struct eval *client = val->pair;
    if (client->sq_buff) {
        if (!client->buff) {
            client->buff = buff_pop(pool, client->sq_buff->size);
        }
        client->buff->lock = client->sq_buff->lock;
        memcpy(client->buff->data, client->sq_buff->data, client->buff->lock);
        client->buff->offset = 0;
    }
    client->round_sent = 0;
    client->part_sent = 0;
    if (connect_hook(pool, client, &val->addr, &on_connect)) { return -1; }
    val->pair = 0;
    del_event(pool, val);
    return 0;
}

static bool check_host(
        struct mphdr *hosts, const char *buffer, ssize_t n) {
    char *host = 0;
    int len;
    if (!(len = parse_tls(buffer, n, &host))) {
        len = parse_http(buffer, n, &host, 0);
    }
    assert(len == 0 || host != 0);
    if (len <= 0) { return 0; }
    struct elem *v = mem_get(hosts, host, len);
    return v && v->len <= len;
}

static bool check_ip(
        struct mphdr *ipset, const union sockaddr_u *dst) {
    int len = sizeof(dst->in.sin_addr);
    const char *data = (const char *)&dst->in.sin_addr;
    if (dst->sa.sa_family == AF_INET6) {
        len = sizeof(dst->in6.sin6_addr);
        data = (const char *)&dst->in6.sin6_addr;
    }
    if (mem_get(ipset, data, len * 8)) { return 1; }
    return 0;
}

static bool check_proto_tcp(int proto, const char *buffer, ssize_t n) {
    if (!(proto & ~IS_IPV4))                              { return 1; }
    else if ((proto & IS_HTTP)  && is_http(buffer, n))    { return 1; }
    else if ((proto & IS_HTTPS) && is_tls_chello(buffer, n)) { return 1; }
    return 0;
}

static bool check_l34(struct desync_params *dp, int st,
        const union sockaddr_u *dst) {
    if ((dp->proto & IS_UDP) && (st != SOCK_DGRAM))  { return 0; }
    if ((dp->proto & IS_TCP) && (st != SOCK_STREAM)) { return 0; }
    if (dp->proto & IS_IPV4) {
        static const char *pat = "\0\0\0\0\0\0\0\0\0\0\xff\xff";
        if (dst->sa.sa_family != AF_INET &&
                memcmp(&dst->in6.sin6_addr, pat, 12)) { return 0; }
    }
    if (dp->pf[0] && (dst->in.sin_port < dp->pf[0] ||
                      dst->in.sin_port > dp->pf[1])) { return 0; }
    if (dp->ipset && !check_ip(dp->ipset, dst)) { return 0; }
    return 1;
}

static bool check_round(const int *nr, int r) {
    return (!nr[1] && r <= 1) || (r >= nr[0] && r <= nr[1]);
}

static void swop_groups(struct desync_params *dpc,
        struct desync_params *dpn) {
    LOG(LOG_S, "swop: %d <-> %d\n", dpc->id, dpn->id);
    struct desync_params dpc_cp = *dpc;
    dpc->next = dpn->next;
    dpc->prev = dpn->prev;
    dpn->prev = dpc_cp.prev;
    dpn->next = dpc_cp.next;
    if (dpn->prev) dpn->prev->next = dpn;
    if (dpc->next) dpc->next->prev = dpc;
    if (dpc_cp.next != dpn) {
        dpn->next->prev = dpn;
        dpc->prev->next = dpc;
    } else {
        dpc->prev = dpn;
        dpn->next = dpc;
    }
    dpc->detect = dpn->detect;
    dpc->auto_level = dpn->auto_level;
    dpn->detect = dpc_cp.detect;
    dpn->auto_level = dpc_cp.auto_level;
    if (params.dp == dpc) params.dp = dpn;
}

int on_trigger(int type, struct poolhd *pool,
        struct eval *val, bool client_alive) {
    struct eval *lav = val->pair;
    bool before_req = !lav->recv_count && !val->recv_count;
    bool can_reconn = ((lav->sq_buff || before_req) && client_alive);
    INIT_ADDR_STR((val->addr));
    struct elem_i *cache = cache_add(&val->addr, &lav->host, lav->host_len);
    if (!cache) { return -1; }
    lav->dp->fail_count++;
    if (lav->dp->is_direct_group) {
        lav->direct_failed = true;
    }
    lav->dp_mask |= lav->dp->bit;
    lav->detect = type;
    uint64_t uncheked = lav->dp_mask;
    struct desync_params *dp = params.dp, *next = 0;
    for (; dp; dp = dp->next) {
        if (!uncheked && !dp->detect) { break; }
        if (!(dp->bit & lav->dp_mask) &&
                (!dp->detect || (dp->detect & type)) &&
                (!(dp->auto_level & AUTO_ONRECONN) || can_reconn)) {
            next = dp;
            break;
        }
        uncheked &= ~dp->bit;
        lav->dp_mask |= dp->bit;
    }
    if (!(lav->dp->bit & cache->dp_mask)) {
        if (next && (next->auto_level & AUTO_SORT) &&
                !lav->dp->is_direct_group && !next->is_direct_group &&
                lav->dp->pri > next->pri &&
                !(lav->dp->bit & uncheked)) {
            swop_groups(lav->dp, next);
        }
        lav->dp->pri++;
    }
    if (!next) {
        LOG(LOG_S, "unreach ip: %s\n", ADDR_STR);
        byedpi_stat_add(STAT_ERROR_CONNS, 1);
        if (params.dead_hosts_enabled && lav->host) {
            bool marked = dead_hosts_record_failure(lav->host, lav->host_len);
            if (marked) {
                LOG(LOG_E, "dead_hosts: skipping %.*s for %lld ms\n",
                    lav->host_len, lav->host, (long long)DEAD_HOST_TTL_MS);
            }
        }
        cache->dp_mask = 0;
        cache->detect  = 0;
        cache->dp      = params.dp;
        return -1;
    }
    LOG(LOG_S, "save: ip=%s, id=%d\n", ADDR_STR, next->id);
    cache->dp_mask |= lav->dp_mask;
    cache->detect   = lav->detect;
    cache->dp       = dp;
    if (!(next->auto_level & AUTO_NORECONN) && can_reconn) {
        byedpi_stat_add(STAT_AUTO_RECONN, 1);
        return reconnect(pool, val);
    }
    return -1;
}

static int on_torst(struct poolhd *pool, struct eval *val) {
    if (on_trigger(DETECT_TORST, pool, val, 1) == 0) { return 0; }
    struct linger l = { .l_onoff = 1 };
    if (setsockopt(val->pair->fd, SOL_SOCKET, SO_LINGER,
            (char *)&l, sizeof(l)) < 0) {
        uniperror("setsockopt SO_LINGER");
    }
    return -1;
}

static int on_fin(struct poolhd *pool, struct eval *val) {
    bool is_client = val->flag != FLAG_CONN;
    if (is_client) { val = val->pair; }
    if (!val || !(val->pair->mark && val->round_count <= 1)) { return -1; }
    if (on_trigger(DETECT_TLS_ERR, pool, val, !is_client) == 0) { return 0; }
    return -1;
}

int on_timeout(struct poolhd *pool, struct eval *val) {
    if (++val->to_count >= params.to_count_lim) {
        return on_torst(pool, val);
    }
    set_timer(pool, val, params.ptimeout);
    return 0;
}

int on_connerr(struct poolhd *pool, struct eval *val) {
    return on_trigger(DETECT_CONNECT, pool, val, 1);
}

static int on_response(struct poolhd *pool, struct eval *val,
        const char *resp, ssize_t sn) {
    struct desync_params *dp = params.dp;
    char *req = val->pair->sq_buff->data;
    ssize_t qn = val->pair->sq_buff->lock;
    val->pair->dp_mask |= val->pair->dp->bit;
    for (; dp; dp = dp->next) {
        if (dp->bit & val->pair->dp_mask) { continue; }
        if ((dp->detect & DETECT_HTTP_LOCAT) &&
                is_http_redirect(req, qn, resp, sn)) { break; }
        else if ((dp->detect & DETECT_TLS_ERR) &&
                ((is_tls_chello(req, qn) && !is_tls_shello(resp, sn)) ||
                 neq_tls_sid(req, qn, resp, sn))) { break; }
    }
    if (dp) { return on_trigger(dp->detect, pool, val, 1); }
    return -1;
}

static int try_set_tls_timer(struct poolhd *pool, struct eval *val,
        const char *buff, ssize_t n) {
    ssize_t pos = 0;
    if (params.to_bytes_lim && val->recv_count > params.to_bytes_lim) {
        remove_timer(pool, val);
        return -1;
    }
    do {
        if (val->tls_rec_pos < 5) {
            val->tls_rec[val->tls_rec_pos] = buff[pos];
            val->tls_rec_pos++;
            pos++;
            continue;
        } else if (val->tls_rec_pos == 5) {
            val->tls_rec_size = ANTOHS(val->tls_rec, 3) + 5;
            uint8_t t = val->tls_rec[0];
            if (t < 0x14 || t > 0x18) {
                LOG(LOG_E, "unknown record type: 0x%x\n", t);
                return -1;
            }
        } else if (val->tls_rec_pos == val->tls_rec_size) {
            val->tls_rec_pos = 0;
            val->tls_rec_size = 0;
            continue;
        }
        ssize_t end = val->tls_rec_size - val->tls_rec_pos;
        if (end <= 0) {
            LOG(LOG_E, "invalid record size: %d\n", val->tls_rec_size);
            return -1;
        }
        if (pos + end > n) end = n - pos;
        val->tls_rec_pos += end;
        pos += end;
    } while (pos < n);
    if (params.ptimeout) {
        remove_timer(pool, val);
        if (val->tls_rec_pos != val->tls_rec_size) {
            set_timer(pool, val, params.ptimeout);
        }
    }
    return 0;
}

static inline void free_first_req(struct poolhd *pool, struct eval *client) {
    buff_push(pool, client->sq_buff);
    client->sq_buff = 0;
}

static void save_hostname(struct eval *client,
        const char *buffer, ssize_t n) {
    if (client->host) { return; }
    char *host = 0;
    int len = parse_tls(buffer, n, &host);
    if (!len) {
        if (!(len = parse_http(buffer, n, &host, 0))) { return; }
    }
    if (!(client->host = malloc(len))) { return; }
    memcpy(client->host, host, len);
    client->host_len = len;
}

static struct desync_params *find_dp(struct eval *client,
        const char *buff, ssize_t n, const union sockaddr_u *dst) {
    if (!buff && client->buff) {
        buff = client->buff->data;
        n = client->buff->lock;
    }
    struct desync_params *dp = client->dp, *init_dp = dp;
    for (;;dp = dp->next) {
        if (!dp) dp = params.dp;
        if (client->dp_mask == params.dp_full_mask) { break; }
        if (!(dp->bit & client->dp_mask) &&
                (dp == init_dp || !dp->detect ||
                 (client->detect & dp->detect)) &&
                (check_l34(dp, SOCK_STREAM, dst)) &&
                (!dp->proto || !buff ||
                 check_proto_tcp(dp->proto, buff, n)) &&
                (!dp->hosts || !buff ||
                 check_host(dp->hosts, buff, n))) {
            return dp;
        }
        client->dp_mask |= dp->bit;
    }
    return 0;
}

static int on_fin(struct poolhd *pool, struct eval *val);
static int handle_err(struct poolhd *pool, struct eval *val, int e);

/*
 * VPN_KBZMAX v4.5: Full Post-Quantum TLS ClientHello reassembly.
 * Modern Chromium (X25519MLKEM768) sends a ~1.8 KB ClientHello that splits
 * across two TCP segments over our MTU=1400 TUN. Reading only the first
 * segment (~1360 B) truncates extensions (missing SNI when permuted after
 * ML-KEM key_share) and corrupts multi-tlsrec framing.
 *
 * We non-blockingly accumulate bytes into val->buff until the complete TLS
 * Handshake record (5 + record_len) arrives, capped by buff->size (16 KB)
 * and guarded by a 100 ms epoll timer so slow/non-TLS flows never stall.
 */
static int finalize_early_recv(struct poolhd *pool, struct eval *val) {
    remove_timer(pool, val);
    ssize_t total = val->buff ? val->buff->lock : 0;
    if (total <= 0) {
        return -1;
    }
    val->recv_count += total;
    if (val->round_sent == 0) {
        val->round_count++;
        if (val->pair) {
            val->pair->round_sent = 0;
            val->pair->part_sent  = 0;
        }
    }
    if (params.auto_reconnect && !val->sq_buff) {
        val->sq_buff = buff_pop(pool, val->buff->size);
        if (!val->sq_buff) {
            return -1;
        }
        if ((size_t)total < val->sq_buff->size) {
            memcpy(val->sq_buff->data, val->buff->data, (size_t)total);
            val->sq_buff->lock = total;
        } else {
            free_first_req(pool, val);
        }
    }
    return connect_hook(pool, val, &val->addr, &on_connect);
}

static int recv_and_connect(struct poolhd *pool, struct eval *val, int t) {
    if (t == POLLTIMEOUT) {
        return finalize_early_recv(pool, val);
    }
    if (!val->buff) {
        val->buff = buff_pop(pool, params.bfsize);
        if (!val->buff) { return -1; }
        val->buff->lock   = 0;
        val->buff->offset = 0;
    }

    while ((size_t)val->buff->lock < val->buff->size) {
        ssize_t avail = (ssize_t)val->buff->size - val->buff->lock;
        ssize_t r = recv(val->fd, val->buff->data + val->buff->lock, (size_t)avail, 0);
        if (r == 0) {
            if (val->buff->lock > 0) {
                return finalize_early_recv(pool, val);
            }
            return on_fin(pool, val);
        }
        if (r < 0) {
            int err = get_e();
            if (err == EAGAIN || err == EWOULDBLOCK) {
                break;
            }
            uniperror("recv early");
            return handle_err(pool, val, err);
        }
        val->buff->lock += r;

        /* Inspect TLS record header as soon as we have at least 5 bytes. */
        if (val->buff->lock >= 5) {
            const uint8_t *d = (const uint8_t *)val->buff->data;
            bool is_tls_hs = (d[0] == 0x16 && d[1] == 0x03 && d[2] <= 0x04);
            if (!is_tls_hs) {
                /* Plain HTTP or other protocol — proceed immediately. */
                break;
            }
            size_t rec_len = 5u + (((size_t)d[3] << 8) | (size_t)d[4]);
            if (rec_len > val->buff->size || (size_t)val->buff->lock >= rec_len) {
                /* Complete TLS ClientHello received (or exceeds buffer cap). */
                break;
            }
        }
    }

    if (val->buff->lock <= 0) {
        return 0;
    }

    /* If we have a partial TLS ClientHello, wait up to 100 ms for the remaining
     * TCP segment(s) in epoll without blocking other connections. */
    if (val->buff->lock >= 5) {
        const uint8_t *d = (const uint8_t *)val->buff->data;
        if (d[0] == 0x16 && d[1] == 0x03 && d[2] <= 0x04) {
            size_t rec_len = 5u + (((size_t)d[3] << 8) | (size_t)d[4]);
            if (rec_len <= val->buff->size && (size_t)val->buff->lock < rec_len) {
                set_timer(pool, val, 100);
                return 0;
            }
        }
    }
    return finalize_early_recv(pool, val);
}

int connect_hook(struct poolhd *pool, struct eval *val,
        const union sockaddr_u *dst, evcb_t next) {
    if (!val->dp) {
        struct elem_i *e = cache_get(dst);
        if (e) {
            val->dp_mask = e->dp_mask;
            val->detect  = e->detect;
            val->dp      = e->dp;
        }
    }
    struct desync_params *dp = find_dp(val, 0, 0, dst);
    if (!dp) { LOG(LOG_E, "drop connection\n"); return -1; }
    val->dp = dp;

    /* VPN_KBZMAX v4.0: For client-speaks-first ports (HTTPS 443/8443, HTTP 80),
     * delay upstream connect until we read ClientHello/HTTP request so we can
     * inspect SNI for DeadHosts, selective bypass, and same-port decoy. */
    uint16_t dport = ntohs(dst->in.sin_port);
    bool client_speaks_first = (dport == 443 || dport == 80 || dport == 8443);
    bool need_early_sni = (dp->hosts || dp->proto ||
                           params.selective_bypass ||
                           params.decoy_enabled ||
                           params.dead_hosts_enabled);
    if (client_speaks_first && need_early_sni &&
            !val->buff && params.delay_conn && !val->s5_replied) {
        if (resp_error(val->fd, 0, val->flag) < 0) {
            uniperror("send");
            return -1;
        }
        val->s5_replied = true;
        val->cb   = &recv_and_connect;
        val->addr = *dst;
        return 0;
    }

    if (val->buff && val->buff->lock > 0) {
        save_hostname(val, val->buff->data, val->buff->lock);
    }

    /* Stage 4: DeadHosts circuit breaker for unresponsive *.googlevideo.com */
    if (params.dead_hosts_enabled && val->host &&
            dead_hosts_is_dead(val->host, val->host_len)) {
        byedpi_stat_add(STAT_DEAD_SKIPPED, 1);
        LOG(LOG_S, "dead_hosts: refused %.*s\n", val->host_len, val->host);
        return -1;
    }

    /* Stage 5: Selective bypass — if Group 0 is direct pass-through, skip it
     * immediately for known/auto-learned blocked domains and limited hosting IPs. */
    bool is_blocked_host = (val->host && auto_bl_contains(val->host, val->host_len));
    bool is_limited_ip   = decoy_is_limited_ip(dst);
    if (params.selective_bypass && dp->is_direct_group &&
            (is_blocked_host || is_limited_ip) && dp->next) {
        val->dp_mask |= dp->bit;
        dp = dp->next;
        val->dp = dp;
    }

    /* Stage 3: Non-blocking same-source-port TCP decoy against ~16 KB TSPU freeze */
    if (!val->decoy_tried && next == &on_connect &&
            decoy_should_use(dst, val->host, val->host_len, is_blocked_host)) {
        if (decoy_start(pool, val, dst) == 0) {
            return 0;
        }
        /* Fall through to normal direct connect if decoy socket failed to start. */
    }

    if (dp->out_type) {
        int e = create_conn(pool, val, &dp->out_addr,
            dp->out_type == MODE_SOCKS5 ? &on_socks_conn : next);
        if (!e) {
            val->pair->after_conn_cb = next;
            val->pair->addr = *dst;
        }
        return e;
    }
    return create_conn(pool, val, dst, next);
}

static int setup_conn(struct eval *client,
        const char *buffer, ssize_t n) {
    struct desync_params *dp = find_dp(client, buffer, n,
                                       &client->pair->addr);
    if (!dp) { LOG(LOG_E, "drop connection\n"); return -1; }
    save_hostname(client, buffer, n);
    client->mark = is_tls_chello(buffer, n);
    client->dp = dp;
    if (dp->is_direct_group) {
        byedpi_stat_add(STAT_DIRECT_CONNS, 1);
    } else {
        byedpi_stat_add(STAT_DESYNC_CONNS, 1);
    }
    if (params.timeout && set_timeout(client->pair->fd, params.timeout)) {
        return -1;
    }
    if (pre_desync(client->pair->fd, client->dp)) { return -1; }
    return 0;
}

static int cancel_setup(struct eval *remote) {
    if (post_desync(remote->fd, remote->pair->dp)) { return -1; }
    return 0;
}

static int handle_err(struct poolhd *pool, struct eval *val, int e) {
    if (val->flag == FLAG_CONN && val->pair) {
        LOG(LOG_E, "conn err=%d host=%.*s recv=%zdB\n",
            e,
            val->pair->host ? val->pair->host_len : 1,
            val->pair->host ? val->pair->host : "-",
            val->recv_count);
    }
    switch (e) {
    case ECONNRESET:
    case ECONNREFUSED:
    case ETIMEDOUT:
    case EHOSTUNREACH:
        if (val->flag == FLAG_CONN) return on_torst(pool, val);
        else                        return on_fin(pool, val);
    }
    return -1;
}

ssize_t tcp_send_hook(struct poolhd *pool, struct eval *remote,
        struct buffer *buff, ssize_t *n, bool *wait) {
    ssize_t sn = -1;
    int skip = remote->flag != FLAG_CONN;
    size_t off = buff->offset;
    if (!skip) {
        struct eval *client = remote->pair;
        if (client->recv_count == *n &&
                setup_conn(client, buff->data, *n) < 0) {
            return -1;
        }
        int r = client->round_count;
        if (client->dp->is_direct_group || !check_round(client->dp->rounds, r)) {
            skip = 1;
        } else {
            LOG(LOG_S, "desync TCP: group=%d, round=%d, fd=%d\n",
                client->dp->id, r, remote->fd);
            sn = desync(pool, remote, buff, n, wait);
        }
    }
    if (skip) {
        sn = send(remote->fd, buff->data + off, *n - off, 0);
        if (sn < 0 && get_e() == EAGAIN) { return 0; }
    }
    if (sn < 0) {
        uniperror("send");
        return handle_err(pool, remote, get_e());
    }
    if (remote->flag == FLAG_CONN && sn > 0) {
        byedpi_stat_add(STAT_BYTES_OUT, (uint64_t)sn);
    }
    remote->pair->round_sent += sn;
    return sn;
}

ssize_t tcp_recv_hook(struct poolhd *pool, struct eval *val,
        struct buffer *buff) {
    ssize_t n = recv(val->fd, buff->data, buff->size, 0);
    if (n < 1) {
        if (!n) { return on_fin(pool, val); }
        if (get_e() == EAGAIN) { return 0; }
        uniperror("recv");
        return handle_err(pool, val, get_e());
    }
    val->recv_count += n;
    if (val->flag == FLAG_CONN) {
        byedpi_stat_add(STAT_BYTES_IN, (uint64_t)n);
    }
    if (val->round_sent == 0) {
        val->round_count++;
        if (val->pair) {
            val->pair->round_sent = 0;
            val->pair->part_sent  = 0;
        }
    }
    if (val->flag == FLAG_CONN && !val->round_sent) {
        int *nr = val->pair->dp->rounds;
        if (check_round(nr, val->round_count) &&
                !check_round(nr, val->round_count + 1) &&
                cancel_setup(val)) {
            return -1;
        }
    }
    if (val->flag == FLAG_CONN) {
        if (val->pair->mark &&
                try_set_tls_timer(pool, val, buff->data, n)) {
            val->pair->mark = 0;
        }
        if (val->to_count >= 0 && params.timeout &&
                (params.to_bytes_lim &&
                 val->recv_count > params.to_bytes_lim)) {
            set_timeout(val->fd, 0);
            val->to_count = -1;
        }
        if (val->pair->sq_buff) {
            if (on_response(pool, val, buff->data, n) == 0) { return 0; }
            free_first_req(pool, val->pair);
        }
        /* First accepted server response on this connection:
         * 1. Record network liveness & clear any DeadHosts failure streak.
         * 2. If direct Group 0 failed and desync succeeded, persist the domain
         *    into auto_blacklist so future visits bypass direct trial immediately. */
        if (!val->pair->response_seen) {
            val->pair->response_seen = true;
            if (params.dead_hosts_enabled) {
                dead_hosts_record_success(val->pair->host, val->pair->host_len);
            }
            if (params.selective_bypass && val->pair->direct_failed &&
                    val->pair->dp && !val->pair->dp->is_direct_group &&
                    val->pair->host) {
                auto_bl_add(val->pair->host, val->pair->host_len);
            }
        }
    } else if (params.auto_reconnect &&
               (val->sq_buff || val->recv_count == n)) {
        if (!val->sq_buff) {
            if (!(val->sq_buff = buff_pop(pool, buff->size))) { return -1; }
        }
        val->sq_buff->lock += n;
        if ((size_t)val->sq_buff->lock >= val->sq_buff->size) {
            free_first_req(pool, val);
        } else {
            memcpy(val->sq_buff->data + val->sq_buff->lock - n,
                   buff->data, n);
        }
    }
    return n;
}

ssize_t udp_hook(struct eval *val, char *buffer, ssize_t n,
        const union sockaddr_u *dst) {
    struct eval *pair = val->pair->pair;
    int r = pair->round_count;
    struct desync_params *dp = pair->dp;
    if (!dp) {
        for (dp = params.dp; ; dp = dp->next) {
            if (!dp) { return -1; }
            if (!dp->detect && check_l34(dp, SOCK_DGRAM, dst)) { break; }
        }
        pair->dp = dp;
    }
    if (!check_round(dp->rounds, r)) {
        return send(val->fd, buffer, n, 0);
    }
    LOG(LOG_S, "desync UDP: group=%d, round=%d, fd=%d\n",
        dp->id, r, val->fd);
    return desync_udp(val->fd, buffer, n, &dst->sa, dp);
}

#ifdef __linux__
/*
 * v3.7.16 CIS-MAX: КРИТИЧЕСКИЙ фикс — найдена причина "VPN включается, но
 * реальный интернет не идёт" после добавления protect-моста в v3.7.15.
 *
 * ciadpi_thread — ОДНОПОТОЧНЫЙ event loop (start_event_loop() в proxy.c,
 * classic epoll/poll цикл). remote_sock() (вызывается на КАЖДОЕ новое
 * исходящее TCP/UDP-соединение к реальному серверу) синхронно вызывает
 * socket_mod() -> protect(), которая раньше использовала БЛОКИРУЮЩИЙ
 * connect()+sendmsg()+recv() с таймаутом ПО 1 СЕКУНДЕ НА КАЖДУЮ ФАЗУ.
 * Пока этот единственный поток блокируется внутри protect(), ВЕСЬ event
 * loop полностью останавливается — не обрабатываются НИ новые, НИ уже
 * установленные соединения. Реальный лог с устройства показал сотни
 * "accepted" записей за несколько секунд (десятки фоновых приложений
 * телефона подключаются одновременно при первом включении VPN) — при
 * такой нагрузке кумулятивная задержка от последовательных protect()-
 * вызовов легко достигает нескольких секунд, за которые ни один байт
 * реального трафика не проходит: браузер/приложения таймаутятся,
 * переподключаются, и цикл повторяется (видно по тому, что номера fd в
 * логе не растут монотонно, а постоянно "прыгают" туда-сюда — признак
 * массовых close()/reconnect(), а не стабильных долгоживущих соединений).
 *
 * AF_UNIX handshake на ЛОКАЛЬНОЙ машине (сам процесс общается со своим же
 * процессом через loopback Unix-сокет) должен занимать доли миллисекунды
 * при нормальной работе — секундные таймауты были рассчитаны на "никогда
 * не должно сработать" случай, а не на типичную задержку. Уменьшены до
 * 150мс на каждую фазу (connect/send/recv) — это на порядки больше
 * реально ожидаемого времени (десятки-сотни микросекунд для Binder-вызова
 * VpnService.protect() + локальный Unix-сокет), но уже не создаёт
 * заметную кумулятивную задержку event loop даже при сотнях параллельных
 * соединений.
 */
#define PROTECT_TIMEOUT_MS 150
static int protect(int conn_fd, const char *path) {
    struct sockaddr_un sa;
    sa.sun_family = AF_UNIX;
    strcpy(sa.sun_path, path);
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) { uniperror("socket"); return -1; }
    struct timeval tv = {
        .tv_sec  = PROTECT_TIMEOUT_MS / 1000,
        .tv_usec = (PROTECT_TIMEOUT_MS % 1000) * 1000
    };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int err = connect(fd, (struct sockaddr *)&sa, sizeof(sa));
    if (err) { uniperror("connect"); close(fd); return -1; }
    char buf[CMSG_SPACE(sizeof(fd))] = { 0 };
    struct iovec io = { .iov_base = "1", .iov_len = 1 };
    struct msghdr msg = { .msg_iov = &io };
    msg.msg_iovlen = 1;
    msg.msg_control = buf;
    msg.msg_controllen = sizeof(buf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type  = SCM_RIGHTS;
    cmsg->cmsg_len   = CMSG_LEN(sizeof(conn_fd));
    *((int *)CMSG_DATA(cmsg)) = conn_fd;
    msg.msg_controllen = CMSG_SPACE(sizeof(conn_fd));
    if (sendmsg(fd, &msg, 0) < 0) { uniperror("sendmsg"); close(fd); return -1; }
    if (recv(fd, buf, 1, 0) < 1) { uniperror("recv"); close(fd); return -1; }
    close(fd);
    return 0;
}
#endif


void dump_all_cache(void) {
    if (params.mempool) {
        mem_destroy(params.mempool);
        params.mempool = 0;
    }
}
