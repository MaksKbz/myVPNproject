#define ANDROID_APP 1
#include <jni.h>
#include <android/log.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <time.h>

#include "byedpi/proxy.h"
#include "byedpi/params.h"
#include "byedpi/packets.h"
#include "byedpi/byedpi_stats.h"
#include "byedpi/dead_hosts.h"
#include "byedpi/decoy_conn.h"
#include "byedpi/auto_blacklist.h"
#include "crash_handler.h"

#define LOG_TAG "ciadpi_jni"
#define LOGI(...)  __android_log_print(ANDROID_LOG_INFO,  LOG_TAG, __VA_ARGS__)
#define LOGE(...)  __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

struct params  params;
struct packet  fake_tls;
struct packet  fake_http;
struct packet  fake_udp;

static volatile int  g_running = 0;
static pthread_t     g_thread;

/* Keep original calloc base pointer because AUTO_SORT (swop_groups) can
 * change params.dp to point to another element of the array. */
static struct desync_params *g_dp_alloc = NULL;
static int                   g_dp_alloc_n = 0;

typedef struct {
    int  socks_port;
    int  split_pos;
    int  split_flag;
    int  disorder;
    int  oob_enabled;
    int  oob_pos;
    int  oob_flag;
    int  fake_enabled;
    int  fake_ttl;
    int  drop_sack;
    int  tlsrec_pos;
    int  tlsrec_flag;
    int  udp_fake_count;
    int  mod_http;
    char protect_path[256];
    char auto_blacklist_path[512];
    int  ipv6_enabled;
    int  decoy_enabled;
    int  dead_hosts_enabled;
    int  selective_bypass;
} JniConfig;

static JniConfig g_cfg;

/* Pool of popular domains for per-connection decoy TLS ClientHello SNI rotation
 * (combined with FM_RAND for fresh client_random / session_id / key_share). */
static const char *g_fake_sni_pool[] = {
    "www.google.com",
    "www.microsoft.com",
    "www.apple.com",
    "www.cloudflare.com",
    "www.wikipedia.org",
    "www.amazon.com",
    "www.youtube.com",
};
#define FAKE_SNI_POOL_SIZE (int)(sizeof(g_fake_sni_pool) / sizeof(g_fake_sni_pool[0]))

static int detect_default_ttl(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return 64;
    int ttl = 0;
    socklen_t len = sizeof(ttl);
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &len) < 0 || ttl <= 0) {
        ttl = 64;
    }
    close(fd);
    return ttl;
}

static void seed_rand_once(void) {
    static int seeded = 0;
    if (!seeded) {
        srand((unsigned int)(time(NULL) ^ getpid()));
        seeded = 1;
    }
}

static void attach_fake_pool(struct desync_params *dp, int ttl) {
    dp->ttl            = ttl > 0 ? ttl : 6;
    dp->fake_sni_list  = g_fake_sni_pool;
    dp->fake_sni_count = FAKE_SNI_POOL_SIZE;
    dp->fake_mod       = FM_RAND;
}

static void set_single_part(struct desync_params *dp, int mode, int pos, int flag) {
    dp->parts = (struct part *)calloc(1, sizeof(struct part));
    if (!dp->parts) return;
    dp->parts[0].pos  = pos;
    dp->parts[0].m    = mode;
    dp->parts[0].flag = flag;
    dp->parts[0].r    = 1;
    dp->parts[0].s    = 0;
    dp->parts_n       = 1;
}

static void set_fake_plus_part(struct desync_params *dp, int mode, int pos, int flag, int ttl) {
    dp->parts = (struct part *)calloc(2, sizeof(struct part));
    if (!dp->parts) return;
    dp->parts[0].pos  = pos;
    dp->parts[0].m    = DESYNC_FAKE;
    dp->parts[0].flag = flag;
    dp->parts[0].r    = 1;
    dp->parts[0].s    = 0;
    dp->parts[1].pos  = pos;
    dp->parts[1].m    = mode;
    dp->parts[1].flag = flag;
    dp->parts[1].r    = 1;
    dp->parts[1].s    = 0;
    dp->parts_n       = 2;
    attach_fake_pool(dp, ttl);
}

static void set_tlsrec(struct desync_params *dp, int pos, int flag, int r, int step) {
    dp->tlsrec = (struct part *)calloc(1, sizeof(struct part));
    if (!dp->tlsrec) return;
    dp->tlsrec[0].pos  = pos;
    dp->tlsrec[0].flag = flag;
    dp->tlsrec[0].m    = DESYNC_SPLIT;
    dp->tlsrec[0].r    = r > 0 ? r : 1;
    dp->tlsrec[0].s    = step;
    dp->tlsrec_n       = 1;
}

static void init_params(const JniConfig *cfg) {
    seed_rand_once();
    byedpi_stat_reset();
    dead_hosts_reset();
    decoy_init();
    auto_bl_init(cfg->auto_blacklist_path[0] ? cfg->auto_blacklist_path : NULL);

    memset(&params,    0, sizeof(params));
    memset(&fake_tls,  0, sizeof(fake_tls));
    memset(&fake_http, 0, sizeof(fake_http));
    memset(&fake_udp,  0, sizeof(fake_udp));

    params.mode               = MODE_SOCKS5;
    params.resolve            = true;
    params.ipv6               = cfg->ipv6_enabled != 0;
    params.udp                = true;
    params.max_open           = 512;
    params.bfsize             = 16384;
    params.debug              = 0;

    /* v4.0 CIS-MAX: Per-connection auto-reconnect + timeout detection.
     * Instead of restarting the entire VPN stack and dropping all user tabs,
     * byedpi switches strategies for a single failing TCP connection on
     * RST, timeout, TLS Alert (e.g. carrier incompatible with OOB), or
     * HTTP block redirect, and caches the winning group per IP in mempool. */
    params.auto_reconnect     = true;
    params.delay_conn         = true;
    params.timeout            = 2500;
    params.ptimeout           = 2000;
    params.to_count_lim       = 1;
    params.to_bytes_lim       = 32768; /* Catch 16 KB TSPU freezes early */
    params.await_int          = 10;    /* 10 ms non-busy wait when socket has unsent bytes */

    params.decoy_enabled      = cfg->decoy_enabled != 0;
    params.dead_hosts_enabled = cfg->dead_hosts_enabled != 0;
    params.selective_bypass   = cfg->selective_bypass != 0;

    params.def_ttl            = detect_default_ttl();
    params.custom_ttl         = false;
    LOGI("ciadpi v4.0 def_ttl=%d decoy=%d dead_hosts=%d selective=%d auto_bl=%zu",
         params.def_ttl, params.decoy_enabled, params.dead_hosts_enabled,
         params.selective_bypass, auto_bl_count());

    /* Dual-stack baddr: AF_INET6 + in6addr_any (IPV6_V6ONLY=0 in proxy.c). */
    params.baddr.in6.sin6_family = AF_INET6;
    params.baddr.in6.sin6_addr   = in6addr_any;
    params.baddr.in6.sin6_port   = 0;

    if (cfg->protect_path[0]) {
        params.protect_path = strdup(cfg->protect_path);
        if (!params.protect_path) {
            LOGE("OOM: protect_path strdup");
        } else {
            LOGI("ciadpi protect_path=%s", params.protect_path);
            crash_log_checkpoint("ciadpi: protect_path configured");
        }
    } else {
        LOGE("ciadpi: protect_path NOT set — outbound sockets unprotected!");
        crash_log_checkpoint("ciadpi: WARNING protect_path not set");
    }

    if (!params.mempool) {
        params.mempool = mem_pool(MF_EXTRA, CMP_BITS);
        if (!params.mempool) {
            LOGE("OOM: mem_pool (mempool)");
        }
    }

    /* Always initialize fake templates so fallback groups can use DESYNC_FAKE
     * even if the initial preset did not explicitly enable fakeEnabled. */
    if (fake_tls_init(&fake_tls, 1024) < 0)
        LOGE("fake_tls_init failed");
    if (fake_http_init(&fake_http) < 0)
        LOGE("fake_http_init failed");
    if (fake_udp_init(&fake_udp, 64) < 0)
        LOGE("fake_udp_init failed");

    /* Build multi-group fallback chain:
     *   [Optional Group 0]: Selective direct fast-path for unblocked domains
     *   Group A: Preset primary strategy (e.g. disorder+tlsrec or oob+fake)
     *   Group B: 2-byte SNI multi-TLS-record split + TLS 1.3 minor (0x0304) + disorder
     *   Group C: OOB at SNI+1 + tlsrec + drop_sack (no TTL=1 disorder)
     *   Group D: Fake TTL=6 (rotated SNI + FM_RAND) + disorder@1+s + tlsrec + drop_sack
     *   Group E: Aggressive Fake TTL=3 + disoob@1+s + tlsrec + mod_http(h,d,r) + drop_sack
     */
    const int num_groups = params.selective_bypass ? 6 : 5;
    g_dp_alloc = (struct desync_params *)calloc((size_t)num_groups, sizeof(struct desync_params));
    if (!g_dp_alloc) {
        LOGE("OOM: desync_params[%d]", num_groups);
        return;
    }
    g_dp_alloc_n = num_groups;

    const short all_detect = DETECT_TORST | DETECT_TLS_ERR | DETECT_HTTP_LOCAT | DETECT_CONNECT;
    int idx = 0;

    /* Optional Group 0: Direct pass-through (skipped automatically for blocked
     * domains & limited hosting CIDRs in extend.c connect_hook). */
    if (params.selective_bypass) {
        struct desync_params *d0 = &g_dp_alloc[idx++];
        d0->is_direct_group = true;
        d0->detect          = 0;
        d0->cache_ttl       = 1800;
        d0->oob_char[0]     = 'a';
    }

    /* Group A: Configured preset primary strategy. */
    {
        struct desync_params *dp = &g_dp_alloc[idx++];
        dp->oob_char[0]    = 'a';
        dp->cache_ttl      = 1800;
        dp->drop_sack      = cfg->drop_sack != 0;
        dp->udp_fake_count = cfg->udp_fake_count > 0 ? cfg->udp_fake_count : 1;
        dp->mod_http       = cfg->mod_http;
        dp->detect         = (idx > 1) ? all_detect : 0;
        dp->auto_level     = AUTO_SORT;

        int mode = DESYNC_SPLIT;
        int pos  = cfg->split_pos > 0 ? cfg->split_pos : 1;
        int flag = cfg->split_flag;

        if (cfg->oob_enabled) {
            mode = cfg->disorder ? DESYNC_DISOOB : DESYNC_OOB;
            if (cfg->oob_pos > 0) pos = cfg->oob_pos;
            flag = cfg->oob_flag ? cfg->oob_flag : flag;
        } else if (cfg->disorder) {
            mode = DESYNC_DISORDER;
        } else if (cfg->fake_enabled) {
            mode = DESYNC_FAKE;
        }

        if (cfg->fake_enabled && mode != DESYNC_FAKE) {
            set_fake_plus_part(dp, mode, pos, flag, cfg->fake_ttl);
        } else {
            set_single_part(dp, mode, pos, flag);
            if (cfg->fake_enabled) {
                attach_fake_pool(dp, cfg->fake_ttl);
            }
        }
        if (cfg->tlsrec_pos > 0) {
            set_tlsrec(dp, cfg->tlsrec_pos, cfg->tlsrec_flag, 1, 0);
        }
    }

    /* Group B: Multi-record 2-byte SNI split + TLS version 0x0304 + disorder.
     * Effective against DPI boxes that parse single-split ClientHello records
     * or reject MSG_OOB urgent bytes. */
    {
        struct desync_params *dp = &g_dp_alloc[idx++];
        dp->oob_char[0]    = 'a';
        dp->cache_ttl      = 1800;
        dp->drop_sack      = true;
        dp->tlsminor       = 4; /* 0x16 0x03 0x04 */
        dp->tlsminor_set   = true;
        dp->detect         = all_detect;
        dp->auto_level     = AUTO_SORT;
        set_tlsrec(dp, 1, OFFSET_SNI, 6, 2);
        set_single_part(dp, DESYNC_DISORDER, 1, OFFSET_SNI);
    }

    /* Group C: OOB at SNI+1 + TLS record split (no TTL=1 disorder). */
    {
        struct desync_params *dp = &g_dp_alloc[idx++];
        dp->oob_char[0]    = 'a';
        dp->cache_ttl      = 1800;
        dp->drop_sack      = true;
        dp->detect         = all_detect;
        dp->auto_level     = AUTO_SORT;
        set_tlsrec(dp, 1, OFFSET_SNI, 1, 0);
        set_single_part(dp, DESYNC_OOB, 1, OFFSET_SNI);
    }

    /* Group D: Fake TTL=6 (rotated SNI + FM_RAND) + disorder@1+s + multi-tlsrec. */
    {
        struct desync_params *dp = &g_dp_alloc[idx++];
        dp->oob_char[0]    = 'a';
        dp->cache_ttl      = 1800;
        dp->drop_sack      = true;
        dp->detect         = all_detect;
        dp->auto_level     = AUTO_SORT;
        set_tlsrec(dp, 1, OFFSET_SNI, 4, 2);
        set_fake_plus_part(dp, DESYNC_DISORDER, 1, OFFSET_SNI, 6);
    }

    /* Group E: Maximum fallback — Fake TTL=3 + disoob@1+s + tlsrec + mod_http. */
    {
        struct desync_params *dp = &g_dp_alloc[idx++];
        dp->oob_char[0]    = 'a';
        dp->cache_ttl      = 1800;
        dp->drop_sack      = true;
        dp->mod_http       = MH_HMIX | MH_DMIX | MH_SPACE;
        dp->detect         = all_detect;
        dp->auto_level     = AUTO_SORT;
        set_tlsrec(dp, 1, OFFSET_SNI, 1, 0);
        set_fake_plus_part(dp, DESYNC_DISOOB, 1, OFFSET_SNI, 3);
    }

    /* Wire doubly-linked list, IDs, and bitmasks. */
    params.dp           = &g_dp_alloc[0];
    params.dp_n         = idx;
    params.dp_full_mask = 0;
    for (int i = 0; i < idx; i++) {
        g_dp_alloc[i].id   = i;
        g_dp_alloc[i].bit  = (1ULL << i);
        g_dp_alloc[i].prev = (i > 0) ? &g_dp_alloc[i - 1] : NULL;
        g_dp_alloc[i].next = (i + 1 < idx) ? &g_dp_alloc[i + 1] : NULL;
        params.dp_full_mask |= g_dp_alloc[i].bit;
    }

    LOGI("ciadpi initialized %d desync groups (mask=0x%llx, auto_reconnect=1)",
         params.dp_n, (unsigned long long)params.dp_full_mask);
}

static void cleanup_params(void) {
    if (g_dp_alloc) {
        for (int i = 0; i < g_dp_alloc_n; i++) {
            free(g_dp_alloc[i].parts);
            free(g_dp_alloc[i].tlsrec);
        }
        free(g_dp_alloc);
        g_dp_alloc   = NULL;
        g_dp_alloc_n = 0;
    }
    params.dp   = NULL;
    params.dp_n = 0;

    if (params.mempool) {
        mem_destroy(params.mempool);
        params.mempool = NULL;
    }
    if (params.protect_path) {
        free((void *)params.protect_path);
        params.protect_path = NULL;
    }
    auto_bl_destroy();
    free(fake_tls.data);  fake_tls.data  = NULL;
    free(fake_http.data); fake_http.data = NULL;
    free(fake_udp.data);  fake_udp.data  = NULL;
}

static void *ciadpi_thread(void *arg) {
    crash_handler_install_altstack_current_thread();

    JniConfig *cfg = (JniConfig *)arg;
    LOGI("ciadpi v4.0 starting on SOCKS5 127.0.0.1:%d split=%d disorder=%d fake=%d oob=%d",
         cfg->socks_port, cfg->split_pos, cfg->disorder, cfg->fake_enabled,
         cfg->oob_enabled);
    crash_log_checkpoint("ciadpi_thread: entered");

    init_params(cfg);
    crash_log_checkpoint("ciadpi_thread: init_params done");

    union sockaddr_u srv;
    memset(&srv, 0, sizeof(srv));
    srv.in.sin_family      = AF_INET;
    srv.in.sin_port        = htons((uint16_t)cfg->socks_port);
    srv.in.sin_addr.s_addr = inet_addr("127.0.0.1");

    crash_log_checkpoint("ciadpi_thread: calling run()");
    int rc = run(&srv);
    LOGI("ciadpi run() returned %d", rc);
    crash_log_checkpoint("ciadpi_thread: run() returned");

    cleanup_params();
    g_running = 0;
    return NULL;
}

static int parse_pos_string(JNIEnv *env, jstring jstr, int default_pos, int *out_flag) {
    *out_flag = 0;
    if (!jstr) return default_pos;
    const char *s = (*env)->GetStringUTFChars(env, jstr, NULL);
    if (!s) return default_pos;
    int pos = default_pos;
    int flag = 0;
    if (s[0] >= '0' && s[0] <= '9') {
        pos = atoi(s);
        if (pos <= 0) pos = default_pos;
    } else if (s[0] == 'e' || s[0] == 'E') {
        flag |= OFFSET_END;
        pos = 0;
    } else if (s[0] == 'm' || s[0] == 'M') {
        flag |= OFFSET_MID;
        pos = 0;
    } else if (s[0] == 'r' || s[0] == 'R') {
        flag |= OFFSET_RAND;
        pos = 0;
    }
    if (strchr(s, 's') || strchr(s, 'S')) flag |= OFFSET_SNI;
    if (strchr(s, 'h') || strchr(s, 'H')) flag |= OFFSET_HOST;
    if (strchr(s, 'm') || strchr(s, 'M')) {
        if (s[0] >= '0' && s[0] <= '9') flag |= OFFSET_MID;
    }
    if (strchr(s, 'e') || strchr(s, 'E')) {
        if (s[0] >= '0' && s[0] <= '9') flag |= OFFSET_END;
    }
    if (strchr(s, 'r') || strchr(s, 'R')) {
        if (s[0] >= '0' && s[0] <= '9') flag |= OFFSET_RAND;
    }
    *out_flag = flag;
    (*env)->ReleaseStringUTFChars(env, jstr, s);
    return pos;
}

static int parse_mod_http(JNIEnv *env, jstring jstr) {
    if (!jstr) return 0;
    const char *s = (*env)->GetStringUTFChars(env, jstr, NULL);
    if (!s) return 0;
    int flags = 0;
    for (const char *p = s; *p; p++) {
        if (*p == 'h' || *p == 'H') flags |= MH_HMIX;
        if (*p == 'd' || *p == 'D') flags |= MH_DMIX;
        if (*p == 'r' || *p == 'R') flags |= MH_SPACE;
    }
    (*env)->ReleaseStringUTFChars(env, jstr, s);
    return flags;
}

JNIEXPORT jint JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_ciadpiStart(
        JNIEnv  *env,
        jobject  thiz,
        jint     socksPort,
        jint     splitPos,
        jint     disorder,
        jboolean fakeEnabled,
        jint     fakeTtl,
        jboolean dropSack,
        jstring  autoMode,
        jstring  splitPosStr,
        jstring  oobPosStr,
        jstring  tlsRecStr,
        jstring  modHttpStr,
        jint     udpFakeCount,
        jstring  protectPath,
        jboolean ipv6Enabled,
        jboolean decoyEnabled,
        jboolean deadHostsEnabled,
        jboolean selectiveBypass,
        jstring  autoBlacklistPath)
{
    (void)thiz; (void)autoMode;
    if (g_running) { LOGI("ciadpi already running"); return 0; }

    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.socks_port         = (int)socksPort;
    g_cfg.disorder           = (int)disorder;
    g_cfg.fake_enabled       = (int)fakeEnabled;
    g_cfg.fake_ttl           = (int)fakeTtl;
    g_cfg.drop_sack          = (int)dropSack;
    g_cfg.udp_fake_count     = (int)udpFakeCount;
    g_cfg.ipv6_enabled       = (int)ipv6Enabled;
    g_cfg.decoy_enabled      = (int)decoyEnabled;
    g_cfg.dead_hosts_enabled = (int)deadHostsEnabled;
    g_cfg.selective_bypass   = (int)selectiveBypass;

    if (protectPath != NULL) {
        const char *pp = (*env)->GetStringUTFChars(env, protectPath, NULL);
        if (pp) {
            strncpy(g_cfg.protect_path, pp, sizeof(g_cfg.protect_path) - 1);
            g_cfg.protect_path[sizeof(g_cfg.protect_path) - 1] = '\0';
            (*env)->ReleaseStringUTFChars(env, protectPath, pp);
        }
    }

    if (autoBlacklistPath != NULL) {
        const char *blp = (*env)->GetStringUTFChars(env, autoBlacklistPath, NULL);
        if (blp) {
            strncpy(g_cfg.auto_blacklist_path, blp, sizeof(g_cfg.auto_blacklist_path) - 1);
            g_cfg.auto_blacklist_path[sizeof(g_cfg.auto_blacklist_path) - 1] = '\0';
            (*env)->ReleaseStringUTFChars(env, autoBlacklistPath, blp);
        }
    }

    int split_flag = 0;
    int parsed_split = parse_pos_string(env, splitPosStr, (int)splitPos > 0 ? (int)splitPos : 1, &split_flag);
    g_cfg.split_pos  = parsed_split > 0 ? parsed_split : 1;
    g_cfg.split_flag = split_flag;

    int oob_flag = 0;
    int oob_pos = parse_pos_string(env, oobPosStr, 0, &oob_flag);
    if (oobPosStr != NULL && (*env)->GetStringUTFLength(env, oobPosStr) > 0) {
        g_cfg.oob_enabled = 1;
        g_cfg.oob_pos     = oob_pos > 0 ? oob_pos : 1;
        g_cfg.oob_flag    = oob_flag;
    }

    int tls_flag = 0;
    int tls_pos = parse_pos_string(env, tlsRecStr, 0, &tls_flag);
    if (tlsRecStr != NULL && (*env)->GetStringUTFLength(env, tlsRecStr) > 0) {
        g_cfg.tlsrec_pos  = tls_pos > 0 ? tls_pos : 1;
        g_cfg.tlsrec_flag = tls_flag;
    }

    g_cfg.mod_http = parse_mod_http(env, modHttpStr);

    if (!g_cfg.disorder && !g_cfg.oob_enabled && !g_cfg.fake_enabled
            && g_cfg.tlsrec_pos <= 0) {
        g_cfg.split_pos = g_cfg.split_pos > 0 ? g_cfg.split_pos : 1;
        g_cfg.disorder  = 1;
    }

    g_running = 1;
    int rc = pthread_create(&g_thread, NULL, ciadpi_thread, &g_cfg);
    if (rc != 0) {
        LOGE("pthread_create failed: %d", rc);
        g_running = 0;
        return -1;
    }
    return 0;
}

JNIEXPORT void JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_ciadpiStop(
        JNIEnv *env,
        jobject thiz)
{
    (void)env; (void)thiz;
    if (!g_running) return;
    extern int server_fd;
    if (server_fd > 0) shutdown(server_fd, SHUT_RDWR);
    pthread_join(g_thread, NULL);
    g_running = 0;
    LOGI("ciadpi stopped");
}

JNIEXPORT void JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_ciadpiSetDecoySni(
        JNIEnv *env,
        jobject thiz,
        jstring sni)
{
    (void)thiz;
    if (!sni) return;
    const char *s = (*env)->GetStringUTFChars(env, sni, NULL);
    if (s) {
        decoy_set_active_sni(s);
        LOGI("Active same-port decoy SNI updated -> %s", s);
        (*env)->ReleaseStringUTFChars(env, sni, s);
    }
}

JNIEXPORT jlongArray JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_ciadpiGetStats(
        JNIEnv *env,
        jobject thiz)
{
    (void)thiz;
    jlongArray arr = (*env)->NewLongArray(env, STAT_COUNT);
    if (!arr) return NULL;
    jlong vals[STAT_COUNT];
    for (int i = 0; i < STAT_COUNT; i++) {
        vals[i] = (jlong)byedpi_stat_get((enum byedpi_stat_index)i);
    }
    (*env)->SetLongArrayRegion(env, arr, 0, STAT_COUNT, vals);
    return arr;
}

JNIEXPORT jboolean JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_ciadpiAddBlacklistDomain(
        JNIEnv *env,
        jobject thiz,
        jstring domain)
{
    (void)thiz;
    if (!domain) return JNI_FALSE;
    const char *s = (*env)->GetStringUTFChars(env, domain, NULL);
    if (!s) return JNI_FALSE;
    bool added = auto_bl_add(s, (int)strlen(s));
    (*env)->ReleaseStringUTFChars(env, domain, s);
    return added ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_ciadpiVersion(
        JNIEnv *env,
        jobject thiz)
{
    (void)thiz;
    return (*env)->NewStringUTF(env, "byedpi/v4.5-cis-max");
}

JNIEXPORT void JNICALL
Java_com_makskbz_myvpnproject_vpn_ProxyEngine_installCrashHandler(
        JNIEnv *env,
        jobject thiz,
        jstring logPath)
{
    (void)thiz;
    const char *path = (*env)->GetStringUTFChars(env, logPath, NULL);
    if (path) {
        crash_handler_install(path);
        crash_log_checkpoint("ciadpi_jni: crash handler installed");
        (*env)->ReleaseStringUTFChars(env, logPath, path);
    }
}
