/*
 * auto_blacklist.c — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Original implementation of domain-based selective bypass and passive
 * auto-blacklist persistence backed by byedpi's CMP_HOST AVL tree.
 */
#include "auto_blacklist.h"
#include "mpool.h"
#include "byedpi_stats.h"
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct mphdr *g_bl_pool = NULL;
static char          g_persist_path[512] = { 0 };
static size_t        g_persisted_count = 0;

/* Core blocked service domains in RU/CIS (suffix-matched via CMP_HOST, so
 * "youtube.com" also matches "www.youtube.com" and "m.youtube.com"). */
static const char *g_builtin_domains[] = {
    /* YouTube / Google video */
    "youtube.com",
    "youtu.be",
    "yt.be",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "gvt1.com",
    "youtube-nocookie.com",
    "youtubei.googleapis.com",
    "youtubekids.com",
    /* Meta / Instagram / Facebook / WhatsApp */
    "instagram.com",
    "cdninstagram.com",
    "ig.me",
    "facebook.com",
    "fb.com",
    "fbcdn.net",
    "fbsbx.com",
    "threads.net",
    "meta.com",
    "whatsapp.com",
    "whatsapp.net",
    "wa.me",
    /* Discord */
    "discord.com",
    "discord.gg",
    "discord.media",
    "discordapp.com",
    "discordapp.net",
    "discordsays.com",
    /* Telegram */
    "telegram.org",
    "telegram.me",
    "t.me",
    "telegra.ph",
    "telesco.pe",
    "cdn-telegram.org",
    "telegram-cdn.org",
    /* X / Twitter */
    "x.com",
    "twitter.com",
    "twimg.com",
    "t.co",
    /* Commonly restricted media & platforms */
    "meduza.io",
    "bbc.com",
    "bbc.co.uk",
    "dw.com",
    "svoboda.org",
    "currenttime.tv",
    "novayagazeta.eu",
    "theins.ru",
    "holod.media",
    "zona.media",
    "rutracker.org",
    "linkedin.com",
    "medium.com",
    "patreon.com",
    "soundcloud.com",
    "roblox.com",
    "rbxcdn.com",
    "proton.me",
    "protonmail.com",
    "signal.org",
    "ntc.party",
    "4pda.to",
};

static bool normalize_domain(const char *src, int len, char *out, size_t cap, int *out_len) {
    if (!src || len <= 0 || cap < 4) {
        return false;
    }
    while (len > 0 && (src[0] == ' ' || src[0] == '\t')) {
        src++;
        len--;
    }
    while (len > 0 && (src[len - 1] == ' ' || src[len - 1] == '\t' ||
                       src[len - 1] == '\r' || src[len - 1] == '\n' ||
                       src[len - 1] == '.')) {
        len--;
    }
    /* Strip leading "www." for canonical suffix matching. */
    if (len > 4 &&
        tolower((unsigned char)src[0]) == 'w' &&
        tolower((unsigned char)src[1]) == 'w' &&
        tolower((unsigned char)src[2]) == 'w' &&
        src[3] == '.') {
        src += 4;
        len -= 4;
    }
    if (len < 3 || (size_t)len >= cap) {
        return false;
    }
    bool has_dot = false;
    bool all_ip_chars = true;
    for (int i = 0; i < len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '.') has_dot = true;
        if (!((c >= '0' && c <= '9') || c == '.' || c == ':')) {
            all_ip_chars = false;
        }
        if (!(isalnum(c) || c == '-' || c == '.' || c == '_')) {
            return false;
        }
        out[i] = (char)tolower(c);
    }
    out[len] = '\0';
    if (!has_dot || all_ip_chars) {
        return false;
    }
    *out_len = len;
    return true;
}

static bool insert_domain_mem(const char *norm, int len) {
    if (!g_bl_pool) return false;
    struct elem *existing = mem_get(g_bl_pool, norm, len);
    if (existing && existing->len <= len) {
        return false;
    }
    char *copy = (char *)malloc((size_t)len + 1);
    if (!copy) return false;
    memcpy(copy, norm, (size_t)len + 1);
    if (!mem_add(g_bl_pool, copy, len, sizeof(struct elem))) {
        free(copy);
        return false;
    }
    return true;
}

int auto_bl_init(const char *persist_path) {
    auto_bl_destroy();
    g_bl_pool = mem_pool(0, CMP_HOST);
    if (!g_bl_pool) {
        return -1;
    }
    g_persisted_count = 0;
    g_persist_path[0] = '\0';

    /* Seed with built-in blocked domain suffixes. */
    size_t n_builtin = sizeof(g_builtin_domains) / sizeof(g_builtin_domains[0]);
    for (size_t i = 0; i < n_builtin; i++) {
        char norm[256];
        int nlen = 0;
        if (normalize_domain(g_builtin_domains[i], (int)strlen(g_builtin_domains[i]),
                             norm, sizeof(norm), &nlen)) {
            insert_domain_mem(norm, nlen);
        }
    }

    if (persist_path && persist_path[0]) {
        strncpy(g_persist_path, persist_path, sizeof(g_persist_path) - 1);
        g_persist_path[sizeof(g_persist_path) - 1] = '\0';

        FILE *f = fopen(g_persist_path, "r");
        if (f) {
            char line[300];
            while (fgets(line, sizeof(line), f)) {
                if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
                    continue;
                }
                char norm[256];
                int nlen = 0;
                if (normalize_domain(line, (int)strlen(line), norm, sizeof(norm), &nlen)) {
                    insert_domain_mem(norm, nlen);
                    g_persisted_count++;
                }
            }
            fclose(f);
        }
    }
    return 0;
}

void auto_bl_destroy(void) {
    if (g_bl_pool) {
        mem_destroy(g_bl_pool);
        g_bl_pool = NULL;
    }
    g_persist_path[0] = '\0';
    g_persisted_count = 0;
}

bool auto_bl_contains(const char *host, int len) {
    if (!g_bl_pool || !host || len <= 0) {
        return false;
    }
    char norm[256];
    int nlen = 0;
    if (!normalize_domain(host, len, norm, sizeof(norm), &nlen)) {
        return false;
    }
    struct elem *v = mem_get(g_bl_pool, norm, nlen);
    return v && v->len <= nlen;
}

bool auto_bl_add(const char *host, int len) {
    if (!g_bl_pool || !host || len <= 0) {
        return false;
    }
    char norm[256];
    int nlen = 0;
    if (!normalize_domain(host, len, norm, sizeof(norm), &nlen)) {
        return false;
    }
    if (!insert_domain_mem(norm, nlen)) {
        return false;
    }
    byedpi_stat_add(STAT_AUTO_BL_ADDED, 1);

    if (g_persist_path[0] && g_persisted_count < AUTO_BL_MAX_PERSISTED) {
        FILE *f = fopen(g_persist_path, "a");
        if (f) {
            fprintf(f, "%s\n", norm);
            fclose(f);
            g_persisted_count++;
        }
    }
    return true;
}

size_t auto_bl_count(void) {
    return g_bl_pool ? g_bl_pool->count : 0;
}
