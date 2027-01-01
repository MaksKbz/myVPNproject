/*
 * byedpi_stats.h — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Lock-free atomic telemetry counters for the native ciadpi/byedpi engine.
 * Exported to Kotlin via ProxyEngine.getNativeStats() to drive live
 * notification speed/connection metrics and diagnostic logs without
 * blocking the single-threaded epoll event loop.
 */
#ifndef BYEDPI_STATS_H
#define BYEDPI_STATS_H

#include <stdint.h>
#include <stdatomic.h>

enum byedpi_stat_index {
    STAT_TOTAL_CONNS = 0,
    STAT_ACTIVE_CONNS,
    STAT_DESYNC_CONNS,
    STAT_DIRECT_CONNS,
    STAT_DECOY_CONNS,
    STAT_DECOY_OK,
    STAT_AUTO_RECONN,
    STAT_DEAD_SKIPPED,
    STAT_ERROR_CONNS,
    STAT_BYTES_IN,
    STAT_BYTES_OUT,
    STAT_AUTO_BL_ADDED,
    STAT_COUNT
};

struct byedpi_stats {
    _Atomic uint64_t counters[STAT_COUNT];
};

extern struct byedpi_stats g_byedpi_stats;

static inline void byedpi_stat_reset(void) {
    for (int i = 0; i < STAT_COUNT; i++) {
        atomic_store_explicit(&g_byedpi_stats.counters[i], 0, memory_order_relaxed);
    }
}

static inline void byedpi_stat_add(enum byedpi_stat_index idx, uint64_t delta) {
    atomic_fetch_add_explicit(&g_byedpi_stats.counters[idx], delta, memory_order_relaxed);
}

static inline void byedpi_stat_sub_clamped(enum byedpi_stat_index idx, uint64_t delta) {
    uint64_t cur = atomic_load_explicit(&g_byedpi_stats.counters[idx], memory_order_relaxed);
    while (cur >= delta &&
           !atomic_compare_exchange_weak_explicit(
               &g_byedpi_stats.counters[idx], &cur, cur - delta,
               memory_order_relaxed, memory_order_relaxed)) {
    }
}

static inline uint64_t byedpi_stat_get(enum byedpi_stat_index idx) {
    return atomic_load_explicit(&g_byedpi_stats.counters[idx], memory_order_relaxed);
}

#endif /* BYEDPI_STATS_H */
