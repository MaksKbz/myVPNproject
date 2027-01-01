/*
 * auto_blacklist.h — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Selective DPI bypass host store:
 *   1. Built-in curated domain suffixes for major blocked services in RU/CIS.
 *   2. Persistent user auto-blacklist file (auto_blacklist.txt in filesDir):
 *      loaded at engine startup and updated automatically whenever a domain
 *      fails direct pass-through (Group 0) and succeeds after DPI desync.
 *
 * Uses byedpi's AVL suffix tree (mpool with CMP_HOST) for O(log N) domain
 * and subdomain matching without heap thrashing.
 */
#ifndef BYEDPI_AUTO_BLACKLIST_H
#define BYEDPI_AUTO_BLACKLIST_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define AUTO_BL_MAX_PERSISTED 2000

int  auto_bl_init(const char *persist_path);
void auto_bl_destroy(void);
bool auto_bl_contains(const char *host, int len);
bool auto_bl_add(const char *host, int len);
size_t auto_bl_count(void);

#ifdef __cplusplus
}
#endif

#endif /* BYEDPI_AUTO_BLACKLIST_H */
