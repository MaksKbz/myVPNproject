package com.makskbz.myvpnproject.vpn

import java.net.IDN

/**
 * DomainNormalizer — VPN_KBZMAX v4.5 CIS-MAX
 *
 * Accepts arbitrary user-pasted lines — full URLs (`https://youtu.be/abc?t=1`),
 * wildcard entries (`*.youtube.com`, `.discord.gg`), ports (`example.com:443`),
 * Cyrillic / Unicode IDN domains (`госуслуги.рф`), or comments — and normalizes
 * them into clean ASCII hostnames suitable for `auto_blacklist.txt` and probes.
 */
object DomainNormalizer {

    private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")
    private val LABEL_REGEX = Regex("""^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$""")

    /**
     * Normalizes a single pasted line into a canonical lowercase ASCII domain,
     * or returns `null` if the line is empty, a comment, an IP literal, or invalid.
     */
    fun normalize(raw: String): String? {
        var s = raw.trim()
        if (s.isEmpty() || s.startsWith("#") || s.startsWith("//")) return null

        // Strip inline comments
        val hashIdx = s.indexOf('#')
        if (hashIdx >= 0) s = s.substring(0, hashIdx).trim()
        if (s.isEmpty()) return null

        // Strip URI scheme if pasted from browser address bar
        val schemeIdx = s.indexOf("://")
        if (schemeIdx >= 0) {
            s = s.substring(schemeIdx + 3)
        }

        // Strip userinfo (`user:pass@host`)
        val atIdx = s.indexOf('@')
        if (atIdx >= 0) {
            val slashBeforeAt = s.indexOf('/')
            if (slashBeforeAt < 0 || atIdx < slashBeforeAt) {
                s = s.substring(atIdx + 1)
            }
        }

        // Strip path, query, fragment
        for (sep in charArrayOf('/', '?', '&')) {
            val idx = s.indexOf(sep)
            if (idx >= 0) s = s.substring(0, idx)
        }

        // Reject IPv6 bracket literals
        if (s.startsWith("[") || s.contains("::")) return null

        // Strip :port
        val colonIdx = s.lastIndexOf(':')
        if (colonIdx > 0) {
            val maybePort = s.substring(colonIdx + 1)
            if (maybePort.all { it.isDigit() }) {
                s = s.substring(0, colonIdx)
            } else {
                return null
            }
        }

        // Strip wildcard prefixes (`*.`, `+.`, `.`) and trailing dots
        s = s.trim()
        while (s.startsWith("*.") || s.startsWith("+.")) {
            s = s.substring(2)
        }
        s = s.trimStart('.').trimEnd('.').lowercase()

        // Strip leading `www.` for canonical suffix matching
        if (s.startsWith("www.") && s.length > 4) {
            s = s.substring(4)
        }

        if (s.isEmpty() || s.length > 253) return null

        // Convert Unicode / Cyrillic IDN labels to Punycode ASCII
        val ascii = try {
            IDN.toASCII(s, IDN.ALLOW_UNASSIGNED).lowercase()
        } catch (_: Exception) {
            return null
        }

        if (ascii.length < 3 || ascii.length > 253 || !ascii.contains('.')) return null
        if (IPV4_REGEX.matches(ascii)) return null

        val labels = ascii.split('.')
        if (labels.size < 2) return null
        for (label in labels) {
            if (!LABEL_REGEX.matches(label)) return null
        }
        // TLD must not be all-numeric
        if (labels.last().all { it.isDigit() }) return null

        return ascii
    }

    /**
     * Parses a multi-line or comma/whitespace-separated block of domains/URLs,
     * returning a deduplicated sorted list of valid normalized domains plus the
     * count of skipped invalid entries.
     */
    fun normalizeBulk(input: String): Pair<List<String>, Int> {
        val result = linkedSetOf<String>()
        var skipped = 0
        for (rawLine in input.split('\n', '\r', ',', ';')) {
            val trimmed = rawLine.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val norm = normalize(trimmed)
            if (norm != null) {
                result.add(norm)
            } else {
                skipped++
            }
        }
        return Pair(result.toList(), skipped)
    }
}
