package com.makskbz.myvpnproject.vpn

import org.junit.Assert.*
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class V45FeaturesTest {

    @Test
    fun dnsWireCodec_appendsValidRfc7871EcsOptRecord() {
        val base = DnsWireCodec.buildQuery("tr.rbxcdn.com", DnsWireCodec.TYPE_A, 0x1234)
        val withEcs = DnsWireCodec.withEdnsClientSubnet(base, "95.216.0.0", 24)

        assertTrue("ECS packet should be larger than base query", withEcs.size > base.size)
        // ARCOUNT at bytes 10..11 must be 1
        assertEquals(0, withEcs[10].toInt() and 0xFF)
        assertEquals(1, withEcs[11].toInt() and 0xFF)

        // Question must still parse identically
        val q = DnsWireCodec.parseQuery(withEcs)
        assertNotNull(q)
        assertEquals("tr.rbxcdn.com", q!!.name)
        assertEquals(0x1234, q.txId)

        // OPT RR starts at q.questionEndOffset: NAME=0x00, TYPE=0x0029 (41)
        val opt = q.questionEndOffset
        assertEquals(0x00, withEcs[opt].toInt() and 0xFF)
        assertEquals(0x00, withEcs[opt + 1].toInt() and 0xFF)
        assertEquals(0x29, withEcs[opt + 2].toInt() and 0xFF)
        // Option code = 8 (ECS) at opt + 11..12
        assertEquals(0x00, withEcs[opt + 11].toInt() and 0xFF)
        assertEquals(0x08, withEcs[opt + 12].toInt() and 0xFF)
        // Family = 1 (IPv4), src prefix = 24, addr bytes = 95, 216, 0
        assertEquals(1, withEcs[opt + 16].toInt() and 0xFF)
        assertEquals(24, withEcs[opt + 17].toInt() and 0xFF)
        assertEquals(95, withEcs[opt + 19].toInt() and 0xFF)
        assertEquals(216, withEcs[opt + 20].toInt() and 0xFF)
        assertEquals(0, withEcs[opt + 21].toInt() and 0xFF)
    }

    @Test
    fun dohResolver_prioritizesEcsProvidersAndRobloxOverride() {
        val providers = DohResolver.providersList()
        assertTrue(providers.size >= 4)
        assertEquals("8.8.8.8", providers[0].ip)
        assertTrue(providers[0].supportsEcs)
        assertEquals("9.9.9.11", providers[1].ip)
        assertTrue(providers[1].supportsEcs)

        val ecs = DohResolver.findEcsOverride("tr.rbxcdn.com")
        assertNotNull(ecs)
        assertEquals("95.216.0.0", ecs!!.first)
        assertEquals(24, ecs.second)
        assertNull(DohResolver.findEcsOverride("youtube.com"))
    }

    @Test
    fun domainNormalizer_cleansUrlsWildcardsCyrillicAndRejectsIps() {
        assertEquals("youtube.com", DomainNormalizer.normalize("https://www.YouTube.com/watch?v=123"))
        assertEquals("discord.gg", DomainNormalizer.normalize("*.discord.gg:443"))
        assertEquals("rbxcdn.com", DomainNormalizer.normalize("+.rbxcdn.com."))
        assertEquals("meduza.io", DomainNormalizer.normalize("  http://user:pass@meduza.io/news#top "))
        assertNull(DomainNormalizer.normalize("192.168.1.1"))
        assertNull(DomainNormalizer.normalize("# comment line"))
        assertNull(DomainNormalizer.normalize("notadomain"))

        val cyr = DomainNormalizer.normalize("https://госуслуги.рф/test")
        assertNotNull(cyr)
        assertTrue("Cyrillic IDN must convert to punycode: $cyr", cyr!!.startsWith("xn--"))

        val (bulk, skipped) = DomainNormalizer.normalizeBulk(
            """
            # my sites
            https://www.youtube.com/
            YOUTUBE.COM
            *.discord.com
            1.2.3.4
            bad_entry
            """.trimIndent()
        )
        assertEquals(listOf("youtube.com", "discord.com"), bulk)
        assertEquals(2, skipped)
    }

    @Test
    fun bankExclusionList_includesCisBanksWhenEnabled() {
        val withBanks = BankExclusionList.defaultDisallowedPackages(true)
        assertTrue(withBanks.contains("ru.sberbankmobile"))
        assertTrue(withBanks.contains("com.idamob.tinkoff.android"))
        assertTrue(withBanks.contains("kz.kaspi.mobile"))
        assertTrue(withBanks.contains("ru.rostel"))

        val withoutBanks = BankExclusionList.defaultDisallowedPackages(false)
        assertFalse(withoutBanks.contains("ru.sberbankmobile"))
        assertTrue(withoutBanks.contains("com.google.android.gms"))
    }

    @Test
    fun crashLogger_sanitizesSecretsAndCredentials() {
        val raw = "uri=tg://proxy?server=127.0.0.1&port=1443&secret=dd0123456789abcdef0123456789abcdef\n" +
            "Authorization: Bearer supersecretTOKEN12345\n" +
            "proxy=socks5://alice:myPass99@10.0.0.1:1080"
        val clean = CrashLogger.sanitizeForShare(raw)
        assertFalse(clean.contains("dd0123456789abcdef"))
        assertFalse(clean.contains("supersecretTOKEN12345"))
        assertFalse(clean.contains("alice:myPass99"))
        assertTrue(clean.contains("<REDACTED>"))
    }

    @Test
    fun strategyAutoTuner_buildsPostQuantumClientHelloSpanningTwoMtuSegments() {
        val ch = StrategyAutoTuner.buildPostQuantumClientHello("www.youtube.com")
        // TLS Handshake record header 16 03 01
        assertEquals(0x16, ch[0].toInt() and 0xFF)
        assertEquals(0x03, ch[1].toInt() and 0xFF)
        assertEquals(0x01, ch[2].toInt() and 0xFF)
        val recLen = ((ch[3].toInt() and 0xFF) shl 8) or (ch[4].toInt() and 0xFF)
        assertEquals(ch.size - 5, recLen)
        // Must exceed 1400-byte MTU so it spans 2 TCP segments like real Chromium
        assertTrue("PQ ClientHello must be > 1600 bytes, was ${ch.size}", ch.size > 1600)
        // SNI must appear after byte 1360 (in 2nd TCP segment)
        val sniBytes = "www.youtube.com".toByteArray(Charsets.US_ASCII)
        var sniPos = -1
        for (i in 0..(ch.size - sniBytes.size)) {
            if (ch.copyOfRange(i, i + sniBytes.size).contentEquals(sniBytes)) {
                sniPos = i
                break
            }
        }
        assertTrue("SNI should sit past byte 1360 to test 2-segment reassembly, pos=$sniPos", sniPos > 1360)
    }

    @Test
    fun telegramWsBridge_parsesObfuscated2HandshakeAndSplitsMtprotoFrames() {
        val rng = SecureRandom()
        val secret = ByteArray(16).also { rng.nextBytes(it) }

        // Build valid client obfuscated2 header (INTERMEDIATE, media DC -2)
        val init = ByteArray(64)
        while (true) {
            rng.nextBytes(init)
            if (TelegramWsBridge.isValidObfuscatedPrefix(init)) break
        }
        init[56] = 0xEE.toByte(); init[57] = 0xEE.toByte()
        init[58] = 0xEE.toByte(); init[59] = 0xEE.toByte()
        val dcSigned = -2
        init[60] = (dcSigned and 0xFF).toByte()
        init[61] = ((dcSigned ushr 8) and 0xFF).toByte()

        val encKey = MessageDigest.getInstance("SHA-256").digest(init.copyOfRange(8, 40) + secret)
        val encIv = init.copyOfRange(40, 56)
        val clientEnc = Cipher.getInstance("AES/CTR/NoPadding").apply {
            init(Cipher.ENCRYPT_MODE, SecretKeySpec(encKey, "AES"), IvParameterSpec(encIv))
        }
        val encInit = clientEnc.update(init)!!
        System.arraycopy(encInit, 56, init, 56, 8)

        // Wrong secret must be rejected
        val wrongSecret = ByteArray(16).also { rng.nextBytes(it) }
        assertNull(TelegramWsBridge.parseClientInit(init, wrongSecret))

        // Correct secret must parse transport & media DC2
        val hs = TelegramWsBridge.parseClientInit(init, secret)
        assertNotNull(hs)
        assertEquals(TelegramWsBridge.MtprotoTransport.INTERMEDIATE, hs!!.transport)
        assertEquals(2, hs.dcId)
        assertTrue(hs.isMedia)

        // Verify MTProto INTERMEDIATE frame splitter extracts exact packet
        val payload = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val framedPlain = byteArrayOf(8, 0, 0, 0) + payload
        val framedCipher = clientEnc.update(framedPlain)!!
        val extracted = TelegramWsBridge.readNextMtprotoPacket(
            ByteArrayInputStream(framedCipher),
            hs.decCipher,
            hs.transport
        )
        assertNotNull(extracted)
        assertArrayEquals(framedPlain, extracted)

        // Verify relay init produces valid non-blocked prefix
        val relay = TelegramWsBridge.buildRelayInit(TelegramWsBridge.MtprotoTransport.INTERMEDIATE, -2)
        assertEquals(64, relay.initPacket.size)
        assertTrue(TelegramWsBridge.isValidObfuscatedPrefix(relay.initPacket))
    }

    @Test
    fun proxyEngine_allocatesValidEphemeralPort() {
        val port = ProxyEngine.allocateEphemeralPort(1080)
        assertTrue("Allocated port should be >= 1024, got $port", port in 1024..65535)
    }
}
