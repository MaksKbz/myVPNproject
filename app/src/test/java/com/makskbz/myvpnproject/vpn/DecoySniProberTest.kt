package com.makskbz.myvpnproject.vpn

import org.junit.Assert.*
import org.junit.Test

class DecoySniProberTest {

    @Test
    fun buildClientHelloContainsValidTlsHeaderAndRequestedSni() {
        val sni = "www.wikipedia.org"
        val pkt = DecoySniProber.buildClientHello(sni)

        assertTrue("Packet too small", pkt.size > 60)
        // TLS Record Header: Handshake (0x16), TLS 1.0 (0x03 0x01)
        assertEquals(0x16.toByte(), pkt[0])
        assertEquals(0x03.toByte(), pkt[1])
        assertEquals(0x01.toByte(), pkt[2])
        val recLen = ((pkt[3].toInt() and 0xFF) shl 8) or (pkt[4].toInt() and 0xFF)
        assertEquals(pkt.size - 5, recLen)
        // Handshake Type: ClientHello (0x01)
        assertEquals(0x01.toByte(), pkt[5])

        val asAscii = String(pkt, Charsets.US_ASCII)
        assertTrue("ClientHello must contain SNI hostname", asAscii.contains(sni))
    }

    @Test
    fun buildClientHelloGeneratesUniqueRandomPerInvocation() {
        val a = DecoySniProber.buildClientHello("habr.com")
        val b = DecoySniProber.buildClientHello("habr.com")
        assertEquals(a.size, b.size)
        val randA = a.copyOfRange(11, 43)
        val randB = b.copyOfRange(11, 43)
        assertFalse("ClientHello random bytes must differ across calls", randA.contentEquals(randB))
    }

    @Test
    fun vpnStateStoreFormatsSpeedAndNotifiesListeners() {
        assertEquals("512 Б/с", VpnStateStore.formatSpeed(512.0))
        assertEquals("10 КБ/с", VpnStateStore.formatSpeed(10 * 1024.0))
        assertEquals("2.5 МБ/с", VpnStateStore.formatSpeed(2.5 * 1024.0 * 1024.0))

        var observed: VpnRuntimeState? = null
        val listener: (VpnRuntimeState) -> Unit = { observed = it }
        VpnStateStore.addListener(listener)
        try {
            VpnStateStore.setRunning(true)
            assertTrue(observed?.isRunning == true)
            VpnStateStore.setRunning(false)
            assertFalse(observed?.isRunning == true)
        } finally {
            VpnStateStore.removeListener(listener)
        }
    }
}
