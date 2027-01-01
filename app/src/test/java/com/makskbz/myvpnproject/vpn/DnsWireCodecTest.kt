package com.makskbz.myvpnproject.vpn

import org.junit.Assert.*
import org.junit.Test
import java.net.InetAddress

class DnsWireCodecTest {

    @Test
    fun buildAndParseQueryRoundTrip() {
        val query = DnsWireCodec.buildQuery("www.YouTube.com", DnsWireCodec.TYPE_A, txId = 0x42AB)
        val parsed = DnsWireCodec.parseQuery(query)
        assertNotNull(parsed)
        assertEquals(0x42AB, parsed!!.txId)
        assertEquals("www.youtube.com", parsed.name)
        assertEquals(DnsWireCodec.TYPE_A, parsed.qType)
        assertEquals(DnsWireCodec.CLASS_IN, parsed.qClass)
    }

    @Test
    fun patchTransactionIdPreservesRestOfResponse() {
        val query = DnsWireCodec.buildQuery("example.com", DnsWireCodec.TYPE_A, txId = 0x1122)
        val addr = InetAddress.getByName("93.184.216.34")
        val resp = DnsWireCodec.buildLocalAddressResponse(query, listOf(addr), ttlSeconds = 120)!!
        val patched = DnsWireCodec.patchTransactionId(resp, 0xCAFE)

        assertEquals(0xCA.toByte(), patched[0])
        assertEquals(0xFE.toByte(), patched[1])
        assertEquals(0x11.toByte(), resp[0]) // original unchanged

        val meta = DnsWireCodec.parseResponseMeta(patched)
        assertNotNull(meta)
        assertEquals(DnsWireCodec.RCODE_NOERROR, meta!!.rcode)
        assertEquals(120, meta.minTtlSeconds)
        assertEquals(listOf(addr), meta.addresses)
    }

    @Test
    fun emptyNoErrorSuppressesAaaaOnIpv4OnlyNetwork() {
        val aaaaQuery = DnsWireCodec.buildQuery("meduza.io", DnsWireCodec.TYPE_AAAA, txId = 0x7788)
        val resp = DnsWireCodec.buildEmptyNoErrorResponse(aaaaQuery)
        assertNotNull(resp)
        val meta = DnsWireCodec.parseResponseMeta(resp!!)
        assertNotNull(meta)
        assertEquals(DnsWireCodec.RCODE_NOERROR, meta!!.rcode)
        assertTrue(meta.addresses.isEmpty())
        assertEquals(0x77.toByte(), resp[0])
        assertEquals(0x88.toByte(), resp[1])
    }

    @Test
    fun localDomainDetectionCoversPrivateAndSingleLabelNames() {
        assertTrue(DnsWireCodec.isLocalDomain("localhost"))
        assertTrue(DnsWireCodec.isLocalDomain("router"))
        assertTrue(DnsWireCodec.isLocalDomain("printer.local"))
        assertTrue(DnsWireCodec.isLocalDomain("nas.home.arpa"))
        assertTrue(DnsWireCodec.isLocalDomain("intranet.corp"))
        assertTrue(DnsWireCodec.isLocalDomain("box.lan."))

        assertFalse(DnsWireCodec.isLocalDomain("youtube.com"))
        assertFalse(DnsWireCodec.isLocalDomain("meduza.io"))
        assertFalse(DnsWireCodec.isLocalDomain("api.whatsapp.net"))
    }
}
