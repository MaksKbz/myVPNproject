package com.makskbz.myvpnproject.vpn

import android.net.VpnService
import android.util.Log
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * LocalDohServer — VPN_KBZMAX v4.0 CIS-MAX
 *
 * Bridges intercepted UDP:53 packets from native tun2socks (tun2socks.c)
 * to our RFC 8484 binary DohResolver over loopback UDP (127.0.0.1:<ephemeral>).
 *
 * 38-byte envelope format (matches tun2socks.c DOH_BRIDGE_HDR_LEN):
 *   [0]      ip_version (4 or 6)
 *   [1]      reserved (0)
 *   [2..3]   local_port (NBO)
 *   [4..5]   remote_port (NBO, 53)
 *   [6..21]  local_ip  (IPv4 in [6..9], or 16-byte IPv6)
 *   [22..37] remote_ip (IPv4 in [22..25], or 16-byte IPv6)
 *   [38..]   raw DNS wire-format query / response
 */
object LocalDohServer {

    private const val TAG = "LocalDohServer"
    const val HEADER_LEN = 38
    private const val MAX_PACKET_SIZE = HEADER_LEN + 2048

    @Volatile private var running = false
    @Volatile private var socket: DatagramSocket? = null
    @Volatile private var recvThread: Thread? = null
    @Volatile private var executor: ExecutorService? = null
    @Volatile private var boundPort: Int = 0

    fun start(vpnService: VpnService, ipv6Enabled: Boolean): Int {
        if (running && boundPort > 0) return boundPort

        DohResolver.attachVpnService(vpnService)
        return try {
            val sock = DatagramSocket(0, InetAddress.getByName("127.0.0.1"))
            socket = sock
            boundPort = sock.localPort
            executor = Executors.newFixedThreadPool(16)
            running = true

            recvThread = Thread({
                val buf = ByteArray(MAX_PACKET_SIZE)
                Log.i(TAG, "Listening on 127.0.0.1:$boundPort (ipv6=$ipv6Enabled)")
                while (running) {
                    val pkt = DatagramPacket(buf, buf.size)
                    try {
                        sock.receive(pkt)
                    } catch (e: Exception) {
                        if (running) Log.w(TAG, "receive error: ${e.message}")
                        break
                    }
                    val len = pkt.length
                    if (len <= HEADER_LEN) continue

                    val envelope = buf.copyOfRange(0, HEADER_LEN)
                    val dnsQuery = buf.copyOfRange(HEADER_LEN, len)
                    val replyAddr = pkt.address
                    val replyPort = pkt.port

                    executor?.execute {
                        try {
                            val dnsResp = DohResolver.resolveWire(dnsQuery, ipv6Enabled)
                            if (dnsResp != null && dnsResp.isNotEmpty() && running) {
                                val out = ByteArray(HEADER_LEN + dnsResp.size)
                                System.arraycopy(envelope, 0, out, 0, HEADER_LEN)
                                System.arraycopy(dnsResp, 0, out, HEADER_LEN, dnsResp.size)
                                val outPkt = DatagramPacket(out, out.size, replyAddr, replyPort)
                                synchronized(sock) {
                                    if (!sock.isClosed) sock.send(outPkt)
                                }
                            }
                        } catch (e: Exception) {
                            Log.d(TAG, "DoH query handling failed: ${e.message}")
                        }
                    }
                }
                Log.i(TAG, "Receive loop finished")
            }, "LocalDohServer").apply { isDaemon = true; start() }

            boundPort
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start LocalDohServer: ${e.message}", e)
            stop()
            0
        }
    }

    fun stop() {
        running = false
        boundPort = 0
        try { socket?.close() } catch (_: Exception) {}
        socket = null
        executor?.shutdownNow()
        executor = null
        recvThread?.interrupt()
        recvThread = null
        DohResolver.attachVpnService(null)
    }
}
