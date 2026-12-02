package dev.caraalink.diagnostics

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.mockito.Mockito.mock

class TLinkProbeTest {
    private fun hex(s: String) = s.split(" ").map { it.toInt(16).toByte() }.toByteArray()
    private val phone = ByteArray(16) { (it + 1).toByte() }
    private val host = ByteArray(16) { (0xA0 + it).toByte() }
    private val v02 = hex("FF FF 00 00 0A 0A 76 30 32 00 00 00")

    @Test
    fun helloAndDeviceHandshakeMatchTLink() {
        val hello = TLinkAap.hello(phone)
        assertEquals(44, hello.size)
        assertArrayEquals(v02, hello.copyOf(12))
        assertArrayEquals(phone, hello.copyOfRange(12, 28))
        assertArrayEquals(ByteArray(16), hello.copyOfRange(28, 44))
        assertArrayEquals(hex("FF FF 00 00 0A 0A 44 45 56"), TLinkAap.DEVICE_HANDSHAKE)
    }

    @Test
    fun parsesBothHostAnswers() {
        assertSame(TLinkAap.Host.V1, TLinkAap.parseHost(hex("FF FF 00 00 0A 0A 48 4F 53 54"), phone))
        val v2 = TLinkAap.parseHost(v02 + host + phone, phone)
        assertTrue(v2 is TLinkAap.Host.V2)
        assertArrayEquals(host, (v2 as TLinkAap.Host.V2).hostId)
    }

    @Test
    fun waitsOnPartialAnswersAndRejectsForeignOnes() {
        assertSame(TLinkAap.Host.Pending, TLinkAap.parseHost(hex("FF FF 00 00 0A 0A 48 4F"), phone))
        assertSame(TLinkAap.Host.Pending, TLinkAap.parseHost(v02 + host, phone))
        assertTrue(TLinkAap.parseHost(v02 + host + ByteArray(16), phone) is TLinkAap.Host.Unlinked)
        assertSame(TLinkAap.Host.Mismatch, TLinkAap.parseHost("RFB 003.008\n".toByteArray(), phone))
    }

    @Test
    fun transfersCarryTheHeaderAndAvoid512Multiples() {
        val header = TLinkAap.header(phone, host)
        assertEquals(listOf(44), TLinkAap.transfers(header, ByteArray(0)).map { it.size })
        // 44 + 468 = 512 would need a zero-length packet, so one byte moves to a second transfer.
        val split = TLinkAap.transfers(header, ByteArray(468))
        assertEquals(listOf(511, 45), split.map { it.size })
        assertTrue(split.all { it.copyOf(44).contentEquals(header) })
        assertEquals(15_871, TLinkAap.transfers(header, ByteArray(20_000))[0].size)
    }

    @Test
    fun walksV2HandshakeIntoRfbSecurity() {
        val sent = ArrayList<ByteArray>()
        val probe = TLinkProbe(mock(DiagnosticLogger::class.java)) { sent += it }
        probe.start()
        assertEquals(2, sent.size)
        val ourId = sent[0].copyOfRange(12, 28)
        assertNull(probe.txHeader)

        probe.onRx(v02 + host + ourId)
        val header = v02 + ourId + host
        assertArrayEquals(header, probe.txHeader)
        assertArrayEquals(header + "RFB 003.008\n".toByteArray(), sent.last())

        // Host frames carry their own header, which the probe strips.
        val hostHeader = v02 + host + ourId
        probe.onRx(hostHeader + "RFB 003.008\n".toByteArray())
        assertArrayEquals(header + byteArrayOf(1, 1), sent.last())

        probe.onRx(hostHeader + byteArrayOf(1))
        assertArrayEquals(header + byteArrayOf(0, 0, 0, 0), sent.last())

        sent.clear()
        probe.keepalive()
        assertArrayEquals(header, sent.single())
    }

    @Test
    fun resendsHelloUntilTheHostEchoesOurId() {
        val sent = ArrayList<ByteArray>()
        val probe = TLinkProbe(mock(DiagnosticLogger::class.java)) { sent += it }
        probe.start()
        val ourId = sent[0].copyOfRange(12, 28)

        // What the Raize sends: its own id, ours still zero.
        probe.onRx(v02 + host + ByteArray(16))
        assertNull(probe.txHeader)
        sent.clear()
        probe.keepalive()
        assertArrayEquals(TLinkAap.hello(ourId), sent[0])
        assertArrayEquals(TLinkAap.DEVICE_HANDSHAKE, sent[1])

        // After the plain tries, every other hello already echoes the host id.
        repeat(4) { probe.keepalive() }
        assertArrayEquals(v02 + ourId + host, sent[sent.size - 2])

        probe.onRx(v02 + host + ourId)
        assertArrayEquals(v02 + ourId + host, probe.txHeader)
    }

    @Test
    fun v1SendsPlainRfb() {
        val sent = ArrayList<ByteArray>()
        val probe = TLinkProbe(mock(DiagnosticLogger::class.java)) { sent += it }
        probe.start()
        probe.onRx(TLinkAap.HOST_HANDSHAKE)
        assertNull(probe.txHeader)
        assertArrayEquals("RFB 003.008\n".toByteArray(), sent.last())
    }
}
