package dev.caraalink.diagnostics

import java.nio.ByteBuffer
import java.util.UUID

/**
 * T-Link's "AAP bearer": the framing VNC Automotive puts on the USB accessory
 * link before any RFB. Layout from the T-Link 1.3.12 phone app's bearer class
 * (the one logging "Writing V2 hello" / "Waiting for host handshake"); no
 * crypto in it:
 *
 * - Phone sends a 44-byte V2 hello: [MAGIC "v02" 00 00 00][phone id 16][16 x 00],
 *   then the 9-byte device handshake [FF FF 00 00 0A 0A "DEV"].
 * - Host answers either the 10-byte [FF FF 00 00 0A 0A "HOST"] (V1: plain
 *   stream from then on) or a 44-byte [MAGIC "v02" 00 00 00][host id][phone id]
 *   (V2: phone id must be ours).
 * - A v02 frame that doesn't echo our id (the Raize's head unit sends
 *   [host id][16 x 00] every second until it links) isn't fatal: T-Link just
 *   sends hello + DEV again and waits another second, until the echo comes.
 * - In V2 every USB transfer starts with a 44-byte header: phone to host
 *   [v02 header][phone id][host id], host to phone [v02 header][host id][phone id].
 *   The phone sends a header-only keepalive every second, and T-Link drops a
 *   link that stays silent for 5 s.
 */
object TLinkAap {
    private val PREFIX = byteArrayOf(-1, -1, 0, 0, 10, 10)
    val DEVICE_HANDSHAKE = PREFIX + "DEV".toByteArray(Charsets.US_ASCII)
    val HOST_HANDSHAKE = PREFIX + "HOST".toByteArray(Charsets.US_ASCII)
    private val V2 = PREFIX + byteArrayOf(0x76, 0x30, 0x32, 0, 0, 0) // "v02"
    const val HEADER = 44
    private const val ID = 16
    /** T-Link's write buffers are this big, header included. */
    private const val MAX_TRANSFER = 15_871

    fun newId(): ByteArray {
        val u = UUID.randomUUID()
        return ByteBuffer.allocate(ID).putLong(u.mostSignificantBits).putLong(u.leastSignificantBits).array()
    }

    fun header(from: ByteArray, to: ByteArray?): ByteArray = V2 + from + (to ?: ByteArray(ID))

    fun hello(phoneId: ByteArray) = header(phoneId, null)

    sealed class Host {
        object V1 : Host()
        class V2(val hostId: ByteArray) : Host()
        /** Not enough bytes yet. */
        object Pending : Host()
        /** A v02 frame from the host that doesn't echo our id (yet). */
        class Unlinked(val hostId: ByteArray, val echo: ByteArray) : Host()
        /** Bytes that aren't a handshake at all. */
        object Mismatch : Host()
    }

    fun parseHost(b: ByteArray, phoneId: ByteArray): Host {
        if (b.size >= HOST_HANDSHAKE.size && b.copyOf(HOST_HANDSHAKE.size).contentEquals(HOST_HANDSHAKE)) return Host.V1
        if (b.size < HOST_HANDSHAKE.size && b.contentEquals(HOST_HANDSHAKE.copyOf(b.size))) return Host.Pending
        val n = minOf(b.size, V2.size)
        if (!b.copyOf(n).contentEquals(V2.copyOf(n))) return Host.Mismatch
        if (b.size < HEADER) return Host.Pending
        val echo = b.copyOfRange(28, HEADER)
        if (!echo.contentEquals(phoneId)) return Host.Unlinked(b.copyOfRange(12, 28), echo)
        return Host.V2(b.copyOfRange(12, 28))
    }

    /** Strips a host-to-phone V2 header, if the transfer has one. */
    fun unwrap(b: ByteArray): ByteArray =
        if (b.size >= HEADER && b.copyOf(V2.size).contentEquals(V2)) b.copyOfRange(HEADER, b.size) else b

    /**
     * Splits [payload] into transfers that each start with [header], like
     * T-Link's writer: at most [MAX_TRANSFER] bytes, and never a multiple of
     * 512, which would need a zero-length packet to end the transfer.
     */
    fun transfers(header: ByteArray, payload: ByteArray): List<ByteArray> {
        if (payload.isEmpty()) return listOf(header)
        val out = ArrayList<ByteArray>()
        var off = 0
        while (off < payload.size) {
            var len = minOf(payload.size - off, MAX_TRANSFER - header.size)
            if ((header.size + len) % 512 == 0) len--
            out += header + payload.copyOfRange(off, off + len)
            off += len
        }
        return out
    }
}

/**
 * Speaks just enough T-Link to see how far the head unit goes: the bearer
 * handshake, then the start of RFB as the server (version, then the "None"
 * security type), logging every reply. It never sends a picture.
 */
class TLinkProbe(
    private val logger: DiagnosticLogger,
    private val write: (ByteArray) -> Unit,
) {
    private enum class Step { HOST, VIEWER_VERSION, SECURITY_CHOICE, CLIENT_INIT, DONE }

    private val phoneId = TLinkAap.newId()
    private var step = Step.HOST
    private var pending = ByteArray(0)
    /** Null until the host answers V2; V1 sends plain bytes. */
    @Volatile var txHeader: ByteArray? = null
        private set
    private var rfbMinor = 8
    /** The host id from its unlinked v02 frames, once one has arrived. */
    private var hostId: ByteArray? = null
    private var helloTries = 0

    @Synchronized
    fun start() {
        logger.log("T-Link: sending V2 hello, phone id ${hex(phoneId)}")
        sendHello(TLinkAap.hello(phoneId))
    }

    /**
     * Called every second. Before the host links, resends the hello as
     * T-Link does; after, sends the header-only V2 keepalive.
     */
    @Synchronized
    fun keepalive() {
        if (step != Step.HOST) {
            txHeader?.let { write(it) }
            return
        }
        if (++helloTries > MAX_HELLO_TRIES) {
            logger.log("T-Link: host never echoed our id after $MAX_HELLO_TRIES hellos, giving up")
            step = Step.DONE
            return
        }
        val host = hostId
        // T-Link only ever resends the plain hello. If that hasn't linked after a
        // few tries, alternate with one that already echoes the host's id, in
        // case this head unit wants both ids before it answers.
        if (host != null && helloTries > PLAIN_TRIES && helloTries % 2 == 1) {
            logger.log("T-Link: hello try $helloTries, echoing host id ${hex(host)}")
            sendHello(TLinkAap.header(phoneId, host))
        } else {
            logger.log("T-Link: hello try $helloTries, plain")
            sendHello(TLinkAap.hello(phoneId))
        }
    }

    private fun sendHello(hello: ByteArray) {
        send(hello, framed = false)
        send(TLinkAap.DEVICE_HANDSHAKE, framed = false)
    }

    @Synchronized
    fun onRx(data: ByteArray) {
        val body = if (step == Step.HOST) data else if (txHeader != null) TLinkAap.unwrap(data) else data
        pending += body
        while (advance()) Unit
    }

    private fun advance(): Boolean = when (step) {
        Step.HOST -> when (val host = TLinkAap.parseHost(pending, phoneId)) {
            is TLinkAap.Host.Pending -> false
            is TLinkAap.Host.Unlinked -> {
                if (!host.hostId.contentEquals(hostId)) {
                    val echo = if (host.echo.all { it == 0.toByte() }) "no phone id yet" else "phone id ${hex(host.echo)}"
                    logger.log("T-Link: host v02 frame, host id ${hex(host.hostId)}, $echo; will resend hello")
                    hostId = host.hostId
                }
                pending = pending.copyOfRange(TLinkAap.HEADER, pending.size)
                true
            }
            is TLinkAap.Host.Mismatch -> {
                logger.log("T-Link: unexpected host handshake ${hex(pending)}")
                step = Step.DONE
                false
            }
            is TLinkAap.Host.V1 -> {
                logger.log("T-Link: host answered HOST, V1 framing (plain stream)")
                pending = pending.copyOfRange(TLinkAap.HOST_HANDSHAKE.size, pending.size)
                sendRfbVersion()
                true
            }
            is TLinkAap.Host.V2 -> {
                logger.log("T-Link: host answered v02, V2 framing, host id ${hex(host.hostId)}, after $helloTries resends")
                txHeader = TLinkAap.header(phoneId, host.hostId)
                pending = TLinkAap.unwrap(pending.copyOfRange(TLinkAap.HEADER, pending.size))
                sendRfbVersion()
                true
            }
        }
        Step.VIEWER_VERSION -> take(12)?.let { v ->
            val text = String(v, Charsets.US_ASCII)
            logger.log("T-Link: viewer RFB version '${text.trim()}'")
            rfbMinor = text.substring(8, 11).toIntOrNull() ?: 8
            if (rfbMinor >= 7) {
                logger.log("T-Link: offering security type 1 (None)")
                send(byteArrayOf(1, 1))
                step = Step.SECURITY_CHOICE
            } else {
                // RFB 3.3: the server picks, as a u32.
                logger.log("T-Link: RFB 3.3, choosing security type 1 (None)")
                send(byteArrayOf(0, 0, 0, 1))
                step = Step.CLIENT_INIT
            }
            true
        } ?: false
        Step.SECURITY_CHOICE -> take(1)?.let { c ->
            val type = c[0].toInt() and 0xff
            logger.log("T-Link: viewer chose security type $type")
            if (type == 1) {
                if (rfbMinor >= 8) send(byteArrayOf(0, 0, 0, 0)) // SecurityResult OK
                step = Step.CLIENT_INIT
            } else {
                step = Step.DONE
            }
            true
        } ?: false
        Step.CLIENT_INIT -> take(1)?.let { c ->
            logger.log("T-Link: viewer ClientInit shared=${c[0]}; stopping here, no ServerInit sent")
            step = Step.DONE
            true
        } ?: false
        Step.DONE -> {
            if (pending.isNotEmpty()) logger.log("T-Link: further viewer bytes ${hex(pending)}")
            pending = ByteArray(0)
            false
        }
    }

    private fun sendRfbVersion() {
        logger.log("T-Link: sending RFB 003.008")
        send("RFB 003.008\n".toByteArray(Charsets.US_ASCII))
        step = Step.VIEWER_VERSION
    }

    private fun take(n: Int): ByteArray? {
        if (pending.size < n) return null
        val head = pending.copyOf(n)
        pending = pending.copyOfRange(n, pending.size)
        return head
    }

    private fun send(payload: ByteArray, framed: Boolean = true) {
        val header = if (framed) txHeader else null
        val transfers = if (header != null) TLinkAap.transfers(header, payload) else listOf(payload)
        for (t in transfers) {
            write(t)
            logger.logBytes("TX", t, t.size)
        }
    }

    companion object {
        /** Hellos T-Link-style before also trying the echoing variant. */
        private const val PLAIN_TRIES = 4
        /** The Raize's head unit stopped sending after ~27 s. */
        private const val MAX_HELLO_TRIES = 30

        fun hex(b: ByteArray) = b.joinToString("") { String.format("%02X", it) }
    }
}
