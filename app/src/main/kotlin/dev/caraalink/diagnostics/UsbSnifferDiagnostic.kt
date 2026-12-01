package dev.caraalink.diagnostics

import android.content.Context
import android.hardware.usb.UsbAccessory
import android.util.Log
import dev.caraalink.connection.ConnectionPhase
import dev.caraalink.connection.ConnectionStateHolder
import dev.caraalink.usb.UsbAccessoryConnection
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Diagnostic-only mode: opens the USB accessory connection (same confirmed
 * accessory role as the real protocol will eventually use) and just logs
 * every byte the head unit sends — no response, no protocol logic. The goal
 * is a real packet dump to work from, without needing a rooted phone for
 * usbmon (see claude/roadmap.md Phase 1's open "needs usbmon capture" item).
 *
 * Caveat, stated plainly: since this doesn't speak the real CarbitLink
 * handshake, the head unit may retry or give up after a timeout. Whatever it
 * sends before that point is still real, useful evidence — this is not a
 * substitute for a full capture, just a way to get a first look without
 * extra hardware.
 *
 * Exception: a T-Link head unit won't say anything until the phone does, so
 * for one the sniffer also runs [TLinkProbe] to open the conversation.
 */
class UsbSnifferDiagnostic(private val context: Context) {

    private val logger = DiagnosticLogger(context, "usb-sniff")
    private val running = AtomicBoolean(false)
    private var connection: UsbAccessoryConnection? = null
    private var readThread: Thread? = null
    private var probeThread: Thread? = null
    @Volatile private var tlinkProbe: TLinkProbe? = null

    fun isRunning(): Boolean = running.get()

    fun start(accessory: UsbAccessory) {
        Log.i(TAG, "start: manufacturer=${accessory.manufacturer} model=${accessory.model} version=${accessory.version}")
        if (!running.compareAndSet(false, true)) {
            Log.w(TAG, "start: already running, ignoring")
            return
        }

        val conn = UsbAccessoryConnection.open(context, accessory)
        if (conn == null) {
            Log.e(TAG, "start: UsbManager.openAccessory() returned null")
            logger.log("ERROR: UsbManager.openAccessory() returned null")
            ConnectionStateHolder.update { it.copy(phase = ConnectionPhase.ERROR, lastError = "openAccessory() returned null") }
            running.set(false)
            return
        }
        connection = conn

        Log.i(TAG, "start: openAccessory() succeeded, starting read loop")
        logger.log("Opened accessory manufacturer=${accessory.manufacturer} model=${accessory.model} version=${accessory.version}")
        ConnectionStateHolder.update {
            it.copy(
                phase = ConnectionPhase.SNIFFING,
                accessoryManufacturer = accessory.manufacturer,
                accessoryModel = accessory.model,
                lastError = null,
            )
        }

        tlinkProbe = null
        readThread = Thread({ readLoop(conn) }, "UsbSnifferDiagnostic").also { it.start() }
        if (isTLink(accessory)) {
            probeThread = Thread({ runTLinkProbe(conn) }, "UsbSnifferProbe").also { it.start() }
        }
    }

    /**
     * The Raize's T-Link head unit stays silent until the phone speaks, and a
     * bare RFB version string got no answer either: it waits for the AAP
     * bearer hello first (see [TLinkProbe]). Send that right away, as T-Link
     * does, then keep the V2 link alive once the host answers.
     */
    private fun runTLinkProbe(conn: UsbAccessoryConnection) {
        val writeLock = Any()
        val probe = TLinkProbe(logger) { bytes -> synchronized(writeLock) { writeRetrying(conn, bytes) } }
        tlinkProbe = probe
        try {
            probe.start()
            while (running.get()) {
                Thread.sleep(KEEPALIVE_MS)
                probe.keepalive()
            }
        } catch (_: InterruptedException) {
        } catch (e: IOException) {
            Log.w(TAG, "T-Link probe write failed", e)
            logger.log("ERROR writing to T-Link head unit: ${e.message}")
        }
    }

    /** T-Link retries a failing write 20 times, 50 ms apart, before giving up. */
    private fun writeRetrying(conn: UsbAccessoryConnection, bytes: ByteArray) {
        var tries = 20
        while (true) {
            try {
                conn.output.write(bytes)
                conn.output.flush()
                return
            } catch (e: IOException) {
                if (--tries <= 0 || !running.get()) throw e
                Thread.sleep(50)
            }
        }
    }

    private fun isTLink(accessory: UsbAccessory) =
        accessory.manufacturer == "com.jvckenwood" && accessory.model == "tlink"

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        Log.i(TAG, "stop")
        connection?.close()
        connection = null
        readThread?.interrupt()
        readThread = null
        probeThread?.interrupt()
        probeThread = null
        ConnectionStateHolder.update { it.copy(phase = ConnectionPhase.DISCONNECTED) }
        logger.log("Sniffer stopped")
    }

    fun shareLogIntent() = logger.shareLatestIntent()

    private fun readLoop(conn: UsbAccessoryConnection) {
        Log.i(TAG, "readLoop: entering blocking read on conn.input")
        val buffer = ByteArray(16 * 1024)
        var totalRead = 0L
        var firstRead = true
        val openedAt = System.currentTimeMillis()
        while (running.get()) {
            val n = try {
                conn.input.read(buffer)
            } catch (e: IOException) {
                Log.w(TAG, "read failed", e)
                logger.log("ERROR reading: ${e.message}")
                ConnectionStateHolder.update { it.copy(phase = ConnectionPhase.ERROR, lastError = e.message) }
                break
            }
            if (n < 0) {
                Log.i(TAG, "readLoop: input stream reached EOF (n=$n), stopping")
                break
            }
            if (n == 0) continue

            if (firstRead) {
                Log.i(TAG, "readLoop: first bytes received, n=$n")
                // Who speaks first, and how soon, tells a host-first handshake from one waiting on us.
                logger.log("First bytes ${System.currentTimeMillis() - openedAt} ms after open")
                firstRead = false
            }

            totalRead += n
            logger.logBytes("RX", buffer, n)
            try {
                tlinkProbe?.onRx(buffer.copyOf(n))
            } catch (e: Exception) {
                // A failed reply ends the probe, not the capture.
                Log.w(TAG, "T-Link probe reply failed", e)
                logger.log("ERROR answering T-Link head unit: ${e.message}")
                tlinkProbe = null
            }
            ConnectionStateHolder.update { it.copy(bytesRead = totalRead) }
        }
        Log.i(TAG, "readLoop: exiting, totalRead=$totalRead")
        logger.log("Read loop ended after ${System.currentTimeMillis() - openedAt} ms, $totalRead bytes total")
        // Link died on its own: release the accessory fd, or Android won't
        // offer the app chooser on the next plug-in until we're force-quit.
        if (running.compareAndSet(true, false)) {
            conn.close()
            connection = null
        }
    }

    companion object {
        private const val TAG = "UsbSnifferDiagnostic"
        private const val KEEPALIVE_MS = 1_000L
    }
}
