package dev.caraalink.diagnostics

import android.content.Context
import android.hardware.usb.UsbAccessory
import android.util.Log
import dev.caraalink.connection.ConnectionPhase
import dev.caraalink.connection.ConnectionStateHolder
import dev.caraalink.usb.UsbAccessoryConnection
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong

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
 */
class UsbSnifferDiagnostic(private val context: Context) {

    private val logger = DiagnosticLogger(context, "usb-sniff")
    private val running = AtomicBoolean(false)
    private var connection: UsbAccessoryConnection? = null
    private var readThread: Thread? = null
    private var probeThread: Thread? = null
    private val bytesSeen = AtomicLong(0)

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

        bytesSeen.set(0)
        readThread = Thread({ readLoop(conn) }, "UsbSnifferDiagnostic").also { it.start() }
        if (isTLink(accessory)) {
            probeThread = Thread({ sendRfbProbe(conn) }, "UsbSnifferProbe").also { it.start() }
        }
    }

    /**
     * The Raize's T-Link head unit sent 0 bytes over 36 s of silence, so it
     * likely waits for the phone. T-Link is VNC-based with the phone as the
     * server, and an RFB server speaks first with its version string. If the
     * head unit is still silent after [PROBE_DELAY_MS], send that and log
     * whatever comes back.
     */
    private fun sendRfbProbe(conn: UsbAccessoryConnection) {
        try {
            Thread.sleep(PROBE_DELAY_MS)
        } catch (_: InterruptedException) {
            return
        }
        if (!running.get()) return
        if (bytesSeen.get() > 0) {
            logger.log("Head unit spoke first; RFB probe not sent")
            return
        }
        try {
            conn.output.write(RFB_VERSION)
            conn.output.flush()
            Log.i(TAG, "sendRfbProbe: sent RFB version string")
            logger.log("Head unit silent for $PROBE_DELAY_MS ms, sent RFB probe")
            logger.logBytes("TX", RFB_VERSION, RFB_VERSION.size)
        } catch (e: IOException) {
            Log.w(TAG, "sendRfbProbe: write failed", e)
            logger.log("ERROR writing RFB probe: ${e.message}")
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
            bytesSeen.set(totalRead)
            logger.logBytes("RX", buffer, n)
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
        private const val PROBE_DELAY_MS = 5_000L
        private val RFB_VERSION = "RFB 003.008\n".toByteArray(Charsets.US_ASCII)
    }
}
