package app.unbraid

import android.content.ContextWrapper
import android.content.SharedPreferences
import android.os.SystemClock
import app.unbraid.vpn.PauseNote
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy

class PauseNoteTest {
    @Test fun aDueTimerChecksOwnershipBeforeEndingThePause() {
        val src = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText()
        val resume = src.substringAfter("private fun resumeTimed(").substringBefore("\n    }")
        assertTrue(resume.contains("PauseNote.resumeDue(vpnReady(), resume = resume"))
        assertTrue(src.contains("resumeTimed { connect(AfterUpdate.RESUME) }"))
        assertTrue(resume.contains("pause(0, again = true, wakeAt = null)"))
        var reconnected = false
        var manualPause = false
        PauseNote.resumeDue(ownsVpn = false, resume = { reconnected = true }, keepPaused = { manualPause = true })
        assertFalse(reconnected)
        assertTrue(manualPause)
    }

    /**
     * A pause this boot already passed is still that pause: the note keeps its recorded deadline for cleanup that finds
     * it later, so the deadline is what [PauseNote.wake] reports rather than nothing because it is overdue. Only the
     * future-only accessor drops it.
     */
    @Test fun aDuePauseStillHasItsSameBootDeadline() {
        val pause = sharedPreferences(mapOf("on" to true, "boot" to 0, "wake" to 1000L))
        val context = object : ContextWrapper(null) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = pause
        }
        SystemClock.overrideElapsedRealtime(90_000L)
        try {
            assertEquals("a pause due before this start keeps the recorded deadline", 1000L, PauseNote.wake(context))
        } finally {
            SystemClock.clearElapsedRealtime()
        }
    }

    @Test fun aRestoredPauseKeepsBothSettings() {
        val pause = sharedPreferences(mapOf("alwaysOn" to true, "lockdown" to true))
        val context = object : ContextWrapper(null) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = pause
        }
        val state = VpnState(VpnState.Phase.Paused)
        assertEquals(state.copy(alwaysOn = true, lockdown = true), PauseNote.flags(context, state))
    }

    /** Android killed the app in a timed pause: the new process has both settings before its first notice, stop check or reconnect. */
    @Test fun aNewProcessInAPauseBeginsWithBothSettings() {
        fun context(vararg note: Pair<String, Any>) = object : ContextWrapper(null) {
            override fun getSharedPreferences(name: String?, mode: Int): SharedPreferences = sharedPreferences(mapOf(*note))
        }
        val noted = context("on" to true, "boot" to 0, "wake" to 1000L, "alwaysOn" to true, "lockdown" to true)
        val before = UnbraidVpn.state.value
        try {
            UnbraidVpn.state.value = PauseNote.begin(noted, VpnState())
            assertEquals(VpnState(alwaysOn = true, lockdown = true), UnbraidVpn.state.value)
            assertEquals("held against the new service, to which Android reports no Always-on yet", true, UnbraidVpn.state.value.heldAlwaysOn())
            assertTrue("a Disconnect from before Always-on doesn't end the pause", UnbraidVpn.alwaysOnNow())
            assertEquals(VpnState(VpnState.Phase.Connecting, alwaysOn = true, lockdown = true), UnbraidVpn.state.value.connecting())
            UnbraidVpn.state.value = VpnState()
            assertFalse("Off without Always-on still disconnects", UnbraidVpn.alwaysOnNow())
        } finally { UnbraidVpn.state.value = before }
        assertEquals("connected: Android says", null, VpnState(VpnState.Phase.On, alwaysOn = true).heldAlwaysOn())
        assertEquals(null, VpnState().heldAlwaysOn())
        assertEquals(false, VpnState(VpnState.Phase.Paused).heldAlwaysOn())
        // Only a new process with a pause noted: a running one knows better, and an ended pause says nothing.
        for (phase in listOf(VpnState.Phase.On, VpnState.Phase.Connecting, VpnState.Phase.Paused)) assertEquals(VpnState(phase), PauseNote.begin(noted, VpnState(phase)))
        for (none in listOf(context(), context("on" to true, "boot" to 7, "wake" to 1000L, "alwaysOn" to true, "lockdown" to true)))
            assertEquals(VpnState(), PauseNote.begin(none, VpnState()))
        val start = java.io.File("src/main/java/app/unbraid/vpn/UnbraidVpn.kt").readText().substringAfter("override fun onStartCommand(").substringBefore("/** Notes the Block setting")
        val begin = start.indexOf("PauseNote.begin(")
        assertTrue("read first", begin in 0 until minOf(start.indexOf("mayStop("), start.indexOf("endPause()"), start.indexOf("notification(\"Connecting…\")"), start.indexOf("cancelResume()")))
    }

    /** A pause preferences file holding [values], answering the reads [PauseNote] makes the way the file would. */
    private fun sharedPreferences(values: Map<String, Any>): SharedPreferences {
        val handler = object : InvocationHandler {
            override fun invoke(proxy: Any, method: Method, args: Array<Any?>?): Any? {
                val key = args?.firstOrNull() as? String
                return when (method.name) {
                    "getBoolean" -> values[key] as? Boolean ?: args!![1]
                    "getInt" -> values[key] as? Int ?: args!![1]
                    "getLong" -> values[key] as? Long ?: args!![1]
                    "contains" -> values.containsKey(key)
                    "hashCode" -> System.identityHashCode(proxy)
                    "equals" -> proxy === args?.firstOrNull()
                    "toString" -> "a pause preferences file"
                    else -> throw UnsupportedOperationException(method.name)
                }
            }
        }
        return Proxy.newProxyInstance(javaClass.classLoader, arrayOf(SharedPreferences::class.java), handler) as SharedPreferences
    }
}
