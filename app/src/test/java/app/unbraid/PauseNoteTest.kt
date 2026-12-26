package app.unbraid

import android.content.ContextWrapper
import android.content.SharedPreferences
import android.os.SystemClock
import app.unbraid.vpn.PauseNote
import app.unbraid.vpn.VpnState
import org.junit.Assert.assertEquals
import org.junit.Test
import java.lang.reflect.InvocationHandler
import java.lang.reflect.Method
import java.lang.reflect.Proxy

class PauseNoteTest {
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
