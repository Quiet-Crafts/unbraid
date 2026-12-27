package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.ui.pickExit
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

/** An idle mesh exit route that kept a Via stays blocked: choosing an exit for an app must not land on it. */
class RouteReuseTest {
    @get:Rule val tmp = TemporaryFolder()
    private val key: SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
    private val signer = AppIdentity("ab".repeat(32), emptySet())

    private fun store(old: Route) = Store(tmp.newFolder()) { key }.also {
        it.update { Setup(routes = listOf(Route("r"), old), defaultRoute = "r") }
    }

    @Test fun anAppNeverLandsOnAnExitRouteThatStillGoesThroughAnother() {
        val s = store(Route("a", nbExit = "x", nbName = "Home", via = "r"))
        val id = s.pickExit("app:two", "x", "X", null, signer, false, s::edit)
        assertNotNull(id)
        assertNull(s.setup.value.route(id!!)?.via)
        assertEquals("r", s.setup.value.route("a")?.via)
        s.flush()
    }

    @Test fun anAppStillReusesAnExitRouteWithoutAVia() {
        val s = store(Route("a", nbExit = "x", nbName = "Home"))
        assertEquals("a", s.pickExit("app:two", "x", "X", null, signer, false, s::edit))
        s.flush()
    }
}
