package app.unbraid

import app.unbraid.data.AppIdentity
import app.unbraid.data.Route
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.ui.exitsInUse
import app.unbraid.ui.nbReplacements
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

    @Test fun aProfileNotInUseAndTailscaleGetANewRouteToo() {
        val nb = store(Route("a", nbExit = "x", nbName = "Home", via = "r"))
        nb.update { it.saveAs("Home").add("Trip", false) }
        val s = nb.setup.value
        val id = nb.pickExit("app:two", "x", "X", "Trip", signer, false, nb::edit)!!
        assertNull(nb.setup.value.route(id)?.via)
        assertEquals(s.route("a"), nb.setup.value.route("a"))
        assertEquals(emptyList<Route>(), s.nbReplacements("app:two", null))
        val old = Route("t", tsExit = "100.64.0.1", tsName = "Office", via = "r")
        val ts = store(old)
        val other = ts.pickExit("app:two", "100.64.0.2", "Lab", null, signer, true, ts::edit)!!
        assertEquals("100.64.0.2" to null, ts.setup.value.route(other)?.let { it.tsExit to it.via })
        assertEquals(old, ts.setup.value.route("t"))
        nb.flush(); ts.flush()
    }

    @Test fun theBlockedOneOfTwoNodesHoldsNoOtherProfile() {
        val s = Setup(routes = listOf(Route("x", nbExit = "1"), Route("y", nbExit = "2")), defaultRoute = "y", apps = mapOf("one" to "x"))
        assertEquals(listOf("y"), s.exitsInUse().map { it.id })
    }

    @Test fun aProfileNotInUseNeverTakesAnExitRouteThatKeptAVia() {
        val st = store(Route("a", nbExit = "x", nbName = "Home", via = "r"))
        st.update { it.saveAs("Home").add("Trip", false) }
        assertNull(st.setup.value.route(st.pickExit("app:two", "x", "X", "Trip", signer, false, st::edit)!!)?.via)
        assertEquals("r", st.setup.value.route("a")?.via)
        st.flush()
    }

    /** An exit route that kept a Via is blocked, so it uses no node: another profile may choose any. */
    @Test fun anExitBlockedByItsViaHoldsNoOtherProfile() {
        val entry = Route("r")
        for (exit in listOf(Route("t", tsExit = "100.64.0.1", via = "r"), Route("t", nbExit = "x", via = "r"))) {
            assertEquals(listOf("r"), Setup(routes = listOf(entry, exit), defaultRoute = "t").exitsInUse().map { it.id })
            assertEquals(listOf("t"), Setup(routes = listOf(entry, exit.copy(via = null)), defaultRoute = "t").exitsInUse().map { it.id })
        }
    }

    @Test fun anAppStillReusesAnExitRouteWithoutAVia() {
        val s = store(Route("a", nbExit = "x", nbName = "Home"))
        assertEquals("a", s.pickExit("app:two", "x", "X", null, signer, false, s::edit))
        s.flush()
    }
}
