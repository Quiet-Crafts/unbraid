package app.unbraid

import app.unbraid.data.Backup
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.data.DIRECT
import app.unbraid.data.BLOCK
import app.unbraid.data.RestoreTraffic
import app.unbraid.data.restoredFrom
import app.unbraid.data.Store
import org.junit.Rule
import org.junit.rules.TemporaryFolder
import javax.crypto.KeyGenerator
import app.unbraid.support.Report
import app.unbraid.ui.place
import app.unbraid.vpn.Redact
import app.unbraid.vpn.VpnState
import app.unbraid.vpn.glance
import app.unbraid.vpn.noticeRoute
import app.unbraid.stats.Stats
import app.unbraid.stats.SpeedTest
import kotlinx.serialization.Serializable
import java.util.Base64
import app.unbraid.ui.choiceLabel
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.EnginePolicyRecovery
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RouteRenameTest {
    @get:Rule val tmp = TemporaryFolder()

    @Serializable private data class OlderRoute(val id: String, val loc: Location)

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }
    private val route = Route("nl", Location("nord", 153, "NL", "Netherlands"))
    private val setup = Setup(routes = listOf(route), defaultRoute = route.id)

    private fun withName(raw: String) = json.decodeFromString(Route.serializer(),
        json.encodeToString(Route.serializer(), route).dropLast(1) + ",\"customName\":${JsonPrimitive(raw)}}")

    @Test fun oldSetupKeepsItsJsonAndUnknownKeysAreIgnored() {
        val old = json.encodeToString(Setup.serializer(), setup)
        assertFalse(old.contains("customName"))
        val read = json.decodeFromString(Setup.serializer(), old)
        assertEquals(old, json.encodeToString(Setup.serializer(), read))
        assertEquals(setup, json.decodeFromString(Setup.serializer(), old.dropLast(1) + ",\"futureField\":true}"))
        assertEquals("Netherlands", read.route(route.id)?.name)
        val named = json.encodeToString(Route.serializer(), route.renamed("Work"))
        assertEquals(OlderRoute(route.id, route.loc), json.decodeFromString(OlderRoute.serializer(), named))
        assertEquals(old, json.encodeToString(Setup.serializer(), setup.copy(routes = listOf(route.renamed("Work").renamed("")))))
    }

    @Test fun namesCleanAndClear() {
        assertEquals(route.name, route.renamed("Work").renamed(" ").name)
        assertEquals(null, route.copy(id = DIRECT).renamed("Work").customName)
        assertEquals(null, route.copy(id = BLOCK).renamed("Work").customName)
        assertEquals("Work", withName("  W\u202Eor\nk  ").name)
        assertEquals(route.name, withName("  \u202E  ").name)
    }

    @Test fun sameAndReservedNamesAreQualified() {
        val country = withName("Work")
        val city = country.copy(id = "city", loc = country.loc.copy(city = "Amsterdam"))
        val s = setup.copy(routes = listOf(country, city))
        assertEquals("Work · Netherlands", s.choiceLabel(country.id))
        assertEquals("Work · Amsterdam", s.choiceLabel(city.id))
        val other = country.copy(id = "other", loc = country.loc.copy(provider = "mullvad"))
        val samePlace = s.copy(routes = listOf(country, other))
        assertTrue(samePlace.choiceLabel(country.id).orEmpty().startsWith("Work · Netherlands · "))
        assertNotEquals(samePlace.choiceLabel(country.id), samePlace.choiceLabel(other.id))
        for (reserved in listOf("Direct", "block", "Blocked")) {
            assertEquals("$reserved · Netherlands", setup.copy(routes = listOf(withName(reserved))).choiceLabel(route.id))
        }
    }

    @Test fun changeLocationKeepsTheName() {
        val moved = withName("Work").changingLocation(Location("nord", 1, "SE", "Sweden"))
        assertEquals("Work", moved.name)
        assertEquals("Sweden", moved.renamed("").name)
        val mesh = moved.copy(tsExit = "100.64.0.1", tsName = "Home")
        val imported = setup.imported(route.id, mesh, alone = false).route(route.id)!!
        assertEquals(null, imported.customName)
        assertEquals("Home", imported.renamed("").name)
        assertEquals("New name", imported.renamed("New name").name)
        assertEquals("Sweden", mesh.changingLocation(moved.loc).name)
    }

    @Test fun aRenameDoesNotRequestAnEngineReload() {
        val renamed = setup.copy(routes = listOf(withName("Work")))
        assertNotEquals(setup, renamed)
        assertFalse(EnginePolicyRecovery().reloadNeeded(false, !renamed.sameRouting(setup), false))
        assertTrue(EnginePolicyRecovery().reloadNeeded(false, !renamed.copy(defaultRoute = DIRECT).sameRouting(setup), false))
        assertEquals(Stats.idOf(route.id, setup), Stats.idOf(route.id, renamed))
    }

    @Test fun aRenameLeavesTheCompiledConfigIdentical() {
        val named = withName("Work")
        val fixtureKey = Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val peer = WgPeer("test", fixtureKey, listOf("10.0.0.2/32"), fixtureKey, endpoint = "192.0.2.1:51820", allowedIps = listOf("0.0.0.0/0"))
        val links = mapOf(route.id to WgLink(Server("test", "node.example", "192.0.2.1", fixtureKey, 0), peer))
        fun config(s: Setup) = Compiler.compile(Compiler.Input(s, links, "app.unbraid", false, "/tmp/ts", "/tmp/cache.db"))
        assertEquals("Work", named.name)
        assertEquals(config(setup), config(setup.copy(routes = listOf(named))))
    }

    @Test fun theAppShowsTheNameWhileTheWidgetAndDiagnosticsKeepThePlace() {
        val named = route.copy(loc = route.loc.copy(city = "Amsterdam")).renamed("Private label")
        val s = setup.copy(routes = listOf(named))
        val vpn = VpnState(VpnState.Phase.Off)
        assertTrue(place(named, emptyMap()).contains("Netherlands · Amsterdam"))
        assertEquals("Private label default", noticeRoute(s, named, emptyMap(), 0))
        assertEquals(glance(vpn, s.routingSetup()), glance(vpn, s))
        assertFalse(Report.build("1.0", "foss", "test", "test", s, vpn, s.routingSetup(), null).contains("Private label"))
        assertEquals("Netherlands", Redact.routeLabel(named))
        assertEquals("Netherlands", SpeedTest.historyServer(named, null))
        assertFalse(Redact.clean("\"customName\":\"Private label\"").contains("Private label"))
        assertTrue(RestoreTraffic.notes(s, Setup(defaultRoute = DIRECT)).any { it.contains("Private label") })
    }

    @Test fun aSavedRenameIsKeptAndCountsAsAChoice() {
        val dir = tmp.newFolder()
        val key = KeyGenerator.getInstance("AES").generateKey()
        val store = Store(dir) { key }
        val before = store.setup.value
        store.edit { s -> s.copy(routes = s.routes.map { it.renamed("Work") }) }
        store.flush()
        assertTrue(before.sameRouting(store.setup.value))
        assertFalse(store.setup.value.untouched)
        assertEquals("Work", Store(dir) { key }.setup.value.route(before.defaultRoute)?.name)
    }

    @Test fun restoreWithKeptProfileDoesNotDuplicateARenamedProviderRoute() {
        val backup = setup.copy(routes = listOf(route.renamed("From backup")))
        val restored = setup.restoredFrom(backup, "Old", 0)!!
        assertEquals(listOf(route.id), restored.routes.map { it.id })
        assertEquals("From backup", restored.route(route.id)?.name)
    }

    @Test fun backupsCleanAndKeepNamesWithOrWithoutKeys() {
        for (keys in listOf(false, true)) {
            val raw = Backup.export(setup, "1.0", 0, keys).decodeToString().replace(
                "\"id\":\"nl\"", "\"id\":\"nl\",\"customName\":${JsonPrimitive(" \u202E\n" + "A".repeat(48))}")
            val read = Backup.read(raw.encodeToByteArray()).setup
            assertEquals("A".repeat(40), read.route(route.id)?.name)
            assertTrue(Backup.export(read, "1.0", 0, keys).decodeToString().contains("\"customName\""))
            assertNotEquals(route.name, read.route(route.id)?.name)
        }
    }
}
