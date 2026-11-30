package app.unbraid

import app.unbraid.data.DISGUISE_OPT
import app.unbraid.data.Location
import app.unbraid.data.Route
import app.unbraid.data.Server
import app.unbraid.data.Setup
import app.unbraid.data.SsHop
import app.unbraid.data.WgLink
import app.unbraid.data.WgPeer
import app.unbraid.vpn.Health
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class MullvadHealthWitnessTest {
    private val server = Server("Relay", "relay.example", "198.51.100.2", "public", 0)
    private val peer = WgPeer("Relay", "private", listOf("10.64.0.2/32"), "public", endpoint = "198.51.100.2:51820", allowedIps = listOf("0.0.0.0/0"))
    private val hop = SsHop("192.0.2.2", 51900, "aes-256-gcm", "fixture")
    private val onePair = WgLink(server, peer, ss = hop, ssCandidates = listOf(hop))

    private fun setup(vararg routes: Route, disguised: Boolean = true) = Setup(
        routes = routes.toList(), opts = if (disguised) mapOf("mullvad" to mapOf(DISGUISE_OPT to "shadowsocks")) else emptyMap(),
    )

    @Test fun automaticAndSinglePairPinsCanUseTheMullvadWitness() {
        val auto = Route("auto", Location("mullvad"))
        val country = Route("country", Location("mullvad", countryCode = "NL"))
        val single = Route("single", Location("mullvad", pinned = server))
        val multiple = Route("multiple", Location("mullvad", pinned = server))
        val groups = mapOf<String?, List<String>>("a" to listOf(auto.id), "c" to listOf(country.id),
            "s" to listOf(single.id), "m" to listOf(multiple.id))
        val links = mapOf(auto.id to onePair, country.id to onePair, single.id to onePair,
            multiple.id to onePair.copy(ssCandidates = listOf(hop, hop.copy(port = 51901))))
        val running = setup(auto, country, single, multiple)
        assertEquals(setOf("a", "c", "s", "m"), Health.mullvadWitnessTags(running, groups, links))
        assertEquals(setOf("m"), Health.mullvadPinnedTags(running, groups, links))
    }

    @Test fun mullvadEvidenceAllowsAQuickFailureStreakWithoutBlamingAnotherProvider() = runBlocking {
        val groups = mapOf<String?, List<String>>("auto" to listOf("m"), "other" to listOf("o"))
        val running = setup(Route("m", Location("mullvad")), Route("o", Location("ivpn")))
        val links = mapOf("m" to onePair, "o" to onePair)
        val witness = Health.mullvadWitnessTags(running, groups, links)
        val mullvad = setOf("auto")
        var streak = Health.Streak()
        for ((index, now) in listOf(1_000L, 11_000L, 21_000L, 61_000L).withIndex()) {
            val attempted = if (index == 0) groups.keys.filterNotNull().toSet() else mullvad
            assertEquals(mullvad to mullvad, Health.blameWithProvider(attempted, attempted, witness, { false }, { true }))
            streak = Health.next(streak, ok = false, now = now)
        }
        assertTrue(Health.dead(streak, 61_000L))
        assertTrue(Health.mullvadPinnedTags(running, groups, links).isEmpty())
    }

    @Test fun mixedAndPlainTunnelsDoNotUseTheMullvadWitness() {
        val auto = Route("auto", Location("mullvad"))
        val other = Route("other", Location("ivpn"))
        val groups = mapOf<String?, List<String>>("mixed" to listOf(auto.id, other.id), "empty" to emptyList())
        val links = mapOf(auto.id to onePair, other.id to onePair)
        assertTrue(Health.mullvadWitnessTags(setup(auto, other), groups, links).isEmpty())
        val alone = mapOf<String?, List<String>>("auto" to listOf(auto.id))
        assertTrue(Health.mullvadWitnessTags(setup(auto, disguised = false), alone, links).isEmpty())
        assertTrue(Health.mullvadWitnessTags(setup(auto), alone, mapOf(auto.id to onePair.copy(ss = null))).isEmpty())
    }
}
