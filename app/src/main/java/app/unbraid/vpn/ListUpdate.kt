package app.unbraid.vpn

import app.unbraid.data.Lists
import app.unbraid.data.Route
import app.unbraid.data.RuleImport
import app.unbraid.data.RuleList
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.Terms
import app.unbraid.data.list
import app.unbraid.data.listProblem
import io.nekohasekai.libbox.Libbox
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Reads downloaded lists and keeps them fresh. A list that can't be fetched or read leaves the saved one as it is. */
internal object ListUpdate {
    private const val DAY = 86_400_000L
    /** After a failure, the daily look waits this long before it asks for that list again. */
    private const val AGAIN = 3_600_000L
    private val failed = HashMap<String, Long>()

    /** What a server sent or a file held: sing-box's compiled format, its JSON, or plain names and addresses. */
    fun read(body: ByteArray): Terms = if (compiled(body)) RuleImport.decodedSrs(Libbox.readRuleList(body)) else RuleImport.list(body.toString(Charsets.UTF_8))

    fun compiled(body: ByteArray) = body.take(3) == "SRS".map { it.code.toByte() }

    /** Keeps [terms] as files on this phone. The engine reads the patterns first: it would refuse the whole setup over a bad one. */
    fun keep(terms: Terms): Lists.Kept {
        if (terms.regex.isNotEmpty()) {
            val rule = JsonObject(mapOf("domain_regex" to JsonArray(terms.regex.map(::JsonPrimitive)), "outbound" to JsonPrimitive("direct")))
            val check = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[$rule]}}"""
            require(runCatching { Libbox.checkConfig(check) }.isSuccess) { "A regular expression in this list can't be used. Remove or correct it." }
        }
        return Lists.put(terms.ruleSet(), terms.ipSet())
    }

    /** The routes a download can take now: those running, but for one given as a bare SOCKS address of another app. */
    fun routes(vpn: VpnState): List<Route> = if (vpn.phase != VpnState.Phase.On) emptyList()
        else UnbraidVpn.running?.let { s -> s.copy(testing = emptySet()).activeRoutes.filter { it.socks5 == null && it.id !in vpn.blocked } }.orEmpty()

    /** The route a list is downloaded through: its own choice while that exists, else the default. */
    fun via(s: Setup, l: RuleList) = l.via?.takeIf { s.route(it) != null } ?: s.defaultRoute

    /** Asks for list [id] again; true when what it holds changed. Throws with a sentence for the screen. */
    suspend fun refresh(store: Store, id: String): Boolean {
        val s = store.setup.value
        val l = s.lists.firstOrNull { it.id == id } ?: return false
        val url = l.url ?: return false
        val got = ListFetch.get(via(s, l), url, l.etag.takeIf { Lists.here(l) })
        val kept = got.body?.let { keep(read(it)) }
        val now = System.currentTimeMillis()
        // The list may have been renamed, or its address changed, while the download ran.
        val change = { cur: Setup -> cur.copy(lists = cur.lists.map {
            if (it.id != id || it.url != url) it
            else if (kept == null) it.copy(checked = now, etag = got.etag)
            else kept.list(id, it.name, url, it.ref, it.via, it.auto, got.etag, now)
        }) }
        change(store.setup.value).listProblem()?.let { error(it) }
        store.edit(change)
        return kept != null && kept.digest != l.digest
    }

    /** The lists to look at again today: updated by themselves, used by a rule that is on, and not looked at for a day. */
    internal fun due(s: Setup, now: Long): List<String> {
        val used = (s.saved + s.live).flatMap { p -> p.rules.filter { it.on }.map { it.list } }.toSet()
        return s.lists.filter { it.auto && it.url != null && it.id in used && now - it.checked >= DAY }.map { it.id }
    }

    /** The daily look, called by the service now and then while the VPN runs. */
    suspend fun daily(store: Store) {
        val now = System.currentTimeMillis()
        for (id in due(store.setup.value, now)) {
            val s = store.setup.value
            // One whose route isn't running waits for it, without counting as failed.
            if (now - (failed[id] ?: 0) < AGAIN || s.lists.none { it.id == id && ListFetch.resolver(via(s, it)) != null }) continue
            try { refresh(store, id); failed.remove(id) }
            catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { failed[id] = now }
        }
    }
}
