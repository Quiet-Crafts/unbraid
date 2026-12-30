package app.unbraid.vpn

import app.unbraid.data.Held
import app.unbraid.data.ListTerms
import app.unbraid.data.ListText
import app.unbraid.data.Lists
import app.unbraid.data.Route
import app.unbraid.data.RuleImport
import app.unbraid.data.RuleList
import app.unbraid.data.Setup
import app.unbraid.data.Store
import app.unbraid.data.Terms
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

    /** [terms] as a list's files hold them. The engine reads the patterns first: it would refuse the whole setup over a bad one. */
    fun held(terms: Terms): Held {
        if (terms.regex.isNotEmpty()) {
            val rule = JsonObject(mapOf("domain_regex" to JsonArray(terms.regex.map(::JsonPrimitive)), "outbound" to JsonPrimitive("direct")))
            val check = """{"outbounds":[{"type":"direct","tag":"direct"}],"route":{"rules":[$rule]}}"""
            require(runCatching { Libbox.checkConfig(check) }.isSuccess) { "A regular expression in this list can't be used. Remove or correct it." }
        }
        val text = ListText(terms.ruleSet(), terms.ipSet(), terms.noResolve && terms.ip.isNotEmpty())
        return Held(text, requireNotNull(ListTerms.of(text)) { "This list has no names or addresses that can be used here." })
    }

    /** The routes a download can take now: those running, but for one given as a bare SOCKS address of another app. */
    fun routes(vpn: VpnState): List<Route> = if (vpn.phase != VpnState.Phase.On) emptyList()
        else UnbraidVpn.running?.let { s -> s.copy(testing = emptySet()).activeRoutes.filter { it.socks5 == null && it.id !in vpn.blocked } }.orEmpty()

    /** [routes], and those of [offered] nothing uses, which can be started for a download. Not a Tailscale or NetBird exit: another in use would give way to it. */
    fun choices(vpn: VpnState, offered: List<Route>): List<Route> {
        if (vpn.phase != VpnState.Phase.On) return emptyList()
        val used = UnbraidVpn.running?.copy(testing = emptySet())?.activeRoutes.orEmpty().mapTo(HashSet()) { it.id }
        return routes(vpn) + offered.filter { it.id !in used && it.socks5 == null && !it.meshExit && !it.keyless }
    }

    /** The route a list is downloaded through; null while the user has to pick one. */
    fun via(s: Setup, l: RuleList) = l.via?.takeIf { s.route(it) != null }

    /** What asking for [list] again brought; [held] is null when the saved copy still matches. */
    internal class Got(val list: RuleList, val etag: String?, val held: Held?)

    private suspend fun ask(store: Store, l: RuleList, via: String): Got {
        val got = ListFetch.get(via, l.url!!, l.etag.takeIf { store.lists.has(l) })
        // The catalogue's files don't say no-resolve: there it came with the rule. Any other list says it itself.
        return Got(l, got.etag, got.body?.let { b -> held(read(b).let { if (l.ref != null) it.copy(noResolve = l.noResolve) else it }) })
    }

    private fun RuleList.sameDownload(other: RuleList) = id == other.id && digest == other.digest &&
        etag == other.etag && checked == other.checked && url == other.url && via == other.via

    /** [s] with what [got] brought, if the list's download is still the one that was asked for. */
    internal fun put(s: Setup, got: Got, now: Long): Setup {
        val l = got.list
        if (s.lists.none { it.sameDownload(l) }) return s
        return s.copy(lists = s.lists.map {
            if (it.id != l.id) it
            else got.held?.list(l.id, it.name, l.url, it.ref, it.via, it.auto, got.etag, now) ?: it.copy(checked = now, etag = got.etag)
        })
    }

    /** Asks for list [id] again. True if its contents changed or were missing, null if the download has been superseded. */
    suspend fun refresh(store: Store, id: String): Boolean? {
        val s = store.setup.value
        val l = s.lists.firstOrNull { it.id == id && it.url != null } ?: return null
        val had = store.lists.has(l)
        val got = try {
            ask(store, l, via(s, l) ?: error("Choose the route to download it through."))
        } catch (e: kotlinx.coroutines.CancellationException) { throw e }
        catch (e: Exception) {
            if (store.setup.value.lists.none { it.sameDownload(l) }) return null
            throw e
        }
        val now = System.currentTimeMillis()
        val current = store.setup.value
        val next = put(current, got, now)
        if (next === current) return null
        Lists.tooMany(next)?.let { error(it) }
        var applied: Boolean? = null
        val saved = store.update(listOfNotNull(got.held?.text)) { before ->
            val result = put(before, got, now)
            applied = result !== before
            result
        }
        if (applied == false || applied == null && store.setup.value.lists.none { it.sameDownload(l) }) return null
        check(saved) { "Couldn't save this list on this phone." }
        return got.held != null && (!had || got.held.text.digest != l.digest)
    }

    /** The lists to look at again today: updated by themselves, used by a rule that is on, and not looked at for a day. */
    internal fun due(s: Setup, now: Long): List<String> {
        val used = (s.saved + s.live).flatMap { p -> p.rules.filter { it.on }.map { it.list } }.toSet()
        return s.lists.filter { it.auto && it.url != null && it.id in used && now - it.checked >= DAY }.map { it.id }
    }

    /** The daily look, called by the service now and then while the VPN runs. What came is saved together, up to a download's size at a time: a list in use that changed starts the engine again. */
    suspend fun daily(store: Store) {
        val now = System.currentTimeMillis()
        val came = ArrayList<Got>()
        fun save() {
            if (came.isEmpty()) return
            val all = came.toList()
            came.clear()
            val saved = store.update(all.mapNotNull { it.held?.text }) { all.fold(it) { cur, g -> put(cur, g, now) } }
            all.forEach { if (saved) failed.remove(it.list.id) else failed[it.list.id] = now }
        }
        for (id in due(store.setup.value, now)) {
            val s = store.setup.value
            val l = s.lists.firstOrNull { it.id == id } ?: continue
            // One whose route isn't running, or was removed, waits for it, without counting as failed.
            val via = via(s, l)?.takeIf { ListFetch.resolver(it) != null } ?: continue
            if (now - (failed[id] ?: 0) < AGAIN) continue
            try {
                val got = ask(store, l, via)
                if (Lists.tooMany((came + got).fold(store.setup.value) { cur, g -> put(cur, g, now) }) == null) came += got else failed[id] = now
            } catch (e: kotlinx.coroutines.CancellationException) { throw e }
            catch (_: Exception) { failed[id] = now }
            if (came.sumOf { it.held?.text?.bytes ?: 0 } >= ListFetch.LIMIT) save()
        }
        save()
    }
}
