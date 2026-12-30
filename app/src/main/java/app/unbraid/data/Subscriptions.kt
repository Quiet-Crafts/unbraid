package app.unbraid.data

import java.net.URI
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

@Serializable
data class Subscription(
    val id: String, val name: String, val url: String? = null, val via: String? = null, val auto: Boolean = false,
    val refreshed: Long = 0, val usage: PanelUsage? = null, val ignored: Set<String> = emptySet(),
) {
    val host get() = url?.let { URI(it).host }
    override fun toString() = "Subscription($id)"
}

/** The panel's label before numbering, the name we assigned and the key before local edits. */
@Serializable
data class PanelLink(val name: String, val assigned: String, val key: String, val gone: Boolean = false)

@Serializable
data class PanelUsage(val used: Long?, val total: Long?, val expire: Long?) {
    fun text(): String {
        fun gb(n: Long) = String.format(Locale.ROOT, "%.2f", n / 1073741824.0).trimEnd('0').trimEnd('.')
        val bytes = when {
            used != null && total != null -> "${gb(used)} of ${gb(total)} GB used"
            used != null -> "${gb(used)} GB used"
            total != null -> "${gb(total)} GB total"
            else -> null
        }
        val date = expire?.let { DateTimeFormatter.ofPattern("d MMMM yyyy", Locale.ENGLISH).withZone(ZoneId.systemDefault()).format(Instant.ofEpochSecond(it)) }
        return listOfNotNull(bytes, date?.let { "until $it" }).joinToString(", ")
    }
}

internal object Subscriptions {
    const val MAX = 16
    const val DAY = 86_400_000L

    fun due(sub: Subscription, now: Long, attempted: Long) =
        sub.auto && sub.url != null && sub.via != null && now - maxOf(sub.refreshed, attempted) >= DAY

    fun title(header: String?): String? {
        val raw = header?.trim() ?: return null
        val value = if (raw.startsWith("base64:", true)) runCatching {
            Base64.getDecoder().decode(raw.substringAfter(':').trim()).decodeToString(throwOnInvalidSequence = true)
        }.getOrNull() ?: return null else raw
        return value.trim().takeIf { it.isNotBlank() && it.length <= 128 && "://" !in it && Backup.safe(it, 128) == it }
    }

    fun usage(header: String?): PanelUsage? {
        if (header.isNullOrBlank()) return null
        val values = mutableMapOf<String, Long>()
        for (pair in header.split(';')) {
            val name = pair.substringBefore('=').trim().lowercase()
            if (name !in listOf("upload", "download", "total", "expire")) continue
            val n = pair.substringAfter('=', "").trim().toLongOrNull() ?: return null
            if (n < 0 || values.put(name, n) != null) return null
        }
        val up = values["upload"]
        val down = values["download"]
        val used = if (up == null && down == null) null else (up ?: 0L) + (down ?: 0L)
        val total = values["total"]?.takeIf { it > 0 }
        val expire = values["expire"]?.takeIf { it > 0 }
        if (used != null && used < 0 || expire != null && expire > 253402300799L) return null
        return PanelUsage(used, total, expire).takeUnless { used == null && total == null && expire == null }
    }

    /** The digest never depends on a generated label or on a password's printable form. */
    fun digest(s: OwnServer): String {
        val key = when (val k = Manual.linkKey(s)) {
            is SsProfile -> Json.encodeToString(SsProfile.serializer(), k)
            is String -> k
            else -> error("Choose a server link.")
        }
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(key.toByteArray()))
    }

    class ListRead(val lines: List<Manual.ServerLine>, val title: String?, val usage: PanelUsage?, val time: Long) :
        List<Manual.ServerLine> by lines

    fun member(line: Manual.ServerLine, id: String): OwnServer {
        val server = requireNotNull(line.server)
        return server.copy(sub = id, panel = PanelLink(line.panelName, server.name, digest(server)))
    }

    class Plan(
        val before: Setup, val next: Subscription, val added: List<OwnServer>, val changed: List<OwnServer>,
        val removed: List<OwnServer>, val kept: List<OwnServer>, val partial: Boolean,
    )

    private val hash = Regex("[A-Za-z0-9+/]{43}=")

    fun valid(sub: Subscription): Boolean {
        val usage = sub.usage
        return sub.name.isNotBlank() && sub.name.length <= 256 && "://" !in sub.name && Backup.safe(sub.name, 256) == sub.name &&
            (sub.url == null || runCatching { Manual.subscription(sub.url)?.toString() == sub.url }.getOrDefault(false)) &&
            (!sub.auto || sub.url != null && sub.via != null) && sub.refreshed >= 0 &&
            sub.ignored.all(hash::matches) && (usage?.expire ?: 0L) in 0L..253402300799L &&
            (usage?.used ?: 0L) >= 0 && (usage?.total ?: 0L) >= 0
    }

    fun valid(server: OwnServer, subs: List<Subscription>): Boolean {
        val link = server.panel ?: return server.sub == null
        return (server.relay != null || server.ss != null) && subs.any { it.id == server.sub } && hash.matches(link.key) &&
            listOf(link.name, link.assigned).all { it.length <= 256 && "://" !in it && Backup.safe(it, 256) == it }
    }

    /** Match all known keys before using a name. Numbered duplicates must never look unique. */
    fun plan(setup: Setup, sub: Subscription, read: ListRead): Plan {
        val old = setup.servers.filter { it.sub == sub.id }
        val active = read.lines.filter { it.problem == null && it.server != null }
        require(active.isNotEmpty()) { "No readable servers. Check the subscription address." }
        val partial = read.any { it.server == null }
        val known = old.associateBy { it.panel?.key ?: digest(it) }
        val labels = old.groupBy { it.panel?.name ?: it.name }
        val counts = read.groupingBy { it.panelName }.eachCount()
        val unknownLabel = read.any { it.server == null && it.panelName.isBlank() }
        val incoming = active.associateBy { digest(it.server!!) }.filterKeys { it !in sub.ignored }
        val matched = incoming.keys.mapNotNullTo(mutableSetOf()) { known[it]?.id }
        val reserved = setup.servers.associate { it.id to it.name }.toMutableMap()
        val matches = incoming.mapValues { (key, line) ->
            val server = line.server!!
            val name = line.panelName
            val previous = known[key] ?: labels[name]?.singleOrNull()?.takeIf {
                // Generated names and names cut to the display limit cannot identify a replacement.
                !unknownLabel && name.isNotBlank() && graphemes(name) < 40 && name != (server.relay?.kind ?: "Shadowsocks") &&
                    name != server.ss?.server && name != it.ss?.server && counts[name] == 1 && it.id !in matched &&
                    it.relay?.protocol == server.relay?.protocol && it.ss?.shadowTls == server.ss?.shadowTls
            }
            if (previous != null) {
                matched += previous.id
                val was = previous.panel
                if (was != null && was.name != name && previous.name == was.assigned) reserved.remove(previous.id)
            }
            previous
        }
        val missing = if (partial) emptyList() else old.filter { it.id !in matched }
        val (kept, removed) = missing.partition { s -> setup.routes.any { it.own == s.id || s.id in it.spares } }
        removed.forEach { reserved.remove(it.id) }
        val names = reserved.values.toMutableSet()
        val changed = mutableListOf<OwnServer>()
        val added = mutableListOf<OwnServer>()
        val taken = setup.servers.mapTo(mutableSetOf()) { it.id }
        val others = Manual.relayKeys(setup.servers.filter { it.sub != sub.id })
        for ((key, line) in incoming) {
            val server = line.server!!
            val name = line.panelName
            val previous = matches[key]
            if (previous == null && Manual.linkKey(server)!! in others) continue
            val was = previous?.panel
            val assigned = if (was != null && name == was.name) was.assigned else Manual.serverName(name, names)
            val display = if (previous != null && was != null && previous.name != was.assigned) previous.name else assigned
            // Only a profile changed since the last panel key has local connection settings to carry over.
            val edited = previous?.takeIf { !it.keyless && digest(it) != was?.key }
            val relay = server.relay?.let { p ->
                val prior = edited?.relay ?: return@let p
                val fp = prior.fingerprint
                val tuned = if (fp != p.fingerprint && fp in Manual.fingerprints(p)) p.withFingerprint(fp) else p
                tuned.copy(split = prior.split?.takeIf { Manual.canSplit(tuned) }, mux = prior.mux?.takeIf { tuned.canMux })
            }?.copy(name = display)
            val ss = server.ss?.let { p ->
                val prior = edited?.ss ?: return@let p
                p.copy(mux = prior.mux, shadow = p.shadow?.let { it.copy(fingerprint = prior.shadow?.fingerprint ?: it.fingerprint) })
            }?.copy(name = display)
            relay?.let { Manual.relayOutbound("", it) }
            ss?.let { Manual.ssOutbound("", it) }
            val updated = (previous ?: server).copy(relay = relay, ss = ss, keyless = false, sub = sub.id, panel = PanelLink(name, assigned, key))
            if (previous == null) {
                val id = generateSequence(line.number) { it + 1 }.map { "s${read.time.toString(36)}-$it" }.first { taken.add(it) }
                added += updated.copy(id = id)
            } else if (updated != previous) changed += updated
        }
        require(setup.servers.size - removed.size + added.size <= Backup.MAX_EACH) { "Remove some saved servers before refreshing." }
        val next = sub.copy(name = read.title ?: sub.name, usage = read.usage, refreshed = read.time)
        val plan = Plan(setup, next, added, changed, removed, kept, partial)
        val after = apply(setup, plan)
        for (r in setup.routes) if (r.via != null && setup.viaProblem(r) == null) {
            after.viaProblem(r)?.let { throw IllegalArgumentException("Can't refresh this list. $it.") }
        }
        return plan
    }

    /** Apply only what was previewed. All route copies move in the same store edit. */
    fun apply(s: Setup, plan: Plan): Setup {
        require(s.servers == plan.before.servers && s.routes == plan.before.routes && s.subscriptions == plan.before.subscriptions) {
            "The saved servers or routes changed. Refresh again."
        }
        val changed = plan.changed.associateBy { it.id }
        val kept = plan.kept.associateBy { it.id }
        val removed = plan.removed.mapTo(mutableSetOf()) { it.id }
        return s.copy(subscriptions = s.subscriptions.map { if (it.id == plan.next.id) plan.next else it },
            servers = s.servers.filterNot { it.id in removed }.map { server ->
                changed[server.id] ?: kept[server.id]?.let { it.copy(panel = it.panel?.copy(gone = true)) } ?: server
            } + plan.added,
            routes = s.routes.map { r -> changed[r.own]?.let { r.copy(relay = it.relay, ss = it.ss, keyless = false) } ?: r })
    }
}
