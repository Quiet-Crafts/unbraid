package app.unbraid.data

import app.unbraid.vpn.Compiler

/**
 * Wi-Fi Calling servers the user added by name ([Prefs.callingNames]), for a carrier whose server the compiler doesn't recognise
 * ([Compiler.CARRIERS], [Compiler.GATEWAY]). Each gets its real address, for that exact name only.
 */
object CallingNames {
    const val MAX = 10
    /** As many characters a sheet takes: past the longest name, so a pasted one is refused rather than cut short. */
    const val TYPED = 300
    private const val FULL = "Enter a full server name, like wifi.carrier.example"
    private val PATTERN = Regex(Compiler.GATEWAY)

    /** Whether unbraid gives [name] its real address without the user's help. */
    fun known(name: String) = Compiler.CARRIERS.any { Sites.under(name, it) } || PATTERN.containsMatchIn(name)

    /** Names Tailscale signs in and answers at: a real address would take away the way they are recognised by. */
    private fun tailscales(name: String) = listOf("tailscale.com", "tailscale.io", "ts.net").any { Sites.under(name, it) }

    /** [raw] as it is kept: lower case, no final dot; null when it is no full server name, or not in plain letters. */
    fun clean(raw: String): String? = raw.takeIf { r -> r.all { it.code < 128 } }?.let(DnsRules::canonical)
        ?.takeIf { '.' in it && Sites.stored(it) && !Sites.under(it, "localhost") && !Sites.under(it, "arpa") }

    /** What the field keeps of [raw]: runs of spaces as one, so a long paste is refused for what it is, never cut to a name that fits. */
    fun typed(raw: String) = raw.trim().replace(Regex("\\s+"), " ").take(TYPED)

    /** Why [raw] can't be added next to [names] ([editing]: the one it replaces), in the sheet's words; null when it can, or while nothing is typed. */
    fun error(raw: String, names: List<String>, editing: String? = null): String? {
        val t = raw.trim()
        if (t.isEmpty()) return null
        if (t.any { it.isWhitespace() || it == ',' || it == ';' }) return "Add one server name at a time"
        if (Filters.IPV4.matches(t) || t.count { it == ':' } > 1 && t.all { it in "0123456789abcdefABCDEF:.[]%" }) return "Enter the server's name. Its address can change"
        if (t.length > 254) return "This server name is too long"
        val name = clean(t) ?: return FULL
        return when {
            name == editing -> null
            tailscales(name) -> "This name is Tailscale's, not a carrier's"
            name in names -> "You've already added this name"
            known(name) -> "unbraid already recognises this name, so there's no need to add it"
            editing == null && names.size >= MAX -> "You've added $MAX names. Remove one to add another"
            else -> null
        }
    }

    /** [names] with [raw] added, or in place of [editing]; unchanged when it can't be ([error]) or [editing] is gone. */
    fun with(names: List<String>, raw: String, editing: String? = null): List<String> {
        val name = clean(raw)?.takeIf { error(raw, names, editing) == null } ?: return names
        return if (editing == null) names + name else names.map { if (it == editing) name else it }
    }

    /** The host of the user's own Tailscale server, which keeps its stand-in. */
    fun server(s: Setup): String? = s.home.tsControlUrl?.let { app.unbraid.vpn.TsLogin.control(it)?.host }

    /** Whether a saved setup may hold [names]. */
    fun validStored(names: List<String>) = names.size <= MAX && names.distinct().size == names.size && names.all { clean(it) == it && !tailscales(it) }

    /** Why [name] doesn't get its real address in [s], as its row says it; null when it does. In the compiler's order: a block, other answers, your Tailscale server, a website's route. */
    fun held(name: String, s: Setup, reported: String? = null): String? {
        val sites = Sites.applied(s, reported = reported)
        val site = Sites.match(name, sites.keys)
        return when {
            site != null && sites[site] == BLOCK -> "Your rule for $site blocks this name"
            DnsRules.answer(name, s, reported)?.let { it.rule.names == name && DnsRules.record(it.rule) } == true -> "Not used: a NetBird record comes first"
            else -> Sites.off(name, null, s, reported)?.let { "Not used: ${it.why}" }
                ?: "Not used: this is your Tailscale server".takeIf { s.tailscale && name == server(s) }
                ?: site?.takeUnless(Sites::wide)?.let { "Your rule for $it comes first" }
        }
    }
}
