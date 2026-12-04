package app.unbraid.data

import app.unbraid.vpn.Compiler
import java.net.IDN

/**
 * The user's own DNS rules ("names ending in lan are answered by 192.168.1.1 through Tailscale"): how a rule's name and
 * server are written, which names and servers can never have one, and what a saved setup may hold. Pure: nothing here
 * reads a setup or the engine, and nothing about a lookup is decided here.
 */
object DnsRules {
    /** As many rules as a saved setup keeps. */
    const val MAX = 32
    /** A label as a rule keeps it: lower case letters, digits and hyphens, not starting or ending with a hyphen. */
    private val LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
    /** What ends a name: a full stop, and the ideographic and fullwidth ones a name is written with beside CJK text. */
    private const val FULL_STOPS = ".\u3002\uFF0E\uFF61"
    /** Tailscale's own resolver: the phone's way to the tailnet, so a rule may never point at it. */
    private const val QUAD_100 = "100.100.100.100"
    private const val BROADCAST = "255.255.255.255"
    /** The tunnels a rule can go through: this phone's Tailscale, or its home WireGuard. */
    private val VIAS = setOf("ts", "wg")

    /**
     * [name] as a rule keeps it: trimmed, lower case, one trailing full stop gone (the ideographic and fullwidth ones
     * too), international names in their ASCII form ("bücher.lan" → "xn--bcher-kva.lan", which stays as it is). One label
     * or more, so "lan", "home.arpa" and "corp.example.net" are all names. Null when it is no name: nothing, a label of
     * 64 characters, a name over 253, a leading or trailing hyphen, an encoded label that isn't one.
     */
    fun canonical(name: String): String? {
        val written = name.trim()
        val bare = if (written.isNotEmpty() && written.last() in FULL_STOPS) written.dropLast(1) else written
        val t = runCatching { IDN.toASCII(bare.lowercase()) }.getOrNull() ?: return null
        return t.takeIf { it.length <= 253 && it.split('.').all(LABEL::matches) }
    }

    /**
     * Why [name] (as [canonical] gives it) can never have a rule of its own, in the sheet's words; null when it can. The
     * root would be every name there is, this phone's own names are never looked up, a tailnet's names are Tailscale's to
     * answer, and a name under arpa is a lookup of an address — but for the home's own, "home.arpa".
     */
    fun refusal(name: String): String? = when {
        name.isEmpty() || name == "." -> "A rule for every name there is can't be made. Add a name ending, such as lan"
        Sites.under(name, "localhost") -> "This phone's own names are never looked up, so no rule can answer them"
        Sites.under(name, "ts.net") -> "Your tailnet's names are answered through Tailscale already"
        Sites.under(name, "arpa") && !Sites.under(name, "home.arpa") -> "A name under arpa is a lookup of an address, not a name a rule answers"
        else -> null
    }

    /**
     * The IPv4 address in [raw] as a rule keeps it; null when it can't be the one that answers, as a rule's server is
     * reached by address alone. Never Tailscale's own resolver, nor an address that answers nothing or has no single
     * owner (0/8, 127/8, multicast, broadcast).
     */
    fun server(raw: String): String? {
        val t = raw.trim()
        if (!Filters.IPV4.matches(t)) return null
        val first = t.substringBefore('.').toInt()
        return t.takeUnless { it == QUAD_100 || it == BROADCAST || first == 0 || first == 127 || first in 224..239 }
    }

    /**
     * Whether [rules] is a list a saved setup may hold: no more than [MAX], each name already as [canonical] writes it and
     * none that [refusal] refuses, each server as [server] gives it, a tunnel unbraid has, and no ending twice (the first
     * rule's would silently win).
     */
    fun validStored(rules: List<DnsRule>) = rules.size <= MAX && rules.distinctBy { it.names }.size == rules.size &&
        rules.all { it.via in VIAS && canonical(it.names) == it.names && refusal(it.names) == null && server(it.server) == it.server }

    /**
     * Whether [rule] can run in [setup]: its own tunnel is there, and its server is reached through that tunnel. "ts" is
     * Tailscale with Reach your tailnet on (the compiler's `homeTs`); its server lies in the tailnet, Tailscale's own
     * resolver aside, or in a private home subnet. "wg" is the home WireGuard, and its server in that peer's own ranges, or
     * anywhere when the peer routes every address. Never another tunnel that happens to cover the same address: a rule's
     * own via decides, not the order the home's tunnels are tried in for an app.
     */
    fun placeable(rule: DnsRule, setup: Setup): Boolean {
        val ip = rule.server.takeIf { server(it) == it } ?: return false
        val h = setup.home
        return when (rule.via) {
            "ts" -> h.tailscale && reaches(ip, listOf(TAILNET) + h.subnets.mapNotNull(Compiler::canonical).filter(Compiler::isPrivate))
            "wg" -> h.wg?.let { w -> routesAll(w) || reaches(ip, Compiler.homeCidrs(w)) } == true
            else -> false
        }
    }

    /** The rule that answers a name ([rule]), and whether its own tunnel can carry it ([placed] false: it refuses the name). */
    class Answer(val rule: DnsRule, val placed: Boolean)

    /**
     * The rule of [s] that answers [name], and whether it can run there, for everything that says where a name goes
     * without running the engine. The longest ending first, as the compiler emits the rules; null when no rule's names
     * cover [name], or when the tailnet's own lookup rule answers it first (a Headscale suffix under a rule's ending):
     * the compiler puts the tailnet's names ahead of every rule of yours. [reported] is the tailnet domain Tailscale gave.
     * [name] is read as [Sites.match] reads one: any case, a final dot or not.
     */
    fun answer(name: String, s: Setup, reported: String? = null): Answer? = name.lowercase().trimEnd('.').let { n ->
        if (s.home.tailscale && Compiler.tsDomains(s.home, reported).any { Sites.under(n, it) }) null
        else s.prefs.dnsRules.filter { Sites.under(n, it.names) }.maxByOrNull { it.names.length }?.let { Answer(it, placeable(it, s)) }
    }

    /** The one range Tailscale always carries: an address in it is reached through the tailnet, an app's or a rule's. */
    private const val TAILNET = "100.64.0.0/10"

    /** Whether IPv4 address [ip] lies inside one of [ranges]. */
    private fun reaches(ip: String, ranges: List<String>): Boolean {
        val a = Compiler.ipv4(ip)?.first ?: return false
        return ranges.any { r -> Compiler.ipv4(r)?.let { (b, len) -> (a xor b) shr (32 - len) == 0L } == true }
    }

    /** Whether [p] sends every address through its peer ("0.0.0.0/0", or the two halves that add up to it). */
    private fun routesAll(p: WgPeer) = p.allowedIps.mapNotNull(Compiler::canonical).let { c ->
        "0.0.0.0/0" in c || "0.0.0.0/1" in c && "128.0.0.0/1" in c
    }
}
