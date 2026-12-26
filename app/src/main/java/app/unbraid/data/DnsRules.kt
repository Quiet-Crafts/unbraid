package app.unbraid.data

import app.unbraid.vpn.Compiler
import app.unbraid.vpn.TsDns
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
     * Why [name] (as [canonical] gives it) answers every name there is on the internet, in the sheet's words; null when it
     * answers the home's own names. One label that is a public top-level ending answers every name ending in it, which is
     * never what a home network means: a longer ending ("example.com") is. Nothing else warns: a name under another
     * ending, or the home's own ("lan", "home.arpa"), is what a rule is for.
     */
    fun publicEnding(name: String): String? {
        if ('.' in name || !Sites.shares(name)) return null
        return "Every name ending in .$name would be answered by this server. Use a longer ending, such as example.$name, " +
            "unless that is what you want."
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
     * own via decides, not the order the home's tunnels are tried in for an app. "nb" is NetBird with Reach your NetBird
     * network on, its server at a private address, or none: NetBird answers itself. A tailnet rule ([all]) runs through
     * Tailscale while Reach your tailnet is on, or through the default route's tunnel while that has one ([unusable]: routes
     * that have none now).
     */
    fun placeable(rule: DnsRule, setup: Setup, unusable: Set<String> = emptySet()): Boolean {
        val h = setup.home
        if (rule.via == VIA_TAILNET) return h.tailscale
        if (record(rule)) return rule.via == VIA_NB && h.netbird && h.netbirdReady && !h.nbRefused
        val ip = rule.server.takeIf { server(it) == it } ?: return false
        return when (rule.via) {
            "ts" -> h.tailscale && reaches(ip, listOf(TAILNET) + h.subnets.mapNotNull(Compiler::canonical).filter(Compiler::isPrivate))
            VIA_NB -> h.netbird && h.netbirdReady && Compiler.isPrivate(ip)
            "wg" -> h.wg?.let { w -> routesAll(w) || reaches(ip, Compiler.homeCidrs(w)) } == true
            VIA_EXIT -> exit(setup, unusable) != null
            else -> false
        }
    }

    /** How a tailnet rule is asked: through Tailscale (the engine reaches its server there, or Tailscale answers itself), or through the default route's tunnel. */
    const val VIA_TAILNET = "tailnet"
    const val VIA_EXIT = "exit"
    /** Through NetBird: yours, or one of its own ([Home.nbDns]). */
    const val VIA_NB = "nb"
    /** One of NetBird's own records that can't be asked now ([app.unbraid.vpn.FakePool.ruled]): its names are refused, those under them are not. */
    const val VIA_NB_OFF = "nb-off"
    /** The tunnels a rule can go through: this phone's Tailscale, its NetBird, or its home WireGuard. */
    private val VIAS = setOf("ts", VIA_NB, "wg")

    /** Whether [r] goes through NetBird, yours or one of its own. */
    fun netbird(r: DnsRule) = r.via == VIA_NB || r.via == VIA_NB_OFF

    /** One of NetBird's own records, which it answers itself: it covers the names it is written with ([covers]), none under them. */
    fun record(r: DnsRule) = r.server.isEmpty() && netbird(r)

    /** Whether [r] answers [name]: its names and every name under them; a [record] only its own, and "*.dev.lan" the names under dev.lan. */
    fun covers(r: DnsRule, name: String) = if (r.names.startsWith("*.")) name.endsWith(r.names.drop(1)) else if (record(r)) name == r.names else Sites.under(name, r.names)

    /** Whether [r] answers everything a rule for [names] would: a [record] of that very name leaves the names under it. */
    fun overrides(r: DnsRule, names: String) = covers(r, names) && (!record(r) || r.names.startsWith("*."))

    /** How specific [r] is, the highest answering a name: the longest ending, and a [record] before a rule for the same one. */
    fun rank(r: DnsRule) = r.names.removePrefix("*.").length * 2 + if (record(r)) 1 else 0

    /** The server of a tailnet rule that Tailscale answers itself: its own resolver, the compiler's `dns-tailnet`. */
    const val TAILNET_DNS = QUAD_100

    /**
     * Every rule [s] runs, as the compiler emits them: your own, then the tailnet's ([Home.tsDns], only with "Use your
     * tailnet's rules" and Reach your tailnet on, and only a copy of the control server the app is set to). Yours wins:
     * a tailnet rule for names yours covers, the same ending or one under it, is left out. So is one never applied
     * (the root, a name only listed) and one for names the tailnet's own lookup rule answers (ts.net, the MagicDNS
     * domain [reported]) or an auto-generated reverse lookup (no resolvers): those stay as they were. An admin's explicit
     * reverse lookup (under in-addr.arpa or ip6.arpa with resolvers) is refused (no tunnel) so it never falls back to the
     * phone's DNS or the default route. A copy whose sign-in is in doubt (not
     * [TailnetDns.confirmed]) refuses every name it would have answered and asks no server at all. A tailnet rule asks the
     * first of its servers that can be used, in the admin's order: one the engine reaches through the tailnet, through
     * Tailscale; a public one through the default
     * route's tunnel, while that is a tunnel ([unusable]: routes that have none now); an IPv6 or named one outside the
     * tailnet is passed over. A damaged one ("") or a tailnet one the app can't use (IPv6, a name, another port) before
     * that, or none usable, refuses the names (no tunnel, as [FakePool] marks one): never a later public server.
     * Never throws: a bad copy only refuses names.
     * NetBird's own ([netbird]) are listed between yours and the tailnet's.
     */
    fun all(s: Setup, reported: String? = null, unusable: Set<String> = emptySet()) =
        s.prefs.dnsRules + netbird(s, unusable, reported) + fromTailnet(s, reported, unusable)

    private fun fromTailnet(s: Setup, reported: String?, unusable: Set<String>): List<DnsRule> {
        val copy = s.home.tsDns?.takeIf { s.prefs.tailnetDns && s.home.tailscale && TsDns.sameServer(s.home.tsControlUrl, it.controlUrl) } ?: return emptyList()
        val tsNames = listOfNotNull("ts.net", Compiler.tsSuffix(reported))
        return copy.routes.mapNotNull { r ->
            when {
                // Explicit reverse-lookup routes fail closed; auto-generated ones (no resolvers) stay skipped.
                TsDns.isReverse(r.names) -> DnsRule(r.names, "", "").takeIf { r.servers.isNotEmpty() }
                r.applies && r.names != "." && s.prefs.dnsRules.none { Sites.under(r.names, it.names) } && tsNames.none { Sites.under(r.names, it) } ->
                    tailnet(r, s, unusable, copy.confirmed).first
                else -> null
            }
        }
    }

    /**
     * NetBird's own rules as [all] runs them: with "Use your NetBird network's rules" and Reach your NetBird network on, but
     * for names a rule of yours or the tailnet's answers: a NetBird server never takes a name from either ([carved] ones
     * the tailnet's leaves). An explicit reverse lookup is refused, as a tailnet's is.
     */
    fun netbird(s: Setup, unusable: Set<String> = emptySet(), reported: String? = null): List<DnsRule> =
        if (!s.prefs.netbirdDns || !s.home.netbird || !s.home.netbirdReady) emptyList()
        else (carved(s, reported) to fromTailnet(s, reported, unusable)).let { (cut, ts) ->
            fun ends(r: TsDnsRoute) = r.names.removePrefix("*.")
            fun mine(n: String) = s.prefs.dnsRules.any { Sites.under(n, it.names) }
            val kept = s.home.nbDns.filter { r -> !mine(r.names) && ts.none { Sites.under(ends(r), it.names) && !(cut != null && Sites.under(cut, it.names) && Sites.under(ends(r), cut)) } }
            // The part of a rule the tailnet's leaves stays NetBird's; a wildcard record, which can't be cut, refuses it.
            val rest = cut?.takeIf { !mine(it) }?.let { c -> s.home.nbDns.filter { Sites.under(c, ends(it)) && (it.servers.isNotEmpty() || it.names.startsWith("*.")) }.maxByOrNull { ends(it).length }
                ?.takeIf { it !in kept }?.let { it.copy(names = c, servers = it.servers.ifEmpty { listOf(TsDnsServer("", true, false)) }) } }
            kept + listOfNotNull(rest)
        }.mapNotNull {
            if (TsDns.isReverse(it.names)) DnsRule(it.names, "", "") else if (it.applies) tailnet(it, s, unusable, !s.home.nbRefused, VIA_NB).first else null
        }

    /**
     * Why [tailnet] refuses a route's names: a sign-in in doubt, when the copy isn't confirmed and whose rules these are
     * can't be told; else a public server met while the default route has no tunnel ([noExit]); else a private one outside
     * the tailnet ([outside], the first); else no server the app can use (damaged, IPv6, a name, a port).
     */
    class Refused(val noExit: Boolean, val outside: String?, val signIn: Boolean = false)

    /**
     * Tailnet route [r] as [all] runs it: its rule ([DnsRule.via] "" refuses the names) and, when refused, why. An
     * unconfirmed copy ([confirmed] false) refuses every one of its routes: the tailnet may have reported them for
     * another sign-in. One of NetBird's ([via] [VIA_NB]) is read the same way, NetBird in Tailscale's place.
     */
    fun tailnet(r: TsDnsRoute, s: Setup, unusable: Set<String> = emptySet(), confirmed: Boolean = true, via: String = VIA_TAILNET): Pair<DnsRule, Refused?> {
        val signIn = if (confirmed) null else Refused(false, null, signIn = true)
        if (via == VIA_NB && r.servers.isEmpty()) return DnsRule(r.names, "", via) to signIn // a [record], refused as one ([placeable])
        if (signIn != null) return DnsRule(r.names, "", "") to signIn
        if (r.servers.isEmpty()) return DnsRule(r.names, TAILNET_DNS, via) to null
        var noExit = false
        var outside: String? = null
        for (x in r.servers) {
            val ip = resolver(x.addr) ?: if (x.addr.isEmpty() || x.tailnet || via == VIA_NB) break else continue
            if (x.tailnet) return DnsRule(r.names, ip, via) to null
            // A private server NetBird doesn't reach (now): its names are private too, so no later public one is asked them.
            if (Compiler.isPrivate(ip)) { outside = outside ?: ip; if (via == VIA_NB) break }
            else if (exit(s, unusable) != null) return DnsRule(r.names, ip, VIA_EXIT) to null
            else noExit = true
        }
        return DnsRule(r.names, "", "") to Refused(noExit, outside)
    }

    /** A tailnet resolver's address as one is told from another ("8.8.8.8" and "8.8.8.8:53" are the same); null when no rule can use it. */
    fun resolver(addr: String) = server(addr.trim().removeSuffix(":53"))

    /** The MagicDNS domain [reported] while the user hasn't let the tailnet answer it (Headscale): a tailnet rule above it leaves its names to their usual way. */
    fun carved(s: Setup, reported: String?) = Compiler.tsSuffix(reported)?.takeIf { it !in Compiler.tsDomains(s.home, reported) }

    /**
     * Whether [r], of the rules [all] gives for [s], is the tailnet's rather than yours or NetBird's. After a failed change
     * [app.unbraid.vpn.FakePool.ruled] holds the networks' rules among yours: one on a tunnel no rule of yours can have is told by its names.
     */
    fun tailnets(r: DnsRule, s: Setup, reported: String?, unusable: Set<String> = emptySet()) = when {
        r.via == VIA_TAILNET -> true
        r in s.prefs.dnsRules -> r.via !in VIAS && s.home.nbDns.none { it.names == r.names } && s.home.tsDns?.routes.orEmpty().any { it.names == r.names }
        else -> r !in netbird(s, unusable, reported)
    }

    /** The default route a tailnet rule's outside server is asked through; null when the default is Direct, Block or has no tunnel. */
    fun exit(s: Setup, unusable: Set<String> = emptySet()) = s.defaultRoute.takeIf { it != DIRECT && it != BLOCK && it !in unusable && s.route(it) != null }

    /** The rule that answers a name ([rule]), and whether its own tunnel can carry it ([placed] false: it refuses the name). */
    class Answer(val rule: DnsRule, val placed: Boolean)

    /**
     * The rule of [s] that answers [name], and whether it can run there, for everything that says where a name goes
     * without running the engine. The longest ending first, as the compiler emits the rules; null when no rule's names
     * cover [name], or when the tailnet's own lookup rule, or NetBird's, answers it first (a Headscale suffix under a rule's ending):
     * the compiler puts the tailnet's names ahead of every rule of yours. [reported] is the tailnet domain Tailscale gave.
     * [name] is read as [Sites.match] reads one: any case, a final dot or not.
     */
    fun answer(name: String, s: Setup, reported: String? = null): Answer? = name.lowercase().trimEnd('.').let { n ->
        if (s.home.tailscale && Compiler.tsDomains(s.home, reported).any { Sites.under(n, it) } || Compiler.nbAnswers(s.home, n)) null
        else all(s, reported).filter { covers(it, n) && carved(s, reported)?.takeIf { c -> tailnets(it, s, reported) && Sites.under(n, c) } == null }.maxByOrNull(::rank)?.let { Answer(it, placeable(it, s)) }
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
