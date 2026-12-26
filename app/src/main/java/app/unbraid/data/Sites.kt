@file:OptIn(SavedSites::class)

package app.unbraid.data

import app.unbraid.vpn.Compiler
import java.net.IDN
import java.text.Normalizer

/**
 * The websites as saved ([Setup.sites], [Profile.sites]), whether or not their rule applies now. Reading them needs this
 * opt-in, so a count or a label can't go by them unseen: those go by [Sites.applied]. Routes in use go by them as saved
 * ([Setup.activeRoutes]).
 */
@RequiresOptIn("These are the websites as saved; what applies now is Sites.applied", RequiresOptIn.Level.ERROR)
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.PROPERTY)
annotation class SavedSites

/** Websites with a route of their own ([Setup.sites]): how an address is written, and how many a profile holds. */
object Sites {
    /** Measured 2026-12-18: the engine and screens stay smooth far beyond this; 20 full profiles make a backup of about 4.7 MB ([Backup.MAX]). */
    const val MAX = 5000
    /** [MAX] as people read it: "5,000". */
    val MAX_TEXT = String.format(java.util.Locale.ROOT, "%,d", MAX)
    /** The longest text the Add website sheet reads: longer is refused whole, never cut into another address. */
    const val PASTE = 2000
    private val LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")
    private val SCHEME = Regex("^[A-Za-z][A-Za-z0-9+.\\-]*:/+")
    private val TWO_MARKS = Regex("\\p{M}\\p{M}")
    private const val NOT_A_NAME = "That isn't a website address. Try one like example.com"
    private const val ADDRESS = "An IP address can't have a rule. Add the website's name"
    private const val LETTERS = "unbraid can't spell this name's letters the way browsers do. Use the form that starts with xn-- instead"

    /**
     * The Public Suffix List's ICANN section, its rules of two labels or more in ASCII form: endings registries hand out to
     * unrelated owners ("co.uk", "gov.au"); "*.x" makes every name one label under x such an ending, "!y" takes y back out
     * of a "*." rule. Its last line gives the number of rules: a file that is missing, cut short or damaged reads as null,
     * and then no new website is accepted ([refusal]).
     */
    private val LINES by lazy { runCatching { Sites::class.java.getResourceAsStream("/shared_suffixes.txt")!!.bufferedReader().readLines() }.getOrNull() }
    private val SHARED by lazy { rules(LINES) }
    /** The last label of every rule of the list ("com", "bank", "ck" from "*.ck"), on one line of that file; null when the file is damaged. */
    private val ONE_LABEL by lazy { LINES?.takeIf { SHARED != null }?.firstNotNullOfOrNull { it.substringAfter("// ONE LABEL: ", "").ifEmpty { null } }?.split(' ')?.toHashSet() }

    /** Whether many unrelated websites share the ending [name], or that can't be told. */
    fun shares(name: String) = if ('.' in name) SHARED?.let { shared(name, it) } ?: true else ONE_LABEL?.contains(name) ?: true

    /** The rules in [lines] of that file, or null unless they are all there (as many as its last line says, and more than 5,000). */
    internal fun rules(lines: List<String>?): Set<String>? =
        lines?.filter { it.isNotBlank() && !it.startsWith("//") }?.toHashSet()?.takeIf { lines.lastOrNull() == "// RULES: ${it.size}" && it.size > 5000 }
    private const val UNCHECKED = "unbraid can't check website names right now, so it can't add one. Reinstall unbraid to fix this"

    /** [name] is an ending many websites share, or holds a whole level of them ("*.kawasaki.jp" for kawasaki.jp), so a rule for it would cover them all. */
    private fun shared(name: String, rules: Set<String>) = name in rules || "*.$name" in rules || "*.${name.substringAfter('.')}" in rules && "!$name" !in rules

    /**
     * The address in [raw] as a rule keeps it, from what people type or paste ("https://www.Example.com/page" →
     * "example.com"): the name alone, lower case, international names in their ASCII form. Leading "www." is dropped
     * unless what remains is a single label or shared ending, or the list of shared endings is unavailable. A rule covers
     * the name and every name under it. Null when it names no website: no dot, an IP address, or characters no name has.
     * What a saved setup may hold; what a new one may be is [refusal]'s to say.
     */
    fun clean(raw: String): String? = read(raw).first

    /** Why [raw] can't be added as a website, in the Add website sheet's words; null when it can. Beyond what [clean] refuses: names no rule could ever work for, and endings many websites share. */
    fun refusal(raw: String, endings: Set<String>? = SHARED): String? {
        val (name, why) = read(raw)
        if (name == null) return why
        never(name)?.let { return "$name is $it, so unbraid can't give it a rule" }
        val rules = endings ?: return UNCHECKED
        return if (shared(name, rules)) "$name is a shared ending: many unrelated websites end in it, so one rule would cover them all. Add one website under it instead" else null
    }

    /** Whether a saved website is an ending many websites share, using the same list as [refusal]. */
    internal fun sharedEnding(name: String) = SHARED?.let { shared(name, it) } == true

    /** What [name] is when no website rule can ever work for it: no connection is ever made to it by name. */
    private fun never(name: String) = when {
        under(name, "localhost") -> "this phone itself"
        under(name, "arpa") && !under(name, "home.arpa") -> "a lookup of an address, not a website"
        else -> null
    }

    /**
     * Why a website's rule doesn't apply now, in its row's words: one of the engine's earlier lookup rules answers the
     * name itself, so no connection carries a name a website rule
     * could match: the tailnet's while Reach your tailnet is on ([By.TAILNET]), one of your own DNS rules' ([By.RULE]),
     * NetBird's ([By.NETBIRD]), the local network's while it bypasses the VPN ([By.LOCAL]). The compiler's own domains, from its own functions.
     */
    class Off(val by: By, val why: String) { enum class By { TAILNET, NETBIRD, RULE, LOCAL } }

    /**
     * The one decision whether website [name], set to route [id], applies now;
     * null when it does. A block always applies: it refuses the lookup before every other rule. A blocked website above
     * it never stops it: the most specific rule wins. [reported] is the tailnet
     * domain Tailscale gave, which a Headscale tailnet's own domain needs: without it only what holds whatever Tailscale
     * reports counts (all of ts.net on Tailscale's own server, local names), so it never leaves out more than the compiler.
     */
    fun off(name: String, id: String?, s: Setup, reported: String? = null): Off? {
        if (id == BLOCK) return null
        val ruled = DnsRules.answer(name, s, reported)
        return when {
            s.home.tailscale && Compiler.tsDomains(s.home, reported).any { under(name, it) } ->
                Off(Off.By.TAILNET, if (Compiler.officialTs(s.home)) "Tailscale answers ts.net names while Reach your tailnet is on" else "your tailnet answers this name while Reach your tailnet is on")
            Compiler.nbAnswers(s.home, name) -> Off(Off.By.NETBIRD, "NetBird answers this name while Reach your NetBird network is on")
            // One of NetBird's records answers that name alone: the names under it keep the website's rule.
            ruled != null && DnsRules.overrides(ruled.rule, name) -> Off(Off.By.RULE, "a DNS rule answers this name (names ending in ${ruled.rule.names.removePrefix("*.")})")
            s.prefs.lan && Compiler.LOCAL_NAMES.any { under(name, it) } -> Off(Off.By.LOCAL, "your network answers this name while Local network bypasses the VPN is on")
            else -> null
        }
    }

    /**
     * The websites of [sites] whose rule applies now ([off]). The compiler, protection, statistics and applied counts go
     * by it; the routes in use ([Setup.activeRoutes]), saved website counts, the list and editing go by what is saved.
     */
    fun applied(s: Setup, sites: Map<String, String> = s.sites, reported: String? = null): Map<String, String> =
        sites.filter { (name, id) -> off(name, id, s, reported) == null }

    /**
     * Whether [name] is a key a saved setup may hold: what any version's [clean] gave (letters, digits and inner hyphens in
     * lower case, two labels or more, not ending in a number). A restored backup's websites are checked by it, so a name an
     * older version saved stays; new input goes by [refusal].
     */
    fun stored(name: String) = name.length <= 253 && name.split('.').let { l -> l.size >= 2 && l.all(LABEL::matches) && !l.last().all { it in '0'..'9' } }

    /** Whether [name] is [suffix] or a name under it. */
    fun under(name: String, suffix: String) = name == suffix || name.endsWith(".$suffix")

    /** Invisible characters both the older rule and browsers drop: a pasted name may carry them. */
    private val DROPPED = setOf(0xad, 0x34f, 0x180b, 0x180c, 0x180d, 0x200b, 0x2060, 0xfeff) + (0xfe00..0xfe0f)
    /** Dots the older rule and browsers both read as a dot. */
    private val DOTS = setOf(0x3002, 0xff0e, 0xff61)
    /**
     * Letters the older rule writes differently from browsers: ß, final sigma, the joiners, case pairs and look-alike
     * forms changed since, and fillers and vowels browsers drop. Found by comparing every character with a browser's parser.
     */
    private val DIFFERENT = setOf(0xdf, 0x3c2, 0x4c0, 0x1806, 0x200c, 0x200d, 0x2132, 0x2183, 0x2f868, 0x2f874, 0x2f91f, 0x2f95f, 0x2f9bf) + (0x10a0..0x10c5)
    /** Characters no browser shows (default ignorable): dropped by browsers, kept by the older rule, unless [DROPPED]. */
    private val IGNORABLE = listOf(0x61c..0x61c, 0x115f..0x1160, 0x17b4..0x17b5, 0x180e..0x180f, 0x200e..0x200f, 0x202a..0x202e, 0x2061..0x206f,
        0x3164..0x3164, 0xffa0..0xffa0, 0xfff0..0xfff8, 0x1bca0..0x1bca3, 0x1d173..0x1d17a, 0xe0000..0xe0fff)
    private val LETTERY = setOf(Character.UPPERCASE_LETTER, Character.LOWERCASE_LETTER, Character.TITLECASE_LETTER, Character.MODIFIER_LETTER, Character.OTHER_LETTER,
        Character.NON_SPACING_MARK, Character.COMBINING_SPACING_MARK, Character.DECIMAL_DIGIT_NUMBER, Character.LETTER_NUMBER).map { it.toInt() }.toSet()

    /**
     * A letter, mark or digit both rules write the same way, or a sign IDNA lets a name hold ([SIGNS]). Where such a sign
     * may stand is the registries' rule (RFC 5892), not the browsers': a name with one is saved as the browser opens it.
     */
    private fun letter(c: Int) = c < 0x80 || c in SIGNS || Character.getType(c) in LETTERY && c !in DIFFERENT && IGNORABLE.none { c in it }

    /** The Catalan middle dot, the Greek numeral sign, Hebrew geresh and gershayim, the Japanese middle dot ("カタカナ・テスト"). */
    private val SIGNS = setOf(0xb7, 0x375, 0x5f3, 0x5f4, 0x30fb)

    /** The name in [raw] as a browser reads a web address, or the reason there is none. */
    private fun read(raw: String): Pair<String?, String> {
        if (raw.length > PASTE) return null to "That is too long for an address. Paste the link alone"
        // Control characters and spaces at either end go, as a browser strips them; tabs and line breaks anywhere are
        // dropped and a backslash is a slash, so "example.com\@evil.com" opens example.com.
        var host = raw.trim().trim { it <= ' ' }.filter { it !in "\t\n\r" }.replace('\\', '/').replace(SCHEME, "")
        // The host ends where the path, query or fragment starts; only an "@" before that ends a user name.
        host = host.substringBefore('/').substringBefore('?').substringBefore('#').substringAfterLast('@')
        // An IPv6 address, bracketed in a link or bare.
        if (host.startsWith("[") || host.count { it == ':' } > 1) return null to ADDRESS
        // A port is read as a browser reads it before it is dropped: digits only, at most 65535, else no address at all.
        val port = host.substringAfter(':', "").trimStart('0')
        if (!port.all { it in '0'..'9' } || port.length > 5 || (port.toIntOrNull() ?: 0) > 65535) return null to NOT_A_NAME
        host = host.substringBefore(':').trim('.')
        // Only letters, marks and digits that the older rule for international names writes as browsers do: any other
        // character could save as another site.
        host.codePoints().filter { !letter(it) && it !in DROPPED && it !in DOTS }.findFirst().takeIf { it.isPresent }?.let { return null to if (Character.isSpaceChar(it.asInt)) NOT_A_NAME else LETTERS }
        // Composed first by today's tables: the older rule's own composing puts some marks in another order. Two marks on
        // one letter not typed in that order are refused: browsers differ in the order they put them.
        if (!Normalizer.isNormalized(host, Normalizer.Form.NFC) && TWO_MARKS.containsMatchIn(Normalizer.normalize(host, Normalizer.Form.NFD))) return null to LETTERS
        var name = runCatching { IDN.toASCII(Normalizer.normalize(host, Normalizer.Form.NFC)).lowercase() }.getOrNull() ?: return null to if (host.all { it.code < 128 }) NOT_A_NAME else LETTERS
        // Every leading "www." goes while a name is left, so what is kept reads back as itself; not when what is left is an
        // ending many websites share: "www.gob.mx" is a website, "gob.mx" all of them.
        while (name.startsWith("www.") && '.' in name.drop(4) && SHARED?.let { shared(name.drop(4), it) } == false) name = name.drop(4)
        val labels = name.split('.')
        // A last label that reads as a number (digits, or 0x and hex digits) makes it an IP address to a browser.
        val last = labels.last()
        if (last.all { it in '0'..'9' } || (last.startsWith("0x") && last.drop(2).all { it in "0123456789abcdef" })) return null to if (last.isNotEmpty()) ADDRESS else NOT_A_NAME
        if (name.length > 253 || !labels.all(LABEL::matches)) return null to NOT_A_NAME
        if (labels.size < 2) return null to (never(name)?.let { "$name is $it, so unbraid can't give it a rule" } ?: "Add the whole name, such as $name.com")
        // Read back in its own letters, as a browser checks it: letters both rules write alike, in the one form, each
        // label starting with a letter or digit and written in a direction browsers accept. Else a browser opens another
        // name or none.
        if ("xn--" in name && !readsBack(name)) return null to NOT_A_NAME
        return name to ""
    }

    /** Whether the "xn--" name [name] reads back as itself in its own letters, keeping to the rules for mixed directions. */
    private fun readsBack(name: String): Boolean {
        val read = IDN.toUnicode(name)
        return read.codePoints().allMatch { letter(it) } && Normalizer.isNormalized(read, Normalizer.Form.NFC) && IDN.toASCII(read).lowercase() == name && bidi(read.split('.'))
    }

    private val R = setOf(Character.DIRECTIONALITY_RIGHT_TO_LEFT, Character.DIRECTIONALITY_RIGHT_TO_LEFT_ARABIC).map { it.toInt() }.toSet()
    private val NEUTRAL = setOf(Character.DIRECTIONALITY_EUROPEAN_NUMBER_SEPARATOR, Character.DIRECTIONALITY_COMMON_NUMBER_SEPARATOR, Character.DIRECTIONALITY_EUROPEAN_NUMBER_TERMINATOR,
        Character.DIRECTIONALITY_OTHER_NEUTRALS, Character.DIRECTIONALITY_BOUNDARY_NEUTRAL, Character.DIRECTIONALITY_NONSPACING_MARK).map { it.toInt() }.toSet()
    private val L = Character.DIRECTIONALITY_LEFT_TO_RIGHT.toInt()
    private val EN = Character.DIRECTIONALITY_EUROPEAN_NUMBER.toInt()
    private val AN = Character.DIRECTIONALITY_ARABIC_NUMBER.toInt()
    private val NSM = Character.DIRECTIONALITY_NONSPACING_MARK.toInt()

    /**
     * Whether browsers accept [labels] (each in its own letters) as one name: none starts with a mark, and where a label
     * is written right to left, every label keeps to the rules for names that mix directions (RFC 5893).
     */
    private fun bidi(labels: List<String>): Boolean {
        if (labels.any { l -> l.codePointAt(0).let { Character.getType(it) == Character.NON_SPACING_MARK.toInt() || Character.getType(it) == Character.COMBINING_SPACING_MARK.toInt() || Character.getType(it) == Character.ENCLOSING_MARK.toInt() } }) return false
        val dirs = labels.map { l -> l.codePoints().toArray().map { Character.getDirectionality(it).toInt() } }
        if (dirs.none { d -> d.any { it in R || it == AN } }) return true
        return dirs.all { d ->
            val end = d.dropLastWhile { it == NSM }.lastOrNull()
            if (d.first() in R) d.all { it in R || it == AN || it == EN || it in NEUTRAL } && (end in R || end == EN || end == AN) && !(EN in d && AN in d)
            else d.first() == L && d.all { it == L || it == EN || it in NEUTRAL } && (end == L || end == EN)
        }
    }

    /** [name]'s labels in their own letters, or null when it has none ("xn--" labels that decode to nothing valid). */
    private fun decoded(name: String) = if ("xn--" !in name) null else runCatching { IDN.toUnicode(name) }.getOrNull()?.takeIf { it != name && clean(it) == name }

    /**
     * [name] as people read it. An international name always shows both forms, its own letters and the ASCII one it is
     * saved as ("münchen.de (xn--mnchen-3ya.de)"): letters of one script can pass for another's, and the ASCII form is
     * the one that tells two names apart. A form that doesn't read back as [name] itself shows ASCII alone.
     */
    fun shown(name: String): String = decoded(name)?.let { "$it ($name)" } ?: name

    /** What a search of the list matches [name] by: its ASCII form and its own letters. */
    fun readings(name: String): List<String> = listOfNotNull(name, decoded(name))

    /** The website among [sites] that [host] belongs to (the name itself or one under it), the most specific one; null for none. */
    fun match(host: String, sites: Collection<String>): String? =
        host.lowercase().trimEnd('.').let { h -> sites.filter { h == it || h.endsWith(".$it") }.maxByOrNull { it.length } }

    /** [sites], most specific first (a name under another comes before it), as runs that share a route: route id to its addresses. */
    fun runs(sites: Map<String, String>): List<Pair<String, List<String>>> =
        sites.entries.sortedWith(compareBy({ -it.key.count { c -> c == '.' } }, { it.value }, { it.key }))
            .fold(mutableListOf<Pair<String, MutableList<String>>>()) { runs, (site, id) ->
                if (runs.lastOrNull()?.first == id) runs.last().second += site else runs += id to mutableListOf(site)
                runs
            }
}
