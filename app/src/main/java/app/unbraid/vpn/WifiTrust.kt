package app.unbraid.vpn

/**
 * Decides whether the phone is on one of the user's trusted Wi-Fi networks, so the home WireGuard tunnel can pause
 * there ([Compiler.TRUSTED_WIFI]). Pure: no Android types, and no real network name ever reaches the engine config.
 */
object WifiTrust {
    private const val UNKNOWN = "<unknown ssid>"

    /** The Wi-Fi name last read for Android network handle [network]; null when unreadable or rejected. */
    data class Seen(val network: Long, val name: String?)

    /**
     * Turns Android's raw WifiInfo.ssid into a plain network name, or null when it can't be trusted: strips one pair
     * of surrounding double quotes, keeps case and spaces, and rejects null, blank, `<unknown ssid>`, and any unquoted
     * value (Android hands back non-UTF-8 names as unquoted hex).
     */
    fun name(raw: String?): String? {
        if (raw == null || raw.length < 2 || raw.first() != '"' || raw.last() != '"') return null
        val s = raw.substring(1, raw.length - 1)
        if (s.isBlank() || s == UNKNOWN) return null
        return s
    }

    /** The active Wi-Fi network handle when [kind] is [app.unbraid.data.WIFI], else null. */
    fun currentWifi(kind: String?, id: Long?): Long? =
        if (kind == app.unbraid.data.WIFI && id != null && id != 0L) id else null

    /** The [Seen] entry recorded for [current] in [byNetwork], or null when [current] is unknown or unseen. */
    fun seenFor(byNetwork: Map<Long, String?>, current: Long?): Seen? =
        current?.let { id -> if (id in byNetwork) Seen(id, byNetwork[id]) else null }

    /**
     * Keeps cached network-handle → Wi-Fi names only while location access allows reading them; when system location
     * is off or either location permission is missing, drops the cache so a later re-enable must read a fresh name.
     */
    fun keepSeen(
        byNetwork: Map<Long, String?>,
        fine: Boolean,
        background: Boolean,
        locationOn: Boolean,
    ): Map<Long, String?> = if (fine && background && locationOn) byNetwork else emptyMap()

    /**
     * Returns [Compiler.TRUSTED_WIFI] only when the pause is on, both location permissions, system location, and
     * local-network access are on, the running engine's home peer matches the saved one ([samePeer]), both the Wi-Fi
     * callback and the location-mode receiver are registered ([observing]), the reader's seen Wi-Fi for [current] is
     * still [current], and its name matches [names] exactly.
     */
    fun decide(
        on: Boolean,
        names: List<String>,
        fine: Boolean,
        background: Boolean,
        locationOn: Boolean,
        lan: Boolean,
        samePeer: Boolean,
        observing: Boolean,
        seen: Seen?,
        current: Long?,
    ): String? =
        if (on && fine && background && locationOn && lan && samePeer && observing && seen != null &&
            seen.network == current && !seen.name.isNullOrBlank() && seen.name in names
        ) Compiler.TRUSTED_WIFI else null

    /**
     * Whether trust [was] held and now ended while the phone is still on a Wi-Fi ([nowNet] non-null): that same Wi-Fi
     * with trust withdrawn ([now] null), or another Wi-Fi on the same interface ([nowNet] differs from [wasNet]). [was]
     * and [now] hold [Compiler.TRUSTED_WIFI] or null, the nets the two decisions were made on. The engine opened
     * connections straight to home devices there, and they stay on the local network unless the caller drops them, so
     * this is what one reset is owed. Arriving needs none, and neither does leaving onto mobile data or no network at
     * all: that is an interface change the engine resets for by itself.
     */
    fun leaving(was: String?, wasNet: Long?, now: String?, nowNet: Long?): Boolean =
        was != null && nowNet != null && (now == null || nowNet != wasNet)
}
