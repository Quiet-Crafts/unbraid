package app.unbraid.vpn

import android.net.wifi.WifiInfo

/**
 * Decides whether the phone is on one of the user's trusted Wi-Fi networks, so the home WireGuard tunnel can pause
 * there ([Compiler.TRUSTED_WIFI]). Pure (no Android runtime calls), and no real network name ever reaches the engine
 * config.
 */
object WifiTrust {
    private const val UNKNOWN = "<unknown ssid>"

    /**
     * The Wi-Fi name and security last read for Android network handle [network]; [name] is null when unreadable or
     * rejected, and [secure] is true only when [secured] accepted the connection's security type.
     */
    data class Seen(val network: Long, val name: String?, val secure: Boolean = false)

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

    /**
     * Whether Android's [WifiInfo.getCurrentSecurityType] proves the Wi-Fi required credentials to join (WPA/WPA2/WPA3
     * personal or enterprise, WAPI, or Easy Connect). Open networks, Enhanced Open ([WifiInfo.SECURITY_TYPE_OWE],
     * encrypted without a password), WEP, OSEN, and unknown types return false so an open look-alike cannot pause the
     * home tunnel.
     */
    fun secured(type: Int): Boolean = when (type) {
        WifiInfo.SECURITY_TYPE_PSK,
        WifiInfo.SECURITY_TYPE_SAE,
        WifiInfo.SECURITY_TYPE_EAP,
        WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE,
        WifiInfo.SECURITY_TYPE_EAP_WPA3_ENTERPRISE_192_BIT,
        WifiInfo.SECURITY_TYPE_WAPI_PSK,
        WifiInfo.SECURITY_TYPE_WAPI_CERT,
        WifiInfo.SECURITY_TYPE_DPP,
        -> true
        else -> false
    }

    /** The active Wi-Fi network handle when [kind] is [app.unbraid.data.WIFI], else null. */
    fun currentWifi(kind: String?, id: Long?): Long? =
        if (kind == app.unbraid.data.WIFI && id != null && id != 0L) id else null

    /** The [Seen] entry recorded for [current] in [byNetwork], or null when [current] is unknown or unseen. */
    fun seenFor(byNetwork: Map<Long, Seen>, current: Long?): Seen? =
        current?.let { byNetwork[it] }

    /**
     * Keeps cached network-handle → [Seen] entries only while location access allows reading them; when system location
     * is off or either location permission is missing, drops the cache so a later re-enable must read fresh info.
     */
    fun keepSeen(
        byNetwork: Map<Long, Seen>,
        fine: Boolean,
        background: Boolean,
        locationOn: Boolean,
    ): Map<Long, Seen> = if (fine && background && locationOn) byNetwork else emptyMap()

    /**
     * Returns [Compiler.TRUSTED_WIFI] only when the pause is on ([on], the saved setting) and the running engine's own
     * config has it too ([runningPause]), both location permissions, system location, and local-network access are on,
     * the running engine's home peer matches the saved one ([samePeer]), both the Wi-Fi callback and the location-mode
     * receiver are registered ([observing]), the reader's seen Wi-Fi for [current] is still [current], it is secured
     * ([Seen.secure]), and its name matches [names] exactly. Names come from the saved setup even when the running
     * config has not caught up with an edit: only the pause itself has to be running.
     */
    fun decide(
        on: Boolean,
        runningPause: Boolean,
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
        if (on && runningPause && fine && background && locationOn && lan && samePeer && observing && seen != null &&
            seen.network == current && seen.secure && !seen.name.isNullOrBlank() && seen.name in names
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

    /**
     * Whether that leave owes the running engine one reset: trust is [leaving], the engine received the trusted marker
     * ([markerServed]) and so opened connections to home devices, the phone is [stillOnThatWifi] the Wi-Fi the decision
     * was made on, and the engine is [live] (no Stop or revoke on its way, and the phase still On). A Stop or a revoke
     * takes the engine with it, an engine that never read the marker has nothing old open, and a phone that already
     * left that Wi-Fi owes nothing: the interface change resets the engine for itself.
     */
    fun resetOwed(leaving: Boolean, markerServed: Boolean, stillOnThatWifi: Boolean, live: Boolean): Boolean =
        leaving && markerServed && stillOnThatWifi && live
}
