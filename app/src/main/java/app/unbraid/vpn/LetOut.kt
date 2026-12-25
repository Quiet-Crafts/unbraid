package app.unbraid.vpn

import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

/** How long a sign-in link may take before the way out ends without one. */
internal const val LINK_MS = 40_000L

/**
 * A browser's way out for a Tailscale sign-in, from the user's yes until [wanted] ends or the clock passes [until]; it
 * always ends with an engine that no longer has it ([applied]). A [reload] is started beside the clock and never waited
 * for: it also waits for a provider another route needs, however slow. Everything goes by the clock in steps, as one long
 * wait stands still while the phone sleeps. [onLink] gets the link to open, null when none came in time.
 */
internal suspend fun runLetOut(
    until: Long, now: () -> Long, pause: suspend (Long) -> Unit, reload: suspend () -> Unit, link: () -> String?, wanted: () -> Boolean,
    applied: () -> Boolean, onLink: (String?) -> Unit, end: () -> Unit,
) = coroutineScope {
    val first = launch { reload() }
    val giveUp = now() + LINK_MS
    var url = link()
    while (url == null && wanted() && now() < giveUp) { pause(250); url = link() }
    onLink(url)
    while (url != null && wanted() && now() < until) pause(minOf(1_000, until - now()))
    end()
    // The first reload may still be bringing in an engine built before the end: looked at until that one is done too.
    while (!wanted() && (first.isActive || applied())) {
        if (applied()) launch { reload() }
        pause(1_000)
    }
}
