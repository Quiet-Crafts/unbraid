package app.unbraid.vpn

import app.unbraid.data.AppIdentity
import app.unbraid.data.Setup

/** Whose app a connection from the tailnet would reach: its Android user id when it may, else why not. */
internal object InboundOwner {
    const val NOBODY = -1 // no app listens there
    const val REFUSED = -2
    const val FAILED = -3 // Android didn't say, or nothing runs
    private const val PER_USER = 100_000 // Android's user ids per user of the device

    /**
     * [local] is this phone's address the connection is for: incoming connections use IPv4, so any other is refused, and at
     * once. [owner] asks Android for the user id, negative when it knows none, and [names] for its apps. [running] is what the
     * engine that asks was started with, [saved] the setup as saved now, null while it can't be read. [self] is unbraid's own
     * user id: apps of another Android user (a second profile) aren't its to judge, so they are refused.
     */
    fun of(local: String, running: Compiler.Input?, saved: () -> Setup?, self: Int, owner: () -> Int, names: (Int) -> List<String>, identity: (Setup, String) -> AppIdentity?): Int = try {
        val input = running ?: return FAILED
        if (':' in local) return REFUSED // IPv6, however it is written
        val uid = owner()
        if (uid < 0) return NOBODY
        if (uid / PER_USER != self / PER_USER) return REFUSED
        val now = saved()
        if (now == null || Compiler.inboundRefused(input, now, uid, names(uid), identity)) REFUSED else uid
    } catch (_: Throwable) { FAILED }
}
