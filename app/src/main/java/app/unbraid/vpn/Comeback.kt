package app.unbraid.vpn

import android.app.Service
import android.content.Intent
import app.unbraid.vpn.AfterUpdate.End
import app.unbraid.vpn.AfterUpdate.Step

/**
 * Brings the VPN back after its process died (a crash, or Android needed the memory). Android never restarts [UnbraidVpn]
 * itself then: as the tunnel goes with the process, it unbinds the dead service and drops it before it looks for services to
 * restart. So this one, which nothing binds, is started and stopped with the VPN ([AfterUpdate.on], [AfterUpdate.off]).
 */
class Comeback : Service() {
    override fun onBind(intent: Intent?) = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent != null) return START_STICKY
        // Only Android's restart has no intent. It stays through the start, so a death before the VPN is on counts too.
        val step = AfterUpdate.comeback(this)
        if (step == Step.Start && runCatching { UnbraidVpn.startAfterDeath(this) }.isSuccess) return START_STICKY
        if (step == Step.Start) AfterUpdate.off(this)
        if (step != Step.None) AfterUpdate.tell(this, AfterUpdate.RESUME)
        stopSelf(startId) // not if the VPN, on again already, has started it anew
        return START_NOT_STICKY
    }

    companion object {
        /** [onBoot] is the boot the VPN was noted on in, -1 when it wasn't on. An update is [AfterUpdate.Receiver]'s. */
        internal fun step(onBoot: Int, boot: Int, end: End) = when {
            onBoot < 0 || onBoot != boot -> Step.None
            end == End.Other -> Step.Start
            end == End.Unclear -> Step.Tell // never started by itself when the user may have stopped it
            else -> Step.None
        }
    }
}
