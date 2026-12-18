@file:OptIn(app.unbraid.data.SavedSites::class)

package app.unbraid

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import app.unbraid.data.Nord
import app.unbraid.data.NordApi
import app.unbraid.data.Setup
import app.unbraid.vpn.UnbraidVpn
import kotlin.concurrent.thread
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive

/**
 * adb shell am broadcast -a app.unbraid.DEBUG -n app.unbraid/.DebugHooks --es cmd <signin|setup|start|stop|state|dump|all|allstate|go|fake> [--es arg ...]
 */
class DebugHooks : BroadcastReceiver() {
    override fun onReceive(ctx: Context, i: Intent) {
        val r = goAsync()
        thread {
            val s = Unbraid.store
            val out = runCatching {
                when (i.getStringExtra("cmd")) {
                    "signin" -> { s.account("nord", Nord.signIn(mapOf("token" to i.getStringExtra("arg")!!))); "signed in" }
                    "setup" -> { s.update { NordApi.json.decodeFromString(Setup.serializer(), i.getStringExtra("arg")!!) }; "setup ok" }
                    "start" -> { UnbraidVpn.start(ctx); "starting" }
                    "stop" -> { UnbraidVpn.stop(ctx); "stopping" }
                    "pause" -> { UnbraidVpn.pause(ctx, i.getStringExtra("arg")!!.toInt()); "pausing" }
                    "signout" -> { s.account(i.getStringExtra("arg")!!, null); "signed out" }
                    "account" -> {
                        val o = NordApi.json.parseToJsonElement(i.getStringExtra("arg")!!).jsonObject
                        val p = app.unbraid.data.Providers.get(o["provider"]!!.jsonPrimitive.content)!!
                        // Never forced from here: signing out other devices needs the user's own confirm in the app.
                        s.account(p.id, p.signIn(o["input"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content } - "force"))
                        "account ${p.id} ok, ${p.countries(s.accounts.value.getValue(p.id)).size} countries"
                    }
                    "health" -> kotlinx.coroutines.runBlocking { val out = mutableListOf<String>(); for (t in UnbraidVpn.tags.values.distinct().filter { it.startsWith("r-") }) out += "$t=${app.unbraid.vpn.Health.reachable(t)}"; out.joinToString() }
                    "ndt" -> { val t = i.getStringExtra("arg")!!; val run = app.unbraid.stats.ndt7Run(); val sv = app.unbraid.stats.Ndt7.locate(run, t, null)!!; "ndt $t ${sv.city} ping=${app.unbraid.stats.Ndt7.ping(run, t, sv)}ms down=${app.unbraid.stats.Ndt7.download(run, t, sv.download, { false }) {} / 1_000_000}Mbps" }
                    "dl" -> { val (t, host, path) = i.getStringExtra("arg")!!.split('|'); val c = app.unbraid.vpn.Probe.open(t, host)
                        c.output.write("GET $path HTTP/1.0\r\nHost: $host\r\n\r\n".toByteArray()); app.unbraid.vpn.Probe.head(c.input)
                        val buf = ByteArray(1 shl 16); val t0 = System.nanoTime(); var n = 0L
                        while (System.nanoTime() - t0 < 10_000_000_000L) { val r = c.input.read(buf); if (r < 0) break; n += r }
                        c.close(); "dl $t ${n * 8_000 / ((System.nanoTime() - t0) / 1_000_000).coerceAtLeast(1) / 1_000_000}Mbps" }
                    "test" -> { app.unbraid.stats.SpeedTest.start(i.getStringExtra("arg")!!); "test started" }
                    "run" -> app.unbraid.stats.SpeedTest.run.value.toString()
                    "dump" -> NordApi.json.encodeToString(Setup.serializer(), s.setup.value) + " accounts=" + s.accounts.value.keys + " tags=" + UnbraidVpn.tags
                    "all" -> { app.unbraid.stats.SpeedTest.startAll(i.getStringExtra("arg")!!.split(','), UnbraidVpn.metered); "all started" }
                    "allstate" -> app.unbraid.stats.SpeedTest.all.value?.let { a -> "${a.phase} down=${a.down} up=${a.up} window=${a.windowMs} metered=${a.metered} now=${a.now} error=${a.error} | " +
                        a.legs.joinToString(" | ") { "${it.exit} ${it.server?.city}${if (it.missing) "(nearest)" else ""} limited=${it.limited} ping=${it.ping?.median} down=${it.down} up=${it.up} now=${it.now} err=${it.error}" } }.toString()
                    "go" -> { app.unbraid.stats.SpeedTest.go(i.getStringExtra("arg").orEmpty().split(',').filter(String::isNotEmpty).toSet()); "go" }
                    "live" -> app.unbraid.stats.Stats.live.value.down.entries.joinToString(" | ") { (k, v) -> "$k " + v.joinToString(",") { (it / 1e6).toInt().toString() } }
                    // Shows the widgets a connection that isn't there, its routes checked: "On|Paused|Off|Connecting[,tsState[,failing route ids…]]".
                    "fake" -> { val a = i.getStringExtra("arg")!!.split(','); val ph = app.unbraid.vpn.VpnState.Phase.valueOf(a[0])
                        // Nothing watches the network without a tunnel: name one, so the checks below count on it.
                        if (app.unbraid.vpn.AutoSwitch.net.value == null) app.unbraid.vpn.AutoSwitch.net.value = app.unbraid.vpn.AutoSwitch.Net("wifi", 1)
                        UnbraidVpn.state.value = app.unbraid.vpn.VpnState(ph, servers = s.setup.value.routes.associate { it.id to app.unbraid.data.Server("s", "h", "0.0.0.0", "k", 0) },
                            tsState = a.getOrNull(1)?.ifEmpty { null }, stalled = a.drop(2).toSet(), pausedUntil = if (ph == app.unbraid.vpn.VpnState.Phase.Paused) System.currentTimeMillis() + 900_000 else 0,
                            // Every route not named failing answered its check on this network, so the widgets say it works.
                            passed = app.unbraid.vpn.AutoSwitch.net.value?.id?.let { n -> app.unbraid.vpn.Health.Passed(0, n, s.setup.value.routes.filter { it.id !in a.drop(2) }.associate { it.id to app.unbraid.vpn.Health.checkedAs(it) }) })
                        "fake ${a[0]}" }
                    // Stress: replaces this profile's websites with N made-up ones (example.com first) on route R, past Sites.MAX.
                    "sites" -> { val (n, r) = i.getStringExtra("arg")!!.split(','); val names = listOf("example.com") + (1 until n.toInt()).map { "stress$it.com" }
                        val t = System.nanoTime(); val ok = s.update { it.copy(sites = names.associateWith { r }) }
                        "sites ${names.size} on $r saved=$ok in ${(System.nanoTime() - t) / 1_000_000} ms" }
                    // Stress: P saved profiles named stressK, each holding N made-up websites (distinct per profile) on route R.
                    "profiles" -> { val (p, n, r) = i.getStringExtra("arg")!!.split(','); val t = System.nanoTime()
                        val ok = s.update { st -> st.copy(profiles = (1..p.toInt()).map { k -> app.unbraid.data.Profile("stress$k", st.defaultRoute,
                            sites = (0 until n.toInt()).associate { "p$k-site$it.com" to r }) }) }
                        "profiles $p x $n saved=$ok in ${(System.nanoTime() - t) / 1_000_000} ms" }
                    "free" -> { io.nekohasekai.libbox.Libbox.releaseMemory(); "freed" }
                    "keys" -> app.unbraid.data.WgKeys.generate().let { "keys ok sdk=${android.os.Build.VERSION.SDK_INT} priv=${it.private.length} pub=${it.public.length}" }
                    else -> UnbraidVpn.state.value.toString() + UnbraidVpn.asked.value.let { a -> if (a == null) " asked=none" else " asked=${a.n}:${a.on}" }
                }
            }.getOrElse { "error ${it.message}" }
            Log.i("UNBRAID_DEBUG", out)
            r.finish()
        }
    }
}
