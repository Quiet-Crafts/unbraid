package app.unbraid.stats

import android.annotation.SuppressLint
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.util.Log
import androidx.core.database.sqlite.transaction
import app.unbraid.Unbraid
import app.unbraid.data.DIRECT
import app.unbraid.data.DnsRule
import app.unbraid.data.DnsRules
import app.unbraid.data.ListRule
import app.unbraid.data.Lists
import app.unbraid.data.Sites
import app.unbraid.data.Route
import app.unbraid.data.RuleList
import app.unbraid.data.Setup
import app.unbraid.vpn.Compiler
import app.unbraid.vpn.LinkPicker
import app.unbraid.vpn.UnbraidVpn
import app.unbraid.vpn.VpnState.Phase
import io.nekohasekai.libbox.CommandClient
import io.nekohasekai.libbox.CommandClientHandler
import io.nekohasekai.libbox.CommandClientOptions
import io.nekohasekai.libbox.ConnectionEvents
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.LogIterator
import io.nekohasekai.libbox.OutboundGroupItemIterator
import io.nekohasekai.libbox.OutboundGroupIterator
import io.nekohasekai.libbox.StatusMessage
import io.nekohasekai.libbox.StringIterator
import java.time.ZonedDateTime
import java.util.TimeZone
import java.util.concurrent.Executors
import java.util.concurrent.FutureTask
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Local traffic statistics. Off until the user agrees; then the engine's per-connection byte counts
 * are summed per hour, day, app and exit into an app-private SQLite file. Never uploaded. No destinations are kept,
 * but for a website the user gave a route of its own: its traffic is summed under that address, as the user wrote it.
 * What goes by a list of names and addresses is summed under the list's name, not under the one it matched.
 *
 * One ordered worker thread owns all state and every write: engine callbacks, lifecycle (start, stop, delete) and
 * sessions are queued to it, so nothing needs a lock, and a callback from a stopped or deleted recording (an older
 * [gen]) is dropped. Reads run on the worker too, through [read]; the raw readers below are for it only.
 */
@SuppressLint("StaticFieldLeak") // only the application context is held, which lives as long as the process
object Stats {
    private const val FILE = "stats.db"
    const val HOME = "home"
    private const val HOUR = 3_600_000L
    private const val TESTS_KEPT = 100
    private const val APP_TABLE = "CREATE TABLE appname(pkg TEXT PRIMARY KEY, name TEXT NOT NULL, shared INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID"
    /** A test's combined run: its start (0 = tested alone) and how many exits shared the line. */
    private const val RUN_COLUMNS = "grp INTEGER NOT NULL DEFAULT 0, n INTEGER NOT NULL DEFAULT 1"

    @SuppressLint("StaticFieldLeak")
    internal lateinit var ctx: Context
    private var helper: Helper? = null
    private val db: SQLiteDatabase get() = (helper ?: Helper(ctx).also { helper = it }).writableDatabase
    private val worker = Executors.newSingleThreadScheduledExecutor { Thread(it, "stats").apply { isDaemon = true } }

    /** Runs [f] on the worker; failures are logged, never thrown into the app. */
    internal fun post(f: () -> Unit) = worker.execute { runCatching(f).onFailure { Log.w("Unbraid", "stats: ${it.javaClass.simpleName}") } }

    /** Also when recording is off: what was kept goes when the consent text says, not only when Stats is used. */
    fun init(context: Context) { ctx = context.applicationContext; dailyMaintenance() }

    private fun dailyMaintenance() {
        maintain()
        worker.schedule(Runnable(::dailyMaintenance), untilMidnight(ZonedDateTime.now()), java.util.concurrent.TimeUnit.MILLISECONDS)
    }

    /** Recalculate each night: the next local day can be shorter or longer than 24 hours. */
    internal fun untilMidnight(now: ZonedDateTime) =
        now.toLocalDate().plusDays(1).atStartOfDay(now.zone).toInstant().toEpochMilli() - now.toInstant().toEpochMilli()

    /** Retention, once a day (the app start and every return to the app ask; a long-running process keeps asking). */
    fun maintain() = post { maybePrune() }

    /** Local hour and day numbers, so "today" and "Monday" match the phone's calendar. */
    fun hourOf(ms: Long) = (ms + TimeZone.getDefault().getOffset(ms)) / HOUR
    fun dayOf(ms: Long) = Math.floorDiv(hourOf(ms), 24L)

    private class Helper(c: Context) : SQLiteOpenHelper(c, FILE, null, 4) {
        override fun onCreate(d: SQLiteDatabase) = listOf(
            "CREATE TABLE hourly(h INTEGER, exit TEXT, up INTEGER, down INTEGER, PRIMARY KEY(h, exit)) WITHOUT ROWID",
            "CREATE TABLE daily(d INTEGER, app TEXT, exit TEXT, up INTEGER, down INTEGER, PRIMARY KEY(d, app, exit)) WITHOUT ROWID",
            "CREATE TABLE server(d INTEGER, exit TEXT, name TEXT, bytes INTEGER, PRIMARY KEY(d, exit, name)) WITHOUT ROWID",
            "CREATE TABLE peak(d INTEGER, exit TEXT, bps INTEGER, at INTEGER, up INTEGER NOT NULL DEFAULT 0, up_at INTEGER NOT NULL DEFAULT 0, PRIMARY KEY(d, exit)) WITHOUT ROWID",
            "CREATE TABLE span(start INTEGER PRIMARY KEY, end INTEGER, paused INTEGER)",
            "CREATE TABLE exit(id TEXT PRIMARY KEY, code TEXT, name TEXT, hue INTEGER, via TEXT)",
            APP_TABLE,
            "CREATE TABLE test(at INTEGER PRIMARY KEY, exit TEXT, via TEXT, server TEXT, ip TEXT, down INTEGER, up INTEGER, idle INTEGER, busy_down INTEGER, busy_up INTEGER, $RUN_COLUMNS)",
        ).forEach(d::execSQL)

        // 2: peaks keep upload apart from download (bps/at stay the download's). 3: tests remember a combined run. 4: apps keep the name they had when first seen.
        override fun onUpgrade(d: SQLiteDatabase, old: Int, new: Int) {
            if (old < 2) listOf("ALTER TABLE peak ADD COLUMN up INTEGER NOT NULL DEFAULT 0", "ALTER TABLE peak ADD COLUMN up_at INTEGER NOT NULL DEFAULT 0").forEach(d::execSQL)
            if (old < 3) RUN_COLUMNS.split(", ").forEach { d.execSQL("ALTER TABLE test ADD COLUMN $it") }
            if (old < 4) d.execSQL(APP_TABLE)
        }
    }

    // ---- worker-owned state ------------------------------------------------------------------------------------

    /** Bumped by every new or stopped subscription: callbacks carrying an older value are dropped. */
    @Volatile internal var gen = 0
    private val recording get() = Unbraid.store.setup.value.prefs.stats

    private class Sum(var up: Long = 0, var down: Long = 0)

    private val hourly = HashMap<Pair<Long, String>, Sum>()
    private val daily = HashMap<Triple<Long, String, String>, Sum>()
    private val servers = HashMap<Triple<Long, String, String>, Long>()

    internal fun add(now: Long, app: String, exit: String, server: String?, up: Long, down: Long) {
        if (up <= 0 && down <= 0) return
        hourly.getOrPut(hourOf(now) to exit, ::Sum).let { it.up += up; it.down += down }
        val d = dayOf(now)
        daily.getOrPut(Triple(d, app, exit), ::Sum).let { it.up += up; it.down += down }
        if (server != null) servers.merge(Triple(d, exit, server), up + down, Long::plus)
    }

    /** Worker only: pending sums and the exits' labels in one transaction (explicit conflict targets: API 33's SQLite). */
    internal fun flushNow(force: Boolean = false) {
        sessions.flushClosed(::writeSpan)
        if ((!recording && !force) || (hourly.isEmpty() && daily.isEmpty())) return
        val d = db
        d.transaction {
            hourly.forEach { (k, s) -> d.execSQL("INSERT INTO hourly VALUES(?,?,?,?) ON CONFLICT(h, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down", arrayOf<Any>(k.first, k.second, s.up, s.down)) }
            daily.forEach { (k, s) -> d.execSQL("INSERT INTO daily VALUES(?,?,?,?,?) ON CONFLICT(d, app, exit) DO UPDATE SET up=up+excluded.up, down=down+excluded.down", arrayOf<Any>(k.first, k.second, k.third, s.up, s.down)) }
            servers.forEach { (k, b) -> d.execSQL("INSERT INTO server VALUES(?,?,?,?) ON CONFLICT(d, exit, name) DO UPDATE SET bytes=bytes+excluded.bytes", arrayOf<Any>(k.first, k.second, k.third, b)) }
            labelExits(d, daily.keys.map { it.third } + hourly.keys.map { it.second })
            daily.keys.map { it.second }.distinct().forEach { pkg ->
                val a = appLabels[pkg] ?: return@forEach
                // The first name stays (the app may be gone when it is shown); only "shared with others" can be added later.
                d.execSQL("INSERT INTO appname VALUES(?,?,?) ON CONFLICT(pkg) DO UPDATE SET shared=MAX(shared, excluded.shared)", arrayOf<Any>(pkg, a.name, if (a.shared) 1 else 0))
            }
        }
        clearPending()
        maybePrune()
    }

    private var prunedDay = -1L
    /** Retention runs once a day whatever else happens: on writes and before reads. */
    private fun maybePrune() { val d = dayOf(System.currentTimeMillis()); if (d != prunedDay) { pruneNow(); prunedDay = d } }

    private fun clearPending() { hourly.clear(); daily.clear(); servers.clear() }

    /** Exits keep the label they had when used, so history survives renames and removed routes. */
    private fun labelExits(d: SQLiteDatabase, ids: List<String>) = ids.distinct().forEach { id ->
        val e = labels[id] ?: return@forEach
        d.execSQL("INSERT OR REPLACE INTO exit VALUES(?,?,?,?,?)", arrayOf<Any>(id, e.code, e.name, e.hue, e.via))
    }

    /** An app's name and whether its user id is shared with other apps, as first seen. */
    data class AppName(val name: String, val shared: Boolean)

    /** The apps' names noted this run, written with their data. */
    private val appLabels = java.util.concurrent.ConcurrentHashMap<String, AppName>()

    /** An app as a connection names it: [pkg], or "?" (no uid), or "uid:N" (a uid with no app); [shared]: other apps use its uid. */
    internal data class AppId(val pkg: String, val shared: Boolean)

    /** Every package of a uid (the alphabetically first one carries the traffic) or the uid itself when it has none. */
    internal fun resolveApp(pkg: String?, uid: Int, packages: List<String>?): AppId {
        val all = packages.orEmpty().sorted()
        return AppId(pkg ?: if (uid < 0) "?" else all.firstOrNull() ?: "uid:$uid", all.size > 1)
    }

    /** Notes an installed app's name the first time it is seen, so history keeps it after the app is removed. */
    internal fun noteApp(a: AppId) {
        if (a.pkg == "?" || a.pkg.startsWith("uid:")) return
        val prev = appLabels[a.pkg]
        if (prev != null && (prev.shared || !a.shared)) return
        val name = prev?.name ?: runCatching { ctx.packageManager.getApplicationInfo(a.pkg, 0).loadLabel(ctx.packageManager).toString() }.getOrNull() ?: return
        appLabels[a.pkg] = AppName(name, a.shared)
    }

    /** A real package name (not "?" or a bare uid). */
    internal fun isPackage(pkg: String) = pkg != "?" && !pkg.startsWith("uid:") && !pkg.startsWith(SITE) && !pkg.startsWith(LIST)

    /** How a website with a route of its own is recorded in an app's place: this, then its address as the setup has it. */
    const val SITE = "site:"

    /** The same for what goes by a list ([ListRule]): this, then the list's name. */
    const val LIST = "list:"

    /** The row every uid-only app ("uid:N") is folded into. */
    const val OTHER = "uid:"

    /** Folds the uid-only apps into one [OTHER] row per exit, largest first. */
    internal fun foldUid(rows: List<Triple<String, String, Long>>) =
        rows.groupBy { (if (it.first.startsWith("uid:")) OTHER else it.first) to it.second }
            .map { (k, v) -> Triple(k.first, k.second, v.sumOf { it.third }) }.sortedByDescending { it.third }

    /** Each exit's label as last noted, taken when its connections open or its test starts, not when the bytes are written. */
    private val labels = java.util.concurrent.ConcurrentHashMap<String, Exit>()

    /** Notes the label of exit [routeId] as [setup] has it, and returns the id its usage is recorded under ([idOf]). */
    fun note(routeId: String, setup: Setup): String {
        val r = setup.route(routeId)
        val id = r?.let { idOf(it, setup) } ?: routeId
        when {
            r != null -> Exit(id, r.code, r.locationChoiceName, r.hue, via(r))
            id == HOME -> Exit(id, "HM", "Home network", 3, listOfNotNull("Tailscale".takeIf { setup.home.tailscale }, "NetBird".takeIf { setup.home.netbird && setup.home.netbirdReady }, setup.home.wg?.protocol).joinToString(" & ").ifEmpty { "Tailscale" })
            id.startsWith(SpeedTest.NODE) -> Exit(id, "TS", UnbraidVpn.state.value.tsExitNodes.firstOrNull { SpeedTest.NODE + it.ip == id }?.name ?: id.removePrefix(SpeedTest.NODE), -1, "Tailscale")
            else -> null
        }?.let { labels[id] = it }
        return id
    }

    /** What carried route [r], for its history's label: the source, and an OpenVPN or Automatic protocol, whose history is apart. */
    internal fun via(r: Route) = listOfNotNull(r.source, when (r.loc.protocol.takeIf { !r.imported }) {
        "openvpn_udp" -> "OpenVPN"; "openvpn_tcp" -> "OpenVPN TCP"; app.unbraid.data.AUTO_PROTOCOL -> "Automatic"; else -> null
    }).joinToString(" · ")

    /** The id route [routeId] of [setup] is recorded under. */
    fun idOf(routeId: String, setup: Setup) = setup.route(routeId)?.let { idOf(it, setup) } ?: routeId

    /**
     * A route's id plus a digest of what carries it (provider and place, or the imported server), so a route moved to
     * another provider or server, or given a Via, starts a new history instead of relabelling the old one. Name, colour and the filter
     * don't count. Only addresses, names and public keys go in, never a private key or password.
     */
    internal fun idOf(r: Route, setup: Setup? = null): String {
        val l = r.loc
        val what = when {
            r.wg != null -> listOf(if (r.wg.isAmnezia) "awg" else "wg", r.wg.endpoint, r.wg.publicKey)
            r.ovpn != null -> listOf("ovpn") + app.unbraid.data.Manual.ovpnServers(r.ovpn)
            r.relay != null -> listOf(r.relay.kind, r.own.orEmpty(), r.relay.server, r.relay.portText, r.relay.transport, r.relay.security)
            r.ss != null -> listOf("ss", r.ss.server, "${r.ss.port}")
            r.tsExit != null -> listOf("ts", r.tsExit)
            r.socks5 != null -> listOf("socks", r.socks5.packageName, r.socks5.identity, r.socks5.host, "${r.socks5.port}")
            r.nbExit != null -> listOf("nb", r.nbExit)
            else -> listOf(l.provider, l.countryCode, l.countryId, l.cityId, l.city, l.region, l.group, l.protocol, l.pinned?.host).map { "$it" }
        }
        // Running on a spare at the main's own address ([Setup.onSpares]).
        val spare = if (r.own != null && r.spare == r.own) listOf("spare", r.own) else emptyList()
        // A Via entry can change server in place. Use its own fingerprint from the same setup, one hop only.
        val via = r.via?.let { entry ->
            val first = setup?.route(entry)
            // Either hop can share a host with another pin. Keep single-hop history IDs unchanged.
            fun pin(hop: Route) = if (hop.imported) null else hop.loc.pinned?.let { LinkPicker.pinKey(hop.loc.provider, it) }
            listOfNotNull("via", first?.let { idOf(it) } ?: entry, first?.let(::pin), if (r.viaNative) "one" else "two", pin(r))
        }.orEmpty()
        val digest = java.security.MessageDigest.getInstance("SHA-256").digest((what + spare + via).joinToString("\u0000").toByteArray())
        return r.id + "@" + digest.take(5).joinToString("") { "%02x".format(it) }
    }

    /** Recorded before ids carried [idOf]'s digest: which provider or server carried it isn't known. */
    fun legacy(id: String) = '@' !in id && id != HOME && id != DIRECT && !id.startsWith(SpeedTest.NODE)

    /** Worker only: keeps what the consent text promises, whatever else happens. */
    internal fun pruneNow() {
        if (!ctx.getDatabasePath(FILE).exists()) return
        val now = System.currentTimeMillis()
        val today = dayOf(now)
        val d = db
        d.execSQL("DELETE FROM hourly WHERE h < ?", arrayOf<Any>((today - 8) * 24))
        listOf("daily", "server").forEach { d.execSQL("DELETE FROM $it WHERE d < ?", arrayOf<Any>(today - 399)) }
        d.execSQL("DELETE FROM peak") // speeds seen in use, no longer kept (the table stays for older databases)
        d.execSQL("DELETE FROM span WHERE start < ?", arrayOf<Any>(now - 400 * 24 * HOUR))
        // The last 100 tests, a combined run counting once and kept or dropped whole.
        d.execSQL("DELETE FROM test WHERE at < ? OR (CASE grp WHEN 0 THEN at ELSE grp END) NOT IN " +
            "(SELECT DISTINCT CASE grp WHEN 0 THEN at ELSE grp END k FROM test ORDER BY k DESC LIMIT $TESTS_KEPT)", arrayOf<Any>(now - 400 * 24 * HOUR))
        // An exit's name and colour go with the last row that needs them.
        d.execSQL("DELETE FROM appname WHERE pkg NOT IN (SELECT app FROM daily)")
        d.execSQL("DELETE FROM exit WHERE id NOT IN (SELECT exit FROM hourly UNION SELECT exit FROM daily UNION SELECT exit FROM server UNION SELECT exit FROM test)")
    }

    // ---- sessions: protected and paused spans, from the service state ------------------------------------------

    /** A close keeps its original end until the worker can write it, even after another phase starts. */
    internal class Sessions {
        var open: Pair<Long, Boolean>? = null
            private set
        private val closed = ArrayDeque<Triple<Long, Long, Boolean>>()

        fun change(p: Phase, now: Long) {
            open?.let { (start, paused) -> closed.addLast(Triple(start, now, paused)) }
            open = when (p) { Phase.On -> now to false; Phase.Paused -> now to true; else -> null }
        }

        fun flushClosed(write: (Long, Long, Boolean) -> Unit) {
            while (closed.isNotEmpty()) {
                val (start, end, paused) = closed.first()
                write(start, end, paused)
                closed.removeFirst()
            }
        }

        fun reset(now: Long) {
            closed.clear()
            open = open?.let { now to it.second }
        }
    }

    private val sessions = Sessions()
    /** Keeps a paused run's open span current: while paused there are no engine status messages to checkpoint it. */
    private var pauseTick: java.util.concurrent.ScheduledFuture<*>? = null
    private const val PAUSE_TICK = 25_000L

    /** On every phase change (Off when stats are turned off): closes the running span, opens the next while recording. */
    fun phase(p: Phase) = post {
        sessions.change(if (recording) p else Phase.Off, System.currentTimeMillis())
        pauseTick?.cancel(false)
        pauseTick = sessions.open?.takeIf { it.second }?.let { worker.scheduleWithFixedDelay({ post { checkpointNow() } }, PAUSE_TICK, PAUSE_TICK, java.util.concurrent.TimeUnit.MILLISECONDS) }
        checkpointNow()
    }

    private fun writeSpan(start: Long, end: Long, paused: Boolean) =
        db.execSQL("INSERT OR REPLACE INTO span VALUES(?,?,?)", arrayOf<Any>(start, end, if (paused) 1 else 0))

    /** Worker only: keeps the open span's end current, so a killed process loses at most half a minute. */
    internal fun checkpointNow() {
        sessions.flushClosed(::writeSpan)
        if (recording) sessions.open?.let { (s, p) -> writeSpan(s, System.currentTimeMillis(), p) }
    }

    // ---- lifecycle -------------------------------------------------------------------------------------------------

    fun start() = post { Collector.startNow(); pruneNow() }
    // Bytes accepted while recording are kept even if recording was just turned off.
    fun stop() = post { Collector.stopNow(); flushNow(force = true) }

    /** Bumped by every delete: a speed test started before one must not write its result after it. */
    @Volatile var epoch = 0
        private set

    /** Erases everything: the file and its journal. Recording, if on, carries on from now. */
    fun delete() = post {
        epoch++
        val wasOn = Collector.running
        Collector.stopNow()
        clearPending()
        sessions.reset(System.currentTimeMillis())
        helper?.close(); helper = null
        ctx.deleteDatabase(FILE)
        if (wasOn && recording) Collector.startNow()
    }

    /** A combined run starts with its total, then one row per exit in consecutive milliseconds. Move it as a unit. */
    internal fun placeTests(ts: List<Test>, taken: Set<Long>): List<Test> {
        var start = ts.first().at
        while (ts.indices.any { start + it in taken }) start++
        return ts.mapIndexed { i, t -> t.copy(at = start + i, grp = if (t.grp == 0L) 0L else start) }
    }

    /** Saves a test, or a combined run's tests, together at the first free time from the supplied start. */
    fun saveTests(ts: List<Test>, startedIn: Int) = post {
        if (!recording || startedIn != epoch) return@post
        val d = db
        d.transaction {
            // Older runs can have a group id different from the time of their total.
            val taken = d.rawQuery("SELECT at FROM test UNION SELECT grp FROM test WHERE grp != 0", null).use { c ->
                buildSet { while (c.moveToNext()) add(c.getLong(0)) }
            }
            placeTests(ts, taken).forEach { t ->
                d.execSQL("INSERT INTO test(at, exit, via, server, ip, down, up, idle, busy_down, busy_up, grp, n) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                    arrayOf<Any>(t.at, t.exit, t.via, t.server, t.ip, t.down, t.up, t.idle, t.busyDown, t.busyUp, t.grp, t.n))
            }
            labelExits(d, ts.map { it.exit })
        }
        pruneNow()
    }

    fun size(): Long = ctx.getDatabasePath(FILE).let { if (it.exists()) it.length() else 0L }

    /**
     * Runs a read on the worker after writing pending sums, so it sees the latest and never races a delete. Call off
     * the main thread (never from the worker itself).
     */
    fun <T> read(f: () -> T): T? { val t = FutureTask { runCatching { runCatching { flushNow() }; runCatching { maybePrune() }; f() }.getOrNull() }; worker.execute(t); return runCatching { t.get() }.getOrNull() }

    // ---- reading (worker: call through read) ---------------------------------------------------------------------------------------

    data class Exit(val id: String, val code: String, val name: String, val hue: Int, val via: String)
    data class Bytes(val up: Long, val down: Long) { val total get() = up + down }
    /** [idle] is the ping in ms; [grp] the combined run it was part of (0 = alone), with [n] exits sharing the line. */
    data class Test(val at: Long, val exit: String, val via: String, val server: String, val ip: String, val down: Long, val up: Long, val idle: Int, val busyDown: Int, val busyUp: Int, val grp: Long = 0, val n: Int = 1)

    private inline fun <T> rows(sql: String, args: Array<String> = emptyArray(), read: (android.database.Cursor) -> T): List<T> =
        if (!ctx.getDatabasePath(FILE).exists()) emptyList()
        else runCatching { db.rawQuery(sql, args).use { c -> buildList { while (c.moveToNext()) add(read(c)) } } }.getOrDefault(emptyList())

    fun exits(): Map<String, Exit> = rows("SELECT id, code, name, hue, via FROM exit") { Exit(it.getString(0), it.getString(1), it.getString(2), it.getInt(3), it.getString(4)) }.associateBy { it.id }

    /** Bytes per exit per day, for days [from, to]. */
    fun perDay(from: Long, to: Long) =
        rows("SELECT d, exit, SUM(up), SUM(down) FROM daily WHERE d BETWEEN ? AND ? GROUP BY d, exit", arrayOf("$from", "$to")) { Triple(it.getLong(0), it.getString(1), Bytes(it.getLong(2), it.getLong(3))) }.byKey()

    /** Bytes per exit per hour of one day (the Day view). */
    fun perHour(day: Long) =
        rows("SELECT h, exit, up, down FROM hourly WHERE h BETWEEN ? AND ?", arrayOf("${day * 24}", "${day * 24 + 23}")) { Triple(it.getLong(0) - day * 24, it.getString(1), Bytes(it.getLong(2), it.getLong(3))) }.byKey()

    private fun List<Triple<Long, String, Bytes>>.byKey(): Map<Long, Map<String, Bytes>> = groupBy({ it.first }, { it.second to it.third }).mapValues { it.value.toMap() }

    /** Bytes per app and exit over days [from, to], largest first. */
    fun apps(from: Long, to: Long) = foldUid(rows("SELECT app, exit, SUM(up)+SUM(down) b FROM daily WHERE d BETWEEN ? AND ? GROUP BY app, exit ORDER BY b DESC", arrayOf("$from", "$to")) { Triple(it.getString(0), it.getString(1), it.getLong(2)) })

    /** The names apps had when first seen, for those still in the data. */
    fun appNames(): Map<String, AppName> = rows("SELECT pkg, name, shared FROM appname") { it.getString(0) to AppName(it.getString(1), it.getInt(2) == 1) }.toMap()

    fun servers(exit: String, from: Long, to: Long) = rows("SELECT name, SUM(bytes) b FROM server WHERE exit = ? AND d BETWEEN ? AND ? GROUP BY name ORDER BY b DESC", arrayOf(exit, "$from", "$to")) { it.getString(0) to it.getLong(1) }

    /** Spans overlapping [from, to) ms: start, end, paused. The open span counts up to now. */
    fun spans(from: Long, to: Long): List<Triple<Long, Long, Boolean>> {
        val stored = rows("SELECT start, end, paused FROM span WHERE end > ? AND start < ? ORDER BY start", arrayOf("$from", "$to")) { Triple(it.getLong(0), it.getLong(1), it.getInt(2) == 1) }
        val live = sessions.open?.let { (s, p) -> Triple(s, System.currentTimeMillis(), p) }
        return (stored.filter { it.first != live?.first } + listOfNotNull(live)).map { (s, e, p) -> Triple(maxOf(s, from), minOf(e, to), p) }.filter { it.second > it.first }
    }

    fun tests() = rows("SELECT at, exit, via, server, ip, down, up, idle, busy_down, busy_up, grp, n FROM test ORDER BY at DESC") {
        Test(it.getLong(0), it.getString(1), it.getString(2), it.getString(3), it.getString(4), it.getLong(5), it.getLong(6), it.getInt(7), it.getInt(8), it.getInt(9), it.getLong(10), it.getInt(11))
    }

    // ---- live view -----------------------------------------------------------------------------------------------

    /** The last 60 one-second samples of download per exit (bits/s), plus the current totals; only while watched. */
    data class Live(val down: Map<String, FloatArray> = emptyMap(), val downNow: Long = 0, val upNow: Long = 0)

    internal val _live = MutableStateFlow(Live())
    val live = _live.asStateFlow()

    /** The foreground screen needs live samples every second. Otherwise record every 15 s. */
    @Volatile var watching = false
        set(v) { if (field != v) { field = v; post { Collector.retimeNow() } } }
}

/**
 * One daemon thread runs every engine client's connect and disconnect, in submission order: a client retired while its
 * connect still runs is disconnected after that connect returns, never connected after its disconnect.
 */
internal class ClientWorker {
    private val thread = Executors.newSingleThreadExecutor { Thread(it, "stats-client").apply { isDaemon = true } }
    fun submit(f: () -> Unit) = thread.execute(f)
}

/**
 * The engine's status and connection streams, reconciled per connection into [Stats]. Callbacks copy what they need
 * and queue it to the worker; the fields below are touched on the worker only.
 */
internal object Collector {
    private class Conn(val app: String, val exit: String, val server: String?, var up: Long, var down: Long)
    private class Ev(val type: Long, val id: String, val total: Pair<Long, Long>?, val delta: Pair<Long, Long>, val uid: Int, val tag: String?, val closed: Boolean, val created: Long, val probe: String?, val pkg: String?,
        /** The name the connection goes to, when the engine knows one. Only compared with the user's websites, never kept. */
        val host: String?,
        /** An address rule carried it (the home network or the LAN), not an app's or a website's route. */
        val byAddress: Boolean = false,
        /** The rule for a list that carried it, and the list. */
        val listed: Pair<ListRule, RuleList>? = null)

    private var client: CommandClient? = null
    /** Every client's connect and disconnect, ordered on one thread ([ClientWorker]). */
    private val clients = ClientWorker()
    /**
     * What the engine ran when this subscription began (the service resubscribes after each engine start): events
     * still queued from the engine before are labelled by its setup, not the next one's.
     */
    private var engine = Triple(app.unbraid.data.Setup(), emptyMap<String, String>(), emptyMap<String, app.unbraid.data.Server>())
    /** That engine's number ([VpnState.engine]): a node test's switch counts only for its own events. */
    private var engineNo = 0
    /** The tailnet domain that engine was given: a Headscale tailnet's own names are its, never a rule's. */
    private var suffix: String? = null
    private var appliedSites: Map<String, String>? = null
    private var interval = 0L
    private val seen = HashMap<String, Conn>()
    private var lastFlush = 0L
    private var lastTick = 0L
    private val window = HashMap<String, Long>()
    private var windowUp = 0L
    /** Drawn on the live chart but never a peak: bytes reported at a close (they span an unknown time), and our own. */
    private val closing = HashMap<String, Long>()
    private var closingUp = 0L
    /** A fresh recording (also after Delete) sets the earliest time any replay can count from. */
    private var recordingStart = 0L
    /** Connections first seen in a replay are counted in full if they began after this (a resubscription gap), else baselined. */
    private var countFrom = Long.MAX_VALUE
    /** When this subscription began, and last heard from the engine (wall ms). */
    private var startedAt = 0L
    private var heard = 0L
    private var retries = 0
    /** Connections counted up to their close: a replay lists recently closed ones again, and they mustn't count twice. */
    private val done = object : LinkedHashSet<String>() {
        override fun add(element: String) = super.add(element).also { if (size > 4096) remove(first()) }
    }
    val running get() = client != null
    private val fast get() = interval == 1_000_000_000L

    /** Allow two seconds of overlap and keep the earliest gap across retries until a replay lands. */
    internal fun replayFrom(recordingStart: Long, lastHeard: Long, pending: Long) =
        minOf(pending, lastHeard - 2_000).coerceAtLeast(recordingStart)

    fun startNow(retime: Boolean = false) {
        val now = System.currentTimeMillis()
        if (retime && client != null) {
            countFrom = replayFrom(recordingStart, heard.takeIf { it > 0 } ?: now, countFrom)
        } else {
            recordingStart = now
            countFrom = Long.MAX_VALUE // A fresh start baselines what's open.
        }
        stopClient()
        engine = Triple(UnbraidVpn.runningForStats ?: Unbraid.store.setup.value, UnbraidVpn.tags, UnbraidVpn.state.value.servers)
        engineNo = UnbraidVpn.state.value.engine
        suffix = UnbraidVpn.state.value.tsSuffix
        startedAt = now
        interval = if (Stats.watching) 1_000_000_000L else 15_000_000_000L
        val c = Libbox.newCommandClient(Handler(Stats.gen), CommandClientOptions().apply {
            addCommand(Libbox.CommandStatus); addCommand(Libbox.CommandConnections); statusInterval = interval
        })
        client = c
        val g = Stats.gen
        clients.submit { runCatching { c.connect() }.onFailure { Log.w("Unbraid", "stats: no engine connection"); Stats.post { retry(g) } } }
    }

    /** A subscription the engine dropped (not one we stopped) comes back after a growing pause, the ledger kept. Worker only: [retries] is its own. */
    private fun retry(gen: Int) {
        val wait = 2_000L shl retries.coerceAtMost(5)
        android.os.Handler(android.os.Looper.getMainLooper()).postDelayed({
            Stats.post { if (gen == Stats.gen && client != null) { retries++; startNow(retime = true) } }
        }, wait)
    }

    private fun stopClient() {
        client?.let { c -> client = null; clients.submit { runCatching { c.disconnect() } } }
        Stats.gen++
        appliedSites = null
        lastTick = 0; heard = 0; window.clear(); windowUp = 0; closing.clear(); closingUp = 0
        Stats._live.value = Stats.Live()
    }

    /** Recording ends: the ledger goes too (a later start baselines whatever is open then). */
    fun stopNow() { stopClient(); seen.clear(); done.clear(); retries = 0 }

    /** A new sampling rate needs a new subscription. The ledger stays: its replay reconciles, nothing is lost. */
    fun retimeNow() { if (client != null) startNow(retime = true) }

    /** Use the two-part rule to count named Tailscale peers. */
    internal fun tailnetOverlap(rule: String, host: String, domains: List<String>): Boolean {
        if (domains.isEmpty() || !rule.startsWith("domain_suffix=")) return false
        val names = domains.singleOrNull() ?: domains.joinToString(" ", "[", "]")
        val prefix = "domain_suffix=$names && ip_cidr="
        return rule.startsWith(prefix) && Compiler.ipv4(rule.removePrefix(prefix)) != null &&
            domains.any { Sites.under(host.lowercase().trimEnd('.'), it) }
    }

    /** gomobile calls back on its own threads: copy the values out and queue them with this subscription's generation. */
    private class Handler(val gen: Int) : CommandClientHandler {
        private val setup = engine.first
        private val domains = setup.home.let { if (it.tailscale && it.netbird) Compiler.tsDomains(it, suffix) else emptyList() }

        override fun writeConnectionEvents(events: ConnectionEvents) {
            val list = ArrayList<Ev>()
            val it = events.iterator()
            while (it.hasNext()) {
                val e = it.next()
                val c = e.connection
                val tag = c?.let { x -> first(x.chain()) }
                val host = c?.let { x -> x.domain.ifEmpty { x.destination.substringBeforeLast(':') } }
                val rule = c?.rule.orEmpty()
                val byAddress = rule.startsWith("ip_cidr") || tag == Compiler.TS_TAG && c?.inbound != Compiler.PROBE &&
                    tailnetOverlap(rule, host.orEmpty(), domains)
                list += Ev(e.type.toLong(), e.id, c?.let { x -> x.uplinkTotal to x.downlinkTotal }, e.uplinkDelta to e.downlinkDelta,
                    c?.processInfo?.userID ?: -1, tag, (c?.closedAt ?: 0) > 0, c?.createdAt ?: 0, c?.takeIf { it.inbound == Compiler.PROBE }?.user,
                    c?.processInfo?.packageNames()?.let { p -> buildList { while (p.hasNext()) add(p.next()) }.minOrNull() },
                    host, byAddress, Lists.ofRule(rule, setup))
            }
            val reset = events.reset
            Stats.post { if (gen == Stats.gen) { heard = System.currentTimeMillis(); retries = 0; apply(list, reset) } }
        }

        override fun writeStatus(message: StatusMessage) = Stats.post {
            if (gen != Stats.gen) return@post
            val now = System.currentTimeMillis()
            heard = now
            // Quiet seconds bring no traffic batch: the status tick moves the live chart on by the seconds missed.
            if (lastTick == 0L) lastTick = android.os.SystemClock.elapsedRealtime()
            val quiet = android.os.SystemClock.elapsedRealtime() - lastTick
            if (fast && quiet > 1_600) sample(now, ((quiet + 500) / 1000).toInt())
            // Monotonic, so setting the phone's clock back can't stall saving.
            val up = android.os.SystemClock.elapsedRealtime()
            if (up - lastFlush > 25_000) { lastFlush = up; Stats.flushNow(); Stats.checkpointNow() }
        }

        override fun connected() = Unit
        override fun disconnected(message: String?) = Stats.post { retry(gen) } // its wait is worked out from the worker's own count
        override fun clearLogs() = Unit
        override fun initializeClashMode(modeList: StringIterator?, currentMode: String?) = Unit
        override fun setDefaultLogLevel(level: Int) = Unit
        override fun updateClashMode(newMode: String?) = Unit
        override fun writeGroups(message: OutboundGroupIterator?) = Unit
        override fun writeLogs(messageList: LogIterator?) = Unit
        override fun writeOutbounds(message: OutboundGroupItemIterator?) = Unit
    }

    /**
     * New and Closed carry a connection's totals, Update the change since the last one. A connection's app, exit and
     * server are fixed when it is first seen, against the configuration the engine actually runs.
     */
    private fun apply(events: List<Ev>, reset: Boolean) {
        val now = System.currentTimeMillis()
        val (setup, tags, servers) = engine
        uidPackages.clear() // a uid can change hands between batches
        val ids = HashMap<String, String>() // the recorded id of each exit, worked out once per batch (a replay lists hundreds)
        val open = { e: Ev ->
            // The setup and tailnet domain stay the same for this subscription.
            val applied = appliedSites ?: Sites.applied(setup, reported = suffix).also { appliedSites = it }
            // A connection to a website with a route of its own counts under that website, not under the app that opened it.
            // One that went by a list counts under the list: the engine says which, after every website.
            val rule = if (e.probe != null) null else ruled(e.host, setup, suffix)
            val byRule = rule != null
            val site = if (e.probe != null) null else siteOf(e.host, applied.keys, byRule)
            val app = if (e.probe != null) Stats.ctx.packageName else site?.let { Stats.SITE + it } ?: e.listed?.let { (_, list) -> Stats.LIST + list.name } ?: appOf(e).also(Stats::noteApp).pkg
            val tested = if (e.probe != null) SpeedTest.exitOn(e.tag, engineNo, e.probe) else SpeedTest.nodeExitOn(e.tag, engineNo)
            val exit = exitOf(e.tag, site?.let(applied::get) ?: e.listed?.first?.to ?: setup.routeOf(app), rule, setup, tags, e.byAddress, tested)
            Conn(app, ids.getOrPut(exit) { Stats.note(exit, setup) }, servers[exit]?.name, 0, 0)
        }
        val replayed = HashSet<String>()
        var batch = false
        val relays = app.unbraid.vpn.UnbraidVpn.running?.activeRoutes.orEmpty().mapNotNullTo(HashSet()) { it.socks5?.packageName }
        for (e in events) {
            var up: Long
            var down: Long
            val c: Conn
            when (e.type) {
                Libbox.ConnectionEventNew -> {
                    val t = e.total ?: continue
                    replayed += e.id
                    val known = seen[e.id]
                    if (known != null) {
                        // Replayed and already counted: add only what it did while we weren't listening.
                        up = (t.first - known.up).coerceAtLeast(0); down = (t.second - known.down).coerceAtLeast(0); c = known
                        if (e.closed) { seen.remove(e.id); done += e.id } else { known.up = t.first; known.down = t.second }
                    } else {
                        if (e.id in done) continue
                        // Unknown in a replay: born during a resubscription gap → count it; open since before recording → baseline.
                        val fresh = !reset || e.created >= countFrom
                        if (e.closed && !fresh) continue
                        c = open(e).also { it.up = t.first; it.down = t.second }
                        if (e.closed) done += e.id else seen[e.id] = c
                        if (!fresh) continue
                        up = t.first; down = t.second
                    }
                }
                Libbox.ConnectionEventUpdate -> {
                    batch = true
                    c = seen[e.id] ?: continue
                    up = e.delta.first; down = e.delta.second
                    c.up += up; c.down += down
                }
                Libbox.ConnectionEventClosed -> {
                    val known = seen.remove(e.id)
                    // The engine's event queue can drop a New: a connection born while listening still counts in full.
                    if (known == null && (e.id in done || e.created < startedAt)) continue
                    done += e.id
                    val t = e.total ?: continue // Even a close without totals retires the connection.
                    c = known ?: open(e)
                    up = (t.first - c.up).coerceAtLeast(0); down = (t.second - c.down).coerceAtLeast(0)
                }
                else -> continue
            }
            // What a proxy app sends on for others was counted as theirs already.
            if (c.exit != DIRECT || c.app !in relays) Stats.add(now, c.app, c.exit, c.server, up, down)
            if (fast && liveEvent(e.type, e.created, startedAt, now, reset, c.exit)) when {
                c.app == Stats.ctx.packageName || e.type == Libbox.ConnectionEventClosed -> { closing.merge(c.exit, down, Long::plus); closingUp += up }
                up > 0 || down > 0 -> { window.merge(c.exit, down, Long::plus); windowUp += up }
            }
        }
        // After a reload the old engine's connections never close: a full replay says which ones still exist.
        if (reset) { seen.keys.retainAll(replayed); countFrom = Long.MAX_VALUE }
        if (fast && batch) sample(now, 1)
    }

    /** New may already carry the entire transfer. Only take it if it began within this subscription's last second. */
    internal fun liveEvent(type: Long, created: Long, started: Long, now: Long, reset: Boolean, exit: String) =
        !reset && exit != DIRECT && (type != Libbox.ConnectionEventNew || created >= started && now - created in 0L..1_000L)

    /**
     * Closes the live window: the series and headline come from it. The engine sends one traffic batch per
     * second with that second's bytes, so a batch is one sample whenever it arrives (timing it here would turn a late
     * batch and the one after into a spike and a gap). Quiet seconds send none: status ticks fill them in.
     */
    private fun sample(now: Long, seconds: Int) {
        lastTick = android.os.SystemClock.elapsedRealtime()
        val prev = Stats.live.value.down
        val down = (prev.keys + window.keys + closing.keys).associateWith { k ->
            val bps = (window[k] ?: 0L) * 8 / seconds
            val shown = bps + (closing[k] ?: 0L) * 8 / seconds
            val series = prev[k] ?: FloatArray(60)
            series.copyOfRange(seconds.coerceAtMost(60), 60) + FloatArray(seconds.coerceAtMost(60)) { shown.toFloat() }
        }
        Stats._live.value = Stats.Live(down, down.values.sumOf { it.last().toDouble() }.toLong(), (windowUp + closingUp) * 8 / seconds)
        window.clear(); windowUp = 0; closing.clear(); closingUp = 0
    }

    private val uidPackages = HashMap<Int, List<String>>()

    /** The app as the engine found it for this connection, and whether other apps share its uid; looked up afresh each batch. */
    private fun appOf(e: Ev) = Stats.resolveApp(e.pkg, e.uid, if (e.uid < 0) null else uidPackages.getOrPut(e.uid) { Stats.ctx.packageManager.getPackagesForUid(e.uid)?.toList().orEmpty() })

    /** The DNS rule that answers [host] now, if any ([reported]: the tailnet domain the engine runs with). */
    internal fun ruled(host: String?, setup: Setup, reported: String? = null) = host?.let { DnsRules.answer(it, setup, reported) }?.takeIf { it.placed }?.rule

    /** The website a connection to [host] counts under; none for a name a rule of yours answers ([ruled]): its tunnel, ahead of any website. */
    internal fun siteOf(host: String?, sites: Set<String>, ruled: Boolean): String? {
        if (ruled || host == null || sites.isEmpty()) return null
        // Most specific first, as in Sites.match, using the applied map's keys.
        var name = host.lowercase().trimEnd('.')
        while (name !in sites) {
            val dot = name.indexOf('.')
            if (dot < 0) return null
            name = name.substring(dot + 1)
        }
        return name
    }

    /** The same for a name [rule] answers: a network's rule may ask its server through the default route, which then carries the name, not the home (it doesn't when that route can't run: the tag tells). */
    internal fun exitOf(tag: String?, own: String, rule: DnsRule?, setup: Setup, tags: Map<String, String>, byAddress: Boolean, node: String?) =
        if (rule?.via == DnsRules.VIA_EXIT && tag == tags[setup.defaultRoute]) exitOf(tag, setup.defaultRoute, tags, byAddress, node = node) else exitOf(tag, own, tags, byAddress, rule != null, node)

    /**
     * The tunnel tag says which tunnel; when routes share it, the app's or website's [own] route among them says which route.
     * [node]: the exit a speed test puts it on (home addresses and a rule's names stay the home's).
     */
    internal fun exitOf(tag: String?, own: String, tags: Map<String, String>, byAddress: Boolean = false, ruled: Boolean = false, node: String? = null): String {
        if (node != null && !ruled && !byAddress) return node
        if (tag == null || tag == "direct") return DIRECT
        // The home network over Tailscale shares its tunnel with a Tailscale exit: the rule that carried it tells them apart,
        // a home address or a name a rule of yours answers ([ruled]). The tag itself always says which tunnel. NetBird's
        // networks share its endpoint with a NetBird exit the same way.
        val mesh = tag == Compiler.TS_TAG || tag == Compiler.NB_TAG
        if (tag == "home-wg" || (byAddress || ruled) && mesh) return Stats.HOME
        val candidates = tags.filterValues { it == tag }.keys
        if (candidates.isEmpty()) return if (mesh) Stats.HOME else tag.removePrefix("r-")
        return if (own in candidates) own else if (mesh) Stats.HOME else candidates.first()
    }

    private fun first(s: StringIterator?): String? {
        if (s == null) return null
        while (s.hasNext()) s.next().let { if (it.startsWith("r-") || it.startsWith("home-") || it == "direct") return it }
        return null
    }
}
