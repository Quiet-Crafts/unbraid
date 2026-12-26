package app.unbraid.vpn

import app.unbraid.vpn.VpnState.Phase

/** The state of the share screen's gate, first missing thing first. Only [Ready] lets a file be looked at. */
enum class ShareGate(val readsFiles: Boolean = false) {
    Unreadable, Terms, FileSharingOff, ReachOff, NotSignedIn, VpnOff, VpnPaused, Starting, Ready(true)
}

/** One device row of the picker: [reason] is why it can't be chosen, null when it can. */
class PickerRow(val id: String, val name: String, val sub: String, val reason: String?, /** A second line for a device that is not this user's own: its MagicDNS name and whose it is; null for an own device. */ val also: String? = null)

class PickerModel(val ready: List<PickerRow>, val unavailable: List<PickerRow>, val searchable: Boolean)

/**
 * What a share may be and what the screen says about it: pure decisions, so each is tested without a phone. Nothing here
 * opens a file; the Activity asks again, at the provider, before it reads a byte.
 */
object TaildropIntake {
    const val MAX_FILES = 100

    /** One reader of provider names at a time, process-wide: a share that hangs one is refused, never given a second thread. */
    object ReaderGate {
        private val busy = java.util.concurrent.atomic.AtomicBoolean()
        fun tryEnter() = busy.compareAndSet(false, true)
        fun exit() = busy.set(false)
    }

    /** What the Activity reads off a Uri; nothing else of it is judged. */
    class Parts(val scheme: String?, val authority: String?, val text: String)

    class Taken(val uris: List<String>, val rejected: Int, val tooMany: Boolean) {
        /** At least one file, and nothing refused: a share with one bad entry is refused whole, never trimmed. */
        val clean get() = uris.isNotEmpty() && rejected == 0 && !tooMany
    }

    /** True when [p] is a content URI of another app's provider. [own]: this app's provider authorities. */
    private fun fine(pkg: String, own: Set<String>, p: Parts): Boolean {
        if (!"content".equals(p.scheme, ignoreCase = true)) return false
        val a = p.authority?.lowercase()?.takeIf { it.isNotBlank() } ?: return false
        if ('@' in a) return false
        // The authority judged is the one in the text that is read: one URI, never two.
        if (p.text.substringAfter("//", "").substringBefore('/').substringBefore('?').substringBefore('#').lowercase() != a) return false
        val me = pkg.lowercase()
        if (a == me || a.startsWith("$me.") || own.any { it.equals(a, ignoreCase = true) }) return false // never the app's own files
        val path = p.text.substringAfter("//", "").substringAfter('/', "").substringBefore('?').substringBefore('#')
        // Decoded the way a provider reads it: an encoded dot or slash cannot hide a step up.
        return path.replace("%2e", ".", ignoreCase = true).replace("%2f", "/", ignoreCase = true).replace("%5c", "/", ignoreCase = true)
            .replace('\\', '/').split('/').none { it == ".." }
    }

    /** Typed stream entries first, then the clip's, in order, once each. */
    fun accept(pkg: String, own: Set<String>, all: List<Parts>): Taken {
        val seen = LinkedHashSet<String>()
        var bad = 0
        for (p in all) if (fine(pkg, own, p)) seen.add(p.text) else bad++
        return Taken(seen.take(MAX_FILES), bad, seen.size > MAX_FILES)
    }

    /**
     * What a share is, given who may have sent it: the sender's own right to read each file is proven by the system only when
     * the intent carries the read-grant flag (the system refuses to deliver it for files the sender can't grant), and every typed
     * stream entry is among the clip's entries (the system copies them there to check them). Anything else could name a file this
     * app holds a grant for from some earlier, unrelated choice, so it is refused ([null]); no files at all is just empty.
     */
    fun merge(grantFlag: Boolean, stream: List<Parts>, clip: List<Parts>): List<Parts>? {
        if (stream.isEmpty() && clip.isEmpty()) return emptyList()
        if (!grantFlag) return null
        val inClip = clip.map { it.text }.toSet()
        if (stream.any { it.text !in inClip }) return null
        return stream + clip
    }

    /** A name a peer's folder can hold; "file N" when the provider gave none that is usable. */
    fun name(raw: String?, index: Int): String = TaildropNames.clean(raw) ?: "file ${index + 1}"

    /** The provider's size when it is a plain number, else -1 (unknown: the job then asks nothing of it). */
    fun size(raw: Long?): Long = raw?.takeIf { it >= 0 } ?: -1

    fun gate(termsOk: Boolean, unreadable: Boolean, choice: Boolean, reach: Boolean, phase: Phase, tsStored: Boolean, tsState: String?): ShareGate = when {
        unreadable -> ShareGate.Unreadable
        !termsOk -> ShareGate.Terms
        !choice -> ShareGate.FileSharingOff
        !reach -> ShareGate.ReachOff
        phase == Phase.Off -> ShareGate.VpnOff
        phase == Phase.Paused -> ShareGate.VpnPaused
        !tsStored || tsState == "NeedsLogin" -> ShareGate.NotSignedIn
        phase != Phase.On || tsState != "Running" -> ShareGate.Starting
        else -> ShareGate.Ready
    }

    fun picker(dir: TsDirectory?, query: String, now: Long): PickerModel {
        val all = dir?.owners?.flatMap { it.devices }.orEmpty().filter { it.id.isNotBlank() }
        val q = query.trim()
        val shown = if (q.isNotEmpty()) all.filter { it.name.contains(q, ignoreCase = true) } else all
        fun row(d: TsDevice, reason: String?) = PickerRow(d.id, d.name, reason ?: "Online", reason, shared(d))
        val ready = shown.filter { it.canReceiveFiles && it.online && it.id.isNotBlank() }.sortedBy { it.name.lowercase() }.map { row(it, null) }
        val rest = shown.filter { d -> ready.none { it.id == d.id } }.sortedBy { it.name.lowercase() }.map { d ->
            row(d, when {
                !d.canReceiveFiles -> if (d.os.equals("tvOS", true)) "Cannot receive files on Apple TV" else "Cannot receive files"
                else -> listOfNotNull("Offline", TsDevices.seen(d.lastSeen, now)).joinToString(" · ")
            })
        }
        return PickerModel(ready, rest, all.size > 6)
    }

    /** The line that tells another user's device from an own one of the same name; null for an own device. Clean already: it comes from [TsDevices]. */
    fun shared(d: TsDevice): String? = d.sharedFrom?.let { listOfNotNull(d.dns, "Shared from $it").joinToString(" · ") }

    /** The send in [p] if it is for the device with this id: by the stable id, never by a name two devices can share. */
    fun progressFor(p: SendProgress?, deviceId: String): SendProgress? = p?.takeIf { deviceId.isNotEmpty() && it.peer == deviceId }

    /** Two files called the same would overwrite each other on the peer: the later ones become "name (2)" before the extension. */
    fun unique(names: List<String>, senderId: String): List<String> {
        // The receiving engine adds this suffix while the file is in progress.
        val limit = 255 - ".$senderId.partial".toByteArray().size
        val used = HashSet<String>()
        return names.map { n ->
            val dot = n.lastIndexOf('.').takeIf { it > 0 && n.length - it < 32 }
            val ext = dot?.let { n.substring(it) }.orEmpty()
            var stem = dot?.let { n.substring(0, it) } ?: n
            var candidate: String
            var k = 1
            do {
                val suffix = if (k == 1) "" else " ($k)"
                // Leave room for the number and extension in UTF-8 bytes, taking off whole characters.
                while ((stem + suffix + ext).toByteArray().size > limit) {
                    require(stem.isNotEmpty())
                    stem = stem.dropLast(Character.charCount(stem.codePointBefore(stem.length)))
                }
                candidate = (stem + suffix + ext).trimEnd().takeIf(TaildropNames::ok) ?: "file$suffix"
                k++
            } while (!used.add(candidate.lowercase()))
            candidate
        }
    }

    /** The words for a send's state: a title and a sentence. Names are the device's own, shown on this phone's screen only. */
    fun outcome(p: SendProgress, userCancelled: Boolean): Pair<String, String> = when (val s = p.state) {
        is SendState.Sending -> "Sending" to listOf(p.deviceLabel, if (s.files > 1) "file ${s.file + 1} of ${s.files}" else null,
            s.size.takeIf { it > 0 }?.let { "${(s.sent * 100 / it).coerceIn(0, 100)}%" }).filterNotNull().joinToString(" · ")
        SendState.Done -> "Sent" to (if (p.files == 1) "1 file" else "${p.files} files") + " sent to ${p.deviceLabel}."
        SendState.MayHaveArrived -> "Stopped" to "Part or all of it may already have reached ${p.deviceLabel}."
        SendState.Cancelled -> if (userCancelled) "Cancelled" to "Nothing more was sent." else "Stopped" to "unbraid stopped sharing, or the device went away."
        is SendState.Failed -> "Couldn't send" to when (s.why) {
            SendFailure.Refused -> "The device didn't accept it. It may be offline, or file sharing may be off there."
            SendFailure.Interrupted -> "The connection dropped before it finished."
            SendFailure.Source -> "The file couldn't be read."
            SendFailure.Size -> "The file changed while it was being sent."
        }
    }

    fun overline(n: Int) = if (n == 1) "SEND FILE" else "SEND $n FILES"

    /** "name · size" for one file, "N files · total" for several; a size is shown only when every file's is known. */
    fun sub(names: List<String>, sizes: List<Long>, fmt: (Long) -> String): String {
        val known = sizes.all { it >= 0 }
        val total = if (known) fmt(sizes.sum()) else null
        return if (names.size == 1) listOfNotNull(names[0], total).joinToString(" · ") else listOfNotNull("${names.size} files", total).joinToString(" · ")
    }
}

/**
 * A cancel or a close that may arrive before the job's token exists (admission still running). Whichever of [publish] and
 * [stop] comes second sees the other and cancels; both seeing each other cancels twice, which a cancel by token allows.
 */
class LateCancel(private val cancel: (Long) -> Unit) {
    @Volatile private var token = 0L
    @Volatile var stopped = false; private set

    fun publish(t: Long) { token = t; if (stopped) cancel(t) }
    fun stop() { stopped = true; token.takeIf { it != 0L }?.let(cancel) }
}
