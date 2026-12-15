package app.unbraid.ui.tailnets

import app.unbraid.data.TailnetClaims
import app.unbraid.data.TailnetClaims.Reason

internal data class AddressKey(val account: Int, val cidr: String)
internal data class AddressEntry(val key: AddressKey, val device: DeviceUi, val blocked: String?) {
    val added get() = device.claim == Claim.Added && blocked == null
}

internal data class AddressBook(val entries: List<AddressEntry>, val shared: Map<String, String>, val canChoose: Boolean) {
    fun added(index: Int) = entries.count { it.key.account == index && it.added }
    val sharedText get() = if (shared.isEmpty()) null else "${shared.size} in both: blocked"
    val newCount get() = entries.count { canChoose && it.device.claim == Claim.New && it.blocked == null }
}

private fun Reason.message() = when (this) {
    Reason.InvalidAddress -> "Use a single IPv4 address"
    Reason.OutsideTailnet -> "Outside the Tailscale address range"
    Reason.Resolver -> "Used by Tailscale for DNS"
    Reason.Self -> "This phone"
    Reason.Fake -> "Used for local names"
    Reason.Tunnel -> "Used by the VPN"
    Reason.WireGuard -> "Used by WireGuard"
    Reason.Disputed -> "In both accounts"
}

/** Compare before filtering. A saved dispute still blocks both sides when one report is missing. */
internal fun AccountsUi.addressBook(): AddressBook {
    val raw = accounts.map { a -> a.devices.filterNot { ':' in it.address } }
    val disputed = TailnetClaims.disputed(raw.first().map { it.address }, raw.getOrNull(1).orEmpty().map { it.address })
    val self = raw.flatten().filter { it.thisPhone || it.reason == Reason.Self }
        .mapTo(mutableSetOf()) { it.address.removeSuffix("/32") }
    val shared = linkedMapOf<String, String>()
    val entries = raw.flatMapIndexed { index, devices ->
        devices.groupBy { it.address.removeSuffix("/32") }.map { (ip, reports) ->
            val key = AddressKey(index, "$ip/32")
            val device = reports.firstOrNull { it.claim == Claim.Added } ?: reports.first()
            val both = ip !in self && (key.cidr in disputed || reports.any { it.claim == Claim.Disputed || it.reason == Reason.Disputed })
            val reason = reports.firstNotNullOfOrNull { it.reason ?: TailnetClaims.reason(it.address, self) }
            val blocked = when {
                both -> {
                    val line = "${device.name} in ${accounts[index].label}"
                    shared[ip] = shared[ip]?.let { "$it and $line" } ?: line
                    "in both accounts: blocked"
                }
                reason != null -> "${reason.message()} · blocked"
                reports.any { it.claim == Claim.Reserved } -> "Unconfirmed · blocked"
                else -> null
            }
            AddressEntry(key, device.copy(address = ip, claim = if (both) Claim.Disputed else device.claim), blocked)
        }
    }
    val a = first.identity
    val b = second?.identity
    val canChoose = ready && reach && a != null && b != null && a.complete() && b.complete() && !a.sameNetwork(b) &&
        (first.active || first.state == AccountState.Review) && (second.active || second.state == AccountState.Review) && exits.isEmpty()
    return AddressBook(entries, shared, canChoose)
}

internal enum class AddressAction { Tick, Add, Copy }
internal data class AddressRow(
    val title: String, val sub: String, val key: AddressKey, val action: AddressAction? = null,
    val checked: Boolean = false,
)
internal data class AddressGroup(val title: String, val rows: List<AddressRow>, val user: String? = null)
internal data class AddressText(
    val intro: String?, val groups: List<AddressGroup>, val caption: String,
    val submit: String?, val dismiss: String?, val enabled: Boolean,
    val title: String = "Addresses", val add: String = "Add",
) {
    val selected get() = groups.flatMap { it.rows }.filter { it.action == AddressAction.Tick && it.checked }.map { it.key }
    fun claims(account: Int) = selected.filter { it.account == account }.map { it.cidr }
}

/** A null selection prefills the initial snapshot. A later refresh must not tick a new arrival. */
internal fun AccountsUi.addressText(selection: Set<AddressKey>? = null): AddressText {
    if (reconnecting) return AddressText(AccountState.Reconnecting.text, emptyList(),
        "Your address choices are saved.", null, null, false)
    val book = addressBook()
    val review = reviewing
    val groups = mutableListOf<AddressGroup>()
    val owners = accounts
    val entries = book.entries.filterNot { it.device.thisPhone || it.device.reason == Reason.Self || it.device.claim == Claim.Disputed }
    val eligible = entries.filter { it.blocked == null }
    fun AddressEntry.inUse() = (!unfinished || reviewStatus != null) && owners[key.account].active && added
    fun AddressEntry.row(action: AddressAction?, status: String) = AddressRow(device.name, "${device.address} · $status",
        key, action, action == AddressAction.Tick && (selection?.contains(key) ?: (!previouslyReviewed || added)))
    if (review) {
        accounts.forEachIndexed { index, a ->
            val rows = eligible.filter { it.key.account == index }.map {
                it.row(if (book.canChoose) AddressAction.Tick else null, it.device.presence())
            }
            groups += AddressGroup("${a.label} · ${count(rows.size, "device")}", rows, a.identity?.loginText)
        }
    } else {
        fun offer(title: String, claim: Claim) {
            val rows = eligible.filter { it.device.claim == claim && book.canChoose }
            if (rows.isNotEmpty()) groups += AddressGroup("$title · ${rows.size}", rows.map {
                it.row(AddressAction.Add, "${owners[it.key.account].label} · ${it.device.presence().lowercase()} · blocked")
            })
        }
        offer("New", Claim.New)
        offer("Not added", Claim.Skipped)
        val used = eligible.filter { it.inUse() }
        if (used.isNotEmpty()) groups += AddressGroup("In use · ${used.size}", used.map {
            it.row(null, "${owners[it.key.account].label} · ${it.device.presence().lowercase()}")
        })
    }
    val blocked = entries.filter { it.blocked != null || !review && !book.canChoose && !it.inUse() }
    if (blocked.isNotEmpty()) groups += AddressGroup("Blocked", blocked.map {
        val reason = it.blocked ?: if (it.added) "address kept · blocked" else "unconfirmed · blocked"
        it.row(null, "${owners[it.key.account].label} · $reason")
    })
    if (book.shared.isNotEmpty()) groups += AddressGroup("In both accounts · blocked", book.shared.map { (ip, line) ->
        AddressRow(ip, "$line. Blocked for both: unbraid never guesses.", AddressKey(-1, "$ip/32"))
    })
    val intro = when {
        !book.canChoose -> "Both accounts must be ready before you can add addresses."
        review -> "With two accounts, an app only reaches a tailnet device you have added here. " +
            "These are the devices each account reports now. Untick any you do not want."
        book.newCount == 1 -> "1 new device. It is blocked until you add it."
        book.newCount > 1 -> "${book.newCount} new devices. They are blocked until you add them."
        else -> null
    }
    return if (review) AddressText(intro, groups,
        "unbraid reconnects for a moment to apply this. Any other tailnet address stays blocked.",
        "Use these", "Not now", book.canChoose && groups.any { group -> group.rows.any { it.checked } })
    else AddressText(intro, groups,
        "Adding reconnects for a moment. A device that moves to an address in both accounts is blocked again.",
        null, null, false)
}

internal data class DevicesText(
    val groups: List<AddressGroup>, val title: String = "Devices", val search: String = "Search name or address",
    val caption: String = "Reach these by address. Tap a device to copy it. Device names and ping for this account are not in this test build.",
)

internal fun AccountsUi.devicesText(index: Int, query: String = ""): DevicesText {
    val a = accounts[index]
    val rows = addressBook().entries.filter { it.key.account == index }
    fun AddressEntry.row(): AddressRow {
        val state = when {
            device.thisPhone -> "This phone"
            blocked != null -> "${device.presence()} · $blocked"
            !a.active -> "${a.state.text} · blocked"
            added -> "${device.presence()} · added"
            device.claim == Claim.Skipped -> "${device.presence()} · not added"
            else -> "${device.presence()} · new: blocked until you add it"
        }
        return AddressRow(device.name, "${device.address} · $state", key, AddressAction.Copy)
    }
    val phone = rows.filter { it.device.thisPhone }.map { it.row() }
    val peers = rows.filter { !it.device.thisPhone && (it.device.name.contains(query, true) ||
        it.device.address.contains(query)) }.map { it.row() }
    return DevicesText(buildList {
        if (phone.isNotEmpty()) add(AddressGroup("This phone", phone))
        add(AddressGroup("${a.identity?.loginText ?: a.label} · ${peers.size}", peers))
    })
}
