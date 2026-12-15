package app.unbraid.vpn

import app.unbraid.data.Store
import app.unbraid.data.TailnetAccount
import app.unbraid.data.TsChange
import kotlinx.coroutines.*
import kotlinx.serialization.json.*

/** Only the engine's sealed node state survives. The one use key never enters setup, recovery or a saved form. */
internal object ExtraLogin {
    private class Login(val tag: String, val control: String?, val key: String, val ticket: Any)
    private var login: Login? = null

    private fun valid(key: String) = key.isNotBlank() && key.none(Char::isWhitespace) && key.length <= 4096

    // Hold the same lock as consume while publishing setup, so a fast reload cannot miss the key.
    @Synchronized fun begin(store: Store, label: String, server: String?, key: String?,
                            first: TsAccountStatus? = null): Boolean = synchronized(store) {
        if (key != null && !valid(key)) return false
        val control = if (server == null) null else TsLogin.control(server)?.url ?: return false
        val account = store.addTailnet(label.trim(), control, browserSignIn = key == null, first = first) ?: return false
        if (key == null) BrowserLogin.shared.begin(account) else stage("ts-${account.id}", control, key)
        true
    }

    inline fun ifEligible(store: Store, expected: TailnetAccount, key: String?, stopAndSignIn: () -> TsChange?): TsChange? =
        if (eligible(store, expected, key)) stopAndSignIn() else TsChange.Changed

    private fun eligible(store: Store, expected: TailnetAccount, key: String?) =
        (if (key == null) expected.browserSignIn == true else valid(key)) && store.canReopenTailnet(expected)

    /** Called with the engine stopped. A returning account must pass the live identity check again. */
    @Synchronized fun signIn(store: Store, expected: TailnetAccount, key: String?): TsChange {
        if (!eligible(store, expected, key)) return TsChange.Changed
        val result = store.reopenTailnet(expected, browser = key == null)
        if (result != TsChange.Done) return result
        cancel(expected.id)
        if (key == null) BrowserLogin.shared.begin(expected)
        else stage("ts-${expected.id}", expected.controlUrl, key)
        return result
    }

    @Synchronized fun stage(tag: String, control: String?, key: String) {
        val ticket = Any()
        login = Login(tag, control, key, ticket)
        expire(ticket)
    }

    @Synchronized fun cancel(id: String) {
        BrowserLogin.shared.cancel(id)
        if (login?.tag == "ts-$id") login = null
    }

    // The timer retains only a ticket, never the credential.
    private fun expire(ticket: Any) {
        CoroutineScope(Dispatchers.Default).launch {
            delay(300_000)
            synchronized(ExtraLogin) { if (login?.ticket === ticket) login = null }
        }
    }

    /** Inject once at the native call boundary. Config comparison and recovery keep only the clean JSON. */
    @Synchronized fun consume(config: String): String {
        val attempt = login ?: return config
        val root = Json.parseToJsonElement(config).jsonObject.toMutableMap()
        val endpoints = root["endpoints"]?.jsonArray ?: return config
        root["endpoints"] = JsonArray(endpoints.map { endpoint ->
            val fields = endpoint.jsonObject
            if (fields["tag"] == JsonPrimitive(attempt.tag) && fields["control_url"] == attempt.control?.let(::JsonPrimitive)) {
                login = null
                JsonObject(fields + ("auth_key" to JsonPrimitive(attempt.key)))
            } else fields
        })
        return JsonObject(root).toString()
    }
}

internal fun String.forEngineStart() = ExtraLogin.consume(this)
