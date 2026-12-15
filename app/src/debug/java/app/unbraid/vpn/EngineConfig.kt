package app.unbraid.vpn

import app.unbraid.BuildConfig
import app.unbraid.data.Store
import app.unbraid.data.TailnetState
import java.io.File
import kotlinx.serialization.json.*

/** A one-login credential. The engine saves its own identity in the sealed account store. */
internal object TailnetLab {
    fun seed(dir: File, store: Store, control: String?): Boolean = runCatching {
        check(BuildConfig.DEBUG)
        val file = File(dir, "tailnet.key")
        val key = try {
            require(file.length() in 1..4096)
            file.readText().trim().also { require(it.isNotBlank() && it.none(Char::isWhitespace)) }
        } finally {
            check(file.delete())
        }
        check(UnbraidVpn.state.value.phase == VpnState.Phase.Off)
        val url = requireNotNull(control?.let(TsLogin::control)).url
        val account = store.setup.value.home.tailnets.singleOrNull() ?: requireNotNull(store.addTailnet("Second account", url))
        check(account.state == TailnetState.Pending && account.controlUrl == url)
        ExtraLogin.stage("ts-${account.id}", url, key)
        true
    }.getOrDefault(false)

    fun configure(config: String, dir: File): String {
        val ca = File(dir, "tailnet-ca.crt")
        if (!ca.isFile) return config
        val root = Json.parseToJsonElement(config).jsonObject.toMutableMap()
        root["certificate"] = buildJsonObject {
            put("store", "system")
            putJsonArray("certificate_path") { add(ca.path) }
        }
        return JsonObject(root).toString()
    }
}

internal fun Compiler.Input.engineConfig(lookup: (String, String) -> List<String> = { _, _ -> emptyList() }): String {
    val config = Compiler.forEngine(this, lookup)
    val dir = File(tsDir).parentFile ?: return config
    return if (BuildConfig.DEBUG && (setup.tailscale || setup.home.tailnets.isNotEmpty()))
        TailnetLab.configure(config, dir) else config
}
