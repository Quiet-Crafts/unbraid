package app.unbraid.data

import app.unbraid.vpn.Fail
import io.nekohasekai.libbox.Libbox
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.intOrNull
import java.io.IOException
import java.io.InputStream
import java.net.URL
import java.security.MessageDigest
import java.util.Locale
import java.util.UUID
import javax.net.ssl.HttpsURLConnection

/**
 * Proton VPN's account API as this app uses it: sign in with the password proof Proton's SRP scheme asks for, answer
 * the six-digit two-factor code, read the servers the plan allows, and give a session back.
 *
 * Every call blocks, so run it off the main thread. This client makes no storage or log writes. It asks Proton's
 * API at one HTTPS host, refuses a redirect (a credential header would travel with
 * it) and turns any reply that isn't what it expected into a sentence of Unbraid's own, never into the reply's text.
 */
class ProtonAuth(
    /**
     * The password proof, from the engine's SRP code: three standard-base64 values on separate lines, the client's
     * ephemeral, its proof, and the server proof this client expects back. Injected so a unit test never needs the
     * native library. The password bytes are cleared by [signIn] whether this throws or not.
     */
    private val proof: (version: Int, username: String, password: ByteArray, salt: String, modulus: String, ephemeral: String) -> String =
        { version, username, password, salt, modulus, ephemeral ->
            Libbox.protonSignInProof(version, username, password, salt, modulus, ephemeral)
        },
) {
    /** What a sign-in gave back: a session that still wants its one-time code, or one ready to be used. */
    sealed class Step {
        class NeedCode(val session: Session) : Step()
        class Authorized(val session: Session) : Step()
    }

    /**
     * An account session. Its token never appears in `toString`. A pending session carries a restricted token
     * for submitting its second factor or revoking the session and can't be saved.
     */
    class Session internal constructor(internal val uid: String, internal val token: String?, internal val refresh: String,
        internal val scope: String, internal val pending: Boolean = token == null)

    /**
     * Signs in with what the user typed, and either finishes or asks for the account's two-factor code. The [password]
     * bytes are wiped before this returns or throws, whichever way it goes.
     */
    fun signIn(username: String, password: ByteArray): Step = try {
        val user = username.trim()
        require(user.isNotEmpty()) { "Enter the Proton account's address or username." }
        require(password.isNotEmpty()) { "Enter the Proton account's password." }
        val info = info(user)
        // Three lines: the client's ephemeral, its proof, and the server proof this client expects back.
        val parts = proof(info.version, info.username, password, info.salt, info.modulus, info.ephemeral).lines()
        password.fill(0)
        if (parts.size != 3) throw unexpected()
        val reply = done(auth(user, info, parts[0], parts[1]), ::refusal)
        // Proton's own proof of its identity is checked before anything in the reply is taken: a token handed over
        // without it is never used. It is compared in constant time so the comparison says nothing about the proof.
        val proved = reply.text("ServerProof")?.let { MessageDigest.isEqual(parts[2].toByteArray(), it.toByteArray()) } == true
        if (!proved) throw Fail(UNVERIFIED)
        val twoFactor = (reply.number("TwoFactor") ?: 0) or (reply.obj("2FA")?.number("Enabled") ?: 0) or
            (reply.obj("TwoFactor")?.number("Enabled") ?: 0)
        val session = Session(reply.text("UID") ?: throw unexpected(), reply.text("AccessToken") ?: throw unexpected(),
            reply.text("RefreshToken").orEmpty(), scopes(reply), pending = twoFactor != 0)
        when {
            (twoFactor and TOTP) != 0 -> Step.NeedCode(session)
            twoFactor != 0 -> { runCatching { revoke(session) }; throw Fail(HARDWARE) }
            else -> Step.Authorized(authorized(session))
        }
    } finally {
        password.fill(0)
    }

    /**
     * Exchanges the account's six-digit code for a token. A code Proton turns down leaves [session] as it was, so the
     * next code can be tried on it; only a reply that ends the flow stops the user, and then with what to do next.
     */
    fun verifyCode(session: Session, code: String): Session {
        require(session.pending) { "This Proton sign-in already has its session." }
        val digits = code.trim()
        require(digits.length == CODE_LENGTH && digits.all { it in '0'..'9' }) { "Enter the $CODE_LENGTH-digit code from the authenticator app." }
        val reply = done(send("POST", "/auth/2fa", tokenHeaders(session), body("TwoFactorCode" to digits))) { refused ->
            when (refused) {
                HUMAN_CODE -> Fail(HUMAN)
                WRONG_CODE -> Fail(BAD_CODE)
                // Anything else may pass on the next code: never make the user start over for it.
                else -> Fail(CODE_LATER)
            }
        }
        if (reply.text("UID")?.let { it != session.uid } == true) throw unexpected()
        return authorized(Session(session.uid, reply.text("AccessToken") ?: session.token,
            reply.text("RefreshToken") ?: session.refresh, scopes(reply), pending = false))
    }

    fun renew(session: Session): Session {
        require(!session.pending)
        if (session.refresh.isBlank()) throw AuthException(NO_VPN)
        val request = body("UID" to session.uid, "RefreshToken" to session.refresh, "ResponseType" to "token",
            "GrantType" to "refresh_token", "RedirectURI" to API, "State" to UUID.randomUUID().toString())
        val reply = done(send("POST", "/auth/v4/refresh", tokenHeaders(session), request)) {
            AuthException("Your Proton session ended. Sign in again to update its server list.")
        }
        if (reply.text("UID") != session.uid) throw unexpected()
        return authorized(Session(session.uid, reply.text("AccessToken") ?: throw unexpected(),
            reply.text("RefreshToken") ?: throw unexpected(), scopes(reply)))
    }

    /**
     * The servers this session's plan allows, one [Catalog.Entry] per WireGuard peer: a logical server's name and city
     * with a physical server's host, IPv4 address and X25519 key, all from that one server's row. Tor and Secure Core
     * hops, gateways on private addresses, offline rows, malformed address-and-key pairs and rows whose geography or
     * tier can't be read are left out rather than guessed at. [free] is the free plan, which may use tier 0 only.
     */
    fun catalogue(session: Session, free: Boolean): List<Catalog.Entry> {
        if (session.pending) throw Fail("Finish the two-factor sign-in first.")
        val headers = tokenHeaders(session)
        // The plan's highest tier comes from its own endpoint: the server list is not asked to imply it.
        val maxTier = done(send("GET", "/vpn/v2", headers)) { Fail(LIST) }.obj("VPN")?.number("MaxTier") ?: throw unexpected()
        val reply = done(send("GET", "/vpn/v1/logicals?WithIpV6=1", headers)) { Fail(LIST) }
        val rows = reply.array("LogicalServers") ?: throw unexpected()
        return rows.flatMap { logical(it, maxTier, free) }.distinct()
            .sortedWith(compareBy({ it.country }, { it.serverName }, { it.hostname }, { it.ipv4 }, { it.wgpubkey }, { it.load }))
    }

    /**
     * Gives back this session's own token. A token that can't be given back now is left to expire.
     */
    fun revoke(session: Session) {
        val token = session.token ?: return
        send("DELETE", "/auth/v4", mapOf(AUTHORIZATION to "Bearer $token", UID_HEADER to session.uid))
    }

    private class Info(val version: Int, val salt: String, val modulus: String, val ephemeral: String, val session: String, val username: String)

    /** What a sign-in's refusal means: Proton's human check, or details it won't take. */
    private fun refusal(code: Int) = if (code == HUMAN_CODE) Fail(HUMAN) else Fail(CREDENTIALS)

    /** The salted parameters a proof is built from, and the session Proton ties that proof to. */
    private fun info(username: String): Info {
        val reply = done(send("POST", "/auth/info", body = body("Username" to username)), ::refusal)
        return Info(
            reply.number("Version") ?: throw unexpected(),
            reply.text("Salt") ?: throw unexpected(),
            reply.text("Modulus") ?: throw unexpected(),
            reply.text("ServerEphemeral") ?: throw unexpected(),
            reply.text("SRPSession") ?: throw unexpected(),
            reply.text("Username").orEmpty(),
        )
    }

    private fun auth(username: String, info: Info, clientEphemeral: String, clientProof: String) = send(
        "POST", "/auth",
        body = body(
            "Username" to username, "ClientEphemeral" to clientEphemeral, "ClientProof" to clientProof, "SRPSession" to info.session,
        ),
    )

    /** A session from a reply that came with its tokens; one that can't list servers is handed straight back. */
    private fun authorized(session: Session): Session {
        if (session.scope.split(' ').none { it == "vpn" }) {
            runCatching { revoke(session) }
            throw AuthException(NO_VPN)
        }
        return session
    }

    private fun scopes(reply: JsonObject) = reply.array("Scopes")?.mapNotNull { (it as? JsonPrimitive)?.content }?.joinToString(" ")
        ?: reply.text("Scope").orEmpty()

    private fun tokenHeaders(session: Session) = session.token?.let { mapOf(AUTHORIZATION to "Bearer $it", UID_HEADER to session.uid) }
        ?: throw Fail("Finish the two-factor sign-in first: this session has no token yet.")

    private fun logical(row: JsonElement, maxTier: Int, free: Boolean): List<Catalog.Entry> {
        val o = row as? JsonObject ?: return emptyList()
        if (o.number("Status") != ONLINE) return emptyList()
        val features = o.number("Features") ?: 0
        if ((features and (SECURE_CORE or TOR)) != 0 || !o.text("VPNGatewayID").isNullOrEmpty() ||
            !o.text("OrganizationID").isNullOrEmpty()) return emptyList()
        // A row without a tier, or one the plan doesn't reach, can't be offered as usable: nothing is guessed into it.
        val tier = o.number("Tier") ?: return emptyList()
        if (tier < 0 || tier > maxTier || free && tier != 0) return emptyList()
        val name = o.text("Name")?.takeIf { it.isNotBlank() } ?: return emptyList()
        val city = o.text("City")?.takeIf { it.isNotBlank() }
        val country = place(o.text("ExitCountry")) ?: return emptyList()
        val load = o.number("Load") ?: -1
        return o.array("Servers").orEmpty().mapNotNull { entry(it, name, country, city, load, tier) }
    }

    /** One peer's row: its own host, IPv4 address and key, so WireGuard is never handed a pair from two servers. */
    private fun entry(row: JsonElement, name: String, country: String, city: String?, load: Int, tier: Int): Catalog.Entry? {
        val s = row as? JsonObject ?: return null
        if (s.number("Status") != ONLINE) return null
        val host = s.text("Domain")?.takeIf { it.isNotBlank() } ?: return null
        val key = s.text("X25519PublicKey")?.takeIf(::validWgKey) ?: return null
        val ip = s.obj("EntryPerProtocol")?.obj(WIREGUARD_UDP)?.text("IPv4") ?: s.text("EntryIP")
        if (ip == null || ':' in ip || !Addr.server(ip)) return null
        return Catalog.Entry(
            vpn = "wireguard", country = country, city = city, serverName = name, hostname = host, wgpubkey = key,
            ips = listOf(ip), udp = true, free = tier == 0, load = load,
        )
    }

    /**
     * The country's name from its code, spelled as [Catalog] groups places, so a location found in this list is the
     * same place as one from the third-party list. A code that names no country leaves the row out.
     */
    private fun place(code: String?): String? = code?.trim()?.uppercase()
        ?.takeIf { it.length == 2 && it.all(Char::isLetter) }
        ?.let { if (it == "UK") "GB" else it }
        ?.let { Locale.Builder().setRegion(it).build().getDisplayCountry(Locale.ENGLISH) }
        ?.takeIf { it.isNotBlank() }

    /** Sends one request and returns its parsed reply; a status outside 2xx is a failed request, never a payload. */
    private fun send(method: String, path: String, headers: Map<String, String> = emptyMap(), body: String? = null): JsonObject {
        val url = URL(API + path)
        val c = Http.open(url)
        // An outside request that carried a token must not be answered by anything but Proton at its own address.
        check(c is HttpsURLConnection) { "Proton VPN is asked over HTTPS only" }
        check(url.host == HOST) { "Proton VPN is only ever asked at $HOST" }
        c.instanceFollowRedirects = false
        c.connectTimeout = 10_000
        c.readTimeout = 20_000
        c.requestMethod = method
        c.setRequestProperty("Accept", "application/json")
        c.setRequestProperty("User-Agent", IDENTITY)
        c.setRequestProperty(APP_VERSION, IDENTITY)
        headers.forEach(c::setRequestProperty)
        try {
            if (body != null) {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(body.toByteArray()) }
            }
            val status = c.responseCode
            if (status == 401 && AUTHORIZATION in headers && path != "/auth/2fa") {
                throw AuthException("Proton's session needs to be renewed.")
            }
            if (status == 429) throw Http.Status(status, "Proton API rate limit")
            if (status == 204 && method == "DELETE") return JsonObject(mapOf("Code" to JsonPrimitive(API_OK)))
            val text = (if (status in 200..299) c.inputStream else c.errorStream)?.use(::read).orEmpty()
            // Proton names what is wrong with a request in the reply's own code, which it sends under a 4xx as often as
            // under a 200: the code is what the user is told about. Anything else is a failed request, never a payload.
            if (status in 400..499) {
                val refused = runCatching { reply(text).takeIf { it.number("Code") != null } }.getOrNull()
                if (refused != null) return refused
                throw Http.Status(status, "Proton VPN API $status")
            }
            if (status !in 200..299) throw Http.Status(status, "Proton VPN API $status")
            return reply(text)
        } finally {
            c.disconnect()
        }
    }

    /** Several thousand peers are a few megabytes; anything past this is not a list this app asked for. */
    private fun read(input: InputStream): String {
        val bytes = input.readNBytes(MAX_BODY + 1)
        if (bytes.size > MAX_BODY) throw IOException("Response too large")
        return String(bytes)
    }

    /** A reply as JSON, or the fixed sentence for one that isn't: kotlinx parse errors quote what they choked on. */
    private fun reply(body: String): JsonObject = Http.parsed(NAME) { Json.parseToJsonElement(body) as? JsonObject ?: throw unexpected() }

    private fun done(reply: JsonObject, refuse: (Int) -> Exception): JsonObject {
        val code = reply.number("Code") ?: throw unexpected()
        if (code != API_OK) throw refuse(code)
        return reply
    }

    private fun unexpected() = Addr.unexpected(NAME)

    private fun body(vararg fields: Pair<String, String>) = buildJsonObject { fields.forEach { (k, v) -> put(k, JsonPrimitive(v)) } }.toString()

    private fun JsonObject.text(key: String) = (this[key] as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun JsonObject.number(key: String) = (this[key] as? JsonPrimitive)?.intOrNull

    private fun JsonObject.obj(key: String) = this[key] as? JsonObject

    private fun JsonObject.array(key: String) = this[key] as? JsonArray

    private companion object {
        const val API = "https://vpn-api.proton.me"
        const val HOST = "vpn-api.proton.me"
        const val NAME = "Proton VPN"

        /** This app is not Proton's own client and says so, in the shape Proton's API expects a client to name itself. */
        val IDENTITY = "external-vpn-unbraid@" + app.unbraid.BuildConfig.VERSION_NAME
        const val APP_VERSION = "x-pm-appversion"
        const val UID_HEADER = "x-pm-uid"
        const val AUTHORIZATION = "Authorization"

        /** Proton's own code for a reply that did what was asked, its human check, and its refused password. */
        const val API_OK = 1000
        const val HUMAN_CODE = 9001
        const val WRONG_CODE = 8002

        /** `TwoFactor.Enabled` bit 1 is the authenticator app; every other bit is a factor that isn't asked for here. */
        const val TOTP = 1
        const val CODE_LENGTH = 6

        /** Server `Status` 1 is a server that is up. `Features` bits 1 and 2 are Secure Core and Tor. */
        const val ONLINE = 1
        const val SECURE_CORE = 1
        const val TOR = 2
        const val WIREGUARD_UDP = "WireGuardUDP"

        const val MAX_BODY = 12 shl 20

        const val CREDENTIALS = "Proton VPN didn't accept that username or password."
        const val HUMAN = "Proton asked for a human check, which this app can't do. Sign in at protonvpn.com in a browser, then try again here."
        const val HARDWARE = "This account's two-factor check wants a security key, which Proton's VPN API won't take. Add an authenticator app at account.protonvpn.com and try again."
        const val BAD_CODE = "That code didn't work. Enter the current $CODE_LENGTH-digit code from your authenticator app."
        const val CODE_LATER = "Proton VPN couldn't check that code right now. Try the next code, or sign in again later."
        const val UNVERIFIED = "Proton VPN's reply couldn't be verified. Try again later."
        const val NO_VPN = "This Proton account doesn't include Proton VPN."
        const val LIST = "Proton VPN couldn't list its servers. Try again later."
    }
}
