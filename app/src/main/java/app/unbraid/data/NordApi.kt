package app.unbraid.data

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.int
import kotlinx.serialization.json.long
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.util.Base64

/** The handful of NordVPN endpoints Unbraid needs. All calls block; run them off the main thread. */
object NordApi {
    private const val BASE = "https://api.nordvpn.com/v1"
    private const val MAX_BODY = 8 shl 20
    val json = Json { ignoreUnknownKeys = true; explicitNulls = false }

    private fun get(path: String, token: String? = null): String =
        try { fetch(path, token) } catch (e: java.net.UnknownHostException) { Thread.sleep(1500); fetch(path, token) }

    private fun fetch(path: String, token: String?): String {
        val c = Http.open(URL(BASE + path)) as HttpURLConnection
        c.instanceFollowRedirects = false
        c.connectTimeout = 10_000
        c.readTimeout = 15_000
        token?.let { c.setRequestProperty("Authorization", "Basic " + Base64.getEncoder().encodeToString("token:$it".toByteArray())) }
        try {
            val code = c.responseCode
            if (code == 200) return c.inputStream.use { String(it.readNBytes(MAX_BODY + 1).also { b -> if (b.size > MAX_BODY) throw IOException("Response too large") }) }
            // Only a request that carried the token can have it rejected; the public lists' 401 is a plain failure.
            if (code == 401 && token != null) throw Http.Refused("NordVPN rejected the token. Sign in again.")
            throw Http.Status(code, "NordVPN API $code")
        } finally {
            c.disconnect()
        }
    }

    /** NordLynx private key plus the service username/password OpenVPN needs. */
    fun credentials(token: String): Triple<String, String, String> {
        val o = Http.parsed("NordVPN") { json.parseToJsonElement(get("/users/services/credentials", token)).jsonObject }
        fun f(k: String) = o[k]?.jsonPrimitive?.content ?: throw app.unbraid.vpn.Fail("Unexpected reply from NordVPN. Try again later")
        return Triple(f("nordlynx_private_key").takeIf(::validWgKey) ?: throw Addr.unexpected("NordVPN"), f("username"), f("password"))
    }

    fun countries(): List<Country> = json.decodeFromString(get("/servers/countries"))

    /** Lowest-load servers for a location, best first. [tech]: wireguard_udp, openvpn_udp or openvpn_tcp. */
    fun recommend(loc: Location, limit: Int = 3, tech: String = "wireguard_udp"): List<Server> {
        val q = buildList {
            add("filters[servers_technologies][identifier]" to tech)
            loc.countryId?.let { add("filters[country_id]" to "$it") }
            loc.cityId?.let { add("filters[country_city_id]" to "$it") }
            loc.group?.let { add("filters[servers_groups][identifier]" to it) }
            add("limit" to "$limit")
        }.joinToString("&") { (k, v) -> Http.enc(k) + "=" + v }
        val body = get("/servers/recommendations?$q")
        return parseServers(body, tech == "wireguard_udp").also {
            // Only an empty reply confirms that this group has no servers here.
            if (it.isEmpty() && json.parseToJsonElement(body).jsonArray.isNotEmpty()) throw Addr.unexpected("NordVPN")
        }
    }

    private fun query(vararg pairs: Pair<String, String?>) =
        pairs.joinToString("&") { (k, v) -> Http.enc(k) + (v?.let { "=$it" } ?: "") }

    /** The whole `/servers` list of a specialty [group] for [tech], cut down to the given response `fields`. */
    private fun groupServers(group: String, tech: String, vararg fields: String): String = get(
        "/servers?" + query(
            "filters[servers_groups][identifier]" to group, "filters[servers_technologies][identifier]" to tech, "limit" to "20000",
            *fields.map { "fields[servers.$it]" to null }.toTypedArray(),
        ),
    )

    /**
     * The servers of a reply, and every host name it carried at all: [parseServers] leaves out a server whose key or
     * address this phone can't use, and a pin must tell that from one the list no longer has.
     */
    data class Place(val servers: List<Server>, val named: Set<String> = emptySet())

    /**
     * A city's servers for [tech], or a country's without a city (the API can't look one up by host name), cut down to
     * what a [Server] needs: a few hundred at most per city, some thousands for a whole large country. Without either,
     * every server: only for a pinned server whose country isn't known.
     */
    fun inPlace(countryId: Int?, cityId: Int?, tech: String, group: String): Place {
        val body = get(
            "/servers?" + query(
                *listOfNotNull(if (cityId != null) "filters[country_city_id]" to "$cityId" else countryId?.let { "filters[country_id]" to "$it" }).toTypedArray(),
                "filters[servers_groups][identifier]" to group,
                "filters[servers_technologies][identifier]" to tech, "limit" to "20000",
                *listOf("name", "hostname", "station", "load", "locations.country.code", "locations.country.city.name", "technologies.identifier", "technologies.metadata")
                    .map { "fields[servers.$it]" to null }.toTypedArray(),
            ),
        )
        return Place(parseServers(body, tech == "wireguard_udp"), hostnames(body))
    }

    /** Every host name a servers reply names, including the ones [parseServers] leaves out for a key or address it can't use. */
    internal fun hostnames(body: String): Set<String> =
        json.parseToJsonElement(body).jsonArray.mapNotNull { it.jsonObject["hostname"]?.jsonPrimitive?.content }.toSet()

    class GroupPlaces(val cities: Map<String, Set<String>>, val hosts: Set<String>) {
        fun countries(all: List<Country>) = all.mapNotNull { c ->
            val names = cities[c.code] ?: return@mapNotNull null
            c.copy(cities = c.cities.filter { it.name in names })
        }
    }

    /** Recommendations cut the list short. The full list also identifies pins saved before favourites kept the group. */
    fun groupPlaces(group: String, tech: String) =
        parseGroup(groupServers(group, tech, "locations.country.code", "locations.country.city.name", "hostname"))

    internal fun parseGroup(body: String): GroupPlaces {
        val cities = mutableMapOf<String, MutableSet<String>>()
        val hosts = mutableSetOf<String>()
        for (row in json.parseToJsonElement(body).jsonArray) {
            row.jsonObject["hostname"]?.jsonPrimitive?.content?.let { hosts.add(it) }
            for (location in (row.jsonObject["locations"] as? JsonArray).orEmpty()) {
                val country = location.jsonObject["country"] as? JsonObject ?: continue
                val code = country["code"]?.jsonPrimitive?.content ?: continue
                val names = cities.getOrPut(code) { mutableSetOf() }
                (country["city"] as? JsonObject)?.get("name")?.jsonPrimitive?.content?.let { names.add(it) }
            }
        }
        return GroupPlaces(cities, hosts)
    }

    /**
     * The servers of the account's active Dedicated IP services, as nordvpn-linux does it (daemon/serverpicker/dip.go):
     * `/users/services` lists them (service id 11, `details.servers[].id`), and the ids are looked up in the Dedicated IP group.
     * [Dedicated.unusable] tells an account without one from one whose servers Nord named and left none this phone can use.
     */
    fun dedicated(token: String, tech: String): Dedicated {
        val ids = dedicatedIds(get("/users/services", token))
        if (ids.isEmpty()) return Dedicated(emptyList())
        val all = groupServers(
            "legacy_dedicated_ip", tech, "id", "name", "hostname", "station", "load", "locations.country.code", "locations.country.city.name",
            "technologies.identifier", "technologies.metadata",
        )
        val mine = withIds(all, ids, tech == "wireguard_udp")
        // The account has a Dedicated IP, but Nord's own list left no server of it this phone can use ([parseServers]).
        return Dedicated(mine, unusable = mine.isEmpty(), named = hostsWithIds(all, ids))
    }

    /**
     * The account's Dedicated IP servers, whether Nord named servers of it that its list left none usable of, and the
     * host names it named for the account at all ([hostsWithIds]).
     */
    data class Dedicated(val servers: List<Server>, val unusable: Boolean = false, val named: Set<String> = emptySet())

    internal fun withIds(body: String, ids: Set<Long>, needKey: Boolean): List<Server> =
        parseServers(JsonArray(json.parseToJsonElement(body).jsonArray.filter { it.jsonObject["id"]?.jsonPrimitive?.long in ids }).toString(), needKey)

    /** The host names [body] carries for the account's own [ids], usable or not ([parseServers] drops the unusable). */
    internal fun hostsWithIds(body: String, ids: Set<Long>): Set<String> = json.parseToJsonElement(body).jsonArray
        .map { it.jsonObject }.filter { it["id"]?.jsonPrimitive?.long in ids }
        .mapNotNull { it["hostname"]?.jsonPrimitive?.content }.toSet()

    internal fun dedicatedIds(body: String, now: LocalDateTime = LocalDateTime.now(ZoneOffset.UTC)): Set<Long> = json.parseToJsonElement(body).jsonArray
        .map { it.jsonObject }
        .filter { s ->
            s["service"]?.jsonObject?.get("id")?.jsonPrimitive?.long == DEDICATED_IP_SERVICE &&
                runCatching { !LocalDateTime.parse(s["expires_at"]!!.jsonPrimitive.content.replace(' ', 'T')).isBefore(now) }.getOrDefault(true)
        }
        .flatMap { s -> (s["details"]?.jsonObject?.get("servers") as? JsonArray).orEmpty().mapNotNull { it.jsonObject["id"]?.jsonPrimitive?.long } }
        .toSet()

    private const val DEDICATED_IP_SERVICE = 11L

    internal fun parseServers(body: String, needKey: Boolean = true): List<Server> = json.parseToJsonElement(body).jsonArray.mapNotNull { e ->
        val o = e.jsonObject
        val key = (o["technologies"] as? JsonArray)?.map { it.jsonObject }
            ?.firstOrNull { it["identifier"]?.jsonPrimitive?.content == "wireguard_udp" }
            ?.get("metadata")?.jsonArray?.map { it.jsonObject }
            ?.firstOrNull { it["name"]?.jsonPrimitive?.content == "public_key" }
            ?.get("value")?.jsonPrimitive?.content ?: if (needKey) return@mapNotNull null else ""
        // A server whose key can't be used is left out, as one without an address is: the compiler requires a valid key
        // for the whole config (Compiler.wg), so one bad server in the list would stop every route from starting.
        if (needKey && !validWgKey(key)) return@mapNotNull null
        val ip = o["station"]!!.jsonPrimitive.content.takeIf(Addr::server) ?: return@mapNotNull null
        val where = ((o["locations"] as? JsonArray)?.firstOrNull() as? JsonObject)?.get("country")?.jsonObject
        val city = where?.get("city")?.jsonObject?.get("name")?.jsonPrimitive?.content.orEmpty()
        Server(
            name = o["name"]!!.jsonPrimitive.content,
            host = o["hostname"]!!.jsonPrimitive.content,
            ip = ip,
            publicKey = key,
            load = o["load"]?.jsonPrimitive?.int ?: 0,
            city = city,
            country = where?.get("code")?.jsonPrimitive?.content.orEmpty(),
        )
    }
}
