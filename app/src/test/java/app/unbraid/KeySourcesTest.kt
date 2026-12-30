package app.unbraid

import app.unbraid.data.AirVpn
import app.unbraid.data.Catalog
import app.unbraid.data.KeyProvider
import app.unbraid.data.Location
import app.unbraid.data.Server
import app.unbraid.data.Snapshot
import app.unbraid.data.Store
import app.unbraid.data.Surfshark
import app.unbraid.data.WgKeys
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.IOException
import java.net.UnknownHostException
import javax.crypto.spec.SecretKeySpec

/** Server keys come only from the provider (or the user's .conf), never from gluetun's catalogue. */
/** Surfshark's addresses come from the catalogue: give every one of [entries]' hosts the address [ip]. */
internal fun surfsharkAt(entries: List<Catalog.Entry>, ip: String = "203.0.113.7") {
    Surfshark.catalogue = { entries.map { Catalog.Entry("wireguard", it.place.ifEmpty { "Netherlands" }, hostname = it.hostname, wgpubkey = "unused", ips = listOf(ip)) } }
}

class KeySourcesTest {
    @get:Rule val tmp = TemporaryFolder()
    private val storeKey = SecretKeySpec(ByteArray(32), "AES")

    private val priv = "dW5icmFpZC10ZXN0LXByaXZhdGUta2V5LTAwMDAwMDE="
    private val psk = "dW5icmFpZC10ZXN0LXByZXNoYXJlZC1rZXktMDAwMDE="
    private val accountKey = "vOgsnvam/Xc6w8zfQeGcynOr8RMxYzpki3b0EaOkEoI="
    private val evilKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

    private fun res(name: String) = javaClass.getResource("/$name")!!.readText()
    private fun <T : KeyProvider> T.signed(key: String) = signIn(mapOf("key" to key))
    private val liveBody = res("surfshark_clusters.json")
    private val live = Surfshark.parse(liveBody)

    @Before fun offline() {
        Surfshark.addressBook = Snapshot.memory()
        Surfshark.catalogue = { throw IOException("offline") }
        Surfshark.live = { throw IOException("offline") }
        Surfshark.snapshot = Snapshot.memory()
        AirVpn.status = { throw IOException("offline") }
        AirVpn.catalogue = { throw IOException("offline") }
        AirVpn.api = { _, _, _ -> throw IOException("offline") }
        AirVpn.pause = { fail("no waiting in tests") }
    }

    @After fun reset() = offline()

    @Test fun surfsharkTakesOnlyAddressesFromTheCatalogue() {
        val host = live.first().hostname
        // A swapped catalogue: same host name, an attacker's address and key.
        Surfshark.catalogue = { listOf(Catalog.Entry("wireguard", live.first().country, hostname = host, wgpubkey = evilKey, ips = listOf("198.51.100.66"))) }
        val l = Surfshark.link(Location("surfshark", country = live.first().place), Surfshark.account(Surfshark.signed(priv))) { live }
        assertEquals("198.51.100.66:51820", l.peer.endpoint)
        assertEquals(live.first().wgpubkey, l.peer.publicKey)
    }

    /** A pinned server with no address to be had (catalogue down, nothing kept) keeps its saved address, with Surfshark's current key. */
    @Test fun surfsharkPinnedServerKeepsItsAddressWhenNoneCanBeRead() {
        val e = live.first()
        val pin = Server(e.hostname.substringBefore('.'), e.hostname, "203.0.113.5", "stale", 0)
        val l = Surfshark.link(Location("surfshark", country = e.place, pinned = pin), Surfshark.account(Surfshark.signed(priv))) { live }
        assertEquals("203.0.113.5:51820", l.peer.endpoint)
        assertEquals(e.wgpubkey, l.peer.publicKey)
    }

    @Test fun surfsharkIgnoresCatalogueHostsItDoesNotList() {
        Surfshark.catalogue = { listOf(Catalog.Entry("wireguard", live.first().country, hostname = "nl-evil.prod.surfshark.com", wgpubkey = evilKey, ips = listOf("198.51.100.66"))) }
        try {
            Surfshark.link(Location("surfshark", country = live.first().place), Surfshark.account(Surfshark.signed(priv))) { live }
            fail("a host only the catalogue lists must not be used")
        } catch (_: IOException) {
        }
    }

    @Test fun surfsharkListsOnlyPlacesWithServerAddresses() {
        val account = Surfshark.signed(priv)
        val body = """[{"country":"Germany","location":"East","connectionName":"one.example","pubKey":"$accountKey"},
            {"country":"Germany","location":"West","connectionName":"two.example","pubKey":"$accountKey"},
            {"country":"Cyprus","location":"South","connectionName":"three.example","pubKey":"$accountKey"}]"""
        Surfshark.live = { body }
        val rows = Surfshark.parse(body)
        surfsharkAt(rows.take(1))
        val country = Surfshark.countries(account).single()
        assertEquals("Germany", country.name)
        assertEquals(listOf("East"), country.cities.map { it.name })
        val loc = Location("surfshark", country = "Cyprus")
        try { Surfshark.connect(loc, account); fail() } catch (e: app.unbraid.vpn.Fail) {
            assertEquals("No Surfshark server for ${loc.label}", e.message)
        }
        surfsharkAt(rows)
        assertEquals(2, Surfshark.countries(account).size)
        assertEquals(accountKey, Surfshark.connect(loc, account).server.publicKey)
    }

    @Test fun surfsharkKeepsItsLastListAndUsesItWhenTheApiIsDown() {
        val account = Surfshark.signed(priv)
        Surfshark.live = { liveBody }
        surfsharkAt(live)
        val fresh = Surfshark.countries(account)
        assertEquals(liveBody, Surfshark.snapshot.read())
        Surfshark.live = { throw IOException("down") }
        assertEquals(fresh, Surfshark.countries(account))
    }

    @Test fun surfsharkWithoutAnyOwnListFailsInsteadOfTrustingTheCatalogue() {
        Surfshark.catalogue = { error("the catalogue must not be read for keys") }
        try {
            Surfshark.countries(Surfshark.signed(priv))
            fail("no list should be available")
        } catch (e: IOException) {
            assertTrue(e.message!!.contains("Surfshark"))
        }
    }

    @Test fun surfsharkKeepsTheOldCopyWhenTheApiSendsNothingUsable() {
        Surfshark.snapshot = Snapshot.memory(liveBody)
        Surfshark.live = { "[]" }
        surfsharkAt(live)
        assertTrue(Surfshark.countries(Surfshark.signed(priv)).isNotEmpty())
        assertEquals(liveBody, Surfshark.snapshot.read())
    }

    @Test fun surfsharkFirstAddressFailureDoesNotLockOutThePicker() {
        var reads = 0
        val host = "nl-a.prod.surfshark.com"
        Surfshark.catalogue = {
            reads++
            if (reads == 1) throw IOException("offline") else listOf(Catalog.Entry("wireguard", "Netherlands", hostname = host, wgpubkey = "unused", ips = listOf("203.0.113.7")))
        }
        try { Surfshark.addresses(); fail("first read should fail") } catch (_: IOException) { }
        assertEquals(mapOf(host to listOf("203.0.113.7")), Surfshark.addresses())
        assertEquals(2, reads)
    }

    @Test fun airvpnOnlyTheLiveListCanConfirmAPinWasRemoved() {
        val blob = AirVpn.signed(conf("10.164.20.6/32"))
        val pin = Server("New", "fi.vpn.airdns.org", "203.0.113.1", accountKey, 0)
        val loc = Location("airvpn", country = "Finland", pinned = pin)
        fun status(name: String) = """{"servers":[{"public_name":"$name","country_name":"Finland","country_code":"fi",
            "location":"Helsinki","ip_v4_in1":"203.0.113.2","health":"ok"}]}"""
        AirVpn.catalogue = { AirVpn.parse(status("Older"), accountKey) }
        assertEquals(pin.ip, AirVpn.connect(loc, blob).server.ip)
        val bare = app.unbraid.data.Backup.bare(loc)
        val offline = IOException("offline")
        AirVpn.status = { throw offline }
        val row = AirVpn.parse(status("New"), evilKey).single()
        AirVpn.catalogue = { listOf(row.copy(hostname = "se.vpn.airdns.org"), row.copy(serverName = "Older")) }
        try { AirVpn.connect(bare, blob); fail() } catch (e: IOException) { assertEquals(offline, e) }
        AirVpn.catalogue = { listOf(row) }
        val recovered = AirVpn.connect(bare, blob) as app.unbraid.data.WgLink
        assertEquals("203.0.113.2", recovered.server.ip)
        assertEquals(accountKey, recovered.peer.publicKey)
        assertEquals(pin.ip, AirVpn.connect(loc, blob).server.ip)
        AirVpn.status = { status("New") }
        assertEquals("203.0.113.2", AirVpn.connect(loc, blob).server.ip)
        AirVpn.status = { status("Older") }
        try { AirVpn.connect(loc, blob); fail() } catch (_: app.unbraid.data.NoLongerOffered) { }
    }

    @Test fun airvpnFallbackUsesTheAccountKeyNotTheCatalogues() {
        val conf = """
            [Interface]
            PrivateKey = $priv
            Address = 10.164.20.6/32
            DNS = 10.128.0.1

            [Peer]
            PublicKey = $accountKey
            PresharedKey = $psk
            AllowedIPs = 0.0.0.0/0
            Endpoint = at.vpn.airdns.org:1637
        """.trimIndent()
        val cat = Catalog.parse(res("catalog_airvpn.json"), "wireguard").map { it.copy(wgpubkey = evilKey) }
        AirVpn.catalogue = { cat }
        val a = AirVpn.account(AirVpn.signed(conf))
        val place = cat.first().place
        val l = AirVpn.connect(Location("airvpn", country = place), AirVpn.signed(conf)) as app.unbraid.data.WgLink
        assertEquals(accountKey, l.peer.publicKey)
        assertEquals(a.presharedKey, l.peer.presharedKey)
        assertTrue(l.peer.endpoint.substringBefore(':') in cat.flatMap { it.ips })
    }

    // ---- AirVPN API sign-in

    private val apiKey = "0123456789abcdef".repeat(4)

    private class Dev(val id: String, var name: String, var status: String, var key: String, var ip: String, var readyAt: Int = 0, var deleteUndone: Boolean = false) {
        /** The private key the generator hands out; [key] is its public key, as AirVPN lists it. */
        var priv = ""
        fun newKey() { WgKeys.generate().let { priv = it.private; key = it.public } }
    }

    /**
     * An AirVPN account as its API behaves: devices by id; an added one starts as "New device" and turns ready after
     * [readyAfter] lists, also when it was deleted before (AirVPN undoes such a delete); the generator answers a device's
     * own address, or the first (Default) device's for a name it doesn't know.
     */
    private inner class FakeAir(vararg names: String) {
        val devices = names.mapIndexed { i, n -> Dev("id$i", n, "ready", "", "10.171.0.${i + 1}").apply { newKey() } }.toMutableList()
        val calls = mutableListOf<Pair<String, Map<String, String>>>()
        var refuseAdd = false
        var loseAdd = false
        var readyAfter = 2
        var generated: String? = null
        var lists = 0
        var renews = 0
        var refuseRenew = false
        var sessions = 0
        /** A generator that still hands out a device's key from before its renewal. */
        var stale: String? = null

        init {
            AirVpn.status = { res("airvpn_status.json") }
            AirVpn.pause = {}
            AirVpn.api = { service, key, query -> assertEquals(apiKey, key); answer(service, query.toMap()) }
        }

        fun names() = devices.map { it.name }

        private fun answer(service: String, q: Map<String, String>): String {
            calls += service to q
            return when (service) {
                "devices" -> when (q["action"]) {
                    null -> {
                        lists++
                        devices.filter { it.status == "create" && lists >= it.readyAt }.forEach { it.status = "ready"; it.newKey(); it.ip = "10.171.9.${devices.indexOf(it) + 10 * renews}" }
                        """{"action":"list","devices":[${devices.joinToString(",") { """{"id":"${it.id}","name":"${it.name}","status":"${it.status}","wireguard_public_key":${it.key.ifEmpty { null }?.let { k -> "\"$k\"" }},"wireguard_ipv4":${it.ip.ifEmpty { null }?.let { i -> "\"$i\"" }}}""" }}],"result":"ok"}"""
                    }
                    "add" -> {
                        if (refuseAdd) return """{"error":"Too many devices"}"""
                        val d = Dev("new${devices.size}", "New device", "create", "", "", lists + readyAfter).also { devices += it }
                        if (loseAdd) throw IOException("reply lost")
                        """{"action":"add","id":"${d.id}","result":"ok"}"""
                    }
                    // As AirVPN: queued, the old key gone at once, a new key and address once ready.
                    "renew" -> if (refuseRenew) """{"error":"Not allowed"}""" else {
                        renews++; devices.first { it.id == q["id"] }.apply { status = "create"; key = ""; readyAt = lists + 2 }; """{"action":"renew","result":"ok"}"""
                    }
                    "modify" -> { devices.first { it.id == q["id"] }.name = q.getValue("name"); """{"action":"modify","result":"ok"}""" }
                    "delete" -> when (val d = devices.firstOrNull { it.id == q["id"] }) {
                        null -> """{"error":"Device unknown"}"""
                        else -> { if (d.status == "create") d.deleteUndone = true else devices.remove(d); """{"action":"delete","result":"ok"}""" }
                    }
                    else -> fail("action ${q["action"]}").let { "" }
                }
                "generator" -> generated ?: """
                    [Interface]
                    Address = ${(devices.firstOrNull { it.name == q["device"] } ?: devices.first()).ip}/32
                    PrivateKey = ${stale ?: (devices.firstOrNull { it.name == q["device"] } ?: devices.first()).priv}
                    MTU = 1320
                    DNS = 10.128.0.1

                    [Peer]
                    PublicKey = $accountKey
                    PresharedKey = $psk
                    Endpoint = 198.51.100.9:1637
                    AllowedIPs = 0.0.0.0/0
                    PersistentKeepalive = 15
                """.trimIndent()
                "userinfo" -> """{"user":{"login":"x","premium":true,"expiration_unix":1795348998},"sessions":[${List(sessions) { i -> """{"device_name":"d$i","server_name":"S$i"}""" }.joinToString(",")}],"result":"ok"}"""
                else -> fail(service).let { "" }
            }
        }
    }

    /** Right after a renewal the generator may still serve the old key: not saved as new, the renewal stays open. */
    @Test fun airvpnRenewalRefusesTheOldKey() {
        val air = FakeAir("Default")
        val a = AirVpn.account(airSignIn())
        val old = air.devices.last().priv
        val due = a.keyAt + 8 * 86_400_000L
        val saved = mutableListOf<String>()
        air.stale = old
        try { AirVpn.rotate(enc(a), 7, due, false) { saved += it; true }; fail() } catch (e: IOException) { assertTrue("older key" in e.message!!) }
        val staged = a.copy(renewing = due)
        val observed = staged.copy(renewalKeySeen = true)
        assertEquals(listOf(staged, observed), saved.map(AirVpn::account))
        air.stale = null
        assertTrue(AirVpn.rotate(saved.last(), 7, due, true) { saved += it; true })
        assertEquals(3, saved.size)
        val b = AirVpn.account(saved.last())
        assertEquals(listOf(0L, air.devices.last().key), listOf(b.renewing, b.deviceKey))
        assertFalse(b.renewalKeySeen)
        assertTrue(b.privateKey != old)
        assertEquals(1, air.renews)
    }

    /** Only unbraid's own device is renewed, when due; asked for once, finished where it stopped, dropped when refused or lost. */
    @Test fun airvpnRenewsItsOwnDeviceKey() {
        val air = FakeAir("Default")
        val blob = airSignIn()
        val a = AirVpn.account(blob)
        val day = 86_400_000L
        val due = a.keyAt + 8 * day
        assertTrue(a.keyAt > 0)
        assertTrue(AirVpn.options(blob).any { it.key == app.unbraid.data.ROTATE_OPT })
        val saved = mutableListOf<String>()
        val save = { b: String -> saved += b; true }
        assertFalse(AirVpn.rotate(blob, 7, a.keyAt + day, false, save))
        assertFalse(AirVpn.rotate(blob, null, a.keyAt + 400 * day, false, save)) // Never
        assertFalse(AirVpn.rotate(blob, 7, due, true, save)) // health rounds only finish
        assertTrue(saved.isEmpty() && air.renews == 0)
        assertTrue(AirVpn.rotate(blob, 7, due, false, save))
        assertEquals(1, air.renews)
        assertEquals(3, saved.size)
        assertEquals(a.copy(renewing = due), AirVpn.account(saved[0]))
        assertEquals(a.copy(renewing = due, renewalKeySeen = true), AirVpn.account(saved[1]))
        assertFalse(AirVpn.revoked(saved[0])) // mid-renewal: not taken for a device renewed elsewhere
        val b = AirVpn.account(saved[2])
        val dev = air.devices.last()
        assertEquals(listOf(dev.key, "${dev.ip}/32", 0L, due), listOf(b.deviceKey, b.address.single(), b.renewing, b.keyAt))
        assertTrue(b.deviceKey != a.deviceKey)
        assertFalse(b.renewalKeySeen)
        assertFalse(AirVpn.revoked(saved[2]))
        // Cut short after asking (AirVPN still lists the old key for a while): looked for, never asked again.
        saved.clear(); air.renews = 0
        val asked = enc(b.copy(renewing = due))
        assertFalse(AirVpn.revoked(asked))
        try { AirVpn.rotate(asked, null, due + 60_000, true, save); fail() } catch (e: IOException) { }
        assertEquals(0, air.renews)
        assertTrue(saved.isEmpty())
        // Still the old key an hour on: the request was lost, the old key stays.
        assertFalse(AirVpn.rotate(asked, null, due + 2 * 3_600_000L, true, save))
        assertEquals(listOf(0L), saved.map { AirVpn.account(it).renewing })
        // The new key already there: fetched without asking again.
        saved.clear()
        assertTrue(AirVpn.rotate(enc(a.copy(renewing = due)), null, due, true, save))
        assertEquals(0, air.renews)
        assertEquals(2, saved.size)
        assertEquals(a.copy(renewing = due, renewalKeySeen = true), AirVpn.account(saved.first()))
        assertEquals(dev.key, AirVpn.account(saved.last()).deviceKey)
        // Refused: kept until the list settles it; the old key still listed, the renewal is dropped an hour on.
        saved.clear()
        air.refuseRenew = true
        try { AirVpn.rotate(enc(b), 7, b.keyAt + 8 * day, false, save); fail() } catch (e: IOException) { }
        assertEquals(listOf(b.keyAt + 8 * day), saved.map { AirVpn.account(it).renewing })
        assertFalse(AirVpn.rotate(saved.single(), 7, b.keyAt + 9 * day, true, save))
        assertEquals(0L, AirVpn.account(saved.last()).renewing)
        // Deleted on the website meanwhile: signed out, renewal or not.
        air.devices.removeAt(air.devices.size - 1)
        assertTrue(AirVpn.revoked(enc(b.copy(renewing = due))))
        // One of the user's own devices is never renewed.
        val theirs = enc(a.copy(ownDevice = false))
        assertFalse(AirVpn.rotate(theirs, 1, a.keyAt + 400 * day, false, save))
        assertFalse(AirVpn.options(theirs).any { it.key == app.unbraid.data.ROTATE_OPT })
    }

    @Test fun airvpnRefusedKeyReadsAsRevoked() {
        val air = FakeAir("Default")
        val blob = airSignIn()
        assertFalse(AirVpn.revoked(blob))
        val real = AirVpn.api
        AirVpn.api = { service, key, query -> if (service == "devices") """{"error":"Not authorized"}""" else real(service, key, query) }
        assertTrue(AirVpn.revoked(blob))
    }

    /** A renewal under way never keeps the device: its slot at AirVPN is given back, once AirVPN is done making it. */
    @Test fun airvpnSignOutDuringAKeyRenewalFreesTheDevice() {
        val air = FakeAir("Default")
        val a = AirVpn.account(airSignIn())
        air.calls.clear()
        assertTrue(AirVpn.signOut(enc(a.copy(renewing = System.currentTimeMillis()))))
        assertTrue(air.calls.toString(), air.calls.any { "delete" in it.toString() })
    }

    private fun enc(a: KeyProvider.Account) = app.unbraid.data.NordApi.json.encodeToString(KeyProvider.Account.serializer(), a)

    /** An AirVPN generator OpenVPN profile (shape from the live test's sample), reaching [remote] on port 443. */
    private fun airOvpn(remote: String, tcp: Boolean) = """
        client
        dev tun
        remote $remote 443
        proto ${if (tcp) "tcp" else "udp"}
        resolv-retry infinite
        nobind
        persist-key
        persist-tun
        auth-nocache
        verb 3
        ${if (tcp) "" else "explicit-exit-notify 5"}
        keepalive 10 60
        reneg-sec 3600
        push-peer-info
        setenv UV_IPV6 yes
        remote-cert-tls server
        tls-version-min 1.2
        data-ciphers AES-256-GCM:AES-256-CBC:AES-192-GCM:AES-192-CBC:AES-128-GCM:AES-128-CBC:CHACHA20-POLY1305
        data-ciphers-fallback AES-256-CBC
        auth SHA512
        <ca>
        -----BEGIN CERTIFICATE-----
        MIIBhTCCASugAwIBAgIUQ1Q7fFb2Y9bqMUZkO9X0m2lC1c0wCgYIKoZIzj0EAwIw
        -----END CERTIFICATE-----
        </ca>
        <cert>
        -----BEGIN CERTIFICATE-----
        MIIBhTCCASugAwIBAgIUQ1Q7fFb2Y9bqMUZkO9X0m2lC1c0wCgYIKoZIzj0EAwIw
        -----END CERTIFICATE-----
        </cert>
        <key>
        -----BEGIN TEST KEY-----
        MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgAAAAAAAAAAAAAAAA
        -----END TEST KEY-----
        </key>
        ${if (tcp) "<tls-crypt>" else "key-direction 1\n<tls-auth>"}
        -----BEGIN OpenVPN Static key V1-----
        00000000000000000000000000000000
        -----END OpenVPN Static key V1-----
        ${if (tcp) "</tls-crypt>" else "</tls-auth>"}
    """.trimIndent()

    /** An OpenVPN route takes the server WireGuard would, with a profile the generator makes for this device; checked to reach that server. */
    @Test fun airvpnOpenVpnRoutesUseAProfileMadeForTheDevice() {
        val air = FakeAir("Default")
        val blob = airSignIn()
        assertTrue(AirVpn.offersOpenVpn(blob))
        val status = AirVpn.parse(res("airvpn_status.json"), "")
        val fake = AirVpn.api
        var asked = emptyMap<String, String>()
        var remote: (Catalog.Entry, Boolean) -> String = { e, tcp -> if (tcp) e.ips[1] else e.ips[0] }
        AirVpn.api = { service, key, query ->
            val q = query.toMap()
            if (service == "generator" && q.getValue("protocols").startsWith("openvpn")) {
                asked = q
                val tcp = "tcp" in q.getValue("protocols")
                airOvpn(remote(status.first { it.serverName == q["servers"] }, tcp), tcp)
            } else fake(service, key, query)
        }
        val nl = Location("airvpn", country = "Netherlands")
        val tcp = AirVpn.connect(nl.copy(protocol = "openvpn_tcp"), blob) as app.unbraid.data.OvpnLink
        assertEquals(listOf("openvpn_3_tcp_443", tcp.server.name, AirVpn.account(blob).device), listOf(asked["protocols"], asked["servers"], asked["device"]))
        assertTrue("<tls-crypt>" in tcp.profile.config)
        assertEquals("Netherlands", status.first { it.serverName == tcp.server.name }.place)
        val udp = AirVpn.connect(nl.copy(protocol = "openvpn_udp"), blob) as app.unbraid.data.OvpnLink
        assertEquals("openvpn_1_udp_443", asked["protocols"])
        assertTrue("<tls-auth>" in udp.profile.config)
        // A device renamed on the website: the profile is asked for under its new name, found by its id.
        air.devices.first { it.name == AirVpn.account(blob).device }.name = "Renamed"
        AirVpn.connect(nl.copy(protocol = "openvpn_udp"), blob)
        assertEquals("Renamed", asked["device"])
        // WireGuard stays as it was: no OpenVPN profile asked for.
        asked = emptyMap()
        assertTrue(AirVpn.connect(nl, blob) is app.unbraid.data.WgLink)
        assertTrue(asked.isEmpty())
        // Automatic: WireGuard until it failed on this network, then OpenVPN TCP, and WireGuard again after a reset.
        val auto = app.unbraid.data.Route("a", nl.copy(protocol = app.unbraid.data.AUTO_PROTOCOL))
        app.unbraid.data.AutoProtocol.reset()
        assertEquals(null, app.unbraid.data.AutoProtocol.of(auto))
        assertTrue(AirVpn.connect(auto.loc, blob) is app.unbraid.data.WgLink) // asked directly: WireGuard
        val wg = AirVpn.connect(nl, blob)
        assertTrue(app.unbraid.data.AutoProtocol.matches(auto, wg))
        assertTrue(app.unbraid.data.AutoProtocol.toTcp("a"))
        assertFalse(app.unbraid.data.AutoProtocol.toTcp("a")) // once
        assertEquals("openvpn_tcp", app.unbraid.data.AutoProtocol.of(auto))
        assertFalse(app.unbraid.data.AutoProtocol.matches(auto, wg)) // the dead WireGuard tunnel isn't kept or reused
        val over = AirVpn.connect(auto.loc.copy(protocol = app.unbraid.data.AutoProtocol.of(auto)), blob)
        assertTrue(over is app.unbraid.data.OvpnLink && app.unbraid.data.AutoProtocol.matches(auto, over))
        assertEquals("openvpn_3_tcp_443", asked["protocols"])
        // Given a Via since: WireGuard, the only protocol Via takes; the TCP tunnel isn't kept.
        assertEquals(null, app.unbraid.data.AutoProtocol.of(auto.copy(via = "e")))
        assertFalse(app.unbraid.data.AutoProtocol.matches(auto.copy(via = "e"), over))
        assertTrue(app.unbraid.data.AutoProtocol.matches(auto.copy(via = "e"), wg))
        assertEquals("openvpn_tcp", app.unbraid.data.AutoProtocol.of(auto.copy(loc = auto.loc.copy(pinned = app.unbraid.data.Server("x", "h", "1.2.3.4", "k", 40))))) // same route, whatever its server details
        assertTrue(app.unbraid.data.AutoProtocol.reset()) // the routes on TCP are picked again
        assertFalse(app.unbraid.data.AutoProtocol.reset())
        assertEquals(null, app.unbraid.data.AutoProtocol.of(auto))
        // A profile that would dial anything else is refused: another address, the other entry, another port or transport, a second remote.
        fun refused(r: (Catalog.Entry, Boolean) -> String, proto: String = "openvpn_tcp") { remote = r; assertFailsWith("doesn't match") { AirVpn.connect(nl.copy(protocol = proto), blob) } }
        refused({ _, _ -> "203.0.113.99" })
        refused({ e, _ -> e.ips[0] })
        refused({ e, _ -> e.ips[1] }, "openvpn_udp")
        refused({ e, _ -> "${e.ips[1]} 443\nremote 203.0.113.99" })
        refused({ e, _ -> "${e.ips[1]} 443\n--remote 203.0.113.99 443" })
        refused({ e, _ -> "${e.ips[1]} 1194" })
        refused({ e, _ -> "${e.ips[1]}\n#" }) // no port given (the template's 443 becomes a comment): OpenVPN would use 1194
        refused({ e, _ -> "${e.ips[1]} 443 udp" })
        refused({ e, _ -> "${e.ips[1]}\n<connection>\nremote 203.0.113.99 443\n</connection>" })
        remote = { e, tcp -> if (tcp) e.ips[1] else e.ips[0] }
        AirVpn.api = { service, key, query -> if (service == "generator" && query.toMap().getValue("protocols").startsWith("openvpn")) """{"error":"Server unknown"}""" else fake(service, key, query) }
        assertFailsWith("couldn't answer") { AirVpn.connect(nl.copy(protocol = "openvpn_tcp"), blob) }
        assertFailsWith("doesn't offer") { AirVpn.connect(nl.copy(protocol = "openvpn_xyz"), blob) }
        // The device is gone: sign in again, no profile asked for.
        AirVpn.api = fake
        air.devices.clear()
        assertFailsWith("Sign in to AirVPN again") { AirVpn.connect(nl.copy(protocol = "openvpn_udp"), blob) }
        // A pasted config has no API key: it says so, final (no cached tunnel stands in), and asks AirVPN nothing.
        var calls = 0
        AirVpn.api = { _, _, _ -> calls++; "" }
        val pasted = AirVpn.signed(conf("10.164.20.6/32"))
        assertFalse(AirVpn.offersOpenVpn(pasted))
        val e = runCatching { AirVpn.connect(nl.copy(protocol = "openvpn_udp"), pasted) }.exceptionOrNull()
        assertTrue(e is app.unbraid.data.Unsupported && "API key" in e.message.orEmpty())
        assertEquals(0, calls)
    }

    /** OpenVPN TCP checks the server's alternative entry: with only the catalogue (no entries), it says so instead of guessing. */
    @Test fun airvpnOpenVpnTcpNeedsTheStatusList() {
        FakeAir("Default")
        val blob = airSignIn()
        AirVpn.status = { throw IOException("offline") }
        AirVpn.catalogue = { Catalog.parse(res("catalog_airvpn.json"), "wireguard") }
        assertFailsWith("can't be read right now") { AirVpn.connect(Location("airvpn", country = "Netherlands", protocol = "openvpn_tcp"), blob) }
    }

    private fun assertFailsWith(text: String, f: () -> Unit) {
        val e = runCatching(f).exceptionOrNull() ?: return fail("expected a failure with: $text")
        assertTrue("${e.message}", e.message.orEmpty().contains(text))
    }

    private fun airSignIn(device: String? = null) = AirVpn.signIn(mapOf("key" to " $apiKey\n") + listOfNotNull(device?.let { "device" to it }))

    /** Like other providers' device slots: added, named, used, removed again on sign-out; the user's devices untouched. */
    @Test fun airvpnApiKeyMakesItsOwnDeviceAndRemovesItOnSignOut() {
        val air = FakeAir("Default")
        val blob = airSignIn()
        val a = AirVpn.account(blob)
        assertEquals(listOf("Default", "unbraid"), air.names())
        val made = air.devices.last()
        assertEquals(listOf("${made.ip}/32"), a.address)
        assertEquals(listOf(apiKey, "unbraid", made.key, made.id, true), listOf(a.apiKey, a.device, a.deviceKey, a.deviceId, a.ownDevice))
        assertEquals(Triple(accountKey, psk, 1637), Triple(a.publicKey, a.presharedKey, a.port))
        assertEquals(1, air.calls.count { it.second["action"] == "add" })
        val gen = air.calls.single { it.first == "generator" }.second
        assertEquals(listOf("unbraid", "wireguard_1_udp_1637"), listOf(gen["device"], gen["protocols"]))
        assertTrue(gen["servers"] in AirVpn.parse(res("airvpn_status.json"), "").map { it.serverName })
        assertEquals("Its own device, unbraid, removed when you sign out. See all your devices in the AirVPN Client Area", AirVpn.device(blob)?.line)
        assertTrue(AirVpn.signOut(blob))
        assertEquals(listOf("Default"), air.names())
        // Already gone (removed on the website): still released.
        assertTrue(AirVpn.signOut(blob))
    }

    @Test fun airvpnOwnDeviceGetsAFreeName() {
        val air = FakeAir("Default", "unbraid")
        assertEquals("unbraid 2", AirVpn.account(airSignIn()).device)
        assertEquals(listOf("Default", "unbraid", "unbraid 2"), air.names())
    }

    /**
     * After a lost reply the new device could be another app's: never renamed, used or removed. One that doesn't get ready
     * is removed again, or the user is told it is left.
     */
    @Test fun airvpnOwnDeviceIsNeverGuessedAndIsCleanedUpWhenNotReady() {
        val air = FakeAir("Default").apply { loseAdd = true }
        val lost = runCatching { airSignIn() }.exceptionOrNull()
        assertTrue(lost is app.unbraid.vpn.Fail && "Client Area" in lost.message!!)
        assertEquals(listOf("Default", "New device"), air.names())
        assertTrue(air.calls.none { it.second["action"] in setOf("modify", "delete") })

        // Ready only after unbraid gave up: removed once it is, not before (a delete then would be undone).
        val slow = FakeAir("Default").apply { readyAfter = 35 }
        assertTrue(runCatching { airSignIn() }.exceptionOrNull() is app.unbraid.vpn.Fail)
        assertEquals(listOf("Default"), slow.names())
        assertTrue(slow.calls.filter { it.second["action"] == "delete" }.size == 1)

        val broken = FakeAir("Default").apply { generated = """{"error": "Unexpected, zero files in package. Contact our staff, thanks."}""" }
        val e = runCatching { airSignIn() }.exceptionOrNull()
        assertTrue(e is app.unbraid.vpn.Fail && e !is app.unbraid.data.AuthException)
        assertEquals(listOf("Default"), broken.names())

        // Removing it fails too: the user is told which device is left.
        val stuck = FakeAir("Default").apply { generated = """{"error": "Unexpected"}""" }
        AirVpn.api.let { real -> AirVpn.api = { s, k, q -> if (q.toMap()["action"] == "delete") """{"error":"Try later"}""" else real(s, k, q) } }
        val left = runCatching { airSignIn() }.exceptionOrNull()
        assertTrue(left is app.unbraid.vpn.Fail && "unbraid" in left.message!! && "Client Area" in left.message!!)
        assertEquals(listOf("Default", "unbraid"), stuck.names())
    }

    /** Only when AirVPN refuses a new device: the user picks one of theirs, which sign-out leaves alone. */
    @Test fun airvpnRefusedDeviceAsksWhichOfTheirsToUse() {
        val air = FakeAir("Default", "Phone").apply { refuseAdd = true }
        val asked = runCatching { airSignIn() }.exceptionOrNull()
        assertTrue(asked is app.unbraid.data.Challenge && asked.field.key == "device" && "Default, Phone" in asked.message!!)
        assertTrue(runCatching { airSignIn("Tablet") }.exceptionOrNull() is app.unbraid.data.Challenge)
        assertTrue(runCatching { airSignIn("") }.exceptionOrNull() is app.unbraid.data.Challenge)
        air.calls.clear()
        val blob = airSignIn("phone")
        val a = AirVpn.account(blob)
        assertEquals(listOf("10.171.0.2/32"), a.address)
        assertEquals(listOf("Phone", air.devices[1].key, "id1", false), listOf(a.device, a.deviceKey, a.deviceId, a.ownDevice))
        // Answering the question never tries to add a device again.
        assertTrue(air.calls.none { it.second["action"] == "add" })
        assertEquals("Uses your device Phone. See all your devices in the AirVPN Client Area", AirVpn.device(blob)?.line)
        assertTrue(AirVpn.signOut(blob))
        assertEquals(listOf("Default", "Phone"), air.names())

        FakeAir("Default").apply { refuseAdd = true }
        assertEquals("Default", AirVpn.account(airSignIn()).device)
    }

    /** The generator quietly answers with the Default device for a name it doesn't know: such a config is refused. */
    @Test fun airvpnConfigMustBeTheDevicesOwn() {
        val air = FakeAir("Default", "Phone").apply { refuseAdd = true }
        air.devices[1].name = "Phone"
        AirVpn.api.let { real -> AirVpn.api = { s, k, q -> real(s, k, if (s == "generator") q.map { if (it.first == "device") it.first to "renamed" else it } else q) } }
        assertTrue(runCatching { airSignIn("Phone") }.exceptionOrNull() is app.unbraid.vpn.Fail)
    }

    @Test fun airvpnApiErrorsSayWhatToDo() {
        FakeAir().apply { refuseAdd = true }
        assertTrue(runCatching { airSignIn() }.exceptionOrNull() is app.unbraid.data.AuthException)
        AirVpn.api = { _, _, _ -> """{"error": "Not authorized"}""" }
        val refused = runCatching { airSignIn() }.exceptionOrNull()
        assertTrue(refused is app.unbraid.data.AuthException && "API key" in refused.message!!)
    }

    /** Revoked only when the list was read and the device is gone or has a new key; a pasted .conf is never checked. */
    @Test fun airvpnDeviceDeletedOrRenewedIsRevoked() {
        val air = FakeAir("Default")
        val blob = airSignIn()
        assertTrue(!AirVpn.revoked(blob))
        air.devices.last().key = "renewed"
        assertTrue(AirVpn.revoked(blob))
        air.devices.removeAt(1)
        assertTrue(AirVpn.revoked(blob))
        AirVpn.api = { _, _, _ -> throw IOException("offline") }
        assertTrue(!AirVpn.revoked(blob))
        AirVpn.api = { _, _, _ -> """{"error": "Not authorized"}""" }
        assertTrue(AirVpn.revoked(blob))
        AirVpn.api = { _, _, _ -> fail("a pasted config has no API key"); "" }
        val pasted = AirVpn.signed(AirVpn.account(blob).let { conf(it.address.single()) })
        assertTrue(!AirVpn.revoked(pasted))
        assertTrue(AirVpn.signOut(pasted))
        assertEquals(null, AirVpn.plan(pasted))
    }

    /** The page counts every app's open AirVPN connections, from the account's sessions; unknown when AirVPN can't be asked. */
    @Test fun airvpnCountsEveryAppsConnections() {
        val air = FakeAir("Default")
        val blob = airSignIn()
        assertEquals(0, AirVpn.inUse(blob))
        air.sessions = 3
        assertEquals(3, AirVpn.inUse(blob))
        // AirVPN answers a refused key as HTTP 200 with an error: not known, never 0 in use; no plan line either.
        AirVpn.api = { _, _, _ -> """{"error":"Not authorized","user":{"login":"x","premium":true,"expiration_unix":1795348998},"sessions":[]}""" }
        assertEquals(null, AirVpn.inUse(blob))
        assertEquals(null, AirVpn.plan(blob))
        AirVpn.api = { _, _, _ -> """{"user":{"login":"x"},"result":"ok"}""" }
        assertEquals(null, AirVpn.inUse(blob))
        AirVpn.api = { _, _, _ -> throw IOException("offline") }
        assertEquals(null, AirVpn.inUse(blob))
        // The device's own line needs no request, nor does a pasted config (it has no API key).
        var asked = 0
        AirVpn.api = { _, _, _ -> asked++; "" }
        assertEquals("Its own device, unbraid, removed when you sign out. See all your devices in the AirVPN Client Area", AirVpn.device(blob)?.line)
        assertEquals(null, AirVpn.inUse(AirVpn.signed(AirVpn.account(blob).let { conf(it.address.single()) })))
        assertEquals(0, asked)
    }

    @Test fun airvpnPlanComesFromTheAccount() {
        FakeAir("Default")
        assertEquals(app.unbraid.data.Plans.line(1795348998), AirVpn.plan(airSignIn()))
        assertTrue(app.unbraid.data.Plans.line(1795348998, now = 0).startsWith("Paid until "))
        assertTrue(app.unbraid.data.Plans.line(1795348998, now = 1795348999).startsWith("Ended on "))
        assertEquals("No active plan", app.unbraid.data.Plans.line(null))
    }

    private fun conf(address: String, port: Int = 1637) = """
        [Interface]
        PrivateKey = $priv
        Address = $address

        [Peer]
        PublicKey = $accountKey
        PresharedKey = $psk
        AllowedIPs = 0.0.0.0/0
        Endpoint = at.vpn.airdns.org:$port
    """.trimIndent()

    /** Every port, the account's first, 51820 tied to entry 3; both entries from AirVPN's list, none from the catalogue's. */
    @Test fun airvpnTunnelsCarryPortsAndEntries() {
        val entries = AirVpn.parse(res("airvpn_status.json"), accountKey)
        val l = AirVpn.link(Location("airvpn", country = "Netherlands"), AirVpn.account(AirVpn.signed(conf("10.164.20.6/32")))) { entries }
        assertEquals(listOf(1637, 47107, 51820), l.ports)
        val e = entries.first { it.ipv4 == l.server.ip }
        assertEquals(e.ips, l.entries)
        assertTrue(l.entries.size == 2 && l.entries[0] == l.server.ip && l.entries[1] != l.server.ip)
        assertEquals(listOf(47107, 1637), AirVpn.link(Location("airvpn", country = "Netherlands"), AirVpn.account(AirVpn.signed(conf("10.164.20.6/32", 47107)))) { entries }.ports.take(2))
        AirVpn.catalogue = { Catalog.parse(res("catalog_airvpn.json"), "wireguard") }
        val offline = AirVpn.connect(Location("airvpn"), AirVpn.signed(conf("10.164.20.6/32"))) as app.unbraid.data.WgLink
        assertTrue(offline.entries.isEmpty())
        assertEquals(mapOf(51820 to 2), offline.portEntry)
    }

    @Test fun surfsharkDropsMalformedKeysBeforeKeepingAList() {
        val bad = liveBody.replace(live.first().wgpubkey!!, "not-a-key")
        assertTrue(Surfshark.parse(bad).none { it.hostname == live.first().hostname })
    }

    @Test fun savedTunnelsNeedATrustedKey() {
        val account = Surfshark.signed(priv)
        surfsharkAt(live)
        val good = Surfshark.link(Location("surfshark", country = live.first().place), Surfshark.account(account)) { live }
        // No own list kept yet: a saved Surfshark tunnel can't be vouched for.
        assertTrue(!Surfshark.trusts(good, account))
        Surfshark.snapshot = Snapshot.memory(liveBody)
        assertTrue(Surfshark.trusts(good, account))
        val swapped = good.copy(peer = good.peer.copy(publicKey = evilKey), server = good.server.copy(publicKey = evilKey))
        assertTrue(!Surfshark.trusts(swapped, account))
    }

    @Test fun airvpnSavedTunnelsMustUseTheAccountKey() {
        val conf = """
            [Interface]
            PrivateKey = $priv
            Address = 10.164.20.6/32

            [Peer]
            PublicKey = $accountKey
            PresharedKey = $psk
            AllowedIPs = 0.0.0.0/0
            Endpoint = at.vpn.airdns.org:1637
        """.trimIndent()
        val blob = AirVpn.signed(conf)
        val entries = AirVpn.parse(res("airvpn_status.json"), accountKey)
        val l = AirVpn.link(Location("airvpn", country = entries.first().place), AirVpn.account(blob)) { entries }
        assertTrue(AirVpn.trusts(l, blob))
        val old = l.copy(peer = l.peer.copy(publicKey = evilKey), server = l.server.copy(publicKey = evilKey))
        assertTrue(!AirVpn.trusts(old, blob))
        // A pinned server whose saved key is the catalogue's still connects with the account key.
        val pinned = AirVpn.link(Location("airvpn", country = entries.first().place, pinned = l.server.copy(publicKey = evilKey)), AirVpn.account(blob)) { entries }
        assertEquals(accountKey, pinned.peer.publicKey)
    }

    @Test fun surfsharkTrustsTheServerKeyOfTheUsersOwnConf() {
        val conf = """
            [Interface]
            PrivateKey = $priv
            Address = 10.14.0.2/16

            [Peer]
            PublicKey = ${live.first().wgpubkey}
            AllowedIPs = 0.0.0.0/0
            Endpoint = ${live.first().hostname}:51820
        """.trimIndent()
        val account = Surfshark.signed(conf)
        surfsharkAt(live)
        val l = Surfshark.link(Location("surfshark", country = live.first().place), Surfshark.account(account)) { live }
        // Right after an upgrade, with no own list kept yet: the .conf's own server is still trusted.
        assertTrue(Surfshark.trusts(l, account))
    }

    @Test fun aSnapshotThatCantBeSavedIsStillHeldInMemory() {
        val s = Snapshot({ null }, { throw IOException("disk full") })
        s.write("list")
        assertEquals("list", s.read())
    }

    @Test fun airvpnRenewalRetriesItsOwnStaleGeneratorReplyWithinTheSameStart() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val dev = air.devices.last()
        val due = outgoing.keyAt + 8 * 86_400_000L
        val freshPsk = WgKeys.generate().private
        val saved = mutableListOf<KeyProvider.Account>()
        fun generatorReads() = air.calls.count { it.first == "generator" }
        // Use only the original account fields so this regression test can run on the unpatched source.
        fun active(a: KeyProvider.Account) = listOf(a.privateKey, a.address, a.publicKey, a.presharedKey, a.deviceKey, a.deviceId, a.keyAt)

        air.calls.clear()
        air.stale = outgoing.privateKey
        var retryDelay = 0L
        AirVpn.pause = { delay ->
            if (generatorReads() == 1) {
                retryDelay += delay
                if (air.stale != null) {
                    assertEquals(listOf(due, due), saved.map { it.renewing })
                    assertEquals(List(2) { active(outgoing) }, saved.map(::active))
                    air.stale = null
                    air.generated = conf("${dev.ip}/32")
                        .replace("PrivateKey = $priv", "PrivateKey = ${dev.priv}")
                        .replace("PresharedKey = $psk", "PresharedKey = $freshPsk")
                }
            }
        }

        assertTrue(AirVpn.rotate(enc(outgoing), 7, due, false) { blob ->
            val next = AirVpn.account(blob)
            if (next.renewing == due && active(next) == active(outgoing)) {
                assertEquals(saved.size, air.renews)
                assertEquals(0, generatorReads())
            } else {
                assertEquals(2, generatorReads()) // promotion, not the observation
            }
            saved += next
            true
        })
        assertEquals(1, air.renews)
        assertEquals(2, generatorReads())
        assertTrue("Expected a bounded delay between generator reads: $retryDelay ms", retryDelay in 1L..20_000L)
        assertEquals(3, saved.size)
        assertEquals(outgoing.copy(renewing = due), saved.first())
        assertEquals(active(outgoing), active(saved[1]))
        assertEquals(due, saved[1].renewing)
        val promoted = saved.last()
        assertTrue(outgoing.privateKey != dev.priv)
        assertTrue(outgoing.address != listOf("${dev.ip}/32"))
        assertEquals(dev.priv, promoted.privateKey)
        assertEquals(freshPsk, promoted.presharedKey)
        assertEquals(listOf("${dev.ip}/32"), promoted.address)
        assertEquals(dev.key, promoted.deviceKey)
        assertEquals(0L, promoted.renewing)
        assertEquals(due, promoted.keyAt)
    }

    @Test fun airvpnRenewalRetriesACompleteOutgoingConfigWithoutSavingIt() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val pending = outgoing.copy(renewing = due)
        val dev = air.devices.last().apply { newKey(); ip = "10.171.20.5" }
        air.generated = conf(outgoing.address.single()).replace("PrivateKey = $priv", "PrivateKey = ${outgoing.privateKey}")
        air.calls.clear()
        val pauses = mutableListOf<Long>()
        AirVpn.pause = { pauses += it; air.generated = null }
        val saved = mutableListOf<KeyProvider.Account>()

        assertTrue(AirVpn.rotate(enc(pending), 7, due, false) { saved += AirVpn.account(it); true })
        assertEquals(listOf("devices", "generator", "devices", "generator"), air.calls.map { it.first })
        assertEquals(listOf(2_000L), pauses)
        assertEquals(0, air.renews)
        assertEquals(2, saved.size)
        assertEquals(pending.copy(renewalKeySeen = true), saved.first())
        val promoted = saved.last()
        assertEquals(listOf(dev.key, "${dev.ip}/32", 0L), listOf(promoted.deviceKey, promoted.address.single(), promoted.renewing))
        assertFalse(promoted.renewalKeySeen)
    }

    @Test fun airvpnGeneratorLagIsBoundedInStartsAndHealthChecks() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val pending = outgoing.copy(renewing = due)
        air.devices.last().apply { newKey(); ip = "10.171.20.5" }
        air.stale = outgoing.privateKey
        val pauses = mutableListOf<Long>()
        AirVpn.pause = { pauses += it }
        val status = AirVpn.status
        var statusReads = 0
        AirVpn.status = { statusReads++; status() }

        for (finishOnly in listOf(true, false)) {
            air.calls.clear()
            pauses.clear()
            statusReads = 0
            val saved = mutableListOf<KeyProvider.Account>()
            assertFailsWith("older key") {
                AirVpn.rotate(enc(pending), 7, due, finishOnly) {
                    assertEquals(listOf("devices"), air.calls.map { it.first })
                    assertEquals(0, statusReads)
                    saved += AirVpn.account(it)
                    true
                }
            }
            assertEquals(listOf(pending.copy(renewalKeySeen = true)), saved)
            val observations = if (finishOnly) 1 else 2
            assertEquals(List(observations) { listOf("devices", "generator") }.flatten(), air.calls.map { it.first })
            assertEquals(observations, statusReads)
            assertEquals(List(observations - 1) { 2_000L }, pauses)
            assertEquals(0, air.renews)
        }
    }

    @Test fun airvpnGeneratorLagAtTheLastPollDoesNotExtendTheSchedule() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        air.devices.last().apply { status = "create"; readyAt = air.lists + 11 }
        air.stale = outgoing.privateKey
        air.calls.clear()
        val pauses = mutableListOf<Long>()
        AirVpn.pause = { pauses += it }
        val pending = outgoing.copy(renewing = due)
        val saved = mutableListOf<KeyProvider.Account>()

        assertFailsWith("older key") {
            AirVpn.rotate(enc(pending), 7, due, false) { saved += AirVpn.account(it); true }
        }
        assertEquals(listOf(pending.copy(renewalKeySeen = true)), saved)
        assertEquals(List(11) { "devices" } + "generator", air.calls.map { it.first })
        assertEquals(List(10) { 2_000L }, pauses)
    }

    @Test fun airvpnGeneratorLagPreventsExpiringPendingOnARegressedList() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val dev = air.devices.last().apply { newKey(); ip = "10.171.20.5" }
        air.stale = outgoing.privateKey
        air.calls.clear()
        AirVpn.pause = {
            dev.key = outgoing.deviceKey!!
            dev.ip = outgoing.address.single().substringBefore('/')
        }

        val pending = outgoing.copy(renewing = due)
        val saved = mutableListOf<KeyProvider.Account>()
        assertFailsWith("older key") {
            AirVpn.rotate(enc(pending), 7, due + 2 * 3_600_000L, false) {
                saved += AirVpn.account(it)
                true
            }
        }
        assertEquals(listOf(pending.copy(renewalKeySeen = true)), saved)
        assertEquals(listOf("devices", "generator", "devices"), air.calls.map { it.first })
        assertEquals(0, air.renews)
    }

    @Test fun airvpnRenewalDoesNotRetryUnrelatedGeneratorFailures() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val sharedIpv6 = "2001:db8::1/128"
        val pending = outgoing.copy(renewing = due, address = outgoing.address + sharedIpv6)
        val dev = air.devices.last().apply { newKey(); ip = "10.171.20.5" }
        fun generated(address: String, privateKey: String) =
            conf(address).replace("PrivateKey = $priv", "PrivateKey = $privateKey")
        AirVpn.pause = { fail("only positively identified lag can wait for another poll") }

        for ((reply, error) in listOf(
            generated("${dev.ip}/32", air.devices.first().priv) to "older key",
            generated("10.171.20.99/32, $sharedIpv6", outgoing.privateKey) to "another device",
            generated(outgoing.address.single(), outgoing.privateKey).replace("PublicKey = $accountKey", "PublicKey = ${dev.key}") to "another device",
            generated(outgoing.address.single(), outgoing.privateKey).replace("PresharedKey = $psk", "PresharedKey = ${dev.key}") to "another device",
            generated(outgoing.address.single(), dev.priv) to "another device",
            generated("${dev.ip}/32", outgoing.privateKey).replace("PresharedKey = $psk", "PresharedKey = bad") to "Invalid PresharedKey",
            """{"error":"Not authorized"}""" to "API key",
        )) {
            air.generated = reply
            air.calls.clear()
            val saved = mutableListOf<KeyProvider.Account>()
            assertFailsWith(error) {
                AirVpn.rotate(enc(pending), 7, due, false) { saved += AirVpn.account(it); true }
            }
            assertEquals(listOf(pending.copy(renewalKeySeen = true)), saved)
            assertEquals(listOf("devices", "generator"), air.calls.map { it.first })
        }
        assertEquals(0, air.renews)
    }

    @Test fun airvpnRenewalNeedsAUsableListedIpv4EvenWithTheNewKey() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val pending = outgoing.copy(renewing = due)
        val dev = air.devices.last().apply { newKey() }
        air.generated = conf(outgoing.address.single()).replace("PrivateKey = $priv", "PrivateKey = ${dev.priv}")
        AirVpn.pause = { fail("health looks only once") }
        val saved = mutableListOf<KeyProvider.Account>()

        for (ip in listOf("", "10.171.999.1", "0.0.0.0")) {
            dev.ip = ip
            air.calls.clear()
            assertFailsWith("hasn't listed the new IPv4 address") {
                AirVpn.rotate(enc(pending), null, due, true) {
                    assertEquals(listOf("devices"), air.calls.map { it.first })
                    saved += AirVpn.account(it)
                    true
                }
            }
            assertEquals(listOf(pending.copy(renewalKeySeen = true)), saved)
            assertEquals(listOf("devices", "generator"), air.calls.map { it.first })
            saved.clear()
        }
        assertEquals(0, air.renews)
    }

    @Test fun airvpnFreshSignInCanStillUseAConfigWithoutListedIpv4() {
        val air = FakeAir("Default").apply { refuseAdd = true }
        val dev = air.devices.single().apply { ip = "" }
        air.generated = conf("10.171.9.1/32").replace("PrivateKey = $priv", "PrivateKey = ${dev.priv}")
        val account = AirVpn.account(airSignIn())
        assertEquals(dev.key, account.deviceKey)
        assertEquals(listOf("10.171.9.1/32"), account.address)
    }

    @Test fun airvpnDoesNotRecordUnreadyOrMalformedListKeys() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val pending = enc(outgoing.copy(renewing = due))
        val dev = air.devices.last().apply { newKey() }
        AirVpn.pause = { fail("health looks only once") }
        for ((status, key) in listOf("create" to dev.key, "ready" to "bad-key", "ready" to "")) {
            dev.status = status
            dev.readyAt = Int.MAX_VALUE
            dev.key = key
            air.calls.clear()
            assertFailsWith("still making the new key") {
                AirVpn.rotate(pending, null, due, true) { fail("no affirmative evidence"); false }
            }
            assertEquals(listOf("devices"), air.calls.map { it.first })
        }
    }

    @Test fun airvpnIgnoresPadBitsAliasAndZeroKeyBeforeRenewalExpires() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val outgoingKey = outgoing.deviceKey!!
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val lastSextet = alphabet.indexOf(outgoingKey[outgoingKey.length - 2])
        val alias = outgoingKey.dropLast(2) + alphabet[lastSextet or 1] + "=" // Set an unused pad bit.
        val pending = outgoing.copy(renewing = outgoing.keyAt + 8 * 86_400_000L)
        val afterLost = pending.renewing + 2 * 3_600_000L
        val dir = tmp.newFolder()
        val initial = Store(dir) { storeKey }
        assertTrue(initial.account("airvpn", enc(pending)))
        val dev = air.devices.last()

        fun round(store: Store): Boolean {
            val expected = store.accounts.value.getValue("airvpn")
            return AirVpn.rotate(expected, null, afterLost, finishOnly = true) { next ->
                store.replaceAccount("airvpn", expected, next)
            }
        }

        air.calls.clear()
        for (key in listOf(alias, evilKey)) {
            dev.key = key
            assertFailsWith("still making the new key") { round(initial) }
            assertEquals(pending, AirVpn.account(initial.accounts.value.getValue("airvpn")))
        }

        dev.key = outgoingKey
        assertFalse(round(Store(dir) { storeKey }))
        assertEquals(outgoing, AirVpn.account(Store(dir) { storeKey }.accounts.value.getValue("airvpn")))
        assertEquals(List(3) { "devices" to emptyMap<String, String>() }, air.calls)
    }

    @Test fun airvpnObservedKeySurvivesReopenedHealthRoundsPastLostUntilPromotion() {
        val air = FakeAir("Default")
        val outgoing = AirVpn.account(airSignIn())
        val due = outgoing.keyAt + 8 * 86_400_000L
        val afterLost = due + 2 * 3_600_000L
        val pending = outgoing.copy(renewing = due)
        val dir = tmp.newFolder()
        val initial = Store(dir) { storeKey }
        assertTrue(initial.account("airvpn", enc(pending)))
        val dev = air.devices.last().apply { newKey(); ip = "10.171.20.5" }
        val replacementKey = dev.key
        val replacementIp = dev.ip
        air.stale = outgoing.privateKey
        AirVpn.pause = { fail("health looks only once") }

        val saved = mutableListOf<KeyProvider.Account>()
        fun round(store: Store, now: Long): Boolean {
            var expected = store.accounts.value.getValue("airvpn")
            return AirVpn.rotate(expected, null, now, true) { next ->
                saved += AirVpn.account(next)
                store.replaceAccount("airvpn", expected, next).also { if (it) expected = next }
            }
        }

        air.calls.clear()
        assertFailsWith("older key") { round(initial, due) }
        val observed = pending.copy(renewalKeySeen = true)
        assertEquals(listOf(observed), saved)
        assertEquals(listOf("devices", "generator"), air.calls.map { it.first })

        val reopened = Store(dir) { storeKey }
        assertEquals(observed, AirVpn.account(reopened.accounts.value.getValue("airvpn")))
        dev.key = outgoing.deviceKey!!
        dev.ip = outgoing.address.single().substringBefore('/')
        air.calls.clear()
        assertFailsWith("still making the new key") { round(reopened, afterLost) }
        assertEquals(listOf("devices"), air.calls.map { it.first })
        assertEquals(listOf(observed), saved)

        val again = Store(dir) { storeKey }
        assertEquals(observed, AirVpn.account(again.accounts.value.getValue("airvpn")))
        dev.key = replacementKey
        dev.ip = replacementIp
        air.stale = null
        air.calls.clear()
        assertTrue(round(again, afterLost))
        assertEquals(listOf("devices", "generator"), air.calls.map { it.first })
        assertEquals(2, saved.size)
        val promoted = AirVpn.account(Store(dir) { storeKey }.accounts.value.getValue("airvpn"))
        assertEquals(saved.last(), promoted)
        assertEquals(dev.priv, promoted.privateKey)
        assertEquals(replacementKey, promoted.deviceKey)
        assertEquals(listOf("$replacementIp/32"), promoted.address)
        assertEquals(afterLost, promoted.keyAt)
        assertEquals(0L, promoted.renewing)
        assertFalse(promoted.renewalKeySeen)
        assertEquals(0, air.renews)
    }

    @Test fun airvpnRenewalStopsWhenAnyAccountSaveLosesItsCas() {
        for (loseAt in 1..3) {
            val air = FakeAir("Default")
            val blob = airSignIn()
            val outgoing = AirVpn.account(blob)
            val due = outgoing.keyAt + 8 * 86_400_000L
            val dir = tmp.newFolder()
            val store = Store(dir) { storeKey }
            assertTrue(store.account("airvpn", blob))
            air.calls.clear()
            air.stale = outgoing.privateKey
            AirVpn.pause = { if (air.calls.any { it.first == "generator" }) air.stale = null }
            var expected = blob
            var saves = 0
            var callsAtLoss = 0

            assertFalse(AirVpn.rotate(blob, 7, due, false) { next ->
                if (++saves == loseAt) {
                    assertEquals(expected, store.signOut("airvpn")!!.blob)
                    callsAtLoss = air.calls.size
                }
                store.replaceAccount("airvpn", expected, next).also { if (it) expected = next }
            })
            assertTrue(store.accounts.value.isEmpty())
            assertTrue(Store(dir) { storeKey }.accounts.value.isEmpty())
            assertEquals(loseAt, saves)
            assertEquals(callsAtLoss, air.calls.size)
            assertEquals(if (loseAt == 1) 0 else 1, air.renews)
            assertEquals(if (loseAt == 3) 2 else 0, air.calls.count { it.first == "generator" })
            assertTrue(air.calls.mapNotNull { it.second["action"] }.all { it == "renew" })
        }
    }
}
