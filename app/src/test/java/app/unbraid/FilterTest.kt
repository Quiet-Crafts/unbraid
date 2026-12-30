package app.unbraid

import app.unbraid.data.Filters
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FilterTest {
    @Test fun ownFilterAcceptsAnUppercaseScheme() {
        val dns = Filters.own("HTTPS://dns.example/dns-query")
        assertEquals("dns.example", dns?.ip)
        assertEquals("dns.example", dns?.tls)
        assertEquals(443, dns?.port)
        assertEquals("/dns-query", dns?.path)
        assertEquals("HTTPS://dns.example/dns-query", dns?.name)
        val dot = Filters.own("TLS://dns.example")
        assertEquals("dns.example", dot?.ip)
        assertEquals(853, dot?.port)
        assertNull(dot?.path)
        assertTrue(dot?.privateDns == "dns.example")
    }
}
