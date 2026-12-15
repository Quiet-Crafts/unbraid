package app.unbraid.vpn

import java.net.URI

/**
 * Tailscale sign-in links come from the control server, so a malicious or compromised one could send any URI: an
 * `intent:` link into another app, or a phishing page. Only an HTTPS link to the control server itself (or to
 * Tailscale's own servers when none is set) opens straight away; another web address is shown first; anything else
 * never opens.
 */
object TsLogin {
    enum class Verdict { OPEN, ASK, REFUSE }

    /** [url] is the cleaned link to launch (lowercase scheme, no surrounding space); null when refused. */
    class Result(val verdict: Verdict, val url: String?, val host: String?, val destination: String? = host)

    internal const val CONTROL_ERROR = "Enter a valid https:// address for Headscale in Settings."
    internal class HttpsEndpoint(val url: String, val host: String, val port: Int)

    private val TAILSCALE_CONTROL = setOf("controlplane.tailscale.com", "login.tailscale.com")
    /** A name Tailscale takes for a node: 1 to 63, letters, digits and hyphens, neither at either end. */
    private val PHONE_NAME = Regex("[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?")

    /**
     * Whether a sign-in waits, from a Tailscale status: yes with a sign-in link, no once signed in (Running), else as
     * [was]. A restarted engine reports no link at first: that alone never ends a sign-in.
     */
    fun pending(authUrl: String, backend: String?, was: Boolean) = when {
        backend == "Running" -> false
        authUrl.isNotEmpty() -> true
        else -> was
    }

    const val KEY = "key"
    const val BROWSER = "browser"
    /** Seen asking to sign in: not signed in. (No answer at all = a node from an older version, method unknown.) */
    const val NONE = "none"

    /**
     * How this phone is signed in, from a Tailscale status and the saved answer [was]: decided once the node runs (the
     * way just tried, [pending], else a saved key means the key), [NONE] when it needs signing in, else kept.
     */
    fun signIn(backend: String?, was: String?, pending: String?, keySaved: Boolean) = when (backend) {
        "Running" -> was?.takeIf { it != NONE } ?: pending ?: if (keySaved) KEY else BROWSER
        "NeedsLogin" -> NONE
        else -> was
    }

    /**
     * The name this phone asks the tailnet to show ([app.unbraid.vpn.Compiler.Input.tsName]): trimmed, 1 to 63 characters,
     * only ASCII letters, digits and '-', never starting or ending with one. Null when the tailnet wouldn't take it.
     */
    fun phoneName(raw: String): String? = raw.trim().takeIf { it.matches(PHONE_NAME) }

    fun check(url: String, controlUrl: String?): Result {
        val link = https(url, control = false) ?: return Result(Verdict.REFUSE, null, null)
        val control = controlUrl?.let(::control)
        val trusted = when {
            controlUrl == null || control?.host in TAILSCALE_CONTROL -> tailscaleHost(link.host)
            control == null -> false
            else -> control.host == link.host && control.port == link.port
        }
        val destination = if (link.port == 443) link.host else "${link.host}:${link.port}"
        return Result(if (trusted) Verdict.OPEN else Verdict.ASK, link.url, link.host, destination)
    }

    internal fun control(url: String) = https(url, control = true)

    internal fun controlHosts(url: String?): Set<String> {
        val host = url?.let(::control)?.host
        return if (host == null || host in TAILSCALE_CONTROL) TAILSCALE_CONTROL else setOf(host)
    }

    private fun https(url: String, control: Boolean): HttpsEndpoint? {
        val text = url.trim()
        val uri = runCatching { URI(text) }.getOrNull() ?: return null
        val host = uri.host?.lowercase()?.trimEnd('.') ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true) || host.isEmpty() || uri.rawUserInfo != null) return null
        if (uri.rawAuthority.endsWith(':') || (uri.port != -1 && uri.port !in 1..65535)) return null
        // The control client appends its own paths to the address, including any configured path prefix.
        if (control && (uri.rawQuery != null || uri.rawFragment != null)) return null
        return HttpsEndpoint("https" + text.substring(uri.scheme.length), host, if (uri.port == -1) 443 else uri.port)
    }

    internal fun tailscaleHost(host: String) = host == "tailscale.com" || host.endsWith(".tailscale.com")
}
