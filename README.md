<p align="center">
  <img src=".github/banner.png" alt="unbraid: every app, its own exit. Per-app VPN routing for Android, free and open source." width="560">
</p>

<p align="center">
  <a href="https://github.com/quiet-crafts/unbraid/releases/latest"><img src="https://img.shields.io/github/v/release/quiet-crafts/unbraid?label=download&color=FFA66B" alt="Latest release"></a>
  <img src="https://img.shields.io/badge/Android-13%2B-8EE0A8" alt="Android 13 or later">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-GPL--3.0-7CC4FF" alt="GPL-3.0 licence"></a>
  <a href="https://unbraid.app"><img src="https://img.shields.io/badge/website-unbraid.app-C9A7FF" alt="Website"></a>
  <a href="https://github.com/quiet-crafts/unbraid-mac"><img src="https://img.shields.io/badge/also%20on-macOS-8EE0A8?logo=apple&logoColor=white" alt="Also on macOS"></a>
</p>

<table align="center">
  <tr>
    <td align="center" width="560">
      <h3>Support unbraid</h3>
      <p>unbraid is free, with no ads or paid features. If you enjoy using it, a small donation, once or monthly, helps us pay for the VPN subscriptions and AI tools we use to build and test it. Thank you!</p>
      <p><a href="https://github.com/sponsors/giulioc84"><img src=".github/sponsor.png" alt="Sponsor unbraid on GitHub" height="40"></a></p>
      <p></p>
    </td>
  </tr>
</table>

unbraid is a free Android app that lets every app on your phone use a different VPN connection, or none at all.
Your banking app can use your normal connection, a streaming app can appear to be in the US, another app in Italy,
and everything else in the Netherlands, all at the same time. This is called split tunneling: instead of one tunnel
for the whole phone, each app gets its own.

unbraid is only the app: you bring the accounts you already have (NordVPN, Mullvad, Proton VPN and
others), your own server, or a free plan, and unbraid connects to several of them at once. Tailscale, a private
network between your own devices, is built in too, and so is NetBird, another such network, so you can reach your
computers at home while apps use their VPNs.

> **Thank you, Ivan.** [@ivkiwi](https://github.com/ivkiwi) built unbraid's NetBird support and fixed a long list of
> bugs. [More in Thanks](#thanks).

<p align="center">
  <a href="https://github.com/quiet-crafts/unbraid/releases/latest"><b>Download the APK</b></a>
  &nbsp;·&nbsp; <a href="https://unbraid.app/download/#obtainium">Add to Obtainium</a>
  &nbsp;·&nbsp; <a href="https://github.com/quiet-crafts/unbraid-mac">unbraid for Mac</a>
  &nbsp;·&nbsp; <a href="https://unbraid.app">Website</a>
  &nbsp;·&nbsp; <a href="https://www.youtube.com/watch?v=aqTlrJdAUgw">Watch the 2-minute video</a>
  &nbsp;·&nbsp; <a href="https://unbraid.app/privacy">Privacy policy</a>
  &nbsp;·&nbsp; <a href="https://github.com/quiet-crafts/unbraid/issues">Report a bug</a>
</p>

<table align="center">
  <tr>
    <td align="center" width="20%"><img src=".github/screenshots/routes.png" alt="Routes screen: the profile in use, a default exit in the Netherlands, and Chrome, YouTube and a website in the US, Gmail in Sweden, Drive and a website in Japan" width="170"></td>
    <td align="center" width="20%"><img src=".github/screenshots/apps.png" alt="Rules screen: every installed app with the exit it uses, one set to Direct and one blocked" width="170"></td>
    <td align="center" width="20%"><img src=".github/screenshots/websites.png" alt="Websites list: one website through Japan, one through the United States, one Direct and one blocked" width="170"></td>
    <td align="center" width="20%"><img src=".github/screenshots/providers.png" alt="Choosing a location for a new route, with the list of signed-in providers open" width="170"></td>
    <td align="center" width="20%"><img src=".github/screenshots/stats.png" alt="Stats screen: data used per provider, live speed, connected time and speed tests" width="170"></td>
  </tr>
  <tr>
    <td align="center"><sub>Each app gets its own exit</sub></td>
    <td align="center"><sub>See every app's route at a glance</sub></td>
    <td align="center"><sub>Route or block a website</sub></td>
    <td align="center"><sub>Mix providers and countries</sub></td>
    <td align="center"><sub>Usage, speed and connected time</sub></td>
  </tr>
</table>

There is also [unbraid for Mac](https://github.com/quiet-crafts/unbraid-mac), with the same idea and the same
providers. It needs macOS 26 or later.

## Experimental versions

Some releases on the [releases page](https://github.com/quiet-crafts/unbraid/releases) are marked *experimental*. They
let you try changes early and have had less testing. The app's update check doesn't offer them, and this page describes
the regular version. Save a backup before you install one.

## What you can do

A *route* is a path to the internet that you name in unbraid, and its *exit* is where your
traffic comes out: a VPN server in a country you pick, your home, or *Direct*, which means your normal connection
without a VPN. Every app follows the *default route* unless you give it one of its own.

- Give any app its own exit country or server, let it follow the default route, or keep it off the VPN with
  Direct. Several exits stay connected at once.
- Give a website its own route too, in the apps that go through unbraid. A website's route wins over the app's.
- Block an app or a website. While unbraid is connected, it refuses the blocked app's internet connections and name
  lookups. If you set Android's Private DNS to a provider, Android looks names up itself, for blocked apps too.
- Block a whole list of websites at once: paste it or open a text file (one website per line, or a hosts file),
  check what will be blocked, then confirm. *Undo* takes it back for ten seconds or more. A profile holds up to 5,000
  websites.
- Send whole public lists of websites and addresses (geosite and geoip) through a route, Direct or nowhere: search
  them by country or service, or bring the routing rules of v2rayNG, Hiddify, Clash, sing-box or Happ.
- Use the VPN accounts you already have, and mix them: one route can go through Mullvad while another uses NordVPN.
- Send apps through a proxy app on the same phone, such as v2RayTun, which helps where VPNs are blocked. unbraid
  works with any app that offers a SOCKS5 proxy (a common, simple way for apps to hand traffic to each other), for
  chosen apps or as the default route.
- Chain two servers: a WireGuard or AmneziaWG route can go through another route first (*Via*), even one from another
  provider, so the second server sees the first server's address instead of yours. IVPN's own multi-hop works too.
- Get through networks that block VPNs: IVPN's V2Ray disguise, Mullvad's Shadowsocks disguise (for routes made
  through the Mullvad sign-in), junk packets before each WireGuard connection starts,
  and OpenVPN over TCP for AirVPN and NordVPN (much slower). AirVPN's *Automatic* can switch to it by itself when
  WireGuard stops answering, with an API-key sign-in and on routes without a Via. Tap a route to see what you can
  try. *Disguise* applies to all routes through that provider. To use *OpenVPN TCP* for just that route, choose it
  under *Protocol* and tap a location.
- With IVPN, each sign-in adds a Kyber key, which protects recorded traffic against future quantum computers. By
  default unbraid asks for a new key when it connects and the key is a week old.
- Reach your home network through Tailscale, Headscale (a Tailscale server you run yourself) or your router's
  WireGuard config, or send chosen apps out through a Tailscale exit node, such as a computer at home. Sign in to
  Tailscale or Headscale with your browser or with an auth key.
- NetBird does the same, next to Tailscale or without it: reach its peers and the networks behind them, or send apps
  out through a NetBird exit node. Sign in to NetBird or to a server you run yourself, with your browser or a setup key.
- Let the devices in your tailnet connect to apps on your phone, such as a file server you run on it. Experimental,
  and off by default.
- *Local names*, in Settings under *Protection*, answers names ending in a domain you pick, such as lan or
  home.example, from the DNS server you choose, through Tailscale, NetBird or your home WireGuard tunnel. Such a name is
  answered only by that server, through that tunnel, and connects only through it: when the tunnel is off or can't
  carry the answer the name is refused at once, never sent over a VPN route, Direct or the local network. There is
  one exception: while *Pause on trusted Wi-Fi* has paused your home tunnel, your home's server and devices are reached
  over that Wi-Fi. A whole
  public ending such as com gets a warning first.
- Let unbraid pick a server with little load when the provider publishes it, or pin one server yourself. If a
  provider's server keeps failing, unbraid can move to another port or another server that matches your choice
  (pinned servers stay put).
- Choose up to eight spares for a route through a server of your own. If a server stops answering, unbraid can try the
  next one, and the route shows which it is using. It can also start on the one that answers fastest.
- Block ads and trackers per route with the provider's own blocking, where it has some, or use a DNS filter
  instead: AdGuard DNS, AdGuard DNS Family, Cloudflare 1.1.1.2 or 1.1.1.3, NextDNS, Quad9, or a DNS server of your
  own. You choose whether it covers your VPN routes, Direct traffic or single Direct apps.
- Save setups as profiles and let them switch by themselves on Wi-Fi and on mobile data. A Wi-Fi with a password
  can have a profile of its own, by its name. There are home-screen widgets, a quick-settings tile, and a pause
  that reconnects by itself. On Android 14 or later it stays off if you stop unbraid in Android's Active apps.
- Choose a light or dark theme, or follow the phone's, in Settings under *Theme*. The app stays dark until you
  choose.
- Wi-Fi Calling: unbraid gives your carrier's calling server its real address for apps on your default route. If
  calls over Wi-Fi still don't work while unbraid is on, add the server's name in Settings under *Wi-Fi Calling*.
- Back up your setup to a file locked with a passphrase, and restore it on this phone or a new one. Before a
  restore, unbraid says what the backup changes: the DNS filter it adds (the service, your NextDNS profile or your
  own server's address) or switches to, whether it turns Tailscale or NetBird DNS rules on or off, and a home
  WireGuard tunnel it adds, with where that tunnel connects.
  Changes to your servers and spare servers are listed too.
- See stats on the phone: data per provider, app and routed website, when you were connected over the last 13
  weeks, and speed tests across several exits at once.
- No ads, no unbraid account and no analytics of our own. unbraid is free software under the GPL.

## What it works with

You bring the VPN. unbraid has no servers of its own and works with the accounts and servers you already have.

You can sign in with NordVPN (NordLynx, OpenVPN, Double VPN and Onion over VPN), Mullvad, Private Internet Access,
IVPN, AirVPN (with an API key) or ExpressVPN. For Surfshark you add your WireGuard key once, and for Windscribe (or
AirVPN without an API key) you paste one WireGuard config from their website. After that you choose from the servers
your plan includes.

For Proton VPN, the Free plan included, you add the whole WireGuard config file of the server you want, and unbraid
checks the server against that file. For more Proton servers, import their config files under *Own servers*, or try
one of two experimental options that reuse one key for the servers on your plan (Secure Core and Tor servers
excluded): *Sign in to Proton* shows Proton's own server list, and *Use third-party server list* (off by default)
trusts the list from gluetun-servers. Your Proton password and codes are used only to sign in; the session is kept
in encrypted storage on the phone.

You can also import your own WireGuard, AmneziaWG or OpenVPN config, or add a VLESS, Trojan, VMess, Shadowsocks,
Hysteria2, TUIC v5 or AnyTLS [server link](#how-do-i-add-a-server-link). A SOCKS5 proxy that another app runs on the phone
works too, and so does a Tailscale or NetBird network, including a self-hosted Headscale or NetBird server.

While connected, tap *Check servers* under *Change location* → *Own servers* to see which saved servers reach the
internet on this network. A server already in use shows its last route check. unbraid contacts the others directly from
your phone, outside the VPN, so they see your IP address. A server that needs *Via* or some DNS filters is skipped.
Leaving the list clears the results.

For a route through one of your own servers, choose up to eight *Spare servers* in the same place and put them in order.
When *Check internet access* finds that a server has stopped answering, unbraid can try the next one, and after the last
spare the main again. Reconnecting starts on the main. With *Start on the fastest server*, unbraid times a check through
each server once after connecting, and again when the one in use fails, and moves to the fastest. A route that uses
*Via* needs WireGuard or AmneziaWG spares with an IPv4 address, tried in order only. If a change of main server would
remove the spares, unbraid asks first.

For WireGuard or AmneziaWG, pick the .conf file with **Import a config file** or use **Server link or QR code**
to paste the config or scan its QR code. Check the protocol and server address before tapping **Import**.

One peer with AllowedIPs covering all IPv4 addresses can serve as an app route. Jc, Jmin, Jmax and I1 to I5
send extra packets before each handshake and work with a regular WireGuard server. Use at most 128 junk
packets, with Jmin and Jmax set, and up to 1400 bytes per packet. Signature packets can use the b, r, rc, rd and t tags.
For a regular WireGuard server you can also turn on *Junk packets* under *Advanced settings* on that server's page.

For an AmneziaWG server, keep its S1 to S4 padding and H1 to H4 headers in [Interface]. Headers can be single
numbers or ranges such as 10000-20000. They mustn't overlap. The app leaves room for S4 (up to 256 bytes)
in the tunnel MTU. The native .conf from AmneziaWG 3.1 also works, including header protection, random
trailers and keepalive ranges. Header protection needs at least 12 bytes in each of S1 to S4. Keep the
file private. Relay settings aren't supported.

For an Amnezia `vpn://` key, export one WireGuard or AmneziaWG connection. Paste the key under
**Server link or QR code** or open the .vpn file with **Import a config file**. For a series of QR codes,
copy the key as text or export the .conf file. Amnezia keys for full server access or subscriptions
and Amnezia backups aren't supported.

## Getting started

1. Download the APK from the [releases page](https://github.com/quiet-crafts/unbraid/releases/latest) and open it
   on your phone to install it. Android may ask you to allow installs from your browser or file manager first.
   If you use [Obtainium](https://obtainium.imranr.dev/), add unbraid from
   [unbraid.app/download](https://unbraid.app/download/#obtainium) instead: it installs the same APK and tells you
   when there's an update.
2. Turn off any other VPN app, including your provider's own app, and its "Always-on VPN" setting. Android only
   lets one VPN app run at a time.
3. Open unbraid, accept the terms and choose your VPN. You can sign in to a provider, or tap *Files, links, private
   networks & backup* to import a WireGuard, AmneziaWG or OpenVPN file, add a server link or QR code, use a proxy app
   on your phone, or start with Tailscale or NetBird on its own.
4. On the Routes tab, tap the default route, choose Change location and pick a country. This is where every app
   goes unless you say otherwise. If you imported a server, it is already set. Then tap the power button to
   connect and allow the VPN when Android asks. With Tailscale on its own, open Settings, then Tailscale, and tap
   Sign in with your browser (it connects first) or Sign in with an auth key. With NetBird on its own, open Settings,
   then NetBird, and sign in with your browser or a setup key.
5. To send some apps somewhere else, tap +, then Route, and choose another country or server. Open the Rules tab
   and tap Show my apps (the list stays on your phone). Then tap an app and pick its route. Pick Direct for apps
   that should not use the VPN at all, like a banking app, or Block for an app that should get no internet connection.
   Tap **How this app connects** to see the saved choice and, while connected, which rule applies to a new
   internet connection and how the last route check went.
6. To route a website, switch the Rules tab to Websites, tap +, type its address and pick a route. It applies in
   the apps that go through unbraid and look names up through it.

Each release lists the APK's SHA-256 checksum and the fingerprint of the signing certificate, two ways to check that
the file really comes from us. [unbraid.app/download](https://unbraid.app/download/) explains how to check them
before you install.

## Good to know

unbraid has no servers, so you need an account with a supported provider (the free Proton VPN plan works), a
server of your own, or a proxy app.

Android runs only one VPN app at a time, so unbraid takes the place of your provider's app while it is on. If you
connect another VPN app, Android stops unbraid. If you allow its notifications, unbraid tells you it is off.

Your provider's limits still apply. Providers with a connection limit count each route in use as a connection,
while Mullvad counts unbraid as one device. The default route stays connected while unbraid is on. Other routes
connect as soon as an app is assigned to them, even if that app is idle.

When your setup changes, what you start at that moment can take a few seconds longer. A video or another app that is
only receiving can pause for a while. If it doesn't continue by itself, start it again.

Apps that go through unbraid use IPv4 only (the older, most common kind of internet address), and IPv6 is blocked
for them. Apps that Android leaves outside the VPN can still use your normal IPv6.

The app needs Android 13 or later on a 64-bit ARM phone. To update, download the new APK from the releases page and
install it over the old one. Your settings stay. The GitHub version can check for updates about once a day.
If a check fails, it can retry after an hour. Checks are on by default.
Version 3.2.2 also turned them on once for people who had turned them off.
The app shows a notification when a new version is out. Turn checks off in Settings, About & support.
The app asks unbraid.app for a small file and identifies itself only as
"unbraid" and its version, such as "unbraid/3.2.2".

## Questions

### How is this different from the split tunneling in my VPN app?

In many VPN apps, split tunneling means you can pick apps that skip the VPN, while every other app leaves from the
same place. unbraid lets you choose an exit for each app, and those exits can come from different providers.

### Can I route a website and not a whole app?

Yes. On the Rules tab, the Websites list gives an address its own route, Direct or Block, and that beats the route
of the app that opens it. A rule covers the address and everything under it (example.com and www.example.com); a
service that uses other addresses needs each one added. *Import websites list* adds a whole block list in one go, up to 5,000
websites in a profile.

unbraid knows a website by the name the app looks up, so the rule does not reach apps that Android keeps outside the
VPN, such as apps set to Direct, or a browser that uses its own secure DNS, which keeps its app's route. Website rules
also don't apply while Android's Private DNS names a provider.

A change to a website rule, or to a setting that decides whether it applies (Local network bypasses the VPN, Reach
your tailnet), takes effect for connections made after the app looks the name up again. An app that kept an address
from before the change follows the old path until it does; reopening the app or the page usually does it. In some
cases unbraid refuses the old address instead, until the app looks the name up again.

Names that your local network, your tailnet or your NetBird network answer (such as printer.lan, or your tailnet's
own names) go to them first, so a website rule doesn't apply to those while that setting is on, and the list says so. A route used only by
such a "Not applied" website still keeps its VPN connection open.

A rule can cover a whole ending, such as com, de or co.uk: it then applies to every website that ends in it, except
those with a more specific rule. An imported block list never adds such a rule; add it by hand. Versions before this
one can't read settings or a backup with such a rule.

### Can I use geosite and geoip lists, or the rules of another app?

Yes. On the Rules tab, **Lists** holds rules for whole lists, checked from the top: the first match wins.
Lists that go to the same route stand together in a block: hold a list and drag it to change its place there, and open
a list and choose *Put this block first* to let its route win. A mixed order can show a route twice, until you tap *Group
lists by route*. Your own
website rules come before them, and the route of the app after them. As with websites, they work in apps that go
through unbraid, and a blocked app stays blocked.

- **+** opens a catalogue of public lists. Search it by country, service or name (Germany, youtube, telegram), tick what
  you need and choose where it goes. The lists come from their publishers on GitHub, through a route you choose, never
  beside the VPN. If nothing uses that route yet, unbraid connects it just for the download. They can be updated once a
  day.
- **Add your own list** takes names and addresses of your own, the address of a list, and rules from other apps: the
  routing part of a v2rayNG, Hiddify, Clash, sing-box or Happ setup, a sing-box `.srs` or JSON rule set, and
  `geosite.dat` or `geoip.dat` with the categories you pick. You see every rule before it is added, with what is left
  out and why. A name with conditions that unbraid can't check is left out, not widened.

A list of addresses also applies when an app asks for a website by name. unbraid then uses the addresses the app's own
route found for that name. When the app's own route is Direct, that lookup uses your phone's connection.
A Clash rule or list with `no-resolve` applies only to addresses that apps open themselves.

When a list's route is down, unbraid refuses what is on the list. It never moves to another route. unbraid keeps up
to 64 lists, and the rules a profile has on can hold 250,000 names and addresses together. Conditions that unbraid
doesn't have, such as a port, a process or a country of the server, are shown and left out.

A backup keeps your lists and their rules. What a downloaded list holds isn't in it: after a restore, those rules are off
until you update the list and turn them on.

### What does Block do?

While unbraid is connected, it refuses the blocked app's internet connections and name lookups. If you set Android's
Private DNS to a provider, Android looks names up itself, so a blocked app can still look names up, but it can't
connect. A switch decides whether the app can still reach devices on your local network. Block works only while
unbraid is connected. For the time it is
off, and for the moments in which it sets Android's VPN up again, use Android's "Block connections without VPN". If you
let your Tailscale devices connect to apps on this phone, Block has an exception, described under [Can my other devices
connect to apps on my phone?](#can-my-other-devices-connect-to-apps-on-my-phone).

While any app is blocked, unbraid refuses pings and connections that Android can't match to an app. Name lookups it
can't match are refused for tailnet names. Names on your local network are looked up only if the switch for your local
network allows it. For other permitted names, address lookups get a stand-in, HTTPS and SVCB lookups get an empty
answer, and other
record types are refused. A blocked website can't be looked up in the apps that go through unbraid, unless a more
specific website under it has a route of its own.

### Why isn't it on Google Play?

Google only accepts VPN apps from developer accounts registered as an organisation, with a D-U-N-S business number
and a verified legal name and address. unbraid is a small project run by one person, and we've chosen not to
register that way, so there are no plans to publish it there. The APK on the releases page is the complete app.

### Can I use it without a VPN subscription?

Yes. The free Proton VPN plan works, and so does a server of your own. You can import a WireGuard, AmneziaWG or
OpenVPN file, add a [server link](#how-do-i-add-a-server-link), use a proxy app on the phone, or use only Tailscale or
NetBird, for example with an exit node at home.

### How do I add a server link?

In **Settings > Providers & servers > Add connection > Server link or QR code**, paste a `vless://`, `trojan://`,
`vmess://`, `hysteria2://` (`hy2://`), `tuic://` (TUIC v5), `anytls://` or `ss://` link and tap **Preview**. You can also open a text file
or read a QR code. Check the server, transport and security, edit the suggested name if needed and tap **Save**. A
single `ss://` link opens its own page with an **Import** button.

To share a server added from a link, open it under **Providers & servers > Own servers** and tap **Show QR code**.
Anyone who scans it can use the server.

To add several servers, paste up to 50 links, one per line, and tap **Preview**. You can mix the link types. Leave the
servers you want ticked and save them together. If a line asks you to import it on its own, open that link separately to
read the warning. A list encoded in Base64 works too. Import standalone WireGuard and AmneziaWG .conf files one at a time.

A whole config of another app works as well, pasted, opened as a file or as a subscription: sing-box, Xray (v2rayNG,
Happ), Clash or Mihomo, and Shadowsocks SIP008. unbraid takes the servers and leaves out the rest. A server with a
setting it can't keep, such as a chain or a pinned certificate, is listed with the reason and isn't added. To use the
rules of such a config, see [lists](#can-i-use-geosite-and-geoip-lists-or-the-rules-of-another-app).
A local sing-box config can include several WireGuard endpoints. Subscriptions skip WireGuard endpoints.

If you have an HTTPS subscription address, paste it on its own and tap **Preview**, or scan its QR code.
Check the site and tap **Get list**. The site sees your IP address, and unbraid doesn't follow redirects. Servers you
already have are marked **Already saved**. A list can hold up to 200 links. Leave **Keep and refresh this subscription**
on to save the address on this phone: under **Settings > Providers & servers > Subscriptions** you can then get the list
again and check what changes before it is applied. **Refresh every day** does it by itself, through a route you choose
and only while that route runs. Your names, routes and spares stay as they are. A server the list no longer has is
marked and stays while a route uses it.

Saving from Settings leaves your routes alone. To use a saved server, pick it under **Change location > Own servers**.
On first launch, **Sign in > Server link or QR code** sets up your default route. For a list, it uses the first ticked
server.

You can use these servers for apps and websites, including UDP if the server allows it. VLESS, Trojan, VMess, Hysteria2, TUIC
and AnyTLS servers can't be part of a *Via* chain. A Shadowsocks server can be the first one in a chain if it has no
plugin and supports UDP. If a Shadowsocks server without a plugin has UDP turned off, names can't be looked up through
it, so sites don't load. Links to the phone itself or to a tailnet address are refused.

VLESS, Trojan and VMess support TLS over TCP, WebSocket, gRPC, HTTP/2 and HTTPUpgrade,
and REALITY over TCP or gRPC.
Vision needs VLESS over TCP.
WebSocket paths can include early data, for example `/chat?ed=2048`. REALITY links with an extra signature check
(`pqv`) need a client that supports it. For ECH, use an inline configuration with standard TLS or a Chrome or Firefox fingerprint.
Set VLESS encryption to `none`. For VMess use an Xray
URI or a Base64 JSON link with alter ID 0. Choose Auto, AES-128-GCM or ChaCha20-Poly1305. Certificate checks stay on.
For XHTTP, SplitHTTP, mKCP or Xray's QUIC transport, run a separate proxy app and add it under **Proxy server**.

Hysteria2 uses QUIC and supports Salamander, Gecko and port hopping. AnyTLS uses TCP. Both default to port 443
and check the server certificate. Use `sni` if the name on the certificate differs from the server address.

While an app or a DNS filter over HTTPS or TLS keeps an idle connection open, Hysteria2 sends a small packet
every 10 seconds, which uses more battery on mobile data.

Keep your link private. A backup saved without keys keeps only the name and protocol, and for Shadowsocks also the
address and cipher. To restore the link, open the server under **Settings > Providers & servers** and tap
**Add its config again**. A route without its main server's config stays blocked even if you restore the spare.

### Can I send files to my other devices with Taildrop?

Yes. In **Settings > Tailscale**, turn on **Reach your tailnet**, then **Send and receive files**. Taildrop is off
by default and works between untagged devices signed in to the same Tailscale account. Share a file from another
app and choose **Send over Tailscale**, or tap **Send file** in **Devices**. Files you receive go to **Downloads**.

### Can I use Tailscale and a VPN at the same time?

Yes. Tailscale is built in, so you don't need the Tailscale app, which Android would stop anyway, since it runs one
VPN app at a time. Apps routed through unbraid can reach your tailnet devices and their MagicDNS names while their
internet traffic uses a VPN exit, and a Tailscale exit node can be a route's exit. Tailscale routes in the same
profile share one exit node.

The tailnet's own DNS rules apply too. *Use your tailnet's rules*, on by default, runs the rules your tailnet's admin
set for particular domains the same safe way as your own rules, and your own rule wins for the same names. *Local
names* lists them under *From your tailnet*, with what each one does now and a line counting how many are used. A
public server outside your tailnet needs your default route's tunnel, for the lookup and the connection. A rule with
no server it can use refuses its names, while Tailscale's own ts.net names work as before. When Tailscale asks you to
sign in again, those names are refused.

*Devices*, in Settings under *Tailscale*, lists this phone and every device in your tailnet, grouped by its owner,
with search. A dot before each name is green while that device is online and a grey ring while it is not. A device's
sheet shows its IPv4 and IPv6 addresses and its MagicDNS name, each with a copy button. While connected, you can
*Ping* other devices with an IPv4 address: up to five replies or ten seconds, each with its time and whether it went direct,
through a peer relay or through a relay region. An expired device needs to sign in again before the app offers it as
an exit node.

Other tailnet devices can't open connections to apps on your phone unless you turn that on (see the next question).
Turning on Taildrop lets unbraid receive files from your own devices. Tailscale SSH stays off.

### Can I use NetBird?

Yes, alone, with a VPN or next to Tailscale. In **Settings > NetBird**, sign in with your browser or with a setup key.
If you run your own NetBird server, choose it first; browser sign-in works there if your server offers it over HTTPS.
Apps routed through unbraid then reach your NetBird peers by address and by name, and the private networks behind your
routing peers. Networks shared by domain name only, or with public addresses, aren't reached yet. A NetBird exit node
can be a route's exit. All NetBird routes in a profile share one exit node.

NetBird answers every name under its own domains, such as netbird.cloud. If a server of your own uses another domain,
NetBird answers names there only after you allow it in **Settings > NetBird > Advanced settings**. A MagicDNS name
reaches your tailnet even when its address is in NetBird's peer range. By address alone, your home WireGuard tunnel
comes first, then NetBird's own peer range (a /16 or smaller network within 100.64.0.0/10), then your tailnet and
its subnets, then networks behind NetBird routing peers.

Your NetBird network's own DNS rules apply the same safe way as a tailnet's, and *Local names* lists them. *Devices*
lists your peers, with their addresses and a *Ping* button. Other devices can't open connections to your phone through
NetBird, and it has no file transfer.

NetBird in unbraid is new and experimental. Your own server needs a certificate from a public authority, such as Let's
Encrypt: one you signed yourself isn't accepted, even after you install it in Android.

### Can my other devices connect to apps on my phone?

Yes, if you turn it on. In **Settings > Tailscale**, turn on **Reach your tailnet**, then **Let devices reach this
phone**. It is experimental and off by default. On the other device, enter the address shown there and the port the
app on your phone shows, for example 100.64.0.12:8080. This works while unbraid is connected and signed in to
Tailscale. In this version, devices connect to the phone's IPv4 address, not its IPv6 address.

Almost every app on the phone that accepts connections can then be reached; you can't pick single apps. That includes
Android's wireless debugging while it is on. Your tailnet's access rules decide which devices may connect. If nobody
has changed them, that is usually all of them. People outside your tailnet stay out, even if you shared the phone with
them.

Apps on Block, apps you set to Direct, apps kept offline because their route can't be used, your SOCKS5 proxy app and
unbraid itself can't be reached. There is one exception: if one of these apps uses the same port as an app that can be
reached, or has just taken over its port, devices your tailnet allows may reach it on that port too. Apps that only
follow a Direct default route can be reached.

Turning the switch off closes all incoming connections, usually at once. Any change to your setup in unbraid also ends
the open ones, even a small one such as adding a favourite, and a speed test can too. Anything still running, such as a
file copy to the phone, stops and may have to be started again. Devices can connect again once unbraid is ready; in our
tests that usually took less than 4 seconds, but it can take longer. The exception is an app that accepts connections
only on the phone's tailnet address: you may have to restart that app first. The choice is saved only on this phone.
Signing out of Tailscale or turning off *Reach your tailnet* turns it off.

While the switch is on, every app on the phone can see the phone's tailnet address, even apps on Block or Direct. It
stays the same on every network and over time, so an app could recognise the phone by it.

### Can I reach my home network while I use a VPN?

Yes. With Tailscale, NetBird, or with your router's WireGuard config added as a home tunnel, apps can reach devices at home
and still use their VPN exit for everything else. When you're on your home Wi-Fi itself, *Pause on trusted Wi-Fi*
reaches home devices directly instead of through the home WireGuard tunnel, while the rest of the VPN stays on.

In **Settings > Tailscale > Home subnets**, enter the private ranges your subnet router advertises, such as
`192.168.1.0/24`. You can save them while **Reach your tailnet** is off. Turn it on to use them.

### Does it have a kill switch?

A kill switch keeps apps offline when the VPN isn't running. unbraid works with Android's own "Always-on VPN" and "Block
connections without VPN" settings, which you can open from the app's settings. With blocking on, apps cannot go online
without unbraid, Direct apps included. Android leaves one gap: while no VPN is up, for example just after the phone starts,
apps can still look up names. If unbraid crashes or Android closes it, the VPN starts again by itself. That usually takes
a few seconds, longer if it keeps happening. Apps you set to Direct still use your normal connection while unbraid is
connected, and unbraid's own requests can still go online (see Privacy). For most changes to your setup, unbraid tries
to keep Android's VPN in place while it applies them. A few set it up again, for example when you change which apps are
on Direct. Unless blocking is on, apps can use your normal connection while that happens, including apps on Block. A
connection an app opens then can stay outside the VPN until it ends. Apps in a work profile are outside this VPN.

If the VPN starts and can't open your saved settings, it keeps apps offline until you retry or start fresh. An app
whose chosen route no longer exists is blocked rather than sent out over your normal connection.

### Can I use a proxy app like v2RayTun?

Yes, if it offers a SOCKS5 proxy on the phone. Start its proxy mode and leave its VPN mode off. In unbraid open
Settings, Providers & servers, Add connection, Proxy server, and choose the app. Tap **Paste SOCKS5 link** to fill
in the port and login from a link for this phone (`socks5://127.0.0.1:1080`, for example), or enter them by hand.
Check the details and tap **Continue**. This only checks if the port answers. Your login is used when you connect.
You can pick the proxy for single apps or make it the default route.

Before unbraid sends traffic or a password through the proxy, it checks that the port belongs to the app you chose.
UDP is off. Some calls and video may fail until you turn it on in the proxy server's settings. The proxy app itself stays on Direct, and
unbraid refuses changes that would break that. If the proxy app stops while unbraid runs, the apps whose route is the
proxy are offline rather than going around it (website, home network and local network rules still come first).

Android's "Block connections without VPN" can't be used together with a proxy server, so turn on Always-on VPN only.
A proxy server can't be used for website routes.

### Does it get around my provider's device limit?

No. Providers with a connection limit count each route in use against it. Mullvad counts unbraid as one device.

## How it works

Android allows one VPN app at a time, so unbraid runs a single `VpnService` with one TUN interface and the
[sing-box](https://github.com/SagerNet/sing-box) engine behind it.

```
apps -> TUN -> sing-box -> rules: block, DNS, home, LAN, website routes, the app's route, default
                           |- one WireGuard, AmneziaWG or OpenVPN exit per location
                           |- a VLESS, Trojan, VMess, Shadowsocks, Hysteria2, TUIC or AnyTLS server
                           |- a SOCKS5 proxy app on the phone
                           |- Tailscale node, NetBird client (home)
                           '- direct
```

Each TCP and UDP connection is routed by the app that owns it, which Android reports through
`ConnectivityManager.getConnectionOwnerUid`. If Android cannot identify the owner of a TCP or UDP connection and an
app in the tunnel has its own route, unbraid refuses the connection before it can use the default route. Website and
network rules still run first. When an app hands a connection to another app or system service, such as for a
download, a browser tab or a push message, that connection follows the other app or service's route.

Ping has no owning app, so it follows the default route. When Direct is the default and other apps use VPN routes,
or a proxy server is the default, internet ping gets an unreachable reply at once. *Ping over your normal connection* (Settings, VPN behaviour, off by default) lets ping out on the normal
connection when Direct is the default, and a name an app pings is looked up outside the VPN too. Ping stays refused
while an app is on Block.

DNS is answered with fake addresses and looked up again on the exit the app really uses, so a site sees the country
you picked for that app, or for that website when it has a route of its own.

Apps you set to Direct are left out of the VPN by Android itself, unless you turn on "Block connections without VPN"
or set the DNS filter to cover Direct traffic. Then they go through unbraid and are sent straight out from inside the
app. A proxy app you use as a route also stays inside the VPN. Android does this by user id, which a few apps share (such as Google Play services and Google Services
Framework). An app set to Direct that shares one with an app that uses a VPN route or Block goes as that app does,
filtered or not, and its Apps menu says so. While connected, unbraid applies your setup again when an app with a saved
choice is installed, or when an install or removal changes which apps share a user id. Apps that only follow a Direct
default route always go through unbraid.

Only the default route, the routes your apps and websites use, and the routes those go *Via* with two tunnels are
connected. A spare server is connected only when a route switches to it.

A restored app assignment waits up to 30 days for the matching signed app to be installed. An app installed later
follows the default until you choose a route for it in Rules. With a Direct default, its traffic still passes through
unbraid. An expired Direct assignment cannot put it outside the VPN.

A website rule matches the name unbraid itself answered with a fake address, never a name read from the connection,
so an app can't claim another site's route. When a local network or home rule takes a connection, unbraid dials only
the addresses that rule covers, even if the name's answer also holds public addresses. Blocked apps are refused before any other rule, DNS included.

When a change can't be made ready or the engine can't start it, the setup that ran before stays or comes back as it
was, on the newest block, and the app shows why the change was not applied: until a later change applies, the
earlier setup stays in force, also for the apps, websites and settings the change was about. If the setup from
before can't start either, apps inside the VPN stay offline instead of going online without it: unbraid says so and
keeps trying, more slowly over time and at once after an edit, a restore, a sign-in, a new app or a network change.
Apps that Android leaves outside the VPN keep working. The same holds when a move's start fails and the setup from
before then can't start on the new block either. If Android refuses even the tunnel that keeps apps offline, unbraid
says some apps may be online and tries again soon.

For NordVPN, unbraid picks a server from the provider's low-load recommendations when it connects, unless you
pinned one. Lists for these providers come from each provider's public API where there is one, and otherwise from
[gluetun-servers](https://github.com/qdm12/gluetun-servers).

## Build

You need JDK 21, Android SDK platforms 36 and 37, NDK 28.2.13676358 and Go 1.26 (Go fetches the exact toolchain itself
through `GOTOOLCHAIN`). `tools/build-libbox.sh --check` stops unless your engine is byte for byte the committed one.

```bash
tools/build-libbox.sh                 # builds app/libs/libbox.aar from sing-box v1.14.11 with the patches in tools/
./gradlew :app:assembleFossRelease    # the APK published here, without Google Play Billing
./gradlew :app:bundlePlayRelease      # a variant with a tip jar through Google Play Billing; not published
./gradlew :app:testFossDebugUnitTest
```

The build script keeps its work files in `~/.cache/unbraid-libbox`. Set `WORK` to use another folder. The patches in
`tools/` change the engine for unbraid. Among other things they keep the running configuration, which holds private
keys, off the disk, seal the Tailscale node state with an Android Keystore key, add NetBird's client, control Taildrop
and incoming tailnet connections, add IVPN's Kyber key exchange and the junk packets, and look after the stand-in
addresses that website rules use. Most patches start with a note on what they change and why.

A release build is signed only if `.secrets/signing.properties` exists, so a plain checkout builds an unsigned APK.

## Privacy

unbraid has no advertising or analytics of its own, and you don't need an unbraid account.

Your provider logins are encrypted with an Android Keystore key and are only sent to the service they belong to.
The app's own requests use your phone's normal connection, not the VPN, so those services see your own IP address.
These are provider sign-ins and key changes, server lists, the update check, a server's history from AirVPN when you
tap to ask, and the direct connectivity check when every tunnel checked in a round fails. For that check unbraid
asks www.google.com over HTTPS. Only if that fails does it ask www.cloudflare.com too, so a network that blocks
Google can still be recognised as online. Each site asked sees your own IP address. The regular check of a route goes
through that route's own tunnel instead: Google's or Cloudflare's servers then see the exit's address.

The update check sends only the app's name and version. [When it runs and how to turn it off](#good-to-know).

A speed test runs only when you start one. It uses M-Lab's servers, and M-Lab sees the public IP address of the route
you test. M-Lab publishes its test results, including that address.

If you use Tailscale, unbraid connects to Tailscale's servers and relays, or to your own Headscale server. When a route
has no DNS server of its own, unbraid uses Quad9.

If you use NetBird, unbraid connects to its management server (NetBird's or your own), and to the signal, relay and
STUN servers that one names. As NetBird's own app does, it tells the management server this phone's name there, its
maker and model, its Android, kernel and NetBird versions. It doesn't report your traffic or usage timings, also when
the server asks for them. For a browser sign-in with a device code, unbraid
contacts the identity provider over your phone's normal connection to get the code and check for approval, even
before you open the sign-in page. Once you open it and until sign-in ends, for ten minutes at most, the sign-in host
and the NetBird server skip a NetBird exit in every app. If you let your browser connect directly, all its tabs use
your own IP address for that time, except for websites and names with a rule of their own. Block still applies.

unbraid reads the list of installed apps on the phone so you can assign routes, and that list never leaves the
phone. To read the name of the Wi-Fi you're on, for Wi-Fi profiles or *Pause on trusted Wi-Fi*, unbraid needs
Android's location permission, precise and allowed all the time so that it works while the app is closed. It uses it
only for that name. The Wi-Fi names you give it stay on the phone (Wi-Fi
profile rules also go into your backup files; trusted Wi-Fi names don't), and unbraid never logs them, shows them
in its notification or sends them anywhere. On Android 17 or later, connecting to a server on your local network
can bring up a request for Nearby devices, including when you connect from a widget or tile.
"Copy a report" in the app's settings only copies text to the clipboard: the phone model, Android version,
app version, providers and countries, NordVPN protocol, settings and counts. It includes how many apps await
verification, which Direct traffic uses the filter, Nearby devices permission on Android 17 or later, changes
waiting to take effect, missing tunnels, sign-ins needed, failed restarts and exit check results. It holds no
keys, accounts, addresses or app names.

App data is left out of Android's own backups. A backup file you save in Settings is locked with your passphrase
([how](SECURITY.md#backup-files)) and stays wherever you save it. Your own servers' keys and passwords go in only if
you choose, and provider sign-ins never do. The privacy policy, with every service the app talks to, is at
[unbraid.app/privacy](https://unbraid.app/privacy).

To report a security problem, use GitHub's private [Report a vulnerability](https://github.com/quiet-crafts/unbraid/security/advisories/new)
form, as [SECURITY.md](SECURITY.md) describes. Please don't open a public issue for it.

## Thanks

**Ivan ([@ivkiwi](https://github.com/ivkiwi))** has done a huge amount of work on unbraid for Android, and we thank
Ivan warmly for it:

- built unbraid's NetBird support and tested it with real devices and servers;
- found and fixed a long list of bugs, in routing, Tailscale, Taildrop, backups, widgets, statistics and more;
- made the screens work better with large text, small phones and screen readers;
- before that, for version 3.2.1, reviewed how the app routes traffic and keeps backups, found 18 problems and fixed
  14 of them.

Ivan's own commits are under Ivan's name in this repository's history.

**Jackson Goode ([@jacksongoode](https://github.com/jacksongoode))** built the light theme. Thank you.

Thanks too to everyone who reports a problem.

## Support the project

unbraid is free and has no paid features. If it is useful to you, see
[unbraid.app/donate](https://unbraid.app/donate/) for ways to support it. A donation doesn't unlock anything.

Bug reports are welcome in the [issue tracker](https://github.com/quiet-crafts/unbraid/issues). The project
doesn't take pull requests. [CONTRIBUTING.md](CONTRIBUTING.md) explains why and how else you can help.

## Licence

unbraid is free software under the GNU General Public License, version 3 or (at your option) any later version.
See [LICENSE](LICENSE). sing-box, which unbraid is built on, is under the GPL as well.

unbraid includes or downloads work by other people under their own licences. [THIRD-PARTY.md](THIRD-PARTY.md)
lists them, and the full texts ship inside the app (`app/src/main/assets/notices.txt`, generated by
`tools/notices.sh` from the Go modules that are actually linked).

unbraid is an independent project and isn't affiliated with or endorsed by the VPN providers named here,
Tailscale, NetBird or SagerNet. Product names belong to their owners.

## About this repository

unbraid is published by [Quiet Crafts](https://quietcrafts.nl/). Parts of the code and of the text in this repository were written with the
help of AI tools. The developer reviews and tests every change before it is released.
