# Third-party software

unbraid is built on other people's work. This file lists what the app includes or downloads and under which
licence. The complete licence texts, including every Go module linked into the sing-box library, ship inside the
app in `app/src/main/assets/notices.txt`. `tools/notices.sh` regenerates that file after a libbox build.

## Included in the app

| Component | Used for | Licence |
|---|---|---|
| [sing-box](https://github.com/SagerNet/sing-box) 1.14.11, with the patches in `tools/` | The VPN engine (libbox) | GPL-3.0-or-later |
| [NetBird](https://github.com/netbirdio/netbird) 0.86.0, its client only, with the patches in `tools/` | The NetBird connection inside libbox | BSD-3-Clause |
| [wireguard-go](https://github.com/sagernet/wireguard-go) (SagerNet fork) | WireGuard inside libbox | MIT, Copyright WireGuard LLC |
| [amneziawg-go](https://github.com/amnezia-vpn/amneziawg-go/tree/v3.1.20261221) | AmneziaWG inside libbox | MIT, Copyright WireGuard LLC |
| [wireguard-go](https://github.com/netbirdio/wireguard-go) (NetBird fork), with the patches in `tools/` | WireGuard inside the NetBird client | MIT, Copyright WireGuard LLC |
| Go standard library and runtime | Part of libbox | BSD-3-Clause |
| [sagernet/gomobile](https://github.com/sagernet/gomobile) | Java bindings for libbox | BSD-3-Clause |
| [go-srp](https://github.com/ProtonMail/go-srp) | The sign-in proof for *Sign in to Proton*, inside libbox | MIT, Copyright Proton Technologies AG |
| Go modules linked into libbox | Protocols, crypto and networking in sing-box | Each module's own licence, listed with its full text in `notices.txt` |
| AndroidX, Jetpack Compose, Material 3, Material Symbols | User interface | Apache-2.0 |
| Kotlin standard library, kotlinx.coroutines, kotlinx.serialization | Language runtime | Apache-2.0 |
| [OkHttp](https://github.com/square/okhttp) 5.5.1 and [Okio](https://github.com/square/okio) | Mullvad's API connections | Apache-2.0; the Public Suffix List inside OkHttp is MPL-2.0 |
| [ZXing](https://github.com/zxing/zxing) core 3.5.3 | Reads QR codes from a photo or picture at sign-in | Apache-2.0 |
| ThreeTenBP | Date and time code inside the Kotlin standard library | BSD-3-Clause |
| [lzokay](https://github.com/jackoalan/lzokay) | The LZO code in go-lzo derives from it | MIT |
| [uTLS](https://github.com/metacubex/utls) | TLS fingerprints | BSD-3-Clause, with parts under LGPL-3.0 (with a static-linking exception) and MIT |
| [Big Shoulders Display](https://github.com/xotypeco/big_shoulders) | Font | SIL Open Font License 1.1 |
| [Onest](https://github.com/simpals/onest) | Font | SIL Open Font License 1.1 |
| [Martian Mono](https://github.com/evilmartians/mono) | Font | SIL Open Font License 1.1 |
| [gluetun](https://github.com/qdm12/gluetun) | ExpressVPN OpenVPN profile and provider notes | MIT |
| [PIA manual-connections](https://github.com/pia-foss/manual-connections) | Sign-in and region steps for Private Internet Access | MIT |
| PIA certificate authority (`pia_ca_rsa_4096.crt`) | Pinning TLS to PIA's WireGuard servers | MIT, from PIA manual-connections |
| [Public Suffix List](https://publicsuffix.org), the rules of its ICANN section (`app/src/main/resources/shared_suffixes.txt`, made by `tools/shared-suffixes.mjs`) | Refusing a website name that many websites share, such as co.uk or gov.au, and a NetBird server that claims such an ending | MPL-2.0 (the extract keeps the list's notice; the licence text is in the app's notices) |

## Google Play build only

| Component | Used for | Licence |
|---|---|---|
| Google Play Billing Library | The optional tip jar | Android Software Development Kit License |

The APK published on GitHub doesn't contain it.

## Provided by Android

These are part of Android itself. The app uses them but doesn't include them.

| Component | Used for | Licence |
|---|---|---|
| Android Keystore | Holds the key that encrypts saved logins, keys, Tailscale state and the NetBird device key on the phone | Part of Android |
| Android's platform cryptography, usually [Conscrypt](https://github.com/google/conscrypt), built on [BoringSSL](https://boringssl.googlesource.com/boringssl/) | AES-256-GCM, HMAC-SHA256 and SHA-256, including for backup files | Conscrypt: Apache-2.0. BoringSSL: its own licence, which depends on the version in your Android |

No cryptography library is bundled for backups. The scrypt function that turns a backup passphrase into keys
(`data/Scrypt.kt`) was written for unbraid from [RFC 7914](https://www.rfc-editor.org/rfc/rfc7914), and its unit
tests check it against the RFC's test vectors. [SECURITY.md](SECURITY.md#backup-files) describes the backup format.

## Downloaded while the app runs

| Source | Used for | Licence |
|---|---|---|
| [gluetun-servers](https://github.com/qdm12/gluetun-servers) | Server lists for providers without a public API | MIT |
| Each provider's own API | Server lists, sign-in and keys | The provider's terms |

## Build tools

Gradle, the Android Gradle Plugin and the Kotlin compiler are under the Apache License 2.0. The Gradle wrapper
checks the Gradle distribution it downloads against a pinned SHA-256 checksum. The unit tests use JUnit 4.13.2
(EPL-1.0) and Hamcrest Core 1.3 (BSD-3-Clause), which are not part of the app.

If you think something is missing or credited wrongly, please open an issue.
