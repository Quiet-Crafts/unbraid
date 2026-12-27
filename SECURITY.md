# Security

unbraid handles VPN credentials and decides where every connection goes, so security reports matter a lot here.

## Reporting a problem

Please don't put a security problem in a public issue, discussion or pull request. Report it privately on GitHub
instead: open the [Security tab](https://github.com/quiet-crafts/unbraid/security) and choose *Report a vulnerability*
([direct link](https://github.com/quiet-crafts/unbraid/security/advisories/new)). You need a free GitHub account.
The report goes privately to the maintainer, not to the public, and the fix is discussed there. If an advisory is
published after the fix, its description, affected versions and accepted credits become public; the discussion
stays private. Please don't send security
reports by email.
Problems with the website, unbraid.app, go to this form too.

Describe what you found, which version you tested (Settings, About & support) and, if you can, the steps to
reproduce it. The maintainer aims to reply within a few days.

Please give a reasonable amount of time for a fix before you publish details. Fixed issues are mentioned in the
release notes, and with your permission you're credited in the advisory.

## What counts

Anything that could expose a user's traffic, DNS lookups, credentials or keys. Some examples: an app reaching the
internet outside its chosen route, a leak while the VPN connects or reconnects, secrets written to disk or logs
unencrypted, a way for another app on the phone to read or change unbraid's settings, or a weakness in backup
files.

Problems in sing-box itself are best reported privately to the [sing-box project](https://github.com/SagerNet/sing-box/security). If
you're not sure where a problem belongs, report it here.

## Backup files

*Settings, Backup and restore* saves the setup to a file locked with a passphrase the user chooses. The file holds
routes, profiles, favourites, settings and own servers. Own servers' keys and passwords (including configs imported
from a VPN provider with the login inside them) and the home WireGuard peer go in only when the user turns on
*Include server keys and passwords*, which is off by default and can't be turned on when there is nothing for it to
include. With keys included, the passphrase must get the app's best rating. Without keys, a WireGuard server keeps its name,
endpoint and server public key. An OpenVPN server keeps its name. Shadowsocks keeps its name, address, port, method
and plugin name. A name containing a server link becomes "Shadowsocks". After restoring a new backup without keys,
WireGuard routes stay blocked until their config is imported again, even on the same phone. Earlier backups that
kept the full WireGuard settings can still reuse an exact local match. OpenVPN and Shadowsocks servers can reuse a
matching local config. A Shadowsocks server with the generic name can't. On re-import, unbraid asks the user to
check a changed WireGuard address or public key, a changed Shadowsocks address, or the hosts in the new OpenVPN file.
A proxy app is confirmed again. A file never sets the address or key of a provider's server: after a restore, each
provider looks its servers up again. The file never holds accounts signed in through unbraid's
provider sign-in screens (their logins, tokens and device keys), Tailscale state, NetBird sign-ins or statistics.

- **Key:** scrypt ([RFC 7914](https://www.rfc-editor.org/rfc/rfc7914)) with N = 2^16, r = 8 and p = 2 and a random
  16-byte salt turns the passphrase (Unicode NFC, UTF-8) into 64 bytes: an AES key and an HMAC key. The app's scrypt
  uses a 64 MiB working array, which makes guessing passphrases costly.
- **Encryption:** AES-256-GCM with a random 12-byte nonce. The file's header is authenticated as additional data, so
  any change to the settings in it is caught.
- **Wrong passphrase or damaged file:** a SHA-256 checksum at the end catches accidental damage or a cut file before
  any key is made. A 16-byte HMAC-SHA256 check value checks the key made from the passphrase, so a wrong passphrase
  gets its own message. A deliberately changed file can be reported as a wrong passphrase; AES-GCM still refuses it.
- **Limits:** files are at most 8 MiB. The scrypt settings a file may ask for are capped at a 128 MiB working array
  and twice the default work. Opening a file needs some memory beyond that, and fails with a message if the phone
  has too little. The header carries a format version; an older app refuses a newer file instead of misreading it.
- **Where the code comes from:** scrypt was written for unbraid (`data/Scrypt.kt`) and is checked against the RFC's
  test vectors. AES-GCM, HMAC-SHA256 and SHA-256 come from Android's own cryptography; no cryptography library is
  bundled for backups. See [THIRD-PARTY.md](THIRD-PARTY.md).

Without the passphrase, the setup inside is unreadable. The file's size and its header (format, scrypt settings, salt,
nonce and check value) stay visible, and the suggested file name holds the date it was saved. The
passphrase is its weak point: anyone with the file can try to guess it, so a short or common one gives little
protection. Every passphrase needs at least 8 characters. The app rates it as it is typed, spotting repeats, sequences, keyboard
walks and common passwords, and accepts only its best rating when keys are included. A lost
passphrase can't be recovered.

## Supported versions

Only the latest release gets security fixes.
