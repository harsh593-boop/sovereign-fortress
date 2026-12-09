# Sovereign Fortress

A self-hosted VPN and private DNS on one small cloud server, built to keep working on networks that block or inspect VPN traffic. Secrets live only in RAM and in an encrypted vault, the VPN speaks seven protocols with automatic failover, by default among the post-quantum ones only (plus an optional backup route through a CDN for when the server's own address is blocked), and AdGuard Home answers DNS without logging it. The Windows client switches between Full, Traffic and DNS-only modes and can always put the PC back exactly as it was. Phones use the official sing-box app.

- **Server** (`server/`): Ubuntu 22.04/24.04/26.04 or Debian 12 (26.04 recommended: its OpenSSL and OpenSSH make the portal and SSH post-quantum), amd64 or arm64 (an Oracle Cloud Always Free VM is the reference).
- **Windows 11 client** (`client/windows/`): sing-box with a TUN adapter, controlled by `fortress.ps1`.
- **Phones** (`client/mobile/README.md`): sing-box, NekoBox or WireGuard, each device with its own logins.
- **Tools** (`tools/`) and **tests** (`tests/`): sync, version pins, Oracle firewall helper, offline suite, live checks, labs.

**Licence:** source-available under the PolyForm Strict License 1.0.0 ([LICENSE](LICENSE), [NOTICE](NOTICE)): noncommercial use only; commercial or corporate use, redistribution and modified versions need the copyright holder's written permission. Provided as is, without warranty or liability, at your own risk; use it only where and how it is lawful for you. Read the [legal notice](DISCLAIMER.md) before you use it. **AI-assisted:** large parts of the code and documentation were generated with an AI assistant (Anthropic's Claude), then reviewed, changed and tested by the maintainer; read and test it before you rely on it ([AI-assisted work](DISCLAIMER.md#ai-assisted-work)). Copyright (c) 2026 the owner of this repository; all rights reserved except those the licence grants. Changes: see [CHANGELOG.md](CHANGELOG.md).

## Contents
1. [How it works](#how-it-works): the big picture, a page visit step by step, DNS in each mode, leak protection, the kill switch, secrets and the vault, cryptography (post-quantum status), why these parts, what it protects against and what it does not, speed
2. [What you need](#what-you-need)
3. [Install the server](#install-the-server)
4. [Set up Windows](#set-up-windows)
5. [Phones and other devices](#phones-and-other-devices)
6. [After a server reboot](#after-a-server-reboot)
7. [Upgrade](#upgrade)
8. [Uninstall](#uninstall)
9. [Troubleshooting](#troubleshooting)
10. [Reference](#reference): modes, protocol choice, devices, Fortress DNS, backup route through a CDN, post-quantum route over TCP (AnyTLS), Reality target, DNS providers, Oracle ingress rules, keeping the address, IPv6, how it is built, verification, planned

For the complete design (every component, the rule order of the profiles, the threat model, the alternatives considered and why they were not chosen, failure handling and the verification strategy), read **[Architecture and design](docs/ARCHITECTURE.md)**.

## How it works

### The big picture
You rent one small cloud server and Fortress turns it into two things: a VPN server that your devices connect to, and a private DNS server that answers their "what is the address of this website?" questions while blocking ads, trackers and malware.

```mermaid
flowchart LR
    subgraph dev["Your device"]
        app["Browser and apps"] --> tun["sing-box<br/>(TUN adapter: catches all traffic)"]
    end
    tun -- "encrypted tunnel<br/>(one of seven protocols)" --> sni
    tun -. "backup route when the<br/>server's address is blocked" .-> cdn["Amazon CloudFront"] -.-> sni
    subgraph srv["Your cloud server"]
        sni["nginx on TCP 443<br/>(reads only the TLS name)"] --> sb["sing-box<br/>(VPN server)"]
        sb -- "DNS questions<br/>10.255.255.53" --> agh["AdGuard Home<br/>(block lists, cache, DNSSEC)"]
        vault[("encrypted vault<br/>+ secrets in RAM only")]
    end
    sb --> web["Websites<br/>(see the server's address)"]
    agh -- "encrypted DNS,<br/>one service per lookup" --> up["Cloudflare / AdGuard DNS /<br/>NextDNS (post-quantum)"]
```

Who sees what:

| Who | Sees | Does not see |
| --- | --- | --- |
| Your local network, ISP or campus | An encrypted connection to your server (or to Amazon on the backup route). With VLESS-Reality it looks like a visit to the borrowed website. | Which sites you visit, your DNS questions, the content |
| The websites you visit | The server's address | Your real address or location |
| The DNS services AdGuard asks | The website name and the *server's* address | Your device or its address (no client subnet is sent) |
| The cloud provider | That the server sends and receives traffic, as for any server | The keys (they exist only in RAM, unlocked by your passphrase) |

### A page visit, step by step
This is what happens in **Full** mode when you open `example.com`:

1. **The name.** The browser asks Windows for `example.com`'s address. The question goes into the `fortress0` adapter like all other traffic. sing-box sees it is DNS (on any port 53, to any address, even a hard-coded `8.8.8.8`) and answers it itself by asking the server.
2. **The DNS answer.** That question travels inside the tunnel, as DNS over TLS, to `10.255.255.53` on the server, where AdGuard Home checks it:
   - on a block list (ads, trackers, malware, scam domains)? It answers `0.0.0.0` and the page element never loads;
   - in its cache? It answers at once;
   - otherwise it asks **one** of its encrypted upstream DNS services, which checks the DNSSEC signature (a forged answer is refused with `SERVFAIL`), and answers.
3. **The connection.** The browser connects to the address. The packets enter `fortress0`, sing-box wraps them in the chosen protocol (VLESS-Reality, Hysteria 2 ...) and sends them to the server. sing-box on the server unwraps them and opens the real connection to `example.com`.
4. **The way back.** The site answers the server; the server sends the answer back through the tunnel; sing-box hands it to the browser.

Every new connection takes the same path. If the protocol in use stops working, the default choice (`quantum-safe`) moves to another post-quantum one that works, over UDP or TCP (it tests them every minute), and to WireGuard with its pre-shared key when none of them gets through; it never falls back to a classical protocol. `auto`, picked by hand, adds VLESS-Reality and the backup route for networks that block every post-quantum route. The kill switch (on by default) makes sure nothing goes out unprotected meanwhile.

### DNS in each mode
| Mode | Traffic | DNS questions answered by | Encrypted? | Changes this PC's DNS settings? |
| --- | --- | --- | --- | --- |
| **Full** | through the VPN | Fortress AdGuard, always (captured inside the tunnel) | Yes, all the way | Yes, while on; put back exactly on Off |
| **Traffic** | through the VPN | whatever this device already uses (router, your own DNS service, a DNS app) | as your own setup | No, never |
| **DNS-only** | your normal connection, no VPN | Fortress AdGuard, through Windows' own encrypted DNS (DoH) with this device's ID | Yes | Yes, while on; put back exactly on Off |
| **Off** | your normal connection | whatever this device already uses | as your own setup | Puts back the state from before the first mode |

**Traffic** mode is for people who already have a DNS setup they like: the VPN hides your traffic, and your DNS keeps working exactly as before, from your own connection. **Full** mode is the one that hides everything, DNS included. **DNS-only** gives ad blocking and private DNS without the VPN, for example on a network where speed matters more.

### Leak protection
A "leak" is anything that goes around the tunnel and shows your real address or what you look up. In Full mode:

- **Plain DNS** to any address is answered by Fortress AdGuard, so an app with a hard-coded resolver cannot ask elsewhere.
- **Other encrypted DNS** cannot get around it either: DNS over TLS/QUIC (port 853) is refused; for DNS over HTTPS, the well-known public services in `client/common/doh-providers.json` are refused three ways: their names are not even resolved (so a browser's own "secure DNS" cannot start), connections that show their name are refused, and their fixed addresses are refused on port 443. The browser then falls back to normal DNS, which AdGuard answers. Browsers' DoH policies are set as well, and put back on Off.
- **IPv6** goes through the tunnel and leaves from the server's own IPv6 address when the server has one; otherwise it is refused inside the tunnel, at once, so a site's IPv6 address can neither leak nor hang and the browser moves on to IPv4. See [IPv6](#ipv6).
- **WebRTC and other UDP** (video calls, QUIC/HTTP3, STUN) go through the tunnel like everything else, so a website's WebRTC check sees the server's address.
- **`strict_route`** adds Windows Firewall rules so programs cannot pick another network adapter on their own.
- **The kill switch** (below) covers the moments when the tunnel itself is down.

In Traffic mode, DNS deliberately leaves from your own connection (that is the point of the mode); every other kind of traffic is protected the same way.

### The kill switch
It is on by default (`fortress.ps1 killswitch off` disarms it, `killswitch on` arms it again); it is active only while Full or Traffic mode is on, from before the tunnel starts. It sets Windows Firewall's default for outgoing traffic to **block**, then allows only:
- the tunnel programs (`sing-box.exe`, `wstunnel.exe`) and the tunnel itself (its adapter `fortress0` and its own addresses, so the rule holds before the adapter exists);
- the local network (printers, file shares, the router) and DHCP, so the PC keeps its address.

So when the tunnel core crashes or restarts, other programs have no way out until it is back; nothing leaves "around" the VPN. In **Full** mode it also adds one **block** rule on the physical network cards for every address except the server's, the local network and special ranges. Windows Firewall lets block rules win over allow rules, so this also stops programs that Windows already allows by rules of their own (some Windows services and store apps come with such rules, and Windows' own DNS client has one; `Get-NetFirewallRule -Direction Outbound -Action Allow -Enabled True` lists them). On `auto`, `stealth` or `cdn-vmess` it keeps one more address open: the CDN address of the backup route. The device never looks the CDN name up: the server does, and sends the address with the profile, so no DNS service sees your device's address for it, only the server's. In **Traffic** mode the same block is up only while the tunnel starts and goes as soon as the tunnel adapter is up; it leaves DNS (ports 53 and 853 anywhere, and the DoH providers' addresses) open. After the start, such programs in Traffic are not stopped by the default block (the tunnel's routes still carry their traffic). The core runs as a Windows service that restarts 2 seconds after every crash (back within about 3 seconds, even after several crashes in a row). When the rules change, new ones are added before old ones are removed, so there is never a gap. **Off** puts the firewall back exactly as it was.

The firewall's default block stops new connections only; a TCP connection a program opened before Full or Traffic started would keep sending outside the tunnel. So `fortress.ps1` resets every IPv4 TCP connection that does not go through the tunnel (local network, the server's address and the tunnel programs are left alone), and the programs reconnect through the tunnel: as soon as the network-card block is up (in every Full and Traffic start; see above), and again once the tunnel works. The start-up log (`logs\autostart.log` under the data folder) records how many were reset. UDP flows (QUIC) opened before the start are stopped by the block itself. Limits: with only a start-time block (Traffic mode, the backup-route choices), a DNS program that sends to other addresses waits until the tunnel adapter is up; ICMP is not covered by Traffic's start-time block. IPv6 TCP connections cannot be reset this way; in Full mode the network-card block stops them.

### Secrets and the vault
Everything secret (VPN keys, passwords, device logins, TLS private keys, the AdGuard login) exists on the server **only in RAM**, in a small `tmpfs`. On disk there is only one encrypted file, the vault (AES-256-GCM, with a key made from your passphrase). Swap to disk and crash dumps are off, so RAM never spills onto the disk.

Why: a copy of the server's disk (a backup, a snapshot, a disk the provider re-uses, someone who gets the disk) contains nothing useful without your passphrase. The price is that after the server restarts, the VPN waits until you unlock the vault ([After a server reboot](#after-a-server-reboot)); `tpm` and `keyfile` unlock modes trade some of that protection for automatic starts.

### Cryptography
No connection uses RSA, either for key exchange or for Fortress's own certificates. Every certificate of the server is **ECDSA P-256** (Let's Encrypt), the data ciphers are **AES-GCM** or **ChaCha20-Poly1305**, and every TLS connection Fortress's clients make is **TLS 1.3** with forward secrecy (the portal accepts nothing older; Fortress DNS and wstunnel also accept TLS 1.2, see [below](#not-post-quantum-yet-and-why)). The one RSA certificate on the way is CloudFront's own (Amazon's), on the optional backup route.

A future quantum computer threatens the key exchange (X25519, ECDH) and signatures (ECDSA, RSA), not AES-256 or ChaCha20. The practical risk today is "record now, decrypt later", which only the **key exchange** of a connection can prevent. Modern TLS does that with the hybrid **X25519MLKEM768** (X25519 plus the NIST ML-KEM standard). Measured against the live server on Ubuntu 26.04 (the client offered X25519MLKEM768, and the handshake was checked; `tests/verify_live.py` repeats this for the portal, wstunnel, Fortress DNS and AnyTLS on every server check, and reads the Hysteria 2 and TUIC handshakes on the wire with `tests/quic_kex_probe.py`; QUIC's first packets can be decrypted by anyone, which is how a censor would read them too):

| Connection | Key exchange | Data encryption | Post-quantum |
| --- | --- | --- | --- |
| TUIC v5 (QUIC) | X25519MLKEM768 only (`pq_quic_only`, default on): a client that offers only X25519 is refused | AES-GCM / ChaCha20-Poly1305 | **yes** |
| Hysteria 2, Hysteria 2 Salamander (QUIC) | X25519MLKEM768, agreed with every sing-box client (measured) | AES-GCM / ChaCha20-Poly1305 | **yes**; sing-box's Hysteria 2 server cannot be made to refuse an old classical-only client (it ignores X25519MLKEM768 in `curve_preferences`, measured with 1.14), so such a client would get X25519 |
| AnyTLS (TCP 443) | X25519MLKEM768 only: the server refuses a client that offers anything else | AES-GCM / ChaCha20-Poly1305, TLS 1.3 only | **yes** |
| Backup route (phone/PC to CloudFront) | X25519MLKEM768 | AES-GCM, VMess inside | **yes** |
| Fortress DNS: DoT, DoH, DoH on 443 (AdGuard) | X25519MLKEM768 | AES-GCM | **yes** |
| wstunnel (TCP 8080) | X25519MLKEM768 | AES-GCM | **yes** (and WireGuard inside) |
| WireGuard (`wg`, `wg-tcp`, the WireGuard app) | X25519 + per-device **pre-shared key** | ChaCha20-Poly1305 | **yes**, through the pre-shared key |
| Shadowsocks-2022 | none (pre-shared 256-bit keys) | AES-256-GCM | no public-key step to break; but no forward secrecy, so `auto` never picks it (see below) |
| VLESS-Reality | X25519 only | AES-GCM | **no**: sing-box's Reality client offers only X25519, whatever fingerprint is set (Reality's authentication is built on it) |
| Portal (TCP 8443) | X25519MLKEM768 only (`portal_pq_only`, default on): a client that offers only X25519 is refused | AES-GCM, TLS 1.3 only, no session tickets | **yes** on Ubuntu 26.04 (OpenSSL 3.5); X25519 only on Ubuntu 24.04 (OpenSSL 3.0 has no ML-KEM, so the setting is skipped) |
| SSH to the server (`fortress_sync.py`) | mlkem768x25519-sha256 | AES | **yes** with OpenSSH 9.9 or newer on the server (Ubuntu 26.04); Ubuntu 24.04's OpenSSH 9.6 only has sntrup761, which no Python library implements, so curve25519 there. `ssh_pq_only = true` (off by default) makes the server accept nothing else (below) |
| Vault on disk | none (passphrase, Argon2id: 64 MiB, 3 passes, 4 lanes) | AES-256-GCM | yes |

What that means:
- `auto` already tries the post-quantum protocols first (Hysteria 2, TUIC, Salamander over UDP and AnyTLS over TCP, whichever is fastest on the network) and falls back to VLESS-Reality or the backup route, which are not post-quantum inside, only when none of them gets through; the Windows window then says so. sing-box keeps such a fallback until it fails itself, even once the post-quantum routes work again; on Windows the per-user watchdog moves `auto` back to them within about a minute after they answer twice (and to the fallback after two failures), without restarting anything. Phones pick again at every reconnect. The default is **`quantum-safe`**: the same post-quantum protocols, then WireGuard with its pre-shared key, and never anything else; `auto` is for networks that block all of them. `stealth` (VLESS-Reality) is not post-quantum. `auto` never uses Shadowsocks-2022 (no forward secrecy). The Windows window shows the protection of the protocol in use ("Protection": post-quantum, forward secrecy, or neither). Most traffic inside the tunnel is HTTPS, which modern browsers already protect with X25519MLKEM768 end to end; the VPN layer protects which sites you visit.
- Shadowsocks-2022, the VMess layer of the backup route and the WireGuard pre-shared key are only as safe as the way their keys reached the device: through the portal or SSH, both classic on Ubuntu 24.04 and post-quantum on Ubuntu 26.04. Someone who recorded that download and could later break it could read recorded Shadowsocks traffic (or WireGuard traffic, with its pre-shared key). Rotating keys (`fortressctl rotate`) after the server moves to Ubuntu 26.04 closes this.
- Signatures (certificates, Reality's key, SSH host keys) matter only at the moment of connecting; a future quantum computer cannot use them against traffic recorded today. Public CAs do not issue post-quantum certificates yet (Let's Encrypt plans them for 2027).
- **Post-quantum required** where only Fortress's own apps connect: AnyTLS and TUIC refuse a client without X25519MLKEM768 (`pq_quic_only`, default on, for the QUIC protocols). `ssh_pq_only = true` (`FORTRESS_SSH_PQ_ONLY=true` on a deploy; off by default) makes SSH accept only `mlkem768x25519-sha256` and `sntrup761x25519`. SSH carries the vault passphrase, so this protects it against "record now, decrypt later". Fortress's tools do it; Windows' built-in `ssh` (9.5) and older SSH apps then cannot log in. Deploy skips it on an OpenSSH without ML-KEM, tests the setting with `sshd -t` before reloading, and a reload never ends an open session. Check a new login before closing the one you have.
- **The portal accepts only X25519MLKEM768** (`portal_pq_only`, default on), because it hands out every key. sing-box apps, current browsers and Python 3.14.6 or newer (OpenSSL 3.5) can do it; Python 3.12 on Windows (OpenSSL 3.0) cannot, so run `tests/verify_live.py` and `fortress_sync.py stage --portal-url` with a newer Python (syncing over SSH is unaffected). An app or browser without ML-KEM gets no connection: `FORTRESS_PORTAL_PQ_ONLY=false` on a deploy turns it off. Deploy applies it only where the server's OpenSSL has ML-KEM, checks a real handshake afterwards and undoes it if that fails. Fortress DNS and wstunnel have no setting for it.
- **Scheduled key rotation** (`key_rotation_days`, off by default; `FORTRESS_KEY_ROTATION_DAYS=90` on a deploy): every N days (30-365) a daily server timer gives each device new UUIDs (VLESS, TUIC, the backup route's VMess) and a new WireGuard key pair, pre-shared key and address. The previous ones keep working 14 more days. Meanwhile the Windows client's daily `refresh` task fetches its new parameters from the portal (with post-quantum TLS, through `sing-box tools fetch`) and restarts the running mode with them, putting the previous ones back if they do not connect; on a phone, turn on the sing-box app's profile auto-update. A device offline for the whole grace period needs a normal re-sync. The timer works only while the vault is unlocked, and re-seals it with the in-RAM key.
- **Secrets at rest and in use:** the vault's key comes from the passphrase through Argon2id (memory-hard, RFC 9106's second recommended setting) wherever the server's `python3-cryptography` is version 44 or newer (Ubuntu 26.04); an older one gets PBKDF2-SHA256 with 600,000 rounds. A vault from before still opens and moves to Argon2id at the next deploy. Portal and DoH tokens are 256-bit (new devices at once; existing ones with `sudo fortressctl rotate tokens`, which needs a re-import). Every program a deploy downloads is checked against a pinned SHA-256 and SHA-512 (AdGuard Home's own daily updater then installs newer stable releases of the same major version only when GitHub and AdGuard's site agree on the SHA-256, and rolls back if DNS stops working); `tools/bump_versions.py` also verifies GitHub's signed build provenance (sing-box, lego) or signed release (wstunnel) before pinning a version.

#### Not post-quantum yet, and why
| Part | Why it cannot be upgraded today | What would fix it |
| --- | --- | --- |
| VLESS-Reality | Reality hides inside a real website's handshake and proves the client with an X25519 key placed in that handshake. sing-box's Reality client and server only do X25519. | A sing-box release with ML-KEM Reality (another implementation, Xray, has one; Fortress keeps sing-box on every device). Until then use Hysteria 2, TUIC or WireGuard for long-term secrets. |
| Portal and SSH on Ubuntu 24.04 or older | The portal uses the system OpenSSL (3.0 on Ubuntu 24.04; ML-KEM arrived in 3.5), and Ubuntu 24.04's OpenSSH 9.6 offers only `sntrup761x25519`, which no Python library implements. The portal hands out keys (Shadowsocks, VMess, the WireGuard pre-shared key), so it is the weakest link for "record now, decrypt later". | Ubuntu 26.04 (OpenSSL 3.5, OpenSSH 10): the same code then uses X25519MLKEM768 and `mlkem768x25519-sha256` (`tools/ssh_pq_kex.py`), measured live. |
| Certificates (Let's Encrypt, CloudFront) | No public CA issues post-quantum certificates; browsers do not accept them yet. CloudFront's certificate and its connection to the server are chosen by Amazon. | Let's Encrypt plans post-quantum certificates for 2027; signatures cannot be broken after the fact, so this is not a "record now" risk. The VMess layer inside the backup route keeps CloudFront's own connection to the server from mattering for content. |
| SSH host keys | The server proves itself with an Ed25519 key. OpenSSH 10.6 has a post-quantum one (`ssh-mldsa44-ed25519`, off by default), but Ubuntu 26.04 ships OpenSSH 10.2 and OpenSSH for Windows is at 10.4, whose earlier experimental version is not compatible. The SSH key exchange is already post-quantum. | An OpenSSH 10.6 or newer on both ends, from the distribution (a self-built SSH would miss Ubuntu's security updates). Like certificates, not a "record now" risk. |
| Shadowsocks-2022, VMess (backup route) | These protocols have no key exchange at all: both ends hold the same secret key, so there is nothing to upgrade, and no forward secrecy by design. AES-256 itself is safe against quantum computers. | Rotating keys (`fortressctl rotate`); the routes that carry them (CloudFront) are already post-quantum outside. |
| TLS 1.2 on Fortress DNS and wstunnel | AdGuard Home and wstunnel have no option to refuse TLS 1.2, and older devices (Android 9's Private DNS, some routers and TVs) only speak TLS 1.2. TLS 1.2 is limited to forward-secret ECDHE with AES-GCM or ChaCha20: RSA key exchange is refused everywhere, and Fortress DNS refuses the old CBC suites that Go would otherwise allow (`override_tls_ciphers`); CBC with SHA-1 is the design behind past padding attacks (Lucky 13, POODLE), so it is cut even though Go's version is not known to be broken. | Not needed: every current device picks TLS 1.3 with X25519MLKEM768, and TLS 1.3's downgrade protection stops an attacker from forcing it down to 1.2. Post-quantum key exchange exists only in TLS 1.3, so a 1.2 device could not use it anyway. |

### Why these parts
| Part | Why it was chosen |
| --- | --- |
| **sing-box** (client and server) | One small program that speaks every protocol used here, runs the same configuration on Windows, Android and iOS, and has a TUN mode that captures all of a device's traffic, DNS included. |
| **VLESS + Reality** | Needs no certificate of its own: it borrows the TLS handshake of a real, popular website, so to a network it looks like a visit to that site. A prober who connects without the key gets the real site. The hardest protocol to recognise, so it is the first choice. |
| **Hysteria 2 and TUIC** | Built on QUIC (UDP) with BBR congestion control: much faster than TCP protocols on lossy, far-away or mobile connections. |
| **AnyTLS** | A plain TLS 1.3 connection on TCP 443 with the server's own certificate, so it can insist on post-quantum key exchange (Reality cannot). The post-quantum route for networks that block UDP. |
| **Shadowsocks-2022** | Very light and simple, a good spare on networks that only block known VPN apps. |
| **WireGuard** | Simple, fast and light on the battery. A protocol choice inside Fortress (run by sing-box itself), and the standard WireGuard app on any device; over TCP through wstunnel where UDP is blocked. |
| **AdGuard Home** | Ad, tracker and malware blocking for every device, DNSSEC checks, encrypted upstreams, and per-device IDs, so only your devices get answers. |
| **nginx (stream SNI router)** | Lets VLESS-Reality, AnyTLS, DNS over HTTPS and the backup route share TCP 443. It reads only the TLS server name and holds no certificate. |
| **Let's Encrypt through lego, DuckDNS** | Free trusted certificates, proven through DNS records (DNS-01), so no web server or port 80 is needed; DuckDNS gives a free name. |
| **Amazon CloudFront** (optional) | A CDN whose free plan and terms allow this use; the censor sees a connection to Amazon, so blocking the server's address does not cut you off. (Cloudflare's terms forbid VPN use.) |
| **Oracle Cloud Always Free** (reference) | A server that costs nothing. Any VPS with a supported OS works. |
| **PowerShell, scheduled tasks, a Windows service** | The PC needs one administrator install; after that every mode switch runs as a fixed `SYSTEM` task, so there is never a UAC prompt, and the service restarts the tunnel by itself. |
| **Python for the tools** | Keeps working where local security tools block `powershell.exe` or `curl.exe` from the network, and runs the same on Windows and Linux. |

### What it protects against, and what it does not
It is built to protect against:
- a local network, ISP or campus that watches, logs or filters what you visit, or blocks known VPNs;
- DNS snooping, DNS-based blocking and forged DNS answers;
- ads, trackers, malware and scam domains, on every device;
- leaks around the tunnel (DNS, IPv6, WebRTC, a crashed tunnel);
- someone who gets a copy of the server's disk.

It does **not** make you anonymous:
- The server is yours alone, so websites see the same address every time you visit, and anyone who learns that address is yours can link your visits. A big commercial VPN hides you in a crowd; Tor hides you better still. Fortress gives you privacy from the network you are on, not anonymity.
- Accounts, cookies and browser fingerprints still identify you to the sites you log in to.
- The cloud provider could, like any provider, be ordered to watch the server's traffic as it leaves to the internet; sites without HTTPS can be read there.
- It cannot protect a device that is itself compromised.

Use it only where, and in ways that, are lawful for you ([legal notice](DISCLAIMER.md)).

### Speed
The tunnel adds little: in testing on a 25 Mbps line, Full mode kept about 90 % of the plain connection's speed. The limit is usually the server's own network share (an Always Free micro VM has roughly 50 Mbps), not the encryption. Reality contacts its borrowed website for every new connection, so pick a target that is only a few milliseconds from the server ([Choosing a Reality target](#choosing-a-reality-target)). `auto` always uses the fastest protocol that works on the current network.

## What you need
- A VPS with a public IPv4 address, 1 GB RAM or more, and a supported OS (above). `deploy.sh` stops on anything else (`FORTRESS_ALLOW_UNSUPPORTED_OS=1` tries anyway).
- A DNS name for it: a free [DuckDNS](https://www.duckdns.org) name and its token (the default), or your own domain at any [DNS provider lego supports](https://go-acme.github.io/lego/dns/) ([below](#another-dns-provider-instead-of-duckdns)).
- A Reality target: a real TLS 1.3 + HTTP/2 website near your VPS ([below](#choosing-a-reality-target)).
- The cloud firewall opened for the VPN ports ([Oracle ingress rules](#oracle-cloud-ingress-rules)).
- For Windows: Python 3.11 or newer, and an administrator account for the one-time install.
- Optional: an AWS account for the [backup route](#backup-route-through-a-cdn) through Amazon CloudFront (free plan).

## Install the server
On the VPS, as a user with sudo:

```
git clone <this repository> sovereign-fortress
cd sovereign-fortress/server
sudo ./deploy.sh <name>.duckdns.org - <public IPv4> <reality target>
```

- `-` makes deploy ask for the DuckDNS token instead of taking it on the command line.
- deploy asks for a **vault passphrase** (twice on the first run). Keep it safe: it is the only way to start the VPN after a reboot.
- On the first run it prints the **AdGuard admin login** once. Note it.
- Optional settings are environment variables listed at the top of `deploy.sh` and explained in `fortress.example.toml`, for example `FORTRESS_DNS_DOMAIN=dns.<name>.duckdns.org` for [Fortress DNS](#fortress-dns-without-the-vpn).

What deploy does, in order: checks the passphrase and settings against an existing deployment, checks the Reality target from the VPS, installs pinned binaries verified by SHA-256 and SHA-512 (`server/binaries.lock`), creates the RAM disk and service accounts, gets Let's Encrypt certificates (DNS-01), renders every config into RAM, seals the vault, applies the firewall and starts the services. Running it again keeps every key, so existing clients keep working.

Then open the cloud firewall ([Oracle ingress rules](#oracle-cloud-ingress-rules)), and reserve the public IP ([why](#keep-the-servers-address)).

Each device's portal page is listed by `sudo fortressctl device list`.

## Set up Windows
One-time, in a normal PowerShell in the repository folder:

1. `pip install -r requirements.txt`
2. Copy `fortress.example.toml` to `%LOCALAPPDATA%\SovereignFortress\fortress.toml` and fill in `[client.ssh]`. Pin the server's SSH key: run `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server console and put the `SHA256:...` value in `host_key_fingerprint`.
3. Load your SSH key into the Windows "OpenSSH Authentication Agent" (`ssh-add <key>`) or set `key_file`.
4. Store the vault passphrase in Windows Credential Manager: `python tools\fortress_sync.py vault-pass set`.
5. `python tools\fortress_sync.py sync` fetches this PC's parameters (`[client] device`, default `pc`) and stages verified sing-box, wstunnel and WinSW binaries and the client files. You type the 2FA code at each SSH login.
6. In an **administrator** PowerShell: `powershell -ExecutionPolicy Bypass -File client\windows\fortress.ps1 install`. This is the only UAC prompt: it installs to `C:\Program Files\SovereignFortress` and registers scheduled tasks so mode switches need no admin rights.

Day to day (no admin needed): `fortress.ps1 full`, `traffic`, `dns-only`, `off` and `status` ([modes](#modes)). The kill switch blocks all traffic outside the tunnel while Full or Traffic is on; it is on by default (`fortress.ps1 killswitch off` disarms it). `fortress.ps1 protocol auto` (or `stealth`, `quantum-safe`, the default, or one protocol) picks the protocol ([protocol choice](#protocol-choice)).

**The Fortress window**: Start menu → **Sovereign Fortress** (install adds it when Python's `pythonw.exe` is present). It shows the mode, kill switch, protocol choice, the protocol in use right now and whether the backup route is on. It has buttons for the four modes, a protocol picker that says what the selected protocol is for ([which protocol?](#which-protocol)) and **Test connection**, which shows the address the internet sees and how fast each protocol answers. It runs the same `fortress.ps1` commands, so it never asks for admin rights.

## Phones and other devices
Every device has its own logins. `pc` and `phone` exist from the start; `sudo fortressctl device add tablet` adds one. Open the device's portal page (from `fortressctl device list`) on that device and import a profile. Details for Android and iOS: [client/mobile/README.md](client/mobile/README.md).

## After a server reboot
The secrets live in RAM, so after a reboot the VPN stays off until the vault is unlocked (`unlock_mode = "manual"`, the default):
- from Windows: `python tools\fortress_sync.py unlock-vps`
- or on the server: `sudo fortressctl unlock` (asks for the passphrase)

While the server is locked, a PC in Full mode with the kill switch on has no internet at all, and in Full or DNS-only mode its DNS goes through the server, so the server's own name does not resolve. `unlock-vps` handles this: if it cannot reach the server while the VPN is on, it turns the VPN off, unlocks, and turns the same mode back on (also after a failed unlock, so the kill switch keeps protecting you). For an SSH login of your own, use the server's IP address, or run `fortress.ps1 off` first.

`tpm` (sealed to the VM's TPM2, systemd 250+) and `keyfile` unlock automatically; see `unlock_mode` in `fortress.example.toml` for what each one trades away.

## Upgrade
- **Fortress:** `git pull`, then run the same `deploy.sh` command again. Keys, devices and settings are kept; deploy says when clients need a re-sync.
- **Pinned binaries:** `python tools/bump_versions.py singbox --latest-patch` (or `all --fill-missing`) updates `server/binaries.lock` with new versions and SHA-256 and SHA-512 sums (after checking GitHub's digest and, where the project publishes one, its signed provenance) and runs the offline suite; deploy then installs them.
- **Windows client:** `python tools\fortress_sync.py sync`, then `fortress.ps1 install` again (administrator).
- **OS release upgrades** (for example Ubuntu 24.04 to 26.04): lock the vault first (`sudo python3 -I /opt/fortress/server/fortress-vault.py lock`), upgrade and reboot, then unlock and run `deploy.sh` again.

## Uninstall
- **Windows:** `fortress.ps1 off`, then `fortress.ps1 uninstall` (administrator). This restores the DNS and firewall state from before the first mode, removes the services and tasks, and gives back anything a hook set aside.
- **Server:**
  ```
  sudo systemctl disable --now fortress-renew.timer fortress-duckdns.timer fortress-agh-update.timer fortress-rotate.timer fortress-agh-capture.path fortress-nginx fortress-portal fortress-unbound wstunnel fortress-wg sing-box adguardhome fortress-dns-vip fortress-unlock fortress-logprune.timer
  sudo rm -rf /etc/systemd/system/{fortress-*,adguardhome,sing-box,wstunnel}.{service,timer,path} /etc/systemd/system/fortress-portal.service.d
  sudo rm -f /etc/sudoers.d/fortress /etc/sysctl.d/99-fortress.conf /etc/sysctl.d/98-fortress-ipv6.conf /etc/security/limits.d/99-fortress-nocore.conf \
    /etc/systemd/journald.conf.d/zz-fortress-volatile.conf /etc/systemd/resolved.conf.d/90-fortress-dot.conf /etc/fortress-portal-openssl.cnf \
    /etc/ssh/sshd_config.d/05-fortress-pq-kex.conf /etc/ssh/sshd_config.d/06-fortress-no-logs.conf /etc/ssh/sshd_config.d/07-fortress-hardening.conf \
    /etc/sysctl.d/98-fortress-conntrack.conf /etc/modules-load.d/fortress-conntrack.conf /usr/local/sbin/fortress-logprune
  sudo sed -i 's/^ENABLED=.*/ENABLED="true"/' /etc/default/sysstat 2>/dev/null; sudo systemctl enable --now sysstat 2>/dev/null   # sysstat history again
  sudo rm -rf /etc/fortress   # in keyfile/TPM unlock mode this holds the vault passphrase
  for f in wtmp btmp lastlog; do sudo rm -f /var/log/$f; sudo install -m 0660 -o root -g utmp /dev/null /var/log/$f; done   # login records again
  sudo sed -i '/Sovereign Fortress/,+2d' /etc/apparmor.d/local/wg /etc/apparmor.d/local/wg-quick 2>/dev/null
  sudo systemctl daemon-reload; sudo systemctl restart systemd-resolved systemd-journald; sudo sshd -t && sudo systemctl reload ssh
  sudo systemctl disable --now "$(systemd-escape -p --suffix=mount /mnt/fortress-ram)"
  sudo rm -f "/etc/systemd/system/$(systemd-escape -p --suffix=mount /mnt/fortress-ram)"; sudo systemctl daemon-reload
  sudo rm -rf /opt/fortress /var/lib/fortress
  sudo rm -f /etc/systemd/zram-generator.conf   # the compressed swap in RAM goes at the next reboot
  for u in fortress-sb fortress-dns fortress-portal fortress-ws fortress-ngx; do sudo userdel "$u"; done; sudo groupdel fortress-tls; sudo groupdel fortress
  ```
  `/var/lib/fortress` holds the encrypted vault and its backups; keep a copy if you may come back. Last, the firewall: open the policies **first** (the `FORTRESS-IN` chain is what lets SSH in), then remove the chains and save:
  ```
  sudo iptables -P INPUT ACCEPT; sudo iptables -P FORWARD ACCEPT; sudo ip6tables -P INPUT ACCEPT; sudo ip6tables -P FORWARD ACCEPT
  for t in "filter INPUT FORTRESS-IN" "filter FORWARD FORTRESS-FWD" "nat POSTROUTING FORTRESS-NAT" "filter OUTPUT FORTRESS-OUT"; do set -- $t
    sudo iptables -t $1 -D $2 -j $3; sudo iptables -t $1 -F $3; sudo iptables -t $1 -X $3; done
  sudo iptables -F FORTRESS-SB; sudo iptables -X FORTRESS-SB
  for t in "filter INPUT FORTRESS-IN6" "filter FORWARD FORTRESS-FWD6" "nat POSTROUTING FORTRESS-NAT6" "filter OUTPUT FORTRESS-OUT6"; do set -- $t
    sudo ip6tables -t $1 -D $2 -j $3; sudo ip6tables -t $1 -F $3; sudo ip6tables -t $1 -X $3; done
  sudo ip6tables -F FORTRESS-SB6; sudo ip6tables -X FORTRESS-SB6
  sudo netfilter-persistent save
  ```

## Troubleshooting
- **Every protocol times out from outside:** the cloud firewall. Check the [Oracle ingress rules](#oracle-cloud-ingress-rules) (ports in *Destination* Port Range), or run `tools/oci_open_ports.sh`.
- **Only the backup route works on one network:** that network blocks the server's address. The profiles keep working through the CDN ([backup route](#backup-route-through-a-cdn)); everything else stays the same.
- **The VPN stopped after the server rebooted:** the vault is locked. [Unlock it](#after-a-server-reboot). `sudo fortressctl status` shows "LOCKED".
- **No internet on the PC in Full mode:** run `fortress.ps1 off` (always restores the previous state), then `fortress.ps1 status` and `C:\ProgramData\SovereignFortress\last-error.log` (administrator) for the reason.
- **"Another VPN looks active":** WireGuard, OpenVPN, Tailscale and similar fight over routes and DNS. Disconnect it, or let a [hook](#modes) of your own do it.
- **The server's address changed:** `sudo fortressctl status` says so; run `sudo FORTRESS_APPLY_SETTINGS=1 ./deploy.sh` with the new address and re-sync the clients ([why](#keep-the-servers-address)).
- **Certificates:** `sudo fortressctl status` shows their expiry and the next renewal; `sudo fortressctl renew` renews now if due. Test a new setup against Let's Encrypt staging with `FORTRESS_ACME_SERVER=letsencrypt-staging`.
- **A device was lost:** `sudo fortressctl device remove <name>` revokes its logins, WireGuard peer, portal page and DNS ID at once.

## Reference

### Modes
| Mode | Traffic goes | DNS answered by | Changes DNS settings? |
| --- | --- | --- | --- |
| `full` | VPN | Fortress AdGuard, forced (`dns_mode: hijack`; public DoH services not resolved and refused; YogaDNS paused, browser DoH policies off) | Yes; restored on `off` |
| `traffic` | VPN | Whatever this PC already uses (`dns_mode: disabled`) | No |
| `dns-only` | Direct, no VPN | Fortress AdGuard through sing-box on the loopback (post-quantum DoH), with this device's ID | Yes; restored on `off` |
| `off` | Direct | Whatever this PC already uses | Restores the pre-Fortress state |

- **Traffic mode** keeps every DNS setup working exactly as without the VPN: the router or campus resolver, a manual address, Windows DoH, browser Secure DNS, YogaDNS, dnscrypt-proxy, the NextDNS app. DNS leaves from your own connection (plain DNS, port 853, the DoH resolvers in `client/common/doh-providers.json` and the DNS programs listed there go direct); everything else, WebRTC/STUN included, goes through the tunnel. It stops no program and changes no setting. With `dns_path = "tunnel"` (`[client.traffic]`; the portal offers both profiles) that same DNS travels through the VPN to the same public resolver instead, using the device's `-traffic` login so the server passes it on rather than answering from AdGuard; LAN and campus resolvers stay direct. Your own DNS servers are added as `/32` tunnel routes, and if Windows' `strict_route` firewall rules still block your DNS, the client drops `strict_route` for this mode (`status` shows which).
- **DNS-only** needs Fortress DNS. sing-box runs as a DNS server on `127.0.0.1` and `::1` only and sends every lookup over DoH to this PC's device address (`https://<dns name>/dns-query/<id>`, port 443), dialling the server's address and checking the certificate for the DNS name, with the post-quantum X25519MLKEM768 key exchange. Every network adapter asks only that loopback server (if sing-box is down, lookups fail rather than leave in plain DNS). Windows' own DoH client is not used: it offers only classical key exchange (X25519, P-256, P-384; measured 2026-12-08). It pauses YogaDNS and sets browser DoH policies. It checks that a known ad domain is now blocked, and turns itself off again if not.
- **Off** restores exactly what was there before the first mode started: firewall, interface DNS servers, Windows DoH entries and per-adapter DoH settings, browser policies, and YogaDNS (started again only if it was running before).
- sing-box runs as a Windows service that restarts within seconds if it exits; a per-user watchdog warns if the tunnel stays down and moves `auto` back to the post-quantum protocols after a fall-back (its log is `%LOCALAPPDATA%\SovereignFortress\pq-steer.log`). A daily `refresh` task picks up keys the server rotated ([Cryptography](#cryptography)). The install registers `SYSTEM` scheduled tasks (`\SovereignFortress\`) so mode switches need no UAC prompt.
- **Starts with Windows:** the last mode you chose (Full, Traffic or DNS-only) starts again at every boot, before anyone logs in, once a network is up. A start-up task then checks every 10 seconds that it works: it restarts the tunnel after three failed checks in a row, at most once a minute (the kill switch stays on meanwhile), and tries a failed start again after 10 seconds and then up to every minute (you have your normal connection in between, unless the kill switch is on: then nothing goes out until the tunnel works or you choose Off). A Wi-Fi network that Windows joins only after you log in delays the start until then, and keeps YogaDNS paused in Full and DNS-only mode even though YogaDNS starts itself at logon. Choosing **Off** stops all of it, so Windows starts with Fortress off and another VPN or DNS tool can take over; the next mode you choose becomes the start-up mode again. `fortress.ps1 status` and the window show it ("Start-up" / "Starts with Windows"); the task's log is `C:\ProgramData\SovereignFortress\logs\autostart.log`. `start_on_boot = false` in `[client]` of `fortress.toml` turns it off (every boot starts with Fortress off).
- Before Full or Traffic mode starts, the client warns when another VPN adapter is up and asks when someone is at the keyboard; it stops nothing by itself. Helpers for one particular PC (for example, one that pauses another VPN app while Full mode runs) are your own PowerShell files, `hooks\<name>.ps1` next to `fortress.toml`; none ship with Fortress and they stay on your computer. `<name> = true` under `[client.hooks]` turns one on; `fortress.example.toml` shows what a hook defines.
- The sync and verification tools are Python, so they keep working where local firewall rules block network access for `powershell.exe` or `curl.exe`.

### Protocol choice
Every profile's `proxy` group is a picker. The sing-box apps on phones show it as a list.

| Choice | What it does |
| --- | --- |
| `quantum-safe` (default) | Only post-quantum routes: the fastest of Hysteria 2, TUIC, Salamander and AnyTLS that works on this network, checked every minute, so it also works where UDP is blocked; then WireGuard (post-quantum through its pre-shared key) when none of them gets through. Never anything that is not post-quantum: if all of these are blocked, there is no connection, so pick `auto` or `stealth` there. See [Cryptography](#cryptography). |
| `auto` | Post-quantum first: the fastest of Hysteria 2, TUIC, Hysteria 2 Salamander (UDP) and [AnyTLS](#post-quantum-route-over-tcp-anytls) (TCP 443) that works on this network, checked every minute. Only when none of them gets through: VLESS-Reality, then the backup route; the Fortress window then says the connection is not post-quantum. Never Shadowsocks-2022 (no forward secrecy). |
| `stealth` | Only the two protocols that look like an ordinary HTTPS website: VLESS-Reality while it works, then the [backup route](#backup-route-through-a-cdn) (when it is on). It never falls back to the others, because they are easier to recognise; on a network that blocks both, there is no connection, so use `auto` there. |
| one protocol | `vless-reality`, `hy2-std`, `tuic-v5`, `ss2022`, `hy2-sal`, `anytls`, `cdn-vmess` (the backup route, only while it is on), `wg` (WireGuard), or `wg-tcp` (WireGuard over TCP, Windows only). A single protocol that gets blocked stays blocked. |

`auto` and `quantum-safe` work as priority lists: they stay on a route while it works. After a fall-back of `auto` (say to VLESS-Reality on a network that blocked the post-quantum ones), Windows moves back by itself within about a minute once the post-quantum protocols answer twice; phones move back when that route fails or the VPN is turned off and on again.

#### Which protocol?
The same texts are on each device's portal page and under the picker in the Fortress window ([Set up Windows](#set-up-windows)).

| Protocol | Port | What it is for |
| --- | --- | --- |
| VLESS-Reality (`vless-reality`) | TCP 443 | Looks like a visit to a real, well-known website, so it is the hardest to spot. Fast. The first choice on filtered networks. |
| Hysteria 2 (`hy2-std`) | UDP 8443 | QUIC. The fastest on slow, lossy or far-away connections such as mobile data or weak Wi-Fi. Some networks block or slow down QUIC. |
| TUIC v5 (`tuic-v5`) | UDP 443 | Another fast QUIC protocol, on the HTTP/3 port; a spare when Hysteria 2 is blocked. |
| Shadowsocks-2022 (`ss2022`) | TCP + UDP 10443 | Simple and light on battery and CPU. Its traffic is random-looking bytes, which strict firewalls notice, so it suits networks that only block known VPN apps. Picked by hand only, never by `auto`: one fixed key, so no forward secrecy. |
| Hysteria 2 Salamander (`hy2-sal`) | UDP 9444 | Hysteria 2 with scrambled packets, for networks that recognise and block QUIC but let other UDP through. |
| AnyTLS (`anytls`) | TCP 443 | An ordinary TLS 1.3 connection to your server's own name, post-quantum (the server accepts nothing else), for networks that block UDP. Easier to spot than VLESS-Reality, which borrows another website's name. |
| Backup route (`cdn-vmess`) | TCP 443 via Amazon CloudFront | You connect to Amazon, not to your server, so it still works when the server's address is blocked. The slowest; the free plan has a monthly allowance (1 million requests, 100 GB), and going over can make it slower but never costs money. |
| WireGuard (`wg`) | UDP 51820 | Plain WireGuard: simple, fast and light on the battery, but the easiest to recognise and block. Picked by hand only, never by Automatic. Works in Full and Traffic like the others. |
| WireGuard over TCP (`wg-tcp`) | TCP 8080 | WireGuard inside an HTTPS WebSocket (wstunnel), for networks that block UDP. Windows only: Fortress starts wstunnel for it. Slower than plain WireGuard. |

**WireGuard inside Fortress.** `wg` and `wg-tcp` are choices in the same picker, so Full and Traffic mode, the kill switch, DNS handling and leak protection work exactly as with the other protocols: sing-box runs WireGuard itself (a userspace WireGuard endpoint with this device's own WireGuard key), no WireGuard app or adapter is needed.

- **Picked by hand, or as `quantum-safe`'s last resort.** WireGuard is never in `auto` or `stealth`: it has a well-known handshake, and the same device key must never be used by two WireGuard connections at once. The phone profiles contain `wg` without a keepalive, so they send nothing over WireGuard unless it is in use. A Windows profile contains only the WireGuard variant that is chosen (`wg` for `quantum-safe`, also without a keepalive).
- **`wg-tcp` on Windows.** Fortress starts its wstunnel service (`FortressWstunnel`) when this choice is used and stops it when another protocol, DNS only or Off is chosen. wstunnel connects to the server's **address** (with the DNS name only as the TLS name, and the certificate checked), because in Full mode a name lookup would need the very tunnel it carries; its connection leaves directly, outside the tunnel. sing-box sends WireGuard to wstunnel on `127.0.0.1:51820` through the loopback interface. Phones have no wstunnel, so `wg-tcp` is Windows-only.
- **Post-quantum protection.** Every device has its own WireGuard pre-shared key (256 random bits), used on both ends and in every profile. WireGuard mixes it into each handshake, so recorded traffic stays secret even if X25519 is broken one day by a quantum computer (see [Cryptography](#cryptography)).

**The WireGuard app** remains possible on any device with the portal's `?format=wg` (UDP) or `?format=wg&wstunnel=1` (over TCP, with the wstunnel command the portal page shows) profiles. They send **all** traffic into the tunnel, IPv6 included (`AllowedIPs = 0.0.0.0/0, ::/0`, with a private IPv6 address); the server carries that IPv6 to the internet when it has an IPv6 address of its own and drops it otherwise, so on a network that has IPv6 nothing leaves around WireGuard. Their DNS is `10.255.255.53`, Fortress AdGuard inside the tunnel. The WireGuard app has no Fortress modes, so prefer the `wg` choice in sing-box. On Windows, the WireGuard app and the Fortress client are two separate VPNs: use one at a time.

Only VLESS-Reality and the backup route are in `stealth`: Hysteria 2 and TUIC are recognisable QUIC, SS-2022 and Salamander are random-looking bytes that strict firewalls flag, AnyTLS shows a name under your own server name (a censor who knows that name can block it), and WireGuard has a well-known handshake.

- **Windows:** `fortress.ps1 protocol <choice>` needs no admin rights. Each choice runs as its own fixed scheduled task, and a VPN mode that is on restarts with the new choice. If the choice does not connect on this network, the previous one comes back, so a choice never leaves the PC without internet. `fortress.ps1 protocol` alone shows the current choice. The starting choice is `[client] protocol` in `fortress.toml`; an install resets to it.
- **Phones:** pick in the app, or add `&protocol=<choice>` to a portal profile link to start with it.
- Windows profiles also turn on sing-box's local status API on `127.0.0.1:19190`, so the Fortress window can show which protocol is in use. Its random secret is readable only by SYSTEM, Administrators and the user who installed Fortress.

### Devices
Every device has its own logins: a VLESS/TUIC UUID, Hysteria 2 and TUIC passwords, an SS-2022 user key (behind the server key), a WireGuard peer and address, a portal page with its own subscription link, and a Fortress DNS ID.

```
sudo fortressctl device list            # each device's portal page, WireGuard address and DNS addresses
sudo fortressctl device add tablet      # new logins; open its portal page on the tablet
sudo fortressctl device remove tablet   # revokes all of them at once
```

Adding or removing a device restarts sing-box and AdGuard (a few seconds without VPN); WireGuard peers change in place, so other WireGuard devices stay connected. Each device also has a second login set, `<device>-traffic`, used only by Traffic mode with `dns_path = "tunnel"`. On a deployment from before per-device logins, `pc` keeps the logins every client used so far, so nothing stops working; other devices get new ones on their next sync. SS-2022 becomes multi-user, so its profile works again only after a re-sync, and the other protocols cover it meanwhile. A Windows PC picks its device with `[client] device` in `fortress.toml`.

### Fortress DNS without the VPN
AdGuard can get its own name, so any phone, PC, browser or router can use Fortress DNS with or without the VPN. Only registered devices get answers; an unknown or missing device ID gets `REFUSED`.

1. Pick the name: one label under your VPN name, such as `dns.<you>.duckdns.org` (nothing to create; DuckDNS answers every name below yours), or a second DuckDNS name such as `<you>-dns.duckdns.org`, which you can share without revealing the VPN name.
2. Deploy with it: `sudo FORTRESS_DNS_DOMAIN=<name> ./deploy.sh ...` (other Fortress DNS settings are in `fortress.example.toml`). Deploy gets a Let's Encrypt certificate for the name and `*.<name>` and points the DuckDNS record(s) at the VPS.
3. Each device's addresses: its portal page, or `sudo fortressctl device list`.

| What | Address | Port |
| --- | --- | --- |
| DoH (HTTP/2 and HTTP/3) | `https://<name>:8445/dns-query/<device id>` | TCP + UDP 8445 |
| DoH on 443 (`doh_on_443`, default on) | `https://<name>/dns-query/<device id>` | TCP 443 |
| DoT (Android "Private DNS") | `<device id>.<name>` | TCP 853 |
| DoQ | `quic://<device id>.<name>` | UDP 853 |
| AdGuard login page | `https://<name>:8445/` | TCP 8445 (`admin_access = "vpn-only"` limits it to the VPN) |

How it is kept closed:
- AdGuard's `allowed_clients` lists only the internal addresses (loopback, the DNS VIP, the WireGuard pool) and the device IDs. The VPS's own address is not in it, so everything from the internet needs a device ID.
- DoH on 443 uses an nginx `stream` SNI router: the DNS name and its sub-names go to AdGuard, every other name to VLESS-Reality (moved to `127.0.0.1:4443`; with the [backup route](#backup-route-through-a-cdn) on, the main name goes to that route, and the [AnyTLS](#post-quantum-route-over-tcp-anytls) name to AnyTLS). nginx only reads the TLS server name and holds no certificate. It connects to AdGuard from `127.0.0.2`, which is not allowlisted, and AdGuard trusts no `X-Forwarded-For` header (`trusted_proxies: []`). Without that setting, a forged header sent through port 443 got answers with an unknown device ID; `tests/lab_f3.sh xff` shows it.
- TLS 1.2+ with forward-secrecy ciphers only; 5 wrong passwords block that address for 30 minutes; plain DNS (53) and AdGuard's plain HTTP port (3001) are never opened.
- `tests/lab_f3.sh` (Linux, root) runs the real rendered AdGuard + nginx configs in a throwaway network namespace and checks all of the above.

**Your dashboard changes are kept.** Block and allow lists, custom rules, blocked services, safe search, and rewrites you set in AdGuard's dashboard are saved into the encrypted vault within seconds (`fortress-agh-capture.path`) and put back on every deploy, unlock after a reboot and device change. Only `https://` lists are kept, and Fortress's own rules always stay. Everything that keeps AdGuard closed (listeners, login, certificates, allowed devices, upstreams, rate limits) always comes from Fortress; change those through `fortress.toml` and a deploy. The query log and statistics stay off (strict logless): if they are switched on in the dashboard, Fortress turns them off again within seconds, restarts AdGuard and deletes anything they wrote.

Clients that use Full mode must be re-synced after the first deploy with Fortress DNS: AdGuard's DoT certificate is then for the DNS name, and the updated profiles expect it.

### Backup route through a CDN
Every protocol above dials the server's one IP address, so a censor who blocks that address blocks them all. The backup route goes to a CDN instead (Amazon CloudFront), and the CDN carries it to the server. It is optional and off by default (`cdn_host = ""`).

Set it up (CloudFront's Free plan; no domain needed):
1. Make an AWS account at [aws.amazon.com](https://aws.amazon.com/free/). The AWS Free plan charges nothing, but it closes itself after 6 months unless the account is switched to the paid plan (a card on file). CloudFront's own Free plan stays at $0 either way.
2. CloudFront console → **Create distribution** → the **Free** plan. Origin: your server's main name (`<name>.duckdns.org`), **HTTPS only**, port 443, minimum origin TLS 1.2.
3. Default behaviour: viewer protocol **HTTPS only**, allowed methods **GET, HEAD**, cache policy **CachingDisabled**, origin request policy **AllViewerExceptHostHeader**. That policy passes the WebSocket headers but not the client's `Host`; with `Host` passed on, the server's certificate would not match. Create it, and note its name, `<id>.cloudfront.net`.
4. Deploy the server with it: `sudo FORTRESS_CDN_HOST=<id>.cloudfront.net ./deploy.sh ...`. Later deploys keep it; `FORTRESS_CDN_HOST=off` turns it off.
5. Re-sync every client (Windows: `fortress_sync.py sync`, then `fortress.ps1 install`; phones: import the profile again from the portal page). The portal page says the backup route is in its profiles.

How it works:
- The client opens TLS (HTTP/1.1) to the CloudFront name and sends a WebSocket on a secret path (`cdn_path`, made at deploy). CloudFront opens it again as `https://<main name>/` to the server.
- On TCP 443 the SNI router sends the main name to a VMess-over-WebSocket inbound (`127.0.0.1:4444`) with the main name's Let's Encrypt certificate. Any other path gets a bare 404, and VMess checks the device's own login (each device and its `-traffic` twin, as for the other protocols). CloudFront holds no secret, so rotating the path (`sudo fortressctl rotate tokens`) needs no change there.
- It is the last member of each profile's automatic choice (sing-box, the 1.12 variant, the Windows profiles and a `vmess://` link in the NekoBox subscription). A round trip through the CDN is slower than a direct protocol, so it is chosen only when the direct ones fail.
- No new port: it arrives on TCP 443, which is already open (no new Oracle ingress rule).

What each side sees: the censor sees an ordinary TLS connection to Amazon CloudFront. Amazon sees your IP address, when you connect and how much you send, but not which sites, because VMess is encrypted with the device's own key, which Amazon never has. AWS's [Acceptable Use Policy](https://aws.amazon.com/aup/) has no rule against VPNs. **Cloudflare is not an option:** its [Self-Serve Subscription Agreement](https://www.cloudflare.com/terms/), section 2.2.1(j), says you may not "use the Services to provide a virtual private network or other similar proxy services", free plans included, so `deploy.sh` warns about a Cloudflare name.

Limits:
- CloudFront's Free plan includes 1 million requests and 100 GB a month. Each new connection through the backup route is one request, and the automatic choice tests it once a minute. The backup route is tested only in profiles made for `auto`, `stealth` or `cdn-vmess` (Windows: while one of them is the choice; phones: the profile's `protocol`): sing-box tests every automatic group when it starts, chosen or not, and the relay's name is looked up outside the tunnel. In other profiles it stays a manual pick, so on a phone, picking Automatic in the app does not fall back to it; download the profile for `auto` to get that.
- Some networks block `cloudfront.net` names. A name of your own on CloudFront (an alternate domain name with an AWS certificate) avoids that; deploy with it as `FORTRESS_CDN_HOST`. A DuckDNS name cannot be used, because DuckDNS points straight at the server.
- `tests/verify_live.py --phase server` checks the route from outside when it is on, and the offline suite runs the real sing-box client and server with a CDN-like relay between them on localhost.

### Post-quantum route over TCP (AnyTLS)
Hysteria 2, TUIC and Salamander are post-quantum but use UDP, which some networks block. AnyTLS is the post-quantum route over TCP: an ordinary TLS 1.3 connection on TCP 443 with the server's own Let's Encrypt certificate. It is on by default (`pq_tcp = true` in `[server]`; `FORTRESS_PQ_TCP=false` on a deploy turns it off).

- **Post-quantum or nothing.** The server accepts only X25519MLKEM768 for the key exchange on this route, so a client (or an attacker in the middle) that offers only classical X25519 gets no connection at all. Every sing-box client offers X25519MLKEM768 first.
- **Its own random name.** The route uses a random name under the main one (`<16 random letters and digits>.<main name>`), made at deploy. The SNI router sends that exact name to AnyTLS (`127.0.0.1:4445`) and every other name where it went before. The main certificate covers it through its wildcard (`*.<main name>`, ordered with the main name), so the random name never appears in public certificate logs. Clients dial the server's address, so the name needs no DNS record.
- **Per device**, like the other protocols: each device and its `-traffic` twin has its own AnyTLS password. `sudo fortressctl rotate anytls` renews them; `sudo fortressctl rotate tokens` gives the route a new name.
- **Clients:** in every profile (phones, the 1.12 variant, Windows) and as an `anytls://` link in the NekoBox subscription. Re-sync after the deploy that adds it (Windows: `fortress_sync.py sync`, then `fortress.ps1 install`; phones: import the profile again).
- No new port: it arrives on TCP 443, which is already open.
- `tests/verify_live.py --phase server` checks from outside that a post-quantum client agrees on X25519MLKEM768, a classical one is refused, the route carries traffic, and a wrong password gets nothing; the offline suite runs the real sing-box client and server on localhost.

### Choosing a Reality target
Reality borrows the TLS handshake of a real site. A famous name served from a small cloud IP (an Apple hostname on an Oracle address, say) is an easy mismatch for a censor to spot, so there is no default target:
1. On the VPS, scan nearby addresses with [XTLS RealiTLScanner](https://github.com/XTLS/RealiTLScanner) and prefer a site on the same provider or region as your VPS.
2. Confirm the candidate from the VPS: `server/check-reality-target.sh <host>` must report TLS 1.3, X25519, HTTP/2 and a trusted certificate. It also shows how far the target is from the VPS, and warns above 50 ms: Reality contacts the target for every new connection, so that time is added to each one. A site the VPS reaches within a few milliseconds keeps connections fast.
3. Pass it to `deploy.sh` as the 4th argument; deploy runs the same check and stops if it fails (`FORTRESS_SKIP_REALITY_CHECK=1` skips it).

Existing deployments keep the target stored in their vault. A self-hosted target (`reality_target = "self"`) is planned; until then only `external` is accepted.

### Another DNS provider instead of DuckDNS
Certificates are proven with a DNS-01 challenge through [lego](https://go-acme.github.io/lego/dns/), so any provider lego supports works, for example your own domain on Cloudflare:

1. Create the A records yourself: the VPN name and the DNS name (if any) point at the VPS, plus `*.<dns name>` (DoT/DoQ send the device ID as a sub-name).
2. Put the provider's credentials in a file only root can read, with the variable names lego documents for it:
   ```
   sudo install -m 600 /dev/null /root/dns-provider.env
   echo 'CF_DNS_API_TOKEN=<token with Zone:DNS:Edit>' | sudo tee /root/dns-provider.env >/dev/null
   ```
3. Deploy with `FORTRESS_DNS_PROVIDER=cloudflare FORTRESS_DNS_PROVIDER_ENV=/root/dns-provider.env sudo -E ./deploy.sh vpn.example.com - <ip> <reality target>` (the token argument is `-`). The credentials are copied into the vault, so the file can then be deleted. Give `FORTRESS_DNS_PROVIDER` on every later deploy too.

With another provider, nothing updates DuckDNS and `duckdns_follow_ip` has no effect: if the server's address changes, change the A records.

### Oracle Cloud ingress rules
Oracle's cloud firewall (the VCN security list, or a network security group) allows only TCP 22 by default, so every protocol fails until these ports are open. Add them as ingress rules with source `0.0.0.0/0` and the port in **Destination Port Range** (leave Source Port Range empty; a port there opens nothing).

| Protocol | Destination port | Used by | When |
| --- | --- | --- | --- |
| TCP | 22 | SSH | always |
| TCP | 443 | VLESS-Reality (and DoH on 443 and the backup route, through the SNI router) | always |
| UDP | 443 | TUIC v5 | always |
| TCP | 8443 | subscription portal | always |
| UDP | 8443 | Hysteria 2 | always |
| UDP | 9444 | Hysteria 2 Salamander | always |
| TCP + UDP | 10443 | Shadowsocks-2022 | always |
| TCP | 8080 | WireGuard over wstunnel | always |
| UDP | 51820 | WireGuard (direct) | always |
| TCP + UDP | 853 | DoT / DoQ | Fortress DNS |
| TCP + UDP | 8445 | DoH, DoH over HTTP/3, AdGuard login | Fortress DNS |

Or let `tools/oci_open_ports.sh` add the missing ones with the OCI CLI (Oracle Cloud Shell has it set up). It only adds rules, never removes one, warns about ports put in Source Port Range, and changes nothing without `--apply`:

```
tools/oci_open_ports.sh --instance <instance OCID> --public-dns --public-doh           # show what is missing
tools/oci_open_ports.sh --instance <instance OCID> --public-dns --public-doh --apply   # add it
```

The list is read from `server/configure-firewall.sh`, the VPS's own firewall, so the two always agree. Network security groups are not handled by the tool; add the same rules there by hand.

### Keep the server's address
An Oracle instance's ordinary ("ephemeral") public IP stays the same when the instance is stopped and started again (Oracle may stop idle Always Free instances); it is lost only when the instance, its VNIC or its private IP is terminated or deleted, for example when you rebuild the server. **To keep the address even then, reserve it:** Networking → IP Management → Reserved public IPs → Reserve, then on the instance's VNIC → IPv4 addresses → edit the primary private IP and pick the reserved IP. Do this before handing out profiles: the address changes once, so run `sudo FORTRESS_APPLY_SETTINGS=1 ./deploy.sh` with the new address and re-sync every client afterwards. Always Free includes one reserved IP.

If the address does change anyway:
- The DuckDNS updater (`fortress-duckdns.timer`, every 5 minutes) lets DuckDNS point your names at the address it sees from the VPS (`duckdns_follow_ip`, default on).
- Every protocol dials the server's IP, so a client never looks the server's name up outside the tunnel; the name is only the TLS server name. After a change only the backup route (it reaches the server by name through the CDN) keeps working until the clients are re-synced.
- `sudo fortressctl status` prints a warning with the new address: run `sudo FORTRESS_APPLY_SETTINGS=1 ./deploy.sh` with it (the address is a setting clients depend on, so deploy asks for that confirmation) and re-sync the clients.

### IPv6
With `ipv6 = "auto"` (the default) and a public IPv6 address on the VPS, IPv6 works through every protocol, WireGuard included: IPv6-only sites load and see the server's own IPv6 address, over TCP and UDP. Clients still reach the server over IPv4. AdGuard then answers with IPv6 addresses too, and the profiles resolve with `prefer_ipv4`, so most dual-stack sites stay on IPv4. WireGuard devices get a private address in `fdfe:dcba:9876:8::/64`, which the server translates to its own; the tunnel cannot reach private, link-local, multicast or IPv4-mapped addresses, and from outside the server still accepts no IPv6 except SSH, DHCPv6 replies and ICMPv6.

At Oracle (all Always Free): give the VCN an Oracle-allocated IPv6 prefix and the subnet a /64; add a `::/0` route to the internet gateway in the subnet's route table; add security rules for `::/0` (SSH and ICMPv6 in, everything out; the VPN ports are reached over IPv4); then assign an IPv6 address on the instance's VNIC (Attached VNICs → IPv6 addresses). If the VPS does not pick the address up, turn on `dhcp6: true` and `accept-ra: true` for its interface in netplan. Run `sudo ./deploy.sh` again, which detects the address on every run, and re-sync every client.

Without a public IPv6 address, or with `ipv6 = "off"` (`FORTRESS_IPV6=off`), Fortress is IPv4-only: the server forwards no IPv6, AdGuard answers with IPv4 addresses only, and the profiles resolve with `ipv4_only` and refuse IPv6 inside the tunnel, so nothing leaks around the VPN over IPv6. The refusal comes while the connection is being set up (a TCP reset or ICMP unreachable, before any other route rule), so a browser that finds a site's IPv6 address, as Chrome's own DNS client does in Traffic mode, moves on to IPv4 at once instead of failing. The WireGuard profiles route all IPv6 into the tunnel, where the server drops it ([Which protocol?](#which-protocol)).

Either way, the VPN cannot connect from an IPv6-only network.

### How it is built
**Server**
- **RAM-only secrets:** every secret (keys, passwords, tokens, the TLS private keys) and every rendered config lives in a `tmpfs` at `/mnt/fortress-ram` (64 MB, mode 0750), owned per service. On disk there is only the encrypted vault `/var/lib/fortress/vault.enc` (AES-256-GCM, key derived from the passphrase with Argon2id) and public binaries verified by SHA-256 and SHA-512 in `/opt/fortress/bin`. `fortress-vault.py lock --purge-ram` wipes the RAM copy and stops the VPN while SSH stays up.
- **No secrets on disk otherwise:** disk swap and core dumps are off (compressed RAM swap with zram instead), journald is volatile (`RuntimeMaxUse=8M`) and keeps only warnings and errors (no connection or login lines, nothing handed to a syslog daemon), sshd logs nothing (`LogLevel QUIET`), login records (`wtmp`, `btmp`, `lastlog`) are links to `/dev/null`, a daily timer deletes rotated OS logs and sysstat's history (sysstat off), the kernel forgets idle connections after 1 hour (5 days by default), services run as their own accounts in hardened systemd units.
- **VPN (sing-box, pinned in `server/binaries.lock`), wstunnel and WireGuard:**
  1. **VLESS + XTLS-Vision + Reality** (TCP 443): borrows a real site's TLS handshake; the primary protocol for filtered networks.
  2. **Hysteria 2** (UDP 8443, Let's Encrypt certificate): fast QUIC with BBR.
  3. **TUIC v5** (UDP 443, Let's Encrypt certificate, BBR).
  4. **Shadowsocks-2022** (TCP + UDP 10443, `2022-blake3-aes-256-gcm`, one user key per device).
  5. **Hysteria 2 Salamander** (UDP 9444, obfuscated packets).
  6. **AnyTLS** (TCP 443 under a random name, through the SNI router; post-quantum key exchange only).
  7. **WireGuard** (UDP 51820, or over WebSocket through wstunnel on TCP 8080), one peer per device, with a per-device pre-shared key.
  8. **Backup route** (optional): VMess over WebSocket + TLS through Amazon CloudFront, arriving on TCP 443 through the SNI router, for when the server's address is blocked.
  Tunnel clients can never reach private, link-local or metadata addresses, or the server itself except its own DNS and portal ports (also when they name the destination by a domain; the server's firewall enforces it too, for sing-box tunnels and WireGuard peers alike).
- **DNS:** AdGuard Home in RAM with query log and statistics off. Every tunnel uses one DNS address, `10.255.255.53`, answered over encrypted upstreams only. Optional public Fortress DNS.
  - **Who sees your lookups.** AdGuard answers from its cache and block lists itself; everything else goes to an upstream, which sees the name and the *server's* address, never your device's (no client subnet is sent). With `dns_resolver = "spread"` (the default) each lookup goes, encrypted, to only **one** of the `upstreams` (by default Cloudflare's malware-blocking service, AdGuard DNS unfiltered and NextDNS), so no single DNS service sees all of them. Every hop is post-quantum and forward-secret: the presets are the services that agreed on the post-quantum key exchange X25519MLKEM768 when measured (2026-12-08): `cloudflare`, `adguard`, `nextdns`, `google`; Quad9, Mullvad, Control D and DNS4EU offered classical key exchange only and are refused as presets (a custom `tls://`/`https://` address is accepted; its key exchange is then your choice). All of them check DNSSEC (measured: a forged signature gets SERVFAIL). Bootstrap (`tls://1.1.1.1`, `tls://1.0.0.1`, `tls://94.140.14.140`) and the fallback (Cloudflare) are post-quantum too. Not measured yet: that AdGuard Home itself offers the post-quantum key exchange to them (it depends on its Go version). Your lookups never leave the server in plain text: finding the upstreams' own addresses (bootstrap) uses DNS over TLS too, and so do the server's own lookups (updates), where its resolver supports it (deploy falls back to the cloud's resolver with a warning if not; `FORTRESS_SYSTEM_DOT=0` turns it off). One exception: while a certificate is issued or renewed, lego checks the new DNS record with plain DNS queries for that record alone. AdGuard's Safe Browsing is off, because it sends part of a hash of each looked-up name to AdGuard; threat and phishing lists on the server block those sites instead, without telling anyone what was looked up.
  - **No DNS service (Cloudflare only as a fallback if Unbound stops answering):** `dns_resolver = "recursive"` runs Unbound on the server (loopback only, no logs, DNSSEC, QNAME minimisation), which asks each domain's own name servers. Trade-offs: about 40 MB more memory, slightly slower first visits, and those questions leave the server unencrypted and classical (as all recursive DNS does; not post-quantum), each name server seeing only the part of the name it needs.
- **Portal** (TCP 8443): a decoy page for everyone; each device's token opens its own page with its sing-box, NekoBox and WireGuard profiles, QR codes made offline, and its DNS addresses. Tokens are 256-bit and compared in constant time, failed attempts are rate-limited, and only post-quantum TLS 1.3 is accepted (Ubuntu 26.04).
- **Key rotation** (optional, `key_rotation_days`): a daily timer renews the devices' UUIDs and WireGuard keys every N days, keeping the old ones 14 more days while devices fetch the new ones.
- **Firewall:** in its own iptables chains (`FORTRESS-IN`, `FORTRESS-FWD`, `FORTRESS-NAT`), so rules from Docker or added by hand survive a re-deploy.

**Windows client**
- sing-box with a Wintun TUN adapter (`fortress0`, gVisor stack, `strict_route`), so WebRTC and IPv6 cannot leak around the tunnel. `auto` checks the post-quantum protocols every minute and uses the fastest that works, then VLESS-Reality, then the backup route when it is on.
- sing-box runs as a Windows service (WinSW) that restarts 2 seconds after any crash; the optional kill switch is Windows Firewall's default-block outbound policy with an allow list ([The kill switch](#the-kill-switch)).
- `fortress.ps1` does all changes: modes, protocol choice, kill switch, install and uninstall. Before a mode first changes anything it records the PC's DNS servers, Windows DoH entries, per-adapter DoH settings, browser policies, firewall profiles and YogaDNS state, and Off puts exactly that back.
- Fixed `SYSTEM` scheduled tasks (`\SovereignFortress\`) run each mode and protocol choice, so a normal user can switch without UAC. The `autostart` task starts the chosen mode at boot and keeps checking it every 10 seconds ([Modes](#modes)); the daily `refresh` task fetches rotated keys from the portal (by the server's address, so the name is never looked up, even in Off) and puts the previous ones back if the new ones do not connect.
- The Fortress window (`fortress_app.py`) reads the public status file, asks the local sing-box (with its API secret) which protocol is in use, runs those same tasks, and for **Test connection** fetches Cloudflare's trace page to show the address the internet sees.

### Verification
- `tests/test_offline_suite.py`: config schemas, `sing-box check` and AdGuard `--check-config` on every rendered config, the vault, the portal, the Windows client's mode logic, the tools. Runs on Windows and Linux (tests that need Windows PowerShell skip elsewhere), and in CI (`.github/workflows/ci.yml`, with the privacy gate, shellcheck and gitleaks). `.github/workflows/security.yml` adds independent automated scanning on every push and weekly: GitHub CodeQL (Python and the workflows), PyCQA Bandit, Semgrep, zizmor (the workflows), pip-audit (Python dependencies), govulncheck (the exact pinned sing-box, lego and AdGuard Home builds) and the OpenSSF Scorecard; findings appear under the repository's Security tab.
- `tests/verify_live.py`: live checks against a deployed server and a real Windows PC:
  - **server, from outside:** the decoy page, every subscription format, Fortress DNS over DoT, DoQ, DoH (8445 and 443) and DoH over HTTP/3, that unknown or missing device IDs get nothing, old TLS versions refused, the AdGuard login, the backup route through the CDN, every listener, a slow-client flood, and the certificate names;
  - **each Windows mode:** the address websites see, WebRTC/STUN, IPv6, ad blocking, that plain DNS to any address is captured in Full mode, that DoT and DoH to public services are refused, many lookups at once, the Traffic-mode DNS matrix (each way of resolving behaves as without the VPN), DNS-only through the loopback forwarder, and that `off` restores every setting exactly.
- Before a release the maintainer also checks on a real PC: DNSSEC (a forged signature is refused), that no client subnet reaches DNS services, every mode × protocol combination, three tunnel crashes in a row with the kill switch on (nothing leaks; the core is back within 5 seconds), start-up after a restart in every mode, and the speed in each mode.
- `tests/lab_f3.sh`, `tests/lab_firewall.sh` (Linux, root, throwaway network namespaces) and `tests/lab_p8_logins.py` (localhost): the public DNS hardening, the firewall migration and the per-device logins with the real programs.
- `tools/check_repo_privacy.py`: refuses commits that contain secrets, tokens, keys or personal paths.

### Planned
Ideas being considered for later versions; none is built yet, and each will come with its own tests and live checks before it ships.
- **NaiveProxy**: a route that uses Chrome's own network code, so the connection looks exactly like Chrome visiting a website, with Chrome's post-quantum key exchange.
- **Hysteria 2 port hopping**: Hysteria 2 moving across a range of UDP ports, for networks that slow down or block one port after a while.
- **A second backup route through another CDN**: so the backup route still works if one CDN is blocked.
- **Rosenpass**: a post-quantum key exchange for WireGuard.
- **ECH (Encrypted Client Hello)**: hides the server name inside the TLS handshake.
- **AmneziaWG**: WireGuard disguised for networks that block WireGuard.
