# Sovereign Fortress: architecture and design

This document describes how Sovereign Fortress is built and why each design decision was made. It is meant for readers who want to understand, review or operate the system in depth. Installation and day-to-day use are covered in the [README](../README.md).

## Contents
1. [Purpose and design goals](#1-purpose-and-design-goals)
2. [System overview](#2-system-overview)
3. [Server](#3-server)
4. [Windows client](#4-windows-client)
5. [Mobile clients](#5-mobile-clients)
6. [Threat model](#6-threat-model)
7. [Design decisions and alternatives considered](#7-design-decisions-and-alternatives-considered)
8. [Failure handling](#8-failure-handling)
9. [Verification strategy](#9-verification-strategy)
10. [Known limitations](#10-known-limitations)

---

## 1. Purpose and design goals

Sovereign Fortress turns one small, self-owned cloud server into a censorship-resistant VPN and a private, filtering DNS service for a handful of personal devices.

The goals, in priority order:

1. **Fail closed.** No configuration, crash, reboot or network change may send traffic or DNS outside the protection the user chose, and no failure may leave a device without a way back to its normal connection.
2. **Hard to detect and block.** On networks that inspect or filter traffic, at least one transport must look like ordinary HTTPS to a popular website, and there must be a path that does not depend on the server's own IP address.
3. **No secrets at rest.** A copy of the server's disk must not reveal keys, credentials or configuration.
4. **Least exposure of the user.** Upstream DNS services, websites and the network operator each learn as little as possible about the device.
5. **Reversible on the client.** Every change a mode makes to a PC is recorded first and restored exactly.
6. **Zero running cost.** Everything fits free tiers (Oracle Cloud Always Free, Let's Encrypt, DuckDNS, CloudFront's free plan).
7. **Operable by one person.** One idempotent deploy command, one administrator install per PC, no UAC prompts afterwards.

---

## 2. System overview

```mermaid
flowchart LR
    subgraph client["Client device"]
        apps["Applications"] --> tun["sing-box TUN<br/>(captures all IPv4/IPv6 and DNS)"]
    end
    tun -- "Hysteria 2 · TUIC · Salamander · AnyTLS · VLESS-Reality · SS-2022 · WireGuard" --> edge
    tun -. "VMess over WebSocket + TLS" .-> cf["CDN edge<br/>(CloudFront)"] -.-> edge
    subgraph server["Server (single VM)"]
        edge["Host firewall<br/>(own chains, default DROP)"] --> nginx["nginx stream<br/>SNI router :443"]
        edge --> sbs["sing-box server<br/>(QUIC / SS inbounds)"]
        nginx --> sbs
        nginx --> agh
        sbs -- "DNS VIP 10.255.255.53" --> agh["AdGuard Home"]
        wg["WireGuard + wstunnel"] --> agh
        portal["Portal :8443"]
        ram[("tmpfs: secrets and<br/>rendered configs")] --- vault[("vault.enc<br/>AES-256-GCM")]
    end
    sbs --> internet["Internet"]
    agh -- "DoH, one upstream per query" --> upstream["Encrypted DNS services<br/>or local Unbound"]
```

| Component | Role | Implementation |
| --- | --- | --- |
| Tunnel core | All VPN protocols, client and server | sing-box (pinned version, SHA-256 and SHA-512 verified; signed build provenance checked before pinning) |
| TLS front door | Shares TCP 443 between Reality, AnyTLS, DNS over HTTPS and the backup route without terminating TLS | nginx `stream` with `ssl_preread` |
| DNS | Filtering, caching, DNSSEC validation, encrypted upstreams, per-device access | AdGuard Home; optional Unbound for full recursion |
| Alternative VPN | Standard WireGuard app support, optionally over a WebSocket | WireGuard, wstunnel |
| Provisioning | Profiles, QR codes, DNS addresses per device | Python portal (TLS, decoy page, token-gated) |
| Secrets | Generation, encryption at rest, rendering into RAM, scheduled rotation | `fortress-vault.py` (AES-256-GCM, key from Argon2id: 64 MiB, 3 passes, 4 lanes; PBKDF2 where the server's cryptography is older than 44) |
| Certificates | Trusted certificates without an HTTP listener | lego, ACME DNS-01 (DuckDNS or any lego provider) |
| Operations | Status, unlock, device management, rotation, renewal | `fortressctl`, systemd units and timers |
| Windows client | Modes, kill switch, start-up, protocol choice, exact restore | `fortress.ps1`, a WinSW service, SYSTEM scheduled tasks, a Tk window |

---

## 3. Server

### 3.1 Process and account layout
Each service runs under its own system account in a hardened systemd unit and can read only its own files in RAM, plus the TLS certificate and key they share through the `fortress-tls` group. Root never follows a link inside a service's own folder (`adguard/`, `nginx/`) when it writes, changes ownership or purges. Master secrets are readable by root alone. The SSH user may run only `fortressctl` through sudo.

### 3.2 Secrets lifecycle
- **Generation.** `deploy.sh` creates every key on the first run: the Reality key pair, per-device UUIDs and passwords, the Shadowsocks server and user keys, the WireGuard keys, portal tokens and DNS client IDs. Later runs **reuse every key**, so clients never need to be reprovisioned after an upgrade. A run that would change a setting clients depend on (address, domain, Reality target) requires an explicit `FORTRESS_APPLY_SETTINGS=1`.
- **At rest.** The only persistent secret material is `/var/lib/fortress/vault.enc`. It is encrypted with AES-256-GCM, using a key derived from the operator's passphrase with Argon2id where the server's `python3-cryptography` is 44 or newer, PBKDF2-SHA256 (600,000 rounds) otherwise (64 MiB, 3 passes, 4 lanes; RFC 9106's second recommended setting), and a header bound as associated data that stores those parameters. Absurd parameters are refused before any work; a vault sealed earlier with PBKDF2 still opens and is re-sealed with Argon2id at the next deploy. The passphrase is passed on standard input only, never as an argument or environment variable visible to other users.
- **In use.** On unlock, the vault is decrypted into a 64 MB `tmpfs` at `/mnt/fortress-ram` (mode 0750), and every service configuration is rendered there. Disk swap and core dumps are disabled; compressed RAM swap (zram) replaces swap; the journal is volatile and capped, keeps only warnings and errors and feeds no syslog daemon; sshd logs nothing and login records (`wtmp`, `btmp`, `lastlog`) are links to `/dev/null`; a daily timer deletes rotated OS logs, an old certbot's logs and sysstat's history (sysstat is off). The kernel's connection table forgets an idle TCP connection after 1 hour instead of 5 days; tunnels stay up because sing-box sends TCP keepalives every 5 minutes of idle time. This keeps secrets, and records of who connected, from reaching the disk. What stays on disk: the encrypted vault, the programs, and the current OS logs of package installs and cloud set-up (records of the system, not its users).
- **After a reboot.** RAM is empty, so the services stay stopped until the vault is unlocked. The default is a manual unlock; `tpm` (sealed to the VM's TPM2) and `keyfile` modes allow unattended starts at a stated loss of protection.
- **Scheduled rotation (optional).** With `key_rotation_days` (30–365; off by default) a daily timer gives every device new UUIDs (VLESS, TUIC, the backup route's VMess) and a new WireGuard key pair, pre-shared key and address once the period has passed. The previous credentials stay valid for a 14-day grace period, so devices can fetch the new ones before the old ones stop working. The timer runs only while the vault is unlocked and re-seals it with the key held in RAM; it never needs the passphrase.
- **Operator changes.** Changes made in the AdGuard dashboard (lists, rules, blocked services) are captured into the vault within seconds by a path unit, and re-applied on every deploy and unlock. Security-relevant AdGuard settings (listeners, authentication, certificates, allowed clients, upstreams, rate limits) always come from Fortress, never from the dashboard.

### 3.3 Network ingress
| Port | Protocol | Purpose |
| --- | --- | --- |
| TCP 22 | SSH | Administration; new connections rate-limited per source |
| TCP 443 | TLS | SNI router: VLESS-Reality (default), AnyTLS, DNS over HTTPS (DNS name), backup route (main name) |
| UDP 443 | QUIC | TUIC v5 |
| TCP 8443 / UDP 8443 | TLS / QUIC | Portal / Hysteria 2 |
| UDP 9444 | QUIC (obfuscated) | Hysteria 2 with Salamander |
| TCP + UDP 10443 | — | Shadowsocks-2022 |
| TCP 8080 | WebSocket | WireGuard over wstunnel |
| UDP 51820 | WireGuard | WireGuard |
| TCP + UDP 853 | TLS / QUIC | DNS over TLS / QUIC (public Fortress DNS) |
| TCP + UDP 8445 | HTTPS / HTTP/3 | DNS over HTTPS and the AdGuard login (public Fortress DNS) |

The host firewall lives in its own chains (`FORTRESS-IN`, `FORTRESS-FWD`, `FORTRESS-NAT`, and IPv6 equivalents) jumped to from the built-in chains, so rules from other software survive a re-deploy. The input and forward policies are DROP. Unsolicited IPv6 is dropped, except SSH, DHCPv6 replies and ICMPv6. When IPv6 is on (`ipv6 = "auto"` and a public IPv6 address on the VPS), `FORTRESS-FWD6` and `FORTRESS-NAT6` forward WireGuard's private IPv6 subnet and translate it to the server's address, refusing private, link-local, multicast, IPv4-mapped and NAT64 destinations and the server's own /64; otherwise IPv6 forwarding is off. Plain DNS (53) and AdGuard's plain HTTP port are never exposed.

**The SNI router.** nginx reads only the server name from the TLS ClientHello and passes the raw connection on: the DNS name goes to AdGuard's DoH listener, the main name goes to the backup-route inbound, the random AnyTLS name to AnyTLS, and everything else goes to VLESS-Reality. nginx holds no certificate. It connects to AdGuard from `127.0.0.2`, which is deliberately not an allowed client, and AdGuard trusts no forwarding headers, so a forged `X-Forwarded-For` cannot impersonate an allowed address.

**Egress from tunnels.** Tunnel clients may reach the internet but never private, link-local or cloud-metadata addresses, or the server itself, except its DNS address and portal, also when a client names the destination by a domain (sing-box resolves it before the address rules, and the firewall refuses sing-box's own connections to those ranges; WireGuard peers are limited in the firewall too). This prevents a compromised device credential from being used to probe the cloud network.

### 3.4 VPN transports
| Transport | Port | Authentication | Why it is included |
| --- | --- | --- | --- |
| VLESS + XTLS-Vision + Reality | TCP 443 | Per-device UUID; Reality key and short ID | Primary censorship-resistant transport: the handshake is a genuine TLS 1.3 handshake with a borrowed, popular website, so passive observers see a visit to that site. Active probers without the key are proxied to the real site and see it. No certificate of the server's own is presented. |
| Hysteria 2 | UDP 8443 | Per-device password; Let's Encrypt certificate | QUIC with BBR: the best throughput on lossy, high-latency or mobile links. Unauthenticated probes receive an ordinary web page. |
| TUIC v5 | UDP 443 | Per-device UUID and password | A second QUIC transport on the HTTP/3 port, as a fallback when Hysteria is filtered. Accepts only X25519MLKEM768 (`pq_quic_only`), so a classical-only client is refused. |
| Shadowsocks-2022 | TCP + UDP 10443 | Server key plus a per-device user key (`2022-blake3-aes-256-gcm`) | Low overhead, minimal CPU and battery cost; suited to networks that only block known VPN signatures. |
| Hysteria 2 Salamander | UDP 9444 | As Hysteria 2, plus an obfuscation key | Removes QUIC's recognisable framing, for networks that block QUIC but allow UDP. |
| AnyTLS | TCP 443 (SNI router, random name under the main one) | Per-device password; Let's Encrypt certificate (main name's wildcard) | The post-quantum transport over TCP: TLS 1.3 restricted to X25519MLKEM768, so a client that offers only classical key exchange is refused. For networks that block UDP. The random name is covered by the wildcard and so never appears in Certificate Transparency logs. |
| VMess over WebSocket + TLS | TCP 443 through a CDN | Per-device UUID; secret path | Backup route that does not reveal or depend on the server's address. |
| WireGuard | UDP 51820, or TCP 8080 via wstunnel | Per-device peer key and pre-shared key | Simple and efficient; selectable inside the Fortress profiles (`wg`, `wg-tcp`), where sing-box runs it as a userspace endpoint, and compatible with the standard WireGuard apps. The per-device pre-shared key is mixed into every handshake, which protects recorded traffic against a future break of X25519. Picked by hand, or by `quantum-safe` as its last resort: never in `auto` or `stealth`, and a Windows profile contains only the chosen variant, so one device key is never used by two endpoints at once. Phone profiles carry `wg` without a keepalive, so nothing is sent unless it is picked. For `wg-tcp`, the Windows client runs its wstunnel service, which dials the server by address (the name only as TLS SNI, certificate verified) so Full mode never needs DNS to build its own carrier; sing-box reaches it on `127.0.0.1` through the loopback interface. The app profiles route `0.0.0.0/0` **and** `::/0` into the tunnel, with a private /128 IPv6 address from `fdfe:dcba:9876:8::/64`: when the server has IPv6, it forwards and translates that IPv6; when not, it forwards none, so on dual-stack networks IPv6 is black-holed instead of leaking. Either way address selection (a private source ranks below IPv4 for public destinations) keeps applications on IPv4 for dual-stack sites. Over wstunnel, the server's own address is excluded from the IPv4 routes so the TCP carrier stays outside the tunnel. |

**Choosing the Reality target.** A borrowed site must support TLS 1.3, X25519 and HTTP/2, have a trusted certificate, and be close to the server: Reality contacts it for every new connection, so its latency is added to each one. A famous name served from an unrelated cloud address is an easy mismatch for a censor to spot, so there is no default target. `check-reality-target.sh` validates a candidate from the server and reports its distance before any change is made.

**Automatic selection.** Each client profile contains a `pq-fastest` `urltest` group that measures the post-quantum, forward-secret transports (the three QUIC transports over UDP and AnyTLS over TCP) once a minute and uses the fastest working one, so a network that blocks UDP still gets a post-quantum route. `auto` is a priority list on top of it: `pq-fastest`, then VLESS-Reality, then the backup route (a `urltest` whose tolerance exceeds any real delay, so it keeps the first member that works rather than the fastest). `quantum-safe` is the same priority list with only `pq-fastest` and then WireGuard (post-quantum through its pre-shared key), never a classical transport. Shadowsocks-2022, which has one fixed key, is picked by hand only. A `selector` offers `auto`, `stealth` (VLESS-Reality, then the backup route only), `quantum-safe` or a single transport; it starts on `quantum-safe` (owner's choice, 2026-12-08), so without a choice by hand no classical or fixed-key transport is ever used.

**Returning to post-quantum after a fallback.** sing-box's `urltest` keeps its current member while that member works, so after one failed check of `pq-fastest` the `auto` group can stay on VLESS-Reality long after the post-quantum transports recover. Phones pick again at every reconnect. On Windows, the per-user watchdog corrects it without restarting anything: the Windows `proxy` selector also offers `pq-fastest`, and when `auto` sits on a classical member while `pq-fastest` answers two checks in a row, the watchdog switches the selector to `pq-fastest` through the local sing-box API; after two failed checks it switches back to `auto`, so the fallback is never lost. Each move is logged per user.

### 3.5 DNS pipeline
- **One resolver address.** Every tunnel uses the same DNS address, `10.255.255.53`, a virtual IP on the server answered by AdGuard Home.
- **Filtering.** AdGuard applies its block lists (ads, trackers, malware, phishing, abused domain endings, DNS rebinding protection) and answers blocked names with `0.0.0.0`. The query log and statistics are disabled, so nothing about individual lookups is stored; if the dashboard switches them on, a watcher turns them off again within seconds, restarts AdGuard and deletes their files.
- **Upstreams.** Unanswered queries go, encrypted, to the configured upstream services (DoH for the presets; DoT, DoQ or HTTP/3 for custom ones). In the default `spread` mode each query goes to **one** of them, so no single service sees the full browsing history. No EDNS client subnet is sent, so upstreams learn only the server's address. Alternatively, `recursive` mode runs Unbound on loopback with DNSSEC and QNAME minimisation, using no third-party DNS service (Cloudflare stays as a fallback for when Unbound does not answer). Presets are limited to services measured to agree on X25519MLKEM768 (cloudflare, adguard, nextdns, google; default the first three); bootstrap and fallback likewise.
- **Integrity.** DNSSEC validation is enabled; answers with broken signatures are refused (`SERVFAIL`).
- **Public Fortress DNS (optional).** On its own name, AdGuard offers DoH (HTTP/2 and HTTP/3), DoT and DoQ to registered devices only. Each device has a client ID carried in the DoH path or the DoT/DoQ server name. Unknown or missing IDs receive `REFUSED`. TLS 1.2+ with forward-secret ciphers only (TLS 1.3 with X25519MLKEM768 for current clients); repeated failed logins block the source address.

### 3.6 Certificates
Certificates are obtained through ACME DNS-01 with lego, so no HTTP listener is needed. Keys are ECDSA P-256, pinned with `--key-type ec256` (newer lego defaults to P-384, which only makes handshakes larger). A timer attempts renewal twice a day (renewing 30 days before expiry). A deploy hook re-stages the new certificate into RAM and re-seals the vault.

**Cryptographic posture.** No RSA is used: certificates are ECDSA P-256; data ciphers are AES-GCM or ChaCha20-Poly1305. Key exchange was measured per endpoint by offering only the post-quantum hybrid X25519MLKEM768 and by capturing the handshakes: the QUIC transports, AnyTLS, AdGuard's DoT/DoH, wstunnel and the CloudFront edge negotiate it. Where only Fortress's own apps connect it is required: TUIC, AnyTLS and the portal (`portal_pq_only`, on Ubuntu 26.04's OpenSSL 3.5) refuse a client that offers only X25519, and `ssh_pq_only` can do the same for SSH. SSH from the Python tools uses `mlkem768x25519-sha256` (added to paramiko in `tools/ssh_pq_kex.py`, verified against OpenSSH 10.2 including rekeying). On the reference server (Ubuntu 26.04) classic X25519 therefore remains only for VLESS-Reality, whose client offers only X25519; on Ubuntu 24.04 the portal and SSH are classic too (OpenSSL 3.0 has no ML-KEM, OpenSSH 9.6 offers only `sntrup761x25519`). WireGuard is protected by its per-device pre-shared key; Shadowsocks-2022 and the VMess layer use pre-shared symmetric keys without forward secrecy, so their protection depends on how the keys were delivered. AdGuard Home and wstunnel offer no setting to refuse TLS 1.2 (with it, RSA key exchange is refused everywhere; AdGuard's `override_tls_ciphers` limits it to ECDHE with AES-GCM or ChaCha20, as wstunnel's rustls already does); it stays for older resolvers (Android 9 Private DNS, routers), current clients negotiate TLS 1.3, and TLS 1.3's downgrade sentinel prevents forcing them down. The only RSA certificate in any path is CloudFront's own on the optional backup route.

**Waiting on other projects.** Signatures are classical everywhere (ECDSA certificates, Ed25519 SSH host keys, Reality's X25519 authentication). They matter only while a connection is being made, so a future quantum computer cannot use them against recorded traffic, but they are the next step. Each one waits on a release outside this project: ML-KEM Reality in sing-box; post-quantum SSH host keys (`ssh-mldsa44-ed25519`, OpenSSH 10.6, not yet in Ubuntu 26.04 or OpenSSH for Windows); post-quantum key exchange on CloudFront's connection to the origin; and post-quantum certificates from a public CA (Let's Encrypt plans them for 2027). The project's own code needs no change before then.

### 3.7 Portal and provisioning
The portal on TCP 8443 shows a neutral decoy page to everyone. Each device's secret token opens that device's page, which offers:
- sing-box profiles for Full and Traffic mode, plus a variant for older cores;
- a NekoBox subscription and a WireGuard configuration;
- QR codes rendered offline, and the device's Fortress DNS addresses.

Tokens are 256-bit, compared in constant time; failed attempts are rate-limited per source, and every TLS handshake has its own thread and time limit. TLS 1.3 only, with no session tickets, so every connection does its own key exchange. A `format=params` view gives the Windows client its own current parameters, which its daily refresh uses after a key rotation.

### 3.8 Devices
Every device has an independent credential set: a VLESS/TUIC UUID, Hysteria 2 and TUIC passwords, a Shadowsocks user key, a WireGuard peer and address, a portal token and a DNS client ID. A second set, `<device>-traffic`, lets Traffic mode optionally send its DNS through the tunnel to a public resolver. `fortressctl device remove` revokes all of them at once. WireGuard peers are changed in place, so other WireGuard devices stay connected.

### 3.9 Backup route through a CDN
When a network blocks the server's IP address, every direct transport fails at once. In that case the backup route connects to a CDN edge instead:
1. The client opens TLS to the CDN's hostname and requests a WebSocket on a secret path.
2. The CDN opens a new HTTPS connection to the server's main name.
3. The SNI router hands it to a loopback VMess inbound, which checks the path and the device's credentials.

The CDN holds no secret and sees only encrypted VMess, never the destinations. CloudFront was chosen because its free plan and acceptable-use policy permit this use. Cloudflare's self-serve terms explicitly prohibit VPN and proxy use, so deploy warns about Cloudflare hostnames.

---

## 4. Windows client

### 4.1 Components
| Component | Responsibility |
| --- | --- |
| `fortress.ps1` | The single implementation of every state change: install, modes, protocol choice, kill switch, restore, uninstall. |
| `FortressSingBox` service (WinSW) | Runs sing-box; restarts it 2 seconds after any exit, for every consecutive failure. |
| SYSTEM scheduled tasks (`\SovereignFortress\`) | One fixed task per mode and per protocol choice, so a standard user can switch without elevation, and no arbitrary command can be passed through. |
| `autostart` task | Starts the chosen mode at boot, before logon, and supervises it afterwards. |
| `watchdog` task (per user) | Warns the logged-on user if the tunnel stays down, and steers `auto` back to the post-quantum transports after a fallback (section 3.4). |
| `refresh` task (daily) | Fetches this PC's current parameters from the portal over post-quantum TLS (`sing-box tools fetch`, connecting to the server's known address so the name is never looked up, also in Off), checks that the server identity it pins (domain, address, subscription token, ports) is unchanged, and restarts the running mode with them; if they do not connect, the previous parameters are put back. |
| `fortress_app.py` | The Fortress window. It reads a public status file and the local sing-box API (loopback, random secret), and triggers the same tasks. |

### 4.2 Modes and exact restore
Before a mode first changes anything, the client records the PC's network state:
- interface DNS servers (IPv4 and IPv6);
- Windows DoH server entries and per-adapter DoH settings;
- browser DNS-over-HTTPS policies (Chrome, Edge, Brave, Firefox);
- firewall profile defaults;
- whether a local DNS filter such as YogaDNS is running.

Switching between modes never re-records over that snapshot. **Off** restores it exactly and starts paused DNS programs again only if they were running before.

| Mode | Tunnel | DNS | Changes to the PC |
| --- | --- | --- | --- |
| Full | Up | Hijacked inside the tunnel to Fortress AdGuard over DoT | DNS settings, browser policies, local DNS filters paused |
| Traffic | Up | Untouched; DNS leaves from the PC's own connection | None |
| DNS-only | Down | Windows' native DoH to Fortress DNS with the device's ID; verified by resolving a known blocked name | DNS settings, browser policies, local DNS filters paused |
| Off | Down | Original | Restored |

A mode switch can never leave the PC offline: a mode that fails to come up is rolled back to Off, and a protocol choice that does not connect reverts to the previous choice.

### 4.3 Routing rules of the Full-mode profile
Rule order matters; each rule is placed where it is for a reason:

1. **IPv6 is rejected first** (except DNS ports), before any sniffing, unless the server carries IPv6. The connection fails while it is being set up, so applications fall back to IPv4 at once instead of hanging or failing later. When the server has IPv6, this rule is left out and IPv6 goes through the tunnel like IPv4, resolved with `prefer_ipv4`.
2. **Protocol sniffing** on port 443 (with a one-second window, so slow ClientHellos are still read) and on every other port.
3. **DNS on any port 53 is hijacked** to sing-box's DNS client, which forwards it over DoT through the tunnel to the DNS VIP. Hard-coded resolvers are therefore captured.
4. **The server's own address goes direct**, so SSH, unlock and the portal keep working, and the server never sees tunnel traffic addressed to itself.
5. **The DNS VIP goes through the tunnel.**
6. **Port 853 is rejected** (DoT/DoQ to other resolvers).
7. **Public DoH services are rejected** in three independent ways:
   - **by name resolution:** a DNS rule answers their names with `NXDOMAIN`, so a browser's own DoH cannot even start;
   - **by TLS server name**, matched by sniffing;
   - **by address** on port 443.

   TLS-name matching alone was observed to miss an occasional connection under load. Refusing the lookup closes that gap.
8. **Private destinations go direct** (local network).
9. **Everything else goes through the tunnel.**

In Traffic mode the same building blocks are used in the opposite sense: DNS traffic, the DoH services and the PC's DNS programs are routed **direct**, so DNS behaves exactly as without the VPN, while everything else is tunnelled.

### 4.4 Kill switch
The kill switch is armed by default (`killswitch off` disarms it). When armed, it is active only while Full or Traffic mode is on; a start puts it up before the tunnel starts, so nothing leaves outside the tunnel during the start. It sets Windows Firewall's default outbound action to **Block** on all profiles and allows only:
- `sing-box.exe` and `wstunnel.exe`;
- the tunnel: its own addresses (`172.19.0.0/30`, `fdfe:dcba:9876::/126`), which Windows accepts before the adapter exists, and the interface `fortress0` once it does;
- local-network ranges, link-local discovery and DHCP.

Windows Firewall gives block rules precedence over allow rules. Using "default block + allow list" rather than explicit block rules means that no other program can bypass the tunnel, even while the core restarts. When the rule set changes, new rules are added before old ones are removed, so there is no unprotected gap. The previous firewall defaults are restored on Off.

An allow list cannot stop a program that Windows Firewall already allows by a rule of its own (store apps, some services, Windows' DNS client through "Core Networking - DNS"): seen live while Full started. Full mode therefore adds a **block** rule (block beats allow) scoped to the physical adapters (`Get-NetAdapter -Physical`) whose remote addresses are the exact complement of the server's IPv4, private, CGNAT, link-local, loopback, multicast/reserved ranges and the adapters' own subnets (IPv4 and IPv6). Full sends nothing else out of the card (its only `direct` routes are the server and private ranges), so the tunnel is unaffected. It is left out in Traffic mode, whose DNS leaves by design, while the choice can use the backup route (CDN addresses unknown in advance), and when no physical adapter exists (a block rule without an interface would also hit the tunnel).

The default block applies to new flows only; a TCP connection opened before the start keeps leaving by the physical adapter (Windows' strong host model keeps its source address). The start resets every IPv4 TCP connection whose local address is not the tunnel's, except local-network peers, the server's own address and the tunnel programs (`SetTcpEntry` with state `DELETE_TCB`): right after the network-card block goes up (programs cannot reconnect around it; measured: without that block, programs with allow rules of their own reconnected outside at once), and again once the tunnel works. Full on a direct choice keeps that block; Traffic and the backup-route choices have it only until the tunnel adapter is up (Traffic's leaves ports 53/853 and the DoH-provider addresses open; the backup route keeps nothing extra and reaches the CDN once the block is lifted, looking its name up in Full only over post-quantum DoH to 1.1.1.1, in Traffic with the device's own DNS). Existing UDP flows are stopped by the default block (measured). Windows offers no reset call for IPv6 TCP; in Full the network-card block stops those flows. The count goes to the start-up log.

### 4.5 Start-up and self-healing
The `autostart` task runs at boot as SYSTEM, waits for a physical network adapter to be up, and starts the last chosen mode. It then checks the mode every 10 seconds:
- **After three failed checks in a row**, it restarts the tunnel, at most once a minute. The kill switch stays armed meanwhile.
- **If a start fails**, it retries after 10 seconds, then backs off to once a minute. The device has its normal connection in between unless the kill switch is armed; then the block stays and the mode stays chosen until the tunnel works or the user chooses Off.
- **To reduce false alarms**, the user-facing warning is suppressed for the first minutes after boot, while the network settles.

Choosing Off ends supervision, so Windows starts clean and another VPN or DNS tool can take over. A per-PC mutex serialises the boot task and user actions, so a manual Off can never lose a race with an automatic start.

### 4.6 Hooks
Integration with other software on a particular PC is provided by optional PowerShell hook files kept next to the user's settings, outside the project, for example to pause another VPN client while Full mode runs. Fortress itself never stops other programs; it detects other VPN adapters and reports them.

---

## 5. Mobile clients
Phones use the official sing-box app (or NekoBox / WireGuard) with profiles downloaded from the device's portal page. The Full-mode profile has the same routing and DNS rules as Windows, including the refusal of public DoH lookups, so Android's "Private DNS" or a browser's secure-DNS setting cannot route around Fortress DNS. A profile variant without newer-only fields is served for sing-box 1.12–1.13 cores.

---

## 6. Threat model

**Assets:** browsing destinations and DNS queries; the user's network address and location; VPN and DNS credentials; the integrity of DNS answers.

| Adversary | Capability | Mitigation |
| --- | --- | --- |
| Local network operator, ISP or campus | Observes and filters traffic, blocks known VPN protocols, injects or blocks DNS | Encrypted tunnel; Reality mimicry of a popular site; multiple transports with automatic failover; CDN backup route; all DNS encrypted and captured inside the tunnel |
| Active prober | Connects to the server to identify it | Reality proxies unauthenticated clients to the real site; Hysteria answers as a web server; the portal shows a decoy; no plaintext service exposed |
| Upstream DNS services | See queried names | One service per query (`spread`) or none except a Cloudflare fallback (`recursive`); no client subnet; they see only the server's address |
| Websites and trackers | Observe the client address; tracking domains | Only the server address is visible; tracker and malware domains blocked at DNS |
| Someone with a copy of the server disk | Reads stored data | Only the encrypted vault is stored; no swap or core dumps; secrets live in RAM |
| Lost or stolen device | Holds valid credentials | Per-device credentials, revocable individually without affecting other devices |
| Local software on the client | Ignores system DNS or picks another interface | DNS hijack, DoH/DoT refusal, `strict_route`, IPv6 refusal, kill switch |

**Out of scope:**
- **Anonymity.** The server is used by one person, so its address identifies that person to anyone who links it to them. Commercial VPNs offer a crowd, and Tor offers stronger anonymity.
- **Application-layer identification:** accounts, cookies and browser fingerprinting.
- **The hosting provider, or legal compulsion of it.** It can observe traffic leaving the server; unencrypted (HTTP) content is readable there.
- **A compromised client device.**

---

## 7. Design decisions and alternatives considered

| Decision | Alternatives considered | Rationale |
| --- | --- | --- |
| Self-hosted single server | Commercial VPN; Tor | Full control, no third-party logging policy to trust, and no shared IP reputation (shared VPN addresses are widely blocked), at the cost of anonymity (section 6). |
| sing-box as the only tunnel core | Xray, separate per-protocol servers | One audited codebase and configuration language on server, Windows, Android and iOS; native TUN with DNS hijacking; all required transports. |
| Reality as the primary transport | Own-domain TLS (VLESS/Trojan with a certificate), plain WireGuard | An own domain links the traffic to a name and certificate under the owner's control; WireGuard has a recognisable handshake. Reality presents a genuine third-party handshake. |
| Several transports with automatic failover | A single "best" protocol | Networks differ: QUIC may be blocked, TCP may be slow, an address may be blocked. Measuring every minute picks what works now. |
| CDN backup route on CloudFront | Cloudflare; domain fronting; a second VPS | Cloudflare's terms prohibit VPN use; domain fronting is no longer supported by major CDNs; a second VPS doubles cost and management. |
| Secrets only in RAM, manual unlock by default | Secrets on disk with file permissions; full-disk encryption | Disk images and snapshots of cloud VMs are outside the user's control. Provider-side full-disk encryption does not protect against the provider. |
| AdGuard Home | Pi-hole, Blocky, Unbound alone | Native DoH, DoT and DoQ server support with per-client IDs, encrypted upstreams, DNSSEC and filtering in one small binary. |
| One upstream per query | Parallel or fastest-upstream modes | Parallel modes send every query to every service, which gives each of them the full history. |
| DNS-01 certificates | HTTP-01 | No port 80 listener or web server is needed, and wildcard names for DNS client IDs are possible. |
| IPv6 inside the tunnel only when the server has its own IPv6 address, refused otherwise | Always IPv4 only, or IPv6 through translation of a shared address | IPv6-only sites work and leave from the server's own address; without one, refusal at connection setup guarantees no IPv6 leak and keeps IPv6-preferring applications fast. |
| Exact-snapshot restore on the client | Resetting to defaults | Users have custom DNS setups (DNS apps, browser secure DNS); resetting would silently break them. |
| SYSTEM scheduled tasks for mode switches | A privileged background service with an IPC API | Fixed, parameter-free tasks expose no command surface to unprivileged users and need no listening socket. |
| Python for tools and verification | PowerShell, curl | Runs on Windows and Linux alike, and keeps working where endpoint security blocks scripting hosts from the network. |
| Kill switch as default-block policy | Explicit block rules per adapter | Windows Firewall's rule precedence makes block rules override allow rules; a default-block policy with an allow list is the only form that lets the tunnel through while stopping everything else. |

---

## 8. Failure handling

| Failure | Behaviour |
| --- | --- |
| Tunnel core crashes | The service restarts it after 2 s (every time); with the kill switch armed, nothing leaves the PC meanwhile. |
| Current transport blocked or degraded | Automatic selection moves to the fastest working transport within a minute. |
| Post-quantum transports recover after a fallback | On Windows the watchdog moves `auto` back to them once they answer twice; phones move back at the next reconnect. |
| Keys rotated on the server | The old keys keep working for 14 days; the Windows refresh task and the phone app's profile auto-update fetch the new ones; a refresh that does not connect is undone. |
| Server address blocked | The backup route through the CDN carries the connection (when enabled). |
| Mode fails to start | Rolled back to Off; retried by the start-up task with back-off if it was the boot mode. |
| Protocol choice does not connect | The previous choice is restored. |
| Network not yet available at boot | Start is deferred until a physical adapter is up. |
| Server reboot | Services stay stopped until the vault is unlocked; with the kill switch on, a Full-mode PC has no internet until then. The unlock tool turns the VPN off, unlocks, then restores the mode. |
| Server address changes | DuckDNS follows the new address; every transport dials the IP (no lookup outside the tunnel), so only the CDN backup route keeps working; `fortressctl status` warns that profiles need re-syncing. |
| Certificate near expiry | Renewed automatically 30 days before expiry; the vault is re-sealed. |
| Re-running deploy | Idempotent: all keys and settings are kept; settings clients depend on change only with explicit confirmation. |

---

## 9. Verification strategy

- **Offline suite** (`tests/test_offline_suite.py`, run in CI on every push):
  - renders every server and client configuration and checks it with the real `sing-box check` and AdGuard `--check-config`;
  - tests the vault, the portal, the rule order of every profile and the Windows mode logic;
  - runs a real sing-box client and server through a CDN-like relay on localhost.

  The suite runs on Windows and Linux; tests that need Windows PowerShell skip where it does not exist, and a test enforces that they all do. CI also runs the privacy gate, shellcheck and gitleaks, and a separate workflow runs CodeQL, Bandit, Semgrep, zizmor, pip-audit, govulncheck on the pinned Go binaries and the OpenSSF Scorecard (results in the repository's Security tab).
- **Network-namespace labs** (`tests/lab_*.sh`, Linux, root): the public DNS hardening (including forged forwarding headers), the firewall migration and per-device logins, run with the real programs in throwaway namespaces.
- **Live verification** (`tests/verify_live.py`):
  - **Server, from outside:** listeners, certificates, decoy, subscriptions, every Fortress DNS protocol with valid, invalid and missing client IDs, old TLS versions, the backup route and a slow-client flood.
  - **Windows client, per mode:** exit address, WebRTC/STUN, IPv6, ad blocking, DNS capture, refusal of DoT and DoH, concurrent lookups, the Traffic-mode DNS matrix compared against a baseline taken without the VPN, DNS-only through the loopback forwarder, and exact restore on Off.
- **Release checks on a real PC:**
  - DNSSEC rejection and absence of client-subnet data;
  - every mode × transport combination;
  - three consecutive core crashes with the kill switch armed (no packet leaves the physical adapter; the core is back within 5 seconds);
  - start-up after a restart in every mode, and throughput in each mode.
- **Repository hygiene:** a pre-commit privacy check refuses secrets, tokens, keys and personal paths.

---

## 10. Known limitations
- **Reached over IPv4.** IPv6 runs inside the tunnels only; the VPN cannot connect from an IPv6-only network.
- **One exit address.** All devices share the server's single address, which is not anonymous (section 6).
- **Throughput is bounded by the VM's network allocation.** On free-tier instances this is typically tens of megabits per second; encryption is not the bottleneck.
- **CDN limits and blocking.** The backup route is subject to the CDN's free-plan allowance, and some networks block `cloudfront.net` hostnames; a custom domain on the CDN avoids the latter.
- **Classic key exchange in one place.** On Ubuntu 26.04 only VLESS-Reality uses X25519 without a post-quantum component; on Ubuntu 24.04 the portal and SSH from the Python tools do too (section 3.6). Profiles start on `quantum-safe`, which never uses it; `auto`, picked by hand, uses VLESS-Reality only when no post-quantum transport works.
- **Classical signatures.** Certificates, SSH host keys and Reality's authentication are classical until the releases listed in section 3.6 exist. This is not a "record now, decrypt later" risk.
- **Manual unlock.** With the default unlock mode, an unattended server reboot interrupts service until someone unlocks the vault.
