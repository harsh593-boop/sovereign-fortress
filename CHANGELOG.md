# Changelog

## v3.0.0 (unreleased, branch `v3-hardening`)

### Upgrading from v2
Run `deploy.sh` again with the same arguments: every key is kept. Afterwards:
- Re-sync every client. The Windows PC and the existing profiles keep working, because the device `pc` inherits the old shared logins, but SS-2022 is now multi-user and needs the new profile, Full mode needs the DNS VIP, and Fortress DNS needs its own certificate name.
- Note the AdGuard admin login printed once by the first v3 deploy.
- After any reboot the vault must be unlocked: `sudo fortressctl unlock`.
- Open the new ports in the cloud firewall if you turn on Fortress DNS.

### Security
- The Windows kill switch is on by default while Full or Traffic is on; only `fortress.ps1 killswitch off` disarms it. An install that already chose `off` keeps it.
- Windows: TCP connections opened before Full or Traffic started no longer keep sending outside the tunnel (a packet capture on the Wi-Fi card showed them). Once the tunnel works, every IPv4 TCP connection outside it is reset, so programs reconnect through the tunnel; IPv6 TCP and UDP sockets opened before the start are not reset (UDP flows are stopped by the block). The start-up log records how many were reset.
- Windows: a start on `quantum-safe` (or any choice other than `auto`, `stealth` and `cdn-vmess`) no longer looks the backup relay's name up outside the tunnel nor opens a VMess test connection through the CDN. sing-box tests every automatic group when it starts, chosen or not, so the backup route is in `auto` and `stealth` only while one of those choices is made (a protocol switch renders the profile again); it stays in the picker.
- Every transport dials the server's IP, so a device never looks the server's name up outside the tunnel; the name is only the TLS server name. The Windows daily key refresh connects to the known address too (it also runs in Off). Re-sync the PC and phones after the deploy.
- Strict logless: AdGuard's query log and statistics are always off (dashboard switches are no longer kept, and one switched on is turned off again within seconds, with its files deleted); journald keeps only warnings and errors and feeds no syslog (its drop-in now sorts after systemd's own `syslog.conf`), and what it held before is cleared; sshd logs nothing; old login records are deleted and `wtmp`, `btmp` and `lastlog` become links to `/dev/null`; old AdGuard log files are deleted at every deploy and unlock.
- Profiles start on `quantum-safe` (Windows, phones, `fortress.toml` without a choice, and as the fallback for a choice a profile lacks): only post-quantum routes, then WireGuard with its pre-shared key. `auto`, which falls back to VLESS-Reality and the backup route, is picked by hand. A PC with a saved choice keeps it.
- The kernel's connection table forgets an idle TCP connection after 1 hour instead of 5 days (sing-box's TCP keepalives keep tunnels up); a daily timer deletes rotated OS logs, an old certbot's logs and sysstat's history, and sysstat is turned off.
- No default resolver profile anywhere (no one else's NextDNS ID).
- The portal does each TLS handshake in its own thread with timeouts; connections and failures are bounded.
- The SSH host key is verified (pinned fingerprint or known_hosts) before any authentication.
- The vault passphrase never travels on a command line: stdin over SSH, an environment variable inside the deploy (not passed to other accounts), or a root-only file in keyfile mode.
- No login factors are stored or parsed from notes: `fortress.toml` holds the SSH settings, the passphrase lives in the OS keyring, the SSH user may run only `fortressctl` through sudo, and `requirements.txt` lists the client's Python packages.
- The privacy checker holds detectors only; owner-specific strings live in a local, ignored deny list.
- Windows client secrets are readable by SYSTEM and Administrators only.
- `route_localnet` is off; no packets for 127.0.0.0/8 from other interfaces.
- The AdGuard admin page needs a generated login (bcrypt, cost 12), shown once.
- One system account per service, each with only its own files; the master secrets are root-only.
- Tunnel clients cannot reach private, special-purpose or metadata addresses or the server itself (except its own DNS and portal ports, reached via loopback); clients reach their own server outside the tunnel.
- wstunnel accepts only a secret WebSocket upgrade path.
- Hysteria 2 inbounds answer probes as an ordinary web page.
- No borrowed default Reality target; the target is checked from the server before anything changes.
- WireGuard has a per-device pre-shared key (256 random bits) on both ends and in every profile, mixed into each handshake: post-quantum protection for recorded WireGuard traffic. Existing devices get one at the next deploy; re-import WireGuard profiles (and re-sync the PC) to use it.
- The portal accepts TLS 1.3 only, and issues no session tickets, so every connection does its own key exchange (forward secrecy per connection).
- Fortress DNS (DoT and DoH) limits TLS 1.2 to ECDHE with AES-GCM or ChaCha20; the old CBC suites are refused (`override_tls_ciphers`). The live checks test it.
- A `quantum-safe` protocol choice (phones and Windows): the fastest of Hysteria 2, TUIC and Salamander, the protocols with post-quantum key exchange and forward secrecy. The Windows window shows the protection of the protocol in use.
- A post-quantum route over TCP: AnyTLS on TCP 443 under a random name below the main one, with the server's own certificate, accepting only X25519MLKEM768 (a classical-only client gets no connection). On by default (`pq_tcp`); per-device passwords, rotated with `sudo fortressctl rotate anytls`. The main certificate now includes the main name's wildcard, ordered again at once on a server whose certificate lacks it.
- The portal, which hands out every key, accepts only X25519MLKEM768 (`portal_pq_only`, default on; applied through the portal's own OpenSSL settings where the server has OpenSSL 3.5, checked by a real handshake after each deploy and undone if it fails). Python with OpenSSL 3.0 can no longer fetch from it; the live checks and `fortress_sync.py --portal-url` say so and need Python 3.14.6 or newer.
- Post-quantum required where only Fortress's apps connect: TUIC refuses a client without X25519MLKEM768 (`pq_quic_only`, default on; sing-box's Hysteria 2 server ignores the setting, measured, though it agrees on X25519MLKEM768 with every sing-box). `ssh_pq_only` (off by default) makes SSH accept only post-quantum key exchange, tested by `sshd -t` before the reload and skipped on an OpenSSH without ML-KEM. The live checks read the Hysteria 2 and TUIC handshakes on the wire (`tests/quic_kex_probe.py`).
- `auto` is post-quantum first: the fastest of Hysteria 2, TUIC, Salamander and AnyTLS that works on the network, UDP or TCP; VLESS-Reality and the backup route only when none of them gets through, and the Windows window then says the connection is not post-quantum. `quantum-safe` uses the same post-quantum protocols, AnyTLS included, so it works where UDP is blocked, and WireGuard (pre-shared key) as its last resort; never anything that is not post-quantum.
- The SSH tools offer the post-quantum `mlkem768x25519-sha256` key exchange first (`tools/ssh_pq_kex.py`, checked against OpenSSH 10.2). It is used with OpenSSH 9.9 or newer on the server (Ubuntu 26.04); older servers still get curve25519.
- The vault's key comes from the passphrase through Argon2id (64 MiB, 3 passes, 4 lanes) instead of PBKDF2. A PBKDF2 vault still opens; the next deploy re-seals it with Argon2id. The parameters are stored in the authenticated header, and absurd ones are refused before any work.
- New portal and DoH tokens are 256-bit (existing devices keep theirs until `sudo fortressctl rotate tokens`).
- Every pinned download is checked against SHA-256 and SHA-512 (server, Windows client and CI). `tools/bump_versions.py` checks each release against GitHub's digest and its signed build provenance (sing-box, lego) or signed release (wstunnel), and AdGuard Home against AdGuard's own site, before pinning it.
- On Windows, `auto` no longer stays on VLESS-Reality (not post-quantum) after one failed check of the post-quantum routes: sing-box keeps a fallback until it fails itself, so the watchdog moves `auto` back to the post-quantum routes once they answer twice, and back to the fallback after two failures.
- sing-box 1.14.8 and lego 5.9.0. Certificates keep P-256 keys (`--key-type ec256`), since lego 5.9 made P-384 its default.
- The live DNS checks read the A record in the answer section instead of the reply's last bytes, which broke when replies gained an EDNS record.
- Independent automated security scanning (`.github/workflows/security.yml`): CodeQL, Bandit, Semgrep, zizmor (the workflows), pip-audit (Python dependencies), govulncheck (the exact pinned sing-box, lego and AdGuard Home builds) and the OpenSSF Scorecard on every push and weekly, every action pinned to a commit, results kept in the repository's Security tab.
- Downloads accept only `https://` URLs; the vault's key check no longer relies on an `assert` (skipped under `python -O`); the AdGuard update's DNS check uses a random ID from `secrets`.
- The Python packages' minimum versions are now tested versions with no known vulnerability (certifi 2026.10.18 or newer drops root certificates whose CA keys were compromised), and the CI workflow's actions are pinned to commits like the scanning workflow's.
- Tests that need Windows PowerShell skip where it does not exist (Linux CI), and a test makes sure every such test does.
- A full review, and fixes for what it found:
  - Root never follows a link inside a service's own folder in RAM. It writes through a fresh temporary file, sets owner and mode on the open file, and removes links on a RAM purge instead of following them. So a hijacked AdGuard or nginx cannot make root overwrite or take over a file elsewhere. AdGuard's config check at deploy runs as AdGuard's own account.
  - Tunnel clients cannot reach the server's own services by naming them with a domain. sing-box resolves domains before its address rules, and the firewall refuses sing-box's own connections to loopback (except the routed ports), private and metadata ranges. WireGuard peers reach only DNS and the public service ports, never SSH. Plain DNS (53) and AdGuard's plain HTTP port (3001) are dropped from outside even if another tool opens them. IPv6 SSH is rate-limited like IPv4.
  - One vault change at a time (a lock), each seal with its own temporary file written to disk before the rename. A manual `rotate` of UUIDs or WireGuard revokes the keys a scheduled rotation left working. Only the newest five vault backups are kept. The server address, Reality name and NextDNS ID are validated.
  - The portal ends any connection that is not answered within 30 seconds (slow-sending clients can no longer hold its slots). Redirects may not leave HTTPS. An error never echoes the subscription token.
  - The vault passphrase no longer reaches another account's environment during a deploy.
  - Windows:
    - With the kill switch on, a Full or Traffic start that fails keeps blocking until the tunnel works or Off is chosen. Before, the normal connection came back.
    - Any step that fails after the old tunnel stopped takes the same way back.
    - A failed switch away from DNS-only puts DNS-only back.
    - Install refuses a program-data folder that another account created first, and owns its folders as Administrators.
    - The post-quantum steering never overrides a protocol the user chose meanwhile.
    - An empty state file (power loss) no longer breaks the client.
  - The privacy gate also catches public IPv6 addresses, e-mail addresses, cloud and GitHub keys, WireGuard pre-shared keys, YAML and single-quoted secrets, and Unix home paths, and scans the extensionless files too.
  - The live checker says how many checks it skipped.
  - CI runs the root-only certificate test as root, and Ruff and PSScriptAnalyzer join the scanners.
- Fixes for what GitHub's code scanners found:
  - WireGuard peers reach nothing on the server over IPv6 either (SSH included), as over IPv4.
  - The firewall's one-time move to its own chains deletes old rules from the built-in chains only on a server the old version ran on. On a fresh server, rules someone else put there are left alone.
  - A deploy stops if disk swap cannot be turned off, instead of carrying on with secrets that could be written to disk.
  - The portal reads at most 16 KB of a request, so many connections sending huge headers cannot exhaust its memory.
  - `fortress_sync.py` writes `params.json` and the rendered profiles owner-only on Linux and macOS.
  - Windows: with the kill switch on, the block goes up before the tunnel starts, so nothing leaves outside the tunnel while it starts. The tunnel is allowed by its own addresses as well as by its adapter, so the block also holds when the adapter is not there yet.
  - The live checker tells a network that filters plain DNS itself (ad names get 0.0.0.0 with the VPN off too) apart from Fortress capturing DNS in Traffic mode, by the client subnet Google sees.
  - Bandit and Ruff are installed from hash-pinned lists. The tests get their own Bandit run without the rules meant for shipped code. A security policy says how to report a problem privately.
  - Dependabot proposes updates to the pinned actions and scanner lists, at most once a month each and only for releases at least a week old.
- Documentation brought up to date: the architecture document now covers Argon2id, key rotation and the Windows refresh, the post-quantum steering, and which post-quantum steps wait on other projects (ML-KEM Reality in sing-box, post-quantum SSH host keys in the distributions, CloudFront's connection to the origin, post-quantum certificates).
- Scheduled key rotation (`key_rotation_days`, off by default): every N days the server gives each device new UUIDs and WireGuard keys, and keeps the previous ones 14 more days. The Windows client's new daily `refresh` task fetches the new keys from the portal and switches to them, falling back to the previous ones if they do not connect; phones use the sing-box app's profile auto-update.
- The live checks report, for each TLS listener (portal, wstunnel, DoT, DoH), whether it agrees on the post-quantum X25519MLKEM768 key exchange, and check that the portal sends no session tickets.
- `auto` uses only protocols with forward secrecy: Shadowsocks-2022 (one fixed key) is picked by hand only.
- Fortress DNS sends no lookup in plain text: AdGuard's bootstrap (which finds the upstreams' addresses) uses DNS over TLS to fixed addresses whose certificates name them, and the fallback is Quad9's main service, which passes no client subnet (ECS) on.
- AdGuard's Safe Browsing is off: it sent part of a hash of every looked-up name to AdGuard. Malware and phishing are blocked from lists this server downloads instead (HaGeZi threat feeds, URLHaus, PhishTank/OpenPhish, the most abused domain endings), plus DNS rebinding protection. The owner can switch one off in the dashboard but not delete it; next to a bigger HaGeZi threat feed the mini one is left out (it would only cost memory).
- The server's own lookups (updates, certificates) use DNS over TLS to Quad9 and Cloudflare, and the firewall refuses plain DNS from its resolver. Deploy keeps this only when the resolver really reports it on and lookups work; otherwise it puts the previous setting back and names any setting file that switched it off.
- AdGuard updates itself (`fortress-agh-update.timer`, daily): only a stable release that GitHub and AdGuard's own site both name, with the same checksum on both, within the installed major version. The new program must accept the current config first and answer with DNSSEC working afterwards; otherwise the previous one is put back. AdGuard's own updater stays off. Pinned at 1.0.1.
- Deploy lets WireGuard read its config from RAM under the AppArmor profiles Ubuntu 25.04 and later ship for `wg` and `wg-quick` (they allow only /etc/wireguard). Deploy also loads the WireGuard kernel module (installing the kernel's extra modules if a cloud kernel lacks it) and prints the log of any service that fails to start.

### Fixes
- Certificates renew twice a day through a timer and a deploy hook that re-seals the vault.
- Sealing is mandatory; after a reboot the services start only after an unlock (manual, TPM or key file).
- Re-running deploy keeps every key, checks the passphrase and settings before changing anything, and waits for unattended-upgrades.
- One DNS address, 10.255.255.53, for every tunnel; AdGuard on port 53; the old port-53 redirects are gone.
- Public DoT/DoQ exist now.
- WireGuard over wstunnel keeps the VPS outside the tunnel; loopback DNS is not rate-limited.
- The Windows client fails closed: sing-box runs as a restarting service, an opt-in kill switch, a tunnel-down warning, and a mode switch that can never leave the PC without internet.
- Browser DoH policies use the names browsers really read, in Full mode only, restored exactly.
- Traffic mode no longer hijacks DNS.
- DuckDNS names follow the server's public address (`duckdns_follow_ip`) with a warning when profiles are out of date; the README explains reserving the IP.
- Compressed RAM swap (zram) instead of disk swap; AdGuard memory capped; `fortressctl status` shows memory use.
- The firewall lives in its own chains, so other rules survive a re-deploy (migration tested in a lab).
- README table of Oracle ingress rules and `tools/oci_open_ports.sh`.
- Native schema-35 AdGuard template; deploy stops on a bad AdGuard config.
- AdGuard uses encrypted upstreams only; the upstreams are a setting, with named presets (Quad9, Mullvad, Cloudflare, Control D by default; also Google, AdGuard, NextDNS, DNS4EU). Each lookup goes to one service only (`dns_resolver = "spread"`), so no DNS service sees all of them; `dns_resolver = "recursive"` runs an own Unbound resolver instead, with no DNS service at all.
- Changes made in AdGuard's dashboard (block lists, rules, blocked services...) are kept in the vault and survive deploys and reboots.
- Hysteria uses BBR instead of fixed rates; failover covers all five transports every minute; the SS-2022 share link is SIP002.
- README rewritten from the real configuration and checked by a test, with a "How it works" part: the big picture, a page visit step by step, DNS in each mode, leak protection, the kill switch, the vault, why each part was chosen, what it protects against and what it does not.
- Full mode does not resolve the public DoH services in `doh-providers.json` (Windows and phone profiles), so a browser's own "secure DNS" cannot start; before, a connection now and then slipped past the TLS-name check.
- WireGuard profiles (direct UDP and over TCP through wstunnel) route all IPv6 into the tunnel as well (`::/0`, with a private IPv6 address), where the server drops it. Before, on a network with IPv6, IPv6 traffic went around WireGuard. Re-import the WireGuard profiles to get it.
- The Windows tunnel core restarts 2 seconds after every crash, the third in a row too, so it is back within about 3 seconds each time.
- Windows starts a mode in seconds instead of minutes: DNS checks with a short overall limit, checks every 10 seconds, a failed start retried after 10 seconds and then up to every minute, and no tunnel-down warning in the first minutes after boot.
- A NextDNS ID once stored on the server is no longer handed to clients; `--nextdns-id none` forgets it.
- Windows: a mode switch that hangs (seen when the laptop slept during one) no longer blocks every later switch. Each service stop and start has a time limit; a switch that makes no progress for 90 s of awake time is ended by the next one, which first puts the kill switch back if a VPN mode was on. A switch that died holding the lock is noticed from its leftover lock record. A waiting switch gives up after 2 minutes with a clear message instead of queueing.
- Fortress DNS lets `api6.ipify.org` and `api64.ipify.org` through (IPv6 address checks the block lists treated as trackers).

### Portability
- PC-specific helpers are the owner's own opt-in hook files, kept outside the project; another VPN adapter is detected and reported instead of killed.
- arm64 and amd64 binaries pinned by version and SHA-256 in `server/binaries.lock`, with `tools/bump_versions.py`.
- Deploy checks for Ubuntu 22.04/24.04/26.04 or Debian 12. Ubuntu 26.04 is recommended: its OpenSSL 3.5 and OpenSSH 10 give the portal and SSH post-quantum key exchange.
- Certificates through any lego DNS provider (`dns_provider`), not only DuckDNS.
- Install guide in the README: requirements, quick start, clients, unlock after reboot, upgrade, uninstall, troubleshooting. Licence: PolyForm Strict 1.0.0 (`LICENSE`, `NOTICE`): source-available, noncommercial use only; commercial or corporate use, redistribution and changes need the owner's written permission. A plain-language legal notice (`DISCLAIMER.md`): no warranty or liability, lawful use only, not advice, AI-assisted work, third-party software.
- Deploy asks for the DuckDNS token instead of taking it as an argument; curl gets it on stdin.
- Every device has its own VPN logins, WireGuard peer, portal page and DNS ID (`fortressctl device add|remove|list`). Adding or removing one changes the WireGuard peers in place, so other WireGuard devices stay connected.
- The portal states the minimum sing-box version and serves a 1.12-compatible variant; the mobile guide covers NekoBox's remote DNS.
- GitHub Actions run the offline suite (with sing-box check and AdGuard check-config), shellcheck and gitleaks.
- IPv4-only behaviour documented.
- No invented ACME contact address.

### Features
- IPv6 through every protocol, WireGuard included, when the VPS has its own public IPv6 address (`ipv6 = "auto"`, the default; `FORTRESS_IPV6=off` keeps IPv4 only). IPv6-only sites load and see the server's IPv6 address over TCP and UDP; clients still reach the server over IPv4. Without an IPv6 address nothing changes: IPv6 is refused inside the tunnel. Re-sync every client, and re-import the WireGuard profiles, to get it.
- One DNS address for every tunnel.
- Full mode sends every DNS lookup to Fortress AdGuard.
- Fortress DNS (DoH, DoT, DoQ, DoH3) on its own name, for registered devices only, usable without the VPN.
- Traffic mode: everything through the VPN except DNS, which works exactly as without it; optional `dns_path = "tunnel"`. IPv6 is refused first, before the sniff rules, so it is refused while the connection is set up: before, the tunnel accepted an IPv6 connection and then closed it, and Chrome's own DNS client (which finds IPv6 addresses in Traffic mode) failed with `ERR_CONNECTION_CLOSED` on such sites, the NextDNS test page among them. Same rule in Full mode and on phones.
- DNS-only mode: no VPN, Windows' own DoH to Fortress DNS; `off` restores the exact previous state.
- Optional backup route for when a censor blocks the server's address: VMess over WebSocket + TLS through a CDN (Amazon CloudFront's Free plan) to the server's main name on TCP 443, where the SNI router hands it to a loopback inbound. Not Cloudflare: its Self-Serve Subscription Agreement (2.2.1(j)) forbids using its services for a VPN, and deploy warns about a Cloudflare name. Off by default (`cdn_host`, `FORTRESS_CDN_HOST`); no new port. It is the last member of every profile's automatic choice (portal JSON and its 1.12 variant, Windows Full and Traffic, a `vmess://` NekoBox link). Each device logs in with its own key, and the CDN sees only encrypted VMess, never the sites you visit; the secret path rotates with `tokens`. Turning it on needs only a re-sync of the clients that should use it.
- Protocol choice: every profile's `proxy` group is a picker with `auto` (fastest, the default), `stealth` (only VLESS-Reality and then the backup route, the two that look like an ordinary HTTPS website) or one protocol. Windows: `fortress.ps1 protocol <choice>` without admin rights, and the previous choice comes back if the new one does not connect. `[client] protocol` in `fortress.toml` sets the default; phones pick in the app or with `&protocol=` on the portal link.
- WireGuard as a protocol choice: `wg` (UDP 51820, phones and Windows) and `wg-tcp` (through wstunnel on TCP 8080, Windows) in the same picker, run by sing-box itself, so Full and Traffic mode, the kill switch and leak protection work with WireGuard too. Picked by hand only, never by `auto` or `stealth`. Windows starts and stops its wstunnel service with the choice; wstunnel connects to the server's address with the name only for TLS, so Full mode never needs DNS to build its own tunnel.
- Fortress starts with Windows: the last mode chosen (Full, Traffic or DNS-only) starts at boot, before anyone logs in, and a start-up task keeps it working (it restarts a tunnel that stops answering, retries a failed start, and keeps YogaDNS paused where the mode needs it). Off ends both, so another tool can take over; `[client] start_on_boot = false` turns it off. Before, every boot started with Fortress off.
- The Fortress window (`client/windows/fortress_app.py`, Start menu → Sovereign Fortress): status, the four modes, the protocol picker with a plain explanation of each choice (the same texts as the portal's "Which protocol?" card) and a connection test, with no admin prompts (it runs `fortress.ps1`'s fixed commands). Windows profiles turn on sing-box's local status API (`127.0.0.1:19190`, random secret readable only by SYSTEM, Administrators and the installing user) so it can show the protocol in use and each protocol's delay.
