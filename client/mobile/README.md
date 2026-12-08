# Mobile Client Setup (Android / iOS)

## Which app
- **sing-box** (official app; Play Store, F-Droid, App Store): recommended. The Full and Traffic profiles are sing-box JSON and need **sing-box 1.14 or newer**. For an app with an older 1.12 or 1.13 core, the portal page has "(1.12)" links with the same profiles minus the one 1.14-only setting.
- **NekoBox for Android**: imports the share links only (see the NekoBox note below).
- **WireGuard** (official app): optional. Plain WireGuard is also a choice inside the sing-box profiles (`wg`), with Full and Traffic mode; prefer that.

## Adding your phone
Every device has its own logins and its own portal page. On the server, `sudo fortressctl device list` shows the phone's page, `https://<domain>:8443/portal/<phone token>`. Open it on the phone (or scan its QR code) and import from its buttons. The profile links themselves are under `/sub/` with the same token (`https://<domain>:8443/sub/<phone token>?...`):
- **sing-box:** `?mode=full&format=singbox` (every DNS lookup through Fortress AdGuard), or `?mode=traffic&format=singbox` (traffic through the VPN; DNS stays as the phone already does it). With `&dns=tunnel` that DNS also travels through the VPN to the same resolver.
- **NekoBox:** the subscription link `?format=nekobox`.
- **WireGuard:** `?format=wg`, or `?format=wg&wstunnel=1` for WireGuard over TCP.

**Protocol:** in the sing-box app, open the `proxy` group and pick `quantum-safe` (the default: only protocols safe against future quantum computers, the fastest of Hysteria 2, TUIC, Salamander (UDP) and AnyTLS (TCP 443) that works, then WireGuard), `auto` (the same, then VLESS-Reality and the backup route, for networks that block all of them), `stealth` (only VLESS-Reality and the backup route, the two that look like an ordinary HTTPS website) or one protocol, `wg` (WireGuard) included. After a fall-back to VLESS-Reality, the app moves back to the post-quantum protocols when you reconnect. WireGuard over TCP needs the wstunnel program, which phones do not run, so it is Windows-only; on a network that blocks UDP, `auto` and `quantum-safe` use AnyTLS. Adding `&protocol=auto` (or `stealth`, or a protocol's name) to a profile link starts with that choice. The portal page's "Which protocol?" card (and the main README's [table](../../README.md#which-protocol)) says what each one is for.

Keep the page address private: it holds the phone's logins. `sudo fortressctl device remove phone` revokes them all.

Hysteria 2 (UDP 8443), TUIC v5 (UDP 443), AnyTLS and Fortress DNS use real Let's Encrypt certificates: leave `allowInsecure` / `insecure` off. `auto` fails over by itself, so networks that block UDP fall back to TCP (AnyTLS, then VLESS-Reality); SS-2022 is picked by hand only. With the backup route on (`cdn_host` on the server), the sing-box profiles and the NekoBox subscription (`Fortress-CDN`) also connect through a CDN (Amazon CloudFront), which they use when the server's own address is blocked; re-import the profile after the server turns it on.

## Keys that change on their own
With scheduled key rotation on the server (`key_rotation_days`), the phone's keys change every few months and the old ones stop working 14 days later. Let the app fetch them by itself:
- **sing-box:** add the profile as a **remote** profile (Profiles → New profile → Type **Remote**, the profile's portal link as URL) and turn on **Auto update** (an interval of a day or less is plenty).
- **NekoBox:** in the subscription group's settings, turn on automatic update.
- **WireGuard app:** it cannot update itself: re-import the profile within the 14 days, or use WireGuard inside the sing-box profile (`wg`).

## Full mode: every DNS lookup through Fortress AdGuard
The sing-box Full profile sends DNS to AdGuard over DoT inside the tunnel, answers plain DNS sent to any address, and refuses other DoT/DoQ and known DoH services so apps fall back to that captured DNS. Two phone settings can still route DNS around it:
- **Android:** Settings → Network → **Private DNS**: **Off**, **Automatic**, or your own Fortress DNS hostname from the portal page (`<device id>.<dns name>`). Another provider's hostname (for example `dns.google`) is refused in Full mode.
- **iOS:** Settings → General → VPN & Device Management: remove other **DNS** configuration profiles, and turn off **iCloud Private Relay** (Fortress AdGuard blocks it too).

**NekoBox** ignores the profiles' DNS settings: set its **Remote DNS** to the DoH address the portal page shows for this device (`https://<dns name>/dns-query/<device id>`). Without Fortress DNS (no DNS name on the server), use the sing-box or WireGuard profile instead.

**WireGuard app:** the profile already sets `DNS = 10.255.255.53`, which is Fortress AdGuard inside the tunnel. The app has no Full/Traffic choice: it sends all traffic and DNS through the server, like Full mode, but without sing-box's capture of other DNS services or its automatic fallback to other protocols. The `&wstunnel=1` profile points at `127.0.0.1:51820`, so it works only while a wstunnel client runs on the phone itself (for example in Termux); otherwise use sing-box with VLESS-Reality where UDP is blocked. Each device's WireGuard profile includes a pre-shared key: re-import it (and the sing-box profiles) after a server update that added one or after `fortressctl rotate`.

## Kill switch and reconnecting (Android)
Settings → Network & internet → VPN → the gear next to **sing-box** → turn on **Always-on VPN** and **Block connections without VPN**. Android then starts the VPN at boot, reconnects it by itself, and lets nothing out while it is down. While the server is down or still locked after a reboot, the phone has no internet until you turn that off.

## Without the VPN
With Fortress DNS the portal page also lists this device's DoH, DoT ("Private DNS" on Android) and DoQ addresses and iOS configuration profiles, usable with or without the VPN.
