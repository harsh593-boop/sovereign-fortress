# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
#Requires -Version 5.1
<#
.SYNOPSIS
    Sovereign Fortress v2 Windows 11 Client Controller & Installer.
.DESCRIPTION
    Manages sing-box v1.14.3+ native Wintun (fortress0) in these modes:
      - full:     All traffic + DNS inside VPN tunnel -> VPS AdGuard RAM resolver (F2).
                  YogaDNS is paused and browser DoH policies are set while it runs.
      - traffic:  All traffic (WebRTC STUN included) inside the tunnel EXCEPT DNS, which this
                  PC keeps doing exactly as without the VPN, from its own connection: router or
                  campus resolver, a manual address, Windows DoH, browser Secure DNS, YogaDNS,
                  dnscrypt-proxy, the NextDNS app (F4). Touches no DNS setting at all.
      - dns-only: No VPN. sing-box on this PC's loopback sends every lookup (post-quantum DoH) to this device's Fortress DNS address
                  (F5); YogaDNS is paused and browser DoH policies are set while it runs.
      - off:      Stops everything and restores the state from before Fortress changed
                  anything: firewall, interface DNS, DoH entries, browser policies, YogaDNS.
    sing-box runs as the Windows service FortressSingBox (WinSW) and is restarted within
    seconds if it exits (B8). Kill switch, on by default ('killswitch off' to disarm): blocks all
    outbound traffic except the tunnel, sing-box itself, loopback, LAN and DHCP while Full or
    Traffic is active; only 'off' mode lifts it. A per-user watchdog shows a notification if the tunnel
    stays down. 'wstunnel on|off' runs the WireGuard-over-WebSocket client as a service (B6).
    Single UAC elevation at `install` registers SYSTEM scheduled tasks under \SovereignFortress\
    so day-to-day mode switches run cleanly without extra UAC prompts.
    F9: the last mode chosen (full, traffic or dns-only) starts with Windows, before anyone logs
    in, and a SYSTEM start-up task keeps it working; 'off' ends both until a mode is chosen again
    ([client] start_on_boot = false: every boot starts off).
#>
[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('install', 'full', 'traffic', 'dns-only', 'off', 'status', 'uninstall', 'killswitch', 'wstunnel',
                 'protocol', '_apply_full', '_apply_traffic', '_apply_dnsonly', '_apply_off', '_apply_protocol', '_watch',
                 '_resume', 'refresh', '_refresh')]
    [string]$Action = 'status',

    # on|off for killswitch and wstunnel; a protocol choice (F7) for 'protocol'.
    [Parameter(Position = 1)]
    [ValidateSet('on', 'off', 'auto', 'stealth', 'quantum-safe', 'vless-reality', 'hy2-std', 'tuic-v5', 'ss2022', 'hy2-sal', 'anytls',
                 'cdn-vmess', 'wg', 'wg-tcp')]
    [string]$Value,

    [string]$StageDir = "$env:LOCALAPPDATA\SovereignFortress\staging",
    [string]$ParamsPath = "$env:ProgramData\SovereignFortress\params.json"
)

$ErrorActionPreference = 'Stop'
$InstallDir = 'C:\Program Files\SovereignFortress'
$DataDir    = "$env:ProgramData\SovereignFortress"
$TaskFolder = '\SovereignFortress\'
$FwGroup    = 'SovereignFortress-KillSwitch'
$StateMode  = "$DataDir\mode.txt"
# S7: $DataDir (params.json, active.json: keys and passwords) is SYSTEM + Administrators only.
# Non-secret state for the unelevated 'status' command lives in a separate readable folder.
$PublicDir  = "$DataDir\public"
$StatusFile = "$PublicDir\status.json"
$FwBackup   = "$DataDir\firewall-backup.json"
$DohBackup  = "$DataDir\doh-policy-backup.json"
$LogDir     = "$DataDir\logs"
# B8: WinSW service wrappers live in the admin-only data folder (the wstunnel XML holds the
# S12 path secret). WinSW reads <wrapper>.xml next to its own exe.
$SvcDir      = "$DataDir\svc"
$CoreSvc     = 'FortressSingBox'
$CoreSvcExe  = "$SvcDir\fortress-singbox-svc.exe"
$WsSvc       = 'FortressWstunnel'
$WsSvcExe    = "$SvcDir\fortress-wstunnel-svc.exe"
$KillSwitchFlag = "$DataDir\killswitch.txt"
$ActiveConfig   = "$DataDir\active.json"
# F4/F5: this PC before Fortress changed anything (YogaDNS state), and what DNS-only changed
# (interface DNS servers, the Windows DoH entry, per-interface DoH registry), so 'off' and
# every mode switch put it back exactly.
$PreStateFile   = "$DataDir\pre-state.json"
$DnsOnlyBackup  = "$DataDir\dnsonly-backup.json"
$DnsOnlyRegDir  = "$DataDir\dnsonly-reg"
# F7: which member of the profiles' "proxy" group is used: auto (post-quantum first, then
# VLESS-Reality, then the backup route), stealth (VLESS-Reality, then the backup route; nothing
# else), quantum-safe (only post-quantum routes: the fastest of Hysteria 2, TUIC, Salamander and
# AnyTLS, WireGuard as the last resort) or one protocol. 'fortress.ps1 protocol <name>' sets it.
# WireGuard ('wg' over UDP, 'wg-tcp' through the local wstunnel client) is otherwise picked by hand.
$ProtocolChoices = @('auto', 'stealth', 'quantum-safe', 'vless-reality', 'hy2-std', 'tuic-v5', 'ss2022', 'hy2-sal', 'anytls', 'cdn-vmess', 'wg', 'wg-tcp')
$ProtocolFile    = "$DataDir\protocol.txt"
# Set while Fortress itself runs the wstunnel service for 'wg-tcp' (not a manual 'wstunnel on').
$WsAutoFlag      = "$DataDir\wstunnel-for-wg-tcp.txt"
# F8: sing-box's local status API (127.0.0.1 only) for the Fortress window. Its secret is
# readable by SYSTEM, Administrators and the user who installed Fortress, nobody else.
$UiDir           = "$DataDir\ui"
$ClashSecretFile = "$UiDir\clash-secret.txt"
$ClashController = '127.0.0.1:19190'
$AppShortcut     = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Sovereign Fortress.lnk"
# F9: the mode Windows starts at boot. Written when a mode the user chose works, set to 'off' by
# 'off', kept across reinstalls like the kill-switch choice. One change at a time: mode switches,
# the start-up task and protocol switches take the same lock.
$AutostartFile  = "$DataDir\autostart.txt"
$AutostartModes = @('full', 'traffic', 'dns-only')
$AutostartLog   = "$LogDir\autostart.log"
$ExclusiveName  = 'Global\SovereignFortressChange'
# Who holds that lock, since when and at which step (admin-only folder: a waiter ends the process
# named here once it stops making progress, so nobody else may write it).
$ExclusiveLease = "$DataDir\change-lock.json"

$YogaExePaths = @(
    'C:\Program Files (x86)\YogaDNS\YogaDNS.exe',
    'C:\Program Files\YogaDNS\YogaDNS.exe'
)

# B9: browser built-in DoH would bypass Full mode. These are the policy names each browser
# actually reads (Firefox: DNSOverHTTPS\Enabled + Locked, not DnsOverHttpsMode).
$PolicyRoot = 'HKLM:\SOFTWARE\Policies'
$BrowserDohPolicies = @(
    @{ Key = 'HKLM:\SOFTWARE\Policies\Google\Chrome';                Name = 'DnsOverHttpsMode'; Kind = 'String'; Data = 'off' },
    @{ Key = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge';               Name = 'DnsOverHttpsMode'; Kind = 'String'; Data = 'off' },
    @{ Key = 'HKLM:\SOFTWARE\Policies\BraveSoftware\Brave';          Name = 'DnsOverHttpsMode'; Kind = 'String'; Data = 'off' },
    @{ Key = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'; Name = 'Enabled';          Kind = 'DWord';  Data = 0 },
    @{ Key = 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS'; Name = 'Locked';           Kind = 'DWord';  Data = 1 }
)
# v2 backups (and v2's wrong Firefox value) are still restored correctly.
$LegacyBrowserDohReg = @(
    'HKLM:\SOFTWARE\Policies\Google\Chrome',
    'HKLM:\SOFTWARE\Policies\Microsoft\Edge',
    'HKLM:\SOFTWARE\Policies\Mozilla\Firefox'
)

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Assert-Admin {
    if (-not (Test-IsAdmin)) {
        throw "Action '$Action' requires Administrator privileges. Run from an elevated PowerShell prompt (or trigger via scheduled task after install)."
    }
}

# P1: helpers for one particular PC are the owner's own files, never part of Fortress:
# %LOCALAPPDATA%\SovereignFortress\hooks\<name>.ps1, turned on with <name> = true under
# [client.hooks] in fortress.toml, staged and installed into hooks\. Each defines
# Invoke-FortressHook <event> (install, full, uninstall) and may define Get-FortressHookAdapter
# (a pattern for the network adapters it takes care of). Settings with no secrets; the
# unelevated front-end reads them too, so they sit in the public folder.
$ClientSettingsFile = "$PublicDir\client-settings.json"
$HookDir = "$InstallDir\hooks"
$HookNamePattern = '^[a-z][a-z0-9_]{0,31}$'

function Get-ClientSettings {
    $s = @{ hooks = @{}; dns_path = 'direct'; protocol = 'quantum-safe'; start_on_boot = $true }
    if (Test-Path $ClientSettingsFile) {
        try {
            $j = Get-Content -Path $ClientSettingsFile -Raw | ConvertFrom-Json
            if ($j.hooks) {
                foreach ($p in $j.hooks.PSObject.Properties) {
                    if ($p.Name -cmatch $HookNamePattern -and $p.Value -is [bool]) { $s.hooks[$p.Name] = $p.Value }
                }
            }
            if ($j.start_on_boot -is [bool]) { $s.start_on_boot = $j.start_on_boot }   # F9, from fortress.toml
            if ($j.traffic -and $j.traffic.dns_path -in @('direct', 'tunnel')) { $s.dns_path = [string]$j.traffic.dns_path }
            if ([string]$j.protocol -cin $ProtocolChoices) { $s.protocol = [string]$j.protocol }   # F7, from fortress.toml
        } catch { Write-Warning "Ignoring unreadable $ClientSettingsFile ($($_.Exception.Message))" }
    }
    return $s
}

function Get-ProtocolChoice {
    # F7: the choice made with 'fortress.ps1 protocol', else fortress.toml's [client] protocol.
    if (Test-Path $ProtocolFile -ErrorAction SilentlyContinue) {
        $c = (Get-Content -Path $ProtocolFile -Raw -ErrorAction SilentlyContinue)
        if ($c -and $c.Trim() -cin $ProtocolChoices) { return $c.Trim() }
    }
    return (Get-ClientSettings).protocol
}

function Get-ClashSecret {
    # F8: made once (64 hex characters), kept where only SYSTEM, Administrators and the installing
    # user can read it. sing-box's local API answers nothing without it.
    if (-not (Test-Path $ClashSecretFile)) {
        New-Item -ItemType Directory -Path $UiDir -Force | Out-Null
        $bytes = New-Object byte[] 32
        [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
        [System.IO.File]::WriteAllText($ClashSecretFile, (($bytes | ForEach-Object { $_.ToString('x2') }) -join ''), [System.Text.UTF8Encoding]::new($false))
    }
    $s = ([string](Get-Content -Path $ClashSecretFile -Raw)).Trim()
    if ($s -notmatch '^[0-9a-f]{64}$') { throw "$ClashSecretFile is malformed; delete it and run install again." }
    return $s
}

function Get-HookFiles([switch]$All) {
    # The installed hook files; without -All only those [client.hooks] turns on.
    $enabled = (Get-ClientSettings).hooks
    return @(Get-ChildItem -Path $HookDir -Filter '*.ps1' -File -ErrorAction SilentlyContinue | Where-Object {
        $_.BaseName -cmatch $HookNamePattern -and ($All -or $enabled[$_.BaseName])
    } | Sort-Object Name)
}

function Invoke-Hooks([string]$HookEvent, [switch]$All) {
    # -All: undo steps run whether or not a hook is still enabled (putting things back is safe).
    # Each hook runs in its own scope, so their functions never mix.
    foreach ($f in Get-HookFiles -All:$All) {
        try {
            & { param($File, $E) . $File; if (Get-Command Invoke-FortressHook -ErrorAction SilentlyContinue) { Invoke-FortressHook $E } } $f.FullName $HookEvent
        } catch { Write-Warning "Hook $($f.Name) ($HookEvent) failed: $($_.Exception.Message)" }
    }
}

function Get-HookAdapterPatterns {
    # Network adapters the enabled hooks take care of in Full mode (they say so themselves).
    $found = foreach ($f in Get-HookFiles) {
        try {
            & { param($File) . $File; if (Get-Command Get-FortressHookAdapter -ErrorAction SilentlyContinue) { [string](Get-FortressHookAdapter) } } $f.FullName
        } catch { }
    }
    return @($found | Where-Object { $_ })
}

function Get-OtherVpnAdapters {
    # P1: detection instead of killing: VPN-type adapters that are up, other than fortress0.
    # Specific product names only: a bare "tun" would also match e.g. "Teredo Tunneling".
    # Hooks may name more adapters (their own VPN app's).
    $pattern = 'WireGuard|Wintun|TAP-Windows|OpenVPN|AnyConnect|Fortinet|PANGP|GlobalProtect|' +
               'Juniper|Pulse Secure|Tailscale|ZeroTier|NordLynx|ProtonVPN|ExpressVPN|Mullvad|sing-tun'
    foreach ($h in Get-HookAdapterPatterns) { $pattern += "|$h" }
    return @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
        $_.Status -eq 'Up' -and $_.Name -ne 'fortress0' -and
        ($_.InterfaceDescription -match $pattern -or $_.Name -match $pattern)
    })
}

function Confirm-NoOtherVpn([string]$Mode) {
    # Returns $false only when someone at the keyboard says no; scripts and tasks just get the warning.
    $others = Get-OtherVpnAdapters
    if ($Mode -eq 'full') {   # the hooks deal with their own adapters when Full mode starts
        foreach ($h in Get-HookAdapterPatterns) {
            $others = @($others | Where-Object { $_.InterfaceDescription -notmatch $h -and $_.Name -notmatch $h })
        }
    }
    if ($others.Count -eq 0) { return $true }
    $list = ($others | ForEach-Object { "$($_.Name) ($($_.InterfaceDescription))" }) -join ', '
    Write-Warning "Another VPN looks active: $list. Two VPNs fight over routes and DNS; disconnect it first."
    if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
        $answer = Read-Host "Start Fortress $Mode anyway? [y/N]"
        return ($answer -match '^(y|yes)$')
    }
    return $true
}

function Install-ServiceWrapper([string]$Id, [string]$WrapperExe, [string]$Executable, [string]$Arguments, [string]$Description) {
    # B8: WinSW restarts the process 2 s after any unexpected exit (then 2 s, 3 s; counter resets
    # hourly). Every delay stays under the 5 s restart target, even after repeated crashes.
    if (-not (Test-Path $WrapperExe)) { throw "Missing $WrapperExe. Run 'python tools\fortress_sync.py stage' and 'install' again." }
    $e = { param([string]$s) [Security.SecurityElement]::Escape($s) }
    $xml = @"
<service>
  <id>$Id</id>
  <name>$(& $e $Description)</name>
  <description>$(& $e $Description)</description>
  <executable>$(& $e $Executable)</executable>
  <arguments>$(& $e $Arguments)</arguments>
  <workingdirectory>$(& $e $DataDir)</workingdirectory>
  <startmode>Manual</startmode>
  <onfailure action="restart" delay="2 sec"/>
  <onfailure action="restart" delay="2 sec"/>
  <onfailure action="restart" delay="2 sec"/>
  <resetfailure>1 hour</resetfailure>
  <stoptimeout>10 sec</stoptimeout>
  <logpath>$(& $e $LogDir)</logpath>
  <log mode="roll-by-size"><sizeThreshold>1024</sizeThreshold><keepFiles>2</keepFiles></log>
</service>
"@
    New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
    [System.IO.File]::WriteAllText([IO.Path]::ChangeExtension($WrapperExe, '.xml'), $xml, [System.Text.UTF8Encoding]::new($false))
    if (-not (Get-Service -Name $Id -ErrorAction SilentlyContinue)) {
        $out = & $WrapperExe install 2>&1
        if ($LASTEXITCODE -ne 0) { throw "Installing service $Id failed: $out" }
    }
    # An existing service picks up the rewritten XML at its next start, except the restart
    # delays: Windows keeps those from the first install, so set them here every time (B8).
    $out = & sc.exe failure $Id reset= 3600 actions= restart/2000/restart/2000/restart/2000 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Setting the restart delays of service $Id failed: $out" }
}

function Remove-ServiceWrapper([string]$Id, [string]$WrapperExe) {
    if (Get-Service -Name $Id -ErrorAction SilentlyContinue) {
        try { Stop-ServiceBounded $Id } catch { }
        if (Test-Path $WrapperExe) { & $WrapperExe uninstall 2>&1 | Out-Null } else { sc.exe delete $Id | Out-Null }
    }
}

# Every service stop and start has a time limit. Stop-Service, Start-Service and Restart-Service
# wait for ever, and a service that hangs (seen after the laptop woke from sleep) then kept the
# change lock for ever, so every later switch queued behind it.
function Stop-ServiceBounded([string]$Name, [int]$Seconds = 20) {
    $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
    if (-not $svc -or $svc.Status -eq 'Stopped') { return }
    try { if ($svc.Status -ne 'StopPending') { $svc.Stop() } } catch { }
    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds($Seconds)); return } catch { }
    # It did not stop in time: end its process (WinSW; sing-box itself is ended by the caller).
    $svcPid = (Get-CimInstance Win32_Service -Filter "Name='$Name'" -OperationTimeoutSec 10 -ErrorAction SilentlyContinue).ProcessId
    if ($svcPid) { Stop-Process -Id $svcPid -Force -ErrorAction SilentlyContinue }
    try { $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10)) }
    catch { throw "Service $Name did not stop within $($Seconds + 10) s." }
}

function Start-ServiceBounded([string]$Name, [int]$Seconds = 30) {
    $svc = Get-Service -Name $Name -ErrorAction Stop
    if ($svc.Status -eq 'Running') { return }
    if ($svc.Status -ne 'StartPending') { $svc.Start() }
    try { $svc.WaitForStatus('Running', [TimeSpan]::FromSeconds($Seconds)) }
    catch { throw "Service $Name did not start within $Seconds s." }
}

function Restart-ServiceBounded([string]$Name) {
    Stop-ServiceBounded $Name
    Start-ServiceBounded $Name
}

function Stop-FortressCore {
    if (Get-Service -Name $CoreSvc -ErrorAction SilentlyContinue) {
        # A core that cannot be stopped is ended below; the kill switch (if on) stays in place.
        try { Stop-ServiceBounded $CoreSvc } catch { Write-Warning $_.Exception.Message }
    }
    # Also stop any v2-style sing-box started outside the service.
    Get-CimInstance Win32_Process -OperationTimeoutSec 15 -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -eq 'sing-box.exe' -and $_.ExecutablePath -eq "$InstallDir\sing-box.exe"
    } | ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
    }
    Start-Sleep -Milliseconds 500
}

function Start-FortressCore {
    if (-not (Get-Service -Name $CoreSvc -ErrorAction SilentlyContinue)) {
        throw "Service $CoreSvc is not installed. Run 'fortress.ps1 install' elevated."
    }
    Start-ServiceBounded $CoreSvc
}

function Test-KillSwitchEnabled {
    # On by default: only an explicit 'killswitch off' disarms it (a missing or unreadable flag
    # counts as on, so a fresh install starts armed).
    if (-not (Test-Path $KillSwitchFlag)) { return $true }
    $v = Get-Content $KillSwitchFlag -Raw -ErrorAction SilentlyContinue
    if ($null -eq $v) { return $true }   # empty or unreadable
    return ([string]$v).Trim() -ne 'off'
}

function Get-KillSwitchRuleSpecs([string]$Mode = '', [switch]$StartWindow) {
    # B8: with DefaultOutboundAction=Block, only these may leave the machine. Windows Firewall
    # lets block rules win over allow rules, so the kill switch is "default block + allow list".
    # Loopback needs no rule: Windows Firewall never filters it (and rejects loopback addresses).
    $common = @{ Group = $FwGroup; Direction = 'Outbound'; Action = 'Allow'; Profile = 'Any' }
    $specs = @(
        @{ DisplayName = 'SovereignFortress KS - sing-box core'; Program = "$InstallDir\sing-box.exe"; Core = $true },
        @{ DisplayName = 'SovereignFortress KS - wstunnel client'; Program = "$InstallDir\wstunnel.exe"; Core = $true },
        # The tunnel by its own addresses (the templates' tun "address"): Windows refuses a rule
        # for an adapter that does not exist yet, and the block goes up before the tunnel starts.
        @{ DisplayName = 'SovereignFortress KS - tunnel address'; LocalAddress = @('172.19.0.0/30', 'fdfe:dcba:9876::/126'); Core = $true },
        @{ DisplayName = 'SovereignFortress KS - tunnel interface'; InterfaceAlias = 'fortress0' },
        @{ DisplayName = 'SovereignFortress KS - LAN'; RemoteAddress = @('LocalSubnet', '10.0.0.0/8', '172.16.0.0/12',
            '192.168.0.0/16', '169.254.0.0/16', 'fe80::/10', 'fc00::/7') },
        @{ DisplayName = 'SovereignFortress KS - LAN discovery'; RemoteAddress = @('224.0.0.0/4', '255.255.255.255',
            'ff02::1', 'ff02::2', 'ff02::fb', 'ff02::1:2', 'ff02::1:3') },
        @{ DisplayName = 'SovereignFortress KS - DHCP'; Protocol = 'UDP'; LocalPort = @('68', '546'); RemotePort = @('67', '547'); Core = $true }
    )
    $specs = @($specs | ForEach-Object { $_ + $common })
    $block = @(Get-OutsideBlockSpec $Mode -StartWindow:$StartWindow | Where-Object { $_ })
    if ($block.Count) { $specs += $block }
    return $specs
}

function Get-OutsideBlockSpec([string]$Mode, [switch]$StartWindow) {
    # SPEC 1 "prohibited on the physical NIC": BLOCK rules on the physical network cards for every
    # address except the server, the LAN and special ranges. Block rules beat allow rules, so this
    # also stops programs that Windows Firewall allows by rules of their own (some services, store
    # apps, Windows' DNS client): seen live 2026-12-08 sending outside while the tunnel started.
    #  - Full: always. Its only 'direct' routes are the server, private ranges and, on
    #    auto/stealth/cdn-vmess, the backup route's CDN address (the one the server looked up and
    #    sent; this PC looks nothing up), which is kept open.
    #  - Traffic: only while the tunnel starts ($StartWindow); Apply-Mode lifts it once the tunnel
    #    adapter is up. Traffic leaves this PC's own DNS out: ports 53/853 anywhere and the
    #    DoH-provider addresses; DNS programs sending elsewhere wait those seconds.
    if ($Mode -notin @('full', 'traffic') -or -not (Test-Path $ParamsPath)) { return }
    $p = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
    $server = [string]$p.server_ipv4
    if ($server -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return }
    $cdnChoice = (Resolve-Protocol (Get-ProtocolChoice) (Test-CdnParams $p) (Test-WgParams $p) ([bool][string]$p.anytls_host)) -in @('auto', 'stealth', 'cdn-vmess')
    $always = $Mode -eq 'full'
    if (-not $always -and -not $StartWindow) { return }
    $cards = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name } | Where-Object { $_ })
    if ($cards.Count -eq 0) { return }   # never a block rule without an interface: it would hit the tunnel too
    $cdnKeep = @()
    if ($cdnChoice -and (Test-CdnParams $p)) {
        $cdnKeep = @(@($p.cdn_ipv4)[0] | ForEach-Object { [string]$_ } | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' } | ForEach-Object { "$_/32" })
    }
    $keep4 = @("$server/32") + $cdnKeep + @('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
        '192.168.0.0/16', '224.0.0.0/3')
    $keep6 = @('::/127', 'fe80::/10', 'fc00::/7', 'ff00::/8')
    foreach ($a in @(Get-NetIPAddress -InterfaceAlias $cards -ErrorAction SilentlyContinue)) {
        $ip = ([string]$a.IPAddress) -replace '%.*$', ''
        if ($a.AddressFamily -eq 'IPv4') { $keep4 += "$ip/$($a.PrefixLength)" } elseif ($a.PrefixLength -lt 128) { $keep6 += "$ip/$($a.PrefixLength)" }
    }
    $label = if ($always) { 'Full' } else { "$Mode, while the tunnel starts" }
    $base = @{ Group = $FwGroup; Direction = 'Outbound'; Action = 'Block'; Profile = 'Any'; InterfaceAlias = $cards }
    if ($Mode -eq 'traffic') {
        $doh = Join-Path $InstallDir 'doh-providers.json'
        if (Test-Path $doh) {
            $keep4 += @((Get-Content -Path $doh -Raw | ConvertFrom-Json).ipv4 | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$' })
        }
        $ranges = @((Get-OutsideRanges $keep4 4) + (Get-OutsideRanges $keep6 6))
        $notDns = @('1-52', '54-852', '854-65535')
        foreach ($proto in 'TCP', 'UDP') {
            $base + @{ DisplayName = "SovereignFortress KS - nothing else leaves the network card ($label, $proto)"; Protocol = $proto
                RemotePort = $notDns; RemoteAddress = $ranges }
        }
        return
    }
    $base + @{ DisplayName = "SovereignFortress KS - nothing else leaves the network card ($label)"
        RemoteAddress = @((Get-OutsideRanges $keep4 4) + (Get-OutsideRanges $keep6 6)) }
    # No DNS on the card at all in Full, not even to the router (the LAN stays open above). Live
    # 2026-12-09: with sing-box stopped (kill switch holding), Windows' DNS client fell back to the
    # router and sent internet names in plain DNS over IPv4 and IPv6; sing-box's own DNS filter
    # goes away with it. Fortress DNS is reached only through the tunnel in Full.
    foreach ($proto in 'TCP', 'UDP') {
        $base + @{ DisplayName = "SovereignFortress KS - no DNS on the network card ($label, $proto)"; Protocol = $proto
            RemotePort = @('53', '853') }
    }
}

function Get-OutsideRanges([string[]]$Keep, [int]$Family) {
    # Every address of the family that is in none of the $Keep prefixes, as 'first-last' ranges.
    Add-Type -AssemblyName System.Numerics
    $bits = if ($Family -eq 4) { 32 } else { 128 }
    $toInt = { param([string]$s) $b = [System.Net.IPAddress]::Parse($s).GetAddressBytes(); [array]::Reverse($b); [System.Numerics.BigInteger]::new([byte[]]($b + 0)) }
    $toIp = { param($n)
        $b = $n.ToByteArray(); $len = $bits / 8
        $b = [byte[]](@($b) + @(0) * $len)[0..($len - 1)]; [array]::Reverse($b); ([System.Net.IPAddress]::new([byte[]]$b)).ToString() }
    $iv = foreach ($c in $Keep) {
        $addr, $len = $c.Split('/'); $len = [int]$len
        $size = [System.Numerics.BigInteger]::Pow(2, $bits - $len)
        $start = (& $toInt $addr) / $size * $size
        , @($start, ($start + $size - 1))
    }
    $iv = @($iv | Sort-Object { $_[0] })
    $out = @(); $next = [System.Numerics.BigInteger]::Zero
    $max = [System.Numerics.BigInteger]::Pow(2, $bits) - 1
    foreach ($r in $iv) {
        if ($r[0] -gt $next) { $out += "$(& $toIp $next)-$(& $toIp ($r[0] - 1))" }
        if ($r[1] + 1 -gt $next) { $next = $r[1] + 1 }
    }
    if ($next -le $max) { $out += "$(& $toIp $next)-$(& $toIp $max)" }
    return $out
}

function Add-KillSwitchRule([hashtable]$Spec) {
    $rule = $Spec.Clone()
    $core = [bool]$rule.Core
    $rule.Remove('Core')
    try {
        New-NetFirewallRule @rule -ErrorAction Stop | Out-Null
        return
    } catch {
        if ($core) { throw }
        if (-not $rule.ContainsKey('RemoteAddress')) {
            # An extra rule (the tunnel adapter before it exists): the core rules cover it.
            Write-Warning "Kill switch: $($rule.DisplayName) skipped: $($_.Exception.Message)"
            return
        }
    }
    # Windows rejects some special addresses in some builds; keep every one it accepts.
    foreach ($addr in $rule.RemoteAddress) {
        $one = $rule.Clone()
        $one.RemoteAddress = $addr
        $one.DisplayName = "$($rule.DisplayName) ($addr)"
        try { New-NetFirewallRule @one -ErrorAction Stop | Out-Null }
        catch { Write-Warning "Kill switch: Windows Firewall does not accept $addr; skipped." }
    }
}

function Get-MissingKeyChain([string]$Key) {
    # Keys below $PolicyRoot that do not exist yet, deepest first (what New-Item -Force creates).
    $missing = @()
    $k = $Key
    while ($k -and $k.Length -gt $PolicyRoot.Length -and -not (Test-Path $k)) {
        $missing += $k
        $k = Split-Path $k -Parent
    }
    return $missing
}

function Disable-BrowserDoh {
    # Snapshot once (exact kind and data of every value we touch, and every key we create),
    # then apply. A v2-format snapshot is restored first, then replaced by a v3 one.
    if (Test-Path $DohBackup) {
        $existing = Get-Content -Path $DohBackup -Raw | ConvertFrom-Json
        if ($existing.version -eq 3) { $snapTaken = $true } else { Restore-BrowserDoh; $snapTaken = $false }
    } else { $snapTaken = $false }
    if (-not $snapTaken) {
        $created = New-Object System.Collections.ArrayList
        $values = New-Object System.Collections.ArrayList
        foreach ($p in $BrowserDohPolicies) {
            foreach ($k in Get-MissingKeyChain $p.Key) { if (-not $created.Contains($k)) { [void]$created.Add($k) } }
            $entry = [ordered]@{ key = $p.Key; name = $p.Name; existed = $false; kind = $null; data = $null }
            if (Test-Path $p.Key) {
                $item = Get-Item -Path $p.Key
                if ($item.GetValueNames() -contains $p.Name) {
                    $entry.existed = $true
                    $entry.kind = [string]$item.GetValueKind($p.Name)
                    $entry.data = $item.GetValue($p.Name, $null, 'DoNotExpandEnvironmentNames')
                }
            }
            [void]$values.Add($entry)
        }
        $snap = [ordered]@{ version = 3; created_keys = @($created); values = @($values) }
        [System.IO.File]::WriteAllText($DohBackup, ($snap | ConvertTo-Json -Depth 5), [System.Text.UTF8Encoding]::new($false))
    }
    foreach ($p in $BrowserDohPolicies) {
        if (-not (Test-Path $p.Key)) { New-Item -Path $p.Key -Force | Out-Null }
        New-ItemProperty -Path $p.Key -Name $p.Name -Value $p.Data -PropertyType $p.Kind -Force | Out-Null
    }
}

function Restore-BrowserDoh {
    if (-not (Test-Path $DohBackup)) { return }
    $snap = Get-Content -Path $DohBackup -Raw | ConvertFrom-Json
    if ($snap.version -eq 3) {
        foreach ($v in $snap.values) {
            if ($v.existed) {
                if (-not (Test-Path $v.key)) { New-Item -Path $v.key -Force | Out-Null }
                $data = $v.data
                if ($v.kind -eq 'Binary') { $data = [byte[]]@($v.data) }
                elseif ($v.kind -eq 'MultiString') { $data = [string[]]@($v.data) }
                New-ItemProperty -Path $v.key -Name $v.name -Value $data -PropertyType $v.kind -Force | Out-Null
            } elseif (Test-Path $v.key) {
                Remove-ItemProperty -Path $v.key -Name $v.name -ErrorAction SilentlyContinue
            }
        }
        foreach ($k in $snap.created_keys) {   # deepest first; only if we left them empty
            if (Test-Path $k) {
                $item = Get-Item -Path $k
                if ($item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) { Remove-Item -Path $k -Force }
            }
        }
    } else {
        foreach ($rp in $LegacyBrowserDohReg) {   # v2 format: { "<key>": "<old value>" | null }
            $orig = $snap.$rp
            if ($null -eq $orig) {
                if (Test-Path $rp) { Remove-ItemProperty -Path $rp -Name 'DnsOverHttpsMode' -ErrorAction SilentlyContinue }
            } else {
                if (-not (Test-Path $rp)) { New-Item -Path $rp -Force | Out-Null }
                Set-ItemProperty -Path $rp -Name 'DnsOverHttpsMode' -Value $orig -Type String
            }
        }
    }
    Remove-Item -Path $DohBackup -Force -ErrorAction SilentlyContinue
}

function Enable-KillSwitch([string]$Mode = '', [switch]$StartWindow) {
    # On by default (only 'killswitch off' disarms it). Disarmed, the tunnel relies on sing-box's
    # routes and its in-memory WFP filters, which vanish if sing-box dies; the service restarts it.
    # $Mode: the mode being started (default: the current one); Full adds the network-card block,
    # and $StartWindow adds it for Traffic and the backup-route choices while the tunnel starts.
    if (-not (Test-KillSwitchEnabled)) { return }
    if (-not $Mode) { $Mode = Get-CurrentMode }
    if (-not (Test-Path $FwBackup)) {
        $snap = @{}
        foreach ($p in Get-NetFirewallProfile -Name Domain, Private, Public) { $snap[$p.Name] = [string]$p.DefaultOutboundAction }
        $snap | ConvertTo-Json | Set-Content -Path $FwBackup -Encoding UTF8
    }
    # Rules already there (a mode switched, or the start-up task restarted it, while the kill
    # switch is on) go only after the new ones are in: removing them first blocked sing-box itself
    # for a moment under the still-active Block (live finding, F9).
    $old = @(Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name })
    try {
        foreach ($spec in Get-KillSwitchRuleSpecs $Mode -StartWindow:$StartWindow) { Add-KillSwitchRule $spec }
    } catch {
        # A core allow rule failed: take the new rules back; never switch to Block with an
        # incomplete allow list.
        Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue | Where-Object { $old -notcontains [string]$_.Name } |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue
        if ($old.Count -eq 0) { Disable-KillSwitchRulesOnly }
        throw "Kill switch NOT enabled (firewall unchanged): $($_.Exception.Message)"
    }
    if ($old.Count -gt 0) {
        Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue | Where-Object { $old -contains [string]$_.Name } |
            Remove-NetFirewallRule -ErrorAction SilentlyContinue
    }
    Set-NetFirewallProfile -Name Domain, Private, Public -DefaultOutboundAction Block
}

function Disable-KillSwitchRulesOnly {
    Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

function Disable-KillSwitch {
    if (Test-Path $FwBackup) {
        $saved = Get-Content -Path $FwBackup -Raw | ConvertFrom-Json
        foreach ($name in @('Domain', 'Private', 'Public')) {
            $act = $saved.$name
            if ($act -in @('Allow', 'NotConfigured')) {
                Set-NetFirewallProfile -Name $name -DefaultOutboundAction $act
            }
        }
        Remove-Item -Path $FwBackup -Force -ErrorAction SilentlyContinue
    }
    Disable-KillSwitchRulesOnly
}

function Expand-DohLists([string]$Raw) {
    # F2: splice the DoH-provider list (names + IPv4 ranges) into the Full-mode template.
    if ($Raw -notmatch '__DOH_(DOMAINS|IPS)__') { return $Raw }
    $listPath = Join-Path $InstallDir 'doh-providers.json'
    if (-not (Test-Path $listPath)) { throw "Missing $listPath. Run 'python tools\fortress_sync.py stage' and 'install' again." }
    $list = Get-Content -Path $listPath -Raw | ConvertFrom-Json
    $domains = @($list.domains | Where-Object { $_ -match '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' })
    $nets = @($list.ipv4 | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$' })
    if ($domains.Count -eq 0 -or $nets.Count -eq 0) { throw "$listPath has no valid domains or ipv4 entries" }
    $Raw = $Raw.Replace('"__DOH_DOMAINS__"', (($domains | ForEach-Object { '"' + $_ + '"' }) -join ', '))
    $Raw = $Raw.Replace('"__DOH_IPS__"', (($nets | ForEach-Object { '"' + $_ + '"' }) -join ', '))
    if ($Raw -match '__DNS_PROCESSES__') {
        # F4: DNS programs whose own traffic Traffic mode sends straight out (user-editable list).
        $procs = @($list.processes | Where-Object { $_ -match '^[A-Za-z0-9._ -]{1,64}\.exe$' })
        if ($procs.Count -eq 0) { throw "$listPath has no valid 'processes' entries" }
        $Raw = $Raw.Replace('"__DNS_PROCESSES__"', (($procs | ForEach-Object { '"' + $_ + '"' }) -join ', '))
    }
    return $Raw
}

function Test-CdnParams($p) {
    # The backup route exists for this PC: the server has it on and sent the CDN's address.
    return ($null -ne $p) -and [bool][string]$p.cdn_host -and [bool]([string]@($p.cdn_ipv4)[0])
}

function Format-CdnOutbound($p) {
    # F6: the backup route for a blocked server address (VMess over WebSocket + TLS through the
    # CDN relay), as JSON for the template, or '' while the server has it off. Same settings as
    # the portal's cdn_outbound and tools/fortress_sync.py; every value is checked before use.
    # It dials the address the server looked up (cdn_ipv4), so this PC asks no DNS service for
    # the CDN name; parameters from before that carry no address get no backup route (sync again).
    if (-not (Test-CdnParams $p)) { return '' }
    $h = [string]$p.cdn_host; $path = [string]$p.cdn_path; $id = [string]$p.uuid; $ip = [string]@($p.cdn_ipv4)[0]
    $ipOk = $ip -match '^\d{1,3}(\.\d{1,3}){3}$' -and -not @($ip.Split('.') | Where-Object { [int]$_ -gt 255 })
    if ($h -cnotmatch '^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' -or
        $path -cnotmatch '^/[A-Za-z0-9_-]{16,64}$' -or -not $ipOk -or
        $id -cnotmatch '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$') {
        throw "params.json has a malformed cdn_host, cdn_path, cdn_ipv4 or uuid. Nothing was changed: sync again."
    }
    return ('{"type": "vmess", "tag": "cdn-vmess", "server": "' + $ip + '", "server_port": 443, "uuid": "' + $id +
        '", "security": "auto", "packet_encoding": "xudp", "tls": {"enabled": true, "server_name": "' + $h +
        '", "alpn": ["http/1.1"], "utls": {"enabled": true, "fingerprint": "chrome"}}, "transport": {"type": "ws", "path": "' +
        $path + '", "headers": {"Host": "' + $h + '"}}}')
}

function Format-AnyTlsOutbound($p) {
    # The post-quantum route over TCP 443 (AnyTLS: ordinary TLS 1.3 to the server's random AnyTLS
    # name, dialled by address), as JSON for the template, or '' on a server without it. Same
    # settings as the portal's anytls_outbound and tools/fortress_sync.py; every value is checked.
    $h = [string]$p.anytls_host; $pw = [string]$p.anytls_password; $ip = [string]$p.server_ipv4
    if ([string]::IsNullOrEmpty($h)) { return '' }
    if ($h -cnotmatch '^[a-z0-9]{16}\.[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' -or
        $pw -cnotmatch '^[A-Za-z0-9_-]{16,64}$' -or $ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        throw "params.json has a malformed anytls_host, anytls_password or server_ipv4. Nothing was changed: sync again."
    }
    return ('{"type": "anytls", "tag": "anytls", "server": "' + $ip + '", "server_port": 443, "password": "' + $pw +
        '", "tls": {"enabled": true, "server_name": "' + $h + '", "min_version": "1.3"}}')
}

function Test-WgParams($p) {
    # This PC's WireGuard key, address and the server's key, as the server sends them.
    $k = '^[A-Za-z0-9+/]{43}=$'
    return ([string]$p.wg_client_private_key -cmatch $k) -and ([string]$p.wg_server_public_key -cmatch $k) -and
           (([string]$p.wg_client_ip -split '/')[0] -match '^\d{1,3}(\.\d{1,3}){3}$')
}

function Get-LoopbackInterfaceName {
    # 'wg-tcp' talks to wstunnel on 127.0.0.1; sing-box must send it out of the loopback interface
    # (index 1), not the one auto_detect_interface picks. Its name depends on Windows' language.
    $n = [string](Get-NetIPInterface -InterfaceIndex 1 -AddressFamily IPv4 -ErrorAction SilentlyContinue).InterfaceAlias
    if ($n) { return $n } else { return 'Loopback Pseudo-Interface 1' }
}

function Format-WgEndpoint($p, [string]$Tag) {
    # WireGuard as a sing-box endpoint, only in a profile that uses it: the same key in two
    # endpoints at once would break both. Same as tools/fortress_sync.py's wireguard_endpoint.
    # 'quantum-safe' gets the UDP one as its last resort, without keepalive: while another
    # member is in use it sends only the group's checks.
    $spare = $Tag -eq 'quantum-safe'
    if ($spare) { $Tag = 'wg' }
    if ($Tag -cnotin @('wg', 'wg-tcp') -or -not (Test-WgParams $p)) { return '' }
    $tcp = $Tag -eq 'wg-tcp'
    $peer = if ($tcp) { '127.0.0.1' } else { [string]$p.server_ipv4 }
    $ip = ([string]$p.wg_client_ip -split '/')[0]
    # A server with IPv6 gives this peer a private IPv6 address too, and carries IPv6 (::/0).
    $v6 = $p.ipv6 -eq $true
    $addr = '"' + $ip + '/32"' + $(if ($v6) { ', "fdfe:dcba:9876:8::' + ($ip -split '\.')[3] + '/128"' } else { '' })
    $allowed = '"0.0.0.0/0"' + $(if ($v6) { ', "::/0"' } else { '' })
    $ep = '{"type": "wireguard", "tag": "' + $Tag + '", "mtu": 1380, "address": [' + $addr +
          '], "private_key": "' + $p.wg_client_private_key + '", "peers": [{"address": "' + $peer +
          '", "port": 51820, "public_key": "' + $p.wg_server_public_key + '", "allowed_ips": [' + $allowed + ']'
    if (-not $spare) { $ep += ', "persistent_keepalive_interval": 25' }
    # Post-quantum protection of the handshake (a server from before has no pre-shared key).
    if ([string]$p.wg_preshared_key -cmatch '^[A-Za-z0-9+/]{43}=$') { $ep += ', "pre_shared_key": "' + $p.wg_preshared_key + '"' }
    $ep += '}]'
    if ($tcp) { $ep += ', "bind_interface": ' + (ConvertTo-Json (Get-LoopbackInterfaceName)) }
    return $ep + '}'
}

function Get-WstunnelArgs($p) {
    # WireGuard over WebSocket to the server's ADDRESS, with its name only as the TLS name: in
    # Full mode a name lookup would need the very tunnel this connection carries. The server's
    # certificate is checked against that name.
    $prefix = [string]$p.wstunnel_path_prefix; $domain = [string]$p.domain; $port = [int]$p.wstunnel_port; $ip = [string]$p.server_ipv4
    if ($prefix -notmatch '^[A-Za-z0-9_-]{16,}$') { throw "params.json has no wstunnel_path_prefix; re-sync after the v3 server deploy." }
    if ($domain -notmatch '^[A-Za-z0-9.-]+$' -or $port -lt 1 -or $port -gt 65535 -or $ip -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        throw "params.json domain/port/server address invalid"
    }
    return "client -L `"udp://51820:127.0.0.1:51820?timeout_sec=0`" -P $prefix --tls-sni-override $domain --tls-verify-certificate wss://${ip}:$port"
}

function Start-WstunnelService($p) {
    Install-ServiceWrapper -Id $WsSvc -WrapperExe $WsSvcExe -Executable "$InstallDir\wstunnel.exe" `
        -Arguments (Get-WstunnelArgs $p) -Description 'Sovereign Fortress wstunnel client (WireGuard over WebSocket)'
    Restart-ServiceBounded $WsSvc
}

function Stop-WgTcpWstunnel {
    # Stops the wstunnel service only if Fortress started it for 'wg-tcp'.
    if (Test-Path $WsAutoFlag) {
        try { Stop-ServiceBounded $WsSvc } catch { Write-Warning $_.Exception.Message }
        Remove-Item -Path $WsAutoFlag -Force -ErrorAction SilentlyContinue
    }
}

function Get-PhysicalDnsInterfaces {
    # The interfaces Windows really resolves through: up, with an IPv4 default route, not the tunnel.
    return @(Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object {
        $_.IPv4DefaultGateway -and $_.InterfaceAlias -ne 'fortress0' -and $_.NetAdapter.Status -eq 'Up'
    })
}

function Get-LocalDnsServerRoutes([string]$ServerIp) {
    # F4: this PC's own DNS servers as /32 tunnel routes, so DNS to an on-link LAN resolver also
    # enters the tunnel and leaves through its 'direct' rule (strict_route blocks port 53 on
    # other interfaces). Loopback (a local DNS proxy) and the VPS itself are never routed.
    $out = New-Object System.Collections.ArrayList
    foreach ($if in Get-PhysicalDnsInterfaces) {
        $addrs = (Get-DnsClientServerAddress -InterfaceIndex $if.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses
        foreach ($a in @($addrs)) {
            if ($a -match '^\d{1,3}(\.\d{1,3}){3}$' -and $a -notmatch '^(127\.|169\.254\.|0\.)' -and $a -ne $ServerIp -and -not $out.Contains("$a/32")) {
                [void]$out.Add("$a/32")
            }
        }
    }
    return @($out)
}

function Expand-Ipv6Rules([string]$Raw, [bool]$Ipv6) {
    # Same as tools/fortress_sync.py's expand_ipv6_placeholders. Without server IPv6, IPv6 is
    # refused at once (above the sniff rules) so apps move on to IPv4; with it, both rules go.
    if ($Ipv6) {
        return [regex]::Replace([regex]::Replace($Raw, '"__IPV6_REFUSE_RULE__",\s*', ''), ',\s*"__IPV6_REJECT_RULE__"', '')
    }
    return $Raw.Replace('"__IPV6_REFUSE_RULE__"', '{"type": "logical", "mode": "and", "rules": [{"ip_version": 6}, {"port": [53, 853], "invert": true}], "action": "reject"}').Replace(
        '"__IPV6_REJECT_RULE__"', '{"ip_version": 6, "action": "reject"}')
}

function Resolve-Protocol([string]$Choice, [bool]$HasCdn, [bool]$HasWg = $true, [bool]$HasAnyTls = $true) {
    # F7: a choice the profile really has, else quantum-safe (sing-box refuses an unknown default;
    # the fallback is only post-quantum routes, never VLESS-Reality's classical X25519).
    if ($Choice -cnotin $ProtocolChoices -or ($Choice -eq 'cdn-vmess' -and -not $HasCdn) -or
        ($Choice -in @('wg', 'wg-tcp') -and -not $HasWg) -or ($Choice -eq 'anytls' -and -not $HasAnyTls)) { return 'quantum-safe' }
    return $Choice
}

function Render-Config([string]$Mode, [string]$OutPath = $ActiveConfig, [bool]$StrictRoute = $true) {
    $tmplName = if ($Mode -eq 'full') { 'full.template.json' } else { 'traffic.template.json' }
    $tmplPath = Join-Path $InstallDir $tmplName
    if (-not (Test-Path $tmplPath)) { throw "Missing template: $tmplPath" }
    if (-not (Test-Path $ParamsPath)) { throw "Missing synced params: $ParamsPath (run tools/fortress_sync.py first)" }

    $p = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
    # F4: Traffic mode leaves DNS to whatever this PC already uses, so it needs no resolver profile.
    if ($Mode -eq 'full' -and [string]::IsNullOrWhiteSpace([string]$p.dns_vip)) {
        # F2 profiles resolve through the server's DNS VIP, which only an updated server has.
        throw "Full mode needs a server updated for this client (params.json has no dns_vip). Nothing was changed: update the server, then reinstall this client."
    }
    $raw = Get-Content -Path $tmplPath -Raw -Encoding UTF8
    $placeholders = @([regex]::Matches($raw, '__[A-Z0-9_]+__') | ForEach-Object { $_.Value } | Select-Object -Unique)
    # F4 dns_path = tunnel: DNS to public resolvers goes through the VPN, with this device's
    # "-traffic" login (P8), so the server sends it on to the same resolver instead of AdGuard.
    $dnsOutbound = 'direct'
    if ($Mode -eq 'traffic' -and (Get-ClientSettings).dns_path -eq 'tunnel') {
        if (-not $p.traffic_login) { throw "dns_path = tunnel needs a server with per-device logins (P8): update the server, then sync again." }
        $dnsOutbound = 'proxy'
        foreach ($k in @('uuid', 'hy2_password', 'tuic_password', 'anytls_password', 'ss2022_password')) {
            # A server from before the AnyTLS route has no anytls_password in either login.
            if ($p.traffic_login.PSObject.Properties[$k]) { $p | Add-Member -NotePropertyName $k -NotePropertyValue $p.traffic_login.$k -Force }
        }
    }
    $map = @{
        '__DNS_OUTBOUND__'        = $dnsOutbound
        # IPv6 through the tunnel when the server has it; otherwise refused at once (IPv4 only).
        '__DNS_STRATEGY__'        = $(if ($p.ipv6 -eq $true) { 'prefer_ipv4' } else { 'ipv4_only' })
        '__SERVER_IPV4__'         = $p.server_ipv4
        '__DOMAIN__'              = $p.domain
        '__REALITY_SNI__'         = $p.reality_sni
        '__UUID__'                = $p.uuid
        '__REALITY_PUBLIC_KEY__'  = $p.reality_public_key
        '__REALITY_SHORT_ID__'    = $p.reality_short_id
        '__HY2_PASSWORD__'        = $p.hy2_password
        '__SALAMANDER_PASSWORD__' = $p.salamander_password
        '__TUIC_PASSWORD__'       = $p.tuic_password
        '__SS2022_PASSWORD__'     = $p.ss2022_password
        '__DNS_VIP__'             = $(if ($p.dns_vip) { $p.dns_vip } else { '10.255.255.53' })
        # F3: AdGuard's DoT certificate is for the DNS name once the server has one.
        '__DNS_TLS_NAME__'        = $(if ($p.dns_domain) { $p.dns_domain } else { $p.domain })
        # F7: what the "proxy" group starts with; the backup route only while the server has it on.
        '__DEFAULT_PROTOCOL__'    = $(Resolve-Protocol (Get-ProtocolChoice) (Test-CdnParams $p) (Test-WgParams $p) ([bool][string]$p.anytls_host))
        '__CLASH_SECRET__'        = $(Get-ClashSecret)   # F8: the window's local status API
    }
    foreach ($k in $map.Keys) {
        $raw = $raw.Replace($k, [string]$map[$k])
    }
    $raw = Expand-DohLists $raw
    # F6: the backup route, in the picker and (with the -traffic UUID in tunnel mode) last in the
    # auto/stealth groups. sing-box tests every urltest group at start, chosen or not, and this route
    # is dialed by name through the CDN: so it is in those groups only when the choice uses it, or
    # every start would look the relay up outside the tunnel and connect to it (seen 2026-12-08).
    # A protocol switch renders the profile again.
    $cdn = Format-CdnOutbound $p
    if ($cdn) {
        $raw = $raw.Replace('"__CDN_MEMBER__"', '"cdn-vmess"').Replace('"__CDN_OUTBOUND__"', $cdn)
        if ($map['__DEFAULT_PROTOCOL__'] -in @('auto', 'stealth', 'cdn-vmess')) { $raw = $raw.Replace('"__CDN_GROUP_MEMBER__"', '"cdn-vmess"') }
    }
    $raw = [regex]::Replace($raw, ',\s*"__CDN_(MEMBER|OUTBOUND|GROUP_MEMBER)__"', '')
    # The post-quantum TCP route: in the picker and in the post-quantum group, or nowhere.
    $anytls = Format-AnyTlsOutbound $p
    if ($anytls) {
        $raw = $raw.Replace('"__ANYTLS_MEMBER__"', '"anytls"').Replace('"__ANYTLS_OUTBOUND__"', $anytls)
    } else {
        $raw = [regex]::Replace($raw, ',\s*"__ANYTLS_(MEMBER|OUTBOUND)__"', '')
    }
    # WireGuard: the chosen endpoint and its picker entry, or neither. 'quantum-safe' gets the
    # UDP one as its last resort ('wg' itself is then in that group too).
    $wg = Format-WgEndpoint $p $map['__DEFAULT_PROTOCOL__']
    if ($wg) {
        $wgTag = if ($map['__DEFAULT_PROTOCOL__'] -eq 'wg-tcp') { 'wg-tcp' } else { 'wg' }
        $raw = $raw.Replace('"__WG_MEMBER__"', '"' + $wgTag + '"').Replace('"__WG_ENDPOINT__"', $wg)
        if ($wgTag -eq 'wg') { $raw = $raw.Replace('"__WG_PQ_MEMBER__"', '"wg"') }
    } else {
        $raw = [regex]::Replace($raw, ',\s*"__WG_MEMBER__"', '').Replace('"__WG_ENDPOINT__"', '')
    }
    $raw = [regex]::Replace($raw, ',\s*"__WG_PQ_MEMBER__"', '')
    $raw = Expand-Ipv6Rules $raw ($p.ipv6 -eq $true)
    if ($Mode -eq 'traffic') {
        $extra = (Get-LocalDnsServerRoutes ([string]$p.server_ipv4) | ForEach-Object { ', "' + $_ + '"' }) -join ''
        $raw = [regex]::Replace($raw, ',\s*"__DNS_SERVER_ROUTES__"', $extra)
        # strict_route on Windows = firewall rules that block DNS outside the tunnel. Traffic
        # mode wants this PC's DNS to work as without the VPN; Apply-Mode drops it if needed.
        if (-not $StrictRoute) { $raw = $raw.Replace('"strict_route": true', '"strict_route": false') }
    }
    foreach ($ph in @($placeholders)) {
        if ($raw.Contains($ph)) { throw "Template $tmplName left a placeholder unfilled: $ph" }
    }
    $outPath = $OutPath  # Apply-Mode renders beside active.json, then moves it into place
    [System.IO.File]::WriteAllText($outPath, $raw, [System.Text.UTF8Encoding]::new($false))

    $chk = & "$InstallDir\sing-box.exe" check -c $outPath 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "sing-box check failed on ${outPath}:`n$chk"
    }
    return $outPath
}

function Wait-TunInterface {
    for ($i = 0; $i -lt 30; $i++) {
        $iface = Get-NetAdapter -Name 'fortress0' -ErrorAction SilentlyContinue
        if ($iface -and $iface.Status -eq 'Up') { return $true }
        Start-Sleep -Milliseconds 300
    }
    return $false
}

function Test-DnsServer([string]$Server, [string]$Name = 'example.com') {
    # One DNS question to $Server; $true when it answers with an address. Windows' own lookup
    # (Resolve-DnsName) is used on purpose: on some PCs local firewall rules drop DNS packets a
    # script sends itself (live finding).
    try { return [bool](Resolve-DnsName -Name $Name -Type A -Server $Server -DnsOnly -QuickTimeout -ErrorAction Stop) }
    catch { return $false }
}

function Wait-DnsServer([string]$Server, [int]$Seconds) {
    # $Server answers within $Seconds in all. (Unbounded retries made one mode start take up to
    # 5 minutes while the tunnel was not ready: live finding, F9.)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $Seconds) {
        if (Test-DnsServer $Server) { return $true }
        Start-Sleep -Milliseconds 400
    }
    return $false
}

function Test-TunnelDns {
    # The tunnel is only usable if its DNS answers (sing-box answers on the TUN DNS address).
    return (Wait-DnsServer '172.19.0.2' 25)
}

function Test-SystemDns([switch]$ExpectFortressBlock) {
    # This PC's own resolver path answers. With -ExpectFortressBlock the answer must also come
    # from Fortress AdGuard (a known ad domain resolves to 0.0.0.0). At most ~20 s in all.
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt 20) {
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        try {
            $null = Resolve-DnsName -Name 'example.com' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
            if (-not $ExpectFortressBlock) { return $true }
            $ad = Resolve-DnsName -Name 'doubleclick.net' -Type A -DnsOnly -QuickTimeout -ErrorAction Stop
            if (@($ad | Where-Object { $_.IPAddress -eq '0.0.0.0' }).Count -gt 0) { return $true }
        } catch { }
        Start-Sleep -Milliseconds 500
    }
    return $false
}

function Test-TrafficTunnel([string]$Vip) {
    # Traffic mode answers no DNS itself; the tunnel works if Fortress's DNS address (routed
    # through the proxy by its own rule) answers.
    return (Wait-DnsServer $Vip 25)
}

function Test-NetworkUp {
    # F9: a real network adapter is connected with a usable IPv4 address. (Not "has a default
    # route": in Traffic mode that test said "no network" while the tunnel ran, so the start-up
    # task stopped checking it: live finding.)
    $up = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' })
    foreach ($a in $up) {
        $ip = @(Get-NetIPAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue |
                Where-Object { $_.IPAddress -notlike '169.254.*' })
        if ($ip.Count -gt 0) { return $true }
    }
    return $false
}

function Get-CurrentMode {
    # [string]: an empty file (power lost while it was written) reads as $null, not as an error.
    $m = if (Test-Path $StateMode) { ([string](Get-Content $StateMode -Raw -ErrorAction SilentlyContinue)).Trim() } else { '' }
    if ($m) { return $m }
    return 'off'
}

function Test-YogaInstalled { return [bool]($YogaExePaths | Where-Object { Test-Path $_ } | Select-Object -First 1) }
function Test-YogaRunning { return [bool](Get-Process -Name 'YogaDNS' -ErrorAction SilentlyContinue) }

function Stop-YogaDns {
    $yogaProc = Get-Process -Name 'YogaDNS' -ErrorAction SilentlyContinue
    if ($yogaProc) {
        $yogaProc | ForEach-Object { $null = $_.CloseMainWindow() }
        Start-Sleep -Milliseconds 600
        Stop-Process -Name 'YogaDNS' -Force -ErrorAction SilentlyContinue
    }
}

function Start-YogaDns {
    # YogaDNS must run in the user's session (its driver attaches there): the 'yogadns' task.
    if (Test-YogaRunning) { return }
    Start-ScheduledTask -TaskPath $TaskFolder -TaskName 'yogadns' -ErrorAction SilentlyContinue
    for ($i = 0; $i -lt 20 -and -not (Test-YogaRunning); $i++) { Start-Sleep -Milliseconds 250 }
}

function Save-PreState {
    # F4/F5: taken once, when the first mode starts from 'off'; 'off' removes it.
    if (Test-Path $PreStateFile) { return }
    $mode = Get-CurrentMode
    # A mode set by an older client: its 'off' always restarted an installed YogaDNS.
    $yoga = if ($mode -eq 'off') { Test-YogaRunning } else { Test-YogaInstalled }
    $snap = [ordered]@{ version = 1; yogadns_running = [bool]$yoga; taken_in_mode = $mode
                        taken_utc = (Get-Date).ToUniversalTime().ToString('o') }
    [System.IO.File]::WriteAllText($PreStateFile, ($snap | ConvertTo-Json), [System.Text.UTF8Encoding]::new($false))
}

function Restore-YogaDnsState {
    # Start YogaDNS again if it ran before Fortress. Never stop one the user started meanwhile.
    if (-not (Test-Path $PreStateFile) -and (Get-CurrentMode) -eq 'off') { return }  # nothing to undo
    $want = Test-YogaInstalled  # no snapshot (mode set by an older client): previous behaviour
    if (Test-Path $PreStateFile) {
        try { $want = [bool](Get-Content $PreStateFile -Raw | ConvertFrom-Json).yogadns_running } catch { }
    }
    if ($want) { Start-YogaDns }
}

function Get-RegTreeDump([string]$Path) {
    # Every key and value below $Path, as sorted text: to compare a state before and after.
    if (-not (Test-Path $Path)) { return '' }
    $lines = foreach ($item in @(Get-Item $Path) + @(Get-ChildItem $Path -Recurse -ErrorAction SilentlyContinue)) {
        $vals = ($item.GetValueNames() | Sort-Object | ForEach-Object { "$_=$($item.GetValueKind($_)):$($item.GetValue($_, $null, 'DoNotExpandEnvironmentNames'))" }) -join ';'
        "$($item.Name)|$vals"
    }
    return (@($lines) | Sort-Object) -join "`n"
}

function Get-DnsOnlyTarget {
    if (-not (Test-Path $ParamsPath)) { throw "Missing synced params: $ParamsPath" }
    $p = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
    $dns = [string]$p.dns_domain
    if (-not $dns) { throw "DNS-only needs Fortress DNS on the server (F3: dns_domain). Nothing was changed." }
    $names = @($p.devices.PSObject.Properties.Name)
    $name = if ($names -contains 'pc') { 'pc' } else { $names | Select-Object -First 1 }
    $cid = [string]$p.devices.$name
    if ($dns -notmatch '^[a-z0-9.-]+\.duckdns\.org$' -or $cid -notmatch '^[a-z0-9][a-z0-9-]{0,62}$' -or
        [string]$p.server_ipv4 -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
        throw "params.json has no usable DNS name, device ClientID or server address. Nothing was changed."
    }
    # DoH on 443 works on networks that allow nothing else; 8445 when the server has no 443 route.
    $tmpl = if ($p.doh_on_443) { "https://$dns/dns-query/$cid" } else { "https://${dns}:8445/dns-query/$cid" }
    return @{ Server = [string]$p.server_ipv4; Template = $tmpl; Device = $name; Host = $dns
              Port = $(if ($p.doh_on_443) { 443 } else { 8445 }); Path = "/dns-query/$cid" }
}

function Get-DnsOnlyConfig([hashtable]$Target) {
    # DNS-only (measured 2026-12-08): Windows' own DoH client offers only classical key exchange
    # (X25519, P-256, P-384), so DNS-only goes through sing-box instead: a DNS server on this
    # PC's loopback that sends every lookup to this device's Fortress DoH address, with the
    # post-quantum X25519MLKEM768 key exchange. It dials the server's address (the server's name
    # is never looked up) and checks the certificate for the DNS name. No VPN, no other traffic.
    $cfg = [ordered]@{
        log = [ordered]@{ level = 'warn'; timestamp = $true }
        dns = [ordered]@{
            servers = @([ordered]@{ tag = 'fortress'; type = 'https'; server = $Target.Server; server_port = [int]$Target.Port
                path = $Target.Path; headers = [ordered]@{ Host = $Target.Host }
                tls = [ordered]@{ enabled = $true; server_name = $Target.Host } })
            final = 'fortress'
        }
        inbounds = @(
            [ordered]@{ type = 'direct'; tag = 'dns-in'; listen = '127.0.0.1'; listen_port = 53 },
            [ordered]@{ type = 'direct'; tag = 'dns-in6'; listen = '::1'; listen_port = 53 })
        route = [ordered]@{
            rules = @([ordered]@{ inbound = @('dns-in', 'dns-in6'); action = 'hijack-dns' })
        }
    }
    return ($cfg | ConvertTo-Json -Depth 8)
}

function Enable-DnsOnlySettings([hashtable]$Target) {
    # F5: snapshot exactly what is changed, write the snapshot, then change it.
    Restore-DnsOnlySettings
    $ifs = Get-PhysicalDnsInterfaces
    if ($ifs.Count -eq 0) { throw "No network interface with a default route; nothing was changed." }
    New-Item -ItemType Directory -Path $DnsOnlyRegDir -Force | Out-Null
    $entries = foreach ($if in $ifs) {
        $g = '{' + ([string]$if.NetAdapter.InterfaceGuid).Trim('{}').ToUpper() + '}'
        $v4 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$g" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        $v6 = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\$g" -Name NameServer -ErrorAction SilentlyContinue).NameServer
        $dck = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$g"
        $reg = ''
        if (Test-Path $dck) {
            $reg = Join-Path $DnsOnlyRegDir ($g.Trim('{}') + '.reg')
            & reg.exe export ($dck -replace '^HKLM:\\', 'HKLM\') $reg /y | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Could not back up $dck; nothing was changed." }
        }
        [ordered]@{ guid = $g; alias = [string]$if.InterfaceAlias; v4 = [string]$v4; v6 = [string]$v6
                    dnscache_dump = (Get-RegTreeDump $dck); dnscache_reg = $reg }
    }
    # Version 2: Windows' DoH settings are no longer changed (sing-box does the DoH).
    $snap = [ordered]@{ version = 2; server = $Target.Server; template = $Target.Template; interfaces = @($entries) }
    [System.IO.File]::WriteAllText($DnsOnlyBackup, ($snap | ConvertTo-Json -Depth 6), [System.Text.UTF8Encoding]::new($false))

    # Every real interface asks the loopback DNS server (sing-box, Get-DnsOnlyConfig), IPv4 and
    # IPv6, so no lookup leaves this PC in plain DNS; while sing-box is down, lookups fail.
    foreach ($if in $ifs) { Set-DnsClientServerAddress -InterfaceIndex $if.InterfaceIndex -ServerAddresses @('127.0.0.1', '::1') }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
}

function Restore-DnsOnlySettings {
    if (-not (Test-Path $DnsOnlyBackup)) { return }
    $b = Get-Content -Path $DnsOnlyBackup -Raw | ConvertFrom-Json
    foreach ($i in @($b.interfaces)) {
        $ad = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { ('{' + ([string]$_.InterfaceGuid).Trim('{}').ToUpper() + '}') -eq $i.guid }
        if ($ad) {
            # Back to DHCP-provided servers, then the static ones this interface had (if any).
            Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses
            $servers = @((([string]$i.v4) -split '[ ,]') + (([string]$i.v6) -split '[ ,]') | Where-Object { $_ })
            if ($servers.Count -gt 0) { Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses $servers }
        }
        $dck = "HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\$($i.guid)"
        if ((Get-RegTreeDump $dck) -ne [string]$i.dnscache_dump) {
            if (Test-Path $dck) { Remove-Item -Path $dck -Recurse -Force }
            if ($i.dnscache_reg -and (Test-Path $i.dnscache_reg)) { & reg.exe import $i.dnscache_reg 2>&1 | Out-Null }
        }
    }
    if (-not $b.doh_entry) {
        # Version 2 snapshot: Windows' DoH settings were not changed.
    } elseif ($b.doh_entry.existed) {
        Set-DnsClientDohServerAddress -ServerAddress $b.server -DohTemplate $b.doh_entry.template `
            -AllowFallbackToUdp ([bool]$b.doh_entry.fallback) -AutoUpgrade ([bool]$b.doh_entry.autoupgrade) | Out-Null
    } else {
        Remove-DnsClientDohServerAddress -ServerAddress $b.server -ErrorAction SilentlyContinue
    }
    Remove-Item -Path $DnsOnlyBackup -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $DnsOnlyRegDir -Recurse -Force -ErrorAction SilentlyContinue
    Clear-DnsClientCache -ErrorAction SilentlyContinue
}

function Restore-PreFortressState {
    # Everything a mode may have changed, back to the snapshot (firewall excepted: Disable-KillSwitch).
    Restore-DnsOnlySettings
    Restore-BrowserDoh
    Restore-YogaDnsState
}

function Apply-Mode([string]$Mode) {
    Assert-Admin
    $errLog = "$DataDir\last-error.log"
    Remove-Item -Path $errLog -Force -ErrorAction SilentlyContinue
    $wasDnsOnly = (Get-CurrentMode) -eq 'dns-only'
    $stopped = $false
    $handled = $false
    try {
        Save-PreState
        # A DNS-only switch is undone first, so the profile below sees this PC's real DNS servers.
        # (If the profile then cannot be made, DNS-only is put back below: nothing changed.)
        Restore-DnsOnlySettings
        # 1. Render and check first. A profile this server cannot serve changes nothing here.
        $strict = $true
        $staged = Render-Config $Mode "$ActiveConfig.new" $strict
        $p = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
        $vip = if ($p.dns_vip) { [string]$p.dns_vip } else { '10.255.255.53' }

        Step-Exclusive "${Mode}: stop the old tunnel"
        if ($Mode -eq 'full') { Invoke-Hooks 'full' }   # P1 (opt-in); F4: Traffic mode stops no other program
        $stopped = $true
        # Kill switch armed: the block goes up before the tunnel starts, so nothing leaves this PC
        # outside a tunnel while it starts, nor if the start dies half-way (a failed start keeps
        # it up as well: Stop-FailedStart). Not armed: returns at once.
        Enable-KillSwitch $Mode -StartWindow
        # Old connections keep sending outside until reset. With the network-card block in place
        # (block rules beat every allow rule) they are reset now, as their programs cannot reconnect
        # outside; without it only once the tunnel works (below): tried 2026-12-08, programs that
        # Windows Firewall allows by rules of their own reconnected at once outside the tunnel.
        $closedEarly = if (@(Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue | Where-Object { [string]$_.Action -eq 'Block' }).Count) {
            $(try { Close-OutsideConnections ([string]$p.server_ipv4) } catch { "not checked ($($_.Exception.Message))" }) }
        Stop-FortressCore
        Move-Item -Path $staged -Destination $ActiveConfig -Force
        # WireGuard over TCP: the local wstunnel client carries it to the server (TCP 8080).
        if ((Resolve-Protocol (Get-ProtocolChoice) (Test-CdnParams $p) (Test-WgParams $p)) -eq 'wg-tcp') {
            Start-WstunnelService $p
            Set-Content -Path $WsAutoFlag -Value 'on' -NoNewline
        } else { Stop-WgTcpWstunnel }
        if ($Mode -eq 'full') {
            # F2/B9: AdGuard answers everything; YogaDNS and browser DoH would go around it.
            Stop-YogaDns
            Disable-BrowserDoh
        } else {
            # F4: this PC's DNS setup exactly as before Fortress: browsers and YogaDNS included.
            Restore-BrowserDoh
            Restore-YogaDnsState
        }

        Step-Exclusive "${Mode}: start the tunnel"
        Start-FortressCore   # B8: Windows service with restart on failure

        # 2. A start that does not work: back to normal internet, unless the kill switch is armed
        #    (then nothing may leave this PC outside a tunnel: see Stop-FailedStart).
        $problem = $null
        if (-not (Wait-TunInterface)) { $problem = 'the fortress0 adapter did not come up' }
        else {
            Set-NetIPInterface -InterfaceAlias 'fortress0' -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 5 -ErrorAction SilentlyContinue
            Set-NetIPInterface -InterfaceAlias 'fortress0' -AddressFamily IPv6 -AutomaticMetric Disabled -InterfaceMetric 5 -ErrorAction SilentlyContinue
            # The tunnel's routes now carry new connections: a start-window-only card block
            # (Traffic, backup-route choices) goes, so this PC's own DNS and the CDN work freely.
            if (@(Get-NetFirewallRule -Group $FwGroup -ErrorAction SilentlyContinue | Where-Object { [string]$_.DisplayName -like '*while the tunnel starts*' }).Count) {
                Enable-KillSwitch $Mode
            }
            Step-Exclusive "${Mode}: check the tunnel"
            if ($Mode -eq 'full') {
                if (-not (Test-TunnelDns)) { $problem = 'DNS did not answer through the tunnel (is the server up and updated?)' }
            } elseif (-not (Test-TrafficTunnel $vip)) {
                $problem = 'the tunnel did not carry traffic (is the server up?)'
            } elseif (-not (Test-SystemDns)) {
                # F4 requirement 5: strict_route's DNS firewall rules can block this PC's own DNS.
                # Traffic mode must leave DNS working exactly as without the VPN, so drop them.
                $strict = $false
                Step-Exclusive "${Mode}: second try without strict routes"
                Stop-FortressCore
                $null = Render-Config $Mode $ActiveConfig $strict
                Start-FortressCore
                Step-Exclusive "${Mode}: check the tunnel (second try)"
                if (-not (Wait-TunInterface)) { $problem = 'the fortress0 adapter did not come up (second try)' }
                elseif (-not (Test-TrafficTunnel $vip)) { $problem = 'the tunnel did not carry traffic (second try)' }
                elseif (-not (Test-SystemDns)) { $problem = "this PC's own DNS stopped working with the tunnel up" }
            }
        }
        if ($problem) {
            $handled = $true
            throw (Stop-FailedStart $Mode $problem)
        }

        Step-Exclusive "${Mode}: kill switch and status"
        Enable-KillSwitch $Mode
        # Connections that programs opened before the tunnel would carry on outside it: reset them,
        # so they reconnect through the tunnel.
        $closed = $(try { Close-OutsideConnections ([string]$p.server_ipv4) } catch { "connections opened before the tunnel: not checked ($($_.Exception.Message))" })
        Set-Content -Path $StateMode -Value $Mode -NoNewline
        $script:TrafficStrictRoute = if ($Mode -eq 'traffic') { $strict } else { $null }
        Write-PublicStatus $Mode

        Clear-DnsClientCache -ErrorAction SilentlyContinue
        Write-Output "Sovereign Fortress active mode: $Mode$(if ($Mode -eq 'traffic') { " (DNS left to this PC; strict_route=$($strict.ToString().ToLower()))" })"
        Write-Output "  $closed"
        Write-AutostartLog "${Mode}: $(if ($closedEarly) { "when the block went up, $closedEarly; once the tunnel worked, " })$closed"   # counts only, no addresses
    } catch {
        $err = $_
        if ($stopped -and -not $handled) {
            # A step after the old tunnel stopped threw (a service that did not start in time, the
            # firewall refusing a rule...): the same way back as a failed check, never half-way.
            try { $err = [System.Management.Automation.ErrorRecord]::new([Exception]::new((Stop-FailedStart $Mode $err.Exception.Message)), 'StartFailed', 'NotSpecified', $null) } catch { }
        } elseif (-not $stopped -and $wasDnsOnly) {
            # Nothing was started: DNS-only goes back (its forwarder still runs; Off if it fails).
            try { Enable-DnsOnlySettings (Get-DnsOnlyTarget) } catch { try { Apply-Off | Out-Null } catch { } }
        }
        ($err | Out-String) | Set-Content -Path $errLog -Encoding UTF8 -ErrorAction SilentlyContinue
        Write-PublicStatus (Get-CurrentMode) ("Switch to '$Mode' failed: " + $err.Exception.Message)
        throw $err
    }
}

function Test-LocalAddress([string]$Address) {
    # The LAN, loopback, link-local and similar: never a destination on the internet.
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse(($Address -replace '%.*$', ''), [ref]$ip)) { return $true }
    if ([System.Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6SiteLocal -or $ip.IsIPv6Multicast) { return $true }
    $b = $ip.GetAddressBytes()
    if ($ip.AddressFamily -eq 'InterNetworkV6') {
        if ($ip.IsIPv4MappedToIPv6) { return (Test-LocalAddress $ip.MapToIPv4().ToString()) }
        return (($b[0] -band 0xFE) -eq 0xFC) -or ($b | Where-Object { $_ -ne 0 }).Count -eq 0   # ULA, ::
    }
    return ($b[0] -eq 10) -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or
        ($b[0] -eq 169 -and $b[1] -eq 254) -or ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) -or ($b[0] -eq 0) -or ($b[0] -ge 224)
}

function Get-OutsideTcpConnections([string]$ServerIpv4) {
    # TCP connections that were opened before the tunnel came up and still run outside it: Windows
    # keeps sending them from the network card's address (strong host model), around the tunnel
    # and the kill switch, whose block applies to new connections only (seen live 2026-12-08).
    # Not: the tunnel itself (sing-box, wstunnel), connections inside the tunnel, the LAN.
    $tun = @(Get-NetIPAddress -InterfaceAlias 'fortress0' -ErrorAction SilentlyContinue | ForEach-Object { $_.IPAddress -replace '%.*$', '' })
    $ours = @(Get-Process -Name 'sing-box', 'wstunnel' -ErrorAction SilentlyContinue | ForEach-Object { $_.Id })
    @(Get-NetTCPConnection -State Established -ErrorAction SilentlyContinue | Where-Object {
        ($tun -notcontains ($_.LocalAddress -replace '%.*$', '')) -and [string]$_.RemoteAddress -ne $ServerIpv4 -and
        ($ours -notcontains $_.OwningProcess) -and -not (Test-LocalAddress ([string]$_.RemoteAddress))
    })
}

function Reset-TcpConnection([string]$LocalAddress, [int]$LocalPort, [string]$RemoteAddress, [int]$RemotePort) {
    # Windows' SetTcpEntry(DELETE_TCB): the connection ends with a reset and the program opens a
    # new one, which now goes through the tunnel. IPv4 only: Windows offers no such call for IPv6.
    if (-not ('Fortress.TcpReset' -as [type])) {
        Add-Type -Namespace Fortress -Name TcpReset -UsingNamespace System.Net -MemberDefinition @'
[System.Runtime.InteropServices.StructLayout(System.Runtime.InteropServices.LayoutKind.Sequential)]
public struct MibTcpRow { public uint State, LocalAddr, LocalPort, RemoteAddr, RemotePort; }
[System.Runtime.InteropServices.DllImport("iphlpapi.dll")] static extern int SetTcpEntry(ref MibTcpRow row);
static uint Addr(string a) { return System.BitConverter.ToUInt32(IPAddress.Parse(a).GetAddressBytes(), 0); }
static uint Port(int p) { return (uint)(ushort)IPAddress.HostToNetworkOrder(unchecked((short)p)); }
public static int Reset(string la, int lp, string ra, int rp) {
    var row = new MibTcpRow { State = 12, LocalAddr = Addr(la), LocalPort = Port(lp), RemoteAddr = Addr(ra), RemotePort = Port(rp) };
    return SetTcpEntry(ref row);
}
'@
    }
    return [Fortress.TcpReset]::Reset($LocalAddress, $LocalPort, $RemoteAddress, $RemotePort)
}

function Close-OutsideConnections([string]$ServerIpv4) {
    # Full/Traffic: every connection must run through the tunnel, also those opened before it.
    $reset, $failed, $v6, $v6blocked = 0, 0, 0, 0
    foreach ($c in (Get-OutsideTcpConnections $ServerIpv4)) {
        $la, $ra = ([string]$c.LocalAddress -replace '%.*$', ''), [string]$c.RemoteAddress
        if ($la.Contains(':') -or $ra.Contains(':')) {
            $v6++
            if (Block-OutsideIpv6Flow ([int]$c.LocalPort) ($ra -replace '%.*$', '') ([int]$c.RemotePort)) { $v6blocked++ }
            continue
        }
        if ((Reset-TcpConnection $la ([int]$c.LocalPort) $ra ([int]$c.RemotePort)) -eq 0) { $reset++ } else { $failed++ }
    }
    return "connections opened before the tunnel: $reset reset$(if ($failed) { ", $failed could not be reset" })$(if ($v6) { ", $v6blocked of $v6 over IPv6 blocked on the network card" })"
}

function Block-OutsideIpv6Flow([int]$LocalPort, [string]$RemoteAddress, [int]$RemotePort) {
    # Windows has no reset for IPv6 connections. Live 2026-12-09 (Traffic, a network with IPv6): one
    # opened before the tunnel kept sending from the card's own IPv6 address after the start
    # window's card block was lifted. A block for exactly that flow on the network card stops it
    # (Windows re-checks existing connections against new rules); the program reconnects through
    # the tunnel. Off removes it with the rest of the group.
    $cards = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | ForEach-Object { [string]$_.Name } | Where-Object { $_ })
    if ($cards.Count -eq 0) { return $false }   # never a block without an interface: it would hit the tunnel too
    try {
        New-NetFirewallRule -Group $FwGroup -DisplayName 'SovereignFortress KS - IPv6 connection opened before the tunnel' -Direction Outbound `
            -Action Block -Profile Any -Protocol TCP -LocalPort $LocalPort -RemoteAddress $RemoteAddress -RemotePort $RemotePort `
            -InterfaceAlias $cards -ErrorAction Stop | Out-Null
        return $true
    } catch { return $false }
}

function Stop-FailedStart([string]$Mode, [string]$Problem) {
    # A Full/Traffic start that did not work; returns the message for the user.
    # Kill switch armed: nothing may leave this PC outside a tunnel (also while the server is
    # locked or the network blocks the chosen protocol), so the block stays on and the mode stays
    # chosen: the start-up task keeps retrying and 'off' is the way back to the normal connection.
    # Otherwise: Off, so a failed start never strands this PC without internet.
    if ((Test-KillSwitchEnabled) -and $Mode -in @('full', 'traffic')) {
        try {
            Enable-KillSwitch $Mode | Out-Null
            Set-Content -Path $StateMode -Value $Mode -NoNewline
            return "Could not start '$Mode': $Problem. The kill switch is blocking traffic until the tunnel works (it keeps retrying); choose Off for your normal connection. Logs: $LogDir"
        } catch {
            # The block itself could not be put in place: Off is then the honest state.
            Write-Warning "Kill switch could not be applied: $($_.Exception.Message)"
        }
    }
    try { Apply-Off | Out-Null } catch { Write-Warning "Off did not complete: $($_.Exception.Message)" }
    return "Could not start '$Mode': $Problem. Fortress is OFF again and your normal connection is back. Logs: $LogDir"
}

function Apply-DnsOnly {
    # F5: no VPN; sing-box on this PC's loopback sends every lookup to this device's Fortress DNS
    # address over post-quantum DoH (Get-DnsOnlyConfig), and Windows asks only that loopback.
    Assert-Admin
    $errLog = "$DataDir\last-error.log"
    Remove-Item -Path $errLog -Force -ErrorAction SilentlyContinue
    try {
        $target = Get-DnsOnlyTarget   # throws (nothing changed) without Fortress DNS
        # Rendered and checked before anything changes.
        $staged = "$ActiveConfig.new"
        [System.IO.File]::WriteAllText($staged, (Get-DnsOnlyConfig $target), [System.Text.UTF8Encoding]::new($false))
        $chk = & "$InstallDir\sing-box.exe" check -c $staged 2>&1
        if ($LASTEXITCODE -ne 0) { Remove-Item $staged -Force -ErrorAction SilentlyContinue; throw "sing-box check failed on the DNS-only profile: $chk. Nothing was changed." }
        Save-PreState
        $changed = $true          # from here on, a failure goes back to Off (catch below)
        Step-Exclusive 'dns-only: stop the tunnel'
        Stop-FortressCore
        Stop-WgTcpWstunnel
        Disable-KillSwitch
        Stop-YogaDns              # its own resolver would go around Fortress DNS
        Disable-BrowserDoh        # browsers' own DoH too
        Move-Item -Path $staged -Destination $ActiveConfig -Force
        Step-Exclusive 'dns-only: start the DNS forwarder'
        Start-FortressCore
        Enable-DnsOnlySettings $target
        Step-Exclusive 'dns-only: check DNS'
        if (-not (Test-SystemDns -ExpectFortressBlock)) {
            $changed = $false
            Apply-Off | Out-Null
            throw "DNS-only did not get answers from Fortress DNS ($($target.Template -replace '/dns-query/.*$', '/dns-query/...')). Everything is restored and Fortress is OFF."
        }
        Set-Content -Path $StateMode -Value 'dns-only' -NoNewline
        Write-PublicStatus 'dns-only'
        Write-Output "Sovereign Fortress DNS-only: Windows -> local forwarder -> post-quantum DoH -> Fortress DNS (device '$($target.Device)'), no VPN."
    } catch {
        # A step that threw after something changed (the forwarder did not start...): Off, never half-way.
        $err = $_
        if ($changed) { try { Apply-Off | Out-Null } catch { Write-Warning "Off did not complete: $($_.Exception.Message)" } }
        ($err | Out-String) | Set-Content -Path $errLog -Encoding UTF8 -ErrorAction SilentlyContinue
        Write-PublicStatus (Get-CurrentMode) ("Switch to 'dns-only' failed: " + $err.Exception.Message)
        throw $err
    }
}

function Apply-Off {
    Assert-Admin
    Remove-Item -Path "$DataDir\last-error.log" -Force -ErrorAction SilentlyContinue
    Step-Exclusive 'off: stop the tunnel'
    Stop-FortressCore
    Stop-WgTcpWstunnel
    Step-Exclusive 'off: restore firewall and DNS'
    Disable-KillSwitch
    Restore-PreFortressState
    Remove-Item -Path $PreStateFile -Force -ErrorAction SilentlyContinue
    Set-Content -Path $StateMode -Value 'off' -NoNewline
    Write-PublicStatus 'off'
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Write-Output "Sovereign Fortress is OFF (restored firewall, DNS settings, browser DoH and YogaDNS)."
}

function Read-AutostartChoice {
    # F9: the start-up mode as stored; 'off' when none or unreadable.
    $m = ''
    if (Test-Path $AutostartFile -ErrorAction SilentlyContinue) {
        $m = [string](Get-Content -Path $AutostartFile -Raw -ErrorAction SilentlyContinue)
    }
    $m = $m.Trim()
    if ($m -cin $AutostartModes) { return $m }
    return 'off'
}

function Get-Autostart {
    # F9: what the start-up task starts: the stored choice, unless [client] start_on_boot = false.
    if (-not (Get-ClientSettings).start_on_boot) { return 'off' }
    return Read-AutostartChoice
}

function Set-Autostart([string]$Mode) {
    if ($Mode -cnotin @($AutostartModes + 'off')) { throw "Unknown start-up mode: $Mode" }
    [System.IO.File]::WriteAllText($AutostartFile, $Mode, [System.Text.UTF8Encoding]::new($false))
}

function Get-AwakeSeconds {
    # Seconds this PC has been awake since it started (Windows' unbiased interrupt time: sleep and
    # hibernation do not count). Time limits on the change lock count only awake time, so a
    # switch the laptop slept through gets its full time again after waking. Wall clock if the
    # call is not available (then a holder that slept through may be ended early: still safe).
    try {
        if (-not ('Fortress.AwakeClock' -as [type])) {
            Add-Type -Namespace Fortress -Name AwakeClock -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool QueryUnbiasedInterruptTime(out ulong t);'
        }
        $t = [uint64]0
        if ([Fortress.AwakeClock]::QueryUnbiasedInterruptTime([ref]$t)) { return [double]$t / 1e7 }
    } catch { }
    return [double]([datetime]::UtcNow.Ticks / 1e7)
}

function Read-ExclusiveLease {
    try { if (Test-Path $ExclusiveLease) { return (Get-Content -Path $ExclusiveLease -Raw | ConvertFrom-Json) } } catch { }
    return $null
}

function Step-Exclusive([string]$Step) {
    # The change holding the lock moved on to $Step: it is alive, and its time limit starts again.
    # Each step is bounded (service stops and starts, DNS checks), so a holder that stops moving
    # on for longer than its limit is hung. Outside the lock it does nothing.
    if ($script:ExclusiveDepth -le 0 -or -not $script:ExclusiveHold) { return }
    try {
        $me = [Diagnostics.Process]::GetCurrentProcess()
        $lease = [ordered]@{
            pid = $me.Id; started = $me.StartTime.ToUniversalTime().ToString('o')
            what = $script:ExclusiveWhat; step = $Step; limit = $script:ExclusiveHold
            since_awake = $script:ExclusiveSince; beat_awake = (Get-AwakeSeconds); beat_utc = [datetime]::UtcNow.ToString('o')
        }
        [System.IO.File]::WriteAllText($ExclusiveLease, ($lease | ConvertTo-Json -Compress), [System.Text.UTF8Encoding]::new($false))
    } catch { }
}

function Get-ExclusiveVerdict($Lease, [double]$AwakeNow, [datetime]$UtcNow) {
    # How long the lock holder has not moved on, in awake time ('stuck') and how long the PC
    # slept meanwhile ('slept'); 'stale' once 'stuck' passes the holder's own limit. A lease from
    # before a restart (awake time went backwards) is stale too.
    $r = @{ stale = $false; stuck = 0.0; slept = 0.0; running = 0.0 }
    if (-not $Lease -or $null -eq $Lease.beat_awake) { return $r }
    $UtcNow = $UtcNow.ToUniversalTime()
    $limit = [Math]::Max(30, [int]$Lease.limit)
    $r.stuck = $AwakeNow - [double]$Lease.beat_awake
    if ($null -ne $Lease.since_awake) { $r.running = $AwakeNow - [double]$Lease.since_awake }
    try { $r.slept = [Math]::Max(0, ($UtcNow - ([datetime]$Lease.beat_utc).ToUniversalTime()).TotalSeconds - $r.stuck) } catch { }
    $r.stale = ($r.stuck -lt 0) -or ($r.stuck -gt $limit)
    return $r
}

function Get-LeaseHolder($Lease) {
    # The process the lease names, only if it is still that very process (same start time) and
    # a PowerShell: a reused process number is never ended.
    if (-not $Lease -or -not $Lease.pid) { return $null }
    $p = Get-Process -Id ([int]$Lease.pid) -ErrorAction SilentlyContinue
    if (-not $p -or $p.ProcessName -notmatch '^(powershell|pwsh)$') { return $null }
    try {
        $want = ([datetime]$Lease.started).ToUniversalTime()
        if ([Math]::Abs(($p.StartTime.ToUniversalTime() - $want).TotalSeconds) -gt 2) { return $null }
    } catch { return $null }
    return $p
}

function Format-ExclusiveLease($Lease, $Verdict) {
    if (-not $Lease) { return 'another Fortress change' }
    $what = if ([string]$Lease.what) { "'$([string]$Lease.what)'" } else { 'another Fortress change' }
    $t = "$what (step '$([string]$Lease.step)', no progress for $([int]$Verdict.stuck) s"
    if ($Verdict.slept -ge 60) { $t += "; the PC slept $([int]($Verdict.slept / 60)) min meanwhile" }
    return "$t)"
}

function Protect-AfterAbandonedChange([string]$Why) {
    # The change before this one never finished (it hung and was ended, or its process died), so
    # this PC may be half-way between two modes. Fail safe: with the kill switch chosen and a VPN
    # mode recorded (or its firewall block still saved), the block goes back on before anything
    # else; nothing here ever lifts it. Then the change that took over decides the rest.
    Write-AutostartLog "change lock taken over: $Why"
    try {
        if ((Test-KillSwitchEnabled) -and ((Get-CurrentMode) -in @('full', 'traffic') -or (Test-Path $FwBackup))) {
            Enable-KillSwitch
            Write-AutostartLog '  kill switch is on again (blocks traffic until a tunnel works)'
        }
    } catch { Write-AutostartLog "  kill switch check failed: $($_.Exception.Message)" }
}

function Invoke-Exclusive([scriptblock]$Body, [int]$WaitSec = 120, [int]$HoldSec = 90) {
    # F9: one change at a time across processes (a mode switch, the start-up task, a protocol
    # switch, install). Nested calls in the same process just run. Without admin rights the body
    # runs as is: everything it could change needs them, and it says so itself.
    # The holder keeps a lease (Step-Exclusive). A holder that makes no progress for $HoldSec of
    # awake time is hung (seen when the laptop slept during a switch): the next waiter ends it,
    # puts the kill switch back first, and goes on. A waiter gives up after $WaitSec of awake
    # time with a clear message, so tasks do not pile up behind a slow change.
    if ($script:ExclusiveDepth -gt 0 -or -not (Test-IsAdmin)) { return (& $Body) }
    $sec = New-Object System.Security.AccessControl.MutexSecurity
    foreach ($who in @('NT AUTHORITY\SYSTEM', 'BUILTIN\Administrators')) {
        $sec.AddAccessRule((New-Object System.Security.AccessControl.MutexAccessRule($who, 'FullControl', 'Allow')))
    }
    $created = $false
    $m = [System.Threading.Mutex]::new($false, $ExclusiveName, [ref]$created, $sec)
    $owned = $false; $why = $null; $ended = $false; $killFailed = $false
    try {
        $t0 = Get-AwakeSeconds
        while ($true) {
            try { $owned = $m.WaitOne(1000) }
            catch [System.Threading.AbandonedMutexException] {
                $owned = $true
                if (-not $why) {
                    $lease = Read-ExclusiveLease
                    $why = "$(Format-ExclusiveLease $lease (Get-ExclusiveVerdict $lease (Get-AwakeSeconds) ([datetime]::UtcNow))) ended without finishing"
                }
            }
            if ($owned) {
                # A lock record left behind means the change before this one never finished: it
                # is removed on every normal release. When that change's process is gone and no
                # one else held the lock open, Windows drops the lock entirely (no "abandoned"
                # signal), so the record is the only trace (live finding).
                if (-not $why) {
                    $left = Read-ExclusiveLease
                    if ($left -and $left.pid -and [int]$left.pid -ne $PID) {
                        $why = "$(Format-ExclusiveLease $left (Get-ExclusiveVerdict $left (Get-AwakeSeconds) ([datetime]::UtcNow))) ended without finishing"
                    }
                }
                break
            }
            $lease = Read-ExclusiveLease
            $v = Get-ExclusiveVerdict $lease (Get-AwakeSeconds) ([datetime]::UtcNow)
            if ($v.stale -and -not $ended) {
                $holder = Get-LeaseHolder $lease
                if ($holder) {
                    try {
                        try { [System.Diagnostics.Process]::EnterDebugMode() } catch { }   # an admin ending a SYSTEM task
                        $holder.Kill()
                        $null = $holder.WaitForExit(10000)
                        $ended = $true
                        $why = "$(Format-ExclusiveLease $lease $v) was hung and has been ended"
                        Write-AutostartLog "ended a hung change: $why"
                    } catch { $killFailed = $true }
                    finally { try { [System.Diagnostics.Process]::LeaveDebugMode() } catch { } }
                    if ($ended) { continue }   # its lock is now abandoned: the next wait takes it
                }
            }
            if ((Get-AwakeSeconds) - $t0 -ge $WaitSec) {
                $who = Format-ExclusiveLease $lease $v
                if ($killFailed) { $who += ', and it could not be ended' }
                throw "Another Fortress change is still running: $who. Nothing was changed; try again in a minute."
            }
        }
        $script:ExclusiveDepth = 1
        $script:ExclusiveHold = $HoldSec
        $script:ExclusiveWhat = "$Action $Value".Trim()
        $script:ExclusiveSince = Get-AwakeSeconds
        Step-Exclusive 'begin'
        if ($why) { Protect-AfterAbandonedChange $why }
        & $Body
    } finally {
        $script:ExclusiveDepth = 0
        $script:ExclusiveHold = 0
        if ($owned) {
            Remove-Item -Path $ExclusiveLease -Force -ErrorAction SilentlyContinue
            $m.ReleaseMutex()
        }
        $m.Dispose()
        # The ended holder may have been the start-up task itself: it runs again (one copy only).
        if ($ended) {
            try {
                if ((Get-Autostart) -ne 'off') { Start-ScheduledTask -TaskPath $TaskFolder -TaskName 'autostart' -ErrorAction SilentlyContinue }
            } catch { }
        }
    }
}

function Write-AutostartLog([string]$Text) {
    # F9: what the start-up task did, one line each (no secrets), kept under 256 KB.
    try {
        New-Item -ItemType Directory -Path $LogDir -Force | Out-Null
        if ((Test-Path $AutostartLog) -and (Get-Item $AutostartLog).Length -gt 262144) {
            [System.IO.File]::WriteAllLines($AutostartLog, [string[]](Get-Content -Path $AutostartLog -Tail 400), [System.Text.UTF8Encoding]::new($false))
        }
        $one = (($Text -split "`r?`n" | Where-Object { $_.Trim() }) -join ' | ')
        [System.IO.File]::AppendAllText($AutostartLog, "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $one`r`n", [System.Text.UTF8Encoding]::new($false))
    } catch { }
}

function Test-CoreRunning {
    $svc = Get-Service -Name $CoreSvc -ErrorAction SilentlyContinue
    return [bool]($svc -and $svc.Status -in @('Running', 'StartPending'))
}

function Test-ModeWorking([string]$Mode) {
    # F9: one quick check (a few seconds at most) that the running mode does its job.
    # Asking sing-box's or Fortress's DNS address directly skips Windows' DNS cache.
    try {
        if ($Mode -eq 'full') { return (Wait-DnsServer '172.19.0.2' 5) }
        if ($Mode -eq 'traffic') {
            $p = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
            $vip = if ($p.dns_vip) { [string]$p.dns_vip } else { '10.255.255.53' }
            return (Wait-DnsServer $vip 5)
        }
        if ($Mode -eq 'dns-only') {
            # A new name each time, so the cache cannot answer; "no such name" is an answer too.
            $name = 'fortress-check-' + [guid]::NewGuid().ToString('N').Substring(0, 12) + '.example.com'
            try { $null = Resolve-DnsName -Name $name -Type A -DnsOnly -QuickTimeout -ErrorAction Stop; return $true }
            catch { return ($_.FullyQualifiedErrorId -like 'DNS_ERROR_RCODE_NAME_ERROR*' -or $_.Exception.NativeErrorCode -eq 9003) }
        }
    } catch { }
    return $false
}

function Get-ResumeStep([string]$Want, [string]$Current, [bool]$CoreRunning, [bool]$NetworkUp, [int]$BadChecks) {
    # F9: what the start-up task does next: 'stop' (no start-up mode), 'wait' (no network yet),
    # 'start' (the mode is not running), 'repair' (it runs, but three checks in a row failed),
    # 'watch' (it runs: check it).
    if ($Want -cnotin $AutostartModes) { return 'stop' }
    if (-not $NetworkUp) { return 'wait' }
    if ($Current -ne $Want -or -not $CoreRunning) { return 'start' }   # DNS-only runs sing-box too (its forwarder)
    if ($BadChecks -ge 3) { return 'repair' }
    return 'watch'
}

function Start-AutostartMode([string]$Mode, [switch]$Again) {
    # F9: start the start-up mode. A start that fails leaves the normal connection, exactly as a
    # failed start from the window does; the start-up task tries again later.
    try {
        $out = Invoke-Exclusive {
            if ((Get-Autostart) -ne $Mode) { return 'skipped: the start-up mode changed meanwhile' }
            if (-not $Again -and (Get-CurrentMode) -eq $Mode -and (Test-CoreRunning)) {
                return "skipped: $Mode is already running"
            }
            if ($Mode -eq 'dns-only') { Apply-DnsOnly } else { Apply-Mode $Mode }
        }
        Write-AutostartLog "start ${Mode}: $(@($out) -join ' ')"
        return $true
    } catch {
        Write-AutostartLog "start $Mode failed: $($_.Exception.Message)"
        return $false
    }
}

function Repair-AutostartMode([string]$Mode) {
    # F9: the mode runs but stopped answering. Full/Traffic: restart only the tunnel core, so the
    # kill switch stays in place (a tunnel that drops must not leak). DNS-only: start it again.
    if ($Mode -eq 'dns-only') { $null = Start-AutostartMode $Mode -Again; return }
    try {
        Invoke-Exclusive {
            if ((Get-Autostart) -ne $Mode -or (Get-CurrentMode) -ne $Mode) { return }
            if (Test-Path $WsAutoFlag) { try { Restart-ServiceBounded $WsSvc } catch { } }   # wg-tcp
            Step-Exclusive 'restart the tunnel core'
            Restart-ServiceBounded $CoreSvc
            if (Wait-TunInterface) {
                Set-NetIPInterface -InterfaceAlias 'fortress0' -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric 5 -ErrorAction SilentlyContinue
                Set-NetIPInterface -InterfaceAlias 'fortress0' -AddressFamily IPv6 -AutomaticMetric Disabled -InterfaceMetric 5 -ErrorAction SilentlyContinue
            }
        }
        Write-AutostartLog "repair ${Mode}: the tunnel stopped answering, so its core was restarted"
    } catch { Write-AutostartLog "repair $Mode failed: $($_.Exception.Message)" }
}

function Wait-Autostart([int]$Seconds, [string]$Mode, [switch]$UntilNetwork) {
    # F9: sleep in 2 s steps and end early when the start-up mode changes (or, with
    # -UntilNetwork, as soon as a network is up). While Full or DNS-only runs, YogaDNS stays
    # paused, as the mode switch left it (its own autorun starts it at logon).
    for ($t = 0; $t -lt $Seconds; $t += 2) {
        Start-Sleep -Seconds 2
        if ((Get-Autostart) -ne $Mode) { return }
        if ($UntilNetwork -and (Test-NetworkUp)) { return }
        if ($Mode -in @('full', 'dns-only') -and (Get-CurrentMode) -eq $Mode -and (Test-YogaRunning) -and (Get-Autostart) -eq $Mode) {
            Stop-YogaDns
            Write-AutostartLog "YogaDNS was started (its own autorun); paused again while $Mode runs"
        }
    }
}

function Invoke-Resume {
    # F9: the start-up task. Windows runs it at boot, before anyone logs in; choosing a mode
    # starts it too. It runs while a start-up mode is set: starts that mode as soon as a network
    # is up, checks every 10 s that it works, restarts the tunnel after three failed checks in a
    # row (at most once a minute), and tries a failed start again (after 10 s, then up to every
    # minute). 'off' ends it. (It used to be 30 s checks and up to 5 minutes between tries: the
    # PC then waited 2-5 minutes for its internet after a restart or a network change.)
    Assert-Admin
    $want = Get-Autostart
    if ($want -eq 'off') {
        # A boot without a start-up mode starts clean, as every boot did before F9.
        $up = (Get-Date) - (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        if ($up.TotalMinutes -lt 15) { Invoke-Exclusive { Apply-Off } | Out-Null }
        return
    }
    Write-AutostartLog "start-up task running (start-up mode: $want)"
    $bad = 0; $fails = 0; $next = [datetime]::MinValue; $lastRepair = [datetime]::MinValue; $waiting = $false
    while ($true) {
        $want = Get-Autostart
        $cur = Get-CurrentMode
        $step = Get-ResumeStep $want $cur (Test-CoreRunning) (Test-NetworkUp) $bad
        if ($step -eq 'stop') { Write-AutostartLog 'start-up mode is off: the start-up task ends'; return }
        if ($step -eq 'wait') {
            if (-not $waiting) { Write-AutostartLog 'waiting for a network connection'; $waiting = $true }
            Wait-Autostart 60 $want -UntilNetwork
            continue
        }
        if ($waiting) { Write-AutostartLog 'network connected'; $waiting = $false }
        if ($step -eq 'start' -and $cur -eq $want) {
            # The core is down while its mode is on: after a crash its service restarts it within
            # seconds (B8), so give it that chance; after a boot it stays down and is started here.
            $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
            if (((Get-Date) - $boot).TotalMinutes -gt 5) {
                Start-Sleep -Seconds 6
                if (Test-CoreRunning) { $step = 'watch' }
            }
        }
        if ($step -eq 'start') {
            if ((Get-Date) -ge $next) {
                $t0 = Get-Date
                if (Start-AutostartMode $want) { $fails = 0; $bad = 0; Write-AutostartLog "  (took $([int]((Get-Date) - $t0).TotalSeconds) s)" }
                else { $fails++; $next = (Get-Date).AddSeconds([Math]::Min(60, 10 * [Math]::Pow(2, $fails - 1))) }
            }
        } elseif ($step -eq 'watch') {
            if (Test-ModeWorking $want) { $bad = 0 } else { $bad++ }
        } elseif ($step -eq 'repair') {
            if (((Get-Date) - $lastRepair).TotalSeconds -ge 60) { Repair-AutostartMode $want; $lastRepair = Get-Date }
            $bad = 0
        }
        Wait-Autostart $(if ($step -eq 'start') { 4 } else { 10 }) $want
    }
}

function Invoke-UserMode([string]$Mode) {
    # F9: a mode chosen in the window or on the command line. Once it works it is the start-up
    # mode, and the start-up task (which keeps it working) runs from now on.
    Invoke-Exclusive {
        if ($Mode -eq 'dns-only') { Apply-DnsOnly } else { Apply-Mode $Mode }
        Set-Autostart $Mode
        Write-PublicStatus $Mode
    }
    if ((Get-Autostart) -ne 'off') {
        Start-ScheduledTask -TaskPath $TaskFolder -TaskName 'autostart' -ErrorAction SilentlyContinue
    }
}

function Invoke-UserOff {
    # F9: 'off' also ends the start-up mode: at once, so the start-up task stops trying, and again
    # once any mode switch still running has finished (that switch sets its own start-up mode
    # when it succeeds, and Off pressed during it must still win). Windows then starts with
    # Fortress off until a mode is chosen again.
    Set-Autostart 'off'
    Invoke-Exclusive {
        Set-Autostart 'off'
        Apply-Off
    }
}

function Lock-DirectoryAcl([string]$Path, [switch]$AllowUsersRead) {
    # Protected ACL: no inherited entries, SYSTEM + Administrators full control. Users get
    # read/execute only where -AllowUsersRead is passed (program files, public status).
    $acl = Get-Acl $Path
    # Owned by Administrators: an owner may always rewrite a folder's permissions, so a folder a
    # standard user created first must not stay theirs. (Only an elevated process may set it.)
    $me = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    if ($me.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
        $acl.SetOwner((New-Object System.Security.Principal.NTAccount('BUILTIN\Administrators')))
    }
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($rule in @($acl.Access)) { [void]$acl.RemoveAccessRule($rule) }
    $inherit = 'ContainerInherit,ObjectInherit'
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', $inherit, 'None', 'Allow')))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', $inherit, 'None', 'Allow')))
    if ($AllowUsersRead) {
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Users', 'ReadAndExecute', $inherit, 'None', 'Allow')))
    }
    Set-Acl -Path $Path -AclObject $acl
}

function New-LockedDirectory([string]$Path, [switch]$AllowUsersRead) {
    # S7: a fresh folder that only SYSTEM and Administrators control. Under C:\ProgramData any
    # user may create folders, so one planted there before install (to keep control of what
    # SYSTEM later runs from it) is refused, never adopted.
    for ($i = 0; $i -lt 5 -and (Test-Path -LiteralPath $Path); $i++) {
        Start-Sleep -Seconds 1   # a task that was just stopped may still hold a file for a moment
        Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $Path) {
        throw "$Path could not be removed (a program may be using a file in it). Close it, or restart Windows, and run install again."
    }
    New-Item -ItemType Directory -Path $Path -ErrorAction Stop | Out-Null
    Lock-DirectoryAcl $Path -AllowUsersRead:$AllowUsersRead
    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or @(Get-ChildItem -LiteralPath $Path -Force).Count -gt 0) {
        throw "$Path changed while it was being created (another account wrote to it); install stopped."
    }
}

function Get-PublicServerFacts {
    # F8: the only two things the public status takes from the admin-only parameters: the
    # server's address (every profile dials it, so it is public anyway) and whether the backup
    # route is on.
    $out = @{ server_ipv4 = ''; backup_route = $false }
    try {
        $sp = Get-Content -Path $ParamsPath -Raw -ErrorAction Stop | ConvertFrom-Json
        if ([string]$sp.server_ipv4 -match '^\d{1,3}(\.\d{1,3}){3}$') { $out.server_ipv4 = [string]$sp.server_ipv4 }
        $out.backup_route = (Test-CdnParams $sp)
    } catch { }
    return $out
}

function Write-PublicStatus([string]$Mode, [string]$ErrorText = '') {
    # Only non-secret fields: mode, a one-line error summary, kill-switch state, timestamp.
    if (-not (Test-Path $PublicDir)) { return }
    $summary = ''
    if ($ErrorText) {
        $summary = ($ErrorText -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1)
        if ($summary.Length -gt 200) { $summary = $summary.Substring(0, 200) }
    }
    $ks = if (Test-KillSwitchEnabled) { 'on' } else { 'off' }
    $obj = [ordered]@{ mode = $Mode; error = $summary; kill_switch = $ks; updated_utc = (Get-Date).ToUniversalTime().ToString('o') }
    # F7/F8: for the Fortress window.
    $obj.protocol = Get-ProtocolChoice
    $obj.clash_controller = $ClashController
    $facts = Get-PublicServerFacts
    if ($facts.server_ipv4) { $obj.server_ipv4 = $facts.server_ipv4 }
    $obj.backup_route = $facts.backup_route
    $obj.startup_mode = Get-Autostart   # F9: what Windows starts at boot ('off': nothing)
    if ($Mode -eq 'traffic') {
        # F4: whether strict_route had to be dropped so this PC's own DNS keeps working.
        $sr = $script:TrafficStrictRoute
        if ($null -eq $sr) { $prev = Read-PublicStatus; if ($prev) { $sr = $prev.traffic_strict_route } }
        $obj.traffic_strict_route = $sr
    }
    [System.IO.File]::WriteAllText($StatusFile, ($obj | ConvertTo-Json), [System.Text.UTF8Encoding]::new($false))
}

function Read-PublicStatus {
    if (-not (Test-Path $StatusFile)) { return $null }
    try { return (Get-Content $StatusFile -Raw | ConvertFrom-Json) } catch { return $null }
}

function Show-FortressToast([string]$Text) {
    # Built-in WinRT toast API; shown under the Windows PowerShell app identity.
    try {
        $null = [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
        $tpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
        $nodes = $tpl.GetElementsByTagName('text')
        $null = $nodes.Item(0).AppendChild($tpl.CreateTextNode('Sovereign Fortress'))
        $null = $nodes.Item(1).AppendChild($tpl.CreateTextNode($Text))
        $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
        [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show([Windows.UI.Notifications.ToastNotification]::new($tpl))
    } catch {
        Write-Warning "Sovereign Fortress: $Text"
    }
}

function Invoke-ClashApi([string]$Method, [string]$Path, [string]$Secret, [string]$Body = '', [int]$TimeoutMs = 9000) {
    # sing-box's local status API (127.0.0.1 only), never through a proxy; $null when it fails.
    try {
        $req = [System.Net.HttpWebRequest]::Create("http://$ClashController$Path")
        $req.Method = $Method
        $req.Proxy = $null
        $req.Timeout = $TimeoutMs
        $req.ReadWriteTimeout = $TimeoutMs
        $req.Headers.Add('Authorization', "Bearer $Secret")
        if ($Body) {
            $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
            $req.ContentType = 'application/json'
            $req.ContentLength = $bytes.Length
            $stream = $req.GetRequestStream()
            try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Close() }
        }
        $resp = $req.GetResponse()
        try { $text = (New-Object System.IO.StreamReader($resp.GetResponseStream())).ReadToEnd() } finally { $resp.Close() }
        if ($text.Trim()) { return ($text | ConvertFrom-Json) }
        return [pscustomobject]@{ ok = $true }
    } catch { return $null }
}

function Test-PqGroup([string]$Secret) {
    # One check of the post-quantum group (its fastest member), as sing-box's own checks do it.
    $q = 'timeout=5000&url=' + [uri]::EscapeDataString('https://www.gstatic.com/generate_204')
    $d = Invoke-ClashApi 'GET' "/proxies/pq-fastest/delay?$q" $Secret
    return [bool]($d -and [int]$d.delay -gt 0)
}

function Invoke-PqSteer($Pub, [int]$Checks = 3, [int]$PauseSec = 15) {
    # 'auto' tries the post-quantum routes first, but sing-box keeps whatever it picked until that
    # fails: one failed check (at start-up, or during a short outage) leaves it on VLESS-Reality,
    # which is not post-quantum, until the next reconnect. While the choice is auto, this points
    # the picker at the post-quantum group once that answers again (twice in a row), and back at
    # auto when it stops answering (twice in a row). Nothing restarts; without this watcher
    # (before anyone logs in) auto works as before. Returns what it changed, or ''.
    if ([string]$Pub.protocol -ne 'auto' -or [string]$Pub.mode -notin @('full', 'traffic')) { return '' }
    try { $secret = (Get-Content -Path $ClashSecretFile -Raw -ErrorAction Stop).Trim() } catch { return '' }
    if ($secret -notmatch '^[0-9a-f]{64}$') { return '' }
    $now = [string](Invoke-ClashApi 'GET' '/proxies/proxy' $secret).now
    if ($now -eq 'auto') {
        $inner = [string](Invoke-ClashApi 'GET' '/proxies/auto' $secret).now
        if (-not $inner -or $inner -eq 'pq-fastest') { return '' }
        if (-not (Test-PqGroup $secret)) { return '' }
        Start-Sleep -Seconds 5
        if (-not (Test-PqGroup $secret)) { return '' }
        if (-not (Test-SteerStillWanted $secret 'auto')) { return '' }
        if (Invoke-ClashApi 'PUT' '/proxies/proxy' $secret '{"name":"pq-fastest"}') {
            return "auto was on $inner; post-quantum routes answer again, so they carry the traffic"
        }
        return ''
    }
    if ($now -ne 'pq-fastest') { return '' }
    $fails = 0
    for ($i = 0; $i -lt $Checks; $i++) {
        if ($i) { Start-Sleep -Seconds $PauseSec }
        if (Test-PqGroup $secret) { $fails = 0; continue }
        $fails++
        if ($fails -ge 2) {
            if (-not (Test-SteerStillWanted $secret 'pq-fastest')) { return '' }
            if (Invoke-ClashApi 'PUT' '/proxies/proxy' $secret '{"name":"auto"}') {
                return 'post-quantum routes stopped answering: back to auto (it falls back to VLESS-Reality or the backup route)'
            }
            return ''
        }
    }
    return ''
}

function Test-SteerStillWanted([string]$Secret, [string]$Expect) {
    # Right before steering: the checks above took up to a minute, and meanwhile the user may
    # have chosen another protocol or mode (the core restarts with another picker). Steer only
    # while the choice is still auto in a VPN mode and the picker still shows what was decided on.
    try { $pub = Get-Content -Path $StatusFile -Raw -ErrorAction Stop | ConvertFrom-Json } catch { return $false }
    if ([string]$pub.protocol -ne 'auto' -or [string]$pub.mode -notin @('full', 'traffic')) { return $false }
    return ([string](Invoke-ClashApi 'GET' '/proxies/proxy' $Secret).now -eq $Expect)
}

function Write-SteerLog([string]$Text) {
    # Per-user (the watchdog cannot write the admin-only log folder); no secrets; kept small.
    try {
        $log = "$env:LOCALAPPDATA\SovereignFortress\pq-steer.log"
        New-Item -ItemType Directory -Path (Split-Path $log) -Force | Out-Null
        if ((Test-Path $log) -and (Get-Item $log).Length -gt 65536) {
            [System.IO.File]::WriteAllLines($log, [string[]](Get-Content -Path $log -Tail 200), [System.Text.UTF8Encoding]::new($false))
        }
        [System.IO.File]::AppendAllText($log, "$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') $Text`r`n", [System.Text.UTF8Encoding]::new($false))
    } catch { }
}

function Invoke-Watch {
    # B8: per-user watchdog (every minute). If a mode is active but the core service stays
    # down, say so, at most once every 10 minutes. F9: also when the start-up mode could not
    # start yet (the start-up task keeps trying). While it runs, 'auto' is kept on the
    # post-quantum routes whenever they work (Invoke-PqSteer).
    $pub = Read-PublicStatus
    if (-not $pub) { return }
    $startup = [string]$pub.startup_mode
    if ($pub.mode -in @('full', 'traffic')) {
        $svc = Get-Service -Name $CoreSvc -ErrorAction SilentlyContinue
        if ($svc -and $svc.Status -in @('Running', 'StartPending')) {
            if ($svc.Status -eq 'Running') {
                $did = Invoke-PqSteer $pub
                if ($did) { Write-SteerLog $did }
            }
            return
        }
        $boot = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).LastBootUpTime
        if ($boot -and ((Get-Date) - $boot).TotalMinutes -lt 4 -and $startup -eq $pub.mode) {
            return   # F9: just after a restart the start-up task is still connecting; no alarm yet
        }
        if ($pub.kill_switch -eq 'on') {
            $text = "Tunnel is down. The kill switch is blocking traffic until it recovers or you run 'off'."
        } else {
            $text = "Tunnel is down. Traffic and DNS are NOT protected until it recovers (the kill switch is off: 'killswitch on' arms it)."
        }
    } elseif ($pub.mode -eq 'off' -and $startup -in @('full', 'traffic', 'dns-only') -and [string]$pub.error) {
        $text = "Could not start $startup yet; Fortress keeps trying (choose Off to stop). $($pub.error)"
    } else { return }
    $stamp = "$env:LOCALAPPDATA\SovereignFortress\last-tunnel-warning.txt"
    if ((Test-Path $stamp) -and (((Get-Date) - (Get-Item $stamp).LastWriteTime).TotalMinutes -lt 10)) { return }
    Show-FortressToast $text
    New-Item -ItemType Directory -Path (Split-Path $stamp) -Force | Out-Null
    Set-Content -Path $stamp -Value (Get-Date -Format o)
}

function Set-KillSwitch([string]$State) {
    Assert-Admin
    if ($State -notin @('on', 'off')) { throw "Usage: fortress.ps1 killswitch on|off" }
    Set-Content -Path $KillSwitchFlag -Value $State -NoNewline
    $mode = Get-CurrentMode
    if ($State -eq 'on' -and $mode -in @('full', 'traffic')) { Enable-KillSwitch }
    if ($State -eq 'off') { Disable-KillSwitch }
    Write-PublicStatus $mode
    Write-Output "Kill switch: $State$(if ($State -eq 'on') { ' (applies while full/traffic is active; only off lifts it)' })"
}

function Set-Protocol([string]$Name) {
    # F7: which protocol the "proxy" group uses. With a VPN mode on, the profile is rendered and
    # started again with the checks of Apply-Mode; if the new choice does not get through on this
    # network, the previous one comes back, so a choice can never leave this PC without internet.
    Assert-Admin
    if ($Name -cnotin $ProtocolChoices) { throw "Usage: fortress.ps1 protocol $($ProtocolChoices -join '|')" }
    if ($Name -eq 'cdn-vmess') {
        $p = if (Test-Path $ParamsPath) { Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json } else { $null }
        if (-not (Test-CdnParams $p)) { throw "The backup route (cdn-vmess) is not on for this PC: the server has it off or sent no CDN address, or this PC needs a re-sync. Nothing was changed." }
    }
    if ($Name -in @('wg', 'wg-tcp')) {
        $p = if (Test-Path $ParamsPath) { Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json } else { $null }
        if (-not ($p -and (Test-WgParams $p))) { throw "WireGuard is not set up for this PC: it needs a re-sync with the server. Nothing was changed." }
    }
    $prev = Get-ProtocolChoice
    Set-Content -Path $ProtocolFile -Value $Name -NoNewline
    $mode = Get-CurrentMode
    if ($mode -notin @('full', 'traffic')) {
        Write-PublicStatus $mode
        Write-Output "Protocol: $Name (used from the next 'full' or 'traffic')."
        return
    }
    try {
        Apply-Mode $mode | Out-Null
    } catch {
        $why = $_.Exception.Message
        Set-Content -Path $ProtocolFile -Value $prev -NoNewline
        try { Apply-Mode $mode | Out-Null } catch { }
        Write-PublicStatus (Get-CurrentMode) "Protocol '$Name' did not work here, so '$prev' is back. ($why)"
        throw "Protocol '$Name' did not work on this network, so '$prev' is back on. ($why)"
    }
    Write-Output "Protocol: $Name ($mode mode restarted with it)."
}

function New-PinnedFetchConfig([string]$Domain, [string]$Ipv4) {
    # A sing-box config whose only resolver answers the server's name with its known address, so
    # the fetch connects to that address with no DNS lookup of the name (owner 2026-12-08: the
    # name is never looked up outside the tunnel, also in Off). The name stays the TLS server name
    # and the certificate is still checked against it.
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($Ipv4, [ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') {
        throw "params.json has no usable server address; nothing was changed."
    }
    $cfg = [ordered]@{
        log       = @{ level = 'warn' }
        dns       = @{ servers = @(@{ type = 'hosts'; tag = 'pin'; predefined = @{ $Domain = $ip.ToString() } }) }
        outbounds = @(@{ type = 'direct'; tag = 'direct'; domain_resolver = 'pin' })
    }
    $path = [System.IO.Path]::GetTempFileName()
    [System.IO.File]::WriteAllText($path, ($cfg | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding $false))
    return $path
}

function Get-PortalParams([string]$Url, [string]$Domain, [string]$Ipv4) {
    # This device's parameters from its own portal page, fetched by sing-box: Go's TLS offers
    # X25519MLKEM768, which the post-quantum-only portal requires (Windows PowerShell's does not).
    # It dials the server's address (New-PinnedFetchConfig), never looking the name up.
    $pin = New-PinnedFetchConfig $Domain $Ipv4
    try { return (Invoke-PinnedFetch $Url $pin) } finally { Remove-Item -LiteralPath $pin -Force -ErrorAction SilentlyContinue }
}

function Invoke-PinnedFetch([string]$Url, [string]$Pin) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "$InstallDir\sing-box.exe"
    $psi.Arguments = "tools fetch -c `"$Pin`" -o direct `"$Url`""
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(90000)) {
        try { $proc.Kill() } catch { }
        throw "the portal did not answer within 90 s"
    }
    if ($proc.ExitCode -ne 0) {
        $e = ([string]$errTask.Result).Trim()
        throw "the portal could not be reached ($($e.Substring(0, [Math]::Min(160, $e.Length))))"
    }
    return [string]$outTask.Result
}

function Test-RefreshedParams($Old, $New) {
    # The answer must be this device's parameters for this server, with well-formed keys.
    if (-not $New) { return $false }
    foreach ($k in @('domain', 'server_ipv4', 'sub_token', 'portal_port')) {
        if ([string]$New.$k -ne [string]$Old.$k) { return $false }
    }
    $uuidRe = '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
    if ([string]$New.uuid -notmatch $uuidRe) { return $false }
    if ($New.traffic_login -and [string]$New.traffic_login.uuid -notmatch $uuidRe) { return $false }
    if ($Old.wg_client_private_key) {
        if ([string]$New.wg_client_private_key -notmatch '^[A-Za-z0-9+/]{43}=$') { return $false }
        if ([string]$New.wg_client_ip -notmatch '^\d{1,3}(\.\d{1,3}){3}/\d{1,2}$') { return $false }
    }
    return $true
}

function Update-ParamsFromPortal {
    # Scheduled key rotation (server setting key_rotation_days): the server gives this device new
    # keys, and the old ones keep working 14 more days. Once a day this fetches the device's
    # parameters from its portal page; when the keys changed, the running mode restarts with them
    # (the checks of Apply-Mode), and if they do not work here the previous ones come back.
    Assert-Admin
    if (-not (Test-Path $ParamsPath)) { return 'no parameters yet (install first)' }
    $old = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
    $tok = [string]$old.sub_token
    $dom = [string]$old.domain
    $port = 0
    if (-not [int]::TryParse([string]$old.portal_port, [ref]$port) -or $port -lt 1 -or $port -gt 65535 -or
        $tok -notmatch '^ft_sec_([0-9a-f]{32}|[0-9a-f]{64})$' -or $dom -notmatch '^[A-Za-z0-9.-]{1,253}$') {
        throw "params.json has no usable portal address; nothing was changed."
    }
    $raw = Get-PortalParams "https://${dom}:$port/sub/${tok}?format=params" $dom ([string]$old.server_ipv4)
    try { $new = $raw | ConvertFrom-Json } catch { $new = $null }
    if (-not (Test-RefreshedParams $old $new)) {
        throw "The portal's answer was not this device's parameters; nothing was changed."
    }
    $changed = @('uuid', 'wg_client_private_key', 'wg_client_ip', 'wg_preshared_key') |
        Where-Object { [string]$new.$_ -ne [string]$old.$_ }
    if ($old.traffic_login -and [string]$new.traffic_login.uuid -ne [string]$old.traffic_login.uuid) { $changed += 'traffic_login' }
    # F6: the backup route's CDN address comes from the server's own lookup. It is taken when the
    # route changed or the address this PC dials is no longer among the server's answers (the CDN's
    # answers rotate, so a mere reorder changes nothing and restarts nothing).
    $oldIp = [string]@($old.cdn_ipv4)[0]
    $newIps = @(@($new.cdn_ipv4) | ForEach-Object { [string]$_ } | Where-Object { $_ })
    if ([string]$new.cdn_host -ne [string]$old.cdn_host -or [string]$new.cdn_path -ne [string]$old.cdn_path -or
        ((Test-CdnParams $new) -and $oldIp -notin $newIps) -or ((Test-CdnParams $old) -and -not (Test-CdnParams $new))) {
        $changed += 'backup route address'
    }
    if (-not $changed) { return 'keys unchanged' }
    $prevFile = "$DataDir\params.previous.json"
    Copy-Item -Path $ParamsPath -Destination $prevFile -Force
    [System.IO.File]::WriteAllText($ParamsPath, $raw, [System.Text.UTF8Encoding]::new($false))
    $mode = Get-CurrentMode
    if ($mode -in @('full', 'traffic')) {
        try {
            Apply-Mode $mode | Out-Null
        } catch {
            $why = $_.Exception.Message
            Copy-Item -Path $prevFile -Destination $ParamsPath -Force
            try { Apply-Mode $mode | Out-Null } catch { }
            throw "The new keys did not work on this network, so the previous ones are back (they keep working for 14 days after a rotation). ($why)"
        }
        return "new keys ($($changed -join ', ')); $mode restarted with them"
    }
    return "new keys ($($changed -join ', ')); used from the next start"
}

function Set-Wstunnel([string]$State) {
    # B6: WireGuard over WebSocket. Import the '?format=wg&wstunnel=1' profile into WireGuard
    # for Windows, then 'wstunnel on' before activating it.
    Assert-Admin
    if ($State -eq 'off') {
        Stop-ServiceBounded $WsSvc
        Write-Output "wstunnel client stopped."
        return
    }
    if ($State -ne 'on') { throw "Usage: fortress.ps1 wstunnel on|off" }
    if (-not (Test-Path $ParamsPath)) { throw "Missing synced params: $ParamsPath" }
    $p = Get-Content -Path $ParamsPath -Raw | ConvertFrom-Json
    Start-WstunnelService $p
    Remove-Item -Path $WsAutoFlag -Force -ErrorAction SilentlyContinue   # yours now: 'off' does not stop it
    Write-Output "wstunnel client running: WireGuard endpoint 127.0.0.1:51820 -> wss://$($p.server_ipv4):$($p.wstunnel_port) (TLS name $($p.domain))"
}

function Install-AppShortcut {
    # F8: a Start-menu shortcut to the Fortress window (Python's windowless pythonw.exe, so no
    # console flashes up). Optional: without Python the command line works as before.
    $pyw = Get-Command pythonw.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not ($pyw -and (Test-Path "$InstallDir\fortress_app.py"))) {
        Write-Output "  (No pythonw.exe found: start the window with 'pythonw `"$InstallDir\fortress_app.py`"' once Python is installed.)"
        return
    }
    try {
        $lnk = (New-Object -ComObject WScript.Shell).CreateShortcut($AppShortcut)
        $lnk.TargetPath = $pyw.Source
        $lnk.Arguments = "`"$InstallDir\fortress_app.py`""
        $lnk.WorkingDirectory = $InstallDir
        $lnk.Description = 'Sovereign Fortress: status, mode, protocol and connection test'
        $lnk.Save()
        Write-Output "  Start menu: 'Sovereign Fortress' opens the Fortress window."
    } catch { Write-Warning "Could not create the Start-menu shortcut: $($_.Exception.Message)" }
}

function Install-Fortress {
    Assert-Admin
    Write-Output "[1/5] Cleaning any previous SovereignFortress installation..."
    # Keep the user's kill-switch choice across a reinstall (the data folder is recreated).
    $keepKillSwitch = Test-KillSwitchEnabled
    # F9: the start-up mode too; its task is stopped so nothing starts while files are replaced.
    $keepAutostart = Read-AutostartChoice
    Stop-ScheduledTask -TaskPath $TaskFolder -TaskName 'autostart' -ErrorAction SilentlyContinue
    # P1: the new hook settings decide (the staged ones win over a previous install's).
    if (Test-Path "$StageDir\client-settings.json") { $script:ClientSettingsFile = "$StageDir\client-settings.json" }
    if (Test-Path "$StageDir\hooks") { $script:HookDir = "$StageDir\hooks" }
    Invoke-Hooks 'install'
    $script:ClientSettingsFile = "$PublicDir\client-settings.json"
    $script:HookDir = "$InstallDir\hooks"
    Stop-FortressCore
    Disable-KillSwitch
    # Undo whatever a running mode changed before its snapshots are deleted with the data folder.
    if ((Get-CurrentMode) -ne 'off') { Restore-PreFortressState } else { Restore-BrowserDoh; Restore-DnsOnlySettings }
    Get-ScheduledTask -TaskPath $TaskFolder -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    if (Test-Path $InstallDir) { Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path $DataDir) { Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue }

    if (-not (Test-Path "$StageDir\sing-box.exe")) {
        throw "Staged sing-box.exe missing from $StageDir. Run 'python tools\fortress_sync.py stage' first."
    }

    # Check BitLocker advisory only (non-blocking)
    try {
        $bl = Get-BitLockerVolume -MountPoint 'C:' -ErrorAction SilentlyContinue
        if ($bl -and $bl.ProtectionStatus -ne 'On') {
            Write-Warning "BitLocker on C: is not enabled ($($bl.ProtectionStatus)). Recommend enabling BitLocker for full disk protection."
        }
    } catch { }

    Write-Output "[2/5] Installing binaries and templates to $InstallDir & $DataDir..."
    New-LockedDirectory $InstallDir -AllowUsersRead
    New-LockedDirectory $DataDir

    foreach ($f in @('sing-box.exe', 'libcronet.dll', 'wstunnel.exe', 'fortress.ps1', 'full.template.json', 'traffic.template.json', 'doh-providers.json', 'fortress_app.py')) {
        $src = Join-Path $StageDir $f
        if (Test-Path $src) {
            Copy-Item -Path $src -Destination (Join-Path $InstallDir $f) -Force
        }
    }
    # P1: opt-in hooks and their switches (fortress.toml [client.hooks]).
    if (Test-Path "$StageDir\hooks") {
        New-Item -ItemType Directory -Path $HookDir -Force | Out-Null
        Copy-Item -Path "$StageDir\hooks\*.ps1" -Destination $HookDir -Force
    }
    if (Test-Path "$StageDir\params.json") {
        Copy-Item -Path "$StageDir\params.json" -Destination $ParamsPath -Force
    }

    # S7: program files are readable by everyone (no secrets); the data folder is not.
    Lock-DirectoryAcl $InstallDir -AllowUsersRead
    Lock-DirectoryAcl $DataDir
    New-Item -ItemType Directory -Path $PublicDir -Force | Out-Null
    Lock-DirectoryAcl $PublicDir -AllowUsersRead
    if (Test-Path "$StageDir\client-settings.json") { Copy-Item -Path "$StageDir\client-settings.json" -Destination $ClientSettingsFile -Force }
    # F8: the window's API secret, readable by SYSTEM, Administrators and this user only.
    $curUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    New-Item -ItemType Directory -Path $UiDir -Force | Out-Null
    Lock-DirectoryAcl $UiDir
    $uiAcl = Get-Acl $UiDir
    $uiAcl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($curUser, 'ReadAndExecute', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
    Set-Acl -Path $UiDir -AclObject $uiAcl
    $null = Get-ClashSecret
    if (-not (Test-Path $StateMode)) { Set-Content -Path $StateMode -Value 'off' -NoNewline }
    if (-not (Test-Path $KillSwitchFlag)) { Set-Content -Path $KillSwitchFlag -Value $(if ($keepKillSwitch) { 'on' } else { 'off' }) -NoNewline }
    Set-Autostart $keepAutostart
    Write-PublicStatus (Get-CurrentMode)

    # B8: sing-box as a restart-on-failure Windows service (LocalSystem, manual start).
    New-Item -ItemType Directory -Path $SvcDir -Force | Out-Null
    foreach ($w in @($CoreSvcExe, $WsSvcExe)) {
        $src = Join-Path $StageDir (Split-Path $w -Leaf)
        if (-not (Test-Path $src)) { throw "Staged service wrapper missing: $src. Run 'python tools\fortress_sync.py stage'." }
        Copy-Item -Path $src -Destination $w -Force
    }
    Install-ServiceWrapper -Id $CoreSvc -WrapperExe $CoreSvcExe -Executable "$InstallDir\sing-box.exe" `
        -Arguments "run -c `"$ActiveConfig`"" -Description 'Sovereign Fortress tunnel core (sing-box)'

    Write-Output "[3/5] Registering zero-UAC SYSTEM scheduled tasks under $TaskFolder..."
    $principalSys = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 0)
    # A mode or protocol switch takes a few minutes at most. Windows ends one still running after
    # 15 (a last resort: the next change then finds the lock abandoned and puts the kill switch
    # back first); a hung switch is normally ended sooner by the next one that waits for it.
    $switchSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 15)

    # F7: one fixed task per protocol choice ('fortress.ps1 protocol <name>' without admin rights).
    $protoTasks = @($ProtocolChoices | ForEach-Object { @{ N = "proto_$_"; A = "_apply_protocol $_" } })
    foreach ($t in @(@{N='full'; A='_apply_full'}, @{N='traffic'; A='_apply_traffic'}, @{N='dnsonly'; A='_apply_dnsonly'},
                     @{N='off'; A='_apply_off'}) + $protoTasks) {
        $act = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\fortress.ps1`" $($t.A)"
        Register-ScheduledTask -TaskPath $TaskFolder -TaskName $t.N -Action $act -Principal $principalSys -Settings $switchSet -Force | Out-Null
    }

    # F9: the start-up task, at every boot before anyone logs in (and after a mode is chosen):
    # starts the start-up mode and keeps it working, or, with none, starts clean (all off).
    # One copy at a time; Windows starts it again if it ever fails.
    $bootAct = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\fortress.ps1`" _resume"
    $bootTrig = New-ScheduledTaskTrigger -AtStartup
    $bootSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 0) `
        -MultipleInstances IgnoreNew -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskPath $TaskFolder -TaskName 'autostart' -Action $bootAct -Trigger $bootTrig -Principal $principalSys -Settings $bootSet -Force | Out-Null

    # Scheduled key rotation: once a day (and soon after a missed day), fetch this device's keys
    # from its portal page and switch to new ones when the server rotated them.
    $refAct = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\fortress.ps1`" _refresh"
    $refTrig = New-ScheduledTaskTrigger -Daily -At '12:00' -RandomDelay (New-TimeSpan -Hours 4)
    $refSet = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 15) `
        -MultipleInstances IgnoreNew -StartWhenAvailable -RunOnlyIfNetworkAvailable
    Register-ScheduledTask -TaskPath $TaskFolder -TaskName 'refresh' -Action $refAct -Trigger $refTrig -Principal $principalSys -Settings $refSet -Force | Out-Null

    # B8: per-user watchdog, every minute from logon, warns if the tunnel stays down.
    # conhost --headless keeps the console from flashing.
    $wAct = New-ScheduledTaskAction -Execute 'conhost.exe' -Argument "--headless powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\fortress.ps1`" _watch"
    $wTrig = New-ScheduledTaskTrigger -AtLogOn -User $curUser
    $wTrig.Repetition = (New-ScheduledTaskTrigger -Once -At (Get-Date) -RepetitionInterval (New-TimeSpan -Minutes 1)).Repetition
    $wPrin = New-ScheduledTaskPrincipal -UserId $curUser -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskPath $TaskFolder -TaskName 'watchdog' -Action $wAct -Trigger $wTrig -Principal $wPrin -Settings $settings -Force | Out-Null

    # Interactive user task for YogaDNS launcher (Highest RunLevel so DnsFltEngineDrv attaches cleanly on off restore)
    $yogaExe = $YogaExePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($yogaExe) {
        $uPrin = New-ScheduledTaskPrincipal -UserId $curUser -LogonType Interactive -RunLevel Highest
        $yAct = New-ScheduledTaskAction -Execute $yogaExe -Argument '/AutoRun'
        Register-ScheduledTask -TaskPath $TaskFolder -TaskName 'yogadns' -Action $yAct -Principal $uPrin -Settings $settings -Force | Out-Null
    }

    Write-Output "[4/5] Allowing Authenticated Users to trigger \SovereignFortress\ tasks cleanly..."
    $sched = New-Object -ComObject Schedule.Service
    $sched.Connect()
    $folder = $sched.GetFolder('SovereignFortress')
    foreach ($tn in @('full', 'traffic', 'dnsonly', 'off', 'yogadns', 'refresh') + @($protoTasks | ForEach-Object { $_.N })) {
        try {
            $task = $folder.GetTask($tn)
            $sddl = $task.GetSecurityDescriptor(0xF)
            if ($sddl -notmatch ';;;AU\)' -and $sddl -notmatch ';;;S-1-5-11\)') {
                if ($sddl -match '^(.*?)(S:.*)$') {
                    $newSddl = $Matches[1] + '(A;;GRGX;;;AU)' + $Matches[2]
                } else {
                    $newSddl = $sddl + '(A;;GRGX;;;AU)'
                }
                $task.SetSecurityDescriptor($newSddl, 0)
            }
        } catch { }
    }

    Install-AppShortcut

    Write-Output "[5/5] Sovereign Fortress installed cleanly. Use 'fortress.ps1 full|traffic|dns-only|off|status' (kill switch on by default; 'killswitch off' disarms it)."
    $resume = Get-Autostart
    if ($resume -ne 'off') {
        Start-ScheduledTask -TaskPath $TaskFolder -TaskName 'autostart' -ErrorAction SilentlyContinue
        Write-Output "Start-up mode: $resume (as before the reinstall); it is starting again now. 'off' ends it."
    }
}

function Uninstall-Fortress {
    Assert-Admin
    if (Test-Path $DataDir) { Set-Autostart 'off' }   # F9: the start-up task ends first
    Stop-ScheduledTask -TaskPath $TaskFolder -TaskName 'autostart' -ErrorAction SilentlyContinue
    Apply-Off
    Remove-ServiceWrapper -Id $WsSvc -WrapperExe $WsSvcExe
    Remove-ServiceWrapper -Id $CoreSvc -WrapperExe $CoreSvcExe
    Invoke-Hooks 'uninstall' -All   # P1: hooks put back what they set aside, enabled or not
    Remove-Item -Path 'HKCU:\Software\SovereignFortress' -Recurse -Force -ErrorAction SilentlyContinue
    Get-ScheduledTask -TaskPath $TaskFolder -ErrorAction SilentlyContinue | Unregister-ScheduledTask -Confirm:$false -ErrorAction SilentlyContinue
    try {
        $sched = New-Object -ComObject Schedule.Service
        $sched.Connect()
        $sched.GetFolder('\').DeleteFolder('SovereignFortress', 0)
    } catch { }
    Remove-Item -Path $InstallDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -Path $AppShortcut -Force -ErrorAction SilentlyContinue   # F8
    Write-Output "Sovereign Fortress uninstalled cleanly."
}

function Trigger-Task([string]$TaskName, [int]$WaitSteps = 35) {
    $t = Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName -ErrorAction SilentlyContinue
    if (-not $t) {
        throw "Task $TaskFolder$TaskName not registered. Run elevated 'install' first."
    }
    schtasks.exe /Run /TN "$TaskFolder$TaskName" | Out-Null
    for ($i = 0; $i -lt $WaitSteps; $i++) {
        Start-Sleep -Milliseconds 300
        if ((Get-ScheduledTask -TaskPath $TaskFolder -TaskName $TaskName).State -ne 'Running') {
            break
        }
    }
    Get-Status
}

function Get-Status {
    # Readable without elevation: the public status file. Admins also see the full error log.
    $pub = $null
    if (Test-Path $StatusFile) {
        try { $pub = Get-Content $StatusFile -Raw | ConvertFrom-Json } catch { $pub = $null }
    }
    $mode = if ($pub) { $pub.mode } elseif (Test-Path $StateMode -ErrorAction SilentlyContinue) {
        ([string](Get-Content $StateMode -Raw -ErrorAction SilentlyContinue)).Trim()
    } else { 'not_installed' }
    $sb = Get-Process -Name 'sing-box' -ErrorAction SilentlyContinue
    $svc = Get-Service -Name $CoreSvc -ErrorAction SilentlyContinue
    $ws = Get-Service -Name $WsSvc -ErrorAction SilentlyContinue
    $tun = Get-NetAdapter -Name 'fortress0' -ErrorAction SilentlyContinue
    $yoga = Get-Process -Name 'YogaDNS' -ErrorAction SilentlyContinue
    $fw = Get-NetFirewallProfile -Name Domain, Private, Public | Select-Object Name, DefaultOutboundAction
    Write-Output "Mode        : $mode"
    Write-Output "Core service: $(if ($svc) { "$($svc.Status) ($CoreSvc, restarts on failure)" } else { 'NOT INSTALLED (run install)' })"
    $ksText = 'off'
    if ($pub -and $pub.kill_switch -eq 'on') {
        $ksText = if ($mode -in @('full', 'traffic')) { 'on (active: blocks traffic if the tunnel drops)' } else { 'on (armed: applies when you turn on full or traffic)' }
    }
    Write-Output "Kill switch : $ksText"
    $startup = if ($pub -and [string]$pub.startup_mode) { [string]$pub.startup_mode } else { 'off' }
    Write-Output "Start-up    : $(if ($startup -ne 'off') { "$startup (starts with Windows; 'off' ends it)" } else { "off (Windows starts with Fortress off)" })"
    $proto =if ($pub -and [string]$pub.protocol) { [string]$pub.protocol } else { Get-ProtocolChoice }
    Write-Output "Protocol    : $proto$(if ($proto -eq 'auto') { ' (post-quantum first, then VLESS-Reality, then the backup route)' } elseif ($proto -eq 'stealth') { ' (VLESS-Reality, then the backup route)' } elseif ($proto -eq 'quantum-safe') { ' (only post-quantum: Hysteria 2, TUIC, Salamander or AnyTLS; WireGuard last)' } elseif ($proto -eq 'anytls') { ' (TCP 443, post-quantum)' } elseif ($proto -eq 'wg-tcp') { ' (WireGuard through wstunnel, TCP)' })"
    if ($ws) { Write-Output "wstunnel    : $($ws.Status)" }
    Write-Output "sing-box    : $(if ($sb) { "RUNNING (PID $(($sb | Select-Object -ExpandProperty Id) -join ','))" } else { 'STOPPED' })"
    Write-Output "TUN fortress0: $(if ($tun) { "$($tun.Status) (ifIndex $($tun.ifIndex))" } else { 'ABSENT' })"
    Write-Output "YogaDNS     : $(if ($yoga) { "RUNNING (PID $($yoga.Id))" } else { 'STOPPED' })"
    if ($mode -eq 'traffic' -and $pub -and $null -ne $pub.traffic_strict_route) {
        Write-Output "DNS         : left to this PC (strict_route=$(([string]$pub.traffic_strict_route).ToLower()))"
    }
    if ($mode -eq 'dns-only') {
        $t = try { (Get-DnsOnlyTarget).Template -replace '/dns-query/.*$', '/dns-query/<device>' } catch { '?' }
        Write-Output "DNS         : this PC -> sing-box on 127.0.0.1/::1 -> post-quantum DoH $t (no VPN)"
    }
    Write-Output "Firewall    : $(($fw | ForEach-Object { "$($_.Name)=$($_.DefaultOutboundAction)" }) -join ', ')"
    if ((Test-IsAdmin) -and (Test-Path "$DataDir\last-error.log")) {
        Write-Warning "Last task error: $(Get-Content "$DataDir\last-error.log" -Raw)"
    } elseif ($pub -and $pub.error) {
        Write-Warning "Last task error: $($pub.error) (run elevated for the full log)"
    }
}

switch ($Action) {
    'install'        { Invoke-Exclusive { Install-Fortress } 600 900 }
    'uninstall'      { Invoke-Exclusive { Uninstall-Fortress } 600 900 }
    # F9: a mode chosen here or in the window becomes the start-up mode once it works; 'off' ends it.
    'full'           { if (-not (Confirm-NoOtherVpn 'full')) { Write-Output 'Not started.'; break }
                       if (Test-IsAdmin) { Invoke-UserMode 'full' } else { Trigger-Task 'full' } }
    'traffic'        { if (-not (Confirm-NoOtherVpn 'traffic')) { Write-Output 'Not started.'; break }
                       if (Test-IsAdmin) { Invoke-UserMode 'traffic' } else { Trigger-Task 'traffic' } }
    'dns-only'       { if (Test-IsAdmin) { Invoke-UserMode 'dns-only' } else { Trigger-Task 'dnsonly' } }
    'off'            { if (Test-IsAdmin) { Invoke-UserOff } else { Trigger-Task 'off' } }
    '_apply_full'    { Invoke-UserMode 'full' }
    '_apply_traffic' { Invoke-UserMode 'traffic' }
    '_apply_dnsonly' { Invoke-UserMode 'dns-only' }
    '_apply_off'     { Invoke-UserOff }
    'protocol'       { if (-not $Value) { Write-Output "Protocol: $(Get-ProtocolChoice). Choose: fortress.ps1 protocol $($ProtocolChoices -join '|')"; break }
                       if ($Value -cnotin $ProtocolChoices) { throw "Usage: fortress.ps1 protocol $($ProtocolChoices -join '|')" }
                       # F7: a fixed SYSTEM task per choice, so no admin rights and no free-form input.
                       if (Test-IsAdmin) { Invoke-Exclusive { Set-Protocol $Value } } else { Trigger-Task "proto_$Value" 200 } }
    '_apply_protocol' { Invoke-Exclusive { Set-Protocol $Value } }
    'killswitch'     { Invoke-Exclusive { Set-KillSwitch $Value } }
    'wstunnel'       { Set-Wstunnel $Value }
    '_watch'         { Invoke-Watch }
    '_resume'        { Invoke-Resume }
    # Scheduled key rotation: the daily refresh task (SYSTEM), or 'refresh' by hand.
    'refresh'        { if (Test-IsAdmin) { Invoke-Exclusive { Update-ParamsFromPortal } } else { Trigger-Task 'refresh' 200 } }
    '_refresh'       { try { $r = Invoke-Exclusive { Update-ParamsFromPortal }; Write-AutostartLog "refresh: $(@($r) -join ' ')" }
                       catch { Write-AutostartLog "refresh failed: $($_.Exception.Message)"; throw } }
    'status'         { Get-Status }
}
