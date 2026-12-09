#!/usr/bin/env bash
# Copyright (c) 2026 the owner of this repository. All rights reserved.
# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0 -- see LICENSE and NOTICE.
# No commercial or corporate use, redistribution or modification without written permission.
# Harden host kernel/logging/swap and provision dedicated RAM-only tmpfs (/mnt/fortress-ram)
# separate from /run so systemd never starves on low-memory VPS instances.
set -euo pipefail

RAM_DIR="/mnt/fortress-ram"
MOUNT_UNIT="$(systemd-escape -p --suffix=mount "$RAM_DIR")"

echo "[1/4] Provisioning systemd mount ${MOUNT_UNIT} (tmpfs 64M, 0750)..."
mkdir -p "$RAM_DIR"
cat >"/etc/systemd/system/${MOUNT_UNIT}" <<'EOF'
[Unit]
Description=Sovereign Fortress Secrets & Config RAM Runtime
DefaultDependencies=no
Before=local-fs.target fortress-unlock.service adguardhome.service sing-box.service fortress-wg.service wstunnel.service fortress-portal.service fortress-nginx.service fortress-renew.service fortress-duckdns.service

[Mount]
What=tmpfs
Where=/mnt/fortress-ram
Type=tmpfs
Options=mode=0750,size=64M,nosuid,nodev

[Install]
WantedBy=local-fs.target
EOF

# Remove any dangerous legacy /var/log or /run tmpfs overrides if present
rm -f /etc/systemd/system/run-fortress.mount /etc/systemd/system/var-log.mount 2>/dev/null || true

systemctl daemon-reload
systemctl enable "$MOUNT_UNIT"
systemctl start "$MOUNT_UNIT"

echo "[2/4] Logs: volatile journald (warnings and errors only, RuntimeMaxUse=8M), no login records, old OS logs pruned daily..."
mkdir -p /etc/systemd/journald.conf.d
# Strict logless: RAM only, and only warnings and errors are kept (connection and login lines are
# info level); nothing is handed on to a syslog daemon that could write it to disk. Drop-ins apply
# in file-name order across /etc and /usr/lib, and systemd's own syslog.conf turns forwarding on,
# so this file is named to sort last (the older 70- name lost to it).
rm -f /etc/systemd/journald.conf.d/70-fortress-volatile.conf
cat >/etc/systemd/journald.conf.d/zz-fortress-volatile.conf <<'EOF'
[Journal]
Storage=volatile
RuntimeMaxUse=8M
RuntimeKeepFree=32M
Compress=yes
MaxLevelStore=warning
MaxLevelSyslog=warning
ForwardToSyslog=no
EOF
systemctl restart systemd-journald || true
# What the journal held before these settings (logins, client addresses) goes now.
journalctl --rotate >/dev/null 2>&1 || true
journalctl --vacuum-time=1s >/dev/null 2>&1 || true

# Strict logless: no login records. Old ones (with addresses) are deleted; the files become links
# to /dev/null, so whatever still writes them (boot records, an older sshd) keeps nothing, and
# logrotate leaves links alone. `last` and `lastb` then show nothing.
for f in /var/log/wtmp /var/log/btmp /var/log/lastlog; do
  rm -f "$f" "$f".[0-9]* "$f".[0-9]*.gz
  ln -s /dev/null "$f"
done

# The OS's own logs on disk (owner 2026-12-08): rotated copies go every day, as do the logs of
# an old certbot (this server uses lego; they hold domain names) and sysstat's history (CPU and
# memory only). The current files of apt, dpkg, cloud-init and the like stay: they record the
# system, not its users. LOG_ROOT is for the offline test.
cat >/usr/local/sbin/fortress-logprune <<'EOF'
#!/usr/bin/env bash
# Sovereign Fortress: delete rotated OS log copies, old certbot logs and sysstat history.
set -u
root="${LOG_ROOT:-/var/log}"
find "$root" -xdev -type f \( -name '*.[0-9]' -o -name '*.gz' -o -name '*.xz' -o -name '*.zst' \
  -o -name '*.old' \) -delete
rm -rf "$root/letsencrypt" "$root/sysstat"
exit 0
EOF
chmod 0755 /usr/local/sbin/fortress-logprune
cat >/etc/systemd/system/fortress-logprune.service <<'EOF'
[Unit]
Description=Sovereign Fortress: delete rotated OS logs

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/fortress-logprune
EOF
cat >/etc/systemd/system/fortress-logprune.timer <<'EOF'
[Unit]
Description=Sovereign Fortress: delete rotated OS logs every day

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
# sysstat only measures CPU and memory, but it is a history on disk nobody here reads.
if [[ -f /etc/default/sysstat ]]; then
  sed -i 's/^ENABLED=.*/ENABLED="false"/' /etc/default/sysstat
fi
systemctl disable --now sysstat.service sysstat-collect.timer sysstat-summary.timer >/dev/null 2>&1 || true
# An old certbot's renewal timer (apt or snap) recreates /var/log/letsencrypt twice a day (live
# 2026-12-08: the folder was back right after the prune). This server renews with lego.
systemctl disable --now certbot.timer certbot.service snap.certbot.renew.timer snap.certbot.renew.service >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable --now fortress-logprune.timer >/dev/null
/usr/local/sbin/fortress-logprune

echo "[3/4] Disk swap off, compressed RAM swap (zram) on; core dumps off; BBR + kernel hardening..."
# Disk swap could write tmpfs secrets to disk, so it stays off. B12: zram is compressed RAM
# (never disk) and gives a 1 GB VM room for AdGuard's block lists and sing-box.
swapon --show=NAME --noheadings 2>/dev/null | grep -v '^/dev/zram' | xargs -r swapoff || true
# swapoff fails when RAM cannot take back what is swapped out: then stop, never carry on with
# secrets that could be written to disk.
disk_swap="$(swapon --show=NAME --noheadings 2>/dev/null | grep -v '^/dev/zram' || true)"
if [[ -n "$disk_swap" ]]; then
  echo "ERROR: disk swap is still on (${disk_swap//$'\n'/ }): too little free memory to turn it off." >&2
  echo "       Secrets in RAM could reach the disk, so this stops here. Free memory, then retry." >&2
  exit 1
fi
sed -i '/[[:space:]]swap[[:space:]]/d' /etc/fstab || true
# The config is written first, so systemd-zram-generator (installed by install-binaries.sh,
# which runs after this on a fresh host) starts zram with these settings, not its defaults.
ZRAM_CONF="$(cat <<'EOF'
# Sovereign Fortress (B12): compressed swap in RAM only; nothing is ever swapped to disk.
[zram0]
zram-size = min(ram / 2, 1024)
compression-algorithm = zstd
swap-priority = 100
EOF
)"
zram_changed=0
if [[ "$(cat /etc/systemd/zram-generator.conf 2>/dev/null)" != "$ZRAM_CONF" ]]; then
  printf '%s\n' "$ZRAM_CONF" >/etc/systemd/zram-generator.conf
  zram_changed=1
fi
if [[ -x /usr/lib/systemd/system-generators/zram-generator || -x /lib/systemd/system-generators/zram-generator ]]; then
  systemctl daemon-reload
  zram_used="$(swapon --show=NAME,USED --bytes --noheadings 2>/dev/null | awk '$1 ~ /zram/ {s += $2} END {print s + 0}')"
  if (( zram_changed )) && (( zram_used < 64 * 1024 * 1024 )); then
    # Re-create zram0 with the new settings (the little in it moves back to RAM first).
    systemctl restart systemd-zram-setup@zram0.service || echo "WARNING: zram swap did not start (continuing without it)" >&2
  elif (( zram_changed )); then
    # Moving a lot back into RAM on a 1 GB VM could wake the OOM killer: apply at the next boot.
    echo "  (new zram settings take effect at the next reboot; $((zram_used / 1048576)) MB are in zram now)"
  else
    systemctl start systemd-zram-setup@zram0.service || echo "WARNING: zram swap did not start (continuing without it)" >&2
  fi
else
  echo "  (zram starts when install-binaries.sh installs systemd-zram-generator)"
fi
cat >/etc/sysctl.d/99-fortress.conf <<'EOF'
net.ipv4.ip_forward = 1
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
fs.suid_dumpable = 0
kernel.core_pattern = |/bin/false
kernel.dmesg_restrict = 1
kernel.kptr_restrict = 2
EOF
# v2 wrote these; every key they set is in 99-fortress.conf now, so they go.
rm -f /etc/sysctl.d/90-fortress.conf /etc/sysctl.d/99-fortress-security.conf
# Only our file: the OS's own files are applied at boot, and some of their keys print
# "Invalid argument" on Ubuntu 24.04 kernels, which hid real errors in this output.
sysctl -q -p /etc/sysctl.d/99-fortress.conf >/dev/null

# The kernel's connection table holds client addresses while their connections live; an idle
# established TCP entry stays 5 days by default, now 1 hour (owner 2026-12-08). Tunnels are not
# cut: sing-box (1.13+) sends TCP keepalives after 5 minutes idle on both ends, and QUIC/UDP
# entries already expire within minutes. The module loads at boot before sysctl runs, so the
# setting holds after a reboot.
echo nf_conntrack >/etc/modules-load.d/fortress-conntrack.conf
cat >/etc/sysctl.d/98-fortress-conntrack.conf <<'EOF'
net.netfilter.nf_conntrack_tcp_timeout_established = 3600
EOF
if modprobe nf_conntrack 2>/dev/null; then
  sysctl -q -p /etc/sysctl.d/98-fortress-conntrack.conf >/dev/null \
    || echo "WARNING: connection-table timeout not set" >&2
else
  echo "WARNING: nf_conntrack not available; connection-table timeout not set" >&2
fi

cat >/etc/security/limits.d/99-fortress-nocore.conf <<'EOF'
* hard core 0
* soft core 0
EOF

echo "[4/4] Creating per-service system accounts (S10)..."
# fortress:      group that may only traverse /mnt/fortress-ram
# fortress-tls:  group that may read the TLS certificate and key
# fortress-dns (AdGuard), fortress-sb (sing-box), fortress-portal, fortress-ws (wstunnel):
#                one account per service; each reads only its own rendered file
getent group fortress >/dev/null || groupadd --system fortress
getent group fortress-tls >/dev/null || groupadd --system fortress-tls
for svc in fortress-dns fortress-sb fortress-portal fortress-ws; do
  if ! id -u "$svc" >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$svc"
  fi
  usermod -a -G fortress,fortress-tls "$svc"
done
# fortress-ngx (F3 SNI router on 443): reads only its own config; never sees a certificate.
if ! id -u fortress-ngx >/dev/null 2>&1; then
  useradd --system --user-group --no-create-home --shell /usr/sbin/nologin fortress-ngx
fi
usermod -a -G fortress fortress-ngx

# Directory skeleton only; fortress-vault.py sets per-file ownership when it renders.
install -d -o root -g fortress -m 0750 "$RAM_DIR"
install -d -o fortress-dns -g fortress-dns -m 0700 "${RAM_DIR}/adguard"
install -d -o root -g fortress-tls -m 0750 "${RAM_DIR}/tls"
install -d -o root -g root -m 0700 "${RAM_DIR}/lego" "${RAM_DIR}/wg"
mkdir -p /var/lib/fortress /etc/fortress
chown root:root /var/lib/fortress /etc/fortress
chmod 0700 /var/lib/fortress /etc/fortress
