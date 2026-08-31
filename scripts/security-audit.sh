#!/bin/bash
# Recurring security audit — checks for the specific persistence techniques described in
# the accompanying writeup: immutable-flagged files, processes disguised as kernel threads,
# unexpected sudo/admin accounts, and unowned SUID/SGID binaries.
#
# Plain bash, no dependencies beyond coreutils + e2fsprogs (lsattr). Read every line before
# trusting it on your own box.
#
# Install as a systemd timer running every 15-30 minutes, e.g.:
#   /etc/systemd/system/security-audit.service
#     [Unit]
#     Description=Recurring security audit
#     [Service]
#     Type=oneshot
#     ExecStart=/root/security-audit.sh
#   /etc/systemd/system/security-audit.timer
#     [Unit]
#     Description=Run security-audit every 30 minutes
#     [Timer]
#     OnBootSec=5min
#     OnUnitActiveSec=30min
#     Persistent=true
#     [Install]
#     WantedBy=timers.target
#   systemctl daemon-reload && systemctl enable --now security-audit.timer

set -u

LOG=/var/log/security-audit.log
ALERT=0

# --- configure for your environment ---
# Space-separated list of SUID/SGID paths you've already verified are legitimate but for
# whatever reason don't resolve via `dpkg -S` (varies by distro/packaging).
KNOWN_BENIGN_SUID="/usr/sbin/unix_chkpwd /usr/sbin/pam_extrausers_chkpwd /usr/bin/su /usr/bin/mount /usr/bin/umount /usr/bin/fusermount3"
# Expected count of admin/superuser accounts in your hosting panel / equivalent. Leave the
# ADMIN_COUNT_CMD empty to skip this check.
EXPECTED_ADMIN_COUNT=1
ADMIN_COUNT_CMD='clpctl user:list 2>/dev/null | grep -c "Admin"'
# Optional: a command that sends its stdin as an alert (email, webhook, etc). Leave empty to
# only log locally + syslog.
ALERT_CMD=""
# ---

{
echo "=== security audit run: $(date -u +%FT%TZ) ==="

echo "--- immutable files (whole filesystem, excluding container overlay layers) ---"
found=$(lsattr -R / 2>/dev/null | grep -E "^[-a-zA-Z]{16,20} /" | grep -v "^/var/lib/docker")
if [ -n "$found" ]; then echo "$found"; ALERT=1; else echo "none"; fi

echo "--- sudo group membership ---"
sudo_members=$(getent group sudo | cut -d: -f4)
if [ -n "$sudo_members" ]; then echo "NON-EMPTY: $sudo_members"; ALERT=1; else echo "empty (expected)"; fi

if [ -n "$ADMIN_COUNT_CMD" ]; then
  echo "--- admin account count ---"
  count=$(eval "$ADMIN_COUNT_CMD")
  echo "count: $count (expected: $EXPECTED_ADMIN_COUNT)"
  [ "$count" -gt "$EXPECTED_ADMIN_COUNT" ] 2>/dev/null && ALERT=1
fi

echo "--- disguised kernel-thread-named processes (PPid=1 with a real backing exe) ---"
susp=""
for p in /proc/[0-9]*; do
  pid=$(basename "$p")
  ppid=$(awk '/^PPid:/{print $2}' "$p/status" 2>/dev/null)
  exe=$(readlink -f "$p/exe" 2>/dev/null)
  comm=$(cat "$p/comm" 2>/dev/null)
  if [ -n "$exe" ] && [ "$ppid" = "1" ]; then
    case "$comm" in
      kworker*|ksoftirqd*|idle_inject*|ext4*|kthrotld*|oom_reaper*|watchdog*|migration*|rcu_*|khungtaskd*|kdevtmpfs*|cpuhp*|scsi_eh*)
        susp="$susp pid=$pid comm=$comm exe=$exe;"
        ;;
    esac
  fi
done
if [ -n "$susp" ]; then echo "SUSPICIOUS: $susp"; ALERT=1; else echo "none"; fi

echo "--- unowned SUID/SGID files (excluding container overlay layers + known-benign) ---"
unowned=$(find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | grep -v "^/var/lib/docker/" | while read -r f; do
  case " $KNOWN_BENIGN_SUID " in *" $f "*) continue ;; esac
  dpkg -S "$f" >/dev/null 2>&1 || echo "$f"
done)
if [ -n "$unowned" ]; then echo "$unowned"; ALERT=1; else echo "none"; fi

echo "--- root's authorized_keys count ---"
wc -l < /root/.ssh/authorized_keys 2>/dev/null || echo "0"

echo "result: $([ $ALERT -eq 1 ] && echo ALERT || echo OK)"
echo
} >> "$LOG" 2>&1

if [ $ALERT -eq 1 ]; then
  logger -p auth.crit -t security-audit "ALERT: anomaly detected, see $LOG"
  [ -n "$ALERT_CMD" ] && tail -40 "$LOG" | eval "$ALERT_CMD"
fi
