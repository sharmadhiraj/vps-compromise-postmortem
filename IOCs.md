# Indicators of Compromise / Quick Checks

Generic signatures observed in this incident. None of these prove compromise on their own — they're
starting points for investigation, not automatic verdicts.

## Filesystem

- Any file whose `stat` "Modify" time looks suspiciously round or old compared to its "Birth"/"Change"
  time. Timestomping only fakes `mtime` by default; `Change` (ctime) and `Birth` are much harder to
  forge and often get left honest.
  ```bash
  stat --format='%Y %W %n' /path/to/file   # mtime, birth-time epoch, name
  ```
- Immutable-flagged files outside a known baseline (system packages don't normally ship files marked
  immutable):
  ```bash
  lsattr -R / 2>/dev/null | grep -E '^[-a-zA-Z]{16,20} /' | grep -v /var/lib/docker
  ```
- A file whose name is a one-character typo of something legitimate ("index" → "lndex", swapping a
  lowercase L for an i), or a plausible-but-fake system-library/utility name.
- SUID/SGID binaries not owned by any installed package:
  ```bash
  find / -xdev \( -perm -4000 -o -perm -2000 \) -type f 2>/dev/null | while read -r f; do
    dpkg -S "$f" >/dev/null 2>&1 || echo "$f"
  done
  ```
- Search the whole disk for anything created on a date you've confirmed is part of the incident,
  not just the directory you found the first artifact in — attackers often stash a redundant backup
  copy elsewhere.

## Processes

- A process whose name matches a real kernel thread (`kworker*`, `ksoftirqd*`, `idle_inject*`,
  `ext4*`, `kthrotld*`, `oom_reaper*`, `watchdog*`, `migration*`, `rcu_*`, `khungtaskd*`,
  `kdevtmpfs*`, `cpuhp*`, `scsi_eh*`) but has `PPid != 2` and/or a real `/proc/<pid>/exe`:
  ```bash
  for p in /proc/[0-9]*; do
    ppid=$(awk '/^PPid:/{print $2}' "$p/status" 2>/dev/null)
    exe=$(readlink -f "$p/exe" 2>/dev/null)
    [ -n "$exe" ] && [ "$ppid" = "1" ] && echo "$p: $(cat "$p/comm") -> $exe"
  done
  ```
- Outbound connections to Cloudflare IP ranges (or any CDN) from a process that has no legitimate
  reason to make outbound web requests.

## System configuration

- `sudo` group membership includes a system/service account (check with `getent group sudo`).
- A service/system account has a real login shell instead of `nologin`/`false`
  (`getent passwd | awk -F: '$7 !~ /nologin|false/'`).
- `sshd_config` has `PasswordAuthentication yes` when you expect key-only access.
- Firewall (`ufw status` / `iptables`) allows a port you don't recognize or don't use — especially
  the *standard* SSH port if you've moved to a custom one.
- A `systemd` generator, timer, service, or udev rule you don't recognize and can't attribute to an
  installed package:
  ```bash
  systemctl list-timers --all
  ls /usr/lib/systemd/system-generators/ /etc/udev/rules.d/
  ```
- Your hosting/admin panel's own access log is disabled — turn it on; its absence is itself a red
  flag and a forensic dead end if something does happen later.
- New admin/superuser accounts in your hosting panel or database that you don't recognize
  (`clpctl user:list` for CloudPanel, `SELECT user,host FROM mysql.user;` for MySQL, etc.).

## PHP-specific

- A file in a well-known third-party bundle's directory (e.g. phpMyAdmin's `examples/` or a theme's
  image folder) that's much newer than its siblings, or owned by `root` when the rest of the bundle
  is owned by a service user.
- `eval(`, `base64_decode(`, `openssl_public_decrypt(`, or `stream_wrapper_register(` combined with
  reading `$_POST`/`$_GET` in a file that has no business executing user input.
- A file with an image extension (`.jpg`, `.png`, `.gif`) that isn't actually an image:
  ```bash
  find . -iname "*.jpg" -o -iname "*.png" -o -iname "*.gif" | xargs file | grep -v "image data\|JPEG\|PNG\|GIF\|WebP"
  ```
- An `.htaccess` (or nginx equivalent) rule that denies script execution broadly, then has a second
  rule allowlisting a specific set of filenames — check whether those names match webshells you've
  already found elsewhere on the same box.
- Many dated backup copies of the same filename (`name.php.bak.<timestamp>`) — a sign the same
  webshell was redeployed repeatedly over time, and a hint to check for a live (non-`.bak`) copy of
  it elsewhere too.

## When cleaning up a heavily-infected, long-neglected site

- A targeted search (grep for known filenames/signatures) is not sufficient once you've found one
  piece of malware on a site. Do a full `ls -la` of the whole directory tree — infections accumulate,
  and an old unmaintained site may have been compromised by several unrelated actors over time.
- When salvaging real content from a contaminated directory, filter by actual file content
  (`file <name>`), never by extension or filename alone — both to avoid restoring a disguised
  backdoor, and to avoid missing real content saved under an unexpected name.
- Prefer archiving the whole contaminated directory and rebuilding from a known-clean source (git
  repo, clean backup) over trying to delete malicious files one by one out of a directory this size.
