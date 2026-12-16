# Changelog

All notable changes to `synology-audit` are documented here.

## [1.3.3] - 2026-12-16

- **Solaris (ksh93).** An unquoted `|` in `${var#*|}` / `${var%%|*}` is an alternation there
  and strips nothing; the 8 expansions are now escaped (`*\|`). No change on other shells.
  Verified on Oracle Solaris 11.4.
- 509 regression checks (new: a control that the unquoted-pipe check flags `${line#*|}`, and
  that the script has no such expansion).

## [1.3.2] — 2026-12-04

- **OAuth Service state (`OAUTH-SA2621`).** On a DSM below the SA-26:21 fixed build the
  report now says what state the `OAuthService` package, Synology's mitigation target for
  CVE-2026-120382, is in: installed and running (`WARN`, with the instruction to deactivate
  it in Package Center), installed but stopped (`INFO`, mitigation in place) or not
  installed (`INFO`). Nothing is reported on a fixed DSM or on a branch with no SA-26:21 fix.
  Running is read from the `enabled` marker in `/var/packages/OAuthService`; the package ID
  and the marker were confirmed on a real DS1522+ (DSM 7.4.1-90080-2).
- 507 regression checks (new: running, stopped, absent, two branches, fixed DSM, a branch
  with no fix, JSON id).

## [1.3.1] — 2026-12-04

- **SA-26:22 (newer PHP fixes).** New finding `PHP-SA2622`: PHP 8.2 8.2.36-0172 (DSM 7.2
  and newer), 8.3 8.3.37-0052, 8.4 8.4.28-0052. Closes a false OK: a PHP that passed the
  SA-26:14 table (8.2.35-0171, 8.3.36-0051, 8.4.27-0051) is now `WARN`, with the Synology
  mitigation in the message. Only checked for a PHP that already passes SA-26:14.
- **SA-26:17 (Plex Media Server).** New finding `PLEX-SA2617` for the `PlexMediaServer`
  package: 1.43.5.11079-720011079 on DSM 7.3/7.4, -700011079 on DSM 7.2.1/7.2.2.
- **SA-26:23 (Secure SignIn Service).** New finding `SIGNIN-SA2623` for `SecureSignIn`
  against 1.1.7-0455 on DSM 7.2 to 7.4.
- All three give `WARN` when below the fix (Synology rates them Important or Moderate),
  `INFO` on a DSM for which the advisory lists no fix, and nothing when the package is
  not installed.
- 498 regression checks (new: both sides of every fixed version, high and low version
  fields, every DSM branch, lower-case package ID, JSON ids). Mutation-tested: 18
  mutants, 18 killed. Existing PHP fixtures moved to the SA-26:22 versions.
- The package IDs are not verified on a live device.

## [1.3.0] — 2026-12-04

- **New: SA-26:21 / CVE-2026-120382** (CVSS 9.8, unauthenticated file read/write through the
  DSM OAuth API). New finding `VERSION-SA2621`: DSM build against the fixed build per
  branch (7.4.1-90080-2, 7.3.2-86009-6, 7.2.2-72806-11, 7.2.1-69057-14, 7.1.1-42962-10).
  The message names the Synology mitigation (deactivate the OAuth Service package).
- **Fixes a false OK.** The SA-26:21 builds are newer than the SA-26:13 builds in every
  branch (and carry the DSM fixes of SA-26:18, SA-26:19 and SA-26:20), so a DSM on e.g.
  7.2.2-72806-9 or 7.4.1-90080-1 passed 1.2.1 as OK and is now VULNERABLE.
- SRM and BeeStation OS messages mention SA-26:20 and SA-26:21 (SRM not affected;
  BeeStation OS needs 1.5.6-68000, not compared). Advisory snapshot 2026-12-04.
- Not covered yet (listed in the README): SA-26:17, SA-26:22 (new PHP fixes) and SA-26:23.
- 446 regression checks (new: both sides of every SA-26:21 boundary, per-branch messages,
  branches with no SA-26:21 fix, JSON id). Mutation-tested: 11 mutants, 11 killed. The
  test fixtures' default "good" DSM moved from 7.4.1-90080-1 to 7.4.1-90080-2.

## [1.2.1] — 2026-11-19

- Runs on a stripped busybox with no `tr`, `id` or `wc` (ESXi, some routers). The 20
  `tr` calls are replaced by `awk` and `sed` (quote and CR stripping, list joining,
  upper-casing, port lists, JSON tab handling), and the package and PHP file counts
  use `awk` instead of `wc`. Reports are unchanged: the old and the new script gave
  byte-identical text, JSON and `--quiet` output on a fixture that touches every
  replaced call, and the new script gave the same report on an ESXi 7.0.3 busybox.
- A tool the audit cannot do without (`sed awk grep cat head cut sort basename dirname
  find`) that is missing now ends the run with no verdict (exit 4, in text, `--quiet`
  and `--json` form) instead of producing findings from broken pipelines.
- When `id` is missing the test hooks stay off (this already held; it is now tested on a
  tool set without `id`).
- 416 regression checks (new: a tool farm without `tr`, `id` and `wc`, a fixture for
  every replaced call compared between the farm and a normal run, each required tool
  missing in turn, a `ssh-keygen` that keeps the CR of a CRLF key file). The new code
  is mutation-tested: 35 mutants, 33 killed, 2 equivalent (callers strip the trailing
  separator `end_with` leaves).

## [1.2.0] — 2026-11-18

- ASCII banner in the text report, in the style of the other audits (box, colour
  only on a terminal and without `NO_COLOR`, signature line). `--no-banner` turns it
  off; `--quiet` and `--json` never print it.
- Fix: `has_cmd` no longer uses `command -v`. Busybox builds without the `command`
  builtin (seen on SRM 1.3.2) made every optional tool look absent, so `iptables`
  (UPnP and port forwards), `ssh-keygen` (key fingerprints) and `timeout` were
  silently skipped. The PATH is searched by hand. Regression test: the report
  must be identical in a shell where `command` always fails.

## [1.1.0] — 2026-11-16

### Fixed — verdicts (review before relying on exit codes)
- A run stopped by a signal (Ctrl-C during the file sweep, `kill`, a dropped SSH session) no longer ends with `Verdict: OK` and exit 0. The signal trap removed the temp directory but did not stop the script, which then counted zero findings. The run now stops with no verdict: exit 130 (INT), 143 (TERM) or 129 (HUP).
- If the findings file is missing or empty when the report is built (temp directory removed, disk full), the result is UNKNOWN with exit 4 instead of OK.
- A cron or Task Scheduler line with `rsync -e ssh ...` (or `rsync -avhe ...`) was reported as a reverse shell, giving the verdict INDICATORS: the netcat pattern matched the "nc -e" inside it. netcat (`nc`, `ncat`, `netcat`) must now start a word.
- A file sweep that hit its time limit was reported as clean. It is now a WARN (`IOC-RANSOM` / `IOC-WEBSHELL`: "stopped at its ... limit, the rest is unchecked"), so the verdict is REVIEW instead of OK; hits found before the limit are still CRIT.
- `timeout` is used only if it accepts `timeout SECONDS CMD`; with BusyBox before 1.30 every search failed instead of running, and read as clean.
- With `ss -tln` as the fallback for a missing `netstat`, no listening port was recognised (Telnet/FTP/NFS findings were lost). All of 127.0.0.0/8 counts as loopback.
- The test hooks stay off when `id` gives no answer.

## [1.0.2] — 2026-11-01

### Changed
- The Python2 end-of-life warning now says **what depends on it**. Package Center refuses to remove Python2 while a package lists it in `install_dep_packages` (on a DS1522+ that is Download Station 4.1.2), so "remove it if nothing needs it" was not actionable. The finding reads the dependency lists of all installed packages (colon-separated, version operators like `Python2>=2.7` and CRLF line endings handled) and names the dependents, or says that nothing depends on it and it can go.

### Added
- 156 regression checks (new: dependents named, two dependents, version operator, lower-case ID, other dependency, CRLF `INFO`); the new logic is mutation-tested.

## [1.0.1] — 2026-11-01

### Fixed
- **Disabled accounts were reported as enabled.** DSM keeps the password hash of a disabled account and marks it expired instead (`/etc/shadow` field 8, observed value `1`). The `admin`/`guest` check treated any `$` hash as enabled, so a disabled `guest` raised `ACCT-GUEST`. An account whose expiry day is today or earlier is now disabled. Found on a real DS1522+ run as root.
- A key file saved with CRLF line endings (for example one uploaded from Windows with `type file | ssh`) made the `SSH-KEYS` line garbled and counted the blank `\r` line as a key. Carriage returns are stripped and only real key lines are counted.

### Changed
- 148 regression checks (new: expired and future-expiry accounts, CRLF key files); the new logic is mutation-tested.

## [1.0.0] — 2026-11-01

### Added
- First release. Read-only POSIX `sh` audit for Synology DSM 6.2 to 7.4 and SRM 1.3, runnable on the device or over SSH.
- Version check against SA-26:13 (fixed builds 7.4-90075, 7.3.2-86009-4, 7.2.2-72806-9, 7.2.1-69057-12) and SA-24:20 for end-of-life branches. Branches with no listed fix are reported VULNERABLE.
- PHP2Shell (SA-26:14) check for the PHP 7.3 to 8.4 packages, Calendar and Mail Station, with the per-DSM fixed versions; a vulnerable PHP runtime is critical only when a PHP-based package is installed.
- SSH, SMB1, NFS, FTP, Telnet, account, auto-update, DSM firewall and QuickConnect checks.
- Router checks: ports allowed ahead of the geo-block, allowed source addresses, UPnP/NAT-PMP, UPnP mappings and manual port forwards (root).
- Indicator sweep: ransomware-style names, web-shell patterns, PHP in `uploads/`, suspicious cron/Task Scheduler commands, miner processes.
- `--json`, `--quiet`, `--no-ioc`, `--since`, `--web-root`. Exit codes 0 OK, 1 REVIEW, 2 VULNERABLE, 3 INDICATORS, 4 UNKNOWN.
- 140 regression checks, ShellCheck and `dash -n` in CI.
