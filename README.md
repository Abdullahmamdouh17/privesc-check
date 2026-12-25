# privesc-check

Read-only Linux privilege escalation audit: SUID/SGID binaries, cron jobs, file capabilities, writable PATH entries, world-writable files and sudo rights, in one report.

## What it does

Answers "what here gets a normal user to root?" without changing anything:

- **SUID/SGID binaries** across `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/*`, `/opt`, `/usr/lib`
- **File capabilities** via `getcap` (anything beyond `cap_net_bind_service` is a lead)
- **Cron**: world-writable or non-root-owned crontabs and cron.d entries
- **PATH**: writable or relative directories on `PATH`, the classic "drop a fake `ls` in /tmp" bug
- **World-writable files** under `/etc`, `/opt`, `/srv`, `/var/www`, `/usr/local`
- **sudo** NOPASSWD rules, plus docker/lxd group membership, which are root-equivalent

Every check is a read. The tool never writes, moves or executes anything it finds.

## Requirements

Python 3.8 or newer on Linux. No third-party packages. `getcap` (libcap2-bin) is optional: without it that one check reports "not checked".

```bash
git clone https://github.com/Abdullahmamdouh17/privesc-check.git
cd privesc-check
python3 privesc_check.py --help
```

## Usage

```bash
# full report on the box you are on
python3 privesc_check.py

# only the things that matter, as JSON
python3 privesc_check.py --quiet --json -o privesc.json
```

| Flag | Meaning |
| --- | --- |
| `--quiet` | hide `INFO` findings, show only what needs action |
| `--json` | machine-readable report |
| `-o, --output` | write the report to a file |

## Example run

Real output, 25 December 2026, on an Ubuntu 22.04 container:

```console
$ python3 privesc_check.py
Host   : modal  (PRETTY_NAME="Ubuntu 22.04.5 LTS", kernel 7.3.4)
Checks : 7
------------------------------------------------------------------------------
[INFO    ] identity
           uid=1000(sandbox) gid=1000(sandbox) groups=1000(sandbox)
[INFO    ] 37 SUID/SGID binaries
           SGID  /bin/chage; SUID  /bin/chfn; SUID  /bin/chsh; SGID  /bin/expiry; SUID  /bin/fusermount3; SUID  /bin/gpasswd; SUID  /bin/mount; SUID  /bin/newgrp; SUID  /bin/passwd; SUID  /bin/pkexec; SGID  /bin/ssh-agent; SUID  /bin/su; SUID  /bin/sudo; SUID  /bin/umount; SGID  /sbin/pam_extrausers_chkpwd; SGID  /sbin/unix_chkpwd; SGID  /usr/bin/chage; SUID  /usr/bin/chfn; SUID  /usr/bin/chsh; SGID  /usr/bin/expiry; SUID  /usr/bin/fusermount3; SUID  /usr/bin/gpasswd; SUID  /usr/bin/mount; SUID  /usr/bin/newgrp; SUID  /usr/bin/passwd; SUID  /usr/bin/pkexec; SGID  /usr/bin/ssh-agent; SUID  /usr/bin/su; SUID  /usr/bin/sudo; SUID  /usr/bin/umount; SGID  /usr/sbin/pam_extrausers_chkpwd; SGID  /usr/sbin/unix_chkpwd; SUID  /opt/google/chrome/chrome-sandbox; SGID  /usr/lib/x86_64-linux-gnu/utempter/utempter; SUID  /usr/lib/dbus-1.0/dbus-daemon-launch-helper; SUID  /usr/lib/xorg/Xorg.wrap; SUID  /usr/lib/openssh/ssh-keysign
           -> Cross-check every SUID binary against a known-good list; any non-standard one is a lead (GTFOBins has the escalation for most of them).
[INFO    ] no file capabilities found
           (none)
           -> Nothing to do.
[INFO    ] cron jobs look sound
           no world-writable or non-root cron entries
           -> Nothing to do.
[INFO    ] PATH is clean
           no writable or relative entries
           -> Nothing to do.
[INFO    ] no world-writable files in /etc, /opt, /srv, /var/www
           -> Nothing to do.
[INFO    ] sudo: no NOPASSWD rules
           sudo: The "no new privileges" flag is set, which prevents sudo from running as root.
sudo: If sudo is running in a container, you may need to adjust the container configuration to disable the flag.
           -> Nothing to do.
```

And the same box with a writable directory planted on `PATH`, which is the finding this tool exists to catch:

```console
$ mkdir -p /tmp/lab-bin
$ PATH=/tmp/lab-bin:$PATH python3 privesc_check.py --quiet
[*] reading system state (nothing is modified)
Host   : modal  (PRETTY_NAME="Ubuntu 22.04.5 LTS", kernel 7.3.4)
Checks : 7
------------------------------------------------------------------------------
[CRITICAL] writable directory on PATH
           /tmp/lab-bin
           -> Drop a file named like a command root runs (ls, ps, systemctl) into that directory and wait.
```

## How it works

`os.walk` with an `lstat` per file for the SUID/SGID pass, `stat` mode bits for cron and world-writable checks, `os.access` on each `PATH` entry, and `sudo -n -l` for passwordless rules. Findings are sorted by severity and printed as text or JSON.

## Limits

It reports conditions, not exploits: a SUID binary is only a problem if it has a known escape, and this tool does not know GTFOBins for you. It also cannot see anything the current user cannot read.

## Legal

Run it on machines you own or are paid to assess. Reading permission bits is harmless; using what it finds on someone else's server is not.

## Licence

MIT, see [LICENSE](LICENSE).
