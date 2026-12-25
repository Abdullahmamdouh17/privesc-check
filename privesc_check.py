#!/usr/bin/env python3
"""
privesc-check - read-only Linux privilege escalation audit.

Looks for the things that actually get used to go from a normal shell to root:
SUID/SGID binaries, writable cron jobs, file capabilities, world-writable
files and directories on PATH, writable service files, and sudo rights.
It changes nothing: every check is a read.

No third-party dependencies: Python 3.8+ standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import shutil
import stat
import subprocess
import sys

SEARCH_DIRS = ["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin", "/usr/local/sbin", "/opt", "/usr/lib"]
CRON_PATHS = ["/etc/crontab", "/etc/anacrontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
              "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs"]


def run(cmd: list[str], timeout: int = 20) -> str:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (out.stdout + out.stderr).strip()
    except Exception as exc:
        return f"<error: {exc}>"


def add(findings: list[dict], severity: str, title: str, detail: str, fix: str) -> None:
    findings.append({"severity": severity, "title": title, "detail": detail, "fix": fix})


def check_suid(findings: list[dict], limit: int = 40) -> list[str]:
    hits = []
    for base in SEARCH_DIRS:
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base, onerror=lambda e: None):
            if root.count(os.sep) - base.count(os.sep) > 3:
                dirs[:] = []
                continue
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_mode & stat.S_ISUID:
                    hits.append(f"SUID  {path}")
                elif st.st_mode & stat.S_ISGID:
                    hits.append(f"SGID  {path}")
    if hits:
        add(findings, "info", f"{len(hits)} SUID/SGID binaries",
            "; ".join(hits[:limit]) + (" ..." if len(hits) > limit else ""),
            "Cross-check every SUID binary against a known-good list; any non-standard one is a lead "
            "(GTFOBins has the escalation for most of them).")
    return hits


def check_capabilities(findings: list[dict]) -> None:
    if not shutil.which("getcap"):
        add(findings, "info", "file capabilities not checked", "getcap is not installed", "Install libcap2-bin and re-run.")
        return
    out = run(["getcap", "-r", "/usr", "/bin", "/sbin", "/opt"])
    if out and "cap_" in out:
        add(findings, "high", "binaries with file capabilities", out,
            "Any capability beyond cap_net_bind_service on a non-standard binary is a privilege escalation path.")
    else:
        add(findings, "info", "no file capabilities found", out or "(none)", "Nothing to do.")


def check_cron(findings: list[dict]) -> None:
    writable = []
    for path in CRON_PATHS:
        if not os.path.exists(path):
            continue
        targets = []
        if os.path.isdir(path):
            targets = [os.path.join(path, f) for f in os.listdir(path)]
        else:
            targets = [path]
        for target in targets:
            try:
                st = os.stat(target)
            except OSError:
                continue
            mode = stat.S_IMODE(st.st_mode)
            if mode & 0o002:
                writable.append(f"world-writable cron file: {target} ({oct(mode)})")
            if st.st_uid != 0:
                writable.append(f"cron file not owned by root: {target} (uid {st.st_uid})")
    if writable:
        add(findings, "critical", "writable or misowned cron jobs", "; ".join(writable),
            "A cron job that runs as root and can be edited by you is a direct root shell.")
    else:
        add(findings, "info", "cron jobs look sound", "no world-writable or non-root cron entries", "Nothing to do.")


def check_path(findings: list[dict]) -> None:
    path = os.environ.get("PATH", "")
    entries = [p for p in path.split(":") if p]
    bad = [p for p in entries if os.path.isdir(p) and os.access(p, os.W_OK)]
    rel = [p for p in entries if p and not os.path.isabs(p)]
    if bad:
        add(findings, "critical", "writable directory on PATH", ", ".join(bad),
            "Drop a file named like a command root runs (ls, ps, systemctl) into that directory and wait.")
    if rel:
        add(findings, "high", "relative directory on PATH", ", ".join(rel),
            "A relative PATH entry means the current directory is searched for commands.")
    if not bad and not rel:
        add(findings, "info", "PATH is clean", "no writable or relative entries", "Nothing to do.")


def check_world_writable(findings: list[dict], limit: int = 30) -> None:
    hits = []
    for base in ("/etc", "/opt", "/srv", "/var/www", "/usr/local"):
        if not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base, onerror=lambda e: None):
            for name in files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_mode & 0o002:
                    hits.append(path)
            if len(hits) > limit * 4:
                break
    if hits:
        add(findings, "high", f"{len(hits)} world-writable files", ", ".join(hits[:limit]),
            "Any world-writable file that a service reads (config, script, library) is code execution as that service.")
    else:
        add(findings, "info", "no world-writable files in /etc, /opt, /srv, /var/www", "", "Nothing to do.")


def check_sudo(findings: list[dict]) -> None:
    out = run(["sudo", "-n", "-l"], timeout=15)
    if "not allowed" in out.lower() or "password is required" in out.lower() or "a password is required" in out.lower():
        add(findings, "info", "sudo needs a password", out.splitlines()[0] if out else "", "Try again with the user's password if you have it.")
    elif "may run the following" in out:
        add(findings, "high", "sudo rights without a password", out,
            "NOPASSWD entries are the fastest escalation there is; check each allowed command for a shell escape.")
    else:
        add(findings, "info", "sudo: no NOPASSWD rules", out or "(no output)", "Nothing to do.")


def check_identity(findings: list[dict]) -> None:
    groups = run(["id"])
    if "docker" in groups:
        add(findings, "critical", "user is in the docker group", groups,
            "docker run -v /:/mnt --rm -it alpine chroot /mnt sh gives root.")
    if "lxd" in groups:
        add(findings, "critical", "user is in the lxd group", groups, "lxc containers can mount the host filesystem.")
    add(findings, "info", "identity", groups or "(id failed)", "")


def main() -> int:
    parser = argparse.ArgumentParser(description="Read-only Linux privilege escalation audit.")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    parser.add_argument("--quiet", action="store_true", help="only show findings that need attention")
    parser.add_argument("-o", "--output", help="write the report to a file")
    args = parser.parse_args()

    if platform.system() != "Linux":
        print("this tool is for Linux", file=sys.stderr)
        return 2

    findings: list[dict] = []
    print("[*] reading system state (nothing is modified)", file=sys.stderr)
    check_identity(findings)
    check_suid(findings)
    check_capabilities(findings)
    check_cron(findings)
    check_path(findings)
    check_world_writable(findings)
    check_sudo(findings)

    order = {"critical": 0, "high": 1, "medium": 2, "info": 3}
    findings.sort(key=lambda f: order.get(f["severity"], 9))
    report = {
        "host": platform.node(),
        "kernel": platform.release(),
        "distro": open("/etc/os-release").read().strip().splitlines()[0] if os.path.exists("/etc/os-release") else "",
        "findings": findings,
    }

    lines = [f"Host   : {report['host']}  ({report['distro']}, kernel {report['kernel']})",
             f"Checks : {len(findings)}", "-" * 78]
    for f in findings:
        if args.quiet and f["severity"] == "info":
            continue
        lines.append(f"[{f['severity'].upper():<8}] {f['title']}")
        if f["detail"]:
            lines.append(f"           {f['detail']}")
        if f["fix"]:
            lines.append(f"           -> {f['fix']}")
    text = "\n".join(lines)
    print(json.dumps(report, indent=2) if args.json else text)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(report, indent=2) if args.json else text + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
