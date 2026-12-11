from __future__ import annotations

import argparse
import sys
import threading
import time

from colorama import Fore, Style, init

from . import __version__
from .ai import review_findings
from .models import Finding, Severity
from .reporters import to_json, to_sarif, to_text
from .scanner import scan
from .versions import check_next_version, load_advisories, load_advisory_file


_BANNER = (
"\n"
r" /$$   /$$ /$$   /$$  /$$$$$$  /$$   /$$  /$$$$$$  "
"\n"
r"| $$$ | $$| $$  / $$ /$$__  $$| $$  | $$ /$$__  $$ "
"\n"
r"| $$$$| $$|  $$/ $$/| $$  \__/| $$  | $$| $$  \__/ "
"\n"
r"| $$ $$ $$ \  $$$$/ |  $$$$$$ | $$  | $$|  $$$$$$  "
"\n"
r"| $$  $$$$  >$$  $$  \____  $$| $$  | $$ \____  $$ "
"\n"
r"| $$\  $$$ /$$/\  $$ /$$  \ $$| $$  | $$ /$$  \ $$ "
"\n"
r"| $$ \  $$| $$  \ $$|  $$$$$$/|  $$$$$$/|  $$$$$$/ "
"\n"
r"|__/  \__/|__/  |__/ \______/  \______/  \______/  "
"\n"
"\n"
f"     {Fore.CYAN}Next.js & NestJS security auditor{Style.RESET_ALL}\n\n"
f"     {Fore.GREEN}Author: {Fore.WHITE}Jesus Salcedo{Style.RESET_ALL}\n"
f"     {Fore.GREEN}Github: {Fore.WHITE}https://github.com/kur0bai{Style.RESET_ALL}\n"
)


def _scan_with_spinner(
    path: str,
    min_severity: Severity,
    only: set[str] | None,
    advisories: list[str],
    *,
    enabled: bool,
    color: bool,
) -> list[Finding]:
    if not enabled:
        return scan(path, min_severity, only, advisories)

    started = time.monotonic()
    stop = threading.Event()
    frames = "|/-\\"
    marker = f"{Fore.CYAN}[*]{Style.RESET_ALL}" if color else "[*]"
    done_marker = f"{Fore.GREEN}[+]{Style.RESET_ALL}" if color else "[+]"
    initial_status = f"{marker} Auditing {path} - checking project files and security rules"
    line_width = [len(initial_status) + 32]
    sys.stderr.write(initial_status)
    sys.stderr.flush()

    def animate() -> None:
        frame_index = 0
        while not stop.wait(0.1):
            elapsed = time.monotonic() - started
            status = (
                f"{marker} Auditing {path} - checking project files and security rules "
                f"[{frames[frame_index % len(frames)]}] {elapsed:.1f}s"
            )
            line_width[0] = max(line_width[0], len(status) + 32)
            sys.stderr.write(f"\r{status}")
            sys.stderr.flush()
            frame_index += 1

    worker = threading.Thread(target=animate)
    worker.start()
    completed = False
    try:
        findings = scan(path, min_severity, only, advisories)
        completed = True
        return findings
    finally:
        stop.set()
        worker.join()
        elapsed = time.monotonic() - started
        if completed:
            status = f"{done_marker} Audit complete: {len(findings)} finding(s) in {elapsed:.1f}s"
            sys.stderr.write(f"\r{status.ljust(line_width[0])}\n")
        else:
            sys.stderr.write(f"\r{' ' * line_width[0]}\r")
        sys.stderr.flush()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nxguard", description="Security auditor for Next.js and NestJS projects")
    p.add_argument("project", nargs="?", help="project root (default: .)")
    p.add_argument("-p", "--path", dest="path_option", nargs="?", const=".", help="project root (default: .)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write report to a file instead of stdout")
    p.add_argument("-s", "--min-severity", default="info", choices=[s.name.lower() for s in Severity])
    p.add_argument("--fail-on", default=None, choices=[s.name.lower() for s in Severity],
                   help="exit with code 1 if any finding is at or above this severity")
    p.add_argument("--only", help="comma-separated rule ids to run (e.g. NXT001,NST002)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("-ai", "--ai", nargs="?", const="groq", choices=["groq", "ollama"], metavar="PROVIDER",
                   help="review findings with AI (groq by default; or choose ollama)")
    p.add_argument("--ai-model", help="AI model name (default depends on provider)")
    p.add_argument("--show-fp", action="store_true",
                   help="include findings classified as likely false positives by AI review")
    p.add_argument("--advisories", action="append", default=[], metavar="FILE",
                   help="extra advisory JSON file to load (repeatable); see docs/ADDING_ADVISORIES.md")
    p.add_argument("--validate-advisories", metavar="FILE",
                   help="check an advisory JSON file for mistakes and exit")
    p.add_argument("--check-version", metavar="VERSION",
                   help="list advisories that affect a Next.js version (e.g. 15.1.0) and exit")
    p.add_argument("--version", action="version", version=f"nxguard {__version__}")
    args = p.parse_args(argv)
    project_path = args.path_option or args.project or "."

    try:
        if args.validate_advisories:
            n = len(load_advisory_file(args.validate_advisories))
            print(f"OK: {n} advisories in {args.validate_advisories} are valid")
            return 0
        if args.check_version:
            hits = check_next_version(args.check_version, load_advisories(args.advisories))
            for h in hits:
                print(f"{h['id']} [{h['severity']}] {h['title']} (fixed in {h['fixed']})")
            if not hits:
                print(f"No known advisories affect next@{args.check_version} in the loaded database.")
            return 1 if hits else 0
        only = {r.strip().upper() for r in args.only.split(",")} if args.only else None
        show_banner = args.format == "text" and not args.output and sys.stdout.isatty()
        use_color = show_banner and not args.no_color
        spinner_enabled = sys.stderr.isatty()
        spinner_color = use_color and spinner_enabled
        if (show_banner and use_color) or spinner_color:
            init(autoreset=True)
        if show_banner:
            banner = f"{_BANNER}"
            if use_color:
                banner = f"{Style.BRIGHT}{Fore.CYAN}{banner}{Style.RESET_ALL}"
            sys.stdout.write(banner + "\n")
        findings = _scan_with_spinner(
            project_path,
            Severity.parse(args.min_severity),
            only,
            args.advisories,
            enabled=spinner_enabled,
            color=spinner_color,
        )
        if args.ai:
            review_findings(findings, project_path, args.ai, args.ai_model)
    except ValueError as e:
        print(f"{Fore.RED}[!] Error: {Fore.WHITE}{e}", file=sys.stderr)
        return 2

    report_findings = findings if args.show_fp else [f for f in findings if f.status != "suppressed"]
    if args.format == "json":
        report = to_json(report_findings)
    elif args.format == "sarif":
        report = to_sarif(report_findings)
    else:
        report = to_text(report_findings, color=use_color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)

    if args.fail_on and any(
        f.status == "active" and f.severity >= Severity.parse(args.fail_on)
        for f in findings
    ):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
