from __future__ import annotations

import argparse
import sys

from colorama import Fore, Style, init

from . import __version__
from .models import Severity
from .reporters import to_json, to_sarif, to_text
from .scanner import scan
from .versions import check_next_version, load_advisories, load_advisory_file

_BANNER = (
    " _   _  __  __  ____  _   _   ____\n"
    "| \\ | | \\ \\/ / / ___|| | | | / ___|\n"
    "|  \\| |  \\  /  \\___ \\| | | | \\___ \\\n"
    "| |\\  |  /  \\   ___) | |_| |  ___) |\n"
    "|_| \\_| /_/\\_\\ |____/ \\___/  |____/\n"
    "       Next.js & NestJS security auditor\n"
    "       by Jesus Salcedo aka kur0bai\n"
)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nxguard", description="Security auditor for Next.js and NestJS projects")
    p.add_argument("path", nargs="?", default=".", help="project root (default: .)")
    p.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    p.add_argument("-o", "--output", help="write report to a file instead of stdout")
    p.add_argument("-s", "--min-severity", default="info", choices=[s.name.lower() for s in Severity])
    p.add_argument("--fail-on", default=None, choices=[s.name.lower() for s in Severity],
                   help="exit with code 1 if any finding is at or above this severity")
    p.add_argument("--only", help="comma-separated rule ids to run (e.g. NXT001,NST002)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--advisories", action="append", default=[], metavar="FILE",
                   help="extra advisory JSON file to load (repeatable); see docs/ADDING_ADVISORIES.md")
    p.add_argument("--validate-advisories", metavar="FILE",
                   help="check an advisory JSON file for mistakes and exit")
    p.add_argument("--check-version", metavar="VERSION",
                   help="list advisories that affect a Next.js version (e.g. 15.1.0) and exit")
    p.add_argument("--version", action="version", version=f"nxguard {__version__}")
    args = p.parse_args(argv)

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
        findings = scan(args.path, Severity.parse(args.min_severity), only, args.advisories)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    show_banner = args.format == "text" and not args.output and sys.stdout.isatty()
    use_color = show_banner and not args.no_color
    if use_color:
        init(autoreset=True)
    if show_banner:
        banner = f"{_BANNER}"
        if use_color:
            banner = f"{Style.BRIGHT}{Fore.CYAN}{banner}{Style.RESET_ALL}"
        sys.stdout.write(banner + "\n")

    if args.format == "json":
        report = to_json(findings)
    elif args.format == "sarif":
        report = to_sarif(findings)
    else:
        report = to_text(findings, color=use_color)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)

    if args.fail_on and any(f.severity >= Severity.parse(args.fail_on) for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
