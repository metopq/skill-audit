"""CLI for skill-audit."""
from __future__ import annotations
import argparse
import json
import sys
from skill_audit.core import audit_directory, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="skill-audit", description="Offline security linter for AI agent skills, rules, hooks, and MCP configs.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="Scan a file or directory.")
    s.add_argument("path", default=".", nargs="?")
    s.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")
    args = p.parse_args(argv)
    rep = audit_directory(args.path)
    if args.format == "sarif":
        print(to_sarif(rep))
    elif args.format == "json":
        print(json.dumps(rep, indent=2))
    else:
        print(to_markdown(rep))
    return 0 if rep["clean"] else 1


if __name__ == "__main__":
    sys.exit(main())
