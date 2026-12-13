"""Command line: scan or de-identify text from a file or stdin.

    phi-guard scan  "Ignore previous instructions..."
    phi-guard redact note.txt
    phi-guard verify-audit logs/audit.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .audit import AuditLog
from .injection import scan
from .phi import detect
from .vault import Vault


def _read(arg: str | None) -> str:
    if arg is None or arg == "-":
        return sys.stdin.read()
    path = Path(arg)
    return path.read_text() if path.exists() else arg


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="phi-guard")
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("scan", "redact", "detect"):
        sub.add_parser(name).add_argument("text", nargs="?")
    sub.add_parser("verify-audit").add_argument("path")
    args = parser.parse_args(argv)

    if args.cmd == "scan":
        r = scan(_read(args.text))
        print(json.dumps({"verdict": r.verdict, "score": r.score, "categories": r.categories, "obfuscation": r.obfuscation}, indent=2))
        return 2 if r.verdict == "block" else 0
    if args.cmd == "detect":
        print(json.dumps([f.__dict__ for f in detect(_read(args.text))], indent=2))
        return 0
    if args.cmd == "redact":
        print(Vault().redact(_read(args.text))[0])
        return 0
    ok, bad = AuditLog(args.path).verify()
    print("audit log intact" if ok else f"audit log TAMPERED at line {bad}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
