from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .core import SEVERITY_ORDER, analyze, render, write_dockerignore


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="docker-slim-doctor",
        description="Analyze a Dockerfile for image bloat, security risk and cache waste. No Docker daemon needed.")
    p.add_argument("--version", action="version", version=f"docker-slim-doctor {__version__}")
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("scan", help="scan a Dockerfile (default command)")
    s.add_argument("path", nargs="?", default=".", help="Dockerfile path or directory containing one")
    s.add_argument("--format", choices=["table", "json", "markdown", "html"], default="table")
    s.add_argument("--output", help="write report to this file instead of stdout")
    s.add_argument("--fail-on", choices=list(SEVERITY_ORDER), default="high",
                   help="exit 1 if a finding at/above this severity exists (default: high)")
    s.add_argument("--strict", action="store_true", help="exit 1 on any finding")
    s.add_argument("--min-score", type=int, default=None, help="exit 1 if score is below this")
    s.add_argument("--write-dockerignore", action="store_true",
                   help="append safe default entries to .dockerignore (never overwrites)")
    args = p.parse_args(argv)
    if args.cmd is None:  # bare invocation = scan .
        args = p.parse_args(["scan", *(argv or [])])

    path = Path(args.path)
    dockerfile = path / "Dockerfile" if path.is_dir() else path
    if not dockerfile.is_file():
        print(f"error: no Dockerfile at {dockerfile}", file=sys.stderr)
        return 2
    try:
        rep = analyze(path)
    except OSError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    if args.write_dockerignore:
        added = write_dockerignore(dockerfile.parent)
        print(f".dockerignore: added {len(added)} entr{'y' if len(added)==1 else 'ies'}"
              + (f" ({', '.join(added)})" if added else ""), file=sys.stderr)
        rep = analyze(path)

    out = render(rep, args.format)
    if args.output:
        Path(args.output).write_text(out, encoding="utf-8")
        print(f"wrote {args.output} — score {rep.score}/100 ({rep.grade}), "
              f"{len(rep.findings)} finding(s), ~{rep.estimated_waste_mb} MB waste")
    else:
        print(out)

    threshold = SEVERITY_ORDER["info"] if args.strict else SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[x.severity] >= threshold for x in rep.findings):
        return 1
    if args.min_score is not None and rep.score < args.min_score:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
