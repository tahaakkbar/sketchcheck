"""Command-line interface for SketchCheck."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .analyzer import analyze_file
from .server import serve

ANSI = {
    "green": "\033[92m",
    "yellow": "\033[93m",
    "red": "\033[91m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "reset": "\033[0m",
}


def format_report_text(report: Dict[str, Any], use_color: bool = True) -> str:
    c = (lambda k: ANSI[k]) if use_color else (lambda _k: "")
    color_key = report["color"]
    f = report["file"]
    lines = [
        "",
        f"{c('bold')}=== SketchCheck Report ==={c('reset')}",
        f"File:    {f['name']} ({f['size_bytes']:,} bytes)",
        f"Type:    {f['magic_type']}",
        f"SHA-256: {report['hashes']['sha256']}",
        f"Verdict: {c(color_key)}{c('bold')}{report['verdict']} ({report['risk_score']}/100){c('reset')}",
        f"Summary: {report['summary']}",
        "",
        f"{c('bold')}Findings:{c('reset')}",
    ]
    for r in report["reasons"]:
        pts = r["points"]
        sign = f"+{pts}" if pts > 0 else f"{pts}"
        lines.append(f"  [{sign:>3}] {r['title']}")
        lines.append(f"        {c('dim')}{r['detail']}{c('reset')}")

    sig = report.get("signature", {})
    if sig.get("supported"):
        lines.append("")
        lines.append(f"Signature: {sig.get('status')} | {sig.get('signer') or 'None'}")

    vt = report.get("virustotal", {})
    if vt.get("checked") and vt.get("found"):
        lines.append(
            f"VirusTotal: {vt['malicious']} malicious / {vt['suspicious']} suspicious / "
            f"{vt['undetected']} undetected"
        )

    lines.append("")
    lines.append(f"{c('dim')}{report['disclaimer']}{c('reset')}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sketchcheck",
        description="Is this download sketchy? Offline static triage for EXEs, installers, ZIPs, and scripts.",
    )
    parser.add_argument("--version", action="version", version=f"sketchcheck {__version__}")

    sub = parser.add_subparsers(dest="command")

    p_scan = sub.add_parser("scan", help="Inspect a file without executing it")
    p_scan.add_argument("file", type=Path, help="Path to file to inspect")
    p_scan.add_argument("--json", action="store_true", help="Output JSON report")
    p_scan.add_argument("--no-sig", action="store_true", help="Skip Authenticode signature check")
    p_scan.add_argument("--vt", action="store_true", help="Opt-in VirusTotal SHA-256 hash lookup (needs VT_API_KEY)")
    p_scan.add_argument("--no-color", action="store_true", help="Disable ANSI terminal colors")

    p_ui = sub.add_parser("ui", help="Launch the drag-and-drop local web dashboard")
    p_ui.add_argument("--host", default="127.0.0.1")
    p_ui.add_argument("--port", type=int, default=8766)
    p_ui.add_argument("--no-browser", action="store_true")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command is None or args.command == "ui":
        return serve(
            host=getattr(args, "host", "127.0.0.1"),
            port=getattr(args, "port", 8766),
            open_browser=not getattr(args, "no_browser", False),
        )

    if args.command == "scan":
        try:
            report = analyze_file(
                args.file,
                check_signature=not args.no_sig,
                check_vt=args.vt,
            )
        except (FileNotFoundError, ValueError, OSError) as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 3

        if args.json:
            print(json.dumps(report, indent=2))
        else:
            use_color = sys.stdout.isatty() and not args.no_color
            print(format_report_text(report, use_color=use_color))

        return {"green": 0, "yellow": 1, "red": 2}.get(report["color"], 0)

    parser.print_help()
    return 1
