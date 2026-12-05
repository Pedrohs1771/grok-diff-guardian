"""Command-line interface for grok-diff-guardian."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys

from .ast_analyzer import analyze_file_diffs, scan_directory
from .diff_parser import parse_unified_diff
from .mcp_server import serve_stdio
from .xai_client import GrokClientError, GrokConfig, request_grok_review


def _collect_git_diff(repo: Path, base: str | None, staged: bool) -> str:
    cmd = ["git", "-C", str(repo), "diff", "--no-color"]
    if staged:
        cmd.append("--staged")
    elif base:
        cmd.append(base)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff exited with {proc.returncode}")
    return proc.stdout


def _format_human_report(summary: dict, ai_review: str | None = None) -> str:
    counts = summary.get("severity_counts", {})
    lines = [
        f"Static Summary — high: {counts.get('high', 0)}, medium: {counts.get('medium', 0)}, low: {counts.get('low', 0)}",
    ]
    for f in summary.get("files", []):
        syms = ", ".join(f.get("impacted_symbols", [])) or "-"
        lines.append(f"  * {f['path']} (+{f['added_lines']}/-{f['removed_lines']}) | symbols: {syms}")

    findings = summary.get("findings", [])
    if findings:
        lines.append("\nFindings:")
        for item in findings:
            sym = f" [{item['symbol']}]" if item.get("symbol") else ""
            lines.append(
                f"  [{item['severity'].upper()}] {item['rule_id']} {item['path']}:{item['line']}{sym} — {item['message']}"
            )
    else:
        lines.append("\nNo static security/reliability findings detected.")

    if ai_review:
        lines.append("\n--- Grok AI Review ---")
        lines.append(ai_review)

    return "\n".join(lines)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="grok-diff-guardian",
        description="AST-aware diff reviewer, static security checker, and MCP server for xAI Grok.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    rev = sub.add_parser("review", help="Analyze git diff locally and optionally run Grok API review.")
    rev.add_argument("--repo", type=Path, default=Path("."), help="Repository directory (default: .)")
    rev.add_argument("--base", type=str, default=None, help="Git ref/commit range to diff against.")
    rev.add_argument("--staged", action="store_true", help="Inspect staged changes.")
    rev.add_argument("--ai", action="store_true", help="Send AST-enriched diff to xAI Grok API.")
    rev.add_argument("--model", type=str, default=None, help="Override Grok model (default: grok-code-fast-1).")
    rev.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    rev.add_argument("--strict", action="store_true", help="Exit with code 1 if high-severity findings exist.")

    scan = sub.add_parser("scan", help="Scan a file or directory recursively for static findings.")
    scan.add_argument("path", type=Path, help="File or directory to scan.")
    scan.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    scan.add_argument("--strict", action="store_true", help="Exit with code 1 if high-severity findings exist.")

    mcp = sub.add_parser("mcp", help="Run stdio MCP JSON-RPC 2.0 server for Grok Build / MCP clients.")
    mcp.add_argument("--repo", type=Path, default=Path("."), help="Default repository root.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    if args.command == "mcp":
        serve_stdio(default_repo=args.repo)
        return 0

    if args.command == "scan":
        summary = scan_directory(args.path.resolve())
        if args.as_json:
            print(json.dumps(summary, indent=2))
        else:
            print(_format_human_report(summary))
        if args.strict and summary["severity_counts"]["high"] > 0:
            return 1
        return 0

    if args.command == "review":
        repo = args.repo.resolve()
        diff_text = _collect_git_diff(repo, args.base, args.staged)
        file_diffs = parse_unified_diff(diff_text)
        summary = analyze_file_diffs(file_diffs, repo_root=repo)

        ai_review: str | None = None
        if args.ai and diff_text.strip():
            try:
                cfg = GrokConfig.from_env(model=args.model)
                ai_review = request_grok_review(diff_text, summary, cfg)
            except GrokClientError as exc:
                print(f"Grok API skipped/error: {exc}", file=sys.stderr)
                return 2

        if args.as_json:
            output = dict(summary)
            if ai_review is not None:
                output["ai_review"] = ai_review
            print(json.dumps(output, indent=2))
        else:
            print(_format_human_report(summary, ai_review=ai_review))

        if args.strict and summary["severity_counts"]["high"] > 0:
            return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
