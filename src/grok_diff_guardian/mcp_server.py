"""Minimal stdio MCP (Model Context Protocol) JSON-RPC 2.0 server."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from typing import Any, TextIO

from . import __version__
from .ast_analyzer import analyze_file_diffs, analyze_source, scan_directory
from .diff_parser import parse_unified_diff

PROTOCOL_VERSION = "2024-11-05"

TOOLS: list[dict[str, Any]] = [
    {
        "name": "analyze_diff",
        "description": "Analyze a unified git diff (or current repo diff) with AST symbol mapping and static security checks.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "diff_text": {"type": "string", "description": "Optional unified diff string."},
                "repo_path": {"type": "string", "description": "Git repository path used if diff_text is omitted."},
                "staged": {"type": "boolean", "description": "Inspect staged changes when running git diff."},
            },
        },
    },
    {
        "name": "inspect_ast_file",
        "description": "Extract Python AST class/function spans, arguments, and complexity hints for a file.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "Path to the Python file to inspect."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "scan_repo_risks",
        "description": "Scan a directory or file recursively for deterministic security and reliability issues.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory path inside the repository."},
            },
        },
    },
]


def _run_git_diff(repo_path: Path, staged: bool = False) -> str:
    cmd = ["git", "-C", str(repo_path), "diff", "--no-color"]
    if staged:
        cmd.append("--staged")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or "git diff failed")
    return proc.stdout


class MCPServer:
    """Stateless JSON-RPC 2.0 dispatcher for Grok Build and compatible MCP clients."""

    def __init__(self, default_repo: Path | None = None) -> None:
        self.default_repo = (default_repo or Path.cwd()).resolve()

    def _resolve_repo_path(self, raw_path: str | None) -> Path:
        if not raw_path:
            return self.default_repo
        p = Path(raw_path)
        return p.resolve() if p.is_absolute() else (self.default_repo / p).resolve()

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "analyze_diff":
            repo_path = self._resolve_repo_path(arguments.get("repo_path"))
            diff_text = arguments.get("diff_text")
            if diff_text is None:
                diff_text = _run_git_diff(repo_path, staged=bool(arguments.get("staged", False)))
            file_diffs = parse_unified_diff(str(diff_text))
            return analyze_file_diffs(file_diffs, repo_root=repo_path)

        if name == "inspect_ast_file":
            raw = arguments.get("path")
            if not raw:
                raise ValueError("Missing required argument: path")
            target = self._resolve_repo_path(str(raw))
            if not target.is_file():
                raise FileNotFoundError(f"File not found: {target}")
            source = target.read_text(encoding="utf-8", errors="replace")
            return analyze_source(str(target), source)

        if name == "scan_repo_risks":
            target = self._resolve_repo_path(arguments.get("path"))
            if not target.exists():
                raise FileNotFoundError(f"Path not found: {target}")
            return scan_directory(target)

        raise KeyError(f"Unknown tool: {name}")

    def handle_message(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process a single JSON-RPC 2.0 request or notification."""
        method = msg.get("method")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        if msg_id is None:
            return None

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "grok-diff-guardian", "version": __version__},
                },
            }

        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}

        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": TOOLS}}

        if method == "tools/call":
            tool_name = params.get("name", "")
            arguments = params.get("arguments") or {}
            try:
                payload = self._call_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2)}],
                        "isError": False,
                    },
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": f"Error: {exc}"}],
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def serve_stdio(
    default_repo: Path | None = None,
    stdin: TextIO = sys.stdin,
    stdout: TextIO = sys.stdout,
) -> None:
    """Run newline-delimited JSON-RPC 2.0 MCP loop on stdio."""
    server = MCPServer(default_repo=default_repo)
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
            stdout.write(json.dumps(err) + "\n")
            stdout.flush()
            continue

        resp = server.handle_message(msg)
        if resp is not None:
            stdout.write(json.dumps(resp) + "\n")
            stdout.flush()
